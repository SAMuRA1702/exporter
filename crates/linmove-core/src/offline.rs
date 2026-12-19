//! Offline pending-online queue persistence and non-blocking TCP connectivity probing.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{openat, renameat, AtFlags, OFlag};
use nix::sys::stat::{fchmod, fstatat, mkdirat, Mode, SFlag};
use nix::unistd::{unlinkat, UnlinkatFlags};
use serde::Serialize;

use crate::model::{PendingOnlinePlan, SystemOpsPlan};
use crate::privileged::{validate_session_id, validate_system_ops_plan};

/// Subdirectory under `state_dir` holding deferred online installation plans.
pub const PENDING_ONLINE_SUBDIR: &str = "pending-online";

/// Maximum accepted JSON file size for a single [`PendingOnlinePlan`].
pub const MAX_PENDING_PLAN_BYTES: usize = 4 * 1024 * 1024;

/// Default HTTPS endpoints probed when determining whether online package managers are reachable.
pub const DEFAULT_CONNECTIVITY_ENDPOINTS: &[(&str, u16)] =
    &[("flathub.org", 443), ("deb.debian.org", 443)];

static PRIVATE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Atomically persists a deferred [`PendingOnlinePlan`] with mode `0600` to
/// `<state_dir>/pending-online/<session_id>.json`, refusing symlink directories or targets.
pub fn save_pending_online(
    state_dir: &Path,
    plan: &PendingOnlinePlan,
) -> Result<PathBuf, io::Error> {
    validate_session_id(&plan.session_id)
        .map_err(|err| io::Error::new(ErrorKind::InvalidInput, err.to_string()))?;

    if plan.system_ops.session_id != plan.session_id {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "pending plan system_ops.session_id `{}` does not match session_id `{}`",
                plan.system_ops.session_id, plan.session_id
            ),
        ));
    }

    for app in &plan.flatpaks {
        validate_flatpak_id(&app.id).map_err(|_| {
            io::Error::new(
                ErrorKind::InvalidInput,
                format!("invalid Flatpak application ID `{}`", app.id),
            )
        })?;
    }

    if has_system_ops_payload(&plan.system_ops) {
        validate_system_ops_plan(&plan.system_ops)
            .map_err(|err| io::Error::new(ErrorKind::InvalidInput, err.to_string()))?;
    }

    let (dir_path, dir_fd) = ensure_private_subdir_nofollow(state_dir, PENDING_ONLINE_SUBDIR)?;
    let file_name = format!("{}.json", plan.session_id);
    write_private_json_atomic(&dir_fd, &dir_path, &file_name, plan)?;
    Ok(dir_path.join(file_name))
}

/// Loads all deferred [`PendingOnlinePlan`] entries from `<state_dir>/pending-online`,
/// sorted newest-first by `created_at_secs`.
pub fn load_pending_online(state_dir: &Path) -> Result<Vec<PendingOnlinePlan>, io::Error> {
    let Some((dir_path, mut dir_fd)) = open_subdir_nofollow(state_dir, PENDING_ONLINE_SUBDIR)?
    else {
        return Ok(Vec::new());
    };

    let mut names = Vec::new();
    for entry_res in dir_fd.iter() {
        let entry = entry_res.map_err(nix_err_to_io)?;
        let raw_name = entry.file_name().to_bytes();
        if raw_name == b"." || raw_name == b".." || raw_name.starts_with(b".") {
            continue;
        }
        let Ok(name_str) = std::str::from_utf8(raw_name) else {
            continue;
        };
        let Some(stem) = name_str.strip_suffix(".json") else {
            continue;
        };
        if validate_session_id(stem).is_err() {
            continue;
        }
        names.push((stem.to_string(), name_str.to_string()));
    }

    let mut plans = Vec::with_capacity(names.len());
    for (stem, file_name) in names {
        let full_path = dir_path.join(&file_name);
        let bytes =
            read_regular_file_bounded(&dir_fd, &file_name, &full_path, MAX_PENDING_PLAN_BYTES)?;
        let plan: PendingOnlinePlan = serde_json::from_slice(&bytes).map_err(|err| {
            io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "invalid pending-online JSON `{}`: {err}",
                    full_path.display()
                ),
            )
        })?;
        if plan.session_id != stem {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "pending-online session mismatch in `{}`: expected `{stem}`, found `{}`",
                    full_path.display(),
                    plan.session_id
                ),
            ));
        }
        plans.push(plan);
    }

    plans.sort_by(|a, b| {
        b.created_at_secs
            .cmp(&a.created_at_secs)
            .then_with(|| a.session_id.cmp(&b.session_id))
    });
    Ok(plans)
}

/// Removes a completed session's pending-online queue entry cleanly and idempotently,
/// refusing symlink directories or symlink targets.
pub fn mark_pending_online_completed(state_dir: &Path, session_id: &str) -> Result<(), io::Error> {
    validate_session_id(session_id)
        .map_err(|err| io::Error::new(ErrorKind::InvalidInput, err.to_string()))?;

    let Some((dir_path, dir_fd)) = open_subdir_nofollow(state_dir, PENDING_ONLINE_SUBDIR)? else {
        return Ok(());
    };
    let file_name = format!("{session_id}.json");
    let full_path = dir_path.join(&file_name);
    let c_name = to_cstr(&file_name)?;

    match fstatat(&dir_fd, c_name.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(st) => {
            let ftype = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;
            if ftype == SFlag::S_IFLNK {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!("refusing to remove symlink `{}`", full_path.display()),
                ));
            }
            if ftype != SFlag::S_IFREG {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "refusing to remove non-regular file `{}`",
                        full_path.display()
                    ),
                ));
            }
            unlinkat(&dir_fd, c_name.as_c_str(), UnlinkatFlags::NoRemoveDir)
                .map_err(nix_err_to_io)?;
        }
        Err(Errno::ENOENT) => {}
        Err(err) => return Err(nix_err_to_io(err)),
    }

    Ok(())
}

/// Probes whether at least one `(host, port)` endpoint accepts a TCP connection within `timeout`.
pub fn check_internet_reachable(endpoints: &[(&str, u16)], timeout: Duration) -> bool {
    if endpoints.is_empty() || timeout.is_zero() {
        return false;
    }

    for &(host, port) in endpoints {
        if host.is_empty() || port == 0 {
            continue;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            let addr = SocketAddr::new(ip, port);
            if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                return true;
            }
            continue;
        }
        let Ok(addrs) = (host, port).to_socket_addrs() else {
            continue;
        };
        for addr in addrs {
            if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                return true;
            }
        }
    }

    false
}

fn has_system_ops_payload(ops: &SystemOpsPlan) -> bool {
    !ops.target_username.is_empty()
        || !ops.install_packages.is_empty()
        || !ops.install_snaps.is_empty()
        || !ops.hosts_entries.is_empty()
        || !ops.cups_printers.is_empty()
        || !ops.add_groups.is_empty()
        || ops.enable_ntsync
        || ops.set_vm_max_map_count
        || ops.wifi_powersave_disable
        || !ops.dns_servers.is_empty()
        || ops.install_gpu_driver.is_some()
}

/// Returns `true` if `app_id` is a valid reverse-DNS Flatpak application ID (no leading `-`,
/// no slashes, no whitespace/control characters).
pub fn is_valid_flatpak_id(app_id: &str) -> bool {
    validate_flatpak_id(app_id).is_ok()
}

/// Validates a Flatpak reverse-DNS application ID against flag/shell/path injection.
pub(crate) fn validate_flatpak_id(app_id: &str) -> Result<(), ()> {
    if app_id.is_empty()
        || app_id.len() > 255
        || app_id.starts_with('-')
        || app_id.contains('/')
        || app_id
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(());
    }
    let parts: Vec<&str> = app_id.split('.').collect();
    if parts.len() < 2 {
        return Err(());
    }
    for part in parts {
        let bytes = part.as_bytes();
        if bytes.is_empty() {
            return Err(());
        }
        let first_ok = bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_';
        let rest_ok = bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-');
        if !first_ok || !rest_ok {
            return Err(());
        }
    }
    Ok(())
}

pub(crate) fn ensure_private_subdir_nofollow(
    state_dir: &Path,
    subdir: &str,
) -> io::Result<(PathBuf, Dir)> {
    fs::create_dir_all(state_dir)?;
    let canonical_state = fs::canonicalize(state_dir)?;
    let state_fd = Dir::open(
        &canonical_state,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(nix_err_to_io)?;

    let c_sub = to_cstr(subdir)?;
    let dir_path = canonical_state.join(subdir);
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;

    let sub_fd = match Dir::openat(&state_fd, c_sub.as_c_str(), flags, Mode::empty()) {
        Ok(d) => d,
        Err(Errno::ENOENT) => {
            match mkdirat(&state_fd, c_sub.as_c_str(), Mode::from_bits_truncate(0o700)) {
                Ok(()) | Err(Errno::EEXIST) => {}
                Err(err) => return Err(nix_err_to_io(err)),
            }
            Dir::openat(&state_fd, c_sub.as_c_str(), flags, Mode::empty()).map_err(|err| {
                if err == Errno::ELOOP || err == Errno::ENOTDIR {
                    io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!("refusing symlink or non-directory `{}`", dir_path.display()),
                    )
                } else {
                    nix_err_to_io(err)
                }
            })?
        }
        Err(Errno::ELOOP) | Err(Errno::ENOTDIR) => {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!("refusing symlink or non-directory `{}`", dir_path.display()),
            ));
        }
        Err(err) => return Err(nix_err_to_io(err)),
    };

    Ok((dir_path, sub_fd))
}

pub(crate) fn open_subdir_nofollow(
    state_dir: &Path,
    subdir: &str,
) -> io::Result<Option<(PathBuf, Dir)>> {
    let canonical_state = match fs::canonicalize(state_dir) {
        Ok(p) => p,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let state_fd = Dir::open(
        &canonical_state,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(nix_err_to_io)?;

    let c_sub = to_cstr(subdir)?;
    let dir_path = canonical_state.join(subdir);
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    match Dir::openat(&state_fd, c_sub.as_c_str(), flags, Mode::empty()) {
        Ok(d) => Ok(Some((dir_path, d))),
        Err(Errno::ENOENT) => Ok(None),
        Err(Errno::ELOOP) | Err(Errno::ENOTDIR) => Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("refusing symlink or non-directory `{}`", dir_path.display()),
        )),
        Err(err) => Err(nix_err_to_io(err)),
    }
}

pub(crate) fn write_private_json_atomic<T: Serialize>(
    dir_fd: &Dir,
    dir_path: &Path,
    file_name: &str,
    value: &T,
) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|err| io::Error::new(ErrorKind::InvalidInput, err))?;
    write_file_atomic_in_dir_fd(dir_fd, dir_path, file_name, &bytes, 0o600)
}

pub(crate) fn write_file_atomic_in_dir_fd(
    dir_fd: &Dir,
    dir_path: &Path,
    file_name: &str,
    bytes: &[u8],
    mode: u32,
) -> io::Result<()> {
    let full_path = dir_path.join(file_name);
    let leaf_cstr = to_cstr(file_name)?;

    match fstatat(dir_fd, leaf_cstr.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(st) => {
            let ftype = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;
            if ftype == SFlag::S_IFLNK {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!("refusing to overwrite symlink `{}`", full_path.display()),
                ));
            }
            if ftype != SFlag::S_IFREG {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "refusing to overwrite non-regular file `{}`",
                        full_path.display()
                    ),
                ));
            }
        }
        Err(Errno::ENOENT) => {}
        Err(err) => return Err(nix_err_to_io(err)),
    }

    let seq = PRIVATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.linmove-tmp-{}-{seq}", std::process::id());
    let tmp_cstr = to_cstr(&tmp_name)?;
    let clean_mode = Mode::from_bits_truncate(mode & 0o777);

    let tmp_fd = openat(
        dir_fd,
        tmp_cstr.as_c_str(),
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        clean_mode,
    )
    .map_err(nix_err_to_io)?;

    let mut tmp_file = File::from(tmp_fd);
    let write_res = (|| -> io::Result<()> {
        tmp_file.write_all(bytes)?;
        fchmod(&tmp_file, clean_mode).map_err(nix_err_to_io)?;
        tmp_file.sync_all()?;
        Ok(())
    })();
    drop(tmp_file);

    if let Err(err) = write_res {
        let _ = unlinkat(dir_fd, tmp_cstr.as_c_str(), UnlinkatFlags::NoRemoveDir);
        return Err(err);
    }

    if let Err(err) = renameat(dir_fd, tmp_cstr.as_c_str(), dir_fd, leaf_cstr.as_c_str()) {
        let _ = unlinkat(dir_fd, tmp_cstr.as_c_str(), UnlinkatFlags::NoRemoveDir);
        return Err(nix_err_to_io(err));
    }

    Ok(())
}

pub(crate) fn read_regular_file_bounded(
    dir_fd: &Dir,
    file_name: &str,
    full_path: &Path,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    let (bytes, _) = read_regular_file_bounded_with_mode(dir_fd, file_name, full_path, max_bytes)?;
    Ok(bytes)
}

pub(crate) fn read_regular_file_bounded_with_mode(
    dir_fd: &Dir,
    file_name: &str,
    full_path: &Path,
    max_bytes: usize,
) -> io::Result<(Vec<u8>, u32)> {
    let leaf_cstr = to_cstr(file_name)?;
    let fd = openat(
        dir_fd,
        leaf_cstr.as_c_str(),
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| {
        if err == Errno::ELOOP {
            io::Error::new(
                ErrorKind::PermissionDenied,
                format!("refusing to read symlink `{}`", full_path.display()),
            )
        } else {
            nix_err_to_io(err)
        }
    })?;

    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("`{}` is not a regular file", full_path.display()),
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "`{}` exceeds maximum allowed size ({max_bytes} bytes)",
                full_path.display()
            ),
        ));
    }
    Ok((buf, mode))
}

pub(crate) fn to_cstr(value: &str) -> io::Result<CString> {
    CString::new(value.as_bytes()).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!("path component contains interior NUL byte: `{value}`"),
        )
    })
}

pub(crate) fn os_bytes_to_cstr(value: &std::ffi::OsStr) -> io::Result<CString> {
    CString::new(value.as_bytes()).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "path component contains interior NUL byte",
        )
    })
}

pub(crate) fn nix_err_to_io(err: Errno) -> io::Error {
    io::Error::from_raw_os_error(err as i32)
}
