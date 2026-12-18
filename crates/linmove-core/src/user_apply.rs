//! User-layer post-processor: boundary-aware `$HOME` path rewriting, symlink retargeting,
//! FD-based `.ssh`/`.gnupg` permission hardening, FD-based lock-file purge, and desktop cache refresh.

use std::collections::HashSet;
use std::env;
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{openat, AtFlags, OFlag};
use nix::sys::stat::{fchmod, fchmodat, fstat, fstatat, FchmodatFlags, Mode, SFlag};
use nix::unistd::{unlinkat, UnlinkatFlags};

use crate::safety::{check_excluded, validate_target_path, ExcludeReason, SafetyError};

static TEMP_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Rewrites occurrences of `old_home` to `new_home` inside a single UTF-8 regular file
/// strictly at path boundaries (preserving similar prefixes such as `/home/alice2` and
/// subpaths such as `/mnt/backup/home/alice`).
///
/// Opens with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verifies the opened descriptor refers
/// to a regular file (`fstat`), preserves original file permissions, and replaces the file
/// atomically in the same parent directory when modifications occur.
pub fn rewrite_home_paths(
    file_path: &Path,
    old_home: &str,
    new_home: &str,
) -> Result<bool, io::Error> {
    let (old_norm, new_norm) = normalize_home_pair(old_home, new_home)?;

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(OFlag::O_NOFOLLOW.bits() | OFlag::O_NONBLOCK.bits() | OFlag::O_CLOEXEC.bits())
        .open(file_path)
        .map_err(|err| {
            if err.raw_os_error() == Some(Errno::ELOOP as i32) {
                io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!("refusing to rewrite symlink `{}`", file_path.display()),
                )
            } else {
                err
            }
        })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("target `{}` is not a regular file", file_path.display()),
        ));
    }

    if old_norm == new_norm {
        return Ok(false);
    }

    let mut raw = Vec::new();
    file.read_to_end(&mut raw)?;
    drop(file);

    let Ok(text) = std::str::from_utf8(&raw) else {
        return Ok(false);
    };

    let Some(rewritten) = replace_home_at_boundaries(text, &old_norm, &new_norm) else {
        return Ok(false);
    };

    atomic_replace_file(file_path, rewritten.as_bytes(), meta.permissions())?;
    Ok(true)
}

/// Retargets symlinks under `home_dir` pointing into `old_home`, then rewrites `$HOME`
/// references across user desktop/SSH/Plasma configuration files
/// (`.ssh/config`, `.config/plasma-org.kde.plasma.desktop-appletsrc`,
/// `.local/share/applications/*.desktop`, `Desktop/*.desktop`).
///
/// Running symlink retargeting before targeted config rewriting ensures symlinked
/// config directories/files (e.g. `.ssh -> /home/alice/dotfiles/ssh`) are retargeted into
/// `new_home` first and their target files are then rewritten safely.
pub fn rewrite_home_user_files(
    home_dir: &Path,
    old_home: &str,
    new_home: &str,
) -> Result<usize, io::Error> {
    let (old_norm, new_norm) = normalize_home_pair(old_home, new_home)?;
    let canonical_home = fs::canonicalize(home_dir)?;
    if !fs::metadata(&canonical_home)?.is_dir() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("home_dir `{}` is not a directory", home_dir.display()),
        ));
    }

    let mut rewritten_count = 0usize;
    let mut visited = HashSet::new();
    rewritten_count += retarget_home_symlinks(
        &canonical_home,
        Path::new(""),
        &old_norm,
        &new_norm,
        &mut visited,
    )?;

    for rel_str in [
        ".ssh/config",
        ".config/plasma-org.kde.plasma.desktop-appletsrc",
    ] {
        rewritten_count += rewrite_targeted_config_file(
            &canonical_home,
            Path::new(rel_str),
            &old_norm,
            &new_norm,
        )?;
    }

    for dir_rel_str in [".local/share/applications", "Desktop"] {
        rewritten_count += rewrite_desktop_dir_files(
            &canonical_home,
            Path::new(dir_rel_str),
            &old_norm,
            &new_norm,
        )?;
    }

    Ok(rewritten_count)
}

/// Enforces strict permissions on `~/.ssh` and `~/.gnupg` via FD-based directory traversal
/// (`O_DIRECTORY | O_NOFOLLOW` + `fchmod`) without modifying `authorized_keys` contents and
/// without following symlinks.
///
/// - `.ssh`, `.gnupg`, and subdirectories: `0700`
/// - `*.pub`, `known_hosts`, `known_hosts.old` in `.ssh`: `0644`
/// - private keys, configs, `authorized_keys`, and `.gnupg` files: `0600`
pub fn enforce_sensitive_permissions(home_dir: &Path) -> Result<(), io::Error> {
    let canonical_home = fs::canonicalize(home_dir)?;
    let home_fd = Dir::open(
        &canonical_home,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(nix_to_io_err)?;

    enforce_sensitive_dir(&canonical_home, &home_fd, ".ssh", true)?;
    enforce_sensitive_dir(&canonical_home, &home_fd, ".gnupg", false)?;
    Ok(())
}

/// Recursively removes runtime lock files (`SingletonLock`, `SingletonSocket`, `SingletonCookie`,
/// `LOCK`, `.parentlock`, `steam.pipe`, `steam.pid`, and `*.lock` except dev manifest lockfiles)
/// under `root` via FD-based traversal (`O_DIRECTORY | O_NOFOLLOW` + `unlinkat`) without
/// following directory symlinks.
pub fn cleanup_lock_files(root: &Path) -> Result<usize, io::Error> {
    let root_dir = match Dir::open(
        root,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) {
        Ok(d) => d,
        Err(Errno::ENOENT) | Err(Errno::ENOTDIR) => {
            if let Ok(meta) = fs::symlink_metadata(root) {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!("refusing to traverse symlink root `{}`", root.display()),
                    ));
                }
            }
            return Ok(0);
        }
        Err(Errno::ELOOP) => {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!("refusing to traverse symlink root `{}`", root.display()),
            ));
        }
        Err(e) => return Err(nix_to_io_err(e)),
    };

    let mut visited = HashSet::new();
    cleanup_lock_dir_fd(root_dir, Path::new(""), &mut visited)
}

/// Best-effort non-fatal refresh of desktop application and KDE service caches
/// (`update-desktop-database` and `kbuildsycoca6 --noincremental`) when available in `PATH`.
pub fn refresh_desktop_caches() {
    let home_dir = env::var_os("HOME").map(PathBuf::from);
    let path_env = env::var_os("PATH");
    refresh_desktop_caches_with_path(home_dir.as_deref(), path_env.as_deref());
}

/// Path-parameterized helper for [`refresh_desktop_caches`] enabling deterministic tests
/// without mutating process-global environment variables.
pub fn refresh_desktop_caches_with_path(home_dir: Option<&Path>, path_env: Option<&OsStr>) {
    if let Some(update_bin) = find_executable_in_path("update-desktop-database", path_env) {
        let mut cmd = Command::new(update_bin);
        if let Some(apps_dir) = home_dir.map(|h| h.join(".local/share/applications")) {
            if apps_dir.is_dir() {
                cmd.arg(apps_dir);
            }
        }
        let _ = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    if let Some(kbuild_bin) = find_executable_in_path("kbuildsycoca6", path_env) {
        let _ = Command::new(kbuild_bin)
            .arg("--noincremental")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn normalize_home_pair(old_home: &str, new_home: &str) -> Result<(String, String), io::Error> {
    if old_home.is_empty()
        || new_home.is_empty()
        || old_home.contains('\0')
        || new_home.contains('\0')
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "old_home and new_home must be non-empty and must not contain NUL bytes",
        ));
    }

    let old_norm = old_home.trim_end_matches('/');
    let new_norm = new_home.trim_end_matches('/');
    if old_norm.is_empty() || new_norm.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "old_home and new_home must not normalize to `/` or empty",
        ));
    }

    Ok((old_norm.to_string(), new_norm.to_string()))
}

fn replace_home_at_boundaries(text: &str, old_home: &str, new_home: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut changed = false;

    while let Some(rel_idx) = text[cursor..].find(old_home) {
        let match_start = cursor + rel_idx;
        let match_end = match_start + old_home.len();
        let before = &text[..match_start];
        let after = &text[match_end..];

        if is_prefix_boundary(before) && is_suffix_boundary(after) {
            out.push_str(&text[cursor..match_start]);
            out.push_str(new_home);
            cursor = match_end;
            changed = true;
        } else {
            // Advance by one UTF-8 char to avoid re-matching the exact same start offset.
            let step = text[match_start..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&text[cursor..match_start + step]);
            cursor = match_start + step;
        }
    }

    if !changed {
        return None;
    }
    out.push_str(&text[cursor..]);
    Some(out)
}

fn is_prefix_boundary(before: &str) -> bool {
    if before.is_empty() || before.ends_with("://") {
        return true;
    }
    before.chars().next_back().is_some_and(|ch| {
        ch.is_whitespace()
            || matches!(
                ch,
                '=' | '"' | '\'' | '`' | ':' | ';' | ',' | '(' | '[' | '{' | '<' | '|'
            )
    })
}

fn is_suffix_boundary(after: &str) -> bool {
    let Some(ch) = after.chars().next() else {
        return true;
    };
    ch == '/'
        || ch.is_whitespace()
        || matches!(
            ch,
            '"' | '\'' | '`' | ':' | ';' | ',' | ')' | ']' | '}' | '>' | '#' | '?' | '&'
        )
}

fn atomic_replace_file(
    target_path: &Path,
    bytes: &[u8],
    perms: fs::Permissions,
) -> Result<(), io::Error> {
    let parent = target_path.parent().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!("target `{}` has no parent directory", target_path.display()),
        )
    })?;
    let base_name = target_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let seq = TEMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{base_name}.linmove-tmp-{}-{seq}",
        std::process::id()
    ));

    let mut tmp = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(perms.mode() & 0o777)
        .open(&tmp_path)?;

    let write_res = (|| -> Result<(), io::Error> {
        tmp.write_all(bytes)?;
        // Set exact mode on the open FD (fchmod) before sync/rename to bypass umask without TOCTOU.
        tmp.set_permissions(perms)?;
        tmp.sync_all()?;
        Ok(())
    })();

    drop(tmp);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

fn rewrite_targeted_config_file(
    canonical_home: &Path,
    rel_path: &Path,
    old_home: &str,
    new_home: &str,
) -> Result<usize, io::Error> {
    let Some(parent_rel) = rel_path.parent() else {
        return Ok(0);
    };
    if !parent_rel.as_os_str().is_empty() {
        let parent_raw = canonical_home.join(parent_rel);
        match fs::symlink_metadata(&parent_raw) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
            Ok(_) => {
                validate_target_path(canonical_home, parent_rel).map_err(safety_to_io_err)?;
            }
        }
    }

    let raw_candidate = canonical_home.join(rel_path);
    let meta = match fs::symlink_metadata(&raw_candidate) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };

    if meta.file_type().is_symlink() {
        let target = fs::read_link(&raw_candidate)?;
        if is_old_home_symlink_target(&target, old_home) {
            // Unretargeted symlink pointing to old_home when old_home == new_home.
            return Ok(0);
        }
        let resolved = validate_target_path(canonical_home, rel_path).map_err(safety_to_io_err)?;
        if fs::symlink_metadata(&resolved).is_ok_and(|m| m.file_type().is_file())
            && rewrite_home_paths(&resolved, old_home, new_home)?
        {
            return Ok(1);
        }
        return Ok(0);
    }

    let safe_path = validate_target_path(canonical_home, rel_path).map_err(safety_to_io_err)?;
    if meta.file_type().is_file() && rewrite_home_paths(&safe_path, old_home, new_home)? {
        Ok(1)
    } else {
        Ok(0)
    }
}

fn rewrite_desktop_dir_files(
    canonical_home: &Path,
    rel_dir: &Path,
    old_home: &str,
    new_home: &str,
) -> Result<usize, io::Error> {
    let raw_dir = canonical_home.join(rel_dir);
    match fs::symlink_metadata(&raw_dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
        Ok(_) => {}
    }
    let resolved_dir = validate_target_path(canonical_home, rel_dir).map_err(safety_to_io_err)?;
    let dir_meta = match fs::symlink_metadata(&resolved_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    if !dir_meta.file_type().is_dir() {
        return Ok(0);
    }

    let mut visited = HashSet::new();
    walk_desktop_dir(
        canonical_home,
        &resolved_dir,
        rel_dir,
        old_home,
        new_home,
        &mut visited,
    )
}

fn walk_desktop_dir(
    canonical_home: &Path,
    dir_path: &Path,
    rel_dir: &Path,
    old_home: &str,
    new_home: &str,
    visited: &mut HashSet<(u64, u64)>,
) -> Result<usize, io::Error> {
    let dir_meta = fs::symlink_metadata(dir_path)?;
    if !dir_meta.file_type().is_dir() || !visited.insert((dir_meta.dev(), dir_meta.ino())) {
        return Ok(0);
    }

    let mut count = 0usize;
    for entry in fs::read_dir(dir_path)? {
        let entry = entry?;
        let child_path = entry.path();
        let child_rel = rel_dir.join(entry.file_name());
        let child_meta = fs::symlink_metadata(&child_path)?;

        if child_meta.file_type().is_symlink() {
            let target = fs::read_link(&child_path)?;
            if !is_old_home_symlink_target(&target, old_home)
                && child_path.extension().and_then(|e| e.to_str()) == Some("desktop")
            {
                let resolved =
                    validate_target_path(canonical_home, &child_rel).map_err(safety_to_io_err)?;
                if fs::symlink_metadata(&resolved).is_ok_and(|m| m.file_type().is_file())
                    && rewrite_home_paths(&resolved, old_home, new_home)?
                {
                    count += 1;
                }
            }
            continue;
        }

        if child_meta.file_type().is_dir() {
            count += walk_desktop_dir(
                canonical_home,
                &child_path,
                &child_rel,
                old_home,
                new_home,
                visited,
            )?;
        } else if child_meta.file_type().is_file()
            && child_path.extension().and_then(|e| e.to_str()) == Some("desktop")
            && rewrite_home_paths(&child_path, old_home, new_home)?
        {
            count += 1;
        }
    }

    Ok(count)
}

fn retarget_home_symlinks(
    dir_path: &Path,
    rel_dir: &Path,
    old_home: &str,
    new_home: &str,
    visited: &mut HashSet<(u64, u64)>,
) -> Result<usize, io::Error> {
    let dir_meta = fs::symlink_metadata(dir_path)?;
    if !dir_meta.file_type().is_dir() || !visited.insert((dir_meta.dev(), dir_meta.ino())) {
        return Ok(0);
    }

    let mut count = 0usize;
    for entry in fs::read_dir(dir_path)? {
        let entry = entry?;
        let child_name = entry.file_name();
        let child_rel = rel_dir.join(&child_name);
        if check_excluded(&child_rel).is_some() {
            continue;
        }

        let child_path = entry.path();
        let child_meta = fs::symlink_metadata(&child_path)?;

        if child_meta.file_type().is_symlink() {
            let target = fs::read_link(&child_path)?;
            if let Some(new_target) = rewrite_symlink_target(&target, old_home, new_home)? {
                if old_home != new_home {
                    atomic_replace_symlink(&child_path, &new_target)?;
                    count += 1;
                }
            }
            continue;
        }

        if child_meta.file_type().is_dir() {
            count += retarget_home_symlinks(&child_path, &child_rel, old_home, new_home, visited)?;
        }
    }

    Ok(count)
}

fn is_old_home_symlink_target(target: &Path, old_home: &str) -> bool {
    let Some(target_str) = target.to_str() else {
        return false;
    };
    target_str == old_home || target_str.starts_with(&format!("{old_home}/"))
}

fn rewrite_symlink_target(
    target: &Path,
    old_home: &str,
    new_home: &str,
) -> Result<Option<PathBuf>, io::Error> {
    let Some(target_str) = target.to_str() else {
        return Ok(None);
    };
    let suffix = if target_str == old_home {
        ""
    } else if let Some(rest) = target_str.strip_prefix(&format!("{old_home}/")) {
        rest
    } else {
        return Ok(None);
    };

    let mut clean_rel = PathBuf::new();
    let mut depth = 0usize;
    for comp in Path::new(suffix).components() {
        match comp {
            Component::Normal(part) => {
                clean_rel.push(part);
                depth += 1;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if depth == 0 {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!("refusing symlink target `{target_str}` that escapes `{old_home}`"),
                    ));
                }
                clean_rel.pop();
                depth -= 1;
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!("unexpected path component in symlink target `{target_str}`"),
                ));
            }
        }
    }

    let rewritten = if clean_rel.as_os_str().is_empty() {
        PathBuf::from(new_home)
    } else {
        Path::new(new_home).join(clean_rel)
    };
    Ok(Some(rewritten))
}

fn atomic_replace_symlink(link_path: &Path, new_target: &Path) -> Result<(), io::Error> {
    let parent = link_path.parent().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!("symlink `{}` has no parent directory", link_path.display()),
        )
    })?;
    let base_name = link_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "link".to_string());
    let seq = TEMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_link = parent.join(format!(
        ".{base_name}.linmove-link-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp_link);
    std::os::unix::fs::symlink(new_target, &tmp_link)?;
    if let Err(err) = fs::rename(&tmp_link, link_path) {
        let _ = fs::remove_file(&tmp_link);
        return Err(err);
    }
    Ok(())
}

fn enforce_sensitive_dir(
    canonical_home: &Path,
    home_fd: &Dir,
    root_name: &str,
    is_ssh: bool,
) -> Result<(), io::Error> {
    let root_cstr = CString::new(root_name).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "sensitive dir name contains NUL byte",
        )
    })?;
    let rel_root = Path::new(root_name);

    let st = match fstatat(home_fd, root_cstr.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(s) => s,
        Err(Errno::ENOENT) => return Ok(()),
        Err(e) => return Err(nix_to_io_err(e)),
    };
    let ftype = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;
    if ftype == SFlag::S_IFLNK {
        validate_target_path(canonical_home, rel_root).map_err(safety_to_io_err)?;
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("refusing symlink at sensitive directory `{root_name}`"),
        ));
    }
    if ftype != SFlag::S_IFDIR {
        return Ok(());
    }

    validate_target_path(canonical_home, rel_root).map_err(safety_to_io_err)?;
    let root_dir = open_dir_0700_nofollow(home_fd, root_cstr.as_c_str())?;
    let mut visited = HashSet::new();
    enforce_dir_fd_recursive(canonical_home, root_dir, rel_root, is_ssh, &mut visited)
}

fn open_dir_0700_nofollow(parent: &Dir, name: &CStr) -> Result<Dir, io::Error> {
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    match Dir::openat(parent, name, flags, Mode::empty()) {
        Ok(dir) => Ok(dir),
        Err(Errno::ELOOP) => Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "refusing symlink directory during permission hardening",
        )),
        Err(Errno::EACCES) => {
            let st = fstatat(parent, name, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(nix_to_io_err)?;
            let ftype = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;
            if ftype == SFlag::S_IFLNK {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "refusing symlink directory during permission hardening",
                ));
            }
            if ftype != SFlag::S_IFDIR {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "expected directory during permission hardening",
                ));
            }
            let mode_0700 = Mode::from_bits_truncate(0o700);
            fchmodat_nofollow_checked(parent, name, mode_0700, SFlag::S_IFDIR)?;
            Dir::openat(parent, name, flags, Mode::empty()).map_err(|e| {
                if e == Errno::ELOOP {
                    io::Error::new(
                        ErrorKind::PermissionDenied,
                        "refusing symlink directory during permission hardening",
                    )
                } else {
                    nix_to_io_err(e)
                }
            })
        }
        Err(e) => Err(nix_to_io_err(e)),
    }
}

fn enforce_dir_fd_recursive(
    canonical_home: &Path,
    mut dir: Dir,
    rel_dir: &Path,
    is_ssh: bool,
    visited: &mut HashSet<(u64, u64)>,
) -> Result<(), io::Error> {
    let dir_st = fstat(&dir).map_err(nix_to_io_err)?;
    if !visited.insert((dir_st.st_dev, dir_st.st_ino)) {
        return Ok(());
    }

    // Set 0700 directly on the opened directory FD before reading entries.
    fchmod(&dir, Mode::from_bits_truncate(0o700)).map_err(nix_to_io_err)?;

    let names = collect_dir_entry_names(&mut dir)?;
    for name_cstr in names {
        let child_os = OsStr::from_bytes(name_cstr.to_bytes());
        let child_rel = rel_dir.join(child_os);

        let st = match fstatat(&dir, name_cstr.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(s) => s,
            Err(Errno::ENOENT) => continue,
            Err(e) => return Err(nix_to_io_err(e)),
        };
        let ftype = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;

        if ftype == SFlag::S_IFLNK {
            validate_target_path(canonical_home, &child_rel).map_err(safety_to_io_err)?;
            continue;
        }

        if ftype == SFlag::S_IFDIR {
            let sub_dir = open_dir_0700_nofollow(&dir, name_cstr.as_c_str())?;
            enforce_dir_fd_recursive(canonical_home, sub_dir, &child_rel, is_ssh, visited)?;
        } else if ftype == SFlag::S_IFREG {
            let name_lossy = child_os.to_string_lossy();
            let raw_mode = if name_lossy.ends_with(".pub")
                || (is_ssh && matches!(name_lossy.as_ref(), "known_hosts" | "known_hosts.old"))
            {
                0o644
            } else {
                0o600
            };
            fchmod_regular_file_nofollow(
                &dir,
                name_cstr.as_c_str(),
                Mode::from_bits_truncate(raw_mode),
            )?;
        }
    }

    Ok(())
}

fn fchmod_regular_file_nofollow(
    dir: &Dir,
    name: &CStr,
    target_mode: Mode,
) -> Result<(), io::Error> {
    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
    match openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => {
            let st = fstat(&fd).map_err(nix_to_io_err)?;
            if (SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT) != SFlag::S_IFREG {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "expected regular file during permission hardening",
                ));
            }
            fchmod(&fd, target_mode).map_err(nix_to_io_err)
        }
        Err(Errno::ELOOP) => Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "refusing symlink during permission hardening",
        )),
        Err(Errno::EACCES) => {
            // Handle write-only (0o200) or completely unreadable (0o000) files without following symlinks.
            let wr_flags =
                OFlag::O_WRONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
            match openat(dir, name, wr_flags, Mode::empty()) {
                Ok(fd) => {
                    let st = fstat(&fd).map_err(nix_to_io_err)?;
                    if (SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT) != SFlag::S_IFREG {
                        return Err(io::Error::new(
                            ErrorKind::InvalidInput,
                            "expected regular file during permission hardening",
                        ));
                    }
                    fchmod(&fd, target_mode).map_err(nix_to_io_err)
                }
                Err(Errno::ELOOP) => Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "refusing symlink during permission hardening",
                )),
                Err(Errno::EACCES) => {
                    fchmodat_nofollow_checked(dir, name, target_mode, SFlag::S_IFREG)
                }
                Err(e) => Err(nix_to_io_err(e)),
            }
        }
        Err(e) => Err(nix_to_io_err(e)),
    }
}

fn fchmodat_nofollow_checked(
    dir: &Dir,
    name: &CStr,
    mode: Mode,
    expected_type: SFlag,
) -> Result<(), io::Error> {
    match fchmodat(dir, name, mode, FchmodatFlags::NoFollowSymlink) {
        Ok(()) => Ok(()),
        Err(Errno::EOPNOTSUPP) => {
            // Fallback for older kernels lacking fchmodat2(AT_SYMLINK_NOFOLLOW) on 0o000 entries.
            let st = fstatat(dir, name, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(nix_to_io_err)?;
            let ftype = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;
            if ftype == SFlag::S_IFLNK || ftype != expected_type {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "refusing unsafe or symlink target during permission hardening",
                ));
            }
            fchmodat(dir, name, mode, FchmodatFlags::FollowSymlink).map_err(nix_to_io_err)
        }
        Err(e) => Err(nix_to_io_err(e)),
    }
}

fn cleanup_lock_dir_fd(
    mut dir: Dir,
    rel_dir: &Path,
    visited: &mut HashSet<(u64, u64)>,
) -> Result<usize, io::Error> {
    let dir_st = fstat(&dir).map_err(nix_to_io_err)?;
    if !visited.insert((dir_st.st_dev, dir_st.st_ino)) {
        return Ok(0);
    }

    let names = collect_dir_entry_names(&mut dir)?;
    let mut removed = 0usize;

    for name_cstr in names {
        let child_rel = rel_dir.join(OsStr::from_bytes(name_cstr.to_bytes()));
        let st = match fstatat(&dir, name_cstr.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(s) => s,
            Err(Errno::ENOENT) => continue,
            Err(e) => return Err(nix_to_io_err(e)),
        };
        let ftype = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;

        if ftype == SFlag::S_IFLNK {
            if check_excluded(&child_rel) == Some(ExcludeReason::LockFile) {
                unlinkat(&dir, name_cstr.as_c_str(), UnlinkatFlags::NoRemoveDir)
                    .map_err(nix_to_io_err)?;
                removed += 1;
            }
            continue;
        }

        if ftype == SFlag::S_IFDIR {
            match Dir::openat(
                &dir,
                name_cstr.as_c_str(),
                OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::empty(),
            ) {
                Ok(sub_dir) => {
                    removed += cleanup_lock_dir_fd(sub_dir, &child_rel, visited)?;
                }
                Err(Errno::ENOENT) | Err(Errno::ENOTDIR) | Err(Errno::ELOOP) => continue,
                Err(e) => return Err(nix_to_io_err(e)),
            }
        } else if check_excluded(&child_rel) == Some(ExcludeReason::LockFile) {
            unlinkat(&dir, name_cstr.as_c_str(), UnlinkatFlags::NoRemoveDir)
                .map_err(nix_to_io_err)?;
            removed += 1;
        }
    }

    Ok(removed)
}

fn collect_dir_entry_names(dir: &mut Dir) -> Result<Vec<CString>, io::Error> {
    let mut names = Vec::new();
    for entry_res in dir.iter() {
        let entry = entry_res.map_err(nix_to_io_err)?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(entry.file_name().to_owned());
    }
    Ok(names)
}

fn nix_to_io_err(err: Errno) -> io::Error {
    io::Error::from_raw_os_error(err as i32)
}

fn find_executable_in_path(bin_name: &str, path_env: Option<&OsStr>) -> Option<PathBuf> {
    let path_var = path_env?;
    for dir in env::split_paths(path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(bin_name);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_file() && (meta.permissions().mode() & 0o111 != 0) {
                return Some(candidate);
            }
        }
    }
    None
}

fn safety_to_io_err(err: SafetyError) -> io::Error {
    match err {
        SafetyError::Io { source, .. } => source,
        SafetyError::SymlinkEscape { .. }
        | SafetyError::PathTraversal(_)
        | SafetyError::AbsolutePath(_)
        | SafetyError::NulByteInPath
        | SafetyError::EmptyPath => io::Error::new(ErrorKind::PermissionDenied, err.to_string()),
        other => io::Error::other(other.to_string()),
    }
}
