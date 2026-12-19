//! Privileged GPU driver installation (`ubuntu-drivers`, Fedora RPM Fusion `akmod-nvidia`,
//! Arch `nvidia-dkms`/`nvidia`), `/etc/modprobe.d/*` backup/restore, and `initramfs` rebuild.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag};
use nix::sys::stat::{fstatat, Mode, SFlag};

use linmove_core::model::DistroFamily;
use linmove_core::privileged::{
    validate_gpu_driver_action, validate_package_name, validate_session_id, GpuDriverAction,
    GpuRollbackRecord, InitramfsTool, SystemFileRecord, SystemTransactionJournal,
};

use crate::system_ops::{
    backup_existing_file, ensure_managed_dir, open_subdir_nofollow, parse_dpkg_query_installed,
    remove_native_packages, restore_or_remove_file_record, validate_modprobe_file_record,
    CommandExecutor, CommandSpec, HelperError, HelperPaths,
};

/// Result of installing a GPU driver and snapshotting `/etc/modprobe.d/*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuApplyResult {
    pub record: GpuRollbackRecord,
    pub added_repo_packages: Vec<String>,
}

/// Returns the `CommandSpec` that rebuilds the host initramfs for `tool`.
pub fn initramfs_command(tool: InitramfsTool) -> CommandSpec {
    match tool {
        InitramfsTool::UpdateInitramfs => {
            CommandSpec::new("update-initramfs", vec!["-u".to_string()])
        }
        InitramfsTool::Dracut => CommandSpec::new("dracut", vec!["--force".to_string()]),
        InitramfsTool::Mkinitcpio => CommandSpec::new("mkinitcpio", vec!["-P".to_string()]),
    }
}

/// Backs up `<etc_root>/modprobe.d/*`, executes the allowlisted GPU driver installation for
/// `distro`, records newly created `modprobe.d` files and installed packages, and picks the
/// distro's `initramfs` rebuild tool.
pub fn apply_gpu_driver(
    paths: &HelperPaths,
    exec: &dyn CommandExecutor,
    session_id: &str,
    distro: DistroFamily,
    action_raw: &str,
) -> Result<GpuApplyResult, HelperError> {
    let mut journal = SystemTransactionJournal::new(session_id.to_string(), 0, distro);
    apply_gpu_driver_recorded(paths, exec, distro, action_raw, &mut journal)?;
    let record = journal.gpu_driver.ok_or_else(|| {
        HelperError::InvalidData("missing gpu_driver record after GPU install".to_string())
    })?;
    Ok(GpuApplyResult {
        record,
        added_repo_packages: journal.added_repo_packages,
    })
}

/// Executes allowlisted GPU installation while updating `journal` incrementally after each step
/// (pre-install `/etc/modprobe.d/*` backup, repo additions, driver packages, and post-install
/// modprobe scan) so partial failures still leave complete rollback metadata.
pub(crate) fn apply_gpu_driver_recorded(
    paths: &HelperPaths,
    exec: &dyn CommandExecutor,
    distro: DistroFamily,
    action_raw: &str,
    journal: &mut SystemTransactionJournal,
) -> Result<(), HelperError> {
    let session_id = journal.session_id.clone();
    validate_session_id(&session_id)?;
    let action = validate_gpu_driver_action(action_raw, distro)?;

    let (modprobe_records, pre_filenames) = backup_modprobe_dir(paths, &session_id)?;
    let initramfs_tool = select_initramfs_tool(distro, exec);

    journal.gpu_driver = Some(GpuRollbackRecord {
        driver_action: action.as_token().to_string(),
        installed_packages: Vec::new(),
        modprobe_backups: modprobe_records,
        initramfs_tool,
    });

    let install_res = match action {
        GpuDriverAction::UbuntuDrivers => install_ubuntu_drivers(exec),
        GpuDriverAction::FedoraNvidiaAkmod => install_fedora_nvidia(exec, journal),
        GpuDriverAction::ArchNvidiaDkms => {
            install_arch_nvidia(exec, &["nvidia-dkms", "nvidia-utils"])
        }
        GpuDriverAction::ArchNvidia => install_arch_nvidia(exec, &["nvidia", "nvidia-utils"]),
    };

    if let Some(gpu_rec) = journal.gpu_driver.as_mut() {
        if let Ok(installed_packages) = &install_res {
            gpu_rec.installed_packages = installed_packages.clone();
        }
        let _ = record_new_modprobe_files(paths, &pre_filenames, &mut gpu_rec.modprobe_backups);
    }

    install_res.map(|_| ())
}

/// Uninstalls session-installed GPU driver packages (and any session-added RPM Fusion repo
/// packages), restores `/etc/modprobe.d/*` backups, deletes session-created modprobe files,
/// and triggers the distro's initramfs rebuild.
pub fn rollback_gpu_driver(
    paths: &HelperPaths,
    exec: &dyn CommandExecutor,
    session_id: &str,
    distro: DistroFamily,
    record: &GpuRollbackRecord,
    added_repo_packages: &[String],
) -> Result<(), HelperError> {
    validate_session_id(session_id)?;
    validate_gpu_driver_action(&record.driver_action, distro)?;
    for pkg in &record.installed_packages {
        validate_package_name(pkg, distro)?;
    }
    for pkg in added_repo_packages {
        validate_package_name(pkg, distro)?;
    }
    for file_rec in &record.modprobe_backups {
        validate_modprobe_file_record(paths, session_id, file_rec)?;
    }

    if !record.installed_packages.is_empty() {
        remove_native_packages(exec, distro, &record.installed_packages)?;
    }

    if !added_repo_packages.is_empty() {
        remove_native_packages(exec, distro, added_repo_packages)?;
    }

    for file_rec in &record.modprobe_backups {
        restore_or_remove_file_record(paths, session_id, file_rec)?;
    }

    if let Some(tool) = record.initramfs_tool {
        let cmd = initramfs_command(tool);
        exec.run_checked(&cmd)?;
    }

    Ok(())
}

fn backup_modprobe_dir(
    paths: &HelperPaths,
    session_id: &str,
) -> Result<(Vec<SystemFileRecord>, HashSet<String>), HelperError> {
    let mut records = Vec::new();
    let mut pre_names = HashSet::new();

    let Some(mut modprobe_dir) = open_modprobe_dir_if_exists(&paths.etc_root)? else {
        return Ok((records, pre_names));
    };

    ensure_managed_dir(&paths.var_backups_root, Path::new(session_id), 0o700)?;

    let mut names = collect_regular_modprobe_names(&mut modprobe_dir)?;
    names.sort();

    for name in names {
        let rel_under_etc = Path::new("modprobe.d").join(&name);
        pre_names.insert(name);
        if let Some(rec) = backup_existing_file(paths, session_id, &rel_under_etc)? {
            records.push(rec);
        }
    }

    Ok((records, pre_names))
}

fn record_new_modprobe_files(
    paths: &HelperPaths,
    pre_names: &HashSet<String>,
    records: &mut Vec<SystemFileRecord>,
) -> Result<(), HelperError> {
    let Some(mut modprobe_dir) = open_modprobe_dir_if_exists(&paths.etc_root)? else {
        return Ok(());
    };

    let mut names = collect_regular_modprobe_names(&mut modprobe_dir)?;
    names.sort();

    for name in names {
        if !pre_names.contains(&name) {
            let full_path = paths.etc_root.join("modprobe.d").join(&name);
            records.push(SystemFileRecord {
                target_path: full_path.to_string_lossy().into_owned(),
                backup_path: None,
                created_new: true,
                original_mode: None,
            });
        }
    }

    Ok(())
}

fn open_modprobe_dir_if_exists(etc_root: &Path) -> Result<Option<nix::dir::Dir>, HelperError> {
    let modprobe_path = etc_root.join("modprobe.d");
    match fs::symlink_metadata(&modprobe_path) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(HelperError::SymlinkRefused(modprobe_path));
            }
            if !m.is_dir() {
                return Ok(None);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(HelperError::Io(e)),
    }

    let root_dir = nix::dir::Dir::open(
        etc_root,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        if e == Errno::ELOOP {
            HelperError::SymlinkRefused(etc_root.to_path_buf())
        } else {
            HelperError::Io(std::io::Error::from_raw_os_error(e as i32))
        }
    })?;

    open_subdir_nofollow(&root_dir, "modprobe.d", etc_root).map(Some)
}

fn collect_regular_modprobe_names(dir: &mut nix::dir::Dir) -> Result<Vec<String>, HelperError> {
    let mut entry_cstrs = Vec::new();
    for entry_res in dir.iter() {
        let entry =
            entry_res.map_err(|e| HelperError::Io(std::io::Error::from_raw_os_error(e as i32)))?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        entry_cstrs.push(entry.file_name().to_owned());
    }

    let mut names = Vec::new();
    for name_cstr in entry_cstrs {
        let st = match fstatat(&*dir, name_cstr.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(s) => s,
            Err(Errno::ENOENT) => continue,
            Err(e) => return Err(HelperError::Io(std::io::Error::from_raw_os_error(e as i32))),
        };
        let ftype = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;
        if ftype == SFlag::S_IFREG {
            if let Some(name_str) = OsStr::from_bytes(name_cstr.to_bytes()).to_str() {
                names.push(name_str.to_string());
            }
        }
    }
    Ok(names)
}

fn install_ubuntu_drivers(exec: &dyn CommandExecutor) -> Result<Vec<String>, HelperError> {
    let pre: HashSet<String> = query_dpkg_nvidia_packages(exec).into_iter().collect();
    let mut cmd = CommandSpec::new("ubuntu-drivers", vec!["install".to_string()]);
    cmd.env
        .push(("DEBIAN_FRONTEND".to_string(), "noninteractive".to_string()));
    exec.run_checked(&cmd)?;

    let post = query_dpkg_nvidia_packages(exec);
    let diff: Vec<String> = post.into_iter().filter(|p| !pre.contains(p)).collect();
    Ok(diff)
}

fn query_dpkg_nvidia_packages(exec: &dyn CommandExecutor) -> Vec<String> {
    let Ok(out) = exec.run(&CommandSpec::new(
        "dpkg-query",
        vec![
            "-W".to_string(),
            "-f=${db:Status-Abbrev}\t${Package}\t${binary:Package}\n".to_string(),
            "nvidia*".to_string(),
            "libnvidia*".to_string(),
            "xserver-xorg-video-nvidia*".to_string(),
        ],
    )) else {
        return Vec::new();
    };
    // `dpkg-query -W` exits 1 if *any* glob pattern matches no packages while still printing matches
    // for the remaining patterns to stdout; only exit codes outside {0, 1} indicate a hard error.
    if (!out.success && out.status_code != Some(1)) || out.stdout.trim().is_empty() {
        return Vec::new();
    }
    let parsed = parse_dpkg_query_installed(&out.stdout);
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    for entry in parsed {
        let canonical = entry.canonical_pkg;
        if validate_package_name(&canonical, DistroFamily::DebianApt).is_ok()
            && seen.insert(canonical.clone())
        {
            result.push(canonical);
        }
    }
    result
}

fn install_fedora_nvidia(
    exec: &dyn CommandExecutor,
    journal: &mut SystemTransactionJournal,
) -> Result<Vec<String>, HelperError> {
    let free_installed = rpm_is_installed(exec, "rpmfusion-free-release");
    let nonfree_installed = rpm_is_installed(exec, "rpmfusion-nonfree-release");

    if !nonfree_installed {
        let fed_ver_out = exec.run_checked(&CommandSpec::new(
            "rpm",
            vec!["-E".to_string(), "%fedora".to_string()],
        ))?;
        let fed_ver = fed_ver_out.stdout.trim();
        if fed_ver.is_empty() || fed_ver.len() > 3 || !fed_ver.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HelperError::InvalidData(format!(
                "unexpected Fedora release version `{fed_ver}` from `rpm -E %fedora`"
            )));
        }

        let mut repo_urls = Vec::new();
        let mut newly_added_repos = Vec::new();
        if !free_installed {
            repo_urls.push(format!(
                "https://mirrors.rpmfusion.org/free/fedora/rpmfusion-free-release-{fed_ver}.noarch.rpm"
            ));
            newly_added_repos.push("rpmfusion-free-release".to_string());
        }
        repo_urls.push(format!(
            "https://mirrors.rpmfusion.org/nonfree/fedora/rpmfusion-nonfree-release-{fed_ver}.noarch.rpm"
        ));
        newly_added_repos.push("rpmfusion-nonfree-release".to_string());

        let mut args = vec!["install".to_string(), "-y".to_string()];
        args.extend(repo_urls);
        exec.run_checked(&CommandSpec::new("dnf", args))?;

        // Record immediately after repo installation so a later driver install failure still rolls back repos.
        journal.added_repo_packages.extend(newly_added_repos);
    }

    let candidates = ["akmod-nvidia", "xorg-x11-drv-nvidia-cuda"];
    let mut to_install = Vec::new();
    for pkg in candidates {
        if !rpm_is_installed(exec, pkg) {
            to_install.push(pkg.to_string());
        }
    }

    if !to_install.is_empty() {
        let mut args = vec!["install".to_string(), "-y".to_string(), "--".to_string()];
        args.extend(to_install.iter().cloned());
        exec.run_checked(&CommandSpec::new("dnf", args))?;
    }

    Ok(to_install)
}

fn rpm_is_installed(exec: &dyn CommandExecutor, pkg: &str) -> bool {
    exec.run(&CommandSpec::new(
        "rpm",
        vec!["-q".to_string(), "--".to_string(), pkg.to_string()],
    ))
    .is_ok_and(|o| o.success)
}

fn install_arch_nvidia(
    exec: &dyn CommandExecutor,
    candidates: &[&str],
) -> Result<Vec<String>, HelperError> {
    let installed: HashSet<String> = exec
        .run(&CommandSpec::new("pacman", vec!["-Qq".to_string()]))
        .map(|o| {
            if o.success {
                o.stdout
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect()
            } else {
                HashSet::new()
            }
        })
        .unwrap_or_default();

    let to_install: Vec<String> = candidates
        .iter()
        .filter(|&&pkg| !installed.contains(pkg))
        .map(|&pkg| pkg.to_string())
        .collect();

    if !to_install.is_empty() {
        let mut args = vec![
            "-S".to_string(),
            "--noconfirm".to_string(),
            "--needed".to_string(),
            "--".to_string(),
        ];
        args.extend(to_install.iter().cloned());
        exec.run_checked(&CommandSpec::new("pacman", args))?;
    }

    Ok(to_install)
}

fn select_initramfs_tool(
    distro: DistroFamily,
    exec: &dyn CommandExecutor,
) -> Option<InitramfsTool> {
    match distro {
        DistroFamily::DebianApt => {
            if exec.command_exists("update-initramfs") || !exec.command_exists("dracut") {
                Some(InitramfsTool::UpdateInitramfs)
            } else {
                Some(InitramfsTool::Dracut)
            }
        }
        DistroFamily::FedoraDnf => Some(InitramfsTool::Dracut),
        DistroFamily::ArchPacman => {
            if exec.command_exists("mkinitcpio") || !exec.command_exists("dracut") {
                Some(InitramfsTool::Mkinitcpio)
            } else {
                Some(InitramfsTool::Dracut)
            }
        }
        DistroFamily::Generic => None,
    }
}
