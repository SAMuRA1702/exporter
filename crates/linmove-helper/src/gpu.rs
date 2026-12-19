//! Privileged GPU driver installation (`ubuntu-drivers`, Fedora RPM Fusion `akmod-nvidia`,
//! Arch `nvidia-dkms`/`nvidia`), `/etc/modprobe.d/*` backup/restore, and `initramfs` rebuild.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use linmove_core::model::DistroFamily;
use linmove_core::privileged::{
    validate_gpu_driver_action, validate_package_name, validate_session_id, GpuDriverAction,
    GpuRollbackRecord, InitramfsTool, SystemFileRecord,
};

use crate::system_ops::{
    backup_existing_file, ensure_managed_dir, remove_native_packages,
    restore_or_remove_file_record, CommandExecutor, CommandSpec, HelperError, HelperPaths,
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
    validate_session_id(session_id)?;
    let action = validate_gpu_driver_action(action_raw, distro)?;

    let (mut modprobe_records, pre_filenames) = backup_modprobe_dir(paths, session_id)?;
    let mut added_repo_packages = Vec::new();

    let installed_packages = match action {
        GpuDriverAction::UbuntuDrivers => install_ubuntu_drivers(exec)?,
        GpuDriverAction::FedoraNvidiaAkmod => {
            let (gpu_pkgs, repo_pkgs) = install_fedora_nvidia(exec)?;
            added_repo_packages = repo_pkgs;
            gpu_pkgs
        }
        GpuDriverAction::ArchNvidiaDkms => {
            install_arch_nvidia(exec, &["nvidia-dkms", "nvidia-utils"])?
        }
        GpuDriverAction::ArchNvidia => install_arch_nvidia(exec, &["nvidia", "nvidia-utils"])?,
    };

    record_new_modprobe_files(paths, &pre_filenames, &mut modprobe_records)?;

    let initramfs_tool = select_initramfs_tool(distro, exec);

    Ok(GpuApplyResult {
        record: GpuRollbackRecord {
            driver_action: action.as_token().to_string(),
            installed_packages,
            modprobe_backups: modprobe_records,
            initramfs_tool,
        },
        added_repo_packages,
    })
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
    for pkg in &record.installed_packages {
        validate_package_name(pkg, distro)?;
    }
    for pkg in added_repo_packages {
        validate_package_name(pkg, distro)?;
    }

    if !record.installed_packages.is_empty() {
        remove_native_packages(exec, distro, &record.installed_packages)?;
    }

    if !added_repo_packages.is_empty() {
        remove_native_packages(exec, distro, added_repo_packages)?;
    }

    let modprobe_root = paths.etc_root.join("modprobe.d");
    for file_rec in &record.modprobe_backups {
        let target = Path::new(&file_rec.target_path);
        if !target.starts_with(&modprobe_root) {
            return Err(HelperError::PathOutOfScope(file_rec.target_path.clone()));
        }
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
    let modprobe_dir = paths.etc_root.join("modprobe.d");
    let mut records = Vec::new();
    let mut pre_names = HashSet::new();

    let meta = match fs::symlink_metadata(&modprobe_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((records, pre_names)),
        Err(e) => return Err(HelperError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(HelperError::SymlinkRefused(modprobe_dir));
    }
    if !meta.is_dir() {
        return Ok((records, pre_names));
    }

    ensure_managed_dir(&paths.var_backups_root, Path::new(session_id), 0o700)?;

    let mut file_paths = Vec::new();
    for entry in fs::read_dir(&modprobe_dir)? {
        let entry = entry?;
        file_paths.push(entry.path());
    }
    file_paths.sort();

    for path in file_paths {
        let cmeta = fs::symlink_metadata(&path)?;
        if cmeta.file_type().is_symlink() || !cmeta.file_type().is_file() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            pre_names.insert(name.to_string());
        }
        if let Some(rec) = backup_existing_file(paths, session_id, &path)? {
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
    let modprobe_dir = paths.etc_root.join("modprobe.d");
    let meta = match fs::symlink_metadata(&modprobe_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(HelperError::Io(e)),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Ok(());
    }

    let mut file_paths = Vec::new();
    for entry in fs::read_dir(&modprobe_dir)? {
        let entry = entry?;
        file_paths.push(entry.path());
    }
    file_paths.sort();

    for path in file_paths {
        let cmeta = fs::symlink_metadata(&path)?;
        if cmeta.file_type().is_symlink() || !cmeta.file_type().is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !pre_names.contains(name) {
            records.push(SystemFileRecord {
                target_path: path.to_string_lossy().into_owned(),
                backup_path: None,
                created_new: true,
                original_mode: None,
            });
        }
    }

    Ok(())
}

fn install_ubuntu_drivers(exec: &dyn CommandExecutor) -> Result<Vec<String>, HelperError> {
    let pre = query_dpkg_nvidia_packages(exec);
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
            "-f=${Package}\n".to_string(),
            "nvidia*".to_string(),
            "libnvidia*".to_string(),
            "xserver-xorg-video-nvidia*".to_string(),
        ],
    )) else {
        return Vec::new();
    };
    if !out.success {
        return Vec::new();
    }
    out.stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && validate_package_name(l, DistroFamily::DebianApt).is_ok())
        .map(str::to_string)
        .collect()
}

fn install_fedora_nvidia(
    exec: &dyn CommandExecutor,
) -> Result<(Vec<String>, Vec<String>), HelperError> {
    let mut added_repo_packages = Vec::new();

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
        if !free_installed {
            repo_urls.push(format!(
                "https://mirrors.rpmfusion.org/free/fedora/rpmfusion-free-release-{fed_ver}.noarch.rpm"
            ));
            added_repo_packages.push("rpmfusion-free-release".to_string());
        }
        repo_urls.push(format!(
            "https://mirrors.rpmfusion.org/nonfree/fedora/rpmfusion-nonfree-release-{fed_ver}.noarch.rpm"
        ));
        added_repo_packages.push("rpmfusion-nonfree-release".to_string());

        let mut args = vec!["install".to_string(), "-y".to_string()];
        args.extend(repo_urls);
        exec.run_checked(&CommandSpec::new("dnf", args))?;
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

    Ok((to_install, added_repo_packages))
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
