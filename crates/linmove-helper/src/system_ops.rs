//! Privileged system-layer apply and rollback engine (`packages`, `snaps`, `/etc/hosts`,
//! `CUPS`, `groups`, `sysctl`, `modules-load`, `NetworkManager`, and `GPU` drivers), plus
//! symlink-safe atomic file I/O and argv-only command execution.

use std::collections::HashSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use nix::errno::Errno;
use nix::fcntl::OFlag;
use thiserror::Error;

use linmove_core::model::{DistroFamily, SnapApp, SystemOpsPlan};
use linmove_core::privileged::{
    validate_group_name, validate_package_name, validate_session_id, validate_snap_name,
    validate_system_ops_plan, validate_target_username, AddedGroupRecord, SystemFileRecord,
    SystemTransactionJournal, ValidationError, SYSTEM_BACKUPS_DIR,
};

use crate::cups::{apply_cups_printers, rollback_cups_printers};
use crate::gpu::{apply_gpu_driver, rollback_gpu_driver};
use crate::hosts::apply_hosts;

const MAX_JOURNAL_BYTES: usize = 16 * 1024 * 1024;
static HELPER_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Configurable filesystem roots enabling full `tempdir` testing without root privileges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperPaths {
    pub etc_root: PathBuf,
    pub var_lib_root: PathBuf,
    pub var_backups_root: PathBuf,
}

impl HelperPaths {
    /// Production Linux system roots (`/etc`, `/var/lib/linmove`, `/var/backups/linmove`).
    pub fn system_defaults() -> Self {
        Self {
            etc_root: PathBuf::from("/etc"),
            var_lib_root: PathBuf::from("/var/lib/linmove"),
            var_backups_root: PathBuf::from(SYSTEM_BACKUPS_DIR),
        }
    }

    /// Returns `<var_lib_root>/transactions/<session_id>.json`.
    pub fn journal_path(&self, session_id: &str) -> PathBuf {
        self.var_lib_root
            .join("transactions")
            .join(format!("{session_id}.json"))
    }

    /// Returns `<var_backups_root>/<session_id>`.
    pub fn backup_session_dir(&self, session_id: &str) -> PathBuf {
        self.var_backups_root.join(session_id)
    }
}

/// Argv-only external command specification (never passed to a shell).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

impl CommandSpec {
    /// Builds a `CommandSpec` with empty custom environment overrides.
    pub fn new(program: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            args,
            env: Vec::new(),
        }
    }
}

/// Captured result of running a [`CommandSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status_code: Option<i32>,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Abstraction over external tool execution so tests can verify command lines without root.
pub trait CommandExecutor {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, HelperError>;
    fn command_exists(&self, program: &str) -> bool;

    /// Runs `spec` and returns `Err(HelperError::CommandFailed)` when exit status is non-zero.
    fn run_checked(&self, spec: &CommandSpec) -> Result<CommandOutput, HelperError> {
        let out = self.run(spec)?;
        if out.success {
            Ok(out)
        } else {
            Err(HelperError::CommandFailed {
                command: format!("{} {}", spec.program, spec.args.join(" ")),
                code: out.status_code,
                stderr: out.stderr.trim().to_string(),
            })
        }
    }
}

/// Real OS process executor using `std::process::Command::new` directly (zero shell invocation).
#[derive(Debug, Default, Clone, Copy)]
pub struct RealCommandExecutor;

impl RealCommandExecutor {
    fn resolve_program(program: &str) -> PathBuf {
        let candidate = Path::new(program);
        if candidate.is_absolute() {
            return candidate.to_path_buf();
        }
        let search_dirs: Vec<PathBuf> = [
            "/usr/local/sbin",
            "/usr/local/bin",
            "/usr/sbin",
            "/usr/bin",
            "/sbin",
            "/bin",
        ]
        .into_iter()
        .map(PathBuf::from)
        .chain(
            env::var_os("PATH")
                .map(|p| env::split_paths(&p).collect::<Vec<_>>())
                .unwrap_or_default(),
        )
        .collect();

        for dir in search_dirs {
            let full = dir.join(program);
            if let Ok(meta) = fs::metadata(&full) {
                if meta.is_file() && (meta.permissions().mode() & 0o111 != 0) {
                    return full;
                }
            }
        }
        PathBuf::from(program)
    }
}

impl CommandExecutor for RealCommandExecutor {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, HelperError> {
        let resolved = Self::resolve_program(&spec.program);
        let mut cmd = Command::new(&resolved);
        cmd.args(&spec.args).env("LC_ALL", "C").env("LANG", "C");
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        let output = cmd.output().map_err(|err| HelperError::CommandExec {
            command: spec.program.clone(),
            source: err,
        })?;
        Ok(CommandOutput {
            status_code: output.status.code(),
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn command_exists(&self, program: &str) -> bool {
        let resolved = Self::resolve_program(program);
        fs::metadata(&resolved).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
    }
}

/// Errors produced by `linmove-helper` validation, filesystem safety checks, or tool runs.
#[derive(Debug, Error)]
pub enum HelperError {
    #[error("validation failed: {0}")]
    Validation(#[from] ValidationError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("refusing to follow symlink at `{0}`")]
    SymlinkRefused(PathBuf),
    #[error("path `{0}` escapes managed root or contains traversal")]
    PathOutOfScope(String),
    #[error("invalid data: {0}")]
    InvalidData(String),
    #[error("unsupported operation: {0}")]
    UnsupportedOperation(String),
    #[error("failed to execute `{command}`: {source}")]
    CommandExec {
        command: String,
        #[source]
        source: io::Error,
    },
    #[error("command `{command}` failed with code {code:?}: {stderr}")]
    CommandFailed {
        command: String,
        code: Option<i32>,
        stderr: String,
    },
    #[error("journal session mismatch: expected `{expected}`, found `{actual}`")]
    JournalSessionMismatch { expected: String, actual: String },
}

/// Validates and applies `plan` across the system layer, persisting the rollback journal at
/// `<var_lib_root>/transactions/<session_id>.json` (even on partial mid-apply failure).
pub fn apply_system_ops(
    paths: &HelperPaths,
    exec: &dyn CommandExecutor,
    plan: &SystemOpsPlan,
) -> Result<SystemTransactionJournal, HelperError> {
    validate_system_ops_plan(plan)?;

    let created_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut journal =
        SystemTransactionJournal::new(plan.session_id.clone(), created_at, plan.distro_family);

    let res = apply_steps_inner(paths, exec, plan, &mut journal);

    // Persist whatever was already applied so rollback can revert partial runs too.
    if let Err(save_err) = write_system_journal(paths, &journal) {
        if res.is_ok() {
            return Err(save_err);
        }
    }

    res?;
    Ok(journal)
}

fn apply_steps_inner(
    paths: &HelperPaths,
    exec: &dyn CommandExecutor,
    plan: &SystemOpsPlan,
    journal: &mut SystemTransactionJournal,
) -> Result<(), HelperError> {
    if !plan.install_packages.is_empty() {
        let installed = install_native_packages(exec, plan.distro_family, &plan.install_packages)?;
        journal.installed_packages = installed;
    }

    if !plan.install_snaps.is_empty() {
        let snaps = install_snap_packages(exec, &plan.install_snaps)?;
        journal.installed_snaps = snaps;
    }

    if !plan.hosts_entries.is_empty() {
        if let Some(rec) = apply_hosts(paths, &plan.session_id, &plan.hosts_entries, None)? {
            journal.file_records.push(rec);
        }
    }

    if !plan.cups_printers.is_empty() {
        let cups_res = apply_cups_printers(exec, &plan.cups_printers)?;
        journal.created_printers = cups_res.created_printers;
        journal.previous_default_printer = cups_res.previous_default_printer;
    }

    if !plan.add_groups.is_empty() {
        let added = apply_user_groups(exec, &plan.target_username, &plan.add_groups)?;
        journal.added_groups = added;
    }

    if plan.enable_ntsync {
        let rel = Path::new("modules-load.d/99-linmove-ntsync.conf");
        let content = format!("# Managed by LinMove ({})\nntsync\n", plan.session_id);
        let rec = write_managed_etc_file(paths, &plan.session_id, rel, content.as_bytes(), 0o644)?;
        journal.file_records.push(rec);
        if exec.command_exists("modprobe") {
            let _ = exec.run(&CommandSpec::new(
                "modprobe",
                vec!["--".to_string(), "ntsync".to_string()],
            ));
        }
    }

    if plan.set_vm_max_map_count {
        let rel = Path::new("sysctl.d/99-linmove-gaming.conf");
        let content = format!(
            "# Managed by LinMove ({})\nvm.max_map_count = 1048576\n",
            plan.session_id
        );
        let rec = write_managed_etc_file(paths, &plan.session_id, rel, content.as_bytes(), 0o644)?;
        let sysctl_file_str = rec.target_path.clone();
        journal.file_records.push(rec);
        if exec.command_exists("sysctl") {
            exec.run_checked(&CommandSpec::new(
                "sysctl",
                vec!["-p".to_string(), sysctl_file_str],
            ))?;
        }
    }

    let mut nm_changed = false;
    if plan.wifi_powersave_disable {
        let rel = Path::new("NetworkManager/conf.d/99-linmove-wifi-powersave.conf");
        let content = format!(
            "# Managed by LinMove ({})\n[connection]\nwifi.powersave = 2\n",
            plan.session_id
        );
        let rec = write_managed_etc_file(paths, &plan.session_id, rel, content.as_bytes(), 0o644)?;
        journal.file_records.push(rec);
        nm_changed = true;
    }

    if !plan.dns_servers.is_empty() {
        let mut dedup = Vec::new();
        for srv in &plan.dns_servers {
            if !dedup.contains(srv) {
                dedup.push(srv.clone());
            }
        }
        let rel = Path::new("NetworkManager/conf.d/99-linmove-dns.conf");
        let content = format!(
            "# Managed by LinMove ({})\n[global-dns-domain-*]\nservers={}\n",
            plan.session_id,
            dedup.join(",")
        );
        let rec = write_managed_etc_file(paths, &plan.session_id, rel, content.as_bytes(), 0o644)?;
        journal.file_records.push(rec);
        nm_changed = true;
    }

    if nm_changed && exec.command_exists("nmcli") {
        let _ = exec.run(&CommandSpec::new(
            "nmcli",
            vec!["general".to_string(), "reload".to_string()],
        ));
    }

    if let Some(action) = &plan.install_gpu_driver {
        let gpu_res = apply_gpu_driver(paths, exec, &plan.session_id, plan.distro_family, action)?;
        journal
            .added_repo_packages
            .extend(gpu_res.added_repo_packages);
        journal.gpu_driver = Some(gpu_res.record);
    }

    Ok(())
}

/// Loads `/var/lib/linmove/transactions/<session_id>.json`, validates all recorded tokens/paths,
/// and reverts all system changes made by that session (including GPU driver & `initramfs` rebuild).
pub fn rollback_system_ops(
    paths: &HelperPaths,
    exec: &dyn CommandExecutor,
    session_id: &str,
) -> Result<SystemTransactionJournal, HelperError> {
    validate_session_id(session_id)?;
    let mut journal = read_system_journal(paths, session_id)?;
    if journal.session_id != session_id {
        return Err(HelperError::JournalSessionMismatch {
            expected: session_id.to_string(),
            actual: journal.session_id,
        });
    }
    if journal.rolled_back {
        return Ok(journal);
    }

    validate_journal_for_rollback(paths, session_id, &journal)?;

    // 1. Roll back GPU driver, `/etc/modprobe.d/*`, and rebuild `initramfs`
    if let Some(gpu_rec) = &journal.gpu_driver {
        rollback_gpu_driver(
            paths,
            exec,
            session_id,
            journal.distro_family,
            gpu_rec,
            &journal.added_repo_packages,
        )?;
    } else if !journal.added_repo_packages.is_empty() {
        remove_native_packages(exec, journal.distro_family, &journal.added_repo_packages)?;
    }

    // 2. Remove session-added groups
    for group_rec in journal.added_groups.iter().rev() {
        let should_remove = if exec.command_exists("id") {
            exec.run(&CommandSpec::new(
                "id",
                vec![
                    "-nG".to_string(),
                    "--".to_string(),
                    group_rec.username.clone(),
                ],
            ))
            .map(|o| !o.success || o.stdout.split_whitespace().any(|g| g == group_rec.group))
            .unwrap_or(true)
        } else {
            true
        };
        if should_remove {
            exec.run_checked(&CommandSpec::new(
                "gpasswd",
                vec![
                    "-d".to_string(),
                    group_rec.username.clone(),
                    group_rec.group.clone(),
                ],
            ))?;
        }
    }

    // 3. Remove session-created CUPS printers and restore previous default printer
    if !journal.created_printers.is_empty() || journal.previous_default_printer.is_some() {
        rollback_cups_printers(
            exec,
            &journal.created_printers,
            journal.previous_default_printer.as_deref(),
        )?;
    }

    // 4. Remove session-installed snaps
    for snap_name in journal.installed_snaps.iter().rev() {
        exec.run_checked(&CommandSpec::new(
            "snap",
            vec!["remove".to_string(), snap_name.clone()],
        ))?;
    }

    // 5. Uninstall session-installed native packages
    if !journal.installed_packages.is_empty() {
        remove_native_packages(exec, journal.distro_family, &journal.installed_packages)?;
    }

    // 6. Restore backed-up `/etc/*` files and remove session-created files/repos/keyrings
    let mut touched_sysctl = false;
    let mut touched_nm = false;
    for rec in journal
        .added_repos_and_keyrings
        .iter()
        .chain(journal.file_records.iter())
        .rev()
    {
        if rec.target_path.contains("sysctl.d/") {
            touched_sysctl = true;
        }
        if rec.target_path.contains("NetworkManager/") {
            touched_nm = true;
        }
        restore_or_remove_file_record(paths, session_id, rec)?;
    }

    if touched_sysctl && exec.command_exists("sysctl") {
        let _ = exec.run(&CommandSpec::new("sysctl", vec!["--system".to_string()]));
    }
    if touched_nm && exec.command_exists("nmcli") {
        let _ = exec.run(&CommandSpec::new(
            "nmcli",
            vec!["general".to_string(), "reload".to_string()],
        ));
    }

    journal.rolled_back = true;
    write_system_journal(paths, &journal)?;
    Ok(journal)
}

fn validate_journal_for_rollback(
    paths: &HelperPaths,
    session_id: &str,
    journal: &SystemTransactionJournal,
) -> Result<(), HelperError> {
    for pkg in &journal.installed_packages {
        validate_package_name(pkg, journal.distro_family)?;
    }
    for pkg in &journal.added_repo_packages {
        validate_package_name(pkg, journal.distro_family)?;
    }
    for snap in &journal.installed_snaps {
        validate_snap_name(snap)?;
    }
    for g in &journal.added_groups {
        validate_target_username(&g.username)?;
        validate_group_name(&g.group)?;
    }
    for rec in journal
        .file_records
        .iter()
        .chain(journal.added_repos_and_keyrings.iter())
    {
        validate_file_record_paths(paths, session_id, rec)?;
    }
    if let Some(gpu) = &journal.gpu_driver {
        for pkg in &gpu.installed_packages {
            validate_package_name(pkg, journal.distro_family)?;
        }
        for rec in &gpu.modprobe_backups {
            validate_file_record_paths(paths, session_id, rec)?;
        }
    }
    Ok(())
}

/// Persists `journal` atomically at `<var_lib_root>/transactions/<session_id>.json`.
pub fn write_system_journal(
    paths: &HelperPaths,
    journal: &SystemTransactionJournal,
) -> Result<PathBuf, HelperError> {
    validate_session_id(&journal.session_id)?;
    let tx_dir = ensure_managed_dir(&paths.var_lib_root, Path::new("transactions"), 0o755)?;
    let journal_path = tx_dir.join(format!("{}.json", journal.session_id));
    let json = serde_json::to_vec_pretty(journal)?;
    safe_atomic_write_file(&journal_path, &json, 0o644)?;
    Ok(journal_path)
}

/// Safely reads `<var_lib_root>/transactions/<session_id>.json` without following symlinks.
pub fn read_system_journal(
    paths: &HelperPaths,
    session_id: &str,
) -> Result<SystemTransactionJournal, HelperError> {
    validate_session_id(session_id)?;
    let journal_path = paths.journal_path(session_id);
    let (bytes, _) = safe_read_regular_file(&journal_path, MAX_JOURNAL_BYTES)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn install_native_packages(
    exec: &dyn CommandExecutor,
    distro: DistroFamily,
    packages: &[String],
) -> Result<Vec<String>, HelperError> {
    match distro {
        DistroFamily::DebianApt => {
            let pre = query_installed_apt(exec);
            let to_install: Vec<String> = packages
                .iter()
                .filter(|p| !pre.contains(*p))
                .cloned()
                .collect();
            if !to_install.is_empty() {
                let mut args = vec!["install".to_string(), "-y".to_string(), "--".to_string()];
                args.extend(to_install.iter().cloned());
                let mut cmd = CommandSpec::new("apt-get", args);
                cmd.env
                    .push(("DEBIAN_FRONTEND".to_string(), "noninteractive".to_string()));
                exec.run_checked(&cmd)?;
            }
            Ok(to_install)
        }
        DistroFamily::FedoraDnf => {
            let pre = query_installed_rpm(exec);
            let to_install: Vec<String> = packages
                .iter()
                .filter(|p| p.starts_with('@') || !pre.contains(*p))
                .cloned()
                .collect();
            if !to_install.is_empty() {
                let mut args = vec!["install".to_string(), "-y".to_string(), "--".to_string()];
                args.extend(to_install.iter().cloned());
                exec.run_checked(&CommandSpec::new("dnf", args))?;
            }
            Ok(to_install)
        }
        DistroFamily::ArchPacman => {
            let pre = query_installed_pacman(exec);
            let to_install: Vec<String> = packages
                .iter()
                .filter(|p| !pre.contains(*p))
                .cloned()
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
        DistroFamily::Generic => Err(HelperError::UnsupportedOperation(
            "cannot install native packages on Generic distro family".to_string(),
        )),
    }
}

pub(crate) fn remove_native_packages(
    exec: &dyn CommandExecutor,
    distro: DistroFamily,
    packages: &[String],
) -> Result<(), HelperError> {
    if packages.is_empty() {
        return Ok(());
    }
    let filtered: Vec<String> = match distro {
        DistroFamily::DebianApt if exec.command_exists("dpkg-query") => {
            let installed = query_installed_apt(exec);
            packages
                .iter()
                .filter(|p| installed.contains(*p))
                .cloned()
                .collect()
        }
        DistroFamily::FedoraDnf if exec.command_exists("rpm") => {
            let installed = query_installed_rpm(exec);
            packages
                .iter()
                .filter(|p| p.starts_with('@') || installed.contains(*p))
                .cloned()
                .collect()
        }
        DistroFamily::ArchPacman if exec.command_exists("pacman") => {
            let installed = query_installed_pacman(exec);
            packages
                .iter()
                .filter(|p| installed.contains(*p))
                .cloned()
                .collect()
        }
        _ => packages.to_vec(),
    };
    if filtered.is_empty() {
        return Ok(());
    }

    match distro {
        DistroFamily::DebianApt => {
            let mut args = vec!["remove".to_string(), "-y".to_string(), "--".to_string()];
            args.extend(filtered);
            let mut cmd = CommandSpec::new("apt-get", args);
            cmd.env
                .push(("DEBIAN_FRONTEND".to_string(), "noninteractive".to_string()));
            exec.run_checked(&cmd)?;
        }
        DistroFamily::FedoraDnf => {
            let mut args = vec!["remove".to_string(), "-y".to_string(), "--".to_string()];
            args.extend(filtered);
            exec.run_checked(&CommandSpec::new("dnf", args))?;
        }
        DistroFamily::ArchPacman => {
            let mut args = vec![
                "-R".to_string(),
                "--noconfirm".to_string(),
                "--".to_string(),
            ];
            args.extend(filtered);
            exec.run_checked(&CommandSpec::new("pacman", args))?;
        }
        DistroFamily::Generic => {
            return Err(HelperError::UnsupportedOperation(
                "cannot remove native packages on Generic distro family".to_string(),
            ));
        }
    }
    Ok(())
}

fn query_installed_apt(exec: &dyn CommandExecutor) -> HashSet<String> {
    exec.run(&CommandSpec::new(
        "dpkg-query",
        vec!["-W".to_string(), "-f=${Package}\n".to_string()],
    ))
    .map(|o| parse_nonempty_lines(&o))
    .unwrap_or_default()
}

fn query_installed_rpm(exec: &dyn CommandExecutor) -> HashSet<String> {
    exec.run(&CommandSpec::new(
        "rpm",
        vec![
            "-qa".to_string(),
            "--qf".to_string(),
            "%{NAME}\n".to_string(),
        ],
    ))
    .map(|o| parse_nonempty_lines(&o))
    .unwrap_or_default()
}

fn query_installed_pacman(exec: &dyn CommandExecutor) -> HashSet<String> {
    exec.run(&CommandSpec::new("pacman", vec!["-Qq".to_string()]))
        .map(|o| parse_nonempty_lines(&o))
        .unwrap_or_default()
}

fn parse_nonempty_lines(out: &CommandOutput) -> HashSet<String> {
    if !out.success {
        return HashSet::new();
    }
    out.stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

fn install_snap_packages(
    exec: &dyn CommandExecutor,
    snaps: &[SnapApp],
) -> Result<Vec<String>, HelperError> {
    let installed: HashSet<String> = exec
        .run(&CommandSpec::new("snap", vec!["list".to_string()]))
        .map(|o| {
            if !o.success {
                return HashSet::new();
            }
            o.stdout
                .lines()
                .filter_map(|l| l.split_whitespace().next())
                .filter(|name| *name != "Name")
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let mut newly_installed = Vec::new();
    for snap in snaps {
        if installed.contains(&snap.name) {
            continue;
        }
        let mut args = vec!["install".to_string(), snap.name.clone()];
        if snap.classic {
            args.push("--classic".to_string());
        }
        exec.run_checked(&CommandSpec::new("snap", args))?;
        newly_installed.push(snap.name.clone());
    }
    Ok(newly_installed)
}

fn apply_user_groups(
    exec: &dyn CommandExecutor,
    username: &str,
    groups: &[String],
) -> Result<Vec<AddedGroupRecord>, HelperError> {
    let current_groups: HashSet<String> = exec
        .run(&CommandSpec::new(
            "id",
            vec!["-nG".to_string(), "--".to_string(), username.to_string()],
        ))
        .map(|o| {
            if o.success {
                o.stdout.split_whitespace().map(str::to_string).collect()
            } else {
                HashSet::new()
            }
        })
        .unwrap_or_default();

    let mut added = Vec::new();
    let mut seen = HashSet::new();
    for group in groups {
        if !seen.insert(group.as_str()) || current_groups.contains(group) {
            continue;
        }
        exec.run_checked(&CommandSpec::new(
            "usermod",
            vec![
                "-aG".to_string(),
                group.clone(),
                "--".to_string(),
                username.to_string(),
            ],
        ))?;
        added.push(AddedGroupRecord {
            username: username.to_string(),
            group: group.clone(),
        });
    }
    Ok(added)
}

fn write_managed_etc_file(
    paths: &HelperPaths,
    session_id: &str,
    rel_under_etc: &Path,
    content: &[u8],
    mode: u32,
) -> Result<SystemFileRecord, HelperError> {
    if let Some(parent_rel) = rel_under_etc.parent() {
        if !parent_rel.as_os_str().is_empty() {
            ensure_managed_dir(&paths.etc_root, parent_rel, 0o755)?;
        }
    }
    let target_path = paths.etc_root.join(rel_under_etc);
    let record = backup_or_mark_new(paths, session_id, &target_path)?;
    safe_atomic_write_file(&target_path, content, mode)?;
    Ok(record)
}

/// Ensures `root/rel_subpath` exists without traversing or creating symlinks inside `root`.
pub(crate) fn ensure_managed_dir(
    root: &Path,
    rel_subpath: &Path,
    mode: u32,
) -> Result<PathBuf, HelperError> {
    match fs::symlink_metadata(root) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(HelperError::SymlinkRefused(root.to_path_buf()));
            }
            if !m.is_dir() {
                return Err(HelperError::InvalidData(format!(
                    "`{}` exists and is not a directory",
                    root.display()
                )));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(root)?;
            fs::set_permissions(root, fs::Permissions::from_mode(mode))?;
        }
        Err(e) => return Err(HelperError::Io(e)),
    }

    let mut cur = root.to_path_buf();
    for comp in rel_subpath.components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(part) => {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(m) => {
                        if m.file_type().is_symlink() {
                            return Err(HelperError::SymlinkRefused(cur));
                        }
                        if !m.is_dir() {
                            return Err(HelperError::InvalidData(format!(
                                "`{}` exists and is not a directory",
                                cur.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        fs::create_dir(&cur)?;
                        fs::set_permissions(&cur, fs::Permissions::from_mode(mode))?;
                    }
                    Err(e) => return Err(HelperError::Io(e)),
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(HelperError::PathOutOfScope(
                    rel_subpath.to_string_lossy().into_owned(),
                ));
            }
        }
    }

    Ok(cur)
}

/// Safely reads an existing regular file with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
pub(crate) fn safe_read_regular_file(
    path: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, u32), HelperError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OFlag::O_NOFOLLOW.bits() | OFlag::O_NONBLOCK.bits() | OFlag::O_CLOEXEC.bits())
        .open(path)
        .map_err(|err| {
            if err.raw_os_error() == Some(Errno::ELOOP as i32) {
                HelperError::SymlinkRefused(path.to_path_buf())
            } else {
                HelperError::Io(err)
            }
        })?;

    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(HelperError::InvalidData(format!(
            "`{}` is not a regular file",
            path.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(HelperError::InvalidData(format!(
            "`{}` exceeds max allowed size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok((buf, mode))
}

/// Variant of [`safe_read_regular_file`] returning `Ok(None)` when `path` does not exist.
pub(crate) fn safe_read_regular_file_optional(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<(Vec<u8>, u32)>, HelperError> {
    match safe_read_regular_file(path, max_bytes) {
        Ok(res) => Ok(Some(res)),
        Err(HelperError::Io(err)) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Atomically writes `bytes` to `target_path` with `mode`, refusing symlinks and non-regular files.
pub(crate) fn safe_atomic_write_file(
    target_path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), HelperError> {
    match fs::symlink_metadata(target_path) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(HelperError::SymlinkRefused(target_path.to_path_buf()));
            }
            if !m.file_type().is_file() {
                return Err(HelperError::InvalidData(format!(
                    "`{}` exists and is not a regular file",
                    target_path.display()
                )));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(HelperError::Io(e)),
    }

    let parent = target_path.parent().ok_or_else(|| {
        HelperError::InvalidData(format!("`{}` has no parent dir", target_path.display()))
    })?;
    let base = target_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let seq = HELPER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{base}.linmove-tmp-{}-{seq}", std::process::id()));

    let clean_mode = mode & 0o777;
    let mut tmp = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(clean_mode)
        .open(&tmp_path)?;

    let write_res = (|| -> Result<(), io::Error> {
        tmp.write_all(bytes)?;
        tmp.set_permissions(fs::Permissions::from_mode(clean_mode))?;
        tmp.sync_all()?;
        Ok(())
    })();
    drop(tmp);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(HelperError::Io(err));
    }

    if let Err(err) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(HelperError::Io(err));
    }

    Ok(())
}

/// Backs up `target_path` (under `paths.etc_root`) into `<var_backups_root>/<session_id>/etc/...`.
pub(crate) fn backup_existing_file(
    paths: &HelperPaths,
    session_id: &str,
    target_path: &Path,
) -> Result<Option<SystemFileRecord>, HelperError> {
    let Some((bytes, original_mode)) =
        safe_read_regular_file_optional(target_path, 16 * 1024 * 1024)?
    else {
        return Ok(None);
    };

    let rel_under_etc = target_path
        .strip_prefix(&paths.etc_root)
        .map_err(|_| HelperError::PathOutOfScope(target_path.to_string_lossy().into_owned()))?;
    let rel_backup = Path::new(session_id).join("etc").join(rel_under_etc);
    if let Some(parent_rel) = rel_backup.parent() {
        ensure_managed_dir(&paths.var_backups_root, parent_rel, 0o700)?;
    }

    let backup_path = paths.var_backups_root.join(&rel_backup);
    safe_atomic_write_file(&backup_path, &bytes, 0o600)?;

    Ok(Some(SystemFileRecord {
        target_path: target_path.to_string_lossy().into_owned(),
        backup_path: Some(backup_path.to_string_lossy().into_owned()),
        created_new: false,
        original_mode: Some(original_mode),
    }))
}

/// Backs up `target_path` if it exists, or returns a `created_new: true` [`SystemFileRecord`].
pub(crate) fn backup_or_mark_new(
    paths: &HelperPaths,
    session_id: &str,
    target_path: &Path,
) -> Result<SystemFileRecord, HelperError> {
    if let Some(rec) = backup_existing_file(paths, session_id, target_path)? {
        Ok(rec)
    } else {
        Ok(SystemFileRecord {
            target_path: target_path.to_string_lossy().into_owned(),
            backup_path: None,
            created_new: true,
            original_mode: None,
        })
    }
}

/// Restores a backed-up system file or removes a newly created system file after validating scope.
pub(crate) fn restore_or_remove_file_record(
    paths: &HelperPaths,
    session_id: &str,
    record: &SystemFileRecord,
) -> Result<(), HelperError> {
    validate_file_record_paths(paths, session_id, record)?;
    let target = Path::new(&record.target_path);

    if record.created_new {
        match fs::symlink_metadata(target) {
            Ok(m) => {
                if m.file_type().is_symlink() {
                    return Err(HelperError::SymlinkRefused(target.to_path_buf()));
                }
                if m.file_type().is_file() {
                    fs::remove_file(target)?;
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(HelperError::Io(e)),
        }
        return Ok(());
    }

    if let Some(backup_str) = &record.backup_path {
        let backup = Path::new(backup_str);
        let (bytes, _) = safe_read_regular_file(backup, 16 * 1024 * 1024)?;
        let mode = record.original_mode.unwrap_or(0o644);
        safe_atomic_write_file(target, &bytes, mode)?;
    }

    Ok(())
}

fn validate_file_record_paths(
    paths: &HelperPaths,
    session_id: &str,
    record: &SystemFileRecord,
) -> Result<(), HelperError> {
    validate_scoped_path(&paths.etc_root, Path::new(&record.target_path))?;
    if let Some(backup_str) = &record.backup_path {
        let session_backup_root = paths.backup_session_dir(session_id);
        validate_scoped_path(&session_backup_root, Path::new(backup_str))?;
    }
    Ok(())
}

fn validate_scoped_path(root: &Path, candidate: &Path) -> Result<(), HelperError> {
    if candidate.as_os_str().to_string_lossy().contains('\0')
        || candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || !candidate.starts_with(root)
    {
        return Err(HelperError::PathOutOfScope(
            candidate.to_string_lossy().into_owned(),
        ));
    }
    Ok(())
}
