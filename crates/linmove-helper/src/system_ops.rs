//! Privileged system-layer apply and rollback engine (`packages`, `snaps`, `/etc/hosts`,
//! `CUPS`, `groups`, `sysctl`, `modules-load`, `NetworkManager`, and `GPU` drivers), plus
//! FD-confined symlink-safe atomic file I/O and argv-only command execution.

use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{openat, renameat, AtFlags, OFlag};
use nix::sys::stat::{fchmod, fstatat, mkdirat, Mode, SFlag};
use nix::unistd::{unlinkat, UnlinkatFlags};
use thiserror::Error;

use linmove_core::model::{DistroFamily, SnapApp, SystemOpsPlan};
use linmove_core::privileged::{
    validate_gpu_driver_action, validate_group_name, validate_package_name, validate_printer_name,
    validate_session_id, validate_snap_name, validate_system_ops_plan, validate_target_username,
    AddedGroupRecord, SystemFileRecord, SystemTransactionJournal, ValidationError,
    SYSTEM_BACKUPS_DIR,
};

use crate::cups::{apply_cups_printers, rollback_cups_printers};
use crate::gpu::{apply_gpu_driver_recorded, rollback_gpu_driver};
use crate::hosts::apply_hosts;

const MAX_JOURNAL_BYTES: usize = 16 * 1024 * 1024;
const SAFE_ROOT_DIRS: &[&str] = &["/usr/sbin", "/usr/bin", "/sbin", "/bin"];
const SAFE_ROOT_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const ALLOWLISTED_ETC_FILES: &[&str] = &[
    "hosts",
    "sysctl.d/99-linmove-gaming.conf",
    "modules-load.d/99-linmove-ntsync.conf",
    "NetworkManager/conf.d/99-linmove-wifi-powersave.conf",
    "NetworkManager/conf.d/99-linmove-dns.conf",
];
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

/// Real OS process executor using `std::process::Command::new` with `env_clear()` and a fixed
/// allowlisted root environment (`PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LC_ALL=C`, `LANG=C`,
/// `DEBIAN_FRONTEND=noninteractive`).
#[derive(Debug, Default, Clone, Copy)]
pub struct RealCommandExecutor;

impl RealCommandExecutor {
    fn resolve_program(program: &str) -> Option<PathBuf> {
        let candidate = Path::new(program);
        if candidate.is_absolute() {
            return is_executable_file(candidate).then(|| candidate.to_path_buf());
        }
        if program.contains('/') {
            return None;
        }
        for dir in SAFE_ROOT_DIRS {
            let full = Path::new(dir).join(program);
            if is_executable_file(&full) {
                return Some(full);
            }
        }
        None
    }
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
}

impl CommandExecutor for RealCommandExecutor {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, HelperError> {
        let resolved =
            Self::resolve_program(&spec.program).ok_or_else(|| HelperError::CommandExec {
                command: spec.program.clone(),
                source: io::Error::new(
                    ErrorKind::NotFound,
                    format!("executable `{}` not found in fixed root PATH", spec.program),
                ),
            })?;
        let mut cmd = Command::new(&resolved);
        cmd.args(&spec.args);
        cmd.env_clear();
        cmd.env("PATH", SAFE_ROOT_PATH)
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env("DEBIAN_FRONTEND", "noninteractive");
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
        Self::resolve_program(program).is_some()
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
    #[error("path `{0}` escapes managed root or is not in allowlist")]
    PathOutOfScope(String),
    #[error("invalid data: {0}")]
    InvalidData(String),
    #[error("session `{0}` already exists; refusing to overwrite existing backups or journal")]
    SessionAlreadyExists(String),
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

/// Parsed entry from `dpkg-query -W -f=${db:Status-Abbrev}\t${Package}\t${binary:Package}\n`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DpkgInstalledEntry {
    pub(crate) match_tokens: Vec<String>,
    pub(crate) canonical_pkg: String,
}

/// Validates and applies `plan` across the system layer, refusing duplicate `session_id` runs
/// and persisting the rollback journal at `<var_lib_root>/transactions/<session_id>.json`
/// (including on partial mid-apply failure).
pub fn apply_system_ops(
    paths: &HelperPaths,
    exec: &dyn CommandExecutor,
    plan: &SystemOpsPlan,
) -> Result<SystemTransactionJournal, HelperError> {
    validate_system_ops_plan(plan)?;
    ensure_session_does_not_exist(paths, &plan.session_id)?;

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

fn ensure_session_does_not_exist(paths: &HelperPaths, session_id: &str) -> Result<(), HelperError> {
    for candidate in [
        paths.journal_path(session_id),
        paths.backup_session_dir(session_id),
    ] {
        match fs::symlink_metadata(&candidate) {
            Ok(_) => return Err(HelperError::SessionAlreadyExists(session_id.to_string())),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(HelperError::Io(e)),
        }
    }
    Ok(())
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
        apply_gpu_driver_recorded(paths, exec, plan.distro_family, action, journal)?;
    }

    Ok(())
}

/// Loads `/var/lib/linmove/transactions/<session_id>.json`, validates ALL recorded tokens,
/// printers, and allowlisted paths BEFORE any mutation, and reverts all system changes made by
/// that session (including GPU driver & `initramfs` rebuild).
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
    for printer in &journal.created_printers {
        validate_printer_name(printer)?;
    }
    if let Some(prev) = &journal.previous_default_printer {
        validate_printer_name(prev)?;
    }
    for rec in &journal.file_records {
        validate_managed_etc_file_record(paths, session_id, rec)?;
    }
    for rec in &journal.added_repos_and_keyrings {
        validate_repo_file_record(paths, session_id, rec)?;
    }
    if let Some(gpu) = &journal.gpu_driver {
        validate_gpu_driver_action(&gpu.driver_action, journal.distro_family)?;
        for pkg in &gpu.installed_packages {
            validate_package_name(pkg, journal.distro_family)?;
        }
        for rec in &gpu.modprobe_backups {
            validate_modprobe_file_record(paths, session_id, rec)?;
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
    let rel = Path::new("transactions").join(format!("{}.json", journal.session_id));
    let json = serde_json::to_vec_pretty(journal)?;
    safe_atomic_write_under_root(&paths.var_lib_root, &rel, &json, 0o644)?;
    Ok(tx_dir.join(format!("{}.json", journal.session_id)))
}

/// Safely reads `<var_lib_root>/transactions/<session_id>.json` without following symlinks.
pub fn read_system_journal(
    paths: &HelperPaths,
    session_id: &str,
) -> Result<SystemTransactionJournal, HelperError> {
    validate_session_id(session_id)?;
    let rel = Path::new("transactions").join(format!("{session_id}.json"));
    let (bytes, _) = safe_read_under_root(&paths.var_lib_root, &rel, MAX_JOURNAL_BYTES)?;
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
    let Ok(out) = exec.run(&CommandSpec::new(
        "dpkg-query",
        vec![
            "-W".to_string(),
            "-f=${db:Status-Abbrev}\t${Package}\t${binary:Package}\n".to_string(),
        ],
    )) else {
        return HashSet::new();
    };
    if !out.success {
        return HashSet::new();
    }
    let mut set = HashSet::new();
    for entry in parse_dpkg_query_installed(&out.stdout) {
        for tok in entry.match_tokens {
            set.insert(tok);
        }
    }
    set
}

pub(crate) fn parse_dpkg_query_installed(stdout: &str) -> Vec<DpkgInstalledEntry> {
    let mut entries = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').map(str::trim).collect();
        if cols.len() < 2 {
            continue;
        }
        let status = cols[0];
        let status_ok = matches!(
            status,
            "ii" | "hi" | "install ok installed" | "hold ok installed"
        );
        if !status_ok {
            continue;
        }
        let bare_pkg = cols[1];
        if bare_pkg.is_empty() {
            continue;
        }
        let bin_pkg = cols
            .get(2)
            .copied()
            .filter(|s| !s.is_empty())
            .unwrap_or(bare_pkg);

        let is_native_arch = match bin_pkg.split_once(':') {
            None => true,
            Some((_, arch)) => matches!(arch, "amd64" | "arm64" | "all" | "native"),
        };

        let mut match_tokens = vec![bin_pkg.to_string()];
        let canonical_pkg = if is_native_arch {
            if bare_pkg != bin_pkg {
                match_tokens.push(bare_pkg.to_string());
            }
            bare_pkg.to_string()
        } else {
            bin_pkg.to_string()
        };

        entries.push(DpkgInstalledEntry {
            match_tokens,
            canonical_pkg,
        });
    }
    entries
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
    let record = backup_or_mark_new(paths, session_id, rel_under_etc)?;
    safe_atomic_write_under_root(&paths.etc_root, rel_under_etc, content, mode)?;
    Ok(record)
}

/// Ensures `root/rel_subpath` exists without traversing or creating symlinks at any component.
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

    let _ = traverse_dir_fd(root, rel_subpath, true, mode)?;
    Ok(root.join(rel_subpath))
}

fn open_root_dir(root: &Path) -> Result<Dir, HelperError> {
    Dir::open(
        root,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| map_nix_dir_err(e, root))
}

pub(crate) fn open_subdir_nofollow(
    parent: &Dir,
    name: &str,
    full_path_for_err: &Path,
) -> Result<Dir, HelperError> {
    let cstr = to_cstr(name)?;
    Dir::openat(
        parent,
        cstr.as_c_str(),
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| map_nix_dir_err(e, &full_path_for_err.join(name)))
}

fn traverse_dir_fd(
    root: &Path,
    rel_dir: &Path,
    create_missing: bool,
    mode: u32,
) -> Result<Dir, HelperError> {
    let mut cur_dir = open_root_dir(root)?;
    let mut cur_path = root.to_path_buf();
    let dir_mode = Mode::from_bits_truncate(mode & 0o777);

    for comp in rel_dir.components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(part) => {
                cur_path.push(part);
                let name_cstr = CString::new(part.as_bytes()).map_err(|_| {
                    HelperError::PathOutOfScope(rel_dir.to_string_lossy().into_owned())
                })?;
                let flags =
                    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
                cur_dir = match Dir::openat(&cur_dir, name_cstr.as_c_str(), flags, Mode::empty()) {
                    Ok(d) => d,
                    Err(Errno::ENOENT) if create_missing => {
                        match mkdirat(&cur_dir, name_cstr.as_c_str(), dir_mode) {
                            Ok(()) => {}
                            Err(Errno::EEXIST) => {}
                            Err(e) => return Err(map_nix_dir_err(e, &cur_path)),
                        }
                        let opened =
                            Dir::openat(&cur_dir, name_cstr.as_c_str(), flags, Mode::empty())
                                .map_err(|e| map_nix_dir_err(e, &cur_path))?;
                        let _ = fchmod(&opened, dir_mode);
                        opened
                    }
                    Err(e) => return Err(map_nix_dir_err(e, &cur_path)),
                };
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(HelperError::PathOutOfScope(
                    rel_dir.to_string_lossy().into_owned(),
                ));
            }
        }
    }

    Ok(cur_dir)
}

fn split_rel_parent_and_leaf(rel_path: &Path) -> Result<(&Path, &str), HelperError> {
    let Some(leaf_os) = rel_path.file_name() else {
        return Err(HelperError::PathOutOfScope(
            rel_path.to_string_lossy().into_owned(),
        ));
    };
    let Some(leaf_str) = leaf_os.to_str() else {
        return Err(HelperError::PathOutOfScope(
            rel_path.to_string_lossy().into_owned(),
        ));
    };
    for comp in rel_path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(HelperError::PathOutOfScope(
                rel_path.to_string_lossy().into_owned(),
            ));
        }
    }
    let parent = rel_path.parent().unwrap_or_else(|| Path::new(""));
    Ok((parent, leaf_str))
}

/// Safely reads a regular file under `root/rel_path` traversing every component with `O_NOFOLLOW`.
pub(crate) fn safe_read_under_root(
    root: &Path,
    rel_path: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, u32), HelperError> {
    let (parent_rel, leaf) = split_rel_parent_and_leaf(rel_path)?;
    let full_path = root.join(rel_path);
    let parent_dir = traverse_dir_fd(root, parent_rel, false, 0o755)?;
    let leaf_cstr = to_cstr(leaf)?;

    let fd = openat(
        &parent_dir,
        leaf_cstr.as_c_str(),
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| map_nix_dir_err(e, &full_path))?;

    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(HelperError::InvalidData(format!(
            "`{}` is not a regular file",
            full_path.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(HelperError::InvalidData(format!(
            "`{}` exceeds max allowed size ({max_bytes} bytes)",
            full_path.display()
        )));
    }
    Ok((buf, mode))
}

/// Variant of [`safe_read_under_root`] returning `Ok(None)` when any component is absent.
pub(crate) fn safe_read_under_root_optional(
    root: &Path,
    rel_path: &Path,
    max_bytes: usize,
) -> Result<Option<(Vec<u8>, u32)>, HelperError> {
    match safe_read_under_root(root, rel_path, max_bytes) {
        Ok(res) => Ok(Some(res)),
        Err(HelperError::Io(err)) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Atomically writes `bytes` to `root/rel_path` with `mode` via FD traversal (`openat` +
/// `O_DIRECTORY | O_NOFOLLOW` on every parent component, `O_CREAT | O_EXCL` temp file, `fchmod`,
/// `sync_all`, and `renameat`), refusing symlinks at every level.
pub(crate) fn safe_atomic_write_under_root(
    root: &Path,
    rel_path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), HelperError> {
    let (parent_rel, leaf) = split_rel_parent_and_leaf(rel_path)?;
    let full_path = root.join(rel_path);
    let parent_dir = traverse_dir_fd(root, parent_rel, false, 0o755)?;
    let leaf_cstr = to_cstr(leaf)?;

    match fstatat(
        &parent_dir,
        leaf_cstr.as_c_str(),
        AtFlags::AT_SYMLINK_NOFOLLOW,
    ) {
        Ok(st) => {
            let ftype = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;
            if ftype == SFlag::S_IFLNK {
                return Err(HelperError::SymlinkRefused(full_path));
            }
            if ftype != SFlag::S_IFREG {
                return Err(HelperError::InvalidData(format!(
                    "`{}` exists and is not a regular file",
                    full_path.display()
                )));
            }
        }
        Err(Errno::ENOENT) => {}
        Err(e) => return Err(map_nix_dir_err(e, &full_path)),
    }

    let seq = HELPER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{leaf}.linmove-tmp-{}-{seq}", std::process::id());
    let tmp_cstr = to_cstr(&tmp_name)?;
    let clean_mode = Mode::from_bits_truncate(mode & 0o777);

    let tmp_fd = openat(
        &parent_dir,
        tmp_cstr.as_c_str(),
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        clean_mode,
    )
    .map_err(|e| map_nix_dir_err(e, &full_path))?;

    let mut tmp_file = File::from(tmp_fd);
    let write_res = (|| -> Result<(), io::Error> {
        tmp_file.write_all(bytes)?;
        fchmod(&tmp_file, clean_mode).map_err(|e| io::Error::from_raw_os_error(e as i32))?;
        tmp_file.sync_all()?;
        Ok(())
    })();
    drop(tmp_file);

    if let Err(err) = write_res {
        let _ = unlinkat(&parent_dir, tmp_cstr.as_c_str(), UnlinkatFlags::NoRemoveDir);
        return Err(HelperError::Io(err));
    }

    if let Err(err) = renameat(
        &parent_dir,
        tmp_cstr.as_c_str(),
        &parent_dir,
        leaf_cstr.as_c_str(),
    ) {
        let _ = unlinkat(&parent_dir, tmp_cstr.as_c_str(), UnlinkatFlags::NoRemoveDir);
        return Err(map_nix_dir_err(err, &full_path));
    }

    Ok(())
}

/// Removes a regular file at `root/rel_path` via FD traversal (`unlinkat`), refusing symlinks.
pub(crate) fn safe_remove_under_root(root: &Path, rel_path: &Path) -> Result<(), HelperError> {
    let (parent_rel, leaf) = split_rel_parent_and_leaf(rel_path)?;
    let full_path = root.join(rel_path);
    let parent_dir = match traverse_dir_fd(root, parent_rel, false, 0o755) {
        Ok(d) => d,
        Err(HelperError::Io(e)) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let leaf_cstr = to_cstr(leaf)?;

    match fstatat(
        &parent_dir,
        leaf_cstr.as_c_str(),
        AtFlags::AT_SYMLINK_NOFOLLOW,
    ) {
        Ok(st) => {
            let ftype = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;
            if ftype == SFlag::S_IFLNK {
                return Err(HelperError::SymlinkRefused(full_path));
            }
            if ftype != SFlag::S_IFREG {
                return Err(HelperError::InvalidData(format!(
                    "`{}` exists and is not a regular file",
                    full_path.display()
                )));
            }
            unlinkat(
                &parent_dir,
                leaf_cstr.as_c_str(),
                UnlinkatFlags::NoRemoveDir,
            )
            .map_err(|e| map_nix_dir_err(e, &full_path))?;
        }
        Err(Errno::ENOENT) => {}
        Err(e) => return Err(map_nix_dir_err(e, &full_path)),
    }

    Ok(())
}

/// Backs up `paths.etc_root.join(rel_under_etc)` into `<var_backups_root>/<session_id>/etc/...`.
pub(crate) fn backup_existing_file(
    paths: &HelperPaths,
    session_id: &str,
    rel_under_etc: &Path,
) -> Result<Option<SystemFileRecord>, HelperError> {
    let Some((bytes, original_mode)) =
        safe_read_under_root_optional(&paths.etc_root, rel_under_etc, 16 * 1024 * 1024)?
    else {
        return Ok(None);
    };

    let rel_backup = Path::new(session_id).join("etc").join(rel_under_etc);
    if let Some(parent_rel) = rel_backup.parent() {
        ensure_managed_dir(&paths.var_backups_root, parent_rel, 0o700)?;
    }

    safe_atomic_write_under_root(&paths.var_backups_root, &rel_backup, &bytes, 0o600)?;

    let target_path = paths.etc_root.join(rel_under_etc);
    let backup_path = paths.var_backups_root.join(&rel_backup);

    Ok(Some(SystemFileRecord {
        target_path: target_path.to_string_lossy().into_owned(),
        backup_path: Some(backup_path.to_string_lossy().into_owned()),
        created_new: false,
        original_mode: Some(original_mode),
    }))
}

/// Backs up `rel_under_etc` if it exists, or returns a `created_new: true` [`SystemFileRecord`].
pub(crate) fn backup_or_mark_new(
    paths: &HelperPaths,
    session_id: &str,
    rel_under_etc: &Path,
) -> Result<SystemFileRecord, HelperError> {
    if let Some(rec) = backup_existing_file(paths, session_id, rel_under_etc)? {
        Ok(rec)
    } else {
        Ok(SystemFileRecord {
            target_path: paths
                .etc_root
                .join(rel_under_etc)
                .to_string_lossy()
                .into_owned(),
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
    let rel_etc = extract_clean_relative(&paths.etc_root, Path::new(&record.target_path))?;

    if record.created_new {
        return safe_remove_under_root(&paths.etc_root, &rel_etc);
    }

    if let Some(backup_str) = &record.backup_path {
        let session_backup_root = paths.backup_session_dir(session_id);
        let rel_inside_session =
            extract_clean_relative(&session_backup_root, Path::new(backup_str))?;
        let rel_backup = Path::new(session_id).join(&rel_inside_session);
        let (bytes, _) =
            safe_read_under_root(&paths.var_backups_root, &rel_backup, 16 * 1024 * 1024)?;
        let mode = record.original_mode.unwrap_or(0o644);
        if let Some(parent_rel) = rel_etc.parent() {
            if !parent_rel.as_os_str().is_empty() {
                ensure_managed_dir(&paths.etc_root, parent_rel, 0o755)?;
            }
        }
        safe_atomic_write_under_root(&paths.etc_root, &rel_etc, &bytes, mode)?;
    }

    Ok(())
}

fn validate_managed_etc_file_record(
    paths: &HelperPaths,
    session_id: &str,
    record: &SystemFileRecord,
) -> Result<(), HelperError> {
    let rel = extract_clean_relative(&paths.etc_root, Path::new(&record.target_path))?;
    let rel_str = rel.to_string_lossy();
    let allowed = ALLOWLISTED_ETC_FILES.contains(&rel_str.as_ref())
        || is_direct_child_under(&rel, "modprobe.d");
    if !allowed {
        return Err(HelperError::PathOutOfScope(record.target_path.clone()));
    }
    validate_backup_path_scope(paths, session_id, record)
}

fn validate_repo_file_record(
    paths: &HelperPaths,
    session_id: &str,
    record: &SystemFileRecord,
) -> Result<(), HelperError> {
    let rel = extract_clean_relative(&paths.etc_root, Path::new(&record.target_path))?;
    let allowed = is_direct_child_under(&rel, "apt/sources.list.d")
        || is_direct_child_under(&rel, "apt/keyrings")
        || is_direct_child_under(&rel, "yum.repos.d");
    if !allowed {
        return Err(HelperError::PathOutOfScope(record.target_path.clone()));
    }
    validate_backup_path_scope(paths, session_id, record)
}

pub(crate) fn validate_modprobe_file_record(
    paths: &HelperPaths,
    session_id: &str,
    record: &SystemFileRecord,
) -> Result<(), HelperError> {
    let rel = extract_clean_relative(&paths.etc_root, Path::new(&record.target_path))?;
    if !is_direct_child_under(&rel, "modprobe.d") {
        return Err(HelperError::PathOutOfScope(record.target_path.clone()));
    }
    validate_backup_path_scope(paths, session_id, record)?;
    if let Some(bp) = &record.backup_path {
        let session_backup_root = paths.backup_session_dir(session_id);
        let rel_bp = extract_clean_relative(&session_backup_root, Path::new(bp))?;
        if !is_direct_child_under(&rel_bp, "etc/modprobe.d") {
            return Err(HelperError::PathOutOfScope(bp.clone()));
        }
    }
    Ok(())
}

fn validate_backup_path_scope(
    paths: &HelperPaths,
    session_id: &str,
    record: &SystemFileRecord,
) -> Result<(), HelperError> {
    if let Some(backup_str) = &record.backup_path {
        let session_backup_root = paths.backup_session_dir(session_id);
        let _ = extract_clean_relative(&session_backup_root, Path::new(backup_str))?;
    }
    Ok(())
}

fn is_direct_child_under(rel: &Path, dir_prefix: &str) -> bool {
    let prefix = Path::new(dir_prefix);
    let Ok(rest) = rel.strip_prefix(prefix) else {
        return false;
    };
    let mut comps = rest.components();
    let Some(Component::Normal(name)) = comps.next() else {
        return false;
    };
    if comps.next().is_some() {
        return false;
    }
    let Some(name_str) = name.to_str() else {
        return false;
    };
    !name_str.is_empty()
        && name_str != "."
        && name_str != ".."
        && !name_str.contains('\0')
        && !name_str.contains('/')
}

fn extract_clean_relative(root: &Path, candidate: &Path) -> Result<PathBuf, HelperError> {
    if candidate.as_os_str().as_bytes().contains(&0)
        || candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(HelperError::PathOutOfScope(
            candidate.to_string_lossy().into_owned(),
        ));
    }
    let rel = candidate
        .strip_prefix(root)
        .map_err(|_| HelperError::PathOutOfScope(candidate.to_string_lossy().into_owned()))?;
    if rel.as_os_str().is_empty() {
        return Err(HelperError::PathOutOfScope(
            candidate.to_string_lossy().into_owned(),
        ));
    }
    for comp in rel.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(HelperError::PathOutOfScope(
                candidate.to_string_lossy().into_owned(),
            ));
        }
    }
    Ok(rel.to_path_buf())
}

fn to_cstr(name: &str) -> Result<CString, HelperError> {
    CString::new(name).map_err(|_| HelperError::PathOutOfScope(name.to_string()))
}

fn map_nix_dir_err(err: Errno, path: &Path) -> HelperError {
    if err == Errno::ELOOP {
        HelperError::SymlinkRefused(path.to_path_buf())
    } else {
        HelperError::Io(io::Error::from_raw_os_error(err as i32))
    }
}
