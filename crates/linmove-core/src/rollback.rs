//! Transactional rollback journal persistence, safe user-layer rollback (`backups`, created
//! files/symlinks, GNOME `dconf`, session Flatpaks), privileged `linmove-helper --rollback`
//! dispatch, and `0700` AppImage TTY recovery script generation.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{openat, renameat, AtFlags, OFlag};
use nix::sys::stat::{fchmod, fstatat, mkdirat, Mode, SFlag};
use nix::unistd::{unlinkat, UnlinkatFlags};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::{BackupRecord, TransactionJournal};
use crate::offline::{
    ensure_private_subdir_nofollow, nix_err_to_io, open_subdir_nofollow, os_bytes_to_cstr,
    read_regular_file_bounded, to_cstr, validate_flatpak_id, write_file_atomic_in_dir_fd,
    write_private_json_atomic,
};
use crate::privileged::{
    validate_session_id, ValidationError, SYSTEM_BACKUPS_DIR, SYSTEM_TRANSACTIONS_DIR,
};
use crate::safety::{validate_target_path, SafetyError};

static ROLLBACK_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Canonical path to the packaged root-owned Polkit helper binary.
pub const LINMOVE_HELPER_PATH: &str = "/usr/libexec/linmove-helper";

/// Canonical filename for the generated AppImage TTY rollback script inside `$HOME`.
pub const APPIMAGE_ROLLBACK_SCRIPT_FILENAME: &str = "linmove-rollback.sh";

/// Subdirectory under `state_dir` holding user-layer transaction journals.
pub const TRANSACTIONS_SUBDIR: &str = "transactions";

/// Maximum accepted JSON size for a single [`TransactionJournal`].
pub const MAX_JOURNAL_BYTES: usize = 16 * 1024 * 1024;

/// Maximum accepted byte size for a single GNOME `dconf` snapshot file during rollback.
pub const MAX_DCONF_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

/// Compact session rollback summary returned by [`list_transactions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct TransactionSummary {
    pub session_id: String,
    pub created_at_secs: i64,
    pub user_home: String,
    pub backup_count: usize,
    pub installed_flatpak_count: usize,
    pub has_dconf_snapshot: bool,
    pub has_system_journal: bool,
    pub has_appimage_rollback_script: bool,
}

impl From<&TransactionJournal> for TransactionSummary {
    fn from(journal: &TransactionJournal) -> Self {
        Self {
            session_id: journal.session_id.clone(),
            created_at_secs: journal.created_at_secs,
            user_home: journal.user_home.clone(),
            backup_count: journal.backups.len(),
            installed_flatpak_count: journal.installed_flatpaks.len(),
            has_dconf_snapshot: journal.dconf_snapshot_path.is_some(),
            has_system_journal: journal.system_journal_path.is_some(),
            has_appimage_rollback_script: journal.appimage_rollback_script.is_some(),
        }
    }
}

/// Summary of actions taken (or planned when `dry_run` is `true`) by [`rollback_user_layer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RollbackReport {
    pub session_id: String,
    pub dry_run: bool,
    pub restored_files: Vec<String>,
    pub removed_files: Vec<String>,
    pub skipped_missing_files: Vec<String>,
    pub dconf_restored: bool,
    pub uninstalled_flatpaks: Vec<String>,
    pub system_rollback_needed: bool,
    pub warnings: Vec<String>,
}

/// Errors produced when saving, listing, validating, or executing rollback operations.
#[derive(Debug, Error)]
pub enum RollbackError {
    #[error(transparent)]
    InvalidSessionId(#[from] ValidationError),
    #[error("invalid user_home `{path}`: {reason}")]
    InvalidUserHome { path: String, reason: String },
    #[error("refusing unsafe path `{path}` outside user_home: {source}")]
    UnsafePath {
        path: String,
        #[source]
        source: SafetyError,
    },
    #[error("invalid Flatpak application ID `{0}`")]
    InvalidFlatpakId(String),
    #[error("backup file `{backup_path}` required to restore `{target_path}` is missing")]
    MissingBackup {
        target_path: String,
        backup_path: String,
    },
    #[error("refusing to operate on non-regular file or symlink `{path}`")]
    NonRegularFile { path: String },
    #[error("transaction journal for session `{session_id}` not found at `{path}`")]
    JournalNotFound { session_id: String, path: PathBuf },
    #[error("transaction journal `{path}` exceeds maximum allowed size ({max_bytes} bytes)")]
    JournalTooLarge { path: PathBuf, max_bytes: usize },
    #[error("invalid transaction journal data: {0}")]
    InvalidData(String),
    #[error("JSON serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("rollback command `{command}` failed: {reason}")]
    CommandFailed { command: String, reason: String },
    #[error("I/O error at `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

enum PlannedFileOp {
    Remove {
        display: String,
        parent_rel: PathBuf,
        leaf: String,
    },
    Restore {
        display: String,
        target_parent_rel: PathBuf,
        target_leaf: String,
        backup_parent: PathBuf,
        backup_leaf: String,
        backup_display: String,
    },
    SkipWithWarning(String),
    SkipMissing(String),
}

struct ValidatedDconfRestore {
    parent_path: PathBuf,
    leaf: String,
    display: String,
}

/// Atomically persists a user-layer [`TransactionJournal`] with mode `0600` to
/// `<state_dir>/transactions/<session_id>.json`, refusing symlink directories or targets.
pub fn save_transaction_journal(
    state_dir: &Path,
    journal: &TransactionJournal,
) -> Result<PathBuf, RollbackError> {
    validate_session_id(&journal.session_id)?;
    let (dir_path, dir_fd) = ensure_private_subdir_nofollow(state_dir, TRANSACTIONS_SUBDIR)
        .map_err(|source| RollbackError::Io {
            path: state_dir.join(TRANSACTIONS_SUBDIR),
            source,
        })?;
    let file_name = format!("{}.json", journal.session_id);
    let full_path = dir_path.join(&file_name);
    write_private_json_atomic(&dir_fd, &dir_path, &file_name, journal).map_err(|source| {
        RollbackError::Io {
            path: full_path.clone(),
            source,
        }
    })?;
    Ok(full_path)
}

/// Loads a single [`TransactionJournal`] from `<state_dir>/transactions/<session_id>.json`,
/// verifying regular-file type, bounded size, and matching `session_id`.
pub fn load_transaction_journal(
    state_dir: &Path,
    session_id: &str,
) -> Result<TransactionJournal, RollbackError> {
    validate_session_id(session_id)?;
    let expected_path = state_dir
        .join(TRANSACTIONS_SUBDIR)
        .join(format!("{session_id}.json"));
    let Some((dir_path, dir_fd)) =
        open_subdir_nofollow(state_dir, TRANSACTIONS_SUBDIR).map_err(|source| {
            RollbackError::Io {
                path: state_dir.join(TRANSACTIONS_SUBDIR),
                source,
            }
        })?
    else {
        return Err(RollbackError::JournalNotFound {
            session_id: session_id.to_string(),
            path: expected_path,
        });
    };

    let file_name = format!("{session_id}.json");
    let full_path = dir_path.join(&file_name);
    let bytes = match read_regular_file_bounded(&dir_fd, &file_name, &full_path, MAX_JOURNAL_BYTES)
    {
        Ok(b) => b,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(RollbackError::JournalNotFound {
                session_id: session_id.to_string(),
                path: full_path,
            });
        }
        Err(err) if err.kind() == ErrorKind::InvalidData => {
            return Err(RollbackError::JournalTooLarge {
                path: full_path,
                max_bytes: MAX_JOURNAL_BYTES,
            });
        }
        Err(source) => {
            return Err(RollbackError::Io {
                path: full_path,
                source,
            });
        }
    };

    let journal: TransactionJournal = serde_json::from_slice(&bytes)?;
    if journal.session_id != session_id {
        return Err(RollbackError::InvalidData(format!(
            "journal session_id `{}` does not match requested `{session_id}`",
            journal.session_id
        )));
    }
    Ok(journal)
}

/// Lists all saved user-layer transaction journals under `<state_dir>/transactions`,
/// sorted newest-first by `created_at_secs`.
pub fn list_transactions(state_dir: &Path) -> Result<Vec<TransactionSummary>, RollbackError> {
    let Some((dir_path, mut dir_fd)) = open_subdir_nofollow(state_dir, TRANSACTIONS_SUBDIR)
        .map_err(|source| RollbackError::Io {
            path: state_dir.join(TRANSACTIONS_SUBDIR),
            source,
        })?
    else {
        return Ok(Vec::new());
    };

    let mut names = Vec::new();
    for entry_res in dir_fd.iter() {
        let entry = entry_res.map_err(|e| RollbackError::Io {
            path: dir_path.clone(),
            source: nix_err_to_io(e),
        })?;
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

    let mut summaries = Vec::with_capacity(names.len());
    for (stem, file_name) in names {
        let full_path = dir_path.join(&file_name);
        let bytes =
            match read_regular_file_bounded(&dir_fd, &file_name, &full_path, MAX_JOURNAL_BYTES) {
                Ok(b) => b,
                Err(err) if err.kind() == ErrorKind::InvalidData => {
                    return Err(RollbackError::JournalTooLarge {
                        path: full_path,
                        max_bytes: MAX_JOURNAL_BYTES,
                    });
                }
                Err(source) => {
                    return Err(RollbackError::Io {
                        path: full_path,
                        source,
                    });
                }
            };
        let journal: TransactionJournal = serde_json::from_slice(&bytes)?;
        if journal.session_id != stem {
            return Err(RollbackError::InvalidData(format!(
                "journal `{}` session_id `{}` does not match filename `{stem}`",
                full_path.display(),
                journal.session_id
            )));
        }
        summaries.push(TransactionSummary::from(&journal));
    }

    summaries.sort_by(|a, b| {
        b.created_at_secs
            .cmp(&a.created_at_secs)
            .then_with(|| a.session_id.cmp(&b.session_id))
    });
    Ok(summaries)
}

/// Rolls back the user layer recorded in `journal` (restoring backed-up files, removing newly
/// created files/symlinks inside `user_home`, restoring a GNOME `dconf` snapshot, and uninstalling
/// session-installed Flatpaks). When `dry_run` is `true`, validates every path and reports planned
/// actions without mutating the filesystem or invoking external commands.
pub fn rollback_user_layer(
    journal: &TransactionJournal,
    dry_run: bool,
) -> Result<RollbackReport, RollbackError> {
    rollback_user_layer_with(journal, dry_run, run_external_command)
}

/// Dependency-injected variant of [`rollback_user_layer`] accepting a custom command runner
/// `(program, args, stdin_bytes)` so tests can verify `dconf` and `flatpak` invocations cleanly.
pub fn rollback_user_layer_with<F>(
    journal: &TransactionJournal,
    dry_run: bool,
    mut run_cmd: F,
) -> Result<RollbackReport, RollbackError>
where
    F: FnMut(&str, &[String], Option<&[u8]>) -> Result<(), String>,
{
    validate_session_id(&journal.session_id)?;
    let canonical_home = validate_and_canonicalize_home(&journal.user_home)?;

    // Pre-validate all file records, dconf snapshot path, and Flatpak IDs before mutating state.
    let mut planned_ops = Vec::with_capacity(journal.backups.len());
    for record in journal.backups.iter().rev() {
        planned_ops.push(plan_backup_record(
            &canonical_home,
            &journal.user_home,
            record,
        )?);
    }

    let dconf_plan = match journal.dconf_snapshot_path.as_deref() {
        Some(raw_snap) => {
            let rel = to_confined_relative_path(&canonical_home, &journal.user_home, raw_snap)?;
            let _ = validate_target_path(&canonical_home, &rel).map_err(|source| {
                RollbackError::UnsafePath {
                    path: raw_snap.to_string(),
                    source,
                }
            })?;
            let (parent_rel, leaf) = split_rel_parent_and_leaf(&rel, raw_snap)?;
            let parent_path = if parent_rel.as_os_str().is_empty() {
                canonical_home.clone()
            } else {
                validate_target_path(&canonical_home, parent_rel).map_err(|source| {
                    RollbackError::UnsafePath {
                        path: raw_snap.to_string(),
                        source,
                    }
                })?
            };
            Some(ValidatedDconfRestore {
                parent_path,
                leaf,
                display: raw_snap.to_string(),
            })
        }
        None => None,
    };

    let mut flatpaks = Vec::new();
    let mut seen_flatpaks = HashSet::new();
    for app_id in &journal.installed_flatpaks {
        validate_flatpak_id(app_id).map_err(|_| RollbackError::InvalidFlatpakId(app_id.clone()))?;
        if seen_flatpaks.insert(app_id.clone()) {
            flatpaks.push(app_id.clone());
        }
    }

    let mut report = RollbackReport {
        session_id: journal.session_id.clone(),
        dry_run,
        restored_files: Vec::new(),
        removed_files: Vec::new(),
        skipped_missing_files: Vec::new(),
        dconf_restored: false,
        uninstalled_flatpaks: Vec::new(),
        system_rollback_needed: journal.system_journal_path.is_some(),
        warnings: Vec::new(),
    };

    // Execute (or simulate) file rollbacks.
    for op in planned_ops {
        match op {
            PlannedFileOp::SkipWithWarning(msg) => report.warnings.push(msg),
            PlannedFileOp::SkipMissing(display) => report.skipped_missing_files.push(display),
            PlannedFileOp::Remove {
                display,
                parent_rel,
                leaf,
            } => {
                if dry_run {
                    if target_exists_in_parent(&canonical_home, &parent_rel, &leaf, &display)? {
                        report.removed_files.push(display);
                    } else {
                        report.skipped_missing_files.push(display);
                    }
                    continue;
                }
                if remove_created_leaf(&canonical_home, &parent_rel, &leaf, &display)? {
                    report.removed_files.push(display);
                } else {
                    report.skipped_missing_files.push(display);
                }
            }
            PlannedFileOp::Restore {
                display,
                target_parent_rel,
                target_leaf,
                backup_parent,
                backup_leaf,
                backup_display,
            } => {
                let backup_full = backup_parent.join(&backup_leaf);
                let backup_dir = Dir::open(
                    &backup_parent,
                    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|err| {
                    if err == Errno::ENOENT {
                        RollbackError::MissingBackup {
                            target_path: display.clone(),
                            backup_path: backup_display.clone(),
                        }
                    } else {
                        RollbackError::Io {
                            path: backup_parent.clone(),
                            source: nix_err_to_io(err),
                        }
                    }
                })?;

                let backup_leaf_cstr =
                    to_cstr(&backup_leaf).map_err(|source| RollbackError::Io {
                        path: backup_full.clone(),
                        source,
                    })?;
                let backup_fd = openat(
                    &backup_dir,
                    backup_leaf_cstr.as_c_str(),
                    OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|err| {
                    if err == Errno::ENOENT {
                        RollbackError::MissingBackup {
                            target_path: display.clone(),
                            backup_path: backup_display.clone(),
                        }
                    } else if err == Errno::ELOOP {
                        RollbackError::NonRegularFile {
                            path: backup_display.clone(),
                        }
                    } else {
                        RollbackError::Io {
                            path: backup_full.clone(),
                            source: nix_err_to_io(err),
                        }
                    }
                })?;

                let mut backup_file = File::from(backup_fd);
                let backup_meta = backup_file.metadata().map_err(|source| RollbackError::Io {
                    path: backup_full.clone(),
                    source,
                })?;
                if !backup_meta.file_type().is_file() {
                    return Err(RollbackError::NonRegularFile {
                        path: backup_display,
                    });
                }
                let backup_mode = backup_meta.permissions().mode() & 0o777;

                if dry_run {
                    report.restored_files.push(display);
                    continue;
                }

                let (target_dir_path, target_dir_fd) =
                    ensure_home_subdir_nofollow(&canonical_home, &target_parent_rel)?;
                stream_restore_file_in_dir_fd(
                    &mut backup_file,
                    &target_dir_fd,
                    &target_dir_path,
                    &target_leaf,
                    backup_mode,
                    &display,
                )?;
                report.restored_files.push(display);
            }
        }
    }

    // Restore GNOME dconf snapshot if present.
    if let Some(dconf) = dconf_plan {
        let full_snap = dconf.parent_path.join(&dconf.leaf);
        let dir_fd = match Dir::open(
            &dconf.parent_path,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(d) => Some(d),
            Err(Errno::ENOENT) => {
                report.warnings.push(format!(
                    "dconf snapshot missing at `{}`; skipping dconf restore",
                    dconf.display
                ));
                None
            }
            Err(Errno::ELOOP) | Err(Errno::ENOTDIR) => {
                return Err(RollbackError::NonRegularFile {
                    path: dconf.display,
                });
            }
            Err(err) => {
                return Err(RollbackError::Io {
                    path: dconf.parent_path.clone(),
                    source: nix_err_to_io(err),
                });
            }
        };

        if let Some(dir_fd) = dir_fd {
            match read_regular_file_bounded(
                &dir_fd,
                &dconf.leaf,
                &full_snap,
                MAX_DCONF_SNAPSHOT_BYTES,
            ) {
                Ok(snapshot_bytes) => {
                    if dry_run {
                        report.dconf_restored = true;
                    } else {
                        let args = vec!["load".to_string(), "/".to_string()];
                        match run_cmd("dconf", &args, Some(&snapshot_bytes)) {
                            Ok(()) => report.dconf_restored = true,
                            Err(reason) => {
                                report.dconf_restored = false;
                                report.warnings.push(format!(
                                    "failed to restore GNOME dconf snapshot `{}` via `dconf load /`: {reason}",
                                    dconf.display
                                ));
                            }
                        }
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    report.warnings.push(format!(
                        "dconf snapshot missing at `{}`; skipping dconf restore",
                        dconf.display
                    ));
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::PermissionDenied | ErrorKind::InvalidInput
                    ) =>
                {
                    return Err(RollbackError::NonRegularFile {
                        path: dconf.display,
                    });
                }
                Err(source) => {
                    return Err(RollbackError::Io {
                        path: full_snap,
                        source,
                    });
                }
            }
        }
    }

    // Uninstall session-installed Flatpaks via argv-only invocation, continuing on per-app failure.
    for app_id in flatpaks {
        if dry_run {
            report.uninstalled_flatpaks.push(app_id);
            continue;
        }
        let args = vec![
            "uninstall".to_string(),
            "-y".to_string(),
            "--".to_string(),
            app_id.clone(),
        ];
        match run_cmd("flatpak", &args, None) {
            Ok(()) => report.uninstalled_flatpaks.push(app_id),
            Err(reason) => {
                report.warnings.push(format!(
                    "failed to uninstall Flatpak `{app_id}` (may already be removed): {reason}"
                ));
            }
        }
    }

    Ok(report)
}

/// Builds the argv-only command invoking `linmove-helper --rollback <session_id>` via `sudo`
/// (headless TTY mode) or `pkexec` (desktop GUI mode).
pub fn build_system_rollback_command(
    session_id: &str,
    use_sudo: bool,
) -> Result<(String, Vec<String>), RollbackError> {
    validate_session_id(session_id)?;
    let program = if use_sudo { "sudo" } else { "pkexec" }.to_string();
    let args = vec![
        LINMOVE_HELPER_PATH.to_string(),
        "--rollback".to_string(),
        session_id.to_string(),
    ];
    Ok((program, args))
}

/// Executes `sudo /usr/libexec/linmove-helper --rollback <session_id>` (when `use_sudo` is
/// `true`) or `pkexec /usr/libexec/linmove-helper --rollback <session_id>` (GUI mode).
pub fn invoke_system_rollback(session_id: &str, use_sudo: bool) -> Result<(), RollbackError> {
    let (program, args) = build_system_rollback_command(session_id, use_sudo)?;
    run_external_command(&program, &args, None).map_err(|reason| RollbackError::CommandFailed {
        command: format!("{program} {}", args.join(" ")),
        reason,
    })
}

/// Atomically writes an executable `0700` AppImage TTY rollback script to
/// `<home_dir>/linmove-rollback.sh`, refusing to overwrite symlinks or non-regular files.
pub fn write_appimage_rollback_script(
    home_dir: &Path,
    appimage_path: &Path,
    session_id: &str,
) -> Result<PathBuf, io::Error> {
    validate_session_id(session_id)
        .map_err(|err| io::Error::new(ErrorKind::InvalidInput, err.to_string()))?;

    let appimage_str = appimage_path.to_str().ok_or_else(|| {
        io::Error::new(ErrorKind::InvalidInput, "appimage_path must be valid UTF-8")
    })?;
    if appimage_str.is_empty() || appimage_str.contains('\0') {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "appimage_path must be non-empty and must not contain NUL bytes",
        ));
    }

    let quoted_appimage = bash_single_quote(appimage_str);
    let system_journal = format!("{SYSTEM_TRANSACTIONS_DIR}/{session_id}.json");
    let system_backup = format!("{SYSTEM_BACKUPS_DIR}/{session_id}");
    let quoted_helper = bash_single_quote(LINMOVE_HELPER_PATH);
    let quoted_sys_journal = bash_single_quote(&system_journal);
    let quoted_sys_backup = bash_single_quote(&system_backup);

    let script = format!(
        "#!/usr/bin/env bash\n\
         # LinMove AppImage TTY rollback helper (session: {session_id})\n\
         set -euo pipefail\n\
         umask 077\n\n\
         APPIMAGE={quoted_appimage}\n\
         HELPER={quoted_helper}\n\
         SYS_JOURNAL={quoted_sys_journal}\n\
         SYS_BACKUP={quoted_sys_backup}\n\n\
         USER_RC=0\n\
         if [ -x \"$APPIMAGE\" ]; then\n\
           echo \"LinMove: rolling back user layer for session {session_id}...\"\n\
           \"$APPIMAGE\" rollback --session {session_id} || USER_RC=$?\n\
           if [ \"$USER_RC\" -ne 0 ]; then\n\
             echo \"LinMove: user-layer rollback returned exit code $USER_RC; continuing to system rollback.\" >&2\n\
           fi\n\
         else\n\
           echo \"LinMove: AppImage not found or not executable: $APPIMAGE\" >&2\n\
           USER_RC=1\n\
         fi\n\n\
         SYS_RC=0\n\
         if [ -f \"$SYS_JOURNAL\" ]; then\n\
           if [ ! -x \"$HELPER\" ]; then\n\
             if command -v linmove-helper >/dev/null 2>&1; then\n\
               HELPER=$(command -v linmove-helper)\n\
             elif [ -x \"$(dirname \"$APPIMAGE\")/linmove-helper\" ]; then\n\
               HELPER=\"$(dirname \"$APPIMAGE\")/linmove-helper\"\n\
             fi\n\
           fi\n\
           if [ -x \"$HELPER\" ]; then\n\
             echo \"LinMove: rolling back system layer via sudo $HELPER --rollback {session_id}...\"\n\
             sudo \"$HELPER\" --rollback {session_id} || SYS_RC=$?\n\
             if [ \"$SYS_RC\" -ne 0 ]; then\n\
               echo \"LinMove: system-layer rollback failed with exit code $SYS_RC.\" >&2\n\
             fi\n\
           else\n\
             echo \"LinMove: system journal detected at $SYS_JOURNAL, but $HELPER is not installed.\" >&2\n\
             echo \"LinMove: inspect $SYS_JOURNAL and restore backups from $SYS_BACKUP with sudo.\" >&2\n\
             SYS_RC=1\n\
           fi\n\
         fi\n\n\
         if [ \"$USER_RC\" -ne 0 ]; then\n\
           exit \"$USER_RC\"\n\
         fi\n\
         if [ \"$SYS_RC\" -ne 0 ]; then\n\
           exit \"$SYS_RC\"\n\
         fi\n\n\
         echo \"LinMove: rollback complete for session {session_id}.\"\n"
    );

    let canonical_home = fs::canonicalize(home_dir)?;
    let home_fd = Dir::open(
        &canonical_home,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(nix_err_to_io)?;

    write_file_atomic_in_dir_fd(
        &home_fd,
        &canonical_home,
        APPIMAGE_ROLLBACK_SCRIPT_FILENAME,
        script.as_bytes(),
        0o700,
    )?;

    Ok(home_dir.join(APPIMAGE_ROLLBACK_SCRIPT_FILENAME))
}

fn stream_restore_file_in_dir_fd(
    backup_file: &mut File,
    target_dir_fd: &Dir,
    target_dir_path: &Path,
    target_leaf: &str,
    mode: u32,
    display: &str,
) -> Result<(), RollbackError> {
    let target_full = target_dir_path.join(target_leaf);
    let leaf_cstr = to_cstr(target_leaf).map_err(|source| RollbackError::Io {
        path: target_full.clone(),
        source,
    })?;

    match fstatat(
        target_dir_fd,
        leaf_cstr.as_c_str(),
        AtFlags::AT_SYMLINK_NOFOLLOW,
    ) {
        Ok(st) => {
            let ftype = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;
            if ftype != SFlag::S_IFREG {
                return Err(RollbackError::NonRegularFile {
                    path: display.to_string(),
                });
            }
        }
        Err(Errno::ENOENT) => {}
        Err(err) => {
            return Err(RollbackError::Io {
                path: target_full,
                source: nix_err_to_io(err),
            });
        }
    }

    let seq = ROLLBACK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{target_leaf}.linmove-tmp-{}-{seq}", std::process::id());
    let tmp_cstr = to_cstr(&tmp_name).map_err(|source| RollbackError::Io {
        path: target_full.clone(),
        source,
    })?;
    let clean_mode = Mode::from_bits_truncate(mode & 0o777);

    let tmp_fd = nix::fcntl::openat(
        target_dir_fd,
        tmp_cstr.as_c_str(),
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        clean_mode,
    )
    .map_err(|err| RollbackError::Io {
        path: target_dir_path.join(&tmp_name),
        source: nix_err_to_io(err),
    })?;

    let mut tmp_file = File::from(tmp_fd);
    let copy_res = (|| -> io::Result<()> {
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = backup_file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            tmp_file.write_all(&buf[..n])?;
        }
        fchmod(&tmp_file, clean_mode).map_err(nix_err_to_io)?;
        tmp_file.sync_all()?;
        Ok(())
    })();
    drop(tmp_file);

    if let Err(source) = copy_res {
        let _ = unlinkat(
            target_dir_fd,
            tmp_cstr.as_c_str(),
            UnlinkatFlags::NoRemoveDir,
        );
        return Err(RollbackError::Io {
            path: target_full,
            source,
        });
    }

    if let Err(err) = renameat(
        target_dir_fd,
        tmp_cstr.as_c_str(),
        target_dir_fd,
        leaf_cstr.as_c_str(),
    ) {
        let _ = unlinkat(
            target_dir_fd,
            tmp_cstr.as_c_str(),
            UnlinkatFlags::NoRemoveDir,
        );
        return Err(RollbackError::Io {
            path: target_full,
            source: nix_err_to_io(err),
        });
    }

    Ok(())
}

fn validate_and_canonicalize_home(raw_home: &str) -> Result<PathBuf, RollbackError> {
    if raw_home.is_empty() || raw_home.contains('\0') {
        return Err(RollbackError::InvalidUserHome {
            path: raw_home.to_string(),
            reason: "must be non-empty and must not contain NUL bytes".to_string(),
        });
    }
    let home_path = Path::new(raw_home);
    if !home_path.is_absolute() {
        return Err(RollbackError::InvalidUserHome {
            path: raw_home.to_string(),
            reason: "must be an absolute path".to_string(),
        });
    }
    let canonical = fs::canonicalize(home_path).map_err(|source| RollbackError::Io {
        path: home_path.to_path_buf(),
        source,
    })?;
    let meta = fs::metadata(&canonical).map_err(|source| RollbackError::Io {
        path: canonical.clone(),
        source,
    })?;
    if !meta.is_dir() {
        return Err(RollbackError::InvalidUserHome {
            path: raw_home.to_string(),
            reason: "is not a directory".to_string(),
        });
    }
    Ok(canonical)
}

fn plan_backup_record(
    canonical_home: &Path,
    raw_home: &str,
    record: &BackupRecord,
) -> Result<PlannedFileOp, RollbackError> {
    let target_rel = to_confined_relative_path(canonical_home, raw_home, &record.target_path)?;
    let _ = validate_target_path(canonical_home, &target_rel).map_err(|source| {
        RollbackError::UnsafePath {
            path: record.target_path.clone(),
            source,
        }
    })?;
    let (target_parent_rel, target_leaf) =
        split_rel_parent_and_leaf(&target_rel, &record.target_path)?;

    if record.created_new {
        if !target_parent_rel.as_os_str().is_empty() {
            match validate_target_path(canonical_home, target_parent_rel) {
                Ok(_) => {}
                Err(SafetyError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
                    return Ok(PlannedFileOp::SkipMissing(record.target_path.clone()));
                }
                Err(source) => {
                    return Err(RollbackError::UnsafePath {
                        path: record.target_path.clone(),
                        source,
                    });
                }
            }
        }
        return Ok(PlannedFileOp::Remove {
            display: record.target_path.clone(),
            parent_rel: target_parent_rel.to_path_buf(),
            leaf: target_leaf,
        });
    }

    let Some(raw_backup) = record.backup_path.as_deref() else {
        return Ok(PlannedFileOp::SkipWithWarning(format!(
            "cannot restore `{}`: backup_path is missing in journal",
            record.target_path
        )));
    };

    let backup_rel = to_confined_relative_path(canonical_home, raw_home, raw_backup)?;
    let _ = validate_target_path(canonical_home, &backup_rel).map_err(|source| {
        RollbackError::UnsafePath {
            path: raw_backup.to_string(),
            source,
        }
    })?;
    let (backup_parent_rel, backup_leaf) = split_rel_parent_and_leaf(&backup_rel, raw_backup)?;
    let backup_parent = if backup_parent_rel.as_os_str().is_empty() {
        canonical_home.to_path_buf()
    } else {
        validate_target_path(canonical_home, backup_parent_rel).map_err(|source| {
            RollbackError::UnsafePath {
                path: raw_backup.to_string(),
                source,
            }
        })?
    };

    Ok(PlannedFileOp::Restore {
        display: record.target_path.clone(),
        target_parent_rel: target_parent_rel.to_path_buf(),
        target_leaf,
        backup_parent,
        backup_leaf,
        backup_display: raw_backup.to_string(),
    })
}

fn to_confined_relative_path(
    canonical_home: &Path,
    raw_home: &str,
    raw_path: &str,
) -> Result<PathBuf, RollbackError> {
    if raw_path.is_empty() || raw_path.contains('\0') {
        return Err(RollbackError::UnsafePath {
            path: raw_path.to_string(),
            source: if raw_path.is_empty() {
                SafetyError::EmptyPath
            } else {
                SafetyError::NulByteInPath
            },
        });
    }

    let path = Path::new(raw_path);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(RollbackError::UnsafePath {
            path: raw_path.to_string(),
            source: SafetyError::PathTraversal(path.to_path_buf()),
        });
    }

    if !path.is_absolute() {
        return Ok(path.to_path_buf());
    }

    if let Ok(rel) = path.strip_prefix(canonical_home) {
        if rel.as_os_str().is_empty() {
            return Err(RollbackError::UnsafePath {
                path: raw_path.to_string(),
                source: SafetyError::EmptyPath,
            });
        }
        return Ok(rel.to_path_buf());
    }

    if let Ok(rel) = path.strip_prefix(Path::new(raw_home)) {
        if rel.as_os_str().is_empty() {
            return Err(RollbackError::UnsafePath {
                path: raw_path.to_string(),
                source: SafetyError::EmptyPath,
            });
        }
        return Ok(rel.to_path_buf());
    }

    Err(RollbackError::UnsafePath {
        path: raw_path.to_string(),
        source: SafetyError::SymlinkEscape {
            home: canonical_home.to_path_buf(),
            resolved: path.to_path_buf(),
        },
    })
}

fn split_rel_parent_and_leaf<'a>(
    rel_path: &'a Path,
    display: &str,
) -> Result<(&'a Path, String), RollbackError> {
    let Some(leaf_os) = rel_path.file_name() else {
        return Err(RollbackError::UnsafePath {
            path: display.to_string(),
            source: SafetyError::EmptyPath,
        });
    };
    let leaf = leaf_os
        .to_str()
        .ok_or_else(|| RollbackError::InvalidData(format!("non-UTF-8 filename in `{display}`")))?
        .to_string();
    let parent = rel_path.parent().unwrap_or_else(|| Path::new(""));
    Ok((parent, leaf))
}

fn open_existing_parent_nofollow(
    canonical_home: &Path,
    parent_rel: &Path,
) -> Result<Option<(PathBuf, Dir)>, RollbackError> {
    let parent_path = if parent_rel.as_os_str().is_empty() {
        canonical_home.to_path_buf()
    } else {
        match validate_target_path(canonical_home, parent_rel) {
            Ok(p) => p,
            Err(SafetyError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(source) => {
                return Err(RollbackError::UnsafePath {
                    path: parent_rel.display().to_string(),
                    source,
                });
            }
        }
    };

    match Dir::open(
        &parent_path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) {
        Ok(dir) => Ok(Some((parent_path, dir))),
        Err(Errno::ENOENT) | Err(Errno::ENOTDIR) => Ok(None),
        Err(Errno::ELOOP) => Err(RollbackError::NonRegularFile {
            path: parent_path.display().to_string(),
        }),
        Err(err) => Err(RollbackError::Io {
            path: parent_path,
            source: nix_err_to_io(err),
        }),
    }
}

fn target_exists_in_parent(
    canonical_home: &Path,
    parent_rel: &Path,
    leaf: &str,
    display: &str,
) -> Result<bool, RollbackError> {
    let Some((_, parent_fd)) = open_existing_parent_nofollow(canonical_home, parent_rel)? else {
        return Ok(false);
    };
    let leaf_cstr = to_cstr(leaf).map_err(|source| RollbackError::Io {
        path: PathBuf::from(display),
        source,
    })?;
    match fstatat(
        &parent_fd,
        leaf_cstr.as_c_str(),
        AtFlags::AT_SYMLINK_NOFOLLOW,
    ) {
        Ok(st) => {
            let ftype = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;
            if ftype == SFlag::S_IFREG || ftype == SFlag::S_IFLNK {
                Ok(true)
            } else {
                Err(RollbackError::NonRegularFile {
                    path: display.to_string(),
                })
            }
        }
        Err(Errno::ENOENT) => Ok(false),
        Err(err) => Err(RollbackError::Io {
            path: PathBuf::from(display),
            source: nix_err_to_io(err),
        }),
    }
}

fn remove_created_leaf(
    canonical_home: &Path,
    parent_rel: &Path,
    leaf: &str,
    display: &str,
) -> Result<bool, RollbackError> {
    let Some((_, parent_fd)) = open_existing_parent_nofollow(canonical_home, parent_rel)? else {
        return Ok(false);
    };
    let leaf_cstr = to_cstr(leaf).map_err(|source| RollbackError::Io {
        path: PathBuf::from(display),
        source,
    })?;
    match fstatat(
        &parent_fd,
        leaf_cstr.as_c_str(),
        AtFlags::AT_SYMLINK_NOFOLLOW,
    ) {
        Ok(st) => {
            let ftype = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;
            if ftype != SFlag::S_IFREG && ftype != SFlag::S_IFLNK {
                return Err(RollbackError::NonRegularFile {
                    path: display.to_string(),
                });
            }
            unlinkat(&parent_fd, leaf_cstr.as_c_str(), UnlinkatFlags::NoRemoveDir).map_err(
                |err| RollbackError::Io {
                    path: PathBuf::from(display),
                    source: nix_err_to_io(err),
                },
            )?;
            Ok(true)
        }
        Err(Errno::ENOENT) => Ok(false),
        Err(err) => Err(RollbackError::Io {
            path: PathBuf::from(display),
            source: nix_err_to_io(err),
        }),
    }
}

fn ensure_home_subdir_nofollow(
    canonical_home: &Path,
    parent_rel: &Path,
) -> Result<(PathBuf, Dir), RollbackError> {
    let mut cur_dir = Dir::open(
        canonical_home,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| RollbackError::Io {
        path: canonical_home.to_path_buf(),
        source: nix_err_to_io(err),
    })?;
    let mut cur_path = canonical_home.to_path_buf();
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;

    for comp in parent_rel.components() {
        let Component::Normal(part) = comp else {
            continue;
        };
        let c_part = os_bytes_to_cstr(part).map_err(|source| RollbackError::Io {
            path: cur_path.join(part),
            source,
        })?;
        cur_path.push(part);
        cur_dir = match Dir::openat(&cur_dir, c_part.as_c_str(), flags, Mode::empty()) {
            Ok(d) => d,
            Err(Errno::ENOENT) => {
                match mkdirat(&cur_dir, c_part.as_c_str(), Mode::from_bits_truncate(0o700)) {
                    Ok(()) | Err(Errno::EEXIST) => {}
                    Err(err) => {
                        return Err(RollbackError::Io {
                            path: cur_path,
                            source: nix_err_to_io(err),
                        });
                    }
                }
                Dir::openat(&cur_dir, c_part.as_c_str(), flags, Mode::empty()).map_err(|err| {
                    RollbackError::Io {
                        path: cur_path.clone(),
                        source: nix_err_to_io(err),
                    }
                })?
            }
            Err(Errno::ELOOP) => {
                // Intermediate symlink inside home_dir already passed validate_target_path;
                // canonicalize it and re-verify it stays strictly within canonical_home.
                let resolved = fs::canonicalize(&cur_path).map_err(|source| RollbackError::Io {
                    path: cur_path.clone(),
                    source,
                })?;
                if !resolved.starts_with(canonical_home) {
                    return Err(RollbackError::UnsafePath {
                        path: cur_path.display().to_string(),
                        source: SafetyError::SymlinkEscape {
                            home: canonical_home.to_path_buf(),
                            resolved,
                        },
                    });
                }
                cur_path = resolved;
                Dir::open(&cur_path, flags, Mode::empty()).map_err(|err| RollbackError::Io {
                    path: cur_path.clone(),
                    source: nix_err_to_io(err),
                })?
            }
            Err(err) => {
                return Err(RollbackError::Io {
                    path: cur_path,
                    source: nix_err_to_io(err),
                });
            }
        };
    }

    if !cur_path.starts_with(canonical_home) || cur_path.as_os_str().as_bytes().contains(&0) {
        return Err(RollbackError::UnsafePath {
            path: cur_path.display().to_string(),
            source: SafetyError::SymlinkEscape {
                home: canonical_home.to_path_buf(),
                resolved: cur_path,
            },
        });
    }

    Ok((cur_path, cur_dir))
}

fn run_external_command(
    program: &str,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
) -> Result<(), String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env("LC_ALL", "C")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().map_err(|err| err.to_string())?;
    if let Some(bytes) = stdin_bytes {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(bytes).map_err(|err| err.to_string())?;
        }
    }

    let output = child.wait_with_output().map_err(|err| err.to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr.is_empty() {
            Err(format!("exit status {:?}", output.status.code()))
        } else {
            Err(stderr)
        }
    }
}

fn bash_single_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}
