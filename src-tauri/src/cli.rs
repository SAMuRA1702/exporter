//! Pre-GTK headless CLI subcommands (`rollback`, `resume-online`).
//!
//! Parsed via `clap` before any GTK/WebKit or Tauri initialization so recovery
//! works cleanly inside a bare Linux TTY without `DISPLAY` or `WAYLAND_DISPLAY`.

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use linmove_core::model::ElevationMode;
use linmove_core::offline::{load_pending_online, mark_pending_online_completed};
use linmove_core::privileged::SYSTEM_TRANSACTIONS_DIR;
use linmove_core::rollback::{
    invoke_system_rollback, list_transactions, load_transaction_journal, rollback_user_layer,
    save_transaction_journal,
};
use linmove_core::transfer::default_state_dir;

use crate::state::{
    apply_system_layer_with_mode, has_system_ops_payload, resolve_home_dir, run_flatpak_installs,
};

#[derive(Debug, Parser)]
#[command(
    name = "linmove",
    version,
    about = "Seamless LAN Linux-to-Linux migration utility"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// List or execute transactional rollback for a previous migration session.
    Rollback {
        /// List available rollback journals without mutating files.
        #[arg(long, conflicts_with_all = ["session", "dry_run"])]
        list: bool,
        /// Session ID to roll back.
        #[arg(long, value_name = "SESSION_ID")]
        session: Option<String>,
        /// Validate paths and print planned rollback actions without modifying state.
        #[arg(long, requires = "session")]
        dry_run: bool,
    },
    /// List or resume deferred online Flatpak and system operations queued while offline.
    ResumeOnline {
        /// List pending online migration plans without executing them.
        #[arg(long, conflicts_with = "session")]
        list: bool,
        /// Pending session ID to execute.
        #[arg(long, value_name = "SESSION_ID")]
        session: Option<String>,
    },
}

/// Attempts to parse CLI arguments and execute a headless subcommand.
///
/// Returns `Some(exit_code)` when a CLI subcommand handled the invocation (caller
/// must exit immediately without touching GTK/WebKit), or `None` to launch the GUI.
pub fn try_run_cli_from<I, T>(args: I) -> Option<ExitCode>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            let code = if err.use_stderr() {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            };
            let _ = err.print();
            return Some(code);
        }
    };

    let command = cli.command?;
    let state_dir = default_state_dir();
    let home_dir = resolve_home_dir();

    let result = match command {
        Commands::Rollback {
            list,
            session,
            dry_run,
        } => {
            if list || session.is_none() {
                run_rollback_list(&state_dir)
            } else if let Some(session_id) = session {
                run_rollback_session(&state_dir, &session_id, dry_run)
            } else {
                Ok(())
            }
        }
        Commands::ResumeOnline { list, session } => {
            if list || session.is_none() {
                run_resume_online_list(&state_dir)
            } else if let Some(session_id) = session {
                run_resume_online_session(&state_dir, &home_dir, &session_id)
            } else {
                Ok(())
            }
        }
    };

    match result {
        Ok(()) => Some(ExitCode::SUCCESS),
        Err(msg) => {
            eprintln!("linmove: {msg}");
            Some(ExitCode::FAILURE)
        }
    }
}

fn run_rollback_list(state_dir: &Path) -> Result<(), String> {
    let entries = list_transactions(state_dir)
        .map_err(|err| format!("failed to list transactions: {err}"))?;
    if entries.is_empty() {
        println!(
            "No LinMove rollback journals found in {}.",
            state_dir.display()
        );
        return Ok(());
    }

    println!("Available LinMove rollback sessions ({}):", entries.len());
    for tx in entries {
        println!(
            "  {}  created={}  backups={}  flatpaks={}  dconf={}  system_journal={}",
            tx.session_id,
            tx.created_at_secs,
            tx.backup_count,
            tx.installed_flatpak_count,
            if tx.has_dconf_snapshot { "yes" } else { "no" },
            if tx.has_system_journal { "yes" } else { "no" },
        );
    }
    Ok(())
}

fn run_rollback_session(state_dir: &Path, session_id: &str, dry_run: bool) -> Result<(), String> {
    let journal = load_transaction_journal(state_dir, session_id)
        .map_err(|err| format!("failed to load rollback journal `{session_id}`: {err}"))?;
    let report = rollback_user_layer(&journal, dry_run)
        .map_err(|err| format!("user-layer rollback failed for `{session_id}`: {err}"))?;

    let mode_label = if dry_run {
        "Dry-run rollback"
    } else {
        "Rollback"
    };
    println!(
        "{mode_label} for session `{session_id}`: restored={} removed={} skipped_missing={} dconf_restored={} flatpaks_uninstalled={}",
        report.restored_files.len(),
        report.removed_files.len(),
        report.skipped_missing_files.len(),
        report.dconf_restored,
        report.uninstalled_flatpaks.len(),
    );
    for warning in &report.warnings {
        eprintln!("warning: {warning}");
    }

    if journal.system_journal_path.is_some() {
        if dry_run {
            println!(
                "System rollback would execute: sudo /usr/libexec/linmove-helper --rollback {session_id}"
            );
        } else {
            invoke_system_rollback(session_id, true)
                .map_err(|err| format!("system-layer rollback failed for `{session_id}`: {err}"))?;
            println!("System-layer rollback completed for session `{session_id}`.");
        }
    }

    Ok(())
}

fn run_resume_online_list(state_dir: &Path) -> Result<(), String> {
    let plans = load_pending_online(state_dir)
        .map_err(|err| format!("failed to load pending online plans: {err}"))?;
    if plans.is_empty() {
        println!(
            "No pending online LinMove sessions found in {}.",
            state_dir.display()
        );
        return Ok(());
    }

    println!("Pending online LinMove sessions ({}):", plans.len());
    for plan in plans {
        println!(
            "  {}  created={}  flatpaks={}  system_ops={}",
            plan.session_id,
            plan.created_at_secs,
            plan.flatpaks.len(),
            if has_system_ops_payload(&plan.system_ops) {
                "yes"
            } else {
                "no"
            },
        );
    }
    Ok(())
}

fn run_resume_online_session(
    state_dir: &Path,
    home_dir: &Path,
    session_id: &str,
) -> Result<(), String> {
    let plans = load_pending_online(state_dir)
        .map_err(|err| format!("failed to load pending online plans: {err}"))?;
    let plan = plans
        .into_iter()
        .find(|p| p.session_id == session_id)
        .ok_or_else(|| format!("pending online session `{session_id}` not found"))?;

    if !plan.flatpaks.is_empty() {
        let installed = run_flatpak_installs(&plan.flatpaks)?;
        println!(
            "Installed {} Flatpak application(s) for session `{session_id}`.",
            installed.len()
        );
    }

    let mut completed = true;
    if has_system_ops_payload(&plan.system_ops) {
        let result = apply_system_layer_with_mode(&plan.system_ops, home_dir, true, false)?;
        println!("{}", result.message);
        if result.mode == ElevationMode::PkexecHelper && result.applied {
            record_system_journal_path(state_dir, session_id);
        } else {
            completed = false;
        }
    }

    if completed {
        mark_pending_online_completed(state_dir, session_id)
            .map_err(|err| format!("failed to mark session `{session_id}` completed: {err}"))?;
        println!("Marked pending online session `{session_id}` as completed.");
    } else {
        println!(
            "Session `{session_id}` remains queued until the generated apply script is executed."
        );
    }

    Ok(())
}

fn record_system_journal_path(state_dir: &Path, session_id: &str) {
    if let Ok(mut journal) = load_transaction_journal(state_dir, session_id) {
        journal.system_journal_path = Some(format!("{SYSTEM_TRANSACTIONS_DIR}/{session_id}.json"));
        let _ = save_transaction_journal(state_dir, &journal);
    }
}
