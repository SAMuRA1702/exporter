//! `linmove-helper`: root-owned Polkit (`pkexec`) CLI helper executing strictly allowlisted
//! [`linmove_core::model::SystemOpsPlan`] operations via `stdin` (`--apply`) and full
//! transactional system rollback (`--rollback <session_id>`).

use std::env;
use std::io::{self, Read};
use std::process::ExitCode;

use linmove_core::model::SystemOpsPlan;
use linmove_core::privileged::{validate_session_id, validate_system_ops_plan};
use linmove_helper::system_ops::{
    apply_system_ops, rollback_system_ops, HelperPaths, RealCommandExecutor,
};

const MAX_STDIN_BYTES: usize = 4 * 1024 * 1024;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match args.as_slice() {
        [_, flag] if flag == "--apply" => run_apply(),
        [_, flag, session_id] if flag == "--rollback" => run_rollback(session_id),
        _ => {
            eprintln!("Usage: linmove-helper --apply | --rollback <session_id>");
            ExitCode::from(2)
        }
    }
}

fn run_apply() -> ExitCode {
    let mut buf = Vec::new();
    let read_res = io::stdin()
        .take((MAX_STDIN_BYTES as u64) + 1)
        .read_to_end(&mut buf);
    if let Err(err) = read_res {
        eprintln!("linmove-helper: failed to read stdin: {err}");
        return ExitCode::from(1);
    }
    if buf.len() > MAX_STDIN_BYTES {
        eprintln!(
            "linmove-helper: stdin JSON exceeds maximum allowed size ({MAX_STDIN_BYTES} bytes)"
        );
        return ExitCode::from(1);
    }

    let plan: SystemOpsPlan = match serde_json::from_slice(&buf) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("linmove-helper: invalid SystemOpsPlan JSON: {err}");
            return ExitCode::from(1);
        }
    };

    if let Err(err) = validate_system_ops_plan(&plan) {
        eprintln!("linmove-helper: rejected unsafe plan: {err}");
        return ExitCode::from(1);
    }

    let paths = HelperPaths::system_defaults();
    let exec = RealCommandExecutor;
    match apply_system_ops(&paths, &exec, &plan) {
        Ok(journal) => {
            println!(
                "linmove-helper: applied system operations for session {}",
                journal.session_id
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("linmove-helper: apply failed: {err}");
            ExitCode::from(1)
        }
    }
}

fn run_rollback(session_id: &str) -> ExitCode {
    if let Err(err) = validate_session_id(session_id) {
        eprintln!("linmove-helper: invalid session_id: {err}");
        return ExitCode::from(2);
    }

    let paths = HelperPaths::system_defaults();
    let exec = RealCommandExecutor;
    match rollback_system_ops(&paths, &exec, session_id) {
        Ok(journal) => {
            println!(
                "linmove-helper: rolled back system operations for session {}",
                journal.session_id
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("linmove-helper: rollback failed: {err}");
            ExitCode::from(1)
        }
    }
}
