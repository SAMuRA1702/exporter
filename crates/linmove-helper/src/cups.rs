//! CUPS network printer creation via `lpadmin` (argv-only, no shell) and rollback removal.

use std::collections::HashSet;

use linmove_core::model::CupsPrinter;
use linmove_core::privileged::{validate_cups_printer, validate_printer_name};

use crate::system_ops::{CommandExecutor, CommandSpec, HelperError};

/// Summary of CUPS changes applied during a session for rollback persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CupsApplyResult {
    pub created_printers: Vec<String>,
    pub previous_default_printer: Option<String>,
}

/// Builds the exact `lpadmin` commands required to configure `printer`.
pub fn build_add_printer_commands(printer: &CupsPrinter) -> Vec<CommandSpec> {
    let mut cmds = vec![CommandSpec::new(
        "lpadmin",
        vec![
            "-p".to_string(),
            printer.name.clone(),
            "-E".to_string(),
            "-v".to_string(),
            printer.uri.clone(),
            "-m".to_string(),
            "everywhere".to_string(),
            "-o".to_string(),
            format!("media={}", printer.paper),
        ],
    )];

    if printer.is_default {
        cmds.push(CommandSpec::new(
            "lpadmin",
            vec!["-d".to_string(), printer.name.clone()],
        ));
    }

    cmds
}

/// Applies validated CUPS printers using `exec`, recording newly created printer queues and any
/// previous system default destination for rollback.
pub fn apply_cups_printers(
    exec: &dyn CommandExecutor,
    printers: &[CupsPrinter],
) -> Result<CupsApplyResult, HelperError> {
    for printer in printers {
        validate_cups_printer(printer)?;
    }

    if printers.is_empty() {
        return Ok(CupsApplyResult {
            created_printers: Vec::new(),
            previous_default_printer: None,
        });
    }

    let mut existing_printers = query_existing_printers(exec);
    let previous_default_printer = if printers.iter().any(|p| p.is_default) {
        query_default_printer(exec)
    } else {
        None
    };

    let mut created_printers = Vec::new();
    for printer in printers {
        if !existing_printers.contains(&printer.name) {
            let add_cmd = CommandSpec::new(
                "lpadmin",
                vec![
                    "-p".to_string(),
                    printer.name.clone(),
                    "-E".to_string(),
                    "-v".to_string(),
                    printer.uri.clone(),
                    "-m".to_string(),
                    "everywhere".to_string(),
                    "-o".to_string(),
                    format!("media={}", printer.paper),
                ],
            );
            exec.run_checked(&add_cmd)?;
            existing_printers.insert(printer.name.clone());
            created_printers.push(printer.name.clone());
        }

        if printer.is_default {
            let default_cmd =
                CommandSpec::new("lpadmin", vec!["-d".to_string(), printer.name.clone()]);
            exec.run_checked(&default_cmd)?;
        }
    }

    Ok(CupsApplyResult {
        created_printers,
        previous_default_printer,
    })
}

/// Removes session-created CUPS printers (`lpadmin -x`) and restores the previous default printer.
pub fn rollback_cups_printers(
    exec: &dyn CommandExecutor,
    created_printers: &[String],
    previous_default_printer: Option<&str>,
) -> Result<(), HelperError> {
    for name in created_printers {
        validate_printer_name(name)?;
    }
    if let Some(prev) = previous_default_printer {
        validate_printer_name(prev)?;
    }

    for name in created_printers {
        let cmd = CommandSpec::new("lpadmin", vec!["-x".to_string(), name.clone()]);
        exec.run_checked(&cmd)?;
    }

    if let Some(prev) = previous_default_printer {
        if !created_printers.iter().any(|c| c == prev) {
            let cmd = CommandSpec::new("lpadmin", vec!["-d".to_string(), prev.to_string()]);
            exec.run_checked(&cmd)?;
        }
    }

    Ok(())
}

fn query_existing_printers(exec: &dyn CommandExecutor) -> HashSet<String> {
    let mut existing = HashSet::new();
    let Ok(out) = exec.run(&CommandSpec::new("lpstat", vec!["-v".to_string()])) else {
        return existing;
    };
    if !out.success {
        return existing;
    }
    for line in out.stdout.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("device for ") else {
            continue;
        };
        let Some((name, _)) = rest.split_once(':') else {
            continue;
        };
        let clean = name.trim();
        if !clean.is_empty() {
            existing.insert(clean.to_string());
        }
    }
    existing
}

fn query_default_printer(exec: &dyn CommandExecutor) -> Option<String> {
    let out = exec
        .run(&CommandSpec::new("lpstat", vec!["-d".to_string()]))
        .ok()?;
    if !out.success {
        return None;
    }
    for line in out.stdout.lines() {
        if let Some(rest) = line.trim().strip_prefix("system default destination:") {
            let name = rest.trim();
            if validate_printer_name(name).is_ok() {
                return Some(name.to_string());
            }
        }
    }
    None
}
