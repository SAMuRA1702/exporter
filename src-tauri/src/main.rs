// Prevents an extra console window on Windows release builds; harmless on Linux.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::ExitCode;

fn main() -> ExitCode {
    // Parse CLI subcommands strictly BEFORE any GTK/WebKit or Tauri initialization.
    if let Some(exit_code) = linmove::cli::try_run_cli_from(std::env::args_os()) {
        return exit_code;
    }

    // Apply WebKitGTK Wayland + NVIDIA fallback only when launching the GUI.
    linmove::state::apply_webkit_wayland_nvidia_fallback();
    linmove::run_gui();
    ExitCode::SUCCESS
}
