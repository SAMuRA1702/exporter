//! Tauri v2 desktop shell, typed IPC commands, and pre-GTK headless CLI library.

pub mod cli;
pub mod commands;
pub mod state;

use linmove_core::transfer::default_state_dir;

/// Launches the Tauri v2 desktop window after Wayland/NVIDIA env guards are applied.
pub fn run_gui() {
    let state = state::AppState::new(default_state_dir());

    tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            commands::get_initial_state,
            commands::start_discovery,
            commands::stop_discovery,
            commands::connect_manual_ip,
            commands::start_pairing,
            commands::submit_pin,
            commands::get_migration_plan,
            commands::close_running_apps,
            commands::submit_plan_to_receiver,
            commands::confirm_and_start_transfer,
            commands::pause_transfer,
            commands::resume_transfer,
            commands::execute_system_layer,
            commands::rollback_session,
            commands::resume_online_session,
            commands::reject_transfer,
        ])
        .run(tauri::generate_context!())
        .expect("error while running LinMove Tauri application");
}
