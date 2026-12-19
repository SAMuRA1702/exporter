//! Typed Tauri v2 IPC commands connecting the React UI to `linmove-core`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use linmove_core::crypto::{
    pair_as_receiver, pair_as_sender, CryptoError, PinGate, PinGateOutcome, DEFAULT_PIN_TTL,
    MAX_PIN_ATTEMPTS,
};
use linmove_core::diff::{build_migration_plan, probe_local_system_profile};
use linmove_core::discovery::{
    detect_firewall_status, DiscoveredPeer, DiscoverySource, LanDiscovery,
};
use linmove_core::keyring::{receive_keyring_entries, send_keyring_entries, SecretServiceStore};
use linmove_core::model::{
    ElevationMode, MigrationPlan, PendingOnlinePlan, Role, SystemOpsPlan, SystemProfile,
    TransactionJournal,
};
use linmove_core::offline::{
    check_internet_reachable, load_pending_online, mark_pending_online_completed,
    save_pending_online, DEFAULT_CONNECTIVITY_ENDPOINTS,
};
use linmove_core::privileged::{detect_elevation_mode, SYSTEM_TRANSACTIONS_DIR};
use linmove_core::rollback::{
    invoke_system_rollback, list_transactions, load_transaction_journal, rollback_user_layer,
    save_transaction_journal, write_appimage_rollback_script, RollbackReport,
};
use linmove_core::safety::{check_free_space, detect_running_locked_apps, query_available_space};
use linmove_core::transfer::{
    default_backup_dir, run_receiver, run_sender, ReceiverConfig, SenderConfig, TransferControl,
};
use linmove_core::user_apply::{
    cleanup_lock_files, enforce_sensitive_permissions, refresh_desktop_caches,
    rewrite_home_user_files,
};
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use tauri::{AppHandle, Emitter, State};
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex};
use zeroize::Zeroizing;

use crate::state::{
    apply_system_layer_with_mode, box_paired_stream, connect_peer_tcp, derive_session_id,
    detect_polkit_agent_active, has_system_ops_payload, is_appimage_runtime, now_unix_secs,
    read_control_frame, resolve_home_dir, run_flatpak_installs, write_control_frame,
    ActiveDiscovery, AppState, CloseAppsResult, ControlMessage, InitialStateResponse,
    PairingStatusEvent, ResumeOnlineResult, SystemLayerResult, TransferDoneEvent, TransferLogEvent,
    EVENT_DISCOVERY_PEER, EVENT_PAIRING_STATUS, EVENT_PLAN_READY, EVENT_TRANSFER_DONE,
    EVENT_TRANSFER_LOG, EVENT_TRANSFER_PROGRESS,
};

/// 1. Probes local host metadata, firewall readiness, elevation mode, journals, and pending queue.
#[tauri::command]
pub async fn get_initial_state(state: State<'_, AppState>) -> Result<InitialStateResponse, String> {
    let state_dir = state.state_dir.clone();
    let profile = tokio::task::spawn_blocking(probe_local_system_profile)
        .await
        .map_err(|err| format!("failed to probe local system profile: {err}"))?;
    let firewall = tokio::task::spawn_blocking(detect_firewall_status)
        .await
        .map_err(|err| format!("failed to detect firewall status: {err}"))?;
    let is_appimage = is_appimage_runtime();
    let polkit_active = detect_polkit_agent_active();
    let elevation_mode = detect_elevation_mode(is_appimage, polkit_active);

    let transactions = list_transactions(&state_dir).unwrap_or_default();
    let pending_online = load_pending_online(&state_dir).unwrap_or_default();

    let mut inner = state.inner.lock().await;
    inner.local_profile = Some(profile.clone());
    let active_session_id = inner.active_session_id.clone();
    let current_plan = inner.current_plan.clone();

    Ok(InitialStateResponse {
        profile,
        firewall,
        elevation_mode,
        is_appimage,
        transactions,
        pending_online,
        active_session_id,
        current_plan,
        state_dir: state_dir.to_string_lossy().into_owned(),
    })
}

/// 2. Starts mDNS/UDP LAN discovery (browsing for Sender, advertising for Receiver).
#[tauri::command]
pub async fn start_discovery(
    role: Role,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let prev = {
        let mut inner = state.inner.lock().await;
        inner.role = Some(role);
        inner.discovery.take()
    };
    if let Some(active) = prev {
        active.stop().await;
    }

    let profile = ensure_local_profile(&state).await?;
    let discovery = LanDiscovery::with_ports(
        linmove_core::discovery::DISCOVERY_UDP_PORT,
        state.transfer_port,
    );

    let active = match role {
        Role::Sender => {
            let mut handle = discovery
                .browse()
                .await
                .map_err(|err| format!("failed to start LAN discovery browser: {err}"))?;
            let mut orig_rx = std::mem::replace(&mut handle.rx, tokio::sync::mpsc::channel(1).1);
            let app_clone = app.clone();
            let forward_task = tokio::spawn(async move {
                while let Some(peer) = orig_rx.recv().await {
                    let _ = app_clone.emit(EVENT_DISCOVERY_PEER, &peer);
                }
            });
            ActiveDiscovery::Browsing {
                handle,
                forward_task,
            }
        }
        Role::Receiver => {
            let handle = discovery
                .advertise(&profile, Role::Receiver)
                .await
                .map_err(|err| format!("failed to advertise on LAN: {err}"))?;
            ActiveDiscovery::Advertising { handle }
        }
    };

    let mut inner = state.inner.lock().await;
    inner.discovery = Some(active);
    Ok(())
}

/// 3. Stops any active LAN discovery browse or advertise task.
#[tauri::command]
pub async fn stop_discovery(state: State<'_, AppState>) -> Result<(), String> {
    let prev = {
        let mut inner = state.inner.lock().await;
        inner.discovery.take()
    };
    if let Some(active) = prev {
        active.stop().await;
    }
    Ok(())
}

/// 4. Parses a manual IP or `IP:port` peer address and selects it for pairing.
#[tauri::command]
pub async fn connect_manual_ip(
    addr: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<DiscoveredPeer, String> {
    let sock =
        LanDiscovery::manual_peer(&addr).map_err(|err| format!("invalid peer address: {err}"))?;
    let peer = DiscoveredPeer {
        instance_id: format!("manual-{sock}"),
        hostname: sock.ip().to_string(),
        role: Role::Receiver,
        distro: "unknown".to_string(),
        de: "unknown".to_string(),
        free_gb: 0,
        addr: sock,
        source: DiscoverySource::Manual,
    };

    {
        let mut inner = state.inner.lock().await;
        inner.selected_peer = Some(peer.clone());
        inner.selected_peer_addr = Some(sock);
    }

    let _ = app.emit(EVENT_DISCOVERY_PEER, &peer);
    Ok(peer)
}

/// 5. Initializes pairing: Sender awaits PIN input; Receiver opens TLS listener & emits PIN.
#[tauri::command]
pub async fn start_pairing(
    role: Role,
    peer_addr: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<PairingStatusEvent, String> {
    cancel_active_pairing(&state).await;

    match role {
        Role::Sender => {
            let resolved_addr = match peer_addr {
                Some(raw) => LanDiscovery::manual_peer(&raw)
                    .map_err(|err| format!("invalid peer address: {err}"))?,
                None => {
                    let inner = state.inner.lock().await;
                    inner
                        .selected_peer_addr
                        .ok_or_else(|| "no peer selected for pairing".to_string())?
                }
            };
            {
                let mut inner = state.inner.lock().await;
                inner.role = Some(Role::Sender);
                inner.selected_peer_addr = Some(resolved_addr);
                inner.paired_stream = None;
                inner.active_session_id = None;
                inner.current_plan = None;
            }
            let event = PairingStatusEvent {
                status: "awaiting_pin".to_string(),
                role: Role::Sender,
                session_id: None,
                pin: None,
                remaining_attempts: None,
                expires_in_secs: None,
                peer_hostname: Some(resolved_addr.ip().to_string()),
                message: Some("Enter the 6-digit PIN displayed on the Receiver.".to_string()),
            };
            let _ = app.emit(EVENT_PAIRING_STATUS, &event);
            Ok(event)
        }
        Role::Receiver => {
            let local_profile = ensure_local_profile(&state).await?;
            let listener = TcpListener::bind(("0.0.0.0", state.transfer_port))
                .await
                .map_err(|err| {
                    format!(
                        "failed to bind transfer listener on port {}: {err}",
                        state.transfer_port
                    )
                })?;

            let pin_gate = Arc::new(Mutex::new(PinGate::new(DEFAULT_PIN_TTL)));
            let initial_pin = {
                let gate = pin_gate.lock().await;
                gate.current_pin().to_string()
            };

            let (cancel_tx, mut cancel_rx) = watch::channel(false);
            let state_clone = state.inner().clone();
            let app_clone = app.clone();
            let task = tokio::spawn(async move {
                run_receiver_pairing_loop(
                    listener,
                    pin_gate,
                    local_profile,
                    app_clone,
                    state_clone,
                    &mut cancel_rx,
                )
                .await;
            });

            {
                let mut inner = state.inner.lock().await;
                inner.role = Some(Role::Receiver);
                inner.paired_stream = None;
                inner.active_session_id = None;
                inner.current_plan = None;
                inner.pairing_cancel_tx = Some(cancel_tx);
                inner.pairing_task = Some(task);
            }

            let event = PairingStatusEvent {
                status: "awaiting_peer".to_string(),
                role: Role::Receiver,
                session_id: None,
                pin: Some(initial_pin),
                remaining_attempts: Some(MAX_PIN_ATTEMPTS),
                expires_in_secs: Some(DEFAULT_PIN_TTL.as_secs()),
                peer_hostname: None,
                message: Some("Share this 6-digit PIN with the Sender.".to_string()),
            };
            let _ = app.emit(EVENT_PAIRING_STATUS, &event);
            Ok(event)
        }
    }
}

/// 6. Submits the 6-digit PIN on Sender, completes TLS 1.3 + SPAKE2 pairing,
///    exchanges `SystemProfile`s, and emits `plan://ready`.
#[tauri::command]
pub async fn submit_pin(
    pin: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<PairingStatusEvent, String> {
    let secret_pin = Zeroizing::new(pin.trim().to_string());
    if secret_pin.len() != 6 || !secret_pin.bytes().all(|b| b.is_ascii_digit()) {
        return Err("pairing PIN must be exactly 6 digits".to_string());
    }

    let peer_addr = {
        let inner = state.inner.lock().await;
        inner.selected_peer_addr.ok_or_else(|| {
            "no Receiver address selected; call connect_manual_ip or start_pairing first"
                .to_string()
        })?
    };
    let local_profile = ensure_local_profile(&state).await?;

    let tcp = connect_peer_tcp(peer_addr)
        .await
        .map_err(|err| format!("failed to connect to Receiver {peer_addr}: {err}"))?;

    let channel = match pair_as_sender(tcp, &secret_pin).await {
        Ok(ch) => ch,
        Err(CryptoError::AuthenticationFailed { outcome }) => {
            let (status, remaining, msg) = match outcome {
                PinGateOutcome::RetryAllowed { remaining } => (
                    "retry_required",
                    Some(remaining),
                    format!("Incorrect PIN. {remaining} attempt(s) remaining."),
                ),
                PinGateOutcome::Rotated => (
                    "pin_rotated",
                    Some(MAX_PIN_ATTEMPTS),
                    "Too many failed attempts. A new PIN has been generated on the Receiver."
                        .to_string(),
                ),
            };
            let event = PairingStatusEvent {
                status: status.to_string(),
                role: Role::Sender,
                session_id: None,
                pin: None,
                remaining_attempts: remaining,
                expires_in_secs: None,
                peer_hostname: None,
                message: Some(msg.clone()),
            };
            let _ = app.emit(EVENT_PAIRING_STATUS, &event);
            return Err(msg);
        }
        Err(CryptoError::PinExpired) => {
            let msg = "Pairing PIN expired. Check the new PIN on the Receiver.".to_string();
            let event = PairingStatusEvent {
                status: "pin_rotated".to_string(),
                role: Role::Sender,
                session_id: None,
                pin: None,
                remaining_attempts: Some(MAX_PIN_ATTEMPTS),
                expires_in_secs: None,
                peer_hostname: None,
                message: Some(msg.clone()),
            };
            let _ = app.emit(EVENT_PAIRING_STATUS, &event);
            return Err(msg);
        }
        Err(err) => {
            let msg = format!("pairing failed: {err}");
            let event = PairingStatusEvent {
                status: "failed".to_string(),
                role: Role::Sender,
                session_id: None,
                pin: None,
                remaining_attempts: None,
                expires_in_secs: None,
                peer_hostname: None,
                message: Some(msg.clone()),
            };
            let _ = app.emit(EVENT_PAIRING_STATUS, &event);
            return Err(msg);
        }
    };

    let session_id = derive_session_id(&channel.session_id_seed());
    let mut stream = box_paired_stream(channel);

    write_control_frame(
        &mut stream,
        &ControlMessage::Profile {
            profile: Box::new(local_profile.clone()),
        },
    )
    .await
    .map_err(|err| format!("failed to send local profile: {err}"))?;

    let peer_profile = match read_control_frame(&mut stream)
        .await
        .map_err(|err| format!("failed to receive Receiver profile: {err}"))?
    {
        ControlMessage::Profile { profile } => *profile,
        other => {
            return Err(format!(
                "unexpected control message during profile exchange: {other:?}"
            ));
        }
    };

    let plan = build_migration_plan(session_id.clone(), &local_profile, &peer_profile);
    let peer_hostname = peer_profile.hostname.clone();

    {
        let mut inner = state.inner.lock().await;
        inner.peer_profile = Some(peer_profile);
        inner.active_session_id = Some(session_id.clone());
        inner.current_plan = Some(plan.clone());
        inner.paired_stream = Some(stream);
    }

    let paired_event = PairingStatusEvent {
        status: "paired".to_string(),
        role: Role::Sender,
        session_id: Some(session_id),
        pin: None,
        remaining_attempts: None,
        expires_in_secs: None,
        peer_hostname: Some(peer_hostname),
        message: Some("Secure TLS 1.3 pairing established.".to_string()),
    };
    let _ = app.emit(EVENT_PAIRING_STATUS, &paired_event);
    let _ = app.emit(EVENT_PLAN_READY, &plan);
    Ok(paired_event)
}

/// 7. Returns the active cached `MigrationPlan`.
#[tauri::command]
pub async fn get_migration_plan(state: State<'_, AppState>) -> Result<MigrationPlan, String> {
    let inner = state.inner.lock().await;
    inner
        .current_plan
        .clone()
        .ok_or_else(|| "no migration plan is ready yet".to_string())
}

/// 8. Sends `SIGTERM` to matching running locked apps (excluding PIDs <= 1 and self),
///    then re-probes `/proc` to report remaining apps.
#[tauri::command]
pub async fn close_running_apps(app_ids: Vec<String>) -> Result<CloseAppsResult, String> {
    let self_pid = std::process::id();
    let warnings = detect_running_locked_apps(Path::new("/proc"), &app_ids);
    let mut terminated_pids = Vec::new();

    for warning in &warnings {
        if warning.pid <= 1 || warning.pid == self_pid {
            continue;
        }
        if kill(Pid::from_raw(warning.pid as i32), Signal::SIGTERM).is_ok() {
            terminated_pids.push(warning.pid);
        }
    }

    if !terminated_pids.is_empty() {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let remaining = detect_running_locked_apps(Path::new("/proc"), &app_ids);
    Ok(CloseAppsResult {
        terminated_pids,
        remaining,
    })
}

/// 9. Sends the customized `MigrationPlan` from Sender to Receiver and awaits confirmation
///    before streaming files via `run_sender`.
#[tauri::command]
pub async fn submit_plan_to_receiver(
    plan: MigrationPlan,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let (mut stream, local_profile, session_id) = {
        let mut inner = state.inner.lock().await;
        let expected = inner
            .active_session_id
            .clone()
            .ok_or_else(|| "no paired session active".to_string())?;
        if plan.session_id != expected {
            return Err(format!(
                "plan session_id `{}` does not match active session `{expected}`",
                plan.session_id
            ));
        }
        let local_profile = inner
            .local_profile
            .clone()
            .ok_or_else(|| "local system profile is not initialized".to_string())?;
        let stream = inner
            .paired_stream
            .take()
            .ok_or_else(|| "paired transport stream is unavailable".to_string())?;
        inner.current_plan = Some(plan.clone());
        (stream, local_profile, expected)
    };

    if let Err(err) = write_control_frame(
        &mut stream,
        &ControlMessage::SubmitPlan {
            plan: Box::new(plan.clone()),
        },
    )
    .await
    {
        let mut inner = state.inner.lock().await;
        inner.paired_stream = Some(stream);
        return Err(format!("failed to send migration plan to Receiver: {err}"));
    }

    let (control_tx, control_rx) = watch::channel(TransferControl::Running);
    {
        let mut inner = state.inner.lock().await;
        inner.transfer_control_tx = Some(control_tx);
    }

    let _ = app.emit(
        EVENT_TRANSFER_LOG,
        TransferLogEvent::info("Migration plan sent. Waiting for Receiver confirmation..."),
    );

    let state_clone = state.inner().clone();
    let app_clone = app.clone();
    tokio::spawn(async move {
        let confirmation = read_control_frame(&mut stream).await;
        match confirmation {
            Ok(ControlMessage::ConfirmTransfer { accepted: true, .. }) => {
                let _ = app_clone.emit(
                    EVENT_TRANSFER_LOG,
                    TransferLogEvent::info("Receiver confirmed transfer. Streaming files..."),
                );

                let sender_cfg = SenderConfig {
                    session_id: session_id.clone(),
                    local_hostname: local_profile.hostname.clone(),
                    source_home: PathBuf::from(&local_profile.home_dir),
                    items: plan.items.clone(),
                    state_dir: state_clone.state_dir.clone(),
                };
                let app_progress = app_clone.clone();
                let transfer_res = run_sender(&mut stream, sender_cfg, control_rx, move |p| {
                    let _ = app_progress.emit(EVENT_TRANSFER_PROGRESS, &p);
                })
                .await;

                let (summary, keyring_entries, error) = match transfer_res {
                    Ok(summary) => {
                        let mut sent_secrets = 0usize;
                        if plan.include_keyring {
                            match SecretServiceStore::connect(local_profile.keyring_backend).await {
                                Ok(store) => {
                                    let _ = write_control_frame(
                                        &mut stream,
                                        &ControlMessage::KeyringStatus {
                                            present: true,
                                            warning: None,
                                        },
                                    )
                                    .await;
                                    match send_keyring_entries(&store, &mut stream).await {
                                        Ok(count) => sent_secrets = count,
                                        Err(err) => {
                                            let _ = app_clone.emit(
                                                EVENT_TRANSFER_LOG,
                                                TransferLogEvent::warn(format!(
                                                    "Keyring export skipped: {err}"
                                                )),
                                            );
                                        }
                                    }
                                }
                                Err(err) => {
                                    let warn = format!("Local keyring unavailable: {err}");
                                    let _ = write_control_frame(
                                        &mut stream,
                                        &ControlMessage::KeyringStatus {
                                            present: false,
                                            warning: Some(warn.clone()),
                                        },
                                    )
                                    .await;
                                    let _ = app_clone
                                        .emit(EVENT_TRANSFER_LOG, TransferLogEvent::warn(warn));
                                }
                            }
                        }
                        (Some(summary), sent_secrets, None)
                    }
                    Err(err) => (None, 0, Some(err.to_string())),
                };

                {
                    let mut inner = state_clone.inner.lock().await;
                    inner.transfer_control_tx = None;
                }

                let done = TransferDoneEvent {
                    session_id,
                    role: Role::Sender,
                    success: error.is_none(),
                    summary,
                    keyring_entries,
                    queued_online: false,
                    rollback_script_path: None,
                    error,
                };
                let _ = app_clone.emit(EVENT_TRANSFER_DONE, &done);
            }
            Ok(ControlMessage::ConfirmTransfer {
                accepted: false,
                reason,
            }) => {
                let mut inner = state_clone.inner.lock().await;
                inner.transfer_control_tx = None;
                let done = TransferDoneEvent {
                    session_id,
                    role: Role::Sender,
                    success: false,
                    summary: None,
                    keyring_entries: 0,
                    queued_online: false,
                    rollback_script_path: None,
                    error: reason.or_else(|| Some("Receiver declined transfer".to_string())),
                };
                let _ = app_clone.emit(EVENT_TRANSFER_DONE, &done);
            }
            Ok(other) => {
                let mut inner = state_clone.inner.lock().await;
                inner.transfer_control_tx = None;
                let done = TransferDoneEvent {
                    session_id,
                    role: Role::Sender,
                    success: false,
                    summary: None,
                    keyring_entries: 0,
                    queued_online: false,
                    rollback_script_path: None,
                    error: Some(format!("unexpected control frame from Receiver: {other:?}")),
                };
                let _ = app_clone.emit(EVENT_TRANSFER_DONE, &done);
            }
            Err(err) => {
                let mut inner = state_clone.inner.lock().await;
                inner.transfer_control_tx = None;
                let done = TransferDoneEvent {
                    session_id,
                    role: Role::Sender,
                    success: false,
                    summary: None,
                    keyring_entries: 0,
                    queued_online: false,
                    rollback_script_path: None,
                    error: Some(format!("connection lost waiting for confirmation: {err}")),
                };
                let _ = app_clone.emit(EVENT_TRANSFER_DONE, &done);
            }
        }
    });

    Ok(())
}

/// 10. Checks Receiver disk space, confirms the plan to Sender, runs `run_receiver`,
///     applies post-transfer path rewrites/permissions/lock cleanup, persists rollback
///     journal, and queues deferred online work when offline.
#[tauri::command]
pub async fn confirm_and_start_transfer(
    plan: Option<MigrationPlan>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let (resolved_plan, local_profile, sender_profile, session_id) = {
        let inner = state.inner.lock().await;
        let expected = inner
            .active_session_id
            .clone()
            .ok_or_else(|| "no paired session active".to_string())?;
        let chosen = plan
            .or_else(|| inner.current_plan.clone())
            .ok_or_else(|| "no migration plan received from Sender".to_string())?;
        if chosen.session_id != expected {
            return Err(format!(
                "plan session_id `{}` does not match active session `{expected}`",
                chosen.session_id
            ));
        }
        let local_profile = inner
            .local_profile
            .clone()
            .ok_or_else(|| "local system profile is not initialized".to_string())?;
        let sender_profile = inner
            .peer_profile
            .clone()
            .ok_or_else(|| "Sender profile is missing".to_string())?;
        (chosen, local_profile, sender_profile, expected)
    };

    let dest_home = PathBuf::from(&local_profile.home_dir);
    let available = query_available_space(&dest_home)
        .map_err(|err| format!("failed to query available disk space: {err}"))?;
    check_free_space(
        available,
        resolved_plan.total_selected_bytes,
        resolved_plan.backup_estimate_bytes,
    )
    .map_err(|err| {
        format!(
            "insufficient disk space: need {} bytes, available {} bytes (short by {} bytes)",
            err.required_bytes, err.available_bytes, err.shortfall_bytes
        )
    })?;

    let mut stream = {
        let mut inner = state.inner.lock().await;
        inner.current_plan = Some(resolved_plan.clone());
        inner
            .paired_stream
            .take()
            .ok_or_else(|| "paired transport stream is unavailable".to_string())?
    };

    if let Err(err) = write_control_frame(
        &mut stream,
        &ControlMessage::ConfirmTransfer {
            accepted: true,
            reason: None,
        },
    )
    .await
    {
        let mut inner = state.inner.lock().await;
        inner.paired_stream = Some(stream);
        return Err(format!("failed to confirm transfer to Sender: {err}"));
    }

    let (control_tx, control_rx) = watch::channel(TransferControl::Running);
    {
        let mut inner = state.inner.lock().await;
        inner.transfer_control_tx = Some(control_tx);
    }

    let state_clone = state.inner().clone();
    let app_clone = app.clone();
    tokio::spawn(async move {
        let backup_dir = default_backup_dir(&dest_home);
        let receiver_cfg = ReceiverConfig {
            session_id: session_id.clone(),
            local_hostname: local_profile.hostname.clone(),
            dest_home: dest_home.clone(),
            state_dir: state_clone.state_dir.clone(),
            backup_dir,
        };
        let app_progress = app_clone.clone();
        let transfer_res = run_receiver(&mut stream, receiver_cfg, control_rx, move |p| {
            let _ = app_progress.emit(EVENT_TRANSFER_PROGRESS, &p);
        })
        .await;

        let done = match transfer_res {
            Ok(summary) => {
                let mut keyring_entries = 0usize;
                if resolved_plan.include_keyring {
                    match read_control_frame(&mut stream).await {
                        Ok(ControlMessage::KeyringStatus { present: true, .. }) => {
                            match SecretServiceStore::connect(local_profile.keyring_backend).await {
                                Ok(store) => {
                                    match receive_keyring_entries(&store, &mut stream).await {
                                        Ok(count) => keyring_entries = count,
                                        Err(err) => {
                                            let _ = app_clone.emit(
                                                EVENT_TRANSFER_LOG,
                                                TransferLogEvent::warn(format!(
                                                    "Keyring import skipped: {err}"
                                                )),
                                            );
                                        }
                                    }
                                }
                                Err(err) => {
                                    let _ = app_clone.emit(
                                        EVENT_TRANSFER_LOG,
                                        TransferLogEvent::warn(format!(
                                            "Receiver keyring unavailable: {err}"
                                        )),
                                    );
                                }
                            }
                        }
                        Ok(ControlMessage::KeyringStatus {
                            present: false,
                            warning,
                        }) => {
                            if let Some(msg) = warning {
                                let _ =
                                    app_clone.emit(EVENT_TRANSFER_LOG, TransferLogEvent::warn(msg));
                            }
                        }
                        Ok(_) | Err(_) => {
                            let _ = app_clone.emit(
                                EVENT_TRANSFER_LOG,
                                TransferLogEvent::warn(
                                    "Keyring transfer skipped (no frame received).",
                                ),
                            );
                        }
                    }
                }

                // Post-transfer user-layer application on a blocking worker thread.
                let dest_home_post = dest_home.clone();
                let old_home = sender_profile.home_dir.clone();
                let new_home = local_profile.home_dir.clone();
                let post_logs = tokio::task::spawn_blocking(move || {
                    let mut logs = Vec::new();
                    if old_home != new_home {
                        match rewrite_home_user_files(&dest_home_post, &old_home, &new_home) {
                            Ok(n) => logs.push(TransferLogEvent::info(format!(
                                "Rewrote {n} path reference(s) for new home directory."
                            ))),
                            Err(err) => logs.push(TransferLogEvent::warn(format!(
                                "Path rewrite completed with warning: {err}"
                            ))),
                        }
                    }
                    if let Err(err) = enforce_sensitive_permissions(&dest_home_post) {
                        logs.push(TransferLogEvent::warn(format!(
                            "Permission enforcement warning: {err}"
                        )));
                    }
                    if let Ok(removed) = cleanup_lock_files(&dest_home_post) {
                        if removed > 0 {
                            logs.push(TransferLogEvent::info(format!(
                                "Cleaned up {removed} stale lock file(s)."
                            )));
                        }
                    }
                    refresh_desktop_caches();
                    logs
                })
                .await
                .unwrap_or_default();
                for log in post_logs {
                    let _ = app_clone.emit(EVENT_TRANSFER_LOG, &log);
                }

                // Write AppImage TTY rollback script when applicable.
                let rollback_script_path = std::env::var_os("APPIMAGE")
                    .filter(|v| !v.is_empty())
                    .and_then(|raw| {
                        write_appimage_rollback_script(&dest_home, Path::new(&raw), &session_id)
                            .ok()
                            .map(|p| p.to_string_lossy().into_owned())
                    });

                // Persist rollback journal so GUI and `linmove rollback` can undo this session.
                let journal = TransactionJournal {
                    session_id: session_id.clone(),
                    created_at_secs: now_unix_secs(),
                    user_home: local_profile.home_dir.clone(),
                    backups: summary.backups.clone(),
                    installed_flatpaks: Vec::new(),
                    dconf_snapshot_path: None,
                    system_journal_path: None,
                    appimage_rollback_script: rollback_script_path.clone(),
                };
                if let Err(err) = save_transaction_journal(&state_clone.state_dir, &journal) {
                    let _ = app_clone.emit(
                        EVENT_TRANSFER_LOG,
                        TransferLogEvent::warn(format!("Failed to save rollback journal: {err}")),
                    );
                }

                // Queue deferred online steps when offline.
                let needs_online = !resolved_plan.flatpaks.is_empty()
                    || has_system_ops_payload(&resolved_plan.system_ops);
                let mut queued_online = false;
                if needs_online {
                    let reachable = tokio::task::spawn_blocking(|| {
                        check_internet_reachable(
                            DEFAULT_CONNECTIVITY_ENDPOINTS,
                            Duration::from_secs(2),
                        )
                    })
                    .await
                    .unwrap_or(false);
                    if !reachable {
                        let pending = PendingOnlinePlan {
                            session_id: session_id.clone(),
                            created_at_secs: now_unix_secs(),
                            flatpaks: resolved_plan.flatpaks.clone(),
                            system_ops: resolved_plan.system_ops.clone(),
                        };
                        if let Ok(_path) = save_pending_online(&state_clone.state_dir, &pending) {
                            queued_online = true;
                            let _ = app_clone.emit(
                                EVENT_TRANSFER_LOG,
                                TransferLogEvent::info(format!(
                                    "Offline detected: queued online tasks. Run `linmove resume-online --session {session_id}` when back online."
                                )),
                            );
                        }
                    }
                }

                TransferDoneEvent {
                    session_id,
                    role: Role::Receiver,
                    success: true,
                    summary: Some(summary),
                    keyring_entries,
                    queued_online,
                    rollback_script_path,
                    error: None,
                }
            }
            Err(err) => TransferDoneEvent {
                session_id,
                role: Role::Receiver,
                success: false,
                summary: None,
                keyring_entries: 0,
                queued_online: false,
                rollback_script_path: None,
                error: Some(err.to_string()),
            },
        };

        {
            let mut inner = state_clone.inner.lock().await;
            inner.transfer_control_tx = None;
        }
        let _ = app_clone.emit(EVENT_TRANSFER_DONE, &done);
    });

    Ok(())
}

/// 11. Pauses the active transfer stream via `TransferControl::Paused`.
#[tauri::command]
pub async fn pause_transfer(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let tx = {
        let inner = state.inner.lock().await;
        inner
            .transfer_control_tx
            .clone()
            .ok_or_else(|| "no active transfer to pause".to_string())?
    };
    tx.send(TransferControl::Paused)
        .map_err(|_| "transfer task is no longer running".to_string())?;
    let _ = app.emit(
        EVENT_TRANSFER_LOG,
        TransferLogEvent::info("Transfer paused."),
    );
    Ok(())
}

/// 12. Resumes a paused transfer stream via `TransferControl::Running`.
#[tauri::command]
pub async fn resume_transfer(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let tx = {
        let inner = state.inner.lock().await;
        inner
            .transfer_control_tx
            .clone()
            .ok_or_else(|| "no active transfer to resume".to_string())?
    };
    tx.send(TransferControl::Running)
        .map_err(|_| "transfer task is no longer running".to_string())?;
    let _ = app.emit(
        EVENT_TRANSFER_LOG,
        TransferLogEvent::info("Transfer resumed."),
    );
    Ok(())
}

/// 13. Executes privileged Receiver operations via `pkexec /usr/libexec/linmove-helper --apply`
///     or writes the fallback `~/linmove-system-apply.sh` script.
#[tauri::command]
pub async fn execute_system_layer(
    plan: SystemOpsPlan,
    state: State<'_, AppState>,
) -> Result<SystemLayerResult, String> {
    let is_appimage = is_appimage_runtime();
    let polkit_active = detect_polkit_agent_active();
    let mode = detect_elevation_mode(is_appimage, polkit_active);
    let force_script = mode == ElevationMode::GeneratedScript;
    let home_dir = resolve_home_dir();
    let state_dir = state.state_dir.clone();

    let result = tokio::task::spawn_blocking(move || {
        let res = apply_system_layer_with_mode(&plan, &home_dir, false, force_script)?;
        if res.mode == ElevationMode::PkexecHelper && res.applied {
            if let Ok(mut journal) = load_transaction_journal(&state_dir, &plan.session_id) {
                journal.system_journal_path = Some(format!(
                    "{SYSTEM_TRANSACTIONS_DIR}/{}.json",
                    plan.session_id
                ));
                let _ = save_transaction_journal(&state_dir, &journal);
            }
        }
        Ok::<SystemLayerResult, String>(res)
    })
    .await
    .map_err(|err| format!("system layer task panicked: {err}"))??;

    Ok(result)
}

/// 14. Rolls back the user layer (and system layer via `pkexec` when recorded and not dry-run).
#[tauri::command]
pub async fn rollback_session(
    session_id: String,
    dry_run: bool,
    state: State<'_, AppState>,
) -> Result<RollbackReport, String> {
    let state_dir = state.state_dir.clone();
    tokio::task::spawn_blocking(move || {
        let journal = load_transaction_journal(&state_dir, &session_id)
            .map_err(|err| format!("failed to load rollback journal `{session_id}`: {err}"))?;
        let report = rollback_user_layer(&journal, dry_run)
            .map_err(|err| format!("rollback failed for `{session_id}`: {err}"))?;
        if !dry_run && journal.system_journal_path.is_some() {
            invoke_system_rollback(&session_id, false)
                .map_err(|err| format!("system rollback failed for `{session_id}`: {err}"))?;
        }
        Ok(report)
    })
    .await
    .map_err(|err| format!("rollback task panicked: {err}"))?
}

/// 15. Executes a queued offline session's Flatpak installs and system ops, marking it completed
///     when all automated operations succeed.
#[tauri::command]
pub async fn resume_online_session(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<ResumeOnlineResult, String> {
    let state_dir = state.state_dir.clone();
    let home_dir = resolve_home_dir();
    let force_script = detect_elevation_mode(is_appimage_runtime(), detect_polkit_agent_active())
        == ElevationMode::GeneratedScript;

    tokio::task::spawn_blocking(move || {
        let plans = load_pending_online(&state_dir)
            .map_err(|err| format!("failed to load pending online plans: {err}"))?;
        let plan = plans
            .into_iter()
            .find(|p| p.session_id == session_id)
            .ok_or_else(|| format!("pending online session `{session_id}` not found"))?;

        let mut logs = Vec::new();
        let flatpaks_installed = if !plan.flatpaks.is_empty() {
            let installed = run_flatpak_installs(&plan.flatpaks)?;
            logs.push(format!("Installed {} Flatpak app(s).", installed.len()));
            installed
        } else {
            Vec::new()
        };

        let mut completed = true;
        let system_layer = if has_system_ops_payload(&plan.system_ops) {
            let res =
                apply_system_layer_with_mode(&plan.system_ops, &home_dir, false, force_script)?;
            logs.push(res.message.clone());
            if res.mode == ElevationMode::PkexecHelper && res.applied {
                if let Ok(mut journal) = load_transaction_journal(&state_dir, &session_id) {
                    journal.system_journal_path =
                        Some(format!("{SYSTEM_TRANSACTIONS_DIR}/{session_id}.json"));
                    let _ = save_transaction_journal(&state_dir, &journal);
                }
            } else {
                completed = false;
            }
            Some(res)
        } else {
            None
        };

        if completed {
            mark_pending_online_completed(&state_dir, &session_id)
                .map_err(|err| format!("failed to clear pending session `{session_id}`: {err}"))?;
            logs.push(format!("Session `{session_id}` marked completed."));
        }

        Ok(ResumeOnlineResult {
            session_id,
            flatpaks_installed,
            system_layer,
            completed,
            logs,
        })
    })
    .await
    .map_err(|err| format!("resume-online task panicked: {err}"))?
}

async fn ensure_local_profile(state: &State<'_, AppState>) -> Result<SystemProfile, String> {
    if let Some(existing) = state.inner.lock().await.local_profile.clone() {
        return Ok(existing);
    }
    let profile = tokio::task::spawn_blocking(probe_local_system_profile)
        .await
        .map_err(|err| format!("failed to probe local system profile: {err}"))?;
    state.inner.lock().await.local_profile = Some(profile.clone());
    Ok(profile)
}

async fn cancel_active_pairing(state: &State<'_, AppState>) {
    let (cancel_tx, task) = {
        let mut inner = state.inner.lock().await;
        (inner.pairing_cancel_tx.take(), inner.pairing_task.take())
    };
    if let Some(tx) = cancel_tx {
        let _ = tx.send(true);
    }
    if let Some(task) = task {
        task.abort();
        let _ = task.await;
    }
}

async fn run_receiver_pairing_loop(
    listener: TcpListener,
    pin_gate: Arc<Mutex<PinGate>>,
    local_profile: SystemProfile,
    app: AppHandle,
    state: AppState,
    cancel_rx: &mut watch::Receiver<bool>,
) {
    loop {
        let accept_res = tokio::select! {
            res = listener.accept() => res,
            _ = cancel_rx.changed() => return,
        };
        let Ok((tcp, _peer_addr)) = accept_res else {
            return;
        };

        let pair_res = tokio::select! {
            res = pair_as_receiver(tcp, Arc::clone(&pin_gate)) => res,
            _ = cancel_rx.changed() => return,
        };

        match pair_res {
            Ok(channel) => {
                let session_id = derive_session_id(&channel.session_id_seed());
                let mut stream = box_paired_stream(channel);

                let sender_profile = match read_control_frame(&mut stream).await {
                    Ok(ControlMessage::Profile { profile }) => *profile,
                    _ => continue,
                };
                if write_control_frame(
                    &mut stream,
                    &ControlMessage::Profile {
                        profile: Box::new(local_profile.clone()),
                    },
                )
                .await
                .is_err()
                {
                    continue;
                }

                let peer_hostname = sender_profile.hostname.clone();
                let paired_event = PairingStatusEvent {
                    status: "paired".to_string(),
                    role: Role::Receiver,
                    session_id: Some(session_id.clone()),
                    pin: None,
                    remaining_attempts: None,
                    expires_in_secs: None,
                    peer_hostname: Some(peer_hostname),
                    message: Some("Paired with Sender. Waiting for migration plan...".to_string()),
                };
                let _ = app.emit(EVENT_PAIRING_STATUS, &paired_event);

                let plan_msg = tokio::select! {
                    res = read_control_frame(&mut stream) => res,
                    _ = cancel_rx.changed() => return,
                };

                if let Ok(ControlMessage::SubmitPlan { plan }) = plan_msg {
                    if plan.session_id != session_id {
                        let _ = app.emit(
                            EVENT_TRANSFER_LOG,
                            TransferLogEvent::error("Rejected plan with mismatched session ID."),
                        );
                        continue;
                    }
                    let plan_val = *plan;
                    {
                        let mut inner = state.inner.lock().await;
                        inner.peer_profile = Some(sender_profile);
                        inner.active_session_id = Some(session_id);
                        inner.current_plan = Some(plan_val.clone());
                        inner.paired_stream = Some(stream);
                    }
                    let _ = app.emit(EVENT_PLAN_READY, &plan_val);
                    return;
                }
            }
            Err(CryptoError::AuthenticationFailed { outcome }) => {
                let (status, pin, remaining, msg) = {
                    let gate = pin_gate.lock().await;
                    match outcome {
                        PinGateOutcome::RetryAllowed { remaining } => (
                            "retry_required",
                            Some(gate.current_pin().to_string()),
                            Some(remaining),
                            format!("Invalid PIN attempt. {remaining} attempt(s) remaining."),
                        ),
                        PinGateOutcome::Rotated => (
                            "pin_rotated",
                            Some(gate.current_pin().to_string()),
                            Some(MAX_PIN_ATTEMPTS),
                            "PIN rotated after 5 failed attempts.".to_string(),
                        ),
                    }
                };
                let event = PairingStatusEvent {
                    status: status.to_string(),
                    role: Role::Receiver,
                    session_id: None,
                    pin,
                    remaining_attempts: remaining,
                    expires_in_secs: Some(DEFAULT_PIN_TTL.as_secs()),
                    peer_hostname: None,
                    message: Some(msg),
                };
                let _ = app.emit(EVENT_PAIRING_STATUS, &event);
            }
            Err(CryptoError::PinExpired) => {
                let (pin, remaining) = {
                    let gate = pin_gate.lock().await;
                    (gate.current_pin().to_string(), gate.remaining_attempts())
                };
                let event = PairingStatusEvent {
                    status: "pin_rotated".to_string(),
                    role: Role::Receiver,
                    session_id: None,
                    pin: Some(pin),
                    remaining_attempts: Some(remaining),
                    expires_in_secs: Some(DEFAULT_PIN_TTL.as_secs()),
                    peer_hostname: None,
                    message: Some("PIN expired and was rotated.".to_string()),
                };
                let _ = app.emit(EVENT_PAIRING_STATUS, &event);
            }
            Err(CryptoError::RateLimited) => {
                let event = PairingStatusEvent {
                    status: "rate_limited".to_string(),
                    role: Role::Receiver,
                    session_id: None,
                    pin: None,
                    remaining_attempts: Some(0),
                    expires_in_secs: None,
                    peer_hostname: None,
                    message: Some("Too many concurrent pairing attempts.".to_string()),
                };
                let _ = app.emit(EVENT_PAIRING_STATUS, &event);
            }
            Err(_) => {
                // Transient disconnect or aborted handshake; remain listening for next peer.
            }
        }
    }
}
