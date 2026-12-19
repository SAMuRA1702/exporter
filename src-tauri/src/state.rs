//! Shared application state, typed IPC DTOs, control wire framing, and runtime helpers.

use std::fmt;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use linmove_core::discovery::{AdvertiseHandle, BrowseHandle, DiscoveredPeer, TRANSFER_TCP_PORT};
use linmove_core::hardware::probe_local_gpus;
use linmove_core::model::{
    ElevationMode, FirewallStatus, FlatpakApp, GpuVendor, MigrationPlan, PendingOnlinePlan, Role,
    RunningAppWarning, SystemOpsPlan, SystemProfile,
};
use linmove_core::privileged::{validate_system_ops_plan, write_apply_script};
use linmove_core::rollback::{TransactionSummary, LINMOVE_HELPER_PATH};
use linmove_core::transfer::{TransferControl, TransferSummary};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{watch, Mutex};

/// Maximum accepted JSON payload size for a single TLS control frame (16 MiB).
pub const MAX_CONTROL_FRAME_BYTES: usize = 16 * 1024 * 1024;

// Tauri event names shared between backend emitters and the Task 11 frontend bridge.
pub const EVENT_DISCOVERY_PEER: &str = "discovery://peer";
pub const EVENT_PAIRING_STATUS: &str = "pairing://status";
pub const EVENT_PLAN_READY: &str = "plan://ready";
pub const EVENT_TRANSFER_PROGRESS: &str = "transfer://progress";
pub const EVENT_TRANSFER_LOG: &str = "transfer://log";
pub const EVENT_TRANSFER_DONE: &str = "transfer://done";

/// Boxed bidirectional async byte stream wrapping a paired TLS 1.3 channel.
pub trait AsyncByteStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> AsyncByteStream for T {}
pub type BoxedPairedStream = Box<dyn AsyncByteStream>;

/// Initial state payload returned by `get_initial_state`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct InitialStateResponse {
    pub profile: SystemProfile,
    pub firewall: FirewallStatus,
    pub elevation_mode: ElevationMode,
    pub is_appimage: bool,
    pub transactions: Vec<TransactionSummary>,
    pub pending_online: Vec<PendingOnlinePlan>,
    pub active_session_id: Option<String>,
    pub current_plan: Option<MigrationPlan>,
    pub state_dir: String,
}

/// Payload emitted on `pairing://status` and returned by `start_pairing` / `submit_pin`.
///
/// `Debug` redacts `pin` so pairing secrets never leak into logs.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PairingStatusEvent {
    pub status: String,
    pub role: Role,
    pub session_id: Option<String>,
    pub pin: Option<String>,
    pub remaining_attempts: Option<u8>,
    pub expires_in_secs: Option<u64>,
    pub peer_hostname: Option<String>,
    pub message: Option<String>,
}

impl fmt::Debug for PairingStatusEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingStatusEvent")
            .field("status", &self.status)
            .field("role", &self.role)
            .field("session_id", &self.session_id)
            .field("pin", &self.pin.as_ref().map(|_| "[REDACTED]"))
            .field("remaining_attempts", &self.remaining_attempts)
            .field("expires_in_secs", &self.expires_in_secs)
            .field("peer_hostname", &self.peer_hostname)
            .field("message", &self.message)
            .finish()
    }
}

/// Log entry emitted on `transfer://log`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct TransferLogEvent {
    pub level: String,
    pub message: String,
    pub timestamp_secs: i64,
}

impl TransferLogEvent {
    pub fn info(message: impl Into<String>) -> Self {
        Self {
            level: "info".to_string(),
            message: message.into(),
            timestamp_secs: now_unix_secs(),
        }
    }

    pub fn warn(message: impl Into<String>) -> Self {
        Self {
            level: "warn".to_string(),
            message: message.into(),
            timestamp_secs: now_unix_secs(),
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            level: "error".to_string(),
            message: message.into(),
            timestamp_secs: now_unix_secs(),
        }
    }
}

/// Completion event emitted on `transfer://done`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct TransferDoneEvent {
    pub session_id: String,
    pub role: Role,
    pub success: bool,
    pub summary: Option<TransferSummary>,
    pub keyring_entries: usize,
    pub queued_online: bool,
    pub rollback_script_path: Option<String>,
    pub error: Option<String>,
}

/// Result returned by `close_running_apps`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CloseAppsResult {
    pub terminated_pids: Vec<u32>,
    pub remaining: Vec<RunningAppWarning>,
}

/// Result returned by `execute_system_layer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SystemLayerResult {
    pub mode: ElevationMode,
    pub applied: bool,
    pub script_path: Option<String>,
    pub message: String,
}

/// Result returned by `resume_online_session`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResumeOnlineResult {
    pub session_id: String,
    pub flatpaks_installed: Vec<String>,
    pub system_layer: Option<SystemLayerResult>,
    pub completed: bool,
    pub logs: Vec<String>,
}

/// Pre-transfer control frames exchanged over the paired TLS 1.3 stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    Profile {
        profile: Box<SystemProfile>,
    },
    SubmitPlan {
        plan: Box<MigrationPlan>,
    },
    ConfirmTransfer {
        accepted: bool,
        reason: Option<String>,
    },
    KeyringStatus {
        present: bool,
        warning: Option<String>,
    },
}

/// Active discovery handle (either browsing as Sender or advertising as Receiver).
pub enum ActiveDiscovery {
    Browsing {
        handle: BrowseHandle,
        forward_task: tokio::task::JoinHandle<()>,
    },
    Advertising {
        handle: AdvertiseHandle,
    },
}

impl ActiveDiscovery {
    pub async fn stop(self) {
        match self {
            Self::Browsing {
                handle,
                forward_task,
            } => {
                handle.stop().await;
                forward_task.abort();
                let _ = forward_task.await;
            }
            Self::Advertising { handle } => {
                handle.stop().await;
            }
        }
    }
}

/// Shared mutable runtime state managed by Tauri (`app.manage(AppState::new(...))`).
#[derive(Clone)]
pub struct AppState {
    pub inner: Arc<Mutex<AppStateInner>>,
    pub transfer_port: u16,
    pub state_dir: PathBuf,
}

pub struct AppStateInner {
    pub role: Option<Role>,
    pub local_profile: Option<SystemProfile>,
    pub peer_profile: Option<SystemProfile>,
    pub selected_peer: Option<DiscoveredPeer>,
    pub selected_peer_addr: Option<SocketAddr>,
    pub active_session_id: Option<String>,
    pub current_plan: Option<MigrationPlan>,
    pub paired_stream: Option<BoxedPairedStream>,
    pub discovery: Option<ActiveDiscovery>,
    pub pairing_cancel_tx: Option<watch::Sender<bool>>,
    pub pairing_task: Option<tokio::task::JoinHandle<()>>,
    pub transfer_control_tx: Option<watch::Sender<TransferControl>>,
}

impl AppState {
    pub fn new(state_dir: PathBuf) -> Self {
        Self::with_port(state_dir, TRANSFER_TCP_PORT)
    }

    pub fn with_port(state_dir: PathBuf, transfer_port: u16) -> Self {
        Self {
            inner: Arc::new(Mutex::new(AppStateInner {
                role: None,
                local_profile: None,
                peer_profile: None,
                selected_peer: None,
                selected_peer_addr: None,
                active_session_id: None,
                current_plan: None,
                paired_stream: None,
                discovery: None,
                pairing_cancel_tx: None,
                pairing_task: None,
                transfer_control_tx: None,
            })),
            transfer_port,
            state_dir,
        }
    }
}

/// Current Unix timestamp in seconds.
pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Derives a safe, deterministic session ID from the 32-byte SPAKE2/TLS binding seed.
pub fn derive_session_id(seed: &[u8; 32]) -> String {
    let mut out = String::with_capacity(5 + 16);
    out.push_str("sess-");
    for byte in &seed[..8] {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Writes a length-prefixed JSON [`ControlMessage`] over an encrypted TLS stream.
pub async fn write_control_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &ControlMessage,
) -> io::Result<()> {
    let payload = serde_json::to_vec(msg)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    if payload.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "control frame length {} exceeds limit {MAX_CONTROL_FRAME_BYTES}",
                payload.len()
            ),
        ));
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len_be).await?;
    writer.write_all(&payload).await?;
    writer.flush().await
}

/// Reads a bounded length-prefixed JSON [`ControlMessage`] from an encrypted TLS stream.
pub async fn read_control_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<ControlMessage> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_CONTROL_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid control frame length {frame_len} (max {MAX_CONTROL_FRAME_BYTES})"),
        ));
    }
    let mut buf = vec![0u8; frame_len];
    reader.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

/// Returns `true` when `plan` carries any privileged system operations.
pub fn has_system_ops_payload(plan: &SystemOpsPlan) -> bool {
    !plan.install_packages.is_empty()
        || !plan.install_snaps.is_empty()
        || !plan.hosts_entries.is_empty()
        || !plan.cups_printers.is_empty()
        || !plan.add_groups.is_empty()
        || plan.enable_ntsync
        || plan.set_vm_max_map_count
        || plan.wifi_powersave_disable
        || !plan.dns_servers.is_empty()
        || plan.install_gpu_driver.is_some()
}

/// Returns `true` when running inside an AppImage container (`$APPIMAGE` non-empty).
pub fn is_appimage_runtime() -> bool {
    std::env::var_os("APPIMAGE").is_some_and(|v| !v.is_empty())
}

/// Best-effort check for an active desktop Polkit authentication agent and installed helper.
pub fn detect_polkit_agent_active() -> bool {
    if !Path::new(LINMOVE_HELPER_PATH).exists() {
        return false;
    }
    let has_display = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    if !has_display {
        return false;
    }

    const AGENT_COMMS: &[&str] = &[
        "polkit-kde-auth",
        "polkit-gnome-au",
        "polkit-mate-aut",
        "mate-polkit",
        "lxqt-policykit-",
        "xfce-polkit",
        "hyprpolkitagent",
        "gnome-shell",
    ];

    let Ok(entries) = std::fs::read_dir("/proc") else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name
            .to_str()
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
            let trimmed = comm.trim();
            if AGENT_COMMS.contains(&trimmed) {
                return true;
            }
        }
    }
    false
}

/// Pure decision helper determining whether to set `WEBKIT_DISABLE_DMABUF_RENDERER=1`.
///
/// Only activates when the env var is currently unset, a Wayland session is detected,
/// and an NVIDIA GPU/driver is present.
pub fn should_disable_dmabuf_renderer(
    existing_env: Option<&str>,
    is_wayland: bool,
    has_nvidia: bool,
) -> bool {
    existing_env.is_none() && is_wayland && has_nvidia
}

/// Applies the Wayland + NVIDIA WebKitGTK DMA-BUF fallback if unset.
///
/// Must only be called in GUI mode before GTK/WebKit initializes.
pub fn apply_webkit_wayland_nvidia_fallback() {
    let existing = std::env::var("WEBKIT_DISABLE_DMABUF_RENDERER").ok();
    let is_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var("XDG_SESSION_TYPE").is_ok_and(|v| v.eq_ignore_ascii_case("wayland"));
    let has_nvidia = Path::new("/proc/driver/nvidia/version").exists()
        || probe_local_gpus()
            .iter()
            .any(|gpu| gpu.vendor == GpuVendor::Nvidia);

    if should_disable_dmabuf_renderer(existing.as_deref(), is_wayland, has_nvidia) {
        // Called strictly on the main thread before spawning Tokio/GTK threads.
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
    }
}

/// Executes non-interactive Flatpak installs via argv-only `Command` calls.
pub fn run_flatpak_installs(apps: &[FlatpakApp]) -> Result<Vec<String>, String> {
    let cmds = linmove_core::apps_adapter::flatpak_install_commands(apps, false);
    let mut installed = Vec::with_capacity(apps.len());
    for (app, argv) in apps.iter().zip(cmds.iter()) {
        let Some((program, args)) = argv.split_first() else {
            continue;
        };
        let output = Command::new(program)
            .args(args)
            .output()
            .map_err(|err| format!("failed to launch `{program}` for `{}`: {err}", app.id))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "flatpak install failed for `{}` (exit {}): {}",
                app.id,
                output.status,
                stderr.trim()
            ));
        }
        installed.push(app.id.clone());
    }
    Ok(installed)
}

/// Applies `plan` via `pkexec` (GUI) or `sudo` (CLI) piped to `/usr/libexec/linmove-helper --apply`,
/// or writes `~/linmove-system-apply.sh` when helper elevation is unavailable.
pub fn apply_system_layer_with_mode(
    plan: &SystemOpsPlan,
    home_dir: &Path,
    use_sudo: bool,
    force_script: bool,
) -> Result<SystemLayerResult, String> {
    validate_system_ops_plan(plan)
        .map_err(|err| format!("invalid system operations plan: {err}"))?;

    let helper_available = Path::new(LINMOVE_HELPER_PATH).exists();
    if force_script || !helper_available {
        let path = write_apply_script(home_dir, plan, &plan.session_id)
            .map_err(|err| format!("failed to write apply script: {err}"))?;
        let display = path.to_string_lossy().into_owned();
        return Ok(SystemLayerResult {
            mode: ElevationMode::GeneratedScript,
            applied: false,
            script_path: Some(display.clone()),
            message: format!(
                "Generated fallback script at {display}. Run `sudo \"{display}\"` to apply system changes."
            ),
        });
    }

    let payload = serde_json::to_vec(plan)
        .map_err(|err| format!("failed to serialize system operations plan: {err}"))?;
    let elevator = if use_sudo { "sudo" } else { "pkexec" };

    let mut child = Command::new(elevator)
        .args([LINMOVE_HELPER_PATH, "--apply"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to invoke `{elevator} {LINMOVE_HELPER_PATH}`: {err}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&payload)
            .map_err(|err| format!("failed to write SystemOpsPlan to helper stdin: {err}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed waiting for `{elevator} {LINMOVE_HELPER_PATH}`: {err}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let msg = if stderr.trim().is_empty() {
            format!("helper exited with status {}", output.status)
        } else {
            stderr.trim().to_string()
        };
        return Err(format!("system layer apply failed: {msg}"));
    }

    Ok(SystemLayerResult {
        mode: ElevationMode::PkexecHelper,
        applied: true,
        script_path: None,
        message: format!(
            "Applied system operations for session `{}` via {elevator} {LINMOVE_HELPER_PATH}.",
            plan.session_id
        ),
    })
}

/// Resolves the current user's home directory from `$HOME`, falling back to `state_dir`.
pub fn resolve_home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Helper verifying `PairedChannel` stream boxing compiles cleanly without adding `tokio-rustls`.
pub fn box_paired_stream(channel: linmove_core::crypto::PairedChannel) -> BoxedPairedStream {
    Box::new(channel.into_stream())
}

/// Connects a TCP stream to `addr` with a 10-second timeout.
pub async fn connect_peer_tcp(addr: SocketAddr) -> io::Result<TcpStream> {
    tokio::time::timeout(std::time::Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connection to peer timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use linmove_core::model::{DeKind, DistroFamily};

    #[test]
    fn dmabuf_fallback_respects_existing_env_and_requires_wayland_plus_nvidia() {
        assert!(should_disable_dmabuf_renderer(None, true, true));
        assert!(!should_disable_dmabuf_renderer(Some("0"), true, true));
        assert!(!should_disable_dmabuf_renderer(Some("1"), true, true));
        assert!(!should_disable_dmabuf_renderer(None, false, true));
        assert!(!should_disable_dmabuf_renderer(None, true, false));
    }

    #[test]
    fn derive_session_id_is_deterministic_and_safe() {
        let seed = [0xab_u8; 32];
        let id = derive_session_id(&seed);
        assert_eq!(id, "sess-abababababababab");
        assert!(linmove_core::privileged::validate_session_id(&id).is_ok());
    }

    #[test]
    fn pairing_status_debug_redacts_pin() {
        let event = PairingStatusEvent {
            status: "awaiting_peer".to_string(),
            role: Role::Receiver,
            session_id: None,
            pin: Some("123456".to_string()),
            remaining_attempts: Some(5),
            expires_in_secs: Some(300),
            peer_hostname: None,
            message: None,
        };
        let debug = format!("{event:?}");
        assert!(!debug.contains("123456"), "PIN leaked in Debug: {debug}");
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn has_system_ops_payload_detects_empty_vs_populated_plan() {
        let mut plan = SystemOpsPlan::empty("sess-001".to_string());
        assert!(!has_system_ops_payload(&plan));
        plan.install_packages.push("git".to_string());
        assert!(has_system_ops_payload(&plan));
    }

    #[tokio::test]
    async fn control_frame_round_trips_profile_and_rejects_oversize_header() {
        let (mut tx, mut rx) = tokio::io::duplex(64 * 1024);
        let profile = SystemProfile::sample_for_test(DistroFamily::DebianApt, DeKind::Gnome);
        let msg = ControlMessage::Profile {
            profile: Box::new(profile.clone()),
        };
        write_control_frame(&mut tx, &msg).await.unwrap();
        let decoded = read_control_frame(&mut rx).await.unwrap();
        match decoded {
            ControlMessage::Profile { profile: got } => assert_eq!(*got, profile),
            other => panic!("unexpected decoded message: {other:?}"),
        }

        let too_large = ((MAX_CONTROL_FRAME_BYTES as u32) + 1).to_be_bytes();
        tx.write_all(&too_large).await.unwrap();
        let err = read_control_frame(&mut rx).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
