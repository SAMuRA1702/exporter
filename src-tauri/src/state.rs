//! Shared application state, typed IPC DTOs, control wire framing, and runtime helpers.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use linmove_core::de_adapter::{generate_kde_next_login_unit, stage_kde_configs};
use linmove_core::discovery::{AdvertiseHandle, BrowseHandle, DiscoveredPeer, TRANSFER_TCP_PORT};
use linmove_core::hardware::probe_local_gpus;
use linmove_core::keyring::{send_keyring_entries, KeyringError, KeyringStore, SecretEntry};
use linmove_core::model::{
    ElevationMode, FirewallStatus, FlatpakApp, GpuVendor, KeyringBackend, MigrationPlan,
    PeerComparison, PendingOnlinePlan, Role, RunningAppWarning, SystemOpsPlan, SystemProfile,
    TransactionJournal,
};
use linmove_core::offline::{
    is_valid_flatpak_id, load_pending_online, mark_pending_online_completed, save_pending_online,
};
use linmove_core::privileged::{
    detect_elevation_mode, validate_session_id, validate_system_ops_plan, write_apply_script,
    SYSTEM_TRANSACTIONS_DIR,
};
use linmove_core::rollback::{
    load_transaction_journal, rollback_user_layer, save_transaction_journal,
    write_appimage_rollback_script, RollbackError, RollbackReport, TransactionSummary,
    LINMOVE_HELPER_PATH, MAX_DCONF_SNAPSHOT_BYTES,
};
use linmove_core::safety::{check_excluded, detect_running_locked_apps, validate_target_path};
use linmove_core::transfer::{TransferControl, TransferSummary};
use nix::fcntl::OFlag;
use nix::sys::signal::{kill, Signal};
use nix::unistd::{getuid, Pid};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{watch, Mutex};
use zeroize::Zeroizing;

/// Maximum accepted JSON payload size for a single TLS control frame (16 MiB).
pub const MAX_CONTROL_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum accepted JSON payload size piped to `linmove-helper --apply` stdin (4 MiB).
pub const MAX_HELPER_STDIN_BYTES: usize = 4 * 1024 * 1024;

/// Strict allowlist of application IDs that `close_running_apps` is permitted to signal.
///
/// Mirrors `KNOWN_LOCKED_APPS` aliases in `linmove_core::safety`.
pub const ALLOWED_LOCKED_APP_IDS: &[&str] = &[
    "google-chrome",
    "google-chrome-stable",
    "google-chrome-beta",
    "google-chrome-unstable",
    "com.google.chrome",
    "chromium",
    "chromium-browser",
    "org.chromium.chromium",
    "ungoogled-chromium",
    "firefox",
    "firefox-esr",
    "org.mozilla.firefox",
    "thunderbird",
    "org.mozilla.thunderbird",
    "telegram",
    "telegram-desktop",
    "org.telegram.desktop",
    "discord",
    "com.discordapp.discord",
    "vesktop",
    "dev.vencord.vesktop",
    "steam",
    "com.valvesoftware.steam",
    "signal-desktop",
    "signal",
    "org.signal.signal",
    "slack",
    "com.slack.slack",
    "brave",
    "brave-browser",
    "com.brave.browser",
    "vivaldi",
    "vivaldi-stable",
    "com.vivaldi.vivaldi",
    "obsidian",
    "md.obsidian.obsidian",
    "element-desktop",
    "element",
    "im.riot.riot",
];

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
    #[serde(default)]
    pub comparison: Option<PeerComparison>,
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
            .field("has_comparison", &self.comparison.is_some())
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
    pub warnings: Vec<String>,
}

/// Structured result returned by `rollback_session`, preserving completed user-layer
/// actions when system-layer rollback requires manual execution or fails.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RollbackSessionResponse {
    pub user_report: RollbackReport,
    pub system_rolled_back: bool,
    pub manual_command: Option<String>,
    pub system_error: Option<String>,
    pub rollback_script_path: Option<String>,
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
        #[serde(default)]
        resume_session_id: Option<String>,
    },
    SubmitPlan {
        plan: Box<MigrationPlan>,
        #[serde(default)]
        dconf_dump: Option<String>,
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
    pub pending_dconf_dump: Option<String>,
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
                pending_dconf_dump: None,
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

/// Negotiates a persistent session ID between Sender and Receiver:
/// reuses `sender_offer` only if it passes `validate_session_id` AND matches an incomplete
/// session known to Receiver; otherwise falls back to the freshly `derived` session ID.
pub fn negotiate_session_id(
    derived: &str,
    sender_offer: Option<&str>,
    receiver_sessions: &[String],
) -> String {
    if let Some(offer) = sender_offer {
        if validate_session_id(offer).is_ok() && receiver_sessions.iter().any(|s| s == offer) {
            return offer.to_string();
        }
    }
    derived.to_string()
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

/// Filters selected Flatpak apps down to only those not already installed on Receiver.
pub fn filter_missing_flatpaks(
    selected: &[FlatpakApp],
    installed_on_receiver: &[FlatpakApp],
) -> Vec<FlatpakApp> {
    let installed_ids: HashSet<&str> = installed_on_receiver
        .iter()
        .map(|app| app.id.as_str())
        .collect();
    selected
        .iter()
        .filter(|app| !installed_ids.contains(app.id.as_str()))
        .cloned()
        .collect()
}

/// Executes non-interactive Flatpak installs via argv-only `Command` calls,
/// strictly validating every application ID before constructing or running commands.
pub fn run_flatpak_installs(apps: &[FlatpakApp]) -> Result<Vec<String>, String> {
    for app in apps {
        if !is_valid_flatpak_id(&app.id) {
            return Err(format!("invalid Flatpak application ID `{}`", app.id));
        }
    }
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

    let payload = serde_json::to_vec(plan)
        .map_err(|err| format!("failed to serialize system operations plan: {err}"))?;
    if payload.len() > MAX_HELPER_STDIN_BYTES {
        return Err(format!(
            "system operations plan JSON ({} bytes) exceeds helper stdin limit ({MAX_HELPER_STDIN_BYTES} bytes)",
            payload.len()
        ));
    }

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
            warnings: Vec::new(),
        });
    }

    let elevator = if use_sudo { "sudo" } else { "pkexec" };
    let mut child = Command::new(elevator)
        .args([LINMOVE_HELPER_PATH, "--apply"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to invoke `{elevator} {LINMOVE_HELPER_PATH}`: {err}"))?;

    let write_err = child.stdin.take().and_then(|mut stdin| {
        stdin
            .write_all(&payload)
            .err()
            .map(|err| format!("failed to write SystemOpsPlan to helper stdin: {err}"))
    });

    // Always reap the child process even when stdin write failed to avoid zombies
    // and to capture any real stderr emitted by pkexec / linmove-helper.
    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed waiting for `{elevator} {LINMOVE_HELPER_PATH}`: {err}"))?;

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if let Some(w_err) = write_err {
        return Err(if stderr.is_empty() {
            format!("system layer apply failed: {w_err}")
        } else {
            format!("system layer apply failed: {w_err}; helper stderr: {stderr}")
        });
    }

    if !output.status.success() {
        let msg = if stderr.is_empty() {
            format!("helper exited with status {}", output.status)
        } else {
            stderr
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
        warnings: Vec::new(),
    })
}

/// Pure helper resolving `$HOME` without falling back to `"/"`.
pub fn resolve_home_dir_from(raw: Option<&OsStr>) -> Result<PathBuf, String> {
    match raw.filter(|v| !v.is_empty()) {
        Some(value) => Ok(PathBuf::from(value)),
        None => Err("HOME environment variable is not set or empty".to_string()),
    }
}

/// Resolves the current user's home directory from `$HOME`, failing explicitly if unset/empty.
pub fn resolve_home_dir() -> Result<PathBuf, String> {
    resolve_home_dir_from(std::env::var_os("HOME").as_deref())
}

/// Extracts allowlisted locked-app IDs referenced by `plan` so live process warnings can be computed.
pub fn collect_known_app_ids_from_plan(plan: &MigrationPlan) -> Vec<String> {
    let mut found = Vec::new();
    let mut push_unique = |candidate: &str| {
        let norm = candidate.trim().to_ascii_lowercase();
        if ALLOWED_LOCKED_APP_IDS.contains(&norm.as_str()) && !found.iter().any(|x| x == &norm) {
            found.push(norm);
        }
    };

    for app in plan.flatpaks.iter().chain(plan.heavy_flatpaks.iter()) {
        push_unique(&app.id);
    }
    for snap in &plan.snaps {
        push_unique(&snap.name);
    }
    for appimage in &plan.appimages {
        push_unique(&appimage.name);
    }

    const PATH_MAPPINGS: &[(&str, &str)] = &[
        ("google-chrome", "google-chrome"),
        ("chromium", "chromium"),
        ("ungoogled-chromium", "ungoogled-chromium"),
        ("firefox", "firefox"),
        ("thunderbird", "thunderbird"),
        ("telegramdesktop", "telegram-desktop"),
        ("discord", "discord"),
        ("vesktop", "vesktop"),
        ("steam", "steam"),
        (".steam", "steam"),
        ("signal", "signal-desktop"),
        ("slack", "slack"),
        ("bravesoftware", "brave-browser"),
        ("brave-browser", "brave-browser"),
        ("vivaldi", "vivaldi"),
        ("obsidian", "obsidian"),
        ("element", "element-desktop"),
    ];

    for item in &plan.items {
        let lower = item.rel_path.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix(".var/app/") {
            if let Some(app_id) = rest.split('/').next() {
                push_unique(app_id);
            }
        }
        for segment in lower.split('/') {
            for &(needle, alias) in PATH_MAPPINGS {
                if segment == needle {
                    push_unique(alias);
                }
            }
        }
    }

    found
}

/// Refreshes `plan.running_app_warnings` by scanning `proc_root` for known locked apps in `plan`.
pub fn refresh_running_app_warnings(plan: &mut MigrationPlan, proc_root: &Path) {
    let selected = collect_known_app_ids_from_plan(plan);
    plan.running_app_warnings = detect_running_locked_apps(proc_root, &selected);
}

/// Safely sends `SIGTERM` to matching locked apps owned by the current UID inside `proc_root`.
///
/// Rejects any `app_id` not in [`ALLOWED_LOCKED_APP_IDS`] or not in `allowed_plan_ids`.
pub fn close_running_apps_in_proc(
    proc_root: &Path,
    requested_app_ids: &[String],
    allowed_plan_ids: &[String],
) -> Result<CloseAppsResult, String> {
    if requested_app_ids.is_empty() {
        return Ok(CloseAppsResult {
            terminated_pids: Vec::new(),
            remaining: Vec::new(),
        });
    }

    let allowed_norm: Vec<String> = allowed_plan_ids
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();

    let mut filtered = Vec::new();
    for raw in requested_app_ids {
        let norm = raw.trim().to_ascii_lowercase();
        if !ALLOWED_LOCKED_APP_IDS.contains(&norm.as_str()) {
            return Err(format!(
                "refusing to close non-allowlisted application `{raw}`"
            ));
        }
        if !allowed_norm.iter().any(|p| p == &norm) {
            return Err(format!(
                "application `{raw}` is not present in the active plan's running app warnings"
            ));
        }
        if !filtered.iter().any(|x| x == &norm) {
            filtered.push(norm);
        }
    }

    let warnings = detect_running_locked_apps(proc_root, &filtered);
    let self_pid = std::process::id();
    let current_uid = getuid().as_raw();
    let mut terminated_pids = Vec::new();

    for warning in &warnings {
        if warning.pid <= 1 || warning.pid == self_pid {
            continue;
        }
        let Ok(pid_i32) = i32::try_from(warning.pid) else {
            continue;
        };
        let proc_dir = proc_root.join(warning.pid.to_string());
        let Ok(meta) = fs::metadata(&proc_dir) else {
            continue;
        };
        if meta.uid() != current_uid {
            continue;
        }
        if kill(Pid::from_raw(pid_i32), Signal::SIGTERM).is_ok() {
            terminated_pids.push(warning.pid);
        }
    }

    let remaining = detect_running_locked_apps(proc_root, &filtered);
    Ok(CloseAppsResult {
        terminated_pids,
        remaining,
    })
}

fn load_or_create_journal(
    state_dir: &Path,
    session_id: &str,
    home_dir: &Path,
) -> Result<TransactionJournal, String> {
    match load_transaction_journal(state_dir, session_id) {
        Ok(journal) => Ok(journal),
        Err(RollbackError::JournalNotFound { .. }) => Ok(TransactionJournal {
            session_id: session_id.to_string(),
            created_at_secs: now_unix_secs(),
            user_home: home_dir.to_string_lossy().into_owned(),
            backups: Vec::new(),
            installed_flatpaks: Vec::new(),
            dconf_snapshot_path: None,
            system_journal_path: None,
            appimage_rollback_script: None,
        }),
        Err(err) => Err(format!(
            "failed to load transaction journal `{session_id}`: {err}"
        )),
    }
}

/// Persists `system_journal_path` into the session's `TransactionJournal` (creating a minimal
/// journal if none existed yet), returning an explicit error on failure.
pub fn record_system_journal_path(
    state_dir: &Path,
    session_id: &str,
    home_dir: &Path,
) -> Result<(), String> {
    let mut journal = load_or_create_journal(state_dir, session_id, home_dir)?;
    journal.system_journal_path = Some(format!("{SYSTEM_TRANSACTIONS_DIR}/{session_id}.json"));
    save_transaction_journal(state_dir, &journal)
        .map(|_| ())
        .map_err(|err| format!("failed to persist system_journal_path for `{session_id}`: {err}"))
}

/// Appends newly installed Flatpak IDs (deduplicated) into the session's `TransactionJournal`.
pub fn record_installed_flatpaks_in_journal(
    state_dir: &Path,
    session_id: &str,
    home_dir: &Path,
    installed: &[String],
) -> Result<(), String> {
    if installed.is_empty() {
        return Ok(());
    }
    let mut journal = load_or_create_journal(state_dir, session_id, home_dir)?;
    for id in installed {
        if !journal.installed_flatpaks.iter().any(|x| x == id) {
            journal.installed_flatpaks.push(id.clone());
        }
    }
    save_transaction_journal(state_dir, &journal)
        .map(|_| ())
        .map_err(|err| format!("failed to persist installed_flatpaks for `{session_id}`: {err}"))
}

/// Executes a queued `PendingOnlinePlan` with injectable Flatpak and system-layer runners,
/// persisting installed Flatpaks into the rollback journal and clearing `pending.flatpaks`
/// before applying system operations so partial progress is never lost or repeated.
pub fn execute_resume_online_with<F, G>(
    state_dir: &Path,
    home_dir: &Path,
    session_id: &str,
    install_flatpaks: F,
    apply_system: G,
) -> Result<ResumeOnlineResult, String>
where
    F: FnOnce(&[FlatpakApp]) -> Result<Vec<String>, String>,
    G: FnOnce(&SystemOpsPlan, &Path) -> Result<SystemLayerResult, String>,
{
    let plans = load_pending_online(state_dir)
        .map_err(|err| format!("failed to load pending online plans: {err}"))?;
    let mut plan = plans
        .into_iter()
        .find(|p| p.session_id == session_id)
        .ok_or_else(|| format!("pending online session `{session_id}` not found"))?;

    let mut logs = Vec::new();
    let needs_system_ops = has_system_ops_payload(&plan.system_ops);

    let flatpaks_installed = if !plan.flatpaks.is_empty() {
        let installed = install_flatpaks(&plan.flatpaks)?;
        record_installed_flatpaks_in_journal(state_dir, session_id, home_dir, &installed)?;
        logs.push(format!("Installed {} Flatpak app(s).", installed.len()));
        if needs_system_ops {
            plan.flatpaks.clear();
            save_pending_online(state_dir, &plan).map_err(|err| {
                format!("failed to update pending online plan after Flatpak install: {err}")
            })?;
        }
        installed
    } else {
        Vec::new()
    };

    let mut completed = true;
    let system_layer = if needs_system_ops {
        let mut res = apply_system(&plan.system_ops, home_dir)?;
        logs.push(res.message.clone());
        if res.mode == ElevationMode::PkexecHelper && res.applied {
            record_system_journal_path(state_dir, session_id, home_dir)?;
        } else if res.mode == ElevationMode::GeneratedScript {
            record_system_journal_path(state_dir, session_id, home_dir)?;
            completed = false;
        } else {
            completed = false;
        }
        for warn in &res.warnings {
            logs.push(format!("warning: {warn}"));
        }
        res.warnings.shrink_to_fit();
        Some(res)
    } else {
        None
    };

    if completed {
        mark_pending_online_completed(state_dir, session_id)
            .map_err(|err| format!("failed to clear pending session `{session_id}`: {err}"))?;
        logs.push(format!("Session `{session_id}` marked completed."));
    }

    Ok(ResumeOnlineResult {
        session_id: session_id.to_string(),
        flatpaks_installed,
        system_layer,
        completed,
        logs,
    })
}

/// Executes GUI rollback while respecting AppImage/no-Polkit fallback and always returning
/// the completed `user_report` even if system-layer rollback requires manual execution or fails.
#[allow(clippy::too_many_arguments)]
pub fn execute_gui_rollback_with<F>(
    state_dir: &Path,
    session_id: &str,
    dry_run: bool,
    is_appimage: bool,
    polkit_active: bool,
    helper_exists: bool,
    home_dir: Option<&Path>,
    run_system_rollback: F,
) -> Result<RollbackSessionResponse, String>
where
    F: FnOnce(&str) -> Result<(), String>,
{
    execute_gui_rollback_with_check(
        state_dir,
        session_id,
        dry_run,
        is_appimage,
        polkit_active,
        helper_exists,
        home_dir,
        |_| true,
        run_system_rollback,
    )
}

/// Variant of [`execute_gui_rollback_with`] accepting a `system_journal_exists` predicate so
/// callers only invoke system rollback when the referenced `/var/lib/linmove/transactions/*.json`
/// file actually exists on disk.
#[allow(clippy::too_many_arguments)]
pub fn execute_gui_rollback_with_check<F, J>(
    state_dir: &Path,
    session_id: &str,
    dry_run: bool,
    is_appimage: bool,
    polkit_active: bool,
    helper_exists: bool,
    home_dir: Option<&Path>,
    system_journal_exists: J,
    run_system_rollback: F,
) -> Result<RollbackSessionResponse, String>
where
    F: FnOnce(&str) -> Result<(), String>,
    J: FnOnce(&Path) -> bool,
{
    let journal = load_transaction_journal(state_dir, session_id)
        .map_err(|err| format!("failed to load rollback journal `{session_id}`: {err}"))?;
    let user_report = rollback_user_layer(&journal, dry_run)
        .map_err(|err| format!("rollback failed for `{session_id}`: {err}"))?;

    let mut rollback_script_path = journal.appimage_rollback_script.clone();
    let has_live_sys_journal = journal
        .system_journal_path
        .as_deref()
        .is_some_and(|p| system_journal_exists(Path::new(p)));
    if !has_live_sys_journal {
        return Ok(RollbackSessionResponse {
            user_report,
            system_rolled_back: false,
            manual_command: None,
            system_error: None,
            rollback_script_path,
        });
    }

    let manual_cmd = format!("sudo {LINMOVE_HELPER_PATH} --rollback {session_id}");
    if dry_run {
        return Ok(RollbackSessionResponse {
            user_report,
            system_rolled_back: false,
            manual_command: Some(manual_cmd),
            system_error: None,
            rollback_script_path,
        });
    }

    let mode = detect_elevation_mode(is_appimage, polkit_active);
    if mode == ElevationMode::GeneratedScript || !helper_exists {
        if rollback_script_path.is_none() && is_appimage {
            if let (Some(home), Some(appimage_env)) = (
                home_dir,
                std::env::var_os("APPIMAGE").filter(|v| !v.is_empty()),
            ) {
                if let Ok(path) =
                    write_appimage_rollback_script(home, Path::new(&appimage_env), session_id)
                {
                    rollback_script_path = Some(path.to_string_lossy().into_owned());
                }
            }
        }
        return Ok(RollbackSessionResponse {
            user_report,
            system_rolled_back: false,
            manual_command: Some(manual_cmd),
            system_error: None,
            rollback_script_path,
        });
    }

    match run_system_rollback(session_id) {
        Ok(()) => Ok(RollbackSessionResponse {
            user_report,
            system_rolled_back: true,
            manual_command: None,
            system_error: None,
            rollback_script_path,
        }),
        Err(err) => Ok(RollbackSessionResponse {
            user_report,
            system_rolled_back: false,
            manual_command: Some(manual_cmd),
            system_error: Some(err),
            rollback_script_path,
        }),
    }
}

struct PreExportedKeyringStore {
    backend: KeyringBackend,
    entries: Mutex<Option<Zeroizing<Vec<SecretEntry>>>>,
}

impl PreExportedKeyringStore {
    fn new(backend: KeyringBackend, entries: Zeroizing<Vec<SecretEntry>>) -> Self {
        Self {
            backend,
            entries: Mutex::new(Some(entries)),
        }
    }
}

#[async_trait]
impl KeyringStore for PreExportedKeyringStore {
    async fn export_secrets(&self) -> Result<Vec<SecretEntry>, KeyringError> {
        let taken = self.entries.lock().await.take();
        Ok(taken.map(|z| z.to_vec()).unwrap_or_default())
    }

    async fn import_secrets(&self, _entries: &[SecretEntry]) -> Result<usize, KeyringError> {
        Err(KeyringError::NoBackend)
    }

    fn backend(&self) -> KeyringBackend {
        self.backend
    }
}

/// Exports secrets FIRST before sending `ControlMessage::KeyringStatus`, preventing
/// Receiver from hanging on `present: true` if local `export_secrets()` fails.
pub async fn send_keyring_after_export<S, W>(
    store: &S,
    writer: &mut W,
) -> Result<(usize, Option<String>), io::Error>
where
    S: KeyringStore + ?Sized,
    W: AsyncWrite + Unpin,
{
    let exported = match store.export_secrets().await {
        Ok(entries) => Zeroizing::new(entries),
        Err(err) => {
            let warning = format!("Keyring export skipped: {err}");
            write_control_frame(
                writer,
                &ControlMessage::KeyringStatus {
                    present: false,
                    warning: Some(warning.clone()),
                },
            )
            .await?;
            return Ok((0, Some(warning)));
        }
    };

    write_control_frame(
        writer,
        &ControlMessage::KeyringStatus {
            present: true,
            warning: None,
        },
    )
    .await?;

    let pre = PreExportedKeyringStore::new(store.backend(), exported);
    match send_keyring_entries(&pre, writer).await {
        Ok(count) => Ok((count, None)),
        Err(err) => Err(io::Error::other(format!(
            "failed to send exported keyring entries: {err}"
        ))),
    }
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

/// Validates that `execute_system_layer` operates on the active session (if any)
/// and strictly targets the local Receiver user account.
pub fn validate_execute_system_layer_context(
    plan: &SystemOpsPlan,
    active_session_id: Option<&str>,
    local_username: &str,
) -> Result<(), String> {
    if let Some(active) = active_session_id {
        if plan.session_id != active {
            return Err(format!(
                "system ops session_id `{}` does not match active session `{active}`",
                plan.session_id
            ));
        }
    }
    if plan.target_username != local_username {
        return Err(format!(
            "system ops target_username `{}` does not match local user `{local_username}`",
            plan.target_username
        ));
    }
    Ok(())
}

/// Validates an incoming `SubmitPlan` on Receiver for matching session ID and target username.
pub fn validate_submitted_plan_for_receiver(
    plan: &MigrationPlan,
    expected_session_id: &str,
    local_username: &str,
) -> Result<(), String> {
    if plan.session_id != expected_session_id {
        return Err(format!(
            "plan session_id `{}` does not match active session `{expected_session_id}`",
            plan.session_id
        ));
    }
    if plan.system_ops.target_username != local_username {
        return Err(format!(
            "plan target_username `{}` does not match Receiver user `{local_username}`",
            plan.system_ops.target_username
        ));
    }
    Ok(())
}

/// Exports the local GNOME `dconf dump /` text snapshot up to `MAX_DCONF_SNAPSHOT_BYTES`.
pub fn export_gnome_dconf_dump() -> Option<String> {
    let output = Command::new("dconf")
        .args(["dump", "/"])
        .env("LC_ALL", "C")
        .output()
        .ok()?;
    if !output.status.success() || output.stdout.len() > MAX_DCONF_SNAPSHOT_BYTES {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    if text.trim().is_empty() {
        None
    } else {
        Some(text)
    }
}

static UNIT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Stages KDE `plasma*`, `kwinrc`, `kdeglobals`, and `kglobalshortcutsrc` files from
/// `<dest_home>/.config` into `<state_dir>/de-staging/<session_id>` and writes
/// `~/.config/systemd/user/linmove-apply-de.service` for safe next-login application.
pub fn apply_kde_de_staging(
    state_dir: &Path,
    dest_home: &Path,
    session_id: &str,
) -> Result<Vec<PathBuf>, String> {
    validate_session_id(session_id).map_err(|e| format!("invalid session_id: {e}"))?;
    let canonical_home = fs::canonicalize(dest_home)
        .map_err(|e| format!("failed to canonicalize home `{}`: {e}", dest_home.display()))?;
    let config_dir = validate_target_path(&canonical_home, Path::new(".config"))
        .map_err(|e| format!("unsafe .config path: {e}"))?;

    let mut config_files: Vec<(String, Vec<u8>)> = Vec::new();
    if config_dir.is_dir() {
        let entries = fs::read_dir(&config_dir)
            .map_err(|e| format!("failed to read `{}`: {e}", config_dir.display()))?;
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(ToString::to_string))
            .collect();
        names.sort();

        for name in names {
            let is_kde_target = matches!(
                name.as_str(),
                "kwinrc" | "kdeglobals" | "kglobalshortcutsrc"
            ) || name.starts_with("plasma");
            if !is_kde_target {
                continue;
            }
            let rel = PathBuf::from(".config").join(&name);
            if check_excluded(&rel).is_some() {
                continue;
            }
            let Ok(resolved) = validate_target_path(&canonical_home, &rel) else {
                continue;
            };
            let Ok(file) = OpenOptions::new()
                .read(true)
                .custom_flags(
                    OFlag::O_NOFOLLOW.bits() | OFlag::O_NONBLOCK.bits() | OFlag::O_CLOEXEC.bits(),
                )
                .open(&resolved)
            else {
                continue;
            };
            let Ok(meta) = file.metadata() else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let mut bytes = Vec::new();
            if file
                .take((MAX_DCONF_SNAPSHOT_BYTES as u64).saturating_add(1))
                .read_to_end(&mut bytes)
                .is_ok()
                && bytes.len() <= MAX_DCONF_SNAPSHOT_BYTES
            {
                config_files.push((name, bytes));
            }
        }
    }

    let staging_dir = state_dir.join("de-staging").join(session_id);
    let staged = stage_kde_configs(&staging_dir, &config_files)
        .map_err(|e| format!("failed to stage KDE configs: {e}"))?;
    let unit_contents = generate_kde_next_login_unit(&staging_dir, &canonical_home)
        .map_err(|e| format!("failed to generate KDE next-login unit: {e}"))?;

    let systemd_user_rel = Path::new(".config/systemd/user");
    let systemd_user_dir = validate_target_path(&canonical_home, systemd_user_rel)
        .map_err(|e| format!("unsafe systemd user unit directory: {e}"))?;
    fs::create_dir_all(&systemd_user_dir)
        .map_err(|e| format!("failed to create `{}`: {e}", systemd_user_dir.display()))?;
    let unit_rel = systemd_user_rel.join("linmove-apply-de.service");
    let unit_path = validate_target_path(&canonical_home, &unit_rel)
        .map_err(|e| format!("unsafe systemd user unit path: {e}"))?;

    if let Ok(meta) = fs::symlink_metadata(&unit_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "refusing to overwrite non-regular file `{}`",
                unit_path.display()
            ));
        }
    }

    let seq = UNIT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = systemd_user_dir.join(format!(
        ".linmove-apply-de.service.tmp-{}-{seq}",
        std::process::id()
    ));
    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp_path)
        .map_err(|e| format!("failed to create unit temp file: {e}"))?;
    let write_res = (|| -> io::Result<()> {
        tmp_file.write_all(unit_contents.as_bytes())?;
        tmp_file.set_permissions(fs::Permissions::from_mode(0o644))?;
        tmp_file.sync_all()?;
        Ok(())
    })();
    drop(tmp_file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write systemd unit: {err}"));
    }
    if let Err(err) = fs::rename(&tmp_path, &unit_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to install systemd unit: {err}"));
    }

    // Best-effort enablement; harmless in headless/test environments without a user D-Bus session.
    let _ = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = Command::new("systemctl")
        .args(["--user", "enable", "linmove-apply-de.service"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    Ok(staged)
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
            comparison: None,
        };
        let debug = format!("{event:?}");
        assert!(!debug.contains("123456"), "PIN leaked in Debug: {debug}");
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn filter_missing_flatpaks_skips_apps_already_present_on_receiver() {
        let selected = vec![
            FlatpakApp {
                id: "org.telegram.desktop".into(),
                scope: linmove_core::model::FlatpakScope::User,
                data_bytes: 100,
            },
            FlatpakApp {
                id: "org.gimp.GIMP".into(),
                scope: linmove_core::model::FlatpakScope::User,
                data_bytes: 200,
            },
        ];
        let installed = vec![FlatpakApp {
            id: "org.telegram.desktop".into(),
            scope: linmove_core::model::FlatpakScope::System,
            data_bytes: 0,
        }];
        let missing = filter_missing_flatpaks(&selected, &installed);
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].id, "org.gimp.GIMP");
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
            resume_session_id: Some("sess-resume-01".to_string()),
        };
        write_control_frame(&mut tx, &msg).await.unwrap();
        let decoded = read_control_frame(&mut rx).await.unwrap();
        match decoded {
            ControlMessage::Profile {
                profile: got,
                resume_session_id,
            } => {
                assert_eq!(*got, profile);
                assert_eq!(resume_session_id.as_deref(), Some("sess-resume-01"));
            }
            other => panic!("unexpected decoded message: {other:?}"),
        }

        let too_large = ((MAX_CONTROL_FRAME_BYTES as u32) + 1).to_be_bytes();
        tx.write_all(&too_large).await.unwrap();
        let err = read_control_frame(&mut rx).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn resolve_home_dir_from_rejects_missing_or_empty_home() {
        assert!(resolve_home_dir_from(None).is_err());
        assert!(resolve_home_dir_from(Some(std::ffi::OsStr::new(""))).is_err());
        assert_eq!(
            resolve_home_dir_from(Some(std::ffi::OsStr::new("/home/alice"))).unwrap(),
            PathBuf::from("/home/alice")
        );
    }

    #[test]
    fn close_running_apps_rejects_non_allowlisted_app_ids() {
        let tmp = tempfile::tempdir().unwrap();
        for forbidden in ["bash", "gnome-shell", "kwin_wayland", "ssh-agent"] {
            let err = close_running_apps_in_proc(
                tmp.path(),
                &[forbidden.to_string()],
                &[forbidden.to_string()],
            )
            .unwrap_err();
            assert!(
                err.to_lowercase().contains("allowlist")
                    || err.to_lowercase().contains("unsupported"),
                "expected allowlist rejection for {forbidden}, got: {err}"
            );
        }
    }

    #[test]
    fn close_running_apps_rejects_allowlisted_app_not_in_plan_warnings() {
        let tmp = tempfile::tempdir().unwrap();
        let err = close_running_apps_in_proc(
            tmp.path(),
            &["firefox".to_string()],
            &["steam".to_string()],
        )
        .unwrap_err();
        assert!(err.contains("firefox"), "expected app id in error: {err}");
    }

    #[test]
    fn resume_online_records_installed_flatpaks_and_clears_pending_on_partial_progress() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let home_dir = tmp.path().join("home");
        std::fs::create_dir_all(&home_dir).unwrap();

        let mut ops = SystemOpsPlan::empty("sess-partial-001".to_string());
        ops.target_username = "alice".to_string();
        ops.install_packages.push("git".to_string());
        let pending = PendingOnlinePlan {
            session_id: "sess-partial-001".to_string(),
            created_at_secs: 1_700_000_000,
            flatpaks: vec![FlatpakApp {
                id: "org.mozilla.firefox".to_string(),
                scope: linmove_core::model::FlatpakScope::User,
                data_bytes: 1024,
            }],
            system_ops: ops,
        };
        linmove_core::offline::save_pending_online(&state_dir, &pending).unwrap();

        let res = execute_resume_online_with(
            &state_dir,
            &home_dir,
            "sess-partial-001",
            |apps| Ok(apps.iter().map(|a| a.id.clone()).collect()),
            |_ops, _home| {
                Ok(SystemLayerResult {
                    mode: ElevationMode::GeneratedScript,
                    applied: false,
                    script_path: Some("/home/alice/linmove-system-apply.sh".to_string()),
                    message: "script generated".to_string(),
                    warnings: Vec::new(),
                })
            },
        )
        .unwrap();

        assert!(!res.completed);
        assert_eq!(res.flatpaks_installed, vec!["org.mozilla.firefox"]);

        let journal =
            linmove_core::rollback::load_transaction_journal(&state_dir, "sess-partial-001")
                .unwrap();
        assert_eq!(journal.installed_flatpaks, vec!["org.mozilla.firefox"]);

        let remaining = linmove_core::offline::load_pending_online(&state_dir).unwrap();
        assert_eq!(remaining.len(), 1);
        assert!(
            remaining[0].flatpaks.is_empty(),
            "expected already-installed flatpaks to be cleared from pending plan"
        );
    }

    #[test]
    fn gui_rollback_returns_partial_response_and_manual_command_without_helper_or_polkit() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let home_dir = tmp.path().join("home");
        std::fs::create_dir_all(&home_dir).unwrap();
        let created = home_dir.join("migrated.txt");
        std::fs::write(&created, b"data").unwrap();

        let journal = linmove_core::model::TransactionJournal {
            session_id: "sess-rb-partial".to_string(),
            created_at_secs: 1_700_000_001,
            user_home: home_dir.to_string_lossy().into_owned(),
            backups: vec![linmove_core::model::BackupRecord {
                target_path: created.to_string_lossy().into_owned(),
                backup_path: None,
                created_new: true,
            }],
            installed_flatpaks: Vec::new(),
            dconf_snapshot_path: None,
            system_journal_path: Some("/var/lib/linmove/transactions/sess-rb-partial.json".into()),
            appimage_rollback_script: None,
        };
        linmove_core::rollback::save_transaction_journal(&state_dir, &journal).unwrap();

        let resp = execute_gui_rollback_with(
            &state_dir,
            "sess-rb-partial",
            false,
            true,  // is_appimage
            false, // polkit_active
            false, // helper_exists
            Some(&home_dir),
            |_sid| panic!("must not invoke pkexec when AppImage or helper missing"),
        )
        .unwrap();

        assert!(!created.exists());
        assert_eq!(resp.user_report.removed_files.len(), 1);
        assert!(!resp.system_rolled_back);
        assert!(resp
            .manual_command
            .as_deref()
            .unwrap_or("")
            .contains("--rollback sess-rb-partial"));
    }

    #[test]
    fn gui_rollback_preserves_user_report_when_system_rollback_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let home_dir = tmp.path().join("home");
        std::fs::create_dir_all(&home_dir).unwrap();
        let created = home_dir.join("migrated.txt");
        std::fs::write(&created, b"data").unwrap();

        let journal = linmove_core::model::TransactionJournal {
            session_id: "sess-rb-fail".to_string(),
            created_at_secs: 1_700_000_002,
            user_home: home_dir.to_string_lossy().into_owned(),
            backups: vec![linmove_core::model::BackupRecord {
                target_path: created.to_string_lossy().into_owned(),
                backup_path: None,
                created_new: true,
            }],
            installed_flatpaks: Vec::new(),
            dconf_snapshot_path: None,
            system_journal_path: Some("/var/lib/linmove/transactions/sess-rb-fail.json".into()),
            appimage_rollback_script: None,
        };
        linmove_core::rollback::save_transaction_journal(&state_dir, &journal).unwrap();

        let resp = execute_gui_rollback_with(
            &state_dir,
            "sess-rb-fail",
            false,
            false,
            true,
            true,
            Some(&home_dir),
            |_sid| Err("polkit dismissed".to_string()),
        )
        .unwrap();

        assert!(!created.exists());
        assert_eq!(resp.user_report.removed_files.len(), 1);
        assert!(!resp.system_rolled_back);
        assert_eq!(resp.system_error.as_deref(), Some("polkit dismissed"));
        assert!(resp.manual_command.is_some());
    }

    struct FailingKeyringStore;

    #[async_trait::async_trait]
    impl linmove_core::keyring::KeyringStore for FailingKeyringStore {
        async fn export_secrets(
            &self,
        ) -> Result<Vec<linmove_core::keyring::SecretEntry>, linmove_core::keyring::KeyringError>
        {
            Err(linmove_core::keyring::KeyringError::NoBackend)
        }

        async fn import_secrets(
            &self,
            _entries: &[linmove_core::keyring::SecretEntry],
        ) -> Result<usize, linmove_core::keyring::KeyringError> {
            Ok(0)
        }

        fn backend(&self) -> linmove_core::model::KeyringBackend {
            linmove_core::model::KeyringBackend::GnomeKeyring
        }
    }

    #[tokio::test]
    async fn send_keyring_after_export_sends_absent_status_when_export_fails() {
        let (mut tx, mut rx) = tokio::io::duplex(4096);
        let (count, warn) = send_keyring_after_export(&FailingKeyringStore, &mut tx)
            .await
            .unwrap();
        assert_eq!(count, 0);
        assert!(warn.is_some());

        let msg = read_control_frame(&mut rx).await.unwrap();
        match msg {
            ControlMessage::KeyringStatus { present, warning } => {
                assert!(
                    !present,
                    "must send present=false when export_secrets fails"
                );
                assert!(warning.is_some());
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    #[test]
    fn apply_system_layer_rejects_oversized_plan_before_spawn() {
        let tmp = tempfile::tempdir().unwrap();
        let mut plan = SystemOpsPlan::empty("sess-big-001".to_string());
        plan.target_username = "alice".to_string();
        // Push enough valid package names to exceed 4 MiB JSON stdin limit.
        for i in 0..450_000 {
            plan.install_packages.push(format!("pkg{i}"));
        }
        let err = apply_system_layer_with_mode(&plan, tmp.path(), false, false).unwrap_err();
        assert!(
            err.contains("4194304")
                || err.to_lowercase().contains("limit")
                || err.to_lowercase().contains("exceed"),
            "expected stdin size error, got: {err}"
        );
    }

    #[test]
    fn collect_known_app_ids_from_plan_detects_flatpaks_and_home_items() {
        let mut plan = MigrationPlan::empty("sess-apps-001".to_string());
        plan.flatpaks.push(FlatpakApp {
            id: "org.mozilla.firefox".to_string(),
            scope: linmove_core::model::FlatpakScope::User,
            data_bytes: 10,
        });
        plan.items.push(linmove_core::model::TransferItem {
            rel_path: ".config/google-chrome".to_string(),
            size_bytes: 10,
            is_dir: true,
            category: "configs".to_string(),
        });
        let ids = collect_known_app_ids_from_plan(&plan);
        assert!(ids.contains(&"org.mozilla.firefox".to_string()));
        assert!(ids.contains(&"google-chrome".to_string()));
    }

    #[test]
    fn record_system_journal_path_creates_journal_when_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let home_dir = tmp.path().join("home");
        std::fs::create_dir_all(&home_dir).unwrap();

        record_system_journal_path(&state_dir, "sess-new-001", &home_dir).unwrap();
        let j =
            linmove_core::rollback::load_transaction_journal(&state_dir, "sess-new-001").unwrap();
        assert_eq!(
            j.system_journal_path.as_deref(),
            Some("/var/lib/linmove/transactions/sess-new-001.json")
        );
    }

    #[test]
    fn negotiate_session_id_reuses_matching_valid_incomplete_session_only() {
        let receiver_sessions = vec![
            "sess-incomplete-1".to_string(),
            "sess-incomplete-2".to_string(),
        ];
        assert_eq!(
            negotiate_session_id(
                "sess-derived",
                Some("sess-incomplete-2"),
                &receiver_sessions
            ),
            "sess-incomplete-2"
        );
        assert_eq!(
            negotiate_session_id("sess-derived", Some("sess-unknown"), &receiver_sessions),
            "sess-derived"
        );
        assert_eq!(
            negotiate_session_id("sess-derived", Some("../bad"), &["../bad".to_string()]),
            "sess-derived"
        );
        assert_eq!(
            negotiate_session_id("sess-derived", None, &receiver_sessions),
            "sess-derived"
        );
    }

    #[test]
    fn run_flatpak_installs_rejects_flag_injection_before_spawning() {
        for bad in ["--installation=foo", "-v.bar"] {
            let apps = vec![FlatpakApp {
                id: bad.to_string(),
                scope: linmove_core::model::FlatpakScope::User,
                data_bytes: 0,
            }];
            let err = run_flatpak_installs(&apps).unwrap_err();
            assert!(err.contains(bad), "unexpected error: {err}");
        }
    }

    #[test]
    fn execute_gui_rollback_skips_system_rollback_when_system_journal_file_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let home_dir = tmp.path().join("home");
        std::fs::create_dir_all(&home_dir).unwrap();

        let journal = linmove_core::model::TransactionJournal {
            session_id: "sess-no-sys".to_string(),
            created_at_secs: 1_700_000_003,
            user_home: home_dir.to_string_lossy().into_owned(),
            backups: Vec::new(),
            installed_flatpaks: Vec::new(),
            dconf_snapshot_path: None,
            system_journal_path: Some(
                tmp.path()
                    .join("nonexistent-sys.json")
                    .to_string_lossy()
                    .into_owned(),
            ),
            appimage_rollback_script: None,
        };
        linmove_core::rollback::save_transaction_journal(&state_dir, &journal).unwrap();

        let resp = execute_gui_rollback_with_check(
            &state_dir,
            "sess-no-sys",
            false,
            false,
            true,
            true,
            Some(&home_dir),
            |p| p.exists(),
            |_sid| {
                panic!("must not invoke system rollback when system journal file does not exist")
            },
        )
        .unwrap();

        assert!(!resp.system_rolled_back);
        assert!(resp.manual_command.is_none());
        assert!(resp.system_error.is_none());
    }

    #[test]
    fn apply_kde_de_staging_stages_plasma_configs_and_writes_user_unit() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let home_dir = tmp.path().join("home");
        std::fs::create_dir_all(home_dir.join(".config")).unwrap();

        std::fs::write(home_dir.join(".config/kdeglobals"), b"[General]\n").unwrap();
        std::fs::write(home_dir.join(".config/kwinrc"), b"[Windows]\n").unwrap();
        std::fs::write(home_dir.join(".config/kglobalshortcutsrc"), b"[kwin]\n").unwrap();
        std::fs::write(home_dir.join(".config/plasmashellrc"), b"[PlasmaViews]\n").unwrap();
        std::fs::write(home_dir.join(".config/unrelated.conf"), b"skip").unwrap();

        let staged = apply_kde_de_staging(&state_dir, &home_dir, "sess-kde-1").unwrap();
        assert_eq!(staged.len(), 4);

        let staging_dir = state_dir.join("de-staging/sess-kde-1");
        assert!(staging_dir.join("kdeglobals").is_file());
        assert!(staging_dir.join("kwinrc").is_file());
        assert!(staging_dir.join("kglobalshortcutsrc").is_file());
        assert!(staging_dir.join("plasmashellrc").is_file());
        assert!(!staging_dir.join("unrelated.conf").exists());

        let unit_path = home_dir.join(".config/systemd/user/linmove-apply-de.service");
        assert!(unit_path.is_file());
        let unit = std::fs::read_to_string(&unit_path).unwrap();
        assert!(unit.contains(&staging_dir.display().to_string()));
        assert!(unit.contains("plasma-plasmashell.service"));
    }

    #[test]
    fn validate_execute_system_layer_and_submitted_plan_reject_mismatches() {
        let mut ops = SystemOpsPlan::empty("sess-active".to_string());
        ops.target_username = "alice".to_string();

        assert!(validate_execute_system_layer_context(&ops, Some("sess-active"), "alice").is_ok());
        assert!(validate_execute_system_layer_context(&ops, None, "alice").is_ok());
        assert!(validate_execute_system_layer_context(&ops, Some("sess-other"), "alice").is_err());
        assert!(validate_execute_system_layer_context(&ops, Some("sess-active"), "bob").is_err());

        let mut plan = MigrationPlan::empty("sess-active".to_string());
        plan.system_ops.target_username = "bob".to_string();
        assert!(validate_submitted_plan_for_receiver(&plan, "sess-active", "alice").is_err());
        plan.system_ops.target_username = "alice".to_string();
        assert!(validate_submitted_plan_for_receiver(&plan, "sess-active", "alice").is_ok());
        assert!(validate_submitted_plan_for_receiver(&plan, "sess-other", "alice").is_err());
    }
}
