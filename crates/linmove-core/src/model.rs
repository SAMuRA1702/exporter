//! Canonical shared domain models for LAN discovery, migration planning,
//! chunked transfer checkpoints, privileged system operations, and rollback.

use serde::{Deserialize, Serialize};

/// Role assumed by a LinMove instance during a migration session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Sender,
    Receiver,
}

/// Supported Linux distribution package-manager families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DistroFamily {
    DebianApt,
    FedoraDnf,
    ArchPacman,
    Generic,
}

/// Detected desktop environment on a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeKind {
    KdePlasma { major: u8 },
    Gnome,
    Generic,
}

/// Host firewall readiness for LinMove discovery (`41790/udp`) and transfer (`41791/tcp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FirewallStatus {
    Open,
    Blocked {
        backend: String,
        missing_ports: Vec<String>,
        fix_command: String,
    },
    Unknown,
}

/// Active local secret storage backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyringBackend {
    KWallet,
    GnomeKeyring,
    None,
}

/// Flatpak installation scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlatpakScope {
    User,
    System,
}

/// Installed Flatpak application metadata and user data footprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct FlatpakApp {
    pub id: String,
    pub scope: FlatpakScope,
    pub data_bytes: u64,
}

/// Discovered AppImage binary and optional desktop integration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AppImageInfo {
    pub name: String,
    pub path: String,
    pub desktop_entry: Option<String>,
    pub size_bytes: u64,
}

/// Installed Snap package metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SnapApp {
    pub name: String,
    pub classic: bool,
}

/// Configured CUPS printer entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CupsPrinter {
    pub name: String,
    pub uri: String,
    pub paper: String,
    pub is_default: bool,
}

/// Custom `/etc/hosts` mapping entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct HostEntry {
    pub ip: String,
    pub hostname: String,
}

/// PCI GPU hardware vendor classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuVendor {
    Nvidia,
    Amd,
    Intel,
    Unknown,
}

/// Detected GPU adapter and currently bound kernel driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct GpuInfo {
    pub vendor: GpuVendor,
    pub model: String,
    pub active_driver: Option<String>,
}

/// Opt-in hardware driver recommendation presented to the user on Receiver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct HardwareRecommendation {
    pub gpu: GpuInfo,
    pub driver_summary: String,
    pub install_hint: String,
    #[serde(default)]
    pub action_token: Option<String>,
    pub secure_boot_warning: bool,
    pub requires_admin: bool,
}

/// Scanned entry inside the user's `$HOME` directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct HomeEntry {
    pub rel_path: String,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub is_hidden: bool,
    pub selected_by_default: bool,
}

/// Warning emitted when an application holding database locks is currently running.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RunningAppWarning {
    pub app_id: String,
    pub process_name: String,
    pub pid: u32,
}

/// Strategy used to apply privileged Receiver system operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElevationMode {
    PkexecHelper,
    GeneratedScript,
}

/// Complete machine inventory exchanged between Sender and Receiver after pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SystemProfile {
    pub hostname: String,
    pub username: String,
    pub home_dir: String,
    pub distro_id: String,
    pub version_codename: Option<String>,
    pub distro_family: DistroFamily,
    pub de: DeKind,
    pub free_bytes: u64,
    pub packages: Vec<String>,
    pub aur_packages: Vec<String>,
    pub flatpaks: Vec<FlatpakApp>,
    pub appimages: Vec<AppImageInfo>,
    pub snaps: Vec<SnapApp>,
    pub printers: Vec<CupsPrinter>,
    pub gpus: Vec<GpuInfo>,
    pub secure_boot: bool,
    pub keyring_backend: KeyringBackend,
    pub firewall: FirewallStatus,
    pub hosts_entries: Vec<HostEntry>,
    pub home_entries: Vec<HomeEntry>,
    pub has_libfuse2: bool,
    pub has_snapd: bool,
    #[serde(default)]
    pub has_flatpak: bool,
    #[serde(default)]
    pub user_groups: Vec<String>,
}

#[cfg(any(test, feature = "test-helpers"))]
impl SystemProfile {
    /// Builds a deterministic profile fixture for tests across `linmove-core`.
    pub fn sample_for_test(distro_family: DistroFamily, de: DeKind) -> Self {
        let (distro_id, version_codename) = match distro_family {
            DistroFamily::DebianApt => ("ubuntu".to_string(), Some("noble".to_string())),
            DistroFamily::FedoraDnf => ("fedora".to_string(), None),
            DistroFamily::ArchPacman => ("arch".to_string(), None),
            DistroFamily::Generic => ("linux".to_string(), None),
        };
        let keyring_backend = match de {
            DeKind::KdePlasma { .. } => KeyringBackend::KWallet,
            DeKind::Gnome => KeyringBackend::GnomeKeyring,
            DeKind::Generic => KeyringBackend::None,
        };

        Self {
            hostname: "linmove-test-host".to_string(),
            username: "alice".to_string(),
            home_dir: "/home/alice".to_string(),
            distro_id,
            version_codename,
            distro_family,
            de,
            free_bytes: 100 * 1024 * 1024 * 1024,
            packages: vec!["git".to_string(), "ripgrep".to_string()],
            aur_packages: Vec::new(),
            flatpaks: Vec::new(),
            appimages: Vec::new(),
            snaps: Vec::new(),
            printers: Vec::new(),
            gpus: Vec::new(),
            secure_boot: false,
            keyring_backend,
            firewall: FirewallStatus::Open,
            hosts_entries: Vec::new(),
            home_entries: Vec::new(),
            has_libfuse2: true,
            has_snapd: false,
            has_flatpak: true,
            user_groups: Vec::new(),
        }
    }
}

/// Selected user-layer file or directory queued for transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct TransferItem {
    pub rel_path: String,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub category: String,
}

/// Desktop environment settings migration decision and staged items.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DeTransferPlan {
    pub enabled_by_default: bool,
    pub compatible: bool,
    pub reason: String,
    pub items: Vec<String>,
    pub apply_on_next_login: bool,
}

/// Allowlisted privileged operations executed on Receiver via `linmove-helper` or fallback script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SystemOpsPlan {
    pub session_id: String,
    pub distro_family: DistroFamily,
    pub target_username: String,
    pub install_packages: Vec<String>,
    pub install_snaps: Vec<SnapApp>,
    pub hosts_entries: Vec<HostEntry>,
    pub cups_printers: Vec<CupsPrinter>,
    pub add_groups: Vec<String>,
    pub enable_ntsync: bool,
    pub set_vm_max_map_count: bool,
    pub wifi_powersave_disable: bool,
    pub dns_servers: Vec<String>,
    pub install_gpu_driver: Option<String>,
}

impl SystemOpsPlan {
    /// Creates an empty `SystemOpsPlan` bound to `session_id`.
    pub fn empty(session_id: String) -> Self {
        Self {
            session_id,
            distro_family: DistroFamily::Generic,
            target_username: String::new(),
            install_packages: Vec::new(),
            install_snaps: Vec::new(),
            hosts_entries: Vec::new(),
            cups_printers: Vec::new(),
            add_groups: Vec::new(),
            enable_ntsync: false,
            set_vm_max_map_count: false,
            wifi_powersave_disable: false,
            dns_servers: Vec::new(),
            install_gpu_driver: None,
        }
    }
}

/// Compact summary of one machine's OS, DE, hardware, and package ecosystems for side-by-side UI comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct MachineSummary {
    pub hostname: String,
    pub username: String,
    pub distro_id: String,
    pub version_codename: Option<String>,
    pub distro_family: DistroFamily,
    pub de: DeKind,
    pub free_bytes: u64,
    pub keyring_backend: KeyringBackend,
    pub has_flatpak: bool,
    pub has_snapd: bool,
    pub has_libfuse2: bool,
    pub gpus: Vec<GpuInfo>,
    pub secure_boot: bool,
}

impl MachineSummary {
    /// Extracts a compact summary from a full [`SystemProfile`].
    pub fn from_profile(profile: &SystemProfile) -> Self {
        Self {
            hostname: profile.hostname.clone(),
            username: profile.username.clone(),
            distro_id: profile.distro_id.clone(),
            version_codename: profile.version_codename.clone(),
            distro_family: profile.distro_family,
            de: profile.de,
            free_bytes: profile.free_bytes,
            keyring_backend: profile.keyring_backend,
            has_flatpak: profile.has_flatpak,
            has_snapd: profile.has_snapd,
            has_libfuse2: profile.has_libfuse2,
            gpus: profile.gpus.clone(),
            secure_boot: profile.secure_boot,
        }
    }
}

/// Presence and size status of a single `$HOME` transfer item on the Receiver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ItemSyncStatus {
    pub rel_path: String,
    pub exists_on_receiver: bool,
    pub receiver_size_bytes: u64,
}

/// Cross-distro package translation pair shown in the UI (`source -> target`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CrossDistroPackageMapping {
    pub source: String,
    pub target: String,
}

/// Structured side-by-side comparison of what exists on Sender vs Receiver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PeerComparison {
    pub sender: MachineSummary,
    pub receiver: MachineSummary,
    pub item_statuses: Vec<ItemSyncStatus>,
    pub already_installed_flatpaks: Vec<String>,
    pub missing_flatpaks: Vec<String>,
    pub already_installed_appimages: Vec<String>,
    pub missing_appimages: Vec<String>,
    pub already_installed_snaps: Vec<String>,
    pub missing_snaps: Vec<String>,
    pub skipped_snaps_no_snapd: usize,
    pub already_installed_packages: Vec<String>,
    pub mapped_packages: Vec<CrossDistroPackageMapping>,
    pub unmapped_packages: Vec<String>,
    pub missing_groups: Vec<String>,
    pub already_in_groups: Vec<String>,
    pub already_present_hosts: Vec<HostEntry>,
    pub already_present_printers: Vec<String>,
}

/// Full migration plan generated on Sender and confirmed by Receiver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct MigrationPlan {
    pub session_id: String,
    pub sender_username: String,
    pub receiver_username: String,
    pub items: Vec<TransferItem>,
    pub de_transfer: DeTransferPlan,
    pub include_keyring: bool,
    pub keyring_warning: Option<String>,
    pub flatpaks: Vec<FlatpakApp>,
    pub heavy_flatpaks: Vec<FlatpakApp>,
    pub appimages: Vec<AppImageInfo>,
    pub snaps: Vec<SnapApp>,
    pub system_ops: SystemOpsPlan,
    pub hardware_recommendations: Vec<HardwareRecommendation>,
    pub running_app_warnings: Vec<RunningAppWarning>,
    pub total_selected_bytes: u64,
    pub backup_estimate_bytes: u64,
    #[serde(default)]
    pub comparison: Option<PeerComparison>,
}

impl MigrationPlan {
    /// Creates an empty `MigrationPlan` bound to `session_id`.
    pub fn empty(session_id: String) -> Self {
        Self {
            session_id: session_id.clone(),
            sender_username: String::new(),
            receiver_username: String::new(),
            items: Vec::new(),
            de_transfer: DeTransferPlan {
                enabled_by_default: false,
                compatible: false,
                reason: String::new(),
                items: Vec::new(),
                apply_on_next_login: false,
            },
            include_keyring: false,
            keyring_warning: None,
            flatpaks: Vec::new(),
            heavy_flatpaks: Vec::new(),
            appimages: Vec::new(),
            snaps: Vec::new(),
            system_ops: SystemOpsPlan::empty(session_id),
            hardware_recommendations: Vec::new(),
            running_app_warnings: Vec::new(),
            total_selected_bytes: 0,
            backup_estimate_bytes: 0,
            comparison: None,
        }
    }
}

/// Chunk-level transfer progress checkpoint for a single relative file path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct FileCheckpoint {
    pub rel_path: String,
    pub size_bytes: u64,
    pub mtime_secs: i64,
    pub completed_chunks: Vec<u32>,
    pub file_blake3: Option<String>,
}

/// Persistent session checkpoint stored in `~/.local/state/linmove/sessions/<session_id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SessionCheckpoint {
    pub session_id: String,
    pub peer_hostname: String,
    pub created_at_secs: i64,
    #[serde(default)]
    pub completed: bool,
    pub files: Vec<FileCheckpoint>,
}

/// Record of an overwritten or newly created user-layer target path for rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct BackupRecord {
    pub target_path: String,
    pub backup_path: Option<String>,
    pub created_new: bool,
}

/// Persistent rollback journal for a completed or interrupted migration session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct TransactionJournal {
    pub session_id: String,
    pub created_at_secs: i64,
    pub user_home: String,
    pub backups: Vec<BackupRecord>,
    pub installed_flatpaks: Vec<String>,
    pub dconf_snapshot_path: Option<String>,
    pub system_journal_path: Option<String>,
    pub appimage_rollback_script: Option<String>,
}

/// Deferred online installation steps queued when Receiver lacks internet access during transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PendingOnlinePlan {
    pub session_id: String,
    pub created_at_secs: i64,
    pub flatpaks: Vec<FlatpakApp>,
    pub system_ops: SystemOpsPlan,
}

#[cfg(any(test, feature = "test-helpers"))]
impl PendingOnlinePlan {
    /// Builds a sample deferred online plan for queue persistence tests.
    pub fn sample(session_id: &str) -> Self {
        Self {
            session_id: session_id.to_string(),
            created_at_secs: 1_700_000_000,
            flatpaks: vec![FlatpakApp {
                id: "org.telegram.desktop".to_string(),
                scope: FlatpakScope::User,
                data_bytes: 200 * 1024 * 1024,
            }],
            system_ops: SystemOpsPlan::empty(session_id.to_string()),
        }
    }
}
