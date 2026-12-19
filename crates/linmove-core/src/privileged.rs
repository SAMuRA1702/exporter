//! Allowlisted validation of [`SystemOpsPlan`], elevation-mode selection (`pkexec` vs fallback
//! script), auditable `0700` bash script generation for AppImage/no-Polkit environments, and the
//! shared [`SystemTransactionJournal`] schema persisted at `/var/lib/linmove/transactions/`.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag};
use nix::sys::stat::{fstatat, Mode, SFlag};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::{CupsPrinter, DistroFamily, ElevationMode, HostEntry, SystemOpsPlan};

/// Canonical directory where root-level system transaction journals are stored.
pub const SYSTEM_TRANSACTIONS_DIR: &str = "/var/lib/linmove/transactions";

/// Canonical directory where root-level `/etc/*` backups are stored per session.
pub const SYSTEM_BACKUPS_DIR: &str = "/var/backups/linmove";

/// Canonical filename created inside `$HOME` when falling back to a generated apply script.
pub const APPLY_SCRIPT_FILENAME: &str = "linmove-system-apply.sh";

static SCRIPT_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Supported initramfs rebuild tools used during GPU driver rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InitramfsTool {
    UpdateInitramfs,
    Dracut,
    Mkinitcpio,
}

/// Allowlisted GPU driver installation action tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuDriverAction {
    UbuntuDrivers,
    FedoraNvidiaAkmod,
    ArchNvidiaDkms,
    ArchNvidia,
}

impl GpuDriverAction {
    /// Canonical string token persisted in journals and plans.
    pub fn as_token(self) -> &'static str {
        match self {
            Self::UbuntuDrivers => "ubuntu-drivers",
            Self::FedoraNvidiaAkmod => "fedora-nvidia-akmod",
            Self::ArchNvidiaDkms => "arch-nvidia-dkms",
            Self::ArchNvidia => "arch-nvidia",
        }
    }
}

/// Record of a backed-up or newly created system file (e.g. `/etc/hosts`, `/etc/sysctl.d/*.conf`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SystemFileRecord {
    pub target_path: String,
    pub backup_path: Option<String>,
    pub created_new: bool,
    pub original_mode: Option<u32>,
}

/// Record of a supplementary group granted to a user during a migration session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AddedGroupRecord {
    pub username: String,
    pub group: String,
}

/// Rollback metadata for a session-installed GPU driver and `/etc/modprobe.d/*` state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct GpuRollbackRecord {
    pub driver_action: String,
    pub installed_packages: Vec<String>,
    pub modprobe_backups: Vec<SystemFileRecord>,
    pub initramfs_tool: Option<InitramfsTool>,
}

/// Persistent root-level transaction journal stored at
/// `/var/lib/linmove/transactions/<session_id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SystemTransactionJournal {
    pub session_id: String,
    pub created_at_secs: i64,
    pub distro_family: DistroFamily,
    #[serde(default)]
    pub file_records: Vec<SystemFileRecord>,
    #[serde(default)]
    pub installed_packages: Vec<String>,
    #[serde(default)]
    pub installed_snaps: Vec<String>,
    #[serde(default)]
    pub added_repos_and_keyrings: Vec<SystemFileRecord>,
    #[serde(default)]
    pub added_repo_packages: Vec<String>,
    #[serde(default)]
    pub created_printers: Vec<String>,
    #[serde(default)]
    pub previous_default_printer: Option<String>,
    #[serde(default)]
    pub added_groups: Vec<AddedGroupRecord>,
    #[serde(default)]
    pub gpu_driver: Option<GpuRollbackRecord>,
    #[serde(default)]
    pub rolled_back: bool,
}

impl SystemTransactionJournal {
    /// Creates an empty journal bound to `session_id` and `distro_family`.
    pub fn new(session_id: String, created_at_secs: i64, distro_family: DistroFamily) -> Self {
        Self {
            session_id,
            created_at_secs,
            distro_family,
            file_records: Vec::new(),
            installed_packages: Vec::new(),
            installed_snaps: Vec::new(),
            added_repos_and_keyrings: Vec::new(),
            added_repo_packages: Vec::new(),
            created_printers: Vec::new(),
            previous_default_printer: None,
            added_groups: Vec::new(),
            gpu_driver: None,
            rolled_back: false,
        }
    }
}

/// Validation failures returned when any [`SystemOpsPlan`] field fails strict allowlist checks.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ValidationError {
    #[error("invalid session_id `{0}`: must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{{0,63}}$")]
    InvalidSessionId(String),
    #[error(
        "invalid target_username `{0}`: must match ^[a-z_][a-z0-9_-]{{0,31}}$ and must not be root"
    )]
    InvalidTargetUsername(String),
    #[error("invalid package name `{0}`")]
    InvalidPackageName(String),
    #[error("invalid snap name `{0}`: must match ^[a-z0-9][a-z0-9-]{{0,63}}$")]
    InvalidSnapName(String),
    #[error("invalid /etc/hosts IP address `{0}`")]
    InvalidHostIp(String),
    #[error("invalid /etc/hosts RFC 1123 hostname `{0}`")]
    InvalidHostname(String),
    #[error("invalid CUPS printer name `{0}`: must match ^[a-zA-Z0-9_][a-zA-Z0-9_-]{{0,63}}$")]
    InvalidPrinterName(String),
    #[error("invalid or non-network CUPS printer URI `{0}`")]
    InvalidPrinterUri(String),
    #[error("invalid CUPS paper token `{0}`: must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{{0,31}}$")]
    InvalidPrinterPaper(String),
    #[error("group `{0}` is not in strict allowlist (dialout, gamemode)")]
    DisallowedGroup(String),
    #[error("invalid DNS server IP address `{0}`")]
    InvalidDnsServer(String),
    #[error("invalid or disallowed GPU driver action `{0}`")]
    InvalidGpuDriverAction(String),
    #[error("GPU driver action `{action}` is incompatible with distro family {distro:?}")]
    GpuDriverDistroMismatch {
        action: String,
        distro: DistroFamily,
    },
}

/// Chooses the privilege elevation strategy on Receiver:
/// uses `pkexec /usr/libexec/linmove-helper` only for packaged installs with an active
/// Polkit authentication agent, falling back to `~/linmove-system-apply.sh` otherwise.
pub fn detect_elevation_mode(is_appimage: bool, polkit_agent_active: bool) -> ElevationMode {
    if !is_appimage && polkit_agent_active {
        ElevationMode::PkexecHelper
    } else {
        ElevationMode::GeneratedScript
    }
}

/// Validates EVERY field of [`SystemOpsPlan`] against strict allowlist rules before any
/// privileged file write, script rendering, or command execution.
pub fn validate_system_ops_plan(plan: &SystemOpsPlan) -> Result<(), ValidationError> {
    validate_session_id(&plan.session_id)?;
    validate_target_username(&plan.target_username)?;

    for pkg in &plan.install_packages {
        validate_package_name(pkg, plan.distro_family)?;
    }

    for snap in &plan.install_snaps {
        validate_snap_name(&snap.name)?;
    }

    for entry in &plan.hosts_entries {
        validate_host_entry(entry)?;
    }

    for printer in &plan.cups_printers {
        validate_cups_printer(printer)?;
    }

    for group in &plan.add_groups {
        validate_group_name(group)?;
    }

    for dns in &plan.dns_servers {
        validate_dns_server(dns)?;
    }

    if let Some(action) = &plan.install_gpu_driver {
        validate_gpu_driver_action(action, plan.distro_family)?;
    }

    Ok(())
}

/// Validates `session_id` against `^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`.
pub fn validate_session_id(session_id: &str) -> Result<(), ValidationError> {
    let bytes = session_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(ValidationError::InvalidSessionId(session_id.to_string()));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(ValidationError::InvalidSessionId(session_id.to_string()));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(ValidationError::InvalidSessionId(session_id.to_string()));
    }
    Ok(())
}

/// Validates Linux username against `^[a-z_][a-z0-9_-]{0,31}$` and explicitly rejects `root`.
pub fn validate_target_username(username: &str) -> Result<(), ValidationError> {
    if username == "root" {
        return Err(ValidationError::InvalidTargetUsername(username.to_string()));
    }
    let bytes = username.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(ValidationError::InvalidTargetUsername(username.to_string()));
    }
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0] == b'_';
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-');
    if !first_ok || !rest_ok {
        return Err(ValidationError::InvalidTargetUsername(username.to_string()));
    }
    Ok(())
}

/// Validates a native package token against `^[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,127}$`,
/// additionally allowing `@development-tools` on Fedora and `<pkg>:i386` multi-arch on Debian/Ubuntu.
pub fn validate_package_name(pkg: &str, distro: DistroFamily) -> Result<(), ValidationError> {
    if distro == DistroFamily::FedoraDnf && pkg == "@development-tools" {
        return Ok(());
    }

    let base = if distro == DistroFamily::DebianApt {
        if let Some(stripped) = pkg.strip_suffix(":i386") {
            if pkg.len() > 128 {
                return Err(ValidationError::InvalidPackageName(pkg.to_string()));
            }
            stripped
        } else {
            pkg
        }
    } else {
        pkg
    };

    if !is_basic_package_token(base) {
        return Err(ValidationError::InvalidPackageName(pkg.to_string()));
    }
    Ok(())
}

fn is_basic_package_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'_' | b'-'))
}

/// Validates a Snap package name against `^[a-z0-9][a-z0-9-]{0,63}$`.
pub fn validate_snap_name(name: &str) -> Result<(), ValidationError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(ValidationError::InvalidSnapName(name.to_string()));
    }
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
    if !first_ok || !rest_ok {
        return Err(ValidationError::InvalidSnapName(name.to_string()));
    }
    Ok(())
}

/// Validates a `/etc/hosts` entry (`IpAddr` + RFC 1123 hostname without whitespace/comments/control chars).
pub fn validate_host_entry(entry: &HostEntry) -> Result<(), ValidationError> {
    validate_strict_ip(&entry.ip).map_err(|_| ValidationError::InvalidHostIp(entry.ip.clone()))?;
    if !is_valid_rfc1123_hostname(&entry.hostname) {
        return Err(ValidationError::InvalidHostname(entry.hostname.clone()));
    }
    Ok(())
}

fn validate_strict_ip(raw: &str) -> Result<IpAddr, ()> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(());
    }
    raw.parse::<IpAddr>().map_err(|_| ())
}

/// Checks RFC 1123 hostname syntax (`1..=253`, dot-separated `1..=63` labels `[a-zA-Z0-9-]`).
pub fn is_valid_rfc1123_hostname(hostname: &str) -> bool {
    if hostname.is_empty() || hostname.len() > 253 {
        return false;
    }
    if hostname
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'#')
    {
        return false;
    }
    hostname.split('.').all(|label| {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        bytes[0].is_ascii_alphanumeric()
            && bytes[bytes.len() - 1].is_ascii_alphanumeric()
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    })
}

/// Returns `true` for standard loopback aliases that must never be copied between `/etc/hosts` files.
pub fn is_loopback_default_hostname(hostname: &str) -> bool {
    matches!(
        hostname.trim().to_ascii_lowercase().as_str(),
        "localhost"
            | "localhost.localdomain"
            | "localhost4"
            | "localhost4.localdomain4"
            | "localhost6"
            | "localhost6.localdomain6"
            | "ip6-localhost"
            | "ip6-loopback"
            | "ip6-allnodes"
            | "ip6-allrouters"
    )
}

/// Validates a CUPS printer name (`^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$`), network-only URI
/// (`socket://`, `ipp://`, `ipps://`, `lpd://`), and paper size token.
pub fn validate_cups_printer(printer: &CupsPrinter) -> Result<(), ValidationError> {
    validate_printer_name(&printer.name)?;
    validate_cups_uri(&printer.uri)?;
    validate_printer_paper(&printer.paper)?;
    Ok(())
}

/// Validates a CUPS printer destination name (`^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$`, no leading `-`).
pub fn validate_printer_name(name: &str) -> Result<(), ValidationError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(ValidationError::InvalidPrinterName(name.to_string()));
    }
    let first_ok = bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_';
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-');
    if !first_ok || !rest_ok {
        return Err(ValidationError::InvalidPrinterName(name.to_string()));
    }
    Ok(())
}

fn validate_cups_uri(uri: &str) -> Result<(), ValidationError> {
    if uri.is_empty() || uri.len() > 512 || uri.contains('@') {
        return Err(ValidationError::InvalidPrinterUri(uri.to_string()));
    }
    let rest = ["socket://", "ipp://", "ipps://", "lpd://"]
        .iter()
        .find_map(|prefix| uri.strip_prefix(prefix))
        .ok_or_else(|| ValidationError::InvalidPrinterUri(uri.to_string()))?;

    let (authority, path_part) = match rest.split_once('/') {
        Some((auth, path)) => (auth, Some(path)),
        None => (rest, None),
    };

    if !is_valid_cups_authority(authority) {
        return Err(ValidationError::InvalidPrinterUri(uri.to_string()));
    }

    if let Some(path) = path_part {
        if !is_valid_cups_path(path) {
            return Err(ValidationError::InvalidPrinterUri(uri.to_string()));
        }
    }

    Ok(())
}

fn is_valid_cups_authority(authority: &str) -> bool {
    if authority.is_empty()
        || authority.bytes().any(|b| {
            b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'@' | b'?' | b'#')
        })
    {
        return false;
    }

    let (host, opt_port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6_str, tail)) = after_open.split_once(']') else {
            return false;
        };
        if v6_str.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if tail.is_empty() {
            return true;
        }
        let Some(port_str) = tail.strip_prefix(':') else {
            return false;
        };
        return is_valid_port(port_str);
    } else {
        match authority.split_once(':') {
            Some((h, p)) => {
                if p.contains(':') {
                    return false;
                }
                (h, Some(p))
            }
            None => (authority, None),
        }
    };

    let host_ok = host.parse::<std::net::Ipv4Addr>().is_ok() || is_valid_rfc1123_hostname(host);
    if !host_ok {
        return false;
    }

    match opt_port {
        Some(port_str) => is_valid_port(port_str),
        None => true,
    }
}

fn is_valid_port(port_str: &str) -> bool {
    if port_str.is_empty() || port_str.len() > 5 || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    port_str.parse::<u16>().is_ok_and(|port| port >= 1)
}

fn is_valid_cups_path(path: &str) -> bool {
    if path.contains("..") {
        return false;
    }
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return false;
            }
            let h1 = bytes[i + 1];
            let h2 = bytes[i + 2];
            if !h1.is_ascii_hexdigit() || !h2.is_ascii_hexdigit() {
                return false;
            }
            let hex = [h1, h2];
            let decoded =
                u8::from_str_radix(std::str::from_utf8(&hex).unwrap_or("00"), 16).unwrap_or(0);
            if decoded < 0x20 || decoded == 0x7f {
                return false;
            }
            i += 3;
            continue;
        }
        let char_ok = b.is_ascii_alphanumeric()
            || matches!(b, b'/' | b'.' | b'-' | b'_' | b'+' | b'=' | b',' | b':');
        if !char_ok {
            return false;
        }
        i += 1;
    }
    true
}

fn validate_printer_paper(paper: &str) -> Result<(), ValidationError> {
    let bytes = paper.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(ValidationError::InvalidPrinterPaper(paper.to_string()));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(ValidationError::InvalidPrinterPaper(paper.to_string()));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ValidationError::InvalidPrinterPaper(paper.to_string()));
    }
    Ok(())
}

/// Validates a supplementary group against the strict allowlist (`dialout`, `gamemode`).
pub fn validate_group_name(group: &str) -> Result<(), ValidationError> {
    match group {
        "dialout" | "gamemode" => Ok(()),
        _ => Err(ValidationError::DisallowedGroup(group.to_string())),
    }
}

/// Validates a DNS server entry strictly as an [`IpAddr`].
pub fn validate_dns_server(dns: &str) -> Result<(), ValidationError> {
    validate_strict_ip(dns)
        .map(|_| ())
        .map_err(|_| ValidationError::InvalidDnsServer(dns.to_string()))
}

/// Validates an allowlisted GPU driver action token and checks compatibility with `distro`.
pub fn validate_gpu_driver_action(
    action: &str,
    distro: DistroFamily,
) -> Result<GpuDriverAction, ValidationError> {
    let parsed = match action {
        "ubuntu-drivers" => GpuDriverAction::UbuntuDrivers,
        "fedora-nvidia-akmod" | "akmod-nvidia" => GpuDriverAction::FedoraNvidiaAkmod,
        "arch-nvidia-dkms" => GpuDriverAction::ArchNvidiaDkms,
        "arch-nvidia" => GpuDriverAction::ArchNvidia,
        _ => return Err(ValidationError::InvalidGpuDriverAction(action.to_string())),
    };

    let compatible = matches!(
        (parsed, distro),
        (GpuDriverAction::UbuntuDrivers, DistroFamily::DebianApt)
            | (GpuDriverAction::FedoraNvidiaAkmod, DistroFamily::FedoraDnf)
            | (GpuDriverAction::ArchNvidiaDkms, DistroFamily::ArchPacman)
            | (GpuDriverAction::ArchNvidia, DistroFamily::ArchPacman)
    );
    if !compatible {
        return Err(ValidationError::GpuDriverDistroMismatch {
            action: action.to_string(),
            distro,
        });
    }

    Ok(parsed)
}

/// Renders an auditable, zero-secret `set -euo pipefail` bash script for AppImage or
/// non-Polkit systems that applies `plan` and persists a [`SystemTransactionJournal`] at
/// `/var/lib/linmove/transactions/<session_id>.json`.
pub fn render_apply_script(
    plan: &SystemOpsPlan,
    session_id: &str,
) -> Result<String, ValidationError> {
    validate_session_id(session_id)?;
    validate_system_ops_plan(plan)?;

    let gpu_action = match &plan.install_gpu_driver {
        Some(raw) => Some(validate_gpu_driver_action(raw, plan.distro_family)?),
        None => None,
    };

    let distro_str = match plan.distro_family {
        DistroFamily::DebianApt => "debian_apt",
        DistroFamily::FedoraDnf => "fedora_dnf",
        DistroFamily::ArchPacman => "arch_pacman",
        DistroFamily::Generic => "generic",
    };

    let mut s = String::with_capacity(4096);
    s.push_str("#!/usr/bin/env bash\n");
    s.push_str("# LinMove auditable system-layer apply script (no secrets stored)\n");
    s.push_str("set -euo pipefail\n");
    s.push_str("export PATH=/usr/sbin:/usr/bin:/sbin:/bin\n");
    s.push_str("export LC_ALL=C LANG=C\n");
    s.push_str("umask 022\n\n");
    s.push_str("if [ \"$(id -u)\" -ne 0 ]; then\n");
    s.push_str(
        "  echo \"LinMove: please run this script as root, e.g.: sudo bash \\\"$0\\\"\" >&2\n",
    );
    s.push_str("  exit 1\n");
    s.push_str("fi\n\n");

    s.push_str(&format!("SESSION_ID={}\n", bash_single_quote(session_id)));
    s.push_str(&format!(
        "DISTRO_FAMILY={}\n",
        bash_single_quote(distro_str)
    ));
    s.push_str(&format!(
        "BACKUP_DIR={}\n",
        bash_single_quote(&format!("{SYSTEM_BACKUPS_DIR}/{session_id}"))
    ));
    s.push_str(&format!(
        "JOURNAL_DIR={}\n",
        bash_single_quote(SYSTEM_TRANSACTIONS_DIR)
    ));
    s.push_str(&format!(
        "JOURNAL_PATH={}\n\n",
        bash_single_quote(&format!("{SYSTEM_TRANSACTIONS_DIR}/{session_id}.json"))
    ));

    s.push_str(
        "ensure_no_symlink_dir() {\n\
           local dir=\"$1\"\n\
           local mode=\"$2\"\n\
           if [ -L \"$dir\" ]; then\n\
             echo \"LinMove: refusing symlink directory $dir\" >&2\n\
             exit 1\n\
           fi\n\
           if [ ! -d \"$dir\" ]; then\n\
             install -d -m \"$mode\" \"$dir\"\n\
           fi\n\
         }\n\n\
         if [ -e \"$JOURNAL_PATH\" ] || [ -L \"$JOURNAL_PATH\" ] || [ -e \"$BACKUP_DIR\" ] || [ -L \"$BACKUP_DIR\" ]; then\n\
           echo \"LinMove: session '$SESSION_ID' already exists at $JOURNAL_PATH or $BACKUP_DIR; refusing to overwrite existing backups/journal\" >&2\n\
           exit 1\n\
         fi\n\n\
         ensure_no_symlink_dir /var/backups/linmove 0700\n\
         ensure_no_symlink_dir \"$BACKUP_DIR\" 0700\n\
         ensure_no_symlink_dir \"$BACKUP_DIR/etc\" 0700\n\
         ensure_no_symlink_dir /var/lib/linmove 0700\n\
         ensure_no_symlink_dir \"$JOURNAL_DIR\" 0700\n\n\
         FILE_RECORDS_JSON=()\n\
         INSTALLED_PKGS_JSON=()\n\
         INSTALLED_SNAPS_JSON=()\n\
         ADDED_REPO_PKGS_JSON=()\n\
         CREATED_PRINTERS_JSON=()\n\
         PREV_DEFAULT_PRINTER=''\n\
         ADDED_GROUPS_JSON=()\n\
         GPU_STARTED=0\n\
         GPU_DRIVER_TOKEN=''\n\
         GPU_INITRAMFS_TOKEN=''\n\
         MODPROBE_PRE_FILES=()\n\
         MODPROBE_RECORDS_JSON=()\n\
         GPU_PKGS_JSON=()\n\
         GPU_JOURNAL_JSON='null'\n\n\
         join_json_array() {\n\
           local out='['\n\
           local first=1\n\
           local item\n\
           for item in \"$@\"; do\n\
             if [ \"$first\" -eq 1 ]; then\n\
               first=0\n\
             else\n\
               out+=','\n\
             fi\n\
             out+=\"$item\"\n\
           done\n\
           out+=']'\n\
           printf '%s' \"$out\"\n\
         }\n\n\
         json_str() {\n\
           local v=\"$1\"\n\
           v=\"${v//\\\\/\\\\\\\\}\"\n\
           v=\"${v//\\\"/\\\\\\\"}\"\n\
           printf '\"%s\"' \"$v\"\n\
         }\n\n\
         scan_new_modprobe_files() {\n\
           if [ -d /etc/modprobe.d ] && [ ! -L /etc/modprobe.d ]; then\n\
             local f base seen old rec\n\
             for f in /etc/modprobe.d/*; do\n\
               [ -e \"$f\" ] || continue\n\
               [ ! -L \"$f\" ] && [ -f \"$f\" ] || continue\n\
               base=$(basename \"$f\")\n\
               seen=0\n\
               if [ \"${#MODPROBE_PRE_FILES[@]}\" -gt 0 ]; then\n\
                 for old in \"${MODPROBE_PRE_FILES[@]}\"; do\n\
                   if [ \"$old\" = \"$base\" ]; then seen=1; break; fi\n\
                 done\n\
               fi\n\
               if [ \"$seen\" -eq 0 ]; then\n\
                 MODPROBE_PRE_FILES+=(\"$base\")\n\
                 rec=\"{\\\"target_path\\\":$(json_str \"$f\"),\\\"backup_path\\\":null,\\\"created_new\\\":true,\\\"original_mode\\\":null}\"\n\
                 MODPROBE_RECORDS_JSON+=(\"$rec\")\n\
               fi\n\
             done\n\
           fi\n\
         }\n\n\
         update_gpu_journal() {\n\
           if [ \"$GPU_STARTED\" -ne 1 ]; then return; fi\n\
           local modprobe_json='[]'\n\
           local gpu_pkgs_json='[]'\n\
           if [ \"${#MODPROBE_RECORDS_JSON[@]}\" -gt 0 ]; then modprobe_json=$(join_json_array \"${MODPROBE_RECORDS_JSON[@]}\"); fi\n\
           if [ \"${#GPU_PKGS_JSON[@]}\" -gt 0 ]; then gpu_pkgs_json=$(join_json_array \"${GPU_PKGS_JSON[@]}\"); fi\n\
           GPU_JOURNAL_JSON=\"{\\\"driver_action\\\":$(json_str \"$GPU_DRIVER_TOKEN\"),\\\"installed_packages\\\":${gpu_pkgs_json},\\\"modprobe_backups\\\":${modprobe_json},\\\"initramfs_tool\\\":$(json_str \"$GPU_INITRAMFS_TOKEN\")}\"\n\
         }\n\n\
         write_journal() {\n\
           if [ \"$GPU_STARTED\" -eq 1 ]; then\n\
             scan_new_modprobe_files || true\n\
             update_gpu_journal || true\n\
           fi\n\
           if [ -L \"$JOURNAL_PATH\" ]; then\n\
             echo \"LinMove: refusing symlink journal $JOURNAL_PATH\" >&2\n\
             return 1\n\
           fi\n\
           local files_json='[]'\n\
           local pkgs_json='[]'\n\
           local snaps_json='[]'\n\
           local repo_pkgs_json='[]'\n\
           local printers_json='[]'\n\
           local groups_json='[]'\n\
           local prev_printer_json='null'\n\
           if [ \"${#FILE_RECORDS_JSON[@]}\" -gt 0 ]; then files_json=$(join_json_array \"${FILE_RECORDS_JSON[@]}\"); fi\n\
           if [ \"${#INSTALLED_PKGS_JSON[@]}\" -gt 0 ]; then pkgs_json=$(join_json_array \"${INSTALLED_PKGS_JSON[@]}\"); fi\n\
           if [ \"${#INSTALLED_SNAPS_JSON[@]}\" -gt 0 ]; then snaps_json=$(join_json_array \"${INSTALLED_SNAPS_JSON[@]}\"); fi\n\
           if [ \"${#ADDED_REPO_PKGS_JSON[@]}\" -gt 0 ]; then repo_pkgs_json=$(join_json_array \"${ADDED_REPO_PKGS_JSON[@]}\"); fi\n\
           if [ \"${#CREATED_PRINTERS_JSON[@]}\" -gt 0 ]; then printers_json=$(join_json_array \"${CREATED_PRINTERS_JSON[@]}\"); fi\n\
           if [ \"${#ADDED_GROUPS_JSON[@]}\" -gt 0 ]; then groups_json=$(join_json_array \"${ADDED_GROUPS_JSON[@]}\"); fi\n\
           if [ -n \"$PREV_DEFAULT_PRINTER\" ]; then prev_printer_json=$(json_str \"$PREV_DEFAULT_PRINTER\"); fi\n\
           local now_secs\n\
           now_secs=$(date +%s)\n\
           local tmp_journal\n\
           tmp_journal=$(umask 077; mktemp \"${JOURNAL_PATH}.tmp.XXXXXX\")\n\
           chmod 0600 \"$tmp_journal\"\n\
           (umask 077; cat > \"$tmp_journal\" <<EOF\n\
         {\n\
           \"session_id\": \"${SESSION_ID}\",\n\
           \"created_at_secs\": ${now_secs},\n\
           \"distro_family\": \"${DISTRO_FAMILY}\",\n\
           \"file_records\": ${files_json},\n\
           \"installed_packages\": ${pkgs_json},\n\
           \"installed_snaps\": ${snaps_json},\n\
           \"added_repos_and_keyrings\": [],\n\
           \"added_repo_packages\": ${repo_pkgs_json},\n\
           \"created_printers\": ${printers_json},\n\
           \"previous_default_printer\": ${prev_printer_json},\n\
           \"added_groups\": ${groups_json},\n\
           \"gpu_driver\": ${GPU_JOURNAL_JSON},\n\
           \"rolled_back\": false\n\
         }\n\
         EOF\n\
           )\n\
           chmod 0600 \"$tmp_journal\"\n\
           mv -f \"$tmp_journal\" \"$JOURNAL_PATH\"\n\
         }\n\
         trap write_journal EXIT\n\n\
         backup_and_record_file() {\n\
           local target=\"$1\"\n\
           local rel=\"${target#/}\"\n\
           if [ -L \"$target\" ]; then\n\
             echo \"LinMove: refusing to modify symlink $target\" >&2\n\
             exit 1\n\
           fi\n\
           if [ -e \"$target\" ] && [ ! -f \"$target\" ]; then\n\
             echo \"LinMove: refusing non-regular target $target\" >&2\n\
             exit 1\n\
           fi\n\
           if [ -f \"$target\" ]; then\n\
             local bpath=\"${BACKUP_DIR}/${rel}\"\n\
             ensure_no_symlink_dir \"$(dirname \"$bpath\")\" 0700\n\
             (umask 077; cp -p \"$target\" \"$bpath\")\n\
             chmod 0600 \"$bpath\"\n\
             local mode_oct\n\
             mode_oct=$(stat -c '%a' \"$target\")\n\
             local mode_dec=$((8#${mode_oct}))\n\
             FILE_RECORDS_JSON+=(\"{\\\"target_path\\\":$(json_str \"$target\"),\\\"backup_path\\\":$(json_str \"$bpath\"),\\\"created_new\\\":false,\\\"original_mode\\\":${mode_dec}}\")\n\
           else\n\
             FILE_RECORDS_JSON+=(\"{\\\"target_path\\\":$(json_str \"$target\"),\\\"backup_path\\\":null,\\\"created_new\\\":true,\\\"original_mode\\\":null}\")\n\
           fi\n\
         }\n\n",
    );

    if !plan.install_packages.is_empty() {
        render_packages_section(&mut s, plan);
    }

    if !plan.install_snaps.is_empty() {
        render_snaps_section(&mut s, plan);
    }

    if !plan.hosts_entries.is_empty() {
        render_hosts_section(&mut s, plan, session_id);
    }

    if !plan.cups_printers.is_empty() {
        render_cups_section(&mut s, plan);
    }

    if !plan.add_groups.is_empty() {
        render_groups_section(&mut s, plan);
    }

    if plan.enable_ntsync {
        render_ntsync_section(&mut s, session_id);
    }

    if plan.set_vm_max_map_count {
        render_sysctl_section(&mut s, session_id);
    }

    if plan.wifi_powersave_disable || !plan.dns_servers.is_empty() {
        render_networkmanager_section(&mut s, plan, session_id);
    }

    if let Some(action) = gpu_action {
        render_gpu_section(&mut s, action);
    }

    s.push_str("echo \"LinMove system apply complete (session: ${SESSION_ID}).\"\n");
    Ok(s)
}

fn render_packages_section(s: &mut String, plan: &SystemOpsPlan) {
    s.push_str("# --- System Packages ---\n");
    match plan.distro_family {
        DistroFamily::DebianApt => {
            s.push_str("TO_INSTALL_PKGS=()\n");
            for pkg in &plan.install_packages {
                let q = bash_single_quote(pkg);
                s.push_str(&format!(
                    "if ! dpkg-query -W -f='${{Status}}' -- {q} 2>/dev/null | grep -Eq '^(install|hold) ok installed$'; then\n  TO_INSTALL_PKGS+=({q})\nfi\n"
                ));
            }
            s.push_str(
                "if [ \"${#TO_INSTALL_PKGS[@]}\" -gt 0 ]; then\n\
                   DEBIAN_FRONTEND=noninteractive apt-get install -y -- \"${TO_INSTALL_PKGS[@]}\"\n\
                   for pkg in \"${TO_INSTALL_PKGS[@]}\"; do\n\
                     INSTALLED_PKGS_JSON+=(\"$(json_str \"$pkg\")\")\n\
                   done\n\
                 fi\n\n",
            );
        }
        DistroFamily::FedoraDnf => {
            s.push_str("TO_INSTALL_PKGS=()\n");
            for pkg in &plan.install_packages {
                let q = bash_single_quote(pkg);
                if pkg.starts_with('@') {
                    s.push_str(&format!("TO_INSTALL_PKGS+=({q})\n"));
                } else {
                    s.push_str(&format!(
                        "if ! rpm -q -- {q} >/dev/null 2>&1; then\n  TO_INSTALL_PKGS+=({q})\nfi\n"
                    ));
                }
            }
            s.push_str(
                "if [ \"${#TO_INSTALL_PKGS[@]}\" -gt 0 ]; then\n\
                   dnf install -y -- \"${TO_INSTALL_PKGS[@]}\"\n\
                   for pkg in \"${TO_INSTALL_PKGS[@]}\"; do\n\
                     INSTALLED_PKGS_JSON+=(\"$(json_str \"$pkg\")\")\n\
                   done\n\
                 fi\n\n",
            );
        }
        DistroFamily::ArchPacman => {
            s.push_str("TO_INSTALL_PKGS=()\n");
            for pkg in &plan.install_packages {
                let q = bash_single_quote(pkg);
                s.push_str(&format!(
                    "if ! pacman -Qq -- {q} >/dev/null 2>&1; then\n  TO_INSTALL_PKGS+=({q})\nfi\n"
                ));
            }
            s.push_str(
                "if [ \"${#TO_INSTALL_PKGS[@]}\" -gt 0 ]; then\n\
                   pacman -S --noconfirm --needed -- \"${TO_INSTALL_PKGS[@]}\"\n\
                   for pkg in \"${TO_INSTALL_PKGS[@]}\"; do\n\
                     INSTALLED_PKGS_JSON+=(\"$(json_str \"$pkg\")\")\n\
                   done\n\
                 fi\n\n",
            );
        }
        DistroFamily::Generic => {
            s.push_str(
                "echo \"LinMove: skipping native package install on Generic distro\" >&2\n\n",
            );
        }
    }
}

fn render_snaps_section(s: &mut String, plan: &SystemOpsPlan) {
    s.push_str("# --- Snap Applications ---\n");
    for snap in &plan.install_snaps {
        let q = bash_single_quote(&snap.name);
        let classic_arg = if snap.classic { " --classic" } else { "" };
        s.push_str(&format!(
            "if ! snap list {q} >/dev/null 2>&1; then\n\
               snap install {q}{classic_arg}\n\
               INSTALLED_SNAPS_JSON+=(\"$(json_str {q})\")\n\
             fi\n"
        ));
    }
    s.push('\n');
}

fn render_hosts_section(s: &mut String, plan: &SystemOpsPlan, session_id: &str) {
    let mut filtered = Vec::new();
    let mut seen = HashSet::new();
    for entry in &plan.hosts_entries {
        if is_loopback_default_hostname(&entry.hostname) {
            continue;
        }
        let key = (entry.ip.clone(), entry.hostname.to_ascii_lowercase());
        if seen.insert(key) {
            filtered.push(entry);
        }
    }
    if filtered.is_empty() {
        return;
    }

    s.push_str("# --- /etc/hosts Merge ---\n");
    s.push_str("HOSTS_ADD_LINES=()\n");
    for entry in filtered {
        let q_ip = bash_single_quote(&entry.ip);
        let q_host = bash_single_quote(&entry.hostname);
        s.push_str(&format!(
            "if [ ! -f /etc/hosts ] || ! awk -v ip={q_ip} -v host={q_host} 'BEGIN{{found=0}} $0 !~ /^[[:space:]]*#/ {{ for (i=2; i<=NF; i++) {{ sub(/#.*/, \"\", $i); if ($1 == ip && tolower($i) == tolower(host)) found=1 }} }} END{{ exit !found }}' /etc/hosts; then\n\
               HOSTS_ADD_LINES+=({q_ip}$'\\t'{q_host})\n\
             fi\n"
        ));
    }
    s.push_str(&format!(
        "if [ \"${{#HOSTS_ADD_LINES[@]}}\" -gt 0 ]; then\n\
           backup_and_record_file /etc/hosts\n\
           tmp_hosts=$(mktemp /etc/.hosts.linmove-tmp.XXXXXX)\n\
           if [ -f /etc/hosts ]; then\n\
             cat /etc/hosts > \"$tmp_hosts\"\n\
             if [ -s \"$tmp_hosts\" ] && [ \"$(tail -c1 \"$tmp_hosts\" | wc -l)\" -eq 0 ]; then\n\
               printf '\\n' >> \"$tmp_hosts\"\n\
             fi\n\
           fi\n\
           printf '%s\\n' {} >> \"$tmp_hosts\"\n\
           for line in \"${{HOSTS_ADD_LINES[@]}}\"; do\n\
             printf '%s\\n' \"$line\" >> \"$tmp_hosts\"\n\
           done\n\
           chmod 0644 \"$tmp_hosts\"\n\
           mv -f \"$tmp_hosts\" /etc/hosts\n\
         fi\n\n",
        bash_single_quote(&format!("# Added by LinMove ({session_id})"))
    ));
}

fn render_cups_section(s: &mut String, plan: &SystemOpsPlan) {
    s.push_str("# --- CUPS Printers ---\n");
    if plan.cups_printers.iter().any(|p| p.is_default) {
        s.push_str(
            "PREV_DEFAULT_RAW=$(lpstat -d 2>/dev/null | sed -n 's/^system default destination:[[:space:]]*//p' | head -n1 || true)\n\
             if [[ \"$PREV_DEFAULT_RAW\" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$ ]]; then\n\
               PREV_DEFAULT_PRINTER=\"$PREV_DEFAULT_RAW\"\n\
             fi\n",
        );
    }

    for printer in &plan.cups_printers {
        let q_name = bash_single_quote(&printer.name);
        let q_uri = bash_single_quote(&printer.uri);
        let q_paper = bash_single_quote(&format!("media={}", printer.paper));
        s.push_str(&format!(
            "if ! lpstat -v {q_name} >/dev/null 2>&1; then\n\
               lpadmin -p {q_name} -E -v {q_uri} -m everywhere -o {q_paper}\n\
               CREATED_PRINTERS_JSON+=(\"$(json_str {q_name})\")\n\
             fi\n"
        ));
        if printer.is_default {
            s.push_str(&format!("lpadmin -d {q_name}\n"));
        }
    }
    s.push('\n');
}

fn render_groups_section(s: &mut String, plan: &SystemOpsPlan) {
    s.push_str("# --- User Groups ---\n");
    let q_user = bash_single_quote(&plan.target_username);
    for group in &plan.add_groups {
        let q_group = bash_single_quote(group);
        s.push_str(&format!(
            "if ! id -nG -- {q_user} 2>/dev/null | tr ' ' '\\n' | grep -Fxq -- {q_group}; then\n\
               usermod -aG {q_group} -- {q_user}\n\
               ADDED_GROUPS_JSON+=(\"{{\\\"username\\\":$(json_str {q_user}),\\\"group\\\":$(json_str {q_group})}}\")\n\
             fi\n"
        ));
    }
    s.push('\n');
}

fn render_ntsync_section(s: &mut String, session_id: &str) {
    s.push_str("# --- Kernel ntsync module ---\n");
    s.push_str("ensure_no_symlink_dir /etc/modules-load.d 0755\n");
    s.push_str("backup_and_record_file /etc/modules-load.d/99-linmove-ntsync.conf\n");
    s.push_str(&format!(
        "tmp_ntsync=$(mktemp /etc/modules-load.d/.99-linmove-ntsync.conf.tmp.XXXXXX)\n\
         cat > \"$tmp_ntsync\" <<'EOF'\n# Managed by LinMove ({session_id})\nntsync\nEOF\n\
         chmod 0644 \"$tmp_ntsync\"\n\
         mv -f \"$tmp_ntsync\" /etc/modules-load.d/99-linmove-ntsync.conf\n\
         modprobe -- ntsync || true\n\n"
    ));
}

fn render_sysctl_section(s: &mut String, session_id: &str) {
    s.push_str("# --- sysctl vm.max_map_count ---\n");
    s.push_str("ensure_no_symlink_dir /etc/sysctl.d 0755\n");
    s.push_str("backup_and_record_file /etc/sysctl.d/99-linmove-gaming.conf\n");
    s.push_str(&format!(
        "tmp_sysctl=$(mktemp /etc/sysctl.d/.99-linmove-gaming.conf.tmp.XXXXXX)\n\
         cat > \"$tmp_sysctl\" <<'EOF'\n# Managed by LinMove ({session_id})\nvm.max_map_count = 1048576\nEOF\n\
         chmod 0644 \"$tmp_sysctl\"\n\
         mv -f \"$tmp_sysctl\" /etc/sysctl.d/99-linmove-gaming.conf\n\
         sysctl -p /etc/sysctl.d/99-linmove-gaming.conf\n\n"
    ));
}

fn render_networkmanager_section(s: &mut String, plan: &SystemOpsPlan, session_id: &str) {
    s.push_str("# --- NetworkManager Safe Tweaks ---\n");
    s.push_str("ensure_no_symlink_dir /etc/NetworkManager 0755\n");
    s.push_str("ensure_no_symlink_dir /etc/NetworkManager/conf.d 0755\n");
    if plan.wifi_powersave_disable {
        s.push_str(
            "backup_and_record_file /etc/NetworkManager/conf.d/99-linmove-wifi-powersave.conf\n",
        );
        s.push_str(&format!(
            "tmp_nm_wifi=$(mktemp /etc/NetworkManager/conf.d/.99-linmove-wifi-powersave.conf.tmp.XXXXXX)\n\
             cat > \"$tmp_nm_wifi\" <<'EOF'\n# Managed by LinMove ({session_id})\n[connection]\nwifi.powersave = 2\nEOF\n\
             chmod 0644 \"$tmp_nm_wifi\"\n\
             mv -f \"$tmp_nm_wifi\" /etc/NetworkManager/conf.d/99-linmove-wifi-powersave.conf\n"
        ));
    }
    if !plan.dns_servers.is_empty() {
        let mut dedup = Vec::new();
        for srv in &plan.dns_servers {
            if !dedup.contains(srv) {
                dedup.push(srv.clone());
            }
        }
        let servers_csv = dedup.join(",");
        s.push_str("backup_and_record_file /etc/NetworkManager/conf.d/99-linmove-dns.conf\n");
        s.push_str(&format!(
            "tmp_nm_dns=$(mktemp /etc/NetworkManager/conf.d/.99-linmove-dns.conf.tmp.XXXXXX)\n\
             cat > \"$tmp_nm_dns\" <<'EOF'\n# Managed by LinMove ({session_id})\n[global-dns-domain-*]\nservers={servers_csv}\nEOF\n\
             chmod 0644 \"$tmp_nm_dns\"\n\
             mv -f \"$tmp_nm_dns\" /etc/NetworkManager/conf.d/99-linmove-dns.conf\n"
        ));
    }
    s.push_str("if command -v nmcli >/dev/null 2>&1; then nmcli general reload || true; fi\n\n");
}

fn render_gpu_section(s: &mut String, action: GpuDriverAction) {
    let initramfs_token = match action {
        GpuDriverAction::UbuntuDrivers => "update_initramfs",
        GpuDriverAction::FedoraNvidiaAkmod => "dracut",
        GpuDriverAction::ArchNvidiaDkms | GpuDriverAction::ArchNvidia => "mkinitcpio",
    };

    s.push_str("# --- GPU Driver Installation & modprobe.d Backup ---\n");
    s.push_str(&format!(
        "GPU_STARTED=1\n\
         GPU_DRIVER_TOKEN={}\n\
         GPU_INITRAMFS_TOKEN={}\n\
         if [ -L /etc/modprobe.d ]; then\n\
           echo \"LinMove: refusing symlink directory /etc/modprobe.d\" >&2\n\
           exit 1\n\
         fi\n\
         if [ -d /etc/modprobe.d ]; then\n\
           ensure_no_symlink_dir \"$BACKUP_DIR/etc/modprobe.d\" 0700\n\
           for f in /etc/modprobe.d/*; do\n\
             [ -e \"$f\" ] || continue\n\
             [ ! -L \"$f\" ] && [ -f \"$f\" ] || continue\n\
             base=$(basename \"$f\")\n\
             MODPROBE_PRE_FILES+=(\"$base\")\n\
             (umask 077; cp -p \"$f\" \"$BACKUP_DIR/etc/modprobe.d/$base\")\n\
             chmod 0600 \"$BACKUP_DIR/etc/modprobe.d/$base\"\n\
             mode_oct=$(stat -c '%a' \"$f\")\n\
             mode_dec=$((8#${{mode_oct}}))\n\
             MODPROBE_RECORDS_JSON+=(\"{{\\\"target_path\\\":$(json_str \"$f\"),\\\"backup_path\\\":$(json_str \"$BACKUP_DIR/etc/modprobe.d/$base\"),\\\"created_new\\\":false,\\\"original_mode\\\":${{mode_dec}}}}\")\n\
           done\n\
         fi\n\
         update_gpu_journal\n",
        bash_single_quote(action.as_token()),
        bash_single_quote(initramfs_token),
    ));

    match action {
        GpuDriverAction::UbuntuDrivers => {
            s.push_str(
                "PRE_NV=$(dpkg-query -W -f='${db:Status-Abbrev}\\t${Package}\\t${binary:Package}\\n' 'nvidia*' 'libnvidia*' 'xserver-xorg-video-nvidia*' 2>/dev/null | awk -F'\\t' '$1 ~ /^[ih]i ?$/ { pkg = ($3 ~ /:i386$/) ? $3 : $2; print pkg }' | sort -u || true)\n\
                 DEBIAN_FRONTEND=noninteractive ubuntu-drivers install\n\
                 POST_NV=$(dpkg-query -W -f='${db:Status-Abbrev}\\t${Package}\\t${binary:Package}\\n' 'nvidia*' 'libnvidia*' 'xserver-xorg-video-nvidia*' 2>/dev/null | awk -F'\\t' '$1 ~ /^[ih]i ?$/ { pkg = ($3 ~ /:i386$/) ? $3 : $2; print pkg }' | sort -u || true)\n\
                 while IFS= read -r pkg; do\n\
                   [ -n \"$pkg\" ] || continue\n\
                   if ! grep -Fxq -- \"$pkg\" <<< \"$PRE_NV\"; then\n\
                     GPU_PKGS_JSON+=(\"$(json_str \"$pkg\")\")\n\
                   fi\n\
                 done <<< \"$POST_NV\"\n",
            );
        }
        GpuDriverAction::FedoraNvidiaAkmod => {
            s.push_str(
                "if ! rpm -q rpmfusion-nonfree-release >/dev/null 2>&1; then\n\
                   FED_VER=$(rpm -E %fedora)\n\
                   if [[ ! \"$FED_VER\" =~ ^[0-9]{1,3}$ ]]; then\n\
                     echo \"LinMove: invalid Fedora release version '$FED_VER'\" >&2\n\
                     exit 1\n\
                   fi\n\
                   if ! rpm -q rpmfusion-free-release >/dev/null 2>&1; then\n\
                     dnf install -y \"https://mirrors.rpmfusion.org/free/fedora/rpmfusion-free-release-${FED_VER}.noarch.rpm\" \"https://mirrors.rpmfusion.org/nonfree/fedora/rpmfusion-nonfree-release-${FED_VER}.noarch.rpm\"\n\
                     ADDED_REPO_PKGS_JSON+=(\"\\\"rpmfusion-free-release\\\"\" \"\\\"rpmfusion-nonfree-release\\\"\")\n\
                   else\n\
                     dnf install -y \"https://mirrors.rpmfusion.org/nonfree/fedora/rpmfusion-nonfree-release-${FED_VER}.noarch.rpm\"\n\
                     ADDED_REPO_PKGS_JSON+=(\"\\\"rpmfusion-nonfree-release\\\"\")\n\
                   fi\n\
                 fi\n\
                 GPU_CANDIDATES=(akmod-nvidia xorg-x11-drv-nvidia-cuda)\n\
                 GPU_TO_INSTALL=()\n\
                 for pkg in \"${GPU_CANDIDATES[@]}\"; do\n\
                   if ! rpm -q -- \"$pkg\" >/dev/null 2>&1; then GPU_TO_INSTALL+=(\"$pkg\"); fi\n\
                 done\n\
                 if [ \"${#GPU_TO_INSTALL[@]}\" -gt 0 ]; then\n\
                   dnf install -y -- \"${GPU_TO_INSTALL[@]}\"\n\
                   for pkg in \"${GPU_TO_INSTALL[@]}\"; do GPU_PKGS_JSON+=(\"$(json_str \"$pkg\")\"); done\n\
                 fi\n",
            );
        }
        GpuDriverAction::ArchNvidiaDkms | GpuDriverAction::ArchNvidia => {
            let pkgs = match action {
                GpuDriverAction::ArchNvidiaDkms => "nvidia-dkms nvidia-utils",
                _ => "nvidia nvidia-utils",
            };
            s.push_str(&format!(
                "GPU_CANDIDATES=({pkgs})\n\
                 GPU_TO_INSTALL=()\n\
                 for pkg in \"${{GPU_CANDIDATES[@]}}\"; do\n\
                   if ! pacman -Qq -- \"$pkg\" >/dev/null 2>&1; then GPU_TO_INSTALL+=(\"$pkg\"); fi\n\
                 done\n\
                 if [ \"${{#GPU_TO_INSTALL[@]}}\" -gt 0 ]; then\n\
                   pacman -S --noconfirm --needed -- \"${{GPU_TO_INSTALL[@]}}\"\n\
                   for pkg in \"${{GPU_TO_INSTALL[@]}}\"; do GPU_PKGS_JSON+=(\"$(json_str \"$pkg\")\"); done\n\
                 fi\n"
            ));
        }
    }

    s.push_str(
        "scan_new_modprobe_files\n\
         update_gpu_journal\n\n",
    );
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

/// Validates `plan` and `session_id`, then atomically writes `~/linmove-system-apply.sh`
/// with mode `0700`, refusing to follow symlinks at the target path.
pub fn write_apply_script(
    home_dir: &Path,
    plan: &SystemOpsPlan,
    session_id: &str,
) -> Result<PathBuf, io::Error> {
    let script = render_apply_script(plan, session_id)
        .map_err(|err| io::Error::new(ErrorKind::InvalidInput, err.to_string()))?;

    let canonical_home = fs::canonicalize(home_dir)?;
    let home_fd = Dir::open(
        &canonical_home,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| io::Error::from_raw_os_error(e as i32))?;

    match fstatat(
        &home_fd,
        APPLY_SCRIPT_FILENAME,
        AtFlags::AT_SYMLINK_NOFOLLOW,
    ) {
        Ok(st) => {
            let ftype = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;
            if ftype == SFlag::S_IFLNK {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "refusing to overwrite symlink at `{}`",
                        home_dir.join(APPLY_SCRIPT_FILENAME).display()
                    ),
                ));
            }
            if ftype != SFlag::S_IFREG {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "refusing to overwrite non-regular file at `{}`",
                        home_dir.join(APPLY_SCRIPT_FILENAME).display()
                    ),
                ));
            }
        }
        Err(Errno::ENOENT) => {}
        Err(e) => return Err(io::Error::from_raw_os_error(e as i32)),
    }

    let seq = SCRIPT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = canonical_home.join(format!(
        ".{APPLY_SCRIPT_FILENAME}.linmove-tmp-{}-{seq}",
        std::process::id()
    ));

    let mut tmp = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(&tmp_path)?;

    let write_res = (|| -> Result<(), io::Error> {
        tmp.write_all(script.as_bytes())?;
        tmp.set_permissions(fs::Permissions::from_mode(0o700))?;
        tmp.sync_all()?;
        Ok(())
    })();
    drop(tmp);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let target_canonical = canonical_home.join(APPLY_SCRIPT_FILENAME);
    if let Err(err) = fs::rename(&tmp_path, &target_canonical) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(home_dir.join(APPLY_SCRIPT_FILENAME))
}
