//! LAN peer discovery (mDNS `_linmove._tcp.local.`, UDP broadcast `41790/udp`,
//! manual `IP:41791` endpoint builder) and host firewall readiness detection.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::model::{DeKind, FirewallStatus, Role, SystemProfile};

/// DNS-SD mDNS service type advertised by LinMove instances on the local network.
pub const MDNS_SERVICE_TYPE: &str = "_linmove._tcp.local.";

/// UDP port used for LAN broadcast beacon discovery fallback.
pub const DISCOVERY_UDP_PORT: u16 = 41790;

/// TCP port used for TLS 1.3 pairing and file/control streaming.
pub const TRANSFER_TCP_PORT: u16 = 41791;

const UDP_BEACON_MAGIC: &str = "linmove-discovery-v1";
const UDP_BEACON_INTERVAL: Duration = Duration::from_millis(500);
const DISCOVERY_CHANNEL_CAPACITY: usize = 64;

/// Transport mechanism that discovered a remote LinMove peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySource {
    Mdns,
    UdpBroadcast,
    Manual,
}

/// Summary metadata advertised by a peer on the LAN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DiscoveredPeer {
    pub instance_id: String,
    pub hostname: String,
    pub role: Role,
    pub distro: String,
    pub de: String,
    pub free_gb: u64,
    pub addr: SocketAddr,
    pub source: DiscoverySource,
}

/// Errors produced by LAN discovery advertisement, browsing, or manual address parsing.
#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("invalid manual peer address `{input}`: {reason}")]
    InvalidManualAddress { input: String, reason: String },
    #[error("failed to initialize LAN discovery backends (mDNS: {mdns}; UDP: {udp})")]
    BackendUnavailable { mdns: String, udp: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UdpBeaconPayload {
    magic: String,
    instance_id: String,
    hostname: String,
    role: Role,
    distro: String,
    de: String,
    free_gb: u64,
    transfer_port: u16,
}

/// Active LAN advertisement handle; dropping or calling [`Self::stop`] unregisters mDNS and stops UDP beacons.
pub struct AdvertiseHandle {
    shutdown_tx: watch::Sender<bool>,
    udp_task: Option<JoinHandle<()>>,
    mdns: Option<(ServiceDaemon, String)>,
}

impl AdvertiseHandle {
    /// Stops UDP beacon broadcasting and unregisters the mDNS service cleanly.
    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.udp_task.take() {
            let _ = task.await;
        }
        if let Some((daemon, fullname)) = self.mdns.take() {
            let _ = daemon.unregister(&fullname);
            let _ = daemon.shutdown();
        }
    }
}

impl Drop for AdvertiseHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.udp_task.take() {
            task.abort();
        }
        if let Some((daemon, fullname)) = self.mdns.take() {
            let _ = daemon.unregister(&fullname);
            let _ = daemon.shutdown();
        }
    }
}

/// Active LAN discovery browser yielding [`DiscoveredPeer`] updates via `rx`.
pub struct BrowseHandle {
    pub rx: mpsc::Receiver<DiscoveredPeer>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    mdns: Option<ServiceDaemon>,
}

impl BrowseHandle {
    /// Stops mDNS browsing and the UDP beacon listener cleanly.
    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }
        if let Some(daemon) = self.mdns.take() {
            let _ = daemon.stop_browse(MDNS_SERVICE_TYPE);
            let _ = daemon.shutdown();
        }
    }
}

impl Drop for BrowseHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            task.abort();
        }
        if let Some(daemon) = self.mdns.take() {
            let _ = daemon.stop_browse(MDNS_SERVICE_TYPE);
            let _ = daemon.shutdown();
        }
    }
}

/// Coordinates mDNS (`_linmove._tcp.local.`), UDP broadcast (`41790/udp`), and manual `IP:41791` discovery.
#[derive(Debug, Clone)]
pub struct LanDiscovery {
    instance_id: String,
    udp_port: u16,
    transfer_port: u16,
}

impl Default for LanDiscovery {
    fn default() -> Self {
        Self::new()
    }
}

impl LanDiscovery {
    /// Creates a `LanDiscovery` coordinator using the standard LinMove ports (`41790/udp`, `41791/tcp`).
    pub fn new() -> Self {
        Self::with_ports(DISCOVERY_UDP_PORT, TRANSFER_TCP_PORT)
    }

    /// Creates a `LanDiscovery` coordinator with explicit UDP discovery and TCP transfer ports.
    pub fn with_ports(udp_port: u16, transfer_port: u16) -> Self {
        Self {
            instance_id: generate_instance_id(),
            udp_port,
            transfer_port,
        }
    }

    /// Parses a manual IP or `IP:port` string into a [`SocketAddr`], defaulting to `41791/tcp`.
    pub fn manual_peer(input: &str) -> Result<SocketAddr, DiscoveryError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(DiscoveryError::InvalidManualAddress {
                input: input.to_string(),
                reason: "address must not be empty".to_string(),
            });
        }
        if let Ok(sock) = trimmed.parse::<SocketAddr>() {
            return Ok(sock);
        }
        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, TRANSFER_TCP_PORT));
        }
        Err(DiscoveryError::InvalidManualAddress {
            input: input.to_string(),
            reason: "expected IPv4/IPv6 address or IP:port".to_string(),
        })
    }

    /// Starts advertising this machine via mDNS TXT records and periodic UDP beacons.
    pub async fn advertise(
        &self,
        profile: &SystemProfile,
        role: Role,
    ) -> Result<AdvertiseHandle, DiscoveryError> {
        let de_label = format_de_label(profile.de);
        let role_label = format_role_label(role);
        let free_gb = profile.free_bytes / (1024 * 1024 * 1024);
        let free_gb_str = free_gb.to_string();

        let mdns_res = start_mdns_advertise(
            &self.instance_id,
            profile,
            &role_label,
            &de_label,
            &free_gb_str,
            self.transfer_port,
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let udp_res = bind_udp_sender_socket();
        let udp_task = match udp_res {
            Ok(sock) => {
                let payload = UdpBeaconPayload {
                    magic: UDP_BEACON_MAGIC.to_string(),
                    instance_id: self.instance_id.clone(),
                    hostname: profile.hostname.clone(),
                    role,
                    distro: profile.distro_id.clone(),
                    de: de_label,
                    free_gb,
                    transfer_port: self.transfer_port,
                };
                let udp_port = self.udp_port;
                Some(tokio::spawn(run_udp_beacon_loop(
                    sock,
                    udp_port,
                    payload,
                    shutdown_rx,
                )))
            }
            Err(_) => None,
        };

        if mdns_res.is_err() && udp_task.is_none() {
            return Err(DiscoveryError::BackendUnavailable {
                mdns: mdns_res.err().unwrap_or_else(|| "unavailable".to_string()),
                udp: "failed to bind UDP beacon socket".to_string(),
            });
        }

        Ok(AdvertiseHandle {
            shutdown_tx,
            udp_task,
            mdns: mdns_res.ok(),
        })
    }

    /// Starts listening for remote LinMove peers via mDNS and UDP broadcast.
    pub async fn browse(&self) -> Result<BrowseHandle, DiscoveryError> {
        let (tx, rx) = mpsc::channel(DISCOVERY_CHANNEL_CAPACITY);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();

        let mdns_res = start_mdns_browse(&self.instance_id, tx.clone(), shutdown_rx.clone());
        let mdns_daemon = match mdns_res {
            Ok((daemon, task)) => {
                tasks.push(task);
                Some(daemon)
            }
            Err(err) => {
                let mdns_err = err;
                let udp_res = bind_udp_listener_socket(self.udp_port);
                return match udp_res {
                    Ok(sock) => {
                        tasks.push(tokio::spawn(run_udp_listener_loop(
                            sock,
                            self.instance_id.clone(),
                            tx,
                            shutdown_rx,
                        )));
                        Ok(BrowseHandle {
                            rx,
                            shutdown_tx,
                            tasks,
                            mdns: None,
                        })
                    }
                    Err(udp_err) => Err(DiscoveryError::BackendUnavailable {
                        mdns: mdns_err,
                        udp: udp_err.to_string(),
                    }),
                };
            }
        };

        if let Ok(sock) = bind_udp_listener_socket(self.udp_port) {
            tasks.push(tokio::spawn(run_udp_listener_loop(
                sock,
                self.instance_id.clone(),
                tx,
                shutdown_rx,
            )));
        }

        Ok(BrowseHandle {
            rx,
            shutdown_tx,
            tasks,
            mdns: mdns_daemon,
        })
    }
}

fn generate_instance_id() -> String {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        return format!("pid-{}", std::process::id());
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn format_role_label(role: Role) -> String {
    match role {
        Role::Sender => "sender".to_string(),
        Role::Receiver => "receiver".to_string(),
    }
}

fn parse_role_label(s: &str) -> Option<Role> {
    match s.trim() {
        "sender" => Some(Role::Sender),
        "receiver" => Some(Role::Receiver),
        _ => None,
    }
}

fn format_de_label(de: DeKind) -> String {
    match de {
        DeKind::KdePlasma { major } => format!("kde_plasma_{major}"),
        DeKind::Gnome => "gnome".to_string(),
        DeKind::Generic => "generic".to_string(),
    }
}

fn sanitize_dns_label(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "linmove-host".to_string()
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn truncate_txt_val(val: &str, max_bytes: usize) -> &str {
    if val.len() <= max_bytes {
        return val;
    }
    let mut end = max_bytes;
    while end > 0 && !val.is_char_boundary(end) {
        end -= 1;
    }
    &val[..end]
}

fn start_mdns_advertise(
    instance_id: &str,
    profile: &SystemProfile,
    role_label: &str,
    de_label: &str,
    free_gb: &str,
    transfer_port: u16,
) -> Result<(ServiceDaemon, String), String> {
    let daemon = ServiceDaemon::new().map_err(|e| e.to_string())?;
    let instance_name = format!("linmove-{instance_id}");
    let host_name = format!("{}.local.", sanitize_dns_label(&profile.hostname));
    let hostname_txt = truncate_txt_val(&profile.hostname, 200);
    let distro_txt = truncate_txt_val(&profile.distro_id, 200);
    let de_txt = truncate_txt_val(de_label, 200);
    let props = [
        ("instance_id", instance_id),
        ("role", role_label),
        ("hostname", hostname_txt),
        ("distro", distro_txt),
        ("de", de_txt),
        ("free_gb", free_gb),
    ];
    let info = ServiceInfo::new(
        MDNS_SERVICE_TYPE,
        &instance_name,
        &host_name,
        "",
        transfer_port,
        &props[..],
    )
    .map_err(|e| e.to_string())?
    .enable_addr_auto();
    let fullname = info.get_fullname().to_string();
    daemon.register(info).map_err(|e| e.to_string())?;
    Ok((daemon, fullname))
}

fn start_mdns_browse(
    own_instance_id: &str,
    tx: mpsc::Sender<DiscoveredPeer>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(ServiceDaemon, JoinHandle<()>), String> {
    let daemon = ServiceDaemon::new().map_err(|e| e.to_string())?;
    let receiver = daemon
        .browse(MDNS_SERVICE_TYPE)
        .map_err(|e| e.to_string())?;
    let own_id = own_instance_id.to_string();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                event = receiver.recv_async() => {
                    let Ok(event) = event else { break; };
                    if let ServiceEvent::ServiceResolved(resolved) = event {
                        if let Some(peer) = peer_from_resolved(&resolved, &own_id) {
                            if tx.send(peer).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    Ok((daemon, task))
}

fn peer_from_resolved(
    resolved: &mdns_sd::ResolvedService,
    own_instance_id: &str,
) -> Option<DiscoveredPeer> {
    let instance_id = resolved
        .get_property_val_str("instance_id")
        .unwrap_or(&resolved.fullname)
        .to_string();
    if instance_id == own_instance_id {
        return None;
    }
    let role = resolved
        .get_property_val_str("role")
        .and_then(parse_role_label)?;
    let hostname = resolved
        .get_property_val_str("hostname")
        .unwrap_or_else(|| resolved.host.trim_end_matches('.'))
        .to_string();
    let distro = resolved
        .get_property_val_str("distro")
        .unwrap_or("linux")
        .to_string();
    let de = resolved
        .get_property_val_str("de")
        .unwrap_or("generic")
        .to_string();
    let free_gb = resolved
        .get_property_val_str("free_gb")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);

    // Prefer IPv4 address first for LAN stability, then fall back to IPv6.
    let ip = resolved
        .addresses
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| resolved.addresses.iter().next())?
        .to_ip_addr();

    Some(DiscoveredPeer {
        instance_id,
        hostname,
        role,
        distro,
        de,
        free_gb,
        addr: SocketAddr::new(ip, resolved.port),
        source: DiscoverySource::Mdns,
    })
}

fn bind_udp_sender_socket() -> std::io::Result<UdpSocket> {
    let std_sock = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    std_sock.set_broadcast(true)?;
    std_sock.set_nonblocking(true)?;
    UdpSocket::from_std(std_sock)
}

fn bind_udp_listener_socket(udp_port: u16) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_broadcast(true)?;
    sock.set_nonblocking(true)?;
    let addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, udp_port);
    sock.bind(&addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

async fn run_udp_beacon_loop(
    sock: UdpSocket,
    udp_port: u16,
    payload: UdpBeaconPayload,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let Ok(bytes) = serde_json::to_vec(&payload) else {
        return;
    };
    let broadcast_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), udp_port);
    let loopback_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let _ = sock.send_to(&bytes, broadcast_target).await;
        let _ = sock.send_to(&bytes, loopback_target).await;

        tokio::select! {
            _ = tokio::time::sleep(UDP_BEACON_INTERVAL) => {}
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
}

async fn run_udp_listener_loop(
    sock: UdpSocket,
    own_instance_id: String,
    tx: mpsc::Sender<DiscoveredPeer>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = [0u8; 4096];
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            recv_res = sock.recv_from(&mut buf) => {
                let Ok((len, src_addr)) = recv_res else { continue; };
                let Ok(beacon) = serde_json::from_slice::<UdpBeaconPayload>(&buf[..len]) else {
                    continue;
                };
                if beacon.magic != UDP_BEACON_MAGIC || beacon.instance_id == own_instance_id {
                    continue;
                }
                let peer = DiscoveredPeer {
                    instance_id: beacon.instance_id,
                    hostname: beacon.hostname,
                    role: beacon.role,
                    distro: beacon.distro,
                    de: beacon.de,
                    free_gb: beacon.free_gb,
                    addr: SocketAddr::new(src_addr.ip(), beacon.transfer_port),
                    source: DiscoverySource::UdpBroadcast,
                };
                if tx.send(peer).await.is_err() {
                    break;
                }
            }
        }
    }
}

/// Parses `firewall-cmd --list-ports` output into [`FirewallStatus`] for `41791/tcp` and `41790/udp`.
pub fn parse_firewalld_ports(active: bool, open_ports_stdout: &str) -> FirewallStatus {
    if !active {
        return FirewallStatus::Open;
    }

    let tokens: Vec<&str> = open_ports_stdout.split_whitespace().collect();
    let tcp_open = firewalld_has_port(&tokens, TRANSFER_TCP_PORT, "tcp");
    let udp_open = firewalld_has_port(&tokens, DISCOVERY_UDP_PORT, "udp");

    let mut missing_ports = Vec::new();
    if !tcp_open {
        missing_ports.push(format!("{TRANSFER_TCP_PORT}/tcp"));
    }
    if !udp_open {
        missing_ports.push(format!("{DISCOVERY_UDP_PORT}/udp"));
    }

    if missing_ports.is_empty() {
        FirewallStatus::Open
    } else {
        let flags: Vec<String> = missing_ports
            .iter()
            .map(|port| format!("--add-port={port}"))
            .collect();
        FirewallStatus::Blocked {
            backend: "firewalld".to_string(),
            missing_ports,
            fix_command: format!("sudo firewall-cmd {}", flags.join(" ")),
        }
    }
}

fn firewalld_has_port(tokens: &[&str], target_port: u16, proto: &str) -> bool {
    let suffix = format!("/{proto}");
    tokens.iter().any(|tok| {
        let Some(port_part) = tok.strip_suffix(&suffix) else {
            return false;
        };
        if let Ok(single) = port_part.parse::<u16>() {
            return single == target_port;
        }
        if let Some((start_s, end_s)) = port_part.split_once('-') {
            if let (Ok(start), Ok(end)) = (start_s.parse::<u16>(), end_s.parse::<u16>()) {
                return target_port >= start && target_port <= end;
            }
        }
        false
    })
}

/// Parses `ufw status` output into [`FirewallStatus`] for `41791/tcp` and `41790/udp`.
pub fn parse_ufw_status(stdout: &str) -> FirewallStatus {
    let mut is_active = None;
    let mut tcp_open = false;
    let mut udp_open = false;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("status:") {
            let state = rest.trim();
            if state == "inactive" {
                is_active = Some(false);
                break;
            }
            if state.starts_with("active") {
                is_active = Some(true);
            }
            continue;
        }

        if is_active == Some(true) {
            // Skip IPv6-only lines so an IPv6 rule does not mask a blocked IPv4 port.
            if lower.contains("(v6)") {
                continue;
            }
            let parts: Vec<&str> = lower.split_whitespace().collect();
            if parts.len() < 2 {
                continue;
            }
            let target = parts[0];
            let action = parts[1];
            if action != "allow" || parts.get(2).copied() == Some("out") {
                continue;
            }
            if target == "41791/tcp" || target == "41791" {
                tcp_open = true;
            }
            if target == "41790/udp" || target == "41790" {
                udp_open = true;
            }
        }
    }

    match is_active {
        Some(false) => FirewallStatus::Open,
        Some(true) => {
            let mut missing_ports = Vec::new();
            if !tcp_open {
                missing_ports.push(format!("{TRANSFER_TCP_PORT}/tcp"));
            }
            if !udp_open {
                missing_ports.push(format!("{DISCOVERY_UDP_PORT}/udp"));
            }
            if missing_ports.is_empty() {
                FirewallStatus::Open
            } else {
                let cmds: Vec<String> = missing_ports
                    .iter()
                    .map(|port| format!("sudo ufw allow {port}"))
                    .collect();
                FirewallStatus::Blocked {
                    backend: "ufw".to_string(),
                    missing_ports,
                    fix_command: cmds.join(" && "),
                }
            }
        }
        None => FirewallStatus::Unknown,
    }
}

/// Detects host `firewalld` / `ufw` readiness for LinMove ports `41791/tcp` and `41790/udp`.
pub fn detect_firewall_status() -> FirewallStatus {
    for bin in [
        "firewall-cmd",
        "/usr/bin/firewall-cmd",
        "/usr/sbin/firewall-cmd",
    ] {
        match Command::new(bin)
            .arg("--state")
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .output()
        {
            Ok(out) => {
                let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if out.status.success() && state == "running" {
                    return match Command::new(bin)
                        .arg("--list-ports")
                        .env("LC_ALL", "C")
                        .env("LANG", "C")
                        .output()
                    {
                        Ok(ports_out) if ports_out.status.success() => {
                            let ports_stdout = String::from_utf8_lossy(&ports_out.stdout);
                            parse_firewalld_ports(true, &ports_stdout)
                        }
                        _ => FirewallStatus::Unknown,
                    };
                }
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(_) => return FirewallStatus::Unknown,
        }
    }

    detect_ufw_status_from(
        &["ufw", "/usr/sbin/ufw", "/sbin/ufw"],
        Path::new("/etc/ufw/ufw.conf"),
    )
}

/// Probes candidate `ufw` binary paths and falls back to `ufw.conf` when `ufw` is missing or restricted.
pub fn detect_ufw_status_from(candidates: &[&str], ufw_conf_path: &Path) -> FirewallStatus {
    let mut saw_non_not_found_err = false;
    for bin in candidates {
        match Command::new(bin)
            .arg("status")
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .output()
        {
            Ok(out) => {
                if out.status.success() {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    return parse_ufw_status(&stdout);
                }
                return ufw_conf_fallback(ufw_conf_path, true);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(_) => {
                saw_non_not_found_err = true;
            }
        }
    }

    ufw_conf_fallback(ufw_conf_path, saw_non_not_found_err)
}

fn ufw_conf_fallback(ufw_conf_path: &Path, binary_present_or_restricted: bool) -> FirewallStatus {
    match std::fs::read_to_string(ufw_conf_path) {
        Ok(content) => {
            for line in content.lines() {
                let trimmed = line.trim();
                if let Some(val) = trimmed.strip_prefix("ENABLED=") {
                    if val.trim().eq_ignore_ascii_case("no") {
                        return FirewallStatus::Open;
                    }
                    return FirewallStatus::Unknown;
                }
            }
            FirewallStatus::Unknown
        }
        Err(err) if err.kind() == ErrorKind::NotFound && !binary_present_or_restricted => {
            FirewallStatus::Open
        }
        Err(_) => FirewallStatus::Unknown,
    }
}
