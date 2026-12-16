//! OS distribution detection, manual package filtering, third-party apt repository
//! safety evaluation, same-family diffing, and cross-distro package translation.

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::DistroFamily;

const PACKAGES_MAP_TOML: &str = include_str!("../data/packages-map.toml");

/// Errors produced while probing the local operating system and package database.
#[derive(Debug, Error)]
pub enum OsError {
    #[error("could not read /etc/os-release or /usr/lib/os-release: {0}")]
    OsReleaseRead(#[from] std::io::Error),
    #[error("package manager command `{command}` failed: {reason}")]
    CommandFailed { command: String, reason: String },
    #[error("embedded package map TOML is invalid: {0}")]
    InvalidPackageMap(String),
}

/// Parsed fields from `/etc/os-release`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct OsReleaseInfo {
    pub id: String,
    pub id_like: Vec<String>,
    pub version_id: Option<String>,
    pub version_codename: Option<String>,
    pub pretty_name: Option<String>,
    pub distro_family: DistroFamily,
}

/// Discovered third-party apt repository entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RepoSource {
    pub name: String,
    pub uri: String,
}

/// Safety decision on whether a third-party apt repository may be transferred automatically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ThirdPartyRepoDecision {
    pub name: String,
    pub uri: String,
    pub auto_transfer: bool,
    pub reason: String,
}

/// Cross-distro package translation entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct MappedPackage {
    pub canonical: String,
    pub source: String,
    pub target: String,
}

/// Result of comparing Sender and Receiver packages and apt repositories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PackageDiff {
    pub install_native: Vec<String>,
    pub install_aur: Vec<String>,
    pub mapped_cross_distro: Vec<MappedPackage>,
    pub unmapped: Vec<String>,
    pub third_party_repos: Vec<ThirdPartyRepoDecision>,
}

/// Result of probing the local Linux host OS, manual packages, AUR helpers, and apt repos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct OsProbeResult {
    pub os_release: OsReleaseInfo,
    pub distro_family: DistroFamily,
    pub packages: Vec<String>,
    pub aur_packages: Vec<String>,
    pub aur_helpers: Vec<String>,
    pub third_party_repos: Vec<RepoSource>,
}

#[derive(Debug, Deserialize)]
struct PackageMapFile {
    package: Vec<PackageMapEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct PackageMapEntry {
    canonical: String,
    #[serde(default)]
    apt: Vec<String>,
    #[serde(default)]
    dnf: Vec<String>,
    #[serde(default)]
    pacman: Vec<String>,
}

impl PackageMapEntry {
    fn names_for(&self, family: DistroFamily) -> &[String] {
        match family {
            DistroFamily::DebianApt => &self.apt,
            DistroFamily::FedoraDnf => &self.dnf,
            DistroFamily::ArchPacman => &self.pacman,
            DistroFamily::Generic => &[],
        }
    }
}

struct PackageMapIndex {
    entries: Vec<PackageMapEntry>,
    apt_lookup: HashMap<String, usize>,
    dnf_lookup: HashMap<String, usize>,
    pacman_lookup: HashMap<String, usize>,
}

impl PackageMapIndex {
    fn load() -> Result<Self, OsError> {
        let parsed: PackageMapFile = toml::from_str(PACKAGES_MAP_TOML)
            .map_err(|err| OsError::InvalidPackageMap(err.to_string()))?;

        let mut apt_lookup = HashMap::new();
        let mut dnf_lookup = HashMap::new();
        let mut pacman_lookup = HashMap::new();

        for (idx, entry) in parsed.package.iter().enumerate() {
            for name in &entry.apt {
                apt_lookup.entry(name.clone()).or_insert(idx);
            }
            for name in &entry.dnf {
                dnf_lookup.entry(name.clone()).or_insert(idx);
            }
            for name in &entry.pacman {
                pacman_lookup.entry(name.clone()).or_insert(idx);
            }
        }

        Ok(Self {
            entries: parsed.package,
            apt_lookup,
            dnf_lookup,
            pacman_lookup,
        })
    }

    fn lookup(&self, family: DistroFamily, pkg_name: &str) -> Option<&PackageMapEntry> {
        let idx = match family {
            DistroFamily::DebianApt => self.apt_lookup.get(pkg_name).copied(),
            DistroFamily::FedoraDnf => self.dnf_lookup.get(pkg_name).copied(),
            DistroFamily::ArchPacman => self.pacman_lookup.get(pkg_name).copied(),
            DistroFamily::Generic => None,
        }?;
        self.entries.get(idx)
    }
}

fn package_map() -> &'static PackageMapIndex {
    static MAP: OnceLock<PackageMapIndex> = OnceLock::new();
    MAP.get_or_init(|| PackageMapIndex::load().expect("embedded packages-map.toml must be valid"))
}

/// Parses `/etc/os-release` key-value lines into structured [`OsReleaseInfo`].
pub fn parse_os_release(content: &str) -> OsReleaseInfo {
    let mut id = String::new();
    let mut id_like = Vec::new();
    let mut version_id = None;
    let mut version_codename = None;
    let mut pretty_name = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = unquote_os_release_value(raw_val.trim());
        match key {
            "ID" => id = val.to_ascii_lowercase(),
            "ID_LIKE" => {
                id_like = val
                    .split_whitespace()
                    .map(|token| token.to_ascii_lowercase())
                    .filter(|token| !token.is_empty())
                    .collect();
            }
            "VERSION_ID" if !val.is_empty() => version_id = Some(val),
            "VERSION_CODENAME" if !val.is_empty() => {
                version_codename = Some(val.to_ascii_lowercase());
            }
            "PRETTY_NAME" if !val.is_empty() => pretty_name = Some(val),
            _ => {}
        }
    }

    let distro_family = classify_distro_family(&id, &id_like);

    OsReleaseInfo {
        id,
        id_like,
        version_id,
        version_codename,
        pretty_name,
        distro_family,
    }
}

fn unquote_os_release_value(raw: &str) -> String {
    let inner = if (raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2)
        || (raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2)
    {
        &raw[1..raw.len() - 1]
    } else {
        raw
    };

    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Classifies the [`DistroFamily`] from `ID` and `ID_LIKE` fields of `/etc/os-release`.
pub fn classify_distro_family(id: &str, id_like: &[String]) -> DistroFamily {
    let matches_debian = |token: &str| {
        matches!(
            token,
            "debian"
                | "ubuntu"
                | "neon"
                | "linuxmint"
                | "pop"
                | "elementary"
                | "zorin"
                | "kali"
                | "raspbian"
                | "mx"
                | "antix"
                | "devuan"
        )
    };
    let matches_fedora = |token: &str| {
        matches!(
            token,
            "fedora" | "rhel" | "centos" | "rocky" | "almalinux" | "nobara" | "bazzite"
        )
    };
    let matches_arch = |token: &str| {
        matches!(
            token,
            "arch" | "manjaro" | "endeavouros" | "garuda" | "cachyos" | "artix" | "steamos"
        )
    };

    if matches_debian(id) {
        return DistroFamily::DebianApt;
    }
    if matches_fedora(id) {
        return DistroFamily::FedoraDnf;
    }
    if matches_arch(id) {
        return DistroFamily::ArchPacman;
    }

    for parent in id_like {
        if matches_debian(parent) {
            return DistroFamily::DebianApt;
        }
        if matches_fedora(parent) {
            return DistroFamily::FedoraDnf;
        }
        if matches_arch(parent) {
            return DistroFamily::ArchPacman;
        }
    }

    DistroFamily::Generic
}

/// Normalizes and filters raw manual package lines, excluding kernels, hardware drivers,
/// base-system essentials, and desktop-environment metapackages per distro family.
pub fn filter_manual_packages(family: DistroFamily, raw_lines: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut filtered = Vec::new();

    for line in raw_lines {
        let Some(pkg) = normalize_package_token(family, line) else {
            continue;
        };
        if is_denylisted_package(family, &pkg) {
            continue;
        }
        if seen.insert(pkg.clone()) {
            filtered.push(pkg);
        }
    }

    filtered
}

fn normalize_package_token(family: DistroFamily, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }

    let token = match family {
        DistroFamily::FedoraDnf => strip_dnf_nevra(trimmed),
        DistroFamily::DebianApt => strip_apt_native_arch(trimmed),
        DistroFamily::ArchPacman | DistroFamily::Generic => trimmed,
    };

    let clean = token.trim();
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_string())
    }
}

fn strip_apt_native_arch(token: &str) -> &str {
    // `apt-mark showmanual` may emit `pkg:amd64`; strip native-equivalent arch suffixes
    // while keeping explicit foreign multi-arch qualifiers like `:i386`.
    if let Some((name, arch)) = token.split_once(':') {
        if matches!(arch, "amd64" | "arm64" | "all" | "native") {
            return name;
        }
    }
    token
}

fn strip_dnf_nevra(token: &str) -> &str {
    // Default `dnf repoquery --userinstalled` emits `<name>-<epoch>:<version>-<release>.<arch>`.
    let Some(colon_idx) = token.find(':') else {
        return token;
    };
    let prefix = &token[..colon_idx];
    let Some(dash_idx) = prefix.rfind('-') else {
        return token;
    };
    let epoch = &prefix[dash_idx + 1..];
    if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) && dash_idx > 0 {
        &token[..dash_idx]
    } else {
        token
    }
}

fn is_denylisted_package(family: DistroFamily, pkg: &str) -> bool {
    let base = pkg.split(':').next().unwrap_or(pkg);
    match family {
        DistroFamily::DebianApt => is_apt_denylisted(base),
        DistroFamily::FedoraDnf => is_dnf_denylisted(base),
        DistroFamily::ArchPacman => is_arch_denylisted(base),
        DistroFamily::Generic => is_generic_denylisted(base),
    }
}

fn is_apt_denylisted(pkg: &str) -> bool {
    const EXACT: &[&str] = &[
        "apt",
        "apt-utils",
        "base-files",
        "base-passwd",
        "bash",
        "bcmwl-kernel-source",
        "coreutils",
        "dash",
        "debconf",
        "dpkg",
        "efibootmgr",
        "gnome",
        "gnome-core",
        "gnome-shell",
        "initramfs-tools",
        "kde-full",
        "kde-plasma-desktop",
        "kde-standard",
        "kubuntu-desktop",
        "libc6",
        "locales",
        "login",
        "lubuntu-desktop",
        "neon-desktop",
        "passwd",
        "plasma-desktop",
        "pop-desktop",
        "shim-signed",
        "sudo",
        "systemd",
        "systemd-sysv",
        "tasksel",
        "tzdata",
        "ubuntu-desktop",
        "ubuntu-desktop-minimal",
        "ubuntu-minimal",
        "ubuntu-standard",
        "udev",
        "xubuntu-desktop",
        "amd64-microcode",
        "intel-microcode",
    ];
    const PREFIXES: &[&str] = &[
        "linux-image-",
        "linux-headers-",
        "linux-modules-",
        "linux-generic",
        "linux-hwe-",
        "linux-signed-",
        "linux-tools-",
        "linux-firmware",
        "nvidia-driver-",
        "nvidia-dkms-",
        "nvidia-kernel-",
        "nvidia-utils-",
        "libnvidia-",
        "xserver-xorg-video-",
        "broadcom-sta-",
        "firmware-",
        "grub-",
        "linuxmint-",
        "mint-meta-",
    ];
    EXACT.contains(&pkg)
        || PREFIXES.iter().any(|p| pkg.starts_with(p))
        || (pkg.starts_with("rtl") && pkg.ends_with("-dkms"))
}

fn is_dnf_denylisted(pkg: &str) -> bool {
    const EXACT: &[&str] = &[
        "basesystem",
        "bash",
        "coreutils",
        "dnf",
        "dnf5",
        "dracut",
        "efibootmgr",
        "filesystem",
        "gnome-shell",
        "grubby",
        "kernel",
        "microcode_ctl",
        "plasma-desktop",
        "rpm",
        "setup",
        "sudo",
        "systemd",
        "systemd-udev",
        "@gnome-desktop",
        "@kde-desktop",
        "@kde-desktop-environment",
    ];
    const PREFIXES: &[&str] = &[
        "kernel-",
        "grub2-",
        "shim-",
        "fedora-release",
        "fedora-repos",
        "fedora-workstation",
        "workstation-product",
        "gnome-desktop",
        "plasma-workspace",
        "kde-settings",
        "akmod-nvidia",
        "kmod-nvidia",
        "xorg-x11-drv-",
        "nvidia-",
        "broadcom-wl",
        "linux-firmware",
        "glibc",
    ];
    EXACT.contains(&pkg) || PREFIXES.iter().any(|p| pkg.starts_with(p))
}

fn is_arch_denylisted(pkg: &str) -> bool {
    const EXACT: &[&str] = &[
        "amd-ucode",
        "archlinux-keyring",
        "base",
        "bash",
        "cinnamon",
        "coreutils",
        "dracut",
        "efibootmgr",
        "filesystem",
        "glibc",
        "gnome",
        "gnome-extra",
        "gnome-shell",
        "grub",
        "intel-ucode",
        "kde-applications-meta",
        "linux",
        "linux-hardened",
        "linux-hardened-headers",
        "linux-headers",
        "linux-lts",
        "linux-lts-headers",
        "linux-zen",
        "linux-zen-headers",
        "mate",
        "mkinitcpio",
        "nvidia",
        "nvidia-dkms",
        "nvidia-lts",
        "nvidia-open",
        "nvidia-open-dkms",
        "nvidia-utils",
        "lib32-nvidia-utils",
        "pacman",
        "plasma",
        "plasma-desktop",
        "plasma-meta",
        "sudo",
        "systemd",
        "systemd-sysvcompat",
        "xfce4",
    ];
    const PREFIXES: &[&str] = &["linux-firmware", "xf86-video-", "broadcom-wl", "r8168"];
    EXACT.contains(&pkg) || PREFIXES.iter().any(|p| pkg.starts_with(p))
}

fn is_generic_denylisted(pkg: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "linux-image-",
        "linux-headers-",
        "linux-firmware",
        "nvidia-",
    ];
    PREFIXES.iter().any(|p| pkg.starts_with(p))
}

/// Evaluates whether third-party `apt` repositories from Sender can be safely auto-transferred
/// to Receiver (`auto_transfer = true` only when both `id` and non-empty `version_codename` match).
pub fn evaluate_apt_repos(
    sender: &OsReleaseInfo,
    receiver: &OsReleaseInfo,
    repos: &[RepoSource],
) -> Vec<ThirdPartyRepoDecision> {
    let codename_matches = sender
        .version_codename
        .as_deref()
        .is_some_and(|c| !c.is_empty())
        && sender.version_codename == receiver.version_codename;
    let id_matches = !sender.id.is_empty() && sender.id == receiver.id;
    let auto_transfer = id_matches && codename_matches;

    let reason = if auto_transfer {
        format!(
            "distro id ({}) and codename ({}) match",
            sender.id,
            sender.version_codename.as_deref().unwrap_or_default()
        )
    } else if !id_matches {
        format!(
            "distro id mismatch (sender={}, receiver={}); manual verification required",
            sender.id, receiver.id
        )
    } else {
        format!(
            "version codename mismatch or missing (sender={:?}, receiver={:?}); manual verification required",
            sender.version_codename, receiver.version_codename
        )
    };

    repos
        .iter()
        .map(|repo| ThirdPartyRepoDecision {
            name: repo.name.clone(),
            uri: repo.uri.clone(),
            auto_transfer,
            reason: reason.clone(),
        })
        .collect()
}

/// Parses an apt `.list` or deb822 `.sources` file into [`RepoSource`] entries.
pub fn parse_apt_repo_file(file_name: &str, content: &str) -> Vec<RepoSource> {
    if file_name.ends_with(".sources") {
        parse_deb822_sources(file_name, content)
    } else {
        parse_one_line_list(file_name, content)
    }
}

fn parse_one_line_list(file_name: &str, content: &str) -> Vec<RepoSource> {
    let mut seen = HashSet::new();
    let mut repos = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(kind) = tokens.next() else {
            continue;
        };
        if kind != "deb" && kind != "deb-src" {
            continue;
        }

        // Skip optional `[opt=val ...]` bracketed metadata.
        let mut uri_token = None;
        let mut in_brackets = false;
        for token in tokens {
            if in_brackets {
                if token.ends_with(']') {
                    in_brackets = false;
                }
                continue;
            }
            if token.starts_with('[') {
                if !token.ends_with(']') {
                    in_brackets = true;
                }
                continue;
            }
            uri_token = Some(token);
            break;
        }

        if let Some(uri) = uri_token {
            if seen.insert(uri.to_string()) {
                repos.push(RepoSource {
                    name: file_name.to_string(),
                    uri: uri.to_string(),
                });
            }
        }
    }

    repos
}

fn parse_deb822_sources(file_name: &str, content: &str) -> Vec<RepoSource> {
    let mut seen = HashSet::new();
    let mut repos = Vec::new();
    let mut enabled = true;
    let mut uris: Vec<String> = Vec::new();

    let mut flush_stanza = |enabled: bool, uris: &mut Vec<String>, repos: &mut Vec<RepoSource>| {
        if enabled {
            for uri in uris.drain(..) {
                if seen.insert(uri.clone()) {
                    repos.push(RepoSource {
                        name: file_name.to_string(),
                        uri,
                    });
                }
            }
        } else {
            uris.clear();
        }
    };

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            flush_stanza(enabled, &mut uris, &mut repos);
            enabled = true;
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key_lower = key.trim().to_ascii_lowercase();
        let val = value.trim();
        if key_lower == "enabled" && val.eq_ignore_ascii_case("no") {
            enabled = false;
        } else if key_lower == "uris" {
            for uri in val.split_whitespace() {
                uris.push(uri.to_string());
            }
        }
    }
    flush_stanza(enabled, &mut uris, &mut repos);

    repos
}

/// Computes package installation and cross-distro translation diff between Sender and Receiver.
pub fn diff_packages(
    sender_family: DistroFamily,
    receiver_family: DistroFamily,
    sender_pkgs: &[String],
    sender_aur: &[String],
    receiver_pkgs: &[String],
) -> PackageDiff {
    let filtered_sender = filter_manual_packages(sender_family, sender_pkgs);
    let filtered_aur = if sender_family == DistroFamily::ArchPacman {
        filter_manual_packages(DistroFamily::ArchPacman, sender_aur)
    } else {
        Vec::new()
    };

    let receiver_set: HashSet<String> = receiver_pkgs
        .iter()
        .filter_map(|line| normalize_package_token(receiver_family, line))
        .collect();

    if sender_family == receiver_family && sender_family != DistroFamily::Generic {
        let install_native = filtered_sender
            .into_iter()
            .filter(|pkg| !receiver_set.contains(pkg))
            .collect();
        let install_aur = if sender_family == DistroFamily::ArchPacman {
            filtered_aur
                .into_iter()
                .filter(|pkg| !receiver_set.contains(pkg))
                .collect()
        } else {
            Vec::new()
        };

        return PackageDiff {
            install_native,
            install_aur,
            mapped_cross_distro: Vec::new(),
            unmapped: Vec::new(),
            third_party_repos: Vec::new(),
        };
    }

    if sender_family == DistroFamily::Generic || receiver_family == DistroFamily::Generic {
        let mut unmapped: Vec<String> = filtered_sender
            .into_iter()
            .filter(|pkg| !receiver_set.contains(pkg))
            .collect();
        for aur in filtered_aur {
            if !receiver_set.contains(&aur) && !unmapped.contains(&aur) {
                unmapped.push(aur);
            }
        }
        return PackageDiff {
            install_native: Vec::new(),
            install_aur: Vec::new(),
            mapped_cross_distro: Vec::new(),
            unmapped,
            third_party_repos: Vec::new(),
        };
    }

    let map = package_map();
    let mut mapped_cross_distro = Vec::new();
    let mut seen_targets = HashSet::new();
    let mut unmapped = Vec::new();
    let mut seen_unmapped = HashSet::new();

    for source_pkg in filtered_sender {
        if let Some(entry) = map.lookup(sender_family, &source_pkg) {
            let target_candidates = entry.names_for(receiver_family);
            let Some(preferred_target) = target_candidates.first() else {
                if !receiver_set.contains(&source_pkg) && seen_unmapped.insert(source_pkg.clone()) {
                    unmapped.push(source_pkg);
                }
                continue;
            };

            let already_installed = target_candidates
                .iter()
                .any(|candidate| receiver_set.contains(candidate));
            if already_installed {
                continue;
            }

            if seen_targets.insert(preferred_target.clone()) {
                mapped_cross_distro.push(MappedPackage {
                    canonical: entry.canonical.clone(),
                    source: source_pkg,
                    target: preferred_target.clone(),
                });
            }
        } else if !receiver_set.contains(&source_pkg) && seen_unmapped.insert(source_pkg.clone()) {
            unmapped.push(source_pkg);
        }
    }

    for aur_pkg in filtered_aur {
        if !receiver_set.contains(&aur_pkg) && seen_unmapped.insert(aur_pkg.clone()) {
            unmapped.push(aur_pkg);
        }
    }

    PackageDiff {
        install_native: Vec::new(),
        install_aur: Vec::new(),
        mapped_cross_distro,
        unmapped,
        third_party_repos: Vec::new(),
    }
}

/// Command specification used to probe installed manual packages for a distro family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageCommandSpec {
    pub program: &'static str,
    pub args: &'static [&'static str],
    pub allow_empty_exit_one: bool,
}

/// Returns `(official_packages_cmd, aur_packages_cmd)` used by [`probe_local_os`].
pub fn package_probe_commands(
    family: DistroFamily,
) -> (Option<PackageCommandSpec>, Option<PackageCommandSpec>) {
    match family {
        DistroFamily::DebianApt => (
            Some(PackageCommandSpec {
                program: "apt-mark",
                args: &["showmanual"],
                allow_empty_exit_one: false,
            }),
            None,
        ),
        DistroFamily::FedoraDnf => (
            Some(PackageCommandSpec {
                program: "dnf",
                args: &["repoquery", "--userinstalled", "--qf", "%{name}\n"],
                allow_empty_exit_one: false,
            }),
            None,
        ),
        DistroFamily::ArchPacman => (
            Some(PackageCommandSpec {
                program: "pacman",
                args: &["-Qqen"],
                allow_empty_exit_one: true,
            }),
            Some(PackageCommandSpec {
                program: "pacman",
                args: &["-Qqem"],
                allow_empty_exit_one: true,
            }),
        ),
        DistroFamily::Generic => (None, None),
    }
}

/// Interprets raw command exit status and `stdout`/`stderr` bytes into output lines.
pub fn interpret_command_lines(
    command: &str,
    exit_code: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
    allow_empty_exit_one: bool,
) -> Result<Vec<String>, OsError> {
    if exit_code == Some(0) {
        return Ok(String::from_utf8_lossy(stdout)
            .lines()
            .map(ToString::to_string)
            .collect());
    }

    if allow_empty_exit_one && exit_code == Some(1) && stdout.is_empty() && stderr.is_empty() {
        return Ok(Vec::new());
    }

    let stderr_msg = String::from_utf8_lossy(stderr).trim().to_string();
    let reason = if !stderr_msg.is_empty() {
        stderr_msg
    } else if let Some(code) = exit_code {
        format!("exited with status {code}")
    } else {
        "terminated by signal".to_string()
    };

    Err(OsError::CommandFailed {
        command: command.to_string(),
        reason,
    })
}

/// Probes the local host OS release, manual packages, AUR helpers, and third-party apt repos.
pub fn probe_local_os() -> Result<OsProbeResult, OsError> {
    let os_release_raw = fs::read_to_string("/etc/os-release")
        .or_else(|_| fs::read_to_string("/usr/lib/os-release"))?;
    let os_release = parse_os_release(&os_release_raw);
    let distro_family = os_release.distro_family;

    let (native_spec, aur_spec) = package_probe_commands(distro_family);
    let packages = match native_spec {
        Some(spec) => {
            let raw = run_command_spec(&spec)?;
            filter_manual_packages(distro_family, &raw)
        }
        None => Vec::new(),
    };
    let aur_packages = match aur_spec {
        Some(spec) => {
            let raw = run_command_spec(&spec)?;
            filter_manual_packages(distro_family, &raw)
        }
        None => Vec::new(),
    };
    let aur_helpers = if distro_family == DistroFamily::ArchPacman {
        detect_aur_helpers()
    } else {
        Vec::new()
    };
    let third_party_repos = if distro_family == DistroFamily::DebianApt {
        scan_apt_sources_dir(Path::new("/etc/apt/sources.list.d"))
    } else {
        Vec::new()
    };

    Ok(OsProbeResult {
        os_release,
        distro_family,
        packages,
        aur_packages,
        aur_helpers,
        third_party_repos,
    })
}

fn run_command_spec(spec: &PackageCommandSpec) -> Result<Vec<String>, OsError> {
    let command = format!("{} {}", spec.program, spec.args.join(" "));
    let output = Command::new(spec.program)
        .args(spec.args)
        .output()
        .map_err(|err| OsError::CommandFailed {
            command: command.clone(),
            reason: err.to_string(),
        })?;
    interpret_command_lines(
        &command,
        output.status.code(),
        &output.stdout,
        &output.stderr,
        spec.allow_empty_exit_one,
    )
}

fn detect_aur_helpers() -> Vec<String> {
    ["yay", "paru"]
        .into_iter()
        .filter(|bin| find_executable_in_path(bin).is_some())
        .map(ToString::to_string)
        .collect()
}

fn find_executable_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn scan_apt_sources_dir(dir: &Path) -> Vec<RepoSource> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext == "list" || ext == "sources")
        })
        .collect();
    files.sort();

    let mut repos = Vec::new();
    for path in files {
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if is_default_distro_repo_file(file_name) {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        repos.extend(parse_apt_repo_file(file_name, &content));
    }
    repos
}

fn is_default_distro_repo_file(file_name: &str) -> bool {
    matches!(
        file_name,
        "ubuntu.list"
            | "ubuntu.sources"
            | "debian.list"
            | "debian.sources"
            | "official-package-repositories.list"
            | "neon.list"
            | "neon.sources"
            | "pop-os-apps.sources"
            | "system.sources"
    )
}
