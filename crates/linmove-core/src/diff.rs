//! `SmartDiffEngine`: compares Sender and Receiver [`SystemProfile`] inventories to produce a
//! safe, cross-distro [`MigrationPlan`], plus unprivileged local system profiling.

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::apps_adapter::{
    check_libfuse2_available, probe_local_flatpaks, probe_local_snaps, scan_appimages,
    split_heavy_app_profiles, DEFAULT_HEAVY_FLATPAK_THRESHOLD_BYTES,
};
use crate::de_adapter::{collect_de_items, probe_local_de};
use crate::discovery::detect_firewall_status;
use crate::hardware::{advise_gpu_drivers, probe_local_gpus, probe_local_secure_boot};
use crate::model::{
    CrossDistroPackageMapping, CupsPrinter, DeKind, DeTransferPlan, DistroFamily, HomeEntry,
    HostEntry, ItemSyncStatus, KeyringBackend, MachineSummary, MigrationPlan, PeerComparison,
    SystemOpsPlan, SystemProfile, TransferItem,
};
use crate::offline::is_valid_flatpak_id;
use crate::os_adapter::{diff_packages, filter_manual_packages, parse_os_release, probe_local_os};
use crate::safety::{
    check_excluded, query_available_space, scan_home_directories, validate_target_path,
};

/// Builds a [`MigrationPlan`] from `sender` and `receiver` [`SystemProfile`] snapshots.
pub fn build_migration_plan(
    session_id: String,
    sender: &SystemProfile,
    receiver: &SystemProfile,
) -> MigrationPlan {
    let items: Vec<TransferItem> = sender
        .home_entries
        .iter()
        .filter(|entry| !entry.rel_path.trim().is_empty())
        .filter(|entry| check_excluded(Path::new(&entry.rel_path)).is_none())
        .map(|entry| TransferItem {
            rel_path: entry.rel_path.clone(),
            size_bytes: entry.size_bytes,
            is_dir: entry.is_dir,
            category: classify_item_category(&entry.rel_path, entry.is_hidden),
        })
        .collect();

    let de_transfer = build_de_transfer_plan(sender, receiver);

    let (flatpaks, heavy_flatpaks) =
        split_heavy_app_profiles(&sender.flatpaks, DEFAULT_HEAVY_FLATPAK_THRESHOLD_BYTES);

    let appimages = sender.appimages.clone();

    let (snaps, install_snaps) = if receiver.has_snapd {
        let receiver_snap_names: HashSet<&str> =
            receiver.snaps.iter().map(|s| s.name.as_str()).collect();
        let install_snaps = sender
            .snaps
            .iter()
            .filter(|s| !receiver_snap_names.contains(s.name.as_str()))
            .cloned()
            .collect();
        (sender.snaps.clone(), install_snaps)
    } else {
        (Vec::new(), Vec::new())
    };

    let install_packages = build_install_packages(sender, receiver, de_transfer.enabled_by_default);

    let hosts_entries = filter_hosts_entries(
        &sender.hosts_entries,
        &receiver.hosts_entries,
        &sender.hostname,
    );

    let cups_printers = filter_network_cups_printers(&sender.printers, &receiver.printers);

    let comparison = build_peer_comparison(sender, receiver);

    let system_ops = SystemOpsPlan {
        session_id: session_id.clone(),
        distro_family: receiver.distro_family,
        target_username: receiver.username.clone(),
        install_packages,
        install_snaps,
        hosts_entries,
        cups_printers,
        add_groups: comparison.missing_groups.clone(),
        enable_ntsync: false,
        set_vm_max_map_count: false,
        wifi_powersave_disable: false,
        dns_servers: Vec::new(),
        install_gpu_driver: None,
    };

    let hardware_recommendations =
        advise_gpu_drivers(&receiver.gpus, receiver.distro_family, receiver.secure_boot);

    let keyring_warning = build_keyring_warning(sender.keyring_backend, receiver.keyring_backend);

    let items_bytes = items
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    let flatpaks_bytes = flatpaks
        .iter()
        .fold(0u64, |acc, app| acc.saturating_add(app.data_bytes));
    let appimages_bytes = appimages
        .iter()
        .filter(|app| !is_covered_by_items(&app.path, &items))
        .fold(0u64, |acc, app| acc.saturating_add(app.size_bytes));
    let total_selected_bytes = items_bytes
        .saturating_add(flatpaks_bytes)
        .saturating_add(appimages_bytes);

    let receiver_sizes: HashMap<&str, u64> = receiver
        .home_entries
        .iter()
        .map(|entry| (entry.rel_path.as_str(), entry.size_bytes))
        .collect();
    let backup_estimate_bytes = items
        .iter()
        .filter_map(|item| receiver_sizes.get(item.rel_path.as_str()).copied())
        .fold(0u64, u64::saturating_add);

    MigrationPlan {
        session_id,
        sender_username: sender.username.clone(),
        receiver_username: receiver.username.clone(),
        items,
        de_transfer,
        include_keyring: false,
        keyring_warning,
        flatpaks,
        heavy_flatpaks,
        appimages,
        snaps,
        system_ops,
        hardware_recommendations,
        running_app_warnings: Vec::new(),
        total_selected_bytes,
        backup_estimate_bytes,
        comparison: Some(comparison),
    }
}

const ALLOWED_MIGRATABLE_GROUPS: &[&str] = &["dialout", "gamemode"];

/// Computes a structured side-by-side comparison of Sender vs Receiver inventories
/// (what already exists on Receiver, what is missing, and cross-distro mappings).
pub fn build_peer_comparison(sender: &SystemProfile, receiver: &SystemProfile) -> PeerComparison {
    let receiver_entry_sizes: HashMap<&str, u64> = receiver
        .home_entries
        .iter()
        .map(|entry| (entry.rel_path.as_str(), entry.size_bytes))
        .collect();

    let item_statuses: Vec<ItemSyncStatus> = sender
        .home_entries
        .iter()
        .filter(|entry| !entry.rel_path.trim().is_empty())
        .filter(|entry| check_excluded(Path::new(&entry.rel_path)).is_none())
        .map(|entry| {
            let receiver_size = receiver_entry_sizes.get(entry.rel_path.as_str()).copied();
            ItemSyncStatus {
                rel_path: entry.rel_path.clone(),
                exists_on_receiver: receiver_size.is_some(),
                receiver_size_bytes: receiver_size.unwrap_or(0),
            }
        })
        .collect();

    let receiver_flatpak_ids: HashSet<&str> =
        receiver.flatpaks.iter().map(|a| a.id.as_str()).collect();
    let mut already_installed_flatpaks = Vec::new();
    let mut missing_flatpaks = Vec::new();
    let mut seen_flatpaks = HashSet::new();
    for app in &sender.flatpaks {
        if !seen_flatpaks.insert(app.id.as_str()) {
            continue;
        }
        if receiver_flatpak_ids.contains(app.id.as_str()) {
            already_installed_flatpaks.push(app.id.clone());
        } else {
            missing_flatpaks.push(app.id.clone());
        }
    }

    let receiver_appimage_keys: HashSet<String> = receiver
        .appimages
        .iter()
        .map(|a| appimage_compare_key(&a.path, &a.name))
        .collect();
    let mut already_installed_appimages = Vec::new();
    let mut missing_appimages = Vec::new();
    let mut seen_appimages = HashSet::new();
    for app in &sender.appimages {
        if !seen_appimages.insert(app.path.as_str()) {
            continue;
        }
        let key = appimage_compare_key(&app.path, &app.name);
        if receiver_appimage_keys.contains(&key) {
            already_installed_appimages.push(app.path.clone());
        } else {
            missing_appimages.push(app.path.clone());
        }
    }

    let (already_installed_snaps, missing_snaps, skipped_snaps_no_snapd) = if receiver.has_snapd {
        let receiver_snap_names: HashSet<&str> =
            receiver.snaps.iter().map(|s| s.name.as_str()).collect();
        let mut already = Vec::new();
        let mut missing = Vec::new();
        let mut seen = HashSet::new();
        for snap in &sender.snaps {
            if !seen.insert(snap.name.as_str()) {
                continue;
            }
            if receiver_snap_names.contains(snap.name.as_str()) {
                already.push(snap.name.clone());
            } else {
                missing.push(snap.name.clone());
            }
        }
        (already, missing, 0)
    } else {
        (Vec::new(), Vec::new(), sender.snaps.len())
    };

    let pkg_diff = diff_packages(
        sender.distro_family,
        receiver.distro_family,
        &sender.packages,
        &sender.aur_packages,
        &receiver.packages,
    );
    let filtered_sender_pkgs = filter_manual_packages(sender.distro_family, &sender.packages);
    let (already_installed_packages, mapped_packages, unmapped_packages) = if sender.distro_family
        == receiver.distro_family
        && sender.distro_family != DistroFamily::Generic
    {
        let to_install: HashSet<&str> =
            pkg_diff.install_native.iter().map(String::as_str).collect();
        let already: Vec<String> = filtered_sender_pkgs
            .into_iter()
            .filter(|pkg| !to_install.contains(pkg.as_str()))
            .collect();
        (already, Vec::new(), Vec::new())
    } else if sender.distro_family != DistroFamily::Generic
        && receiver.distro_family != DistroFamily::Generic
    {
        let mapped_sources: HashSet<&str> = pkg_diff
            .mapped_cross_distro
            .iter()
            .map(|m| m.source.as_str())
            .collect();
        let unmapped_set: HashSet<&str> = pkg_diff.unmapped.iter().map(String::as_str).collect();
        let already: Vec<String> = filtered_sender_pkgs
            .into_iter()
            .filter(|pkg| {
                !mapped_sources.contains(pkg.as_str()) && !unmapped_set.contains(pkg.as_str())
            })
            .collect();
        let mapped: Vec<CrossDistroPackageMapping> = pkg_diff
            .mapped_cross_distro
            .into_iter()
            .map(|m| CrossDistroPackageMapping {
                source: m.source,
                target: m.target,
            })
            .collect();
        (already, mapped, pkg_diff.unmapped)
    } else {
        (Vec::new(), Vec::new(), pkg_diff.unmapped)
    };

    let sender_groups: HashSet<&str> = sender.user_groups.iter().map(String::as_str).collect();
    let receiver_groups: HashSet<&str> = receiver.user_groups.iter().map(String::as_str).collect();
    let mut missing_groups = Vec::new();
    let mut already_in_groups = Vec::new();
    for &group in ALLOWED_MIGRATABLE_GROUPS {
        if sender_groups.contains(group) {
            if receiver_groups.contains(group) {
                already_in_groups.push(group.to_string());
            } else {
                missing_groups.push(group.to_string());
            }
        }
    }

    let already_present_hosts = find_already_present_hosts(
        &sender.hosts_entries,
        &receiver.hosts_entries,
        &sender.hostname,
    );
    let already_present_printers =
        find_already_present_printers(&sender.printers, &receiver.printers);

    PeerComparison {
        sender: MachineSummary::from_profile(sender),
        receiver: MachineSummary::from_profile(receiver),
        item_statuses,
        already_installed_flatpaks,
        missing_flatpaks,
        already_installed_appimages,
        missing_appimages,
        already_installed_snaps,
        missing_snaps,
        skipped_snaps_no_snapd,
        already_installed_packages,
        mapped_packages,
        unmapped_packages,
        missing_groups,
        already_in_groups,
        already_present_hosts,
        already_present_printers,
    }
}

fn appimage_compare_key(path: &str, name: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(name)
        .to_ascii_lowercase()
}

fn find_already_present_hosts(
    sender_hosts: &[HostEntry],
    receiver_hosts: &[HostEntry],
    sender_hostname: &str,
) -> Vec<HostEntry> {
    let old_host_lower = sender_hostname.trim().to_ascii_lowercase();
    let old_short_lower = old_host_lower.split('.').next().unwrap_or("").to_string();
    let receiver_set: HashSet<(String, String)> = receiver_hosts
        .iter()
        .map(|h| {
            (
                h.ip.trim().to_string(),
                h.hostname.trim().to_ascii_lowercase(),
            )
        })
        .collect();
    let mut seen = HashSet::new();
    let mut present = Vec::new();
    for entry in sender_hosts {
        let ip = entry.ip.trim();
        let hostname = entry.hostname.trim();
        if ip.is_empty() || hostname.is_empty() {
            continue;
        }
        let host_lower = hostname.to_ascii_lowercase();
        let entry_short_lower = host_lower.split('.').next().unwrap_or("");
        if is_loopback_default_hostname(&host_lower) {
            continue;
        }
        if ip == "127.0.1.1"
            && !old_short_lower.is_empty()
            && (host_lower == old_host_lower || entry_short_lower == old_short_lower)
        {
            continue;
        }
        let key = (ip.to_string(), host_lower);
        if receiver_set.contains(&key) && seen.insert(key) {
            present.push(HostEntry {
                ip: ip.to_string(),
                hostname: hostname.to_string(),
            });
        }
    }
    present
}

fn find_already_present_printers(
    sender_printers: &[CupsPrinter],
    receiver_printers: &[CupsPrinter],
) -> Vec<String> {
    let receiver_names: HashSet<String> = receiver_printers
        .iter()
        .map(|p| p.name.trim().to_ascii_lowercase())
        .collect();
    let receiver_uris: HashSet<String> = receiver_printers
        .iter()
        .map(|p| p.uri.trim().to_ascii_lowercase())
        .collect();
    let mut seen = HashSet::new();
    let mut present = Vec::new();
    for printer in sender_printers {
        let uri_lower = printer.uri.trim().to_ascii_lowercase();
        let is_network = uri_lower.starts_with("socket://")
            || uri_lower.starts_with("ipp://")
            || uri_lower.starts_with("ipps://")
            || uri_lower.starts_with("lpd://");
        if !is_network {
            continue;
        }
        let name_lower = printer.name.trim().to_ascii_lowercase();
        if (receiver_names.contains(&name_lower) || receiver_uris.contains(&uri_lower))
            && seen.insert(name_lower)
        {
            present.push(printer.name.clone());
        }
    }
    present
}

fn classify_item_category(rel_path: &str, is_hidden: bool) -> String {
    if rel_path == ".ssh"
        || rel_path.starts_with(".ssh/")
        || rel_path == ".gnupg"
        || rel_path.starts_with(".gnupg/")
    {
        "keys".to_string()
    } else if is_hidden {
        "configs".to_string()
    } else {
        "files".to_string()
    }
}

fn build_de_transfer_plan(sender: &SystemProfile, receiver: &SystemProfile) -> DeTransferPlan {
    const GENERIC_SAFE_ITEMS: &[&str] = &[
        ".local/share/fonts",
        ".local/share/icons",
        ".local/share/applications",
    ];
    const KDE_CANONICAL_ITEMS: &[&str] = &[
        ".local/share/plasma",
        ".local/share/color-schemes",
        ".local/share/aurorae",
        ".local/share/icons",
        ".local/share/wallpapers",
        ".config/kdeglobals",
        ".config/kwinrc",
        ".config/kglobalshortcutsrc",
        ".config/plasma-org.kde.plasma.desktop-appletsrc",
        ".config/Kvantum",
        ".config/gtk-3.0",
        ".config/gtk-4.0",
        ".config/systemd/user",
    ];
    const GNOME_CANONICAL_ITEMS: &[&str] = &[
        "dconf:interface-extensions-keybindings",
        ".local/share/gnome-shell/extensions",
        ".themes",
        ".local/share/icons",
        ".local/share/backgrounds",
        ".config/gtk-3.0",
        ".config/gtk-4.0",
        ".config/systemd/user",
    ];

    let (compatible, enabled_by_default, reason, items) = match (sender.de, receiver.de) {
        (DeKind::KdePlasma { major: s_maj }, DeKind::KdePlasma { major: r_maj }) => {
            let reason = if s_maj == r_maj {
                format!(
                    "Matching KDE Plasma {s_maj} desktop environment; themes, color schemes, panels, shortcuts, and GTK/Kvantum settings will be transferred safely."
                )
            } else {
                format!(
                    "KDE Plasma {s_maj} to KDE Plasma {r_maj} detected; Plasma settings are compatible and will be staged safely without hardware configs."
                )
            };
            let items = collect_matching_or_default_de_items(
                &sender.home_entries,
                KDE_CANONICAL_ITEMS,
                is_kde_de_entry,
            );
            (true, true, reason, items)
        }
        (DeKind::Gnome, DeKind::Gnome) => {
            let mut items = collect_matching_or_default_de_items(
                &sender.home_entries,
                GNOME_CANONICAL_ITEMS,
                is_gnome_de_entry,
            );
            if !items
                .iter()
                .any(|i| i == "dconf:interface-extensions-keybindings")
            {
                items.insert(0, "dconf:interface-extensions-keybindings".to_string());
            }
            (
                true,
                true,
                "Matching GNOME desktop environment; filtered dconf settings, extensions, themes, icons, and wallpapers will be transferred safely."
                    .to_string(),
                items,
            )
        }
        (DeKind::Generic, DeKind::Generic) => (
            true,
            true,
            "Generic desktop environments detected; fonts, icons, and .desktop application entries will be transferred."
                .to_string(),
            collect_matching_or_default_de_items(
                &sender.home_entries,
                GENERIC_SAFE_ITEMS,
                is_generic_de_entry,
            ),
        ),
        _ => {
            let sender_label = format_de_name(sender.de);
            let receiver_label = format_de_name(receiver.de);
            (
                false,
                false,
                format!(
                    "Desktop environment mismatch ({sender_label} -> {receiver_label}): full DE settings are disabled by default to avoid breaking the target desktop, while generic fonts, icons, and .desktop entries remain safe to transfer."
                ),
                collect_matching_or_default_de_items(
                    &sender.home_entries,
                    GENERIC_SAFE_ITEMS,
                    is_generic_de_entry,
                ),
            )
        }
    };

    DeTransferPlan {
        enabled_by_default,
        compatible,
        reason,
        items,
        apply_on_next_login: matches!(receiver.de, DeKind::KdePlasma { .. }) && compatible,
    }
}

fn collect_matching_or_default_de_items(
    home_entries: &[HomeEntry],
    defaults: &[&str],
    predicate: fn(&str) -> bool,
) -> Vec<String> {
    let mut present = Vec::new();
    let mut seen = HashSet::new();
    for entry in home_entries {
        if predicate(&entry.rel_path) && seen.insert(entry.rel_path.clone()) {
            present.push(entry.rel_path.clone());
        }
    }

    if present.is_empty() {
        defaults.iter().map(|s| (*s).to_string()).collect()
    } else {
        present
    }
}

fn is_generic_de_entry(rel: &str) -> bool {
    matches!(
        rel,
        ".local/share/fonts"
            | ".fonts"
            | ".local/share/icons"
            | ".icons"
            | ".local/share/applications"
    )
}

fn is_gnome_de_entry(rel: &str) -> bool {
    is_generic_de_entry(rel)
        || matches!(
            rel,
            ".local/share/gnome-shell/extensions"
                | ".themes"
                | ".local/share/themes"
                | ".local/share/backgrounds"
                | ".local/share/wallpapers"
                | ".config/gtk-3.0"
                | ".config/gtk-4.0"
                | ".gtkrc-2.0"
                | ".config/systemd/user"
        )
}

fn is_kde_de_entry(rel: &str) -> bool {
    is_generic_de_entry(rel)
        || rel.starts_with(".config/plasma")
        || matches!(
            rel,
            ".local/share/plasma"
                | ".local/share/color-schemes"
                | ".local/share/aurorae"
                | ".local/share/wallpapers"
                | ".themes"
                | ".local/share/themes"
                | ".config/Kvantum"
                | ".local/share/Kvantum"
                | ".config/gtk-3.0"
                | ".config/gtk-4.0"
                | ".gtkrc-2.0"
                | ".config/systemd/user"
                | ".config/kwinrc"
                | ".config/kdeglobals"
                | ".config/kglobalshortcutsrc"
                | ".config/kcminputrc"
                | ".config/kscreenlockerrc"
                | ".config/ksmserverrc"
                | ".config/breezerc"
                | ".config/dolphinrc"
                | ".config/konsolerc"
        )
}

fn format_de_name(de: DeKind) -> String {
    match de {
        DeKind::KdePlasma { major } => format!("KDE Plasma {major}"),
        DeKind::Gnome => "GNOME".to_string(),
        DeKind::Generic => "Generic DE".to_string(),
    }
}

fn build_install_packages(
    sender: &SystemProfile,
    receiver: &SystemProfile,
    de_enabled: bool,
) -> Vec<String> {
    let pkg_diff = diff_packages(
        sender.distro_family,
        receiver.distro_family,
        &sender.packages,
        &sender.aur_packages,
        &receiver.packages,
    );

    let mut packages = if sender.distro_family == receiver.distro_family
        && sender.distro_family != DistroFamily::Generic
    {
        pkg_diff.install_native
    } else if sender.distro_family != DistroFamily::Generic
        && receiver.distro_family != DistroFamily::Generic
    {
        pkg_diff
            .mapped_cross_distro
            .into_iter()
            .map(|mapped| mapped.target)
            .collect()
    } else {
        Vec::new()
    };

    if !sender.appimages.is_empty() && !receiver.has_libfuse2 {
        let libfuse_pkg = recommended_libfuse2_package(receiver);
        if !receiver_has_any_package(receiver, &["libfuse2", "libfuse2t64", "fuse-libs", "fuse2"]) {
            push_unique_pkg(&mut packages, libfuse_pkg);
        }
    }

    if de_enabled && matches!(receiver.de, DeKind::KdePlasma { .. }) && sender_uses_kvantum(sender)
    {
        let kvantum_pkg = recommended_kvantum_package(receiver.distro_family);
        if !receiver_has_any_package(
            receiver,
            &["kvantum", "qt5-style-kvantum", "qt6-style-kvantum"],
        ) {
            push_unique_pkg(&mut packages, kvantum_pkg);
        }
    }

    packages
}

fn recommended_libfuse2_package(receiver: &SystemProfile) -> String {
    match receiver.distro_family {
        DistroFamily::DebianApt => {
            let legacy_codename = receiver.version_codename.as_deref().is_some_and(|c| {
                matches!(
                    c.to_ascii_lowercase().as_str(),
                    "bionic" | "focal" | "jammy" | "bullseye" | "bookworm"
                )
            });
            if legacy_codename {
                "libfuse2".to_string()
            } else {
                "libfuse2t64".to_string()
            }
        }
        DistroFamily::FedoraDnf => "fuse-libs".to_string(),
        DistroFamily::ArchPacman => "fuse2".to_string(),
        DistroFamily::Generic => "libfuse2".to_string(),
    }
}

fn recommended_kvantum_package(family: DistroFamily) -> String {
    match family {
        DistroFamily::DebianApt => "qt5-style-kvantum".to_string(),
        DistroFamily::FedoraDnf | DistroFamily::ArchPacman | DistroFamily::Generic => {
            "kvantum".to_string()
        }
    }
}

fn sender_uses_kvantum(sender: &SystemProfile) -> bool {
    sender.home_entries.iter().any(|e| {
        e.rel_path == ".config/Kvantum"
            || e.rel_path.starts_with(".config/Kvantum/")
            || e.rel_path == ".local/share/Kvantum"
            || e.rel_path.starts_with(".local/share/Kvantum/")
    }) || sender.packages.iter().any(|p| {
        matches!(
            p.as_str(),
            "kvantum" | "qt5-style-kvantum" | "qt6-style-kvantum"
        )
    })
}

fn receiver_has_any_package(receiver: &SystemProfile, names: &[&str]) -> bool {
    receiver
        .packages
        .iter()
        .any(|p| names.iter().any(|n| p == n))
}

fn push_unique_pkg(packages: &mut Vec<String>, pkg: String) {
    if !packages.iter().any(|existing| existing == &pkg) {
        packages.push(pkg);
    }
}

fn filter_hosts_entries(
    sender_hosts: &[HostEntry],
    receiver_hosts: &[HostEntry],
    sender_hostname: &str,
) -> Vec<HostEntry> {
    let old_host_lower = sender_hostname.trim().to_ascii_lowercase();
    let old_short_lower = old_host_lower.split('.').next().unwrap_or("").to_string();

    let receiver_set: HashSet<(String, String)> = receiver_hosts
        .iter()
        .map(|h| {
            (
                h.ip.trim().to_string(),
                h.hostname.trim().to_ascii_lowercase(),
            )
        })
        .collect();

    let mut seen = HashSet::new();
    let mut filtered = Vec::new();

    for entry in sender_hosts {
        let ip = entry.ip.trim();
        let hostname = entry.hostname.trim();
        if ip.is_empty() || hostname.is_empty() {
            continue;
        }
        let host_lower = hostname.to_ascii_lowercase();
        let entry_short_lower = host_lower.split('.').next().unwrap_or("");

        if is_loopback_default_hostname(&host_lower) {
            continue;
        }
        if ip == "127.0.1.1"
            && !old_short_lower.is_empty()
            && (host_lower == old_host_lower || entry_short_lower == old_short_lower)
        {
            continue;
        }
        let key = (ip.to_string(), host_lower);
        if receiver_set.contains(&key) || !seen.insert(key) {
            continue;
        }

        filtered.push(HostEntry {
            ip: ip.to_string(),
            hostname: hostname.to_string(),
        });
    }

    filtered
}

fn is_loopback_default_hostname(host_lower: &str) -> bool {
    matches!(
        host_lower,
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

fn filter_network_cups_printers(
    sender_printers: &[CupsPrinter],
    receiver_printers: &[CupsPrinter],
) -> Vec<CupsPrinter> {
    let receiver_names: HashSet<String> = receiver_printers
        .iter()
        .map(|p| p.name.trim().to_ascii_lowercase())
        .collect();
    let receiver_uris: HashSet<String> = receiver_printers
        .iter()
        .map(|p| p.uri.trim().to_ascii_lowercase())
        .collect();

    let mut seen_names = HashSet::new();
    let mut result = Vec::new();

    for printer in sender_printers {
        let uri_lower = printer.uri.trim().to_ascii_lowercase();
        let is_network = uri_lower.starts_with("socket://")
            || uri_lower.starts_with("ipp://")
            || uri_lower.starts_with("ipps://")
            || uri_lower.starts_with("lpd://");
        if !is_network {
            continue;
        }

        let name_lower = printer.name.trim().to_ascii_lowercase();
        if receiver_names.contains(&name_lower) || receiver_uris.contains(&uri_lower) {
            continue;
        }
        if seen_names.insert(name_lower) {
            result.push(printer.clone());
        }
    }

    result
}

fn build_keyring_warning(sender: KeyringBackend, receiver: KeyringBackend) -> Option<String> {
    if sender != receiver && sender != KeyringBackend::None && receiver != KeyringBackend::None {
        Some(format!(
            "Cross-keyring migration ({sender:?} -> {receiver:?}): Chromium and Electron browser secrets rely on differing os_crypt backends and will be migrated on a best-effort basis."
        ))
    } else {
        None
    }
}

fn is_covered_by_items(rel_path: &str, items: &[TransferItem]) -> bool {
    let target = Path::new(rel_path);
    items.iter().any(|item| {
        item.rel_path == rel_path || (item.is_dir && target.starts_with(Path::new(&item.rel_path)))
    })
}

/// Parses `/etc/hosts` text into individual [`HostEntry`] mappings, stripping comments
/// and ignoring malformed lines.
pub fn parse_etc_hosts(content: &str) -> Vec<HostEntry> {
    let mut entries = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(ip_str) = tokens.next() else {
            continue;
        };
        if ip_str.parse::<IpAddr>().is_err() {
            continue;
        }
        for host in tokens {
            if !host.is_empty() {
                entries.push(HostEntry {
                    ip: ip_str.to_string(),
                    hostname: host.to_string(),
                });
            }
        }
    }
    entries
}

/// Parses `lpstat -v` and `lpstat -d` output into [`CupsPrinter`] records without root privileges.
pub fn parse_lpstat_output(lpstat_v_stdout: &str, lpstat_d_stdout: &str) -> Vec<CupsPrinter> {
    let default_printer = lpstat_d_stdout
        .lines()
        .find_map(|line| {
            let trimmed = line.trim();
            trimmed
                .strip_prefix("system default destination:")
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty());

    let mut printers = Vec::new();
    let mut seen = HashSet::new();

    for raw_line in lpstat_v_stdout.lines() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix("device for ") else {
            continue;
        };
        let Some((name_part, uri_part)) = rest.split_once(':') else {
            continue;
        };
        let name = name_part.trim();
        let uri = uri_part.trim();
        if name.is_empty() || uri.is_empty() || !seen.insert(name.to_string()) {
            continue;
        }
        let is_default = default_printer.as_deref() == Some(name);
        printers.push(CupsPrinter {
            name: name.to_string(),
            uri: uri.to_string(),
            paper: "A4".to_string(),
            is_default,
        });
    }

    printers
}

/// Detects the active local keyring backend from running processes, config files, and DE.
pub fn detect_keyring_backend(de: DeKind, home: &Path, proc_root: &Path) -> KeyringBackend {
    let mut has_kwallet_proc = false;
    let mut has_gnome_keyring_proc = false;

    if let Ok(entries) = fs::read_dir(proc_root) {
        for entry in entries.flatten() {
            let comm_path = entry.path().join("comm");
            let Ok(comm) = fs::read_to_string(comm_path) else {
                continue;
            };
            let comm = comm.trim();
            if matches!(comm, "kwalletd6" | "kwalletd5") {
                has_kwallet_proc = true;
            } else if comm == "gnome-keyring-d" || comm == "gnome-keyring-daemon" {
                has_gnome_keyring_proc = true;
            }
        }
    }

    if has_kwallet_proc {
        return KeyringBackend::KWallet;
    }
    if has_gnome_keyring_proc {
        return KeyringBackend::GnomeKeyring;
    }

    match de {
        DeKind::KdePlasma { .. } => KeyringBackend::KWallet,
        DeKind::Gnome => KeyringBackend::GnomeKeyring,
        DeKind::Generic => {
            if home.join(".config/kwalletrc").is_file() {
                KeyringBackend::KWallet
            } else if home.join(".local/share/keyrings").is_dir() {
                KeyringBackend::GnomeKeyring
            } else {
                KeyringBackend::None
            }
        }
    }
}

/// Probes the local Linux machine without root privileges to build a complete [`SystemProfile`].
pub fn probe_local_system_profile() -> SystemProfile {
    let hostname = probe_local_hostname();
    let username = probe_local_username();
    let home_dir = probe_local_home(&username);
    let home_path = PathBuf::from(&home_dir);

    let (distro_id, version_codename, distro_family, packages, aur_packages) =
        match probe_local_os() {
            Ok(os) => (
                os.os_release.id,
                os.os_release.version_codename,
                os.distro_family,
                os.packages,
                os.aur_packages,
            ),
            Err(_) => {
                let fallback = fs::read_to_string("/etc/os-release")
                    .or_else(|_| fs::read_to_string("/usr/lib/os-release"))
                    .map(|raw| parse_os_release(&raw))
                    .ok();
                match fallback {
                    Some(rel) => (
                        if rel.id.is_empty() {
                            "linux".to_string()
                        } else {
                            rel.id
                        },
                        rel.version_codename,
                        rel.distro_family,
                        Vec::new(),
                        Vec::new(),
                    ),
                    None => (
                        "linux".to_string(),
                        None,
                        DistroFamily::Generic,
                        Vec::new(),
                        Vec::new(),
                    ),
                }
            }
        };

    let de = probe_local_de();
    let free_bytes = query_available_space(&home_path).unwrap_or(0);
    let flatpaks = probe_local_flatpaks(&home_path);
    let appimages = scan_appimages(&home_path);
    let (has_snapd, snaps) = probe_local_snaps();
    let printers = probe_local_printers();
    let gpus = probe_local_gpus();
    let secure_boot = probe_local_secure_boot();
    let keyring_backend = detect_keyring_backend(de, &home_path, Path::new("/proc"));
    let firewall = detect_firewall_status();
    let hosts_entries = fs::read_to_string("/etc/hosts")
        .map(|raw| parse_etc_hosts(&raw))
        .unwrap_or_default();
    let mut home_entries = scan_home_directories(&home_path).unwrap_or_default();
    merge_de_items_into_home_entries(&mut home_entries, de, &home_path);
    let has_libfuse2 = check_libfuse2_available();
    let has_flatpak = probe_command_exists("flatpak");
    let user_groups = probe_local_user_groups();

    SystemProfile {
        hostname,
        username,
        home_dir,
        distro_id,
        version_codename,
        distro_family,
        de,
        free_bytes,
        packages,
        aur_packages,
        flatpaks,
        appimages,
        snaps,
        printers,
        gpus,
        secure_boot,
        keyring_backend,
        firewall,
        hosts_entries,
        home_entries,
        has_libfuse2,
        has_snapd,
        has_flatpak,
        user_groups,
    }
}

fn probe_command_exists(cmd: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&path_var).any(|dir| dir.join(cmd).is_file())
}

fn probe_local_user_groups() -> Vec<String> {
    let Ok(out) = Command::new("id")
        .arg("-Gn")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut groups: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .map(str::to_string)
        .collect();
    groups.sort();
    groups.dedup();
    groups
}

fn probe_local_hostname() -> String {
    if let Ok(raw) = fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(env_host) = env::var("HOSTNAME") {
        let trimmed = env_host.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "linux-host".to_string()
}

fn probe_local_username() -> String {
    for var in ["USER", "LOGNAME"] {
        if let Ok(val) = env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "user".to_string()
}

fn probe_local_home(username: &str) -> String {
    if let Ok(val) = env::var("HOME") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    format!("/home/{username}")
}

fn probe_local_printers() -> Vec<CupsPrinter> {
    let Ok(v_out) = Command::new("lpstat")
        .arg("-v")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .output()
    else {
        return Vec::new();
    };
    if !v_out.status.success() {
        return Vec::new();
    }
    let d_stdout = Command::new("lpstat")
        .arg("-d")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let v_stdout = String::from_utf8_lossy(&v_out.stdout);
    parse_lpstat_output(&v_stdout, &d_stdout)
}

/// Discovers desktop-environment items via [`collect_de_items`] and merges any missing entries
/// (with symlink-safe byte sizes) into `home_entries` without duplicates.
pub fn merge_de_items_into_home_entries(
    home_entries: &mut Vec<HomeEntry>,
    de: DeKind,
    home_dir: &Path,
) {
    let Ok(canonical_home) = fs::canonicalize(home_dir) else {
        return;
    };
    let mut existing: HashSet<String> = home_entries.iter().map(|e| e.rel_path.clone()).collect();
    let de_inventory = collect_de_items(&de, &canonical_home);

    for rel in de_inventory.items {
        if existing.contains(&rel) {
            continue;
        }
        let Some((size_bytes, is_dir)) = measure_de_rel_entry(&canonical_home, Path::new(&rel))
        else {
            continue;
        };
        existing.insert(rel.clone());
        home_entries.push(HomeEntry {
            is_hidden: rel.starts_with('.'),
            rel_path: rel,
            size_bytes,
            is_dir,
            selected_by_default: true,
        });
    }

    home_entries.sort_by(|a, b| {
        a.is_hidden
            .cmp(&b.is_hidden)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
}

fn measure_de_rel_entry(canonical_home: &Path, rel_path: &Path) -> Option<(u64, bool)> {
    if check_excluded(rel_path).is_some() {
        return None;
    }
    let resolved = validate_target_path(canonical_home, rel_path).ok()?;
    let meta = fs::metadata(&resolved).ok()?;
    if meta.is_file() {
        return Some((meta.len(), false));
    }
    if meta.is_dir() {
        let mut visited = HashSet::new();
        let bytes = measure_dir_safe(&resolved, rel_path, canonical_home, &mut visited);
        return Some((bytes, true));
    }
    None
}

fn measure_dir_safe(
    dir_path: &Path,
    rel_dir: &Path,
    canonical_home: &Path,
    visited: &mut HashSet<(u64, u64)>,
) -> u64 {
    let Ok(dir_meta) = fs::symlink_metadata(dir_path) else {
        return 0;
    };
    if !dir_meta.file_type().is_dir() || !visited.insert((dir_meta.dev(), dir_meta.ino())) {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir_path) else {
        return 0;
    };

    let mut total = 0u64;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let child_rel = rel_dir.join(&name);
        if check_excluded(&child_rel).is_some() {
            continue;
        }
        let child_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&child_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if validate_target_path(canonical_home, &child_rel).is_ok() {
                total = total.saturating_add(meta.len());
            }
            continue;
        }
        if meta.file_type().is_dir() {
            total = total.saturating_add(measure_dir_safe(
                &child_path,
                &child_rel,
                canonical_home,
                visited,
            ));
        } else if meta.file_type().is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// Returns `true` if `rel` is a DE-specific (non-generic) configuration/theme/extension path.
pub fn is_de_only_path(rel: &str) -> bool {
    let trimmed = rel.trim_end_matches('/');
    if is_generic_de_entry(trimmed) {
        return false;
    }
    if is_kde_de_entry(trimmed) || is_gnome_de_entry(trimmed) {
        return true;
    }
    const DE_ONLY_PREFIXES: &[&str] = &[
        ".local/share/plasma/",
        ".local/share/color-schemes/",
        ".local/share/aurorae/",
        ".local/share/wallpapers/",
        ".local/share/backgrounds/",
        ".local/share/themes/",
        ".themes/",
        ".local/share/gnome-shell/extensions/",
        ".config/Kvantum/",
        ".local/share/Kvantum/",
        ".config/gtk-3.0/",
        ".config/gtk-4.0/",
        ".config/systemd/user/",
    ];
    DE_ONLY_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
}

/// Expands and filters `plan.items` against `sender_home` before starting `run_sender`:
/// - drops DE-only items when `!plan.de_transfer.enabled_by_default`
/// - adds existing `.var/app/<id>` for selected `plan.flatpaks` and `.local/share/flatpak/overrides`
/// - syncs selected `plan.appimages` (+ `desktop_entry`) and excludes deselected AppImages under `Applications`
pub fn expand_transfer_items(plan: &MigrationPlan, sender_home: &Path) -> Vec<TransferItem> {
    let Ok(canonical_home) = fs::canonicalize(sender_home) else {
        return plan
            .items
            .iter()
            .filter(|item| check_excluded(Path::new(&item.rel_path)).is_none())
            .filter(|item| {
                plan.de_transfer.enabled_by_default
                    || (!is_de_only_path(&item.rel_path)
                        && (!plan.de_transfer.items.contains(&item.rel_path)
                            || is_generic_de_entry(&item.rel_path)))
            })
            .cloned()
            .collect();
    };

    let selected_appimages: HashSet<String> = plan
        .appimages
        .iter()
        .filter_map(|app| normalize_home_rel_path(&app.path, sender_home, &canonical_home))
        .collect();

    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for item in &plan.items {
        let Some(norm_rel) = normalize_home_rel_path(&item.rel_path, sender_home, &canonical_home)
        else {
            continue;
        };
        if check_excluded(Path::new(&norm_rel)).is_some() {
            continue;
        }
        if !plan.de_transfer.enabled_by_default
            && (is_de_only_path(&norm_rel)
                || (plan.de_transfer.items.iter().any(|d| d == &norm_rel)
                    && !is_generic_de_entry(&norm_rel)))
        {
            continue;
        }

        if item.is_dir && (norm_rel == "Applications" || norm_rel.starts_with("Applications/")) {
            if let Ok(resolved_dir) = validate_target_path(&canonical_home, Path::new(&norm_rel)) {
                let mut visit_check = HashSet::new();
                if dir_contains_deselected_appimage(
                    &resolved_dir,
                    Path::new(&norm_rel),
                    &canonical_home,
                    &selected_appimages,
                    &mut visit_check,
                ) {
                    let mut visit_expand = HashSet::new();
                    expand_applications_dir_excluding_deselected(
                        &resolved_dir,
                        Path::new(&norm_rel),
                        &canonical_home,
                        &selected_appimages,
                        &mut visit_expand,
                        &mut out,
                        &mut seen,
                    );
                    continue;
                }
            }
        }

        if seen.insert(norm_rel.clone()) {
            let mut cloned = item.clone();
            cloned.rel_path = norm_rel;
            out.push(cloned);
        }
    }

    for app in &plan.flatpaks {
        if !is_valid_flatpak_id(&app.id) {
            continue;
        }
        let rel = format!(".var/app/{}", app.id);
        let rel_path = Path::new(&rel);
        if check_excluded(rel_path).is_some() || is_covered_by_items(&rel, &out) {
            continue;
        }
        let Ok(resolved) = validate_target_path(&canonical_home, rel_path) else {
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(&resolved) else {
            continue;
        };
        if (meta.is_dir() || meta.is_file()) && seen.insert(rel.clone()) {
            out.push(TransferItem {
                rel_path: rel,
                size_bytes: if meta.is_dir() {
                    app.data_bytes
                } else {
                    meta.len()
                },
                is_dir: meta.is_dir(),
                category: "apps".to_string(),
            });
        }
    }

    if !plan.flatpaks.is_empty() {
        let overrides_rel = ".local/share/flatpak/overrides";
        let overrides_path = Path::new(overrides_rel);
        if check_excluded(overrides_path).is_none() && !is_covered_by_items(overrides_rel, &out) {
            if let Ok(resolved) = validate_target_path(&canonical_home, overrides_path) {
                if let Ok(meta) = fs::symlink_metadata(&resolved) {
                    if (meta.is_dir() || meta.is_file()) && seen.insert(overrides_rel.to_string()) {
                        out.push(TransferItem {
                            rel_path: overrides_rel.to_string(),
                            size_bytes: if meta.is_dir() { 0 } else { meta.len() },
                            is_dir: meta.is_dir(),
                            category: "apps".to_string(),
                        });
                    }
                }
            }
        }
    }

    for app in &plan.appimages {
        if let Some(rel) = normalize_home_rel_path(&app.path, sender_home, &canonical_home) {
            push_existing_home_item(&canonical_home, &rel, "apps", &mut out, &mut seen);
        }
        if let Some(desktop) = app.desktop_entry.as_deref() {
            if let Some(rel) = normalize_home_rel_path(desktop, sender_home, &canonical_home) {
                push_existing_home_item(&canonical_home, &rel, "apps", &mut out, &mut seen);
            }
        }
    }

    out
}

fn push_existing_home_item(
    canonical_home: &Path,
    rel: &str,
    category: &str,
    out: &mut Vec<TransferItem>,
    seen: &mut HashSet<String>,
) {
    let rel_path = Path::new(rel);
    if check_excluded(rel_path).is_some() || is_covered_by_items(rel, out) {
        return;
    }
    let Ok(resolved) = validate_target_path(canonical_home, rel_path) else {
        return;
    };
    let Ok(meta) = fs::symlink_metadata(&resolved) else {
        return;
    };
    if (meta.is_file() || meta.is_dir() || meta.file_type().is_symlink())
        && seen.insert(rel.to_string())
    {
        out.push(TransferItem {
            rel_path: rel.to_string(),
            size_bytes: if meta.is_dir() { 0 } else { meta.len() },
            is_dir: meta.is_dir(),
            category: category.to_string(),
        });
    }
}

fn normalize_home_rel_path(raw: &str, sender_home: &Path, canonical_home: &Path) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let raw_path = Path::new(trimmed);
    let rel_path = if raw_path.is_absolute() {
        raw_path
            .strip_prefix(canonical_home)
            .or_else(|_| raw_path.strip_prefix(sender_home))
            .ok()?
    } else {
        raw_path
    };

    let mut parts = Vec::new();
    for comp in rel_path.components() {
        match comp {
            std::path::Component::Normal(p) => parts.push(p.to_str()?.to_string()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn is_appimage_rel_path(rel: &Path) -> bool {
    rel.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("appimage"))
}

fn dir_contains_deselected_appimage(
    dir_path: &Path,
    rel_dir: &Path,
    canonical_home: &Path,
    selected_appimages: &HashSet<String>,
    visited: &mut HashSet<(u64, u64)>,
) -> bool {
    let Ok(dir_meta) = fs::symlink_metadata(dir_path) else {
        return false;
    };
    if !dir_meta.file_type().is_dir() || !visited.insert((dir_meta.dev(), dir_meta.ino())) {
        return false;
    }
    let Ok(entries) = fs::read_dir(dir_path) else {
        return false;
    };

    for entry in entries.flatten() {
        let child_rel = rel_dir.join(entry.file_name());
        if check_excluded(&child_rel).is_some() {
            continue;
        }
        let child_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&child_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let Ok(resolved) = validate_target_path(canonical_home, &child_rel) else {
                continue;
            };
            if is_appimage_rel_path(&child_rel) {
                let rel_str = child_rel.to_string_lossy();
                if !selected_appimages.contains(rel_str.as_ref()) {
                    return true;
                }
            } else if resolved.is_dir()
                && dir_contains_deselected_appimage(
                    &resolved,
                    &child_rel,
                    canonical_home,
                    selected_appimages,
                    visited,
                )
            {
                return true;
            }
            continue;
        }
        if meta.file_type().is_dir() {
            if dir_contains_deselected_appimage(
                &child_path,
                &child_rel,
                canonical_home,
                selected_appimages,
                visited,
            ) {
                return true;
            }
        } else if meta.file_type().is_file() && is_appimage_rel_path(&child_rel) {
            let rel_str = child_rel.to_string_lossy();
            if !selected_appimages.contains(rel_str.as_ref()) {
                return true;
            }
        }
    }
    false
}

fn expand_applications_dir_excluding_deselected(
    dir_path: &Path,
    rel_dir: &Path,
    canonical_home: &Path,
    selected_appimages: &HashSet<String>,
    visited: &mut HashSet<(u64, u64)>,
    out: &mut Vec<TransferItem>,
    seen: &mut HashSet<String>,
) {
    let Ok(dir_meta) = fs::symlink_metadata(dir_path) else {
        return;
    };
    if !dir_meta.file_type().is_dir() || !visited.insert((dir_meta.dev(), dir_meta.ino())) {
        return;
    }
    let Ok(read_dir) = fs::read_dir(dir_path) else {
        return;
    };
    let mut children: Vec<_> = read_dir.flatten().collect();
    children.sort_by_key(|a| a.file_name());

    for entry in children {
        let child_rel = rel_dir.join(entry.file_name());
        if check_excluded(&child_rel).is_some() {
            continue;
        }
        let Some(rel_str) = child_rel.to_str().map(ToString::to_string) else {
            continue;
        };
        let child_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&child_path) else {
            continue;
        };

        if meta.file_type().is_symlink() {
            if validate_target_path(canonical_home, &child_rel).is_err() {
                continue;
            }
            if is_appimage_rel_path(&child_rel) && !selected_appimages.contains(&rel_str) {
                continue;
            }
            if seen.insert(rel_str.clone()) {
                out.push(TransferItem {
                    rel_path: rel_str,
                    size_bytes: meta.len(),
                    is_dir: false,
                    category: "apps".to_string(),
                });
            }
            continue;
        }

        if meta.file_type().is_dir() {
            let mut sub_visit = HashSet::new();
            if dir_contains_deselected_appimage(
                &child_path,
                &child_rel,
                canonical_home,
                selected_appimages,
                &mut sub_visit,
            ) {
                expand_applications_dir_excluding_deselected(
                    &child_path,
                    &child_rel,
                    canonical_home,
                    selected_appimages,
                    visited,
                    out,
                    seen,
                );
            } else if seen.insert(rel_str.clone()) {
                out.push(TransferItem {
                    rel_path: rel_str,
                    size_bytes: 0,
                    is_dir: true,
                    category: "files".to_string(),
                });
            }
        } else if meta.file_type().is_file() {
            if is_appimage_rel_path(&child_rel) && !selected_appimages.contains(&rel_str) {
                continue;
            }
            if seen.insert(rel_str.clone()) {
                out.push(TransferItem {
                    rel_path: rel_str,
                    size_bytes: meta.len(),
                    is_dir: false,
                    category: if is_appimage_rel_path(&child_rel) {
                        "apps".to_string()
                    } else {
                        "files".to_string()
                    },
                });
            }
        }
    }
}
