use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use linmove_core::apps_adapter::*;
use linmove_core::de_adapter::*;
use linmove_core::diff::*;
use linmove_core::hardware::*;
use linmove_core::model::*;

#[test]
fn smart_diff_enables_de_on_match_and_disables_on_mismatch() {
    let kde_sender =
        SystemProfile::sample_for_test(DistroFamily::DebianApt, DeKind::KdePlasma { major: 6 });
    let kde_recv =
        SystemProfile::sample_for_test(DistroFamily::FedoraDnf, DeKind::KdePlasma { major: 6 });
    let gnome_recv = SystemProfile::sample_for_test(DistroFamily::FedoraDnf, DeKind::Gnome);

    let matched = build_migration_plan("s1".into(), &kde_sender, &kde_recv);
    assert!(matched.de_transfer.enabled_by_default);
    assert!(matched.de_transfer.compatible);

    let mismatched = build_migration_plan("s2".into(), &kde_sender, &gnome_recv);
    assert!(!mismatched.de_transfer.enabled_by_default);
    assert!(!mismatched.de_transfer.compatible);
}

#[test]
fn flatpak_heavy_profiles_over_5gib_are_split_into_separate_toggle() {
    let apps = vec![
        FlatpakApp {
            id: "com.valvesoftware.Steam".into(),
            scope: FlatpakScope::User,
            data_bytes: 12 * 1024 * 1024 * 1024,
        },
        FlatpakApp {
            id: "org.telegram.desktop".into(),
            scope: FlatpakScope::User,
            data_bytes: 200 * 1024 * 1024,
        },
    ];
    let (normal, heavy) = split_heavy_app_profiles(&apps, 5 * 1024 * 1024 * 1024);
    assert_eq!(normal.len(), 1);
    assert_eq!(normal[0].id, "org.telegram.desktop");
    assert_eq!(heavy.len(), 1);
    assert_eq!(heavy[0].id, "com.valvesoftware.Steam");
}

#[test]
fn hardware_advisor_flags_missing_nvidia_driver_and_secure_boot_warning() {
    let gpus = vec![GpuInfo {
        vendor: GpuVendor::Nvidia,
        model: "GeForce GTX 1660 Ti".into(),
        active_driver: Some("nouveau".into()),
    }];
    let recs = advise_gpu_drivers(&gpus, DistroFamily::FedoraDnf, true);
    assert_eq!(recs.len(), 1);
    assert!(recs[0].secure_boot_warning);
    assert!(recs[0].requires_admin);
}

#[test]
fn de_detection_handles_kde_plasma_gnome_and_generic_with_version_resolution() {
    assert_eq!(
        detect_de_with("KDE", None, None),
        DeKind::KdePlasma { major: 6 }
    );
    assert_eq!(
        detect_de_with("plasma", Some("5.27.11"), None),
        DeKind::KdePlasma { major: 5 }
    );
    assert_eq!(
        detect_de_with("KDE", None, Some("kplasmashell 5.27.10\n")),
        DeKind::KdePlasma { major: 5 }
    );
    assert_eq!(
        detect_de_with("KDE", None, Some("plasmashell 6.2.4\n")),
        DeKind::KdePlasma { major: 6 }
    );
    assert_eq!(detect_de_with("GNOME", None, None), DeKind::Gnome);
    assert_eq!(detect_de_with("ubuntu:GNOME", None, None), DeKind::Gnome);
    assert_eq!(detect_de_with("XFCE", None, None), DeKind::Generic);
    assert_eq!(detect_de_with("", None, None), DeKind::Generic);
    assert_eq!(detect_de("ubuntu:GNOME"), DeKind::Gnome);
    assert_eq!(detect_de("XFCE"), DeKind::Generic);
}

#[test]
fn collect_de_items_kde_includes_themes_kvantum_units_and_skips_quarantine() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();

    let safe_files = [
        ".local/share/color-schemes/BreezeDark.colors",
        ".local/share/aurorae/themes/Nordic/Nordicrc",
        ".local/share/plasma/desktoptheme/Nordic/metadata.json",
        ".local/share/icons/Papirus/index.theme",
        ".local/share/wallpapers/mountain.jpg",
        ".config/plasma-org.kde.plasma.desktop-appletsrc",
        ".config/kwinrc",
        ".config/kdeglobals",
        ".config/kglobalshortcutsrc",
        ".config/Kvantum/kvantum.kvconfig",
        ".config/gtk-3.0/settings.ini",
        ".config/systemd/user/syncthing.service",
    ];
    for rel in safe_files {
        let p = home.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, "data").unwrap();
    }

    // Hardware quarantine files that must never be collected
    for q in [
        ".config/kwinoutputconfig.json",
        ".config/monitors.xml",
        ".local/share/kscreen/control/monitor1.json",
        ".cache/plasmashell/cache.bin",
    ] {
        let p = home.join(q);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, "quarantined").unwrap();
    }

    let inv = collect_de_items(&DeKind::KdePlasma { major: 6 }, home);
    assert_eq!(inv.de, DeKind::KdePlasma { major: 6 });
    assert!(inv.needs_kvantum_package);
    assert!(inv
        .items
        .iter()
        .any(|i| i == ".config/plasma-org.kde.plasma.desktop-appletsrc"));
    assert!(inv.items.iter().any(|i| i == ".config/kwinrc"));
    assert!(inv.items.iter().any(|i| i == ".config/kdeglobals"));
    assert!(inv.items.iter().any(|i| i == ".config/kglobalshortcutsrc"));
    assert!(inv.items.iter().any(|i| i == ".local/share/color-schemes"));
    assert!(inv.items.iter().any(|i| i == ".local/share/aurorae"));
    assert!(inv.items.iter().any(|i| i == ".config/systemd/user"));
    assert!(inv.items.iter().any(|i| i == ".config/gtk-3.0"));
    assert!(!inv.items.iter().any(|i| i.contains("kwinoutputconfig")));
    assert!(!inv.items.iter().any(|i| i.contains("monitors.xml")));
    assert!(!inv.items.iter().any(|i| i.contains("kscreen")));
    assert!(!inv.items.iter().any(|i| i.contains(".cache")));
}

#[test]
fn collect_de_items_gnome_and_generic() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();

    for rel in [
        ".local/share/gnome-shell/extensions/dash-to-dock@test/metadata.json",
        ".themes/Adwaita-custom/gtk-3.0/gtk.css",
        ".local/share/icons/Adwaita-plus/index.theme",
        ".local/share/backgrounds/wall.png",
        ".local/share/fonts/JetBrainsMono.ttf",
        ".local/share/applications/myapp.desktop",
    ] {
        let p = home.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, "x").unwrap();
    }

    let gnome_inv = collect_de_items(&DeKind::Gnome, home);
    assert!(!gnome_inv.needs_kvantum_package);
    assert!(gnome_inv
        .items
        .iter()
        .any(|i| i == ".local/share/gnome-shell/extensions"));
    assert!(gnome_inv.items.iter().any(|i| i == ".themes"));
    assert!(gnome_inv
        .items
        .iter()
        .any(|i| i == ".local/share/backgrounds"));

    let generic_inv = collect_de_items(&DeKind::Generic, home);
    assert!(generic_inv.items.iter().any(|i| i == ".local/share/fonts"));
    assert!(generic_inv.items.iter().any(|i| i == ".local/share/icons"));
    assert!(generic_inv
        .items
        .iter()
        .any(|i| i == ".local/share/applications"));
    assert!(!generic_inv
        .items
        .iter()
        .any(|i| i.contains("gnome-shell/extensions")));
}

#[test]
fn stage_kde_configs_and_generate_next_login_unit() {
    let tmp = tempfile::tempdir().unwrap();
    let staging = tmp.path().join("kde-staging");
    let home = tmp.path().join("home/alice");

    let staged = stage_kde_configs(
        &staging,
        &[
            (
                "kdeglobals".into(),
                b"[General]\nColorScheme=BreezeDark\n".to_vec(),
            ),
            (
                "kwinrc".into(),
                b"[Windows]\nBorderlessMaximizedWindows=true\n".to_vec(),
            ),
            (
                "plasma-org.kde.plasma.desktop-appletsrc".into(),
                b"[Containments][1]\nplugin=org.kde.panel\n".to_vec(),
            ),
            ("kwinoutputconfig.json".into(), b"{}".to_vec()),
        ],
    )
    .unwrap();

    assert_eq!(staged.len(), 3);
    assert!(staging.join("kdeglobals").is_file());
    assert!(staging.join("kwinrc").is_file());
    assert!(staging
        .join("plasma-org.kde.plasma.desktop-appletsrc")
        .is_file());
    assert!(!staging.join("kwinoutputconfig.json").exists());

    assert!(stage_kde_configs(&staging, &[("../etc/passwd".into(), b"bad".to_vec())]).is_err());

    let unit = generate_kde_next_login_unit(&staging, &home).unwrap();
    assert!(unit.contains("[Unit]"));
    assert!(unit.contains("Before="));
    assert!(unit.contains("plasma-plasmashell.service"));
    assert!(unit.contains("Type=oneshot"));
    assert!(unit.contains(&format!("ConditionPathExists={}", staging.display())));
    assert!(unit.contains(&home.display().to_string()));
    assert!(unit.contains(".config"));
    assert!(unit.contains(".local"));
    assert!(unit.contains("kbuildsycoca6 --noincremental"));
    assert!(unit.contains("systemctl --user disable linmove-apply-de.service"));
}

#[test]
fn gnome_dconf_filter_and_snapshot_apply_workflow() {
    let raw_dump = "\
[org/gnome/desktop/interface]
color-scheme='prefer-dark'
gtk-theme='Adwaita-dark'

[org/gnome/shell]
enabled-extensions=['dash-to-dock@micxgx.gmail.com']

[org/gnome/shell/extensions/dash-to-dock]
dock-position='BOTTOM'

[org/gnome/desktop/wm/keybindings]
close=['<Alt>F4']

[org/gnome/settings-daemon/plugins/media-keys/custom-keybindings/custom0]
binding='<Super>Return'
command='alacritty'

[org/gnome/settings-daemon/plugins/power]
sleep-inactive-ac-type='nothing'

[org/gnome/desktop/peripherals/touchpad]
tap-to-click=true

[org/gnome/settings-daemon/plugins/color]
night-light-enabled=true

[org/gnome/desktop/display]
layout='hdmi-1'
";

    let filtered = filter_gnome_dconf_dump(raw_dump);
    assert!(filtered.contains("[org/gnome/desktop/interface]"));
    assert!(filtered.contains("color-scheme='prefer-dark'"));
    assert!(filtered.contains("[org/gnome/shell]"));
    assert!(filtered.contains("[org/gnome/shell/extensions/dash-to-dock]"));
    assert!(filtered.contains("[org/gnome/desktop/wm/keybindings]"));
    assert!(filtered
        .contains("[org/gnome/settings-daemon/plugins/media-keys/custom-keybindings/custom0]"));
    assert!(!filtered.contains("plugins/power"));
    assert!(!filtered.contains("peripherals/touchpad"));
    assert!(!filtered.contains("plugins/color"));
    assert!(!filtered.contains("desktop/display"));

    let tmp = tempfile::tempdir().unwrap();
    let snapshot_path = tmp.path().join("snapshots/dconf-before.ini");
    let mut loaded_payload = String::new();
    let mut snapshot_existed_before_load = false;

    let res = snapshot_and_apply_gnome_dconf_with(
        &snapshot_path,
        raw_dump,
        || Ok("[org/gnome/desktop/interface]\ncolor-scheme='default'\n".to_string()),
        |filtered_input| {
            snapshot_existed_before_load = snapshot_path.is_file();
            loaded_payload = filtered_input.to_string();
            Ok(())
        },
    )
    .unwrap();

    assert!(snapshot_existed_before_load);
    assert!(res.applied);
    assert_eq!(
        fs::read_to_string(&snapshot_path).unwrap(),
        "[org/gnome/desktop/interface]\ncolor-scheme='default'\n"
    );
    assert!(!loaded_payload.contains("plugins/power"));
    assert!(loaded_payload.contains("enabled-extensions"));

    // Snapshot failure must abort before calling load
    let bad_snapshot = tmp.path().join("snapshots/aborted.ini");
    let mut load_called = false;
    let err = snapshot_and_apply_gnome_dconf_with(
        &bad_snapshot,
        raw_dump,
        || {
            Err(DeError::CommandFailed {
                command: "dconf dump /".into(),
                reason: "no dbus".into(),
            })
        },
        |_| {
            load_called = true;
            Ok(())
        },
    );
    assert!(err.is_err());
    assert!(!load_called);
    assert!(!bad_snapshot.exists());
}

#[test]
fn parse_flatpak_list_supports_columns_and_tab_output_and_measures_data() {
    let tmp = tempfile::tempdir().unwrap();
    let data_root = tmp.path().join(".var/app");
    let steam_data = data_root.join("com.valvesoftware.Steam/data");
    let steam_cache = data_root.join("com.valvesoftware.Steam/cache");
    fs::create_dir_all(&steam_data).unwrap();
    fs::create_dir_all(&steam_cache).unwrap();
    fs::write(steam_data.join("userdata.bin"), vec![1u8; 2048]).unwrap();
    fs::write(steam_cache.join("shader.bin"), vec![2u8; 4096]).unwrap();

    let stdout = "\
Name\tApplication ID\tVersion\tBranch\tInstallation
Steam\tcom.valvesoftware.Steam\t1.0\tstable\tuser
Draw.io\tcom.jgraph.drawio.desktop\t24.0.0\tstable\tflathub
org.telegram.desktop
org.telegram.desktop
";
    let apps = parse_flatpak_list(stdout, FlatpakScope::User, &data_root);
    assert_eq!(apps.len(), 3);
    assert_eq!(apps[0].id, "com.valvesoftware.Steam");
    assert_eq!(apps[0].scope, FlatpakScope::User);
    assert_eq!(apps[0].data_bytes, 2048);
    assert_eq!(apps[1].id, "com.jgraph.drawio.desktop");
    assert_eq!(apps[2].id, "org.telegram.desktop");
    assert_eq!(apps[2].data_bytes, 0);
}

#[test]
fn scan_appimages_discovers_applications_and_desktop_exec_references() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");

    let apps_dir = home.join("Applications");
    let bin_dir = home.join("bin");
    let desktop_dir = home.join(".local/share/applications");
    let outside = tmp.path().join("outside.AppImage");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&desktop_dir).unwrap();

    fs::write(apps_dir.join("Obsidian.AppImage"), vec![0u8; 1024]).unwrap();
    fs::write(bin_dir.join("Etcher.AppImage"), vec![0u8; 512]).unwrap();
    fs::write(&outside, vec![0u8; 256]).unwrap();
    symlink(&outside, apps_dir.join("Escaping.AppImage")).unwrap();

    fs::write(
        desktop_dir.join("obsidian.desktop"),
        format!(
            "[Desktop Entry]\nName=Obsidian\nExec=\"{}\" %u\n",
            apps_dir.join("Obsidian.AppImage").display()
        ),
    )
    .unwrap();
    fs::write(
        desktop_dir.join("etcher.desktop"),
        "[Desktop Entry]\nName=Etcher\nExec=~/bin/Etcher.AppImage --no-sandbox\n",
    )
    .unwrap();

    let found = scan_appimages(&home);
    assert_eq!(found.len(), 2);

    let obs = found
        .iter()
        .find(|a| a.path == "Applications/Obsidian.AppImage")
        .unwrap();
    assert_eq!(obs.size_bytes, 1024);
    assert_eq!(
        obs.desktop_entry.as_deref(),
        Some(".local/share/applications/obsidian.desktop")
    );

    let etcher = found
        .iter()
        .find(|a| a.path == "bin/Etcher.AppImage")
        .unwrap();
    assert_eq!(etcher.size_bytes, 512);
    assert_eq!(
        etcher.desktop_entry.as_deref(),
        Some(".local/share/applications/etcher.desktop")
    );
}

#[test]
fn check_libfuse2_in_paths_detects_libfuse_so_2_not_fuse3() {
    let tmp = tempfile::tempdir().unwrap();
    let lib_dir = tmp.path().join("lib");
    fs::create_dir_all(&lib_dir).unwrap();
    fs::write(lib_dir.join("libfuse3.so.3"), b"").unwrap();

    assert!(!check_libfuse2_in_paths(&[lib_dir.as_path()], None));
    assert!(check_libfuse2_in_paths(
        &[lib_dir.as_path()],
        Some("\tlibfuse.so.2 (libc6,x86-64) => /lib/x86_64-linux-gnu/libfuse.so.2\n")
    ));

    fs::write(lib_dir.join("libfuse.so.2"), b"").unwrap();
    assert!(check_libfuse2_in_paths(&[lib_dir.as_path()], None));
}

#[test]
fn parse_snap_list_filters_runtimes_and_detects_classic_notes() {
    let stdout = "\
Name               Version          Rev    Tracking       Publisher   Notes
bare               1.0              5      latest/stable  canonical✓  base
core               16-2.61.4-2024   17200  latest/stable  canonical✓  core
core22             20241001         1663   latest/stable  canonical✓  base
gnome-42-2204      0+git.510a601    176    latest/stable  canonical✓  -
gtk-common-themes  0.1-81-g442e511  1535   latest/stable  canonical✓  -
snapd              2.65.3           22710  latest/stable  canonical✓  snapd
firefox            131.0.3-1        5134   latest/stable  mozilla✓    -
code               c47d83b2         172    latest/stable  vscode✓     classic
";

    let snaps = parse_snap_list(stdout);
    assert_eq!(
        snaps,
        vec![
            SnapApp {
                name: "firefox".into(),
                classic: false,
            },
            SnapApp {
                name: "code".into(),
                classic: true,
            },
        ]
    );
}

#[test]
fn probe_gpus_from_sysfs_reads_vendor_device_class_and_driver() {
    let tmp = tempfile::tempdir().unwrap();
    let pci = tmp.path();

    // Intel iGPU via uevent
    let intel = pci.join("0000:00:02.0");
    fs::create_dir_all(&intel).unwrap();
    fs::write(intel.join("class"), "0x030000\n").unwrap();
    fs::write(intel.join("vendor"), "0x8086\n").unwrap();
    fs::write(intel.join("device"), "0x9a49\n").unwrap();
    fs::write(intel.join("uevent"), "DRIVER=i915\nPCI_CLASS=30000\n").unwrap();

    // NVIDIA dGPU via driver symlink
    let nvidia = pci.join("0000:01:00.0");
    fs::create_dir_all(&nvidia).unwrap();
    let drv_target = tmp.path().join("drivers/nouveau");
    fs::create_dir_all(&drv_target).unwrap();
    fs::write(nvidia.join("class"), "0x030200\n").unwrap();
    fs::write(nvidia.join("vendor"), "0x10de\n").unwrap();
    fs::write(nvidia.join("device"), "0x2184\n").unwrap();
    symlink(&drv_target, nvidia.join("driver")).unwrap();

    // AMD GPU
    let amd = pci.join("0000:02:00.0");
    fs::create_dir_all(&amd).unwrap();
    fs::write(amd.join("class"), "0x038000\n").unwrap();
    fs::write(amd.join("vendor"), "0x1002\n").unwrap();
    fs::write(amd.join("device"), "0x744c\n").unwrap();
    fs::write(amd.join("uevent"), "DRIVER=amdgpu\n").unwrap();

    // Non-GPU USB controller (must be ignored)
    let usb = pci.join("0000:00:14.0");
    fs::create_dir_all(&usb).unwrap();
    fs::write(usb.join("class"), "0x0c0330\n").unwrap();
    fs::write(usb.join("vendor"), "0x8086\n").unwrap();
    fs::write(usb.join("device"), "0xa0ed\n").unwrap();

    let gpus = probe_gpus_from_sysfs(pci);
    assert_eq!(gpus.len(), 3);
    assert_eq!(gpus[0].vendor, GpuVendor::Intel);
    assert_eq!(gpus[0].active_driver.as_deref(), Some("i915"));
    assert_eq!(gpus[1].vendor, GpuVendor::Nvidia);
    assert_eq!(gpus[1].active_driver.as_deref(), Some("nouveau"));
    assert_eq!(gpus[2].vendor, GpuVendor::Amd);
    assert_eq!(gpus[2].active_driver.as_deref(), Some("amdgpu"));
}

#[test]
fn detect_secure_boot_checks_efivars_fifth_byte() {
    let tmp = tempfile::tempdir().unwrap();
    let efivars = tmp.path();
    assert!(!detect_secure_boot(efivars));

    let var_path = efivars.join("SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c");
    fs::write(&var_path, [6u8, 0, 0, 0, 0]).unwrap();
    assert!(!detect_secure_boot(efivars));

    fs::write(&var_path, [6u8, 0, 0, 0, 1]).unwrap();
    assert!(detect_secure_boot(efivars));
}

#[test]
fn advise_gpu_drivers_tailors_hints_per_distro_and_skips_active_nvidia() {
    let nouveau = vec![
        GpuInfo {
            vendor: GpuVendor::Intel,
            model: "Iris Xe".into(),
            active_driver: Some("i915".into()),
        },
        GpuInfo {
            vendor: GpuVendor::Nvidia,
            model: "RTX 4060".into(),
            active_driver: None,
        },
    ];

    let deb = advise_gpu_drivers(&nouveau, DistroFamily::DebianApt, false);
    assert_eq!(deb.len(), 1);
    assert!(deb[0].install_hint.contains("ubuntu-drivers install"));
    assert!(!deb[0].secure_boot_warning);
    assert!(deb[0].requires_admin);

    let fed = advise_gpu_drivers(&nouveau, DistroFamily::FedoraDnf, true);
    assert!(fed[0].install_hint.contains("RPM Fusion"));
    assert!(fed[0].install_hint.contains("akmod-nvidia"));
    assert!(fed[0].secure_boot_warning);

    let arch = advise_gpu_drivers(&nouveau, DistroFamily::ArchPacman, false);
    assert!(arch[0].install_hint.contains("nvidia-dkms"));
    assert!(arch[0].install_hint.contains("nvidia"));

    let active_nvidia = vec![
        GpuInfo {
            vendor: GpuVendor::Nvidia,
            model: "RTX 4060".into(),
            active_driver: Some("nvidia".into()),
        },
        GpuInfo {
            vendor: GpuVendor::Amd,
            model: "Radeon RX 7800".into(),
            active_driver: Some("amdgpu".into()),
        },
    ];
    assert!(advise_gpu_drivers(&active_nvidia, DistroFamily::ArchPacman, true).is_empty());
}

#[test]
fn smart_diff_populates_full_plan_filters_hosts_printers_snaps_libfuse2_and_keyring() {
    let mut sender =
        SystemProfile::sample_for_test(DistroFamily::DebianApt, DeKind::KdePlasma { major: 6 });
    sender.hostname = "old-laptop".into();
    sender.packages = vec!["git".into(), "fd-find".into(), "neovim".into()];
    sender.home_entries = vec![
        HomeEntry {
            rel_path: "Projects".into(),
            size_bytes: 1_000_000,
            is_dir: true,
            is_hidden: false,
            selected_by_default: true,
        },
        HomeEntry {
            rel_path: ".ssh/id_ed25519".into(),
            size_bytes: 512,
            is_dir: false,
            is_hidden: true,
            selected_by_default: true,
        },
        HomeEntry {
            rel_path: ".ssh/authorized_keys".into(),
            size_bytes: 256,
            is_dir: false,
            is_hidden: true,
            selected_by_default: true,
        },
        HomeEntry {
            rel_path: ".cache/thumbnails".into(),
            size_bytes: 500_000,
            is_dir: true,
            is_hidden: true,
            selected_by_default: true,
        },
        HomeEntry {
            rel_path: ".config/kwinoutputconfig.json".into(),
            size_bytes: 100,
            is_dir: false,
            is_hidden: true,
            selected_by_default: true,
        },
    ];
    sender.flatpaks = vec![
        FlatpakApp {
            id: "org.telegram.desktop".into(),
            scope: FlatpakScope::User,
            data_bytes: 2_000,
        },
        FlatpakApp {
            id: "com.valvesoftware.Steam".into(),
            scope: FlatpakScope::User,
            data_bytes: 10 * 1024 * 1024 * 1024,
        },
    ];
    sender.appimages = vec![AppImageInfo {
        name: "Obsidian".into(),
        path: "Applications/Obsidian.AppImage".into(),
        desktop_entry: Some(".local/share/applications/obsidian.desktop".into()),
        size_bytes: 50_000,
    }];
    sender.snaps = vec![SnapApp {
        name: "code".into(),
        classic: true,
    }];
    sender.hosts_entries = vec![
        HostEntry {
            ip: "127.0.0.1".into(),
            hostname: "localhost".into(),
        },
        HostEntry {
            ip: "127.0.1.1".into(),
            hostname: "old-laptop".into(),
        },
        HostEntry {
            ip: "10.0.0.5".into(),
            hostname: "nas.local".into(),
        },
    ];
    sender.printers = vec![
        CupsPrinter {
            name: "LocalUSB".into(),
            uri: "usb://HP/DeskJet".into(),
            paper: "A4".into(),
            is_default: false,
        },
        CupsPrinter {
            name: "OfficeNet".into(),
            uri: "ipp://10.0.0.20/ipp/print".into(),
            paper: "A4".into(),
            is_default: true,
        },
    ];

    let mut receiver = SystemProfile::sample_for_test(DistroFamily::FedoraDnf, DeKind::Gnome);
    receiver.username = "bob".into();
    receiver.packages = vec!["git".into()];
    receiver.has_libfuse2 = false;
    receiver.has_snapd = false;
    receiver.secure_boot = true;
    receiver.gpus = vec![GpuInfo {
        vendor: GpuVendor::Nvidia,
        model: "RTX 3060".into(),
        active_driver: Some("nouveau".into()),
    }];
    receiver.home_entries = vec![HomeEntry {
        rel_path: "Projects".into(),
        size_bytes: 250_000,
        is_dir: true,
        is_hidden: false,
        selected_by_default: true,
    }];

    let plan = build_migration_plan("sess-100".into(), &sender, &receiver);
    assert_eq!(plan.session_id, "sess-100");
    assert_eq!(plan.sender_username, "alice");
    assert_eq!(plan.receiver_username, "bob");

    // Excluded paths filtered out
    assert!(!plan.items.iter().any(|i| i.rel_path == ".cache/thumbnails"));
    assert!(!plan
        .items
        .iter()
        .any(|i| i.rel_path == ".ssh/authorized_keys"));
    assert!(!plan
        .items
        .iter()
        .any(|i| i.rel_path == ".config/kwinoutputconfig.json"));
    assert!(plan.items.iter().any(|i| i.rel_path == "Projects"));
    assert!(plan.items.iter().any(|i| i.rel_path == ".ssh/id_ed25519"));

    // Flatpaks split
    assert_eq!(plan.flatpaks.len(), 1);
    assert_eq!(plan.flatpaks[0].id, "org.telegram.desktop");
    assert_eq!(plan.heavy_flatpaks.len(), 1);
    assert_eq!(plan.heavy_flatpaks[0].id, "com.valvesoftware.Steam");

    // AppImages + libfuse2 recommendation for FedoraDnf (fuse-libs)
    assert_eq!(plan.appimages.len(), 1);
    assert!(plan
        .system_ops
        .install_packages
        .contains(&"fuse-libs".to_string()));
    assert!(plan
        .system_ops
        .install_packages
        .contains(&"fd-find".to_string()));
    assert!(plan
        .system_ops
        .install_packages
        .contains(&"neovim".to_string()));
    assert!(!plan
        .system_ops
        .install_packages
        .contains(&"git".to_string()));

    // Snap skipped when receiver.has_snapd == false
    assert!(plan.snaps.is_empty());
    assert!(plan.system_ops.install_snaps.is_empty());

    // Hosts filtered
    assert_eq!(
        plan.system_ops.hosts_entries,
        vec![HostEntry {
            ip: "10.0.0.5".into(),
            hostname: "nas.local".into(),
        }]
    );

    // Only network CUPS printers kept
    assert_eq!(plan.system_ops.cups_printers.len(), 1);
    assert_eq!(plan.system_ops.cups_printers[0].name, "OfficeNet");

    // Hardware recommendations & cross-keyring warning
    assert_eq!(plan.hardware_recommendations.len(), 1);
    assert!(plan.hardware_recommendations[0].secure_boot_warning);
    assert!(!plan.include_keyring);
    assert!(plan.keyring_warning.is_some());

    // Total bytes & backup estimate
    assert_eq!(plan.total_selected_bytes, 1_000_000 + 512 + 2_000 + 50_000);
    assert_eq!(plan.backup_estimate_bytes, 250_000);

    // When receiver has snapd and same keyring, snaps included and keyring_warning is None
    let mut recv_snap = receiver.clone();
    recv_snap.has_snapd = true;
    recv_snap.keyring_backend = KeyringBackend::KWallet;
    let plan_snap = build_migration_plan("sess-101".into(), &sender, &recv_snap);
    assert_eq!(plan_snap.snaps.len(), 1);
    assert_eq!(plan_snap.system_ops.install_snaps.len(), 1);
    assert!(plan_snap.keyring_warning.is_none());

    // When receiver keyring is None, cross-keyring warning is None
    let mut recv_no_keyring = receiver;
    recv_no_keyring.keyring_backend = KeyringBackend::None;
    let plan_none = build_migration_plan("sess-102".into(), &sender, &recv_no_keyring);
    assert!(plan_none.keyring_warning.is_none());
}

#[test]
fn smart_diff_de_mismatch_keeps_safe_generic_items_and_explains_reason() {
    let mut sender =
        SystemProfile::sample_for_test(DistroFamily::DebianApt, DeKind::KdePlasma { major: 6 });
    sender.home_entries = vec![
        HomeEntry {
            rel_path: ".local/share/fonts".into(),
            size_bytes: 1000,
            is_dir: true,
            is_hidden: true,
            selected_by_default: true,
        },
        HomeEntry {
            rel_path: ".local/share/icons".into(),
            size_bytes: 2000,
            is_dir: true,
            is_hidden: true,
            selected_by_default: true,
        },
        HomeEntry {
            rel_path: ".local/share/applications".into(),
            size_bytes: 500,
            is_dir: true,
            is_hidden: true,
            selected_by_default: true,
        },
    ];
    let receiver = SystemProfile::sample_for_test(DistroFamily::FedoraDnf, DeKind::Gnome);

    let plan = build_migration_plan("sess-mismatch".into(), &sender, &receiver);
    assert!(!plan.de_transfer.enabled_by_default);
    assert!(!plan.de_transfer.compatible);
    assert!(!plan.de_transfer.reason.is_empty());
    assert!(plan
        .items
        .iter()
        .any(|i| i.rel_path == ".local/share/fonts"));
    assert!(plan
        .items
        .iter()
        .any(|i| i.rel_path == ".local/share/icons"));
    assert!(plan
        .items
        .iter()
        .any(|i| i.rel_path == ".local/share/applications"));
}

#[test]
fn probe_local_system_profile_succeeds_without_root() {
    let profile = probe_local_system_profile();
    assert!(!profile.hostname.is_empty());
    assert!(!profile.username.is_empty());
    assert!(!profile.home_dir.is_empty());
    assert!(!profile.distro_id.is_empty());
    assert!(Path::new(&profile.home_dir).is_absolute());
}

#[test]
fn flatpak_overrides_and_install_commands_with_gpu_update() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let overrides = home.join(".local/share/flatpak/overrides");
    fs::create_dir_all(&overrides).unwrap();
    fs::write(overrides.join("global"), "[Context]\nfilesystems=home\n").unwrap();

    assert_eq!(
        find_flatpak_overrides(home),
        vec![".local/share/flatpak/overrides/global"]
    );

    let cmds = flatpak_install_commands(
        &[
            FlatpakApp {
                id: "org.telegram.desktop".into(),
                scope: FlatpakScope::User,
                data_bytes: 100,
            },
            FlatpakApp {
                id: "com.obsproject.Studio".into(),
                scope: FlatpakScope::System,
                data_bytes: 200,
            },
        ],
        true,
    );
    assert_eq!(cmds.len(), 3);
    assert!(cmds[0].contains(&"--user".to_string()));
    assert!(cmds[1].contains(&"--system".to_string()));
    assert_eq!(cmds[2], vec!["flatpak", "update", "-y", "--noninteractive"]);
}

#[test]
fn parse_etc_hosts_lpstat_and_detect_keyring_backend_work_cleanly() {
    let hosts_raw = "\
# comment
127.0.0.1 localhost
127.0.1.1 oldbox.local oldbox
192.168.1.50 nas.lan nas # inline comment
not-an-ip badhost
";
    let hosts = parse_etc_hosts(hosts_raw);
    assert_eq!(hosts.len(), 5);
    assert_eq!(
        hosts[3],
        HostEntry {
            ip: "192.168.1.50".into(),
            hostname: "nas.lan".into(),
        }
    );

    let lpstat_v = "\
device for OfficeJet: ipp://192.168.1.10/ipp/print
device for LocalUSB: usb://HP/LaserJet
";
    let lpstat_d = "system default destination: OfficeJet\n";
    let printers = parse_lpstat_output(lpstat_v, lpstat_d);
    assert_eq!(printers.len(), 2);
    assert!(printers[0].is_default);
    assert!(!printers[1].is_default);

    let tmp = tempfile::tempdir().unwrap();
    let proc_dir = tmp.path().join("proc");
    let home = tmp.path().join("home");
    fs::create_dir_all(proc_dir.join("42")).unwrap();
    fs::create_dir_all(home.join(".config")).unwrap();
    fs::write(proc_dir.join("42/comm"), "kwalletd6\n").unwrap();
    assert_eq!(
        detect_keyring_backend(DeKind::Generic, &home, &proc_dir),
        KeyringBackend::KWallet
    );
}

#[test]
fn smart_diff_recommends_kvantum_libfuse2_per_distro_and_avoids_appimage_double_count() {
    let mut sender =
        SystemProfile::sample_for_test(DistroFamily::DebianApt, DeKind::KdePlasma { major: 5 });
    sender.home_entries = vec![
        HomeEntry {
            rel_path: "Applications".into(),
            size_bytes: 50_000,
            is_dir: true,
            is_hidden: false,
            selected_by_default: true,
        },
        HomeEntry {
            rel_path: ".config/Kvantum".into(),
            size_bytes: 4_000,
            is_dir: true,
            is_hidden: true,
            selected_by_default: true,
        },
    ];
    sender.appimages = vec![AppImageInfo {
        name: "Obsidian".into(),
        path: "Applications/Obsidian.AppImage".into(),
        desktop_entry: None,
        size_bytes: 50_000,
    }];

    let mut arch_recv =
        SystemProfile::sample_for_test(DistroFamily::ArchPacman, DeKind::KdePlasma { major: 6 });
    arch_recv.has_libfuse2 = false;

    let arch_plan = build_migration_plan("s-kv".into(), &sender, &arch_recv);
    assert!(arch_plan.de_transfer.enabled_by_default);
    assert!(arch_plan
        .system_ops
        .install_packages
        .contains(&"kvantum".to_string()));
    assert!(arch_plan
        .system_ops
        .install_packages
        .contains(&"fuse2".to_string()));
    // Applications dir already covers Applications/Obsidian.AppImage -> no double count
    assert_eq!(arch_plan.total_selected_bytes, 54_000);

    let mut deb_recv =
        SystemProfile::sample_for_test(DistroFamily::DebianApt, DeKind::KdePlasma { major: 6 });
    deb_recv.has_libfuse2 = false;
    let deb_plan = build_migration_plan("s-deb".into(), &sender, &deb_recv);
    assert!(deb_plan
        .system_ops
        .install_packages
        .contains(&"libfuse2t64".to_string()));
    assert!(deb_plan
        .system_ops
        .install_packages
        .contains(&"qt5-style-kvantum".to_string()));
}

#[test]
fn de_inventory_and_dconf_result_roundtrip_snake_case_json() {
    let inv = DeInventory {
        de: DeKind::KdePlasma { major: 6 },
        items: vec![".config/kwinrc".into()],
        needs_kvantum_package: true,
        includes_dconf: false,
    };
    let json = serde_json::to_string(&inv).unwrap();
    assert!(json.contains("\"needs_kvantum_package\""));
    assert!(json.contains("\"includes_dconf\""));
    let decoded: DeInventory = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, inv);
}

#[test]
fn regression_kde_next_login_unit_rejects_control_chars_escapes_percent_and_preserves_local() {
    assert!(
        generate_kde_next_login_unit(Path::new("/tmp/bad\n[Service]"), Path::new("/home/a"))
            .is_err()
    );
    assert!(
        generate_kde_next_login_unit(Path::new("/tmp/ok"), Path::new("/home/a\rEvil")).is_err()
    );
    assert!(generate_kde_next_login_unit(Path::new("/tmp/ok\0x"), Path::new("/home/a")).is_err());

    let tmp = tempfile::tempdir().unwrap();
    let staging = tmp.path().join("stage 50% dir");
    let home = tmp.path().join("home 100% dir");
    fs::create_dir_all(staging.join(".config")).unwrap();
    fs::create_dir_all(staging.join(".local/share/color-schemes")).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(staging.join(".config/kdeglobals"), b"k=1").unwrap();
    fs::write(
        staging.join(".local/share/color-schemes/Nordic.colors"),
        b"c=2",
    )
    .unwrap();
    fs::write(staging.join("kwinrc"), b"w=3").unwrap();

    let unit = generate_kde_next_login_unit(&staging, &home).unwrap();
    // ConditionPathExists must be unquoted and escape '%' as '%%'.
    let expected_cond = format!(
        "ConditionPathExists={}",
        staging.display().to_string().replace('%', "%%")
    );
    assert!(unit.lines().any(|l| l == expected_cond), "unit:\n{unit}");
    assert!(unit.contains("100%%"));
    assert!(unit.contains("kbuildsycoca6 --noincremental"));

    // Extract the `/bin/sh -c '<script>'` body from ExecStart and execute it against real dirs
    // with $1 = staging and $2 = home to verify `.local` goes to `$HOME/.local` (not `.config`).
    let exec_line = unit
        .lines()
        .find(|l| l.starts_with("ExecStart=/bin/sh -c '"))
        .expect("ExecStart line");
    let after_prefix = exec_line.strip_prefix("ExecStart=/bin/sh -c '").unwrap();
    let script_end = after_prefix.find("' ").unwrap();
    let script = &after_prefix[..script_end];

    let status = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .arg("linmove-apply")
        .arg(&staging)
        .arg(&home)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(fs::read(home.join(".config/kdeglobals")).unwrap(), b"k=1");
    assert_eq!(fs::read(home.join(".config/kwinrc")).unwrap(), b"w=3");
    assert_eq!(
        fs::read(home.join(".local/share/color-schemes/Nordic.colors")).unwrap(),
        b"c=2"
    );
    assert!(!home.join(".config/.local").exists());
    assert!(!home.join(".config/share").exists());
}

#[test]
fn regression_merge_de_items_wires_collect_de_items_and_kde_sets_apply_on_next_login() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    for rel in [
        ".config/kdeglobals",
        ".config/kwinrc",
        ".config/Kvantum/kvantum.kvconfig",
        ".local/share/color-schemes/Breeze.colors",
        ".config/kwinoutputconfig.json",
    ] {
        let p = home.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"data").unwrap();
    }

    let mut entries = Vec::new();
    merge_de_items_into_home_entries(&mut entries, DeKind::KdePlasma { major: 6 }, &home);
    assert!(entries.iter().any(|e| e.rel_path == ".config/kdeglobals"));
    assert!(entries.iter().any(|e| e.rel_path == ".config/Kvantum"));
    assert!(entries
        .iter()
        .any(|e| e.rel_path == ".local/share/color-schemes"));
    assert!(!entries
        .iter()
        .any(|e| e.rel_path.contains("kwinoutputconfig")));

    let mut sender =
        SystemProfile::sample_for_test(DistroFamily::DebianApt, DeKind::KdePlasma { major: 6 });
    sender.home_entries = entries;
    let kde_recv =
        SystemProfile::sample_for_test(DistroFamily::FedoraDnf, DeKind::KdePlasma { major: 6 });
    let gnome_recv = SystemProfile::sample_for_test(DistroFamily::FedoraDnf, DeKind::Gnome);

    let kde_plan = build_migration_plan("s-kde".into(), &sender, &kde_recv);
    assert!(kde_plan.de_transfer.compatible);
    assert!(kde_plan.de_transfer.apply_on_next_login);
    assert!(kde_plan
        .de_transfer
        .items
        .iter()
        .any(|i| i == ".config/Kvantum"));
    assert!(kde_plan
        .system_ops
        .install_packages
        .contains(&"kvantum".to_string()));

    let mut gnome_sender = SystemProfile::sample_for_test(DistroFamily::DebianApt, DeKind::Gnome);
    gnome_sender.home_entries = vec![];
    let gnome_plan = build_migration_plan("s-gnome".into(), &gnome_sender, &gnome_recv);
    assert!(gnome_plan.de_transfer.compatible);
    assert!(!gnome_plan.de_transfer.apply_on_next_login);
}

#[test]
fn regression_find_flatpak_overrides_rejects_escaping_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(home.join(".local/share/flatpak")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret"), b"secret").unwrap();

    // Case A: overrides directory itself is an escaping symlink
    symlink(&outside, home.join(".local/share/flatpak/overrides")).unwrap();
    assert!(find_flatpak_overrides(&home).is_empty());

    // Case B: overrides directory is real, containing one valid file and one escaping symlink
    fs::remove_file(home.join(".local/share/flatpak/overrides")).unwrap();
    let overrides = home.join(".local/share/flatpak/overrides");
    fs::create_dir_all(&overrides).unwrap();
    fs::write(overrides.join("global"), b"[Context]\n").unwrap();
    symlink(outside.join("secret"), overrides.join("evil.override")).unwrap();

    assert_eq!(
        find_flatpak_overrides(&home),
        vec![".local/share/flatpak/overrides/global"]
    );
}

#[test]
fn regression_parse_snap_list_ignores_no_snaps_message_and_non_numeric_rev() {
    let empty_msg = "No snaps are installed yet.\n";
    assert!(parse_snap_list(empty_msg).is_empty());

    let mixed = "\
No snaps are installed yet.
warning: some non tabular notice with six words here
Name               Version          Rev    Tracking       Publisher   Notes
firefox            131.0.3-1        5134   latest/stable  mozilla✓    -
";
    assert_eq!(
        parse_snap_list(mixed),
        vec![SnapApp {
            name: "firefox".into(),
            classic: false,
        }]
    );
}

#[test]
fn hardware_advisor_sets_allowlisted_action_token_and_passes_system_ops_validation() {
    let gpus = vec![GpuInfo {
        vendor: GpuVendor::Nvidia,
        model: "RTX 4070".into(),
        active_driver: Some("nouveau".into()),
    }];

    for (distro, expected_token) in [
        (DistroFamily::DebianApt, Some("ubuntu-drivers")),
        (DistroFamily::FedoraDnf, Some("fedora-nvidia-akmod")),
        (DistroFamily::ArchPacman, Some("arch-nvidia-dkms")),
        (DistroFamily::Generic, None),
    ] {
        let recs = advise_gpu_drivers(&gpus, distro, true);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].action_token.as_deref(), expected_token);
        assert!(!recs[0].install_hint.is_empty());

        if let Some(token) = recs[0].action_token.clone() {
            let mut ops = SystemOpsPlan::empty("sess-gpu-token".into());
            ops.distro_family = distro;
            ops.target_username = "alice".into();
            ops.install_gpu_driver = Some(token);
            linmove_core::privileged::validate_system_ops_plan(&ops).unwrap();
        }
    }
}

#[test]
fn expand_transfer_items_handles_de_toggle_flatpaks_overrides_and_appimages() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();

    // Create directory tree on sender
    fs::create_dir_all(home.join("Documents")).unwrap();
    fs::write(home.join("Documents/notes.txt"), b"hello").unwrap();
    fs::create_dir_all(home.join(".config/gtk-3.0")).unwrap();
    fs::write(home.join(".config/kdeglobals"), b"[General]\n").unwrap();
    fs::write(home.join(".config/kwinrc"), b"[Windows]\n").unwrap();
    fs::create_dir_all(home.join(".local/share/fonts")).unwrap();
    fs::write(home.join(".local/share/fonts/test.ttf"), b"font").unwrap();

    // Flatpak user data & overrides
    fs::create_dir_all(home.join(".var/app/org.mozilla.firefox/config")).unwrap();
    fs::write(
        home.join(".var/app/org.mozilla.firefox/config/prefs.js"),
        b"pref",
    )
    .unwrap();
    fs::create_dir_all(home.join(".var/app/com.valvesoftware.Steam/data")).unwrap();
    fs::write(
        home.join(".var/app/com.valvesoftware.Steam/data/big.bin"),
        b"big",
    )
    .unwrap();
    fs::create_dir_all(home.join(".local/share/flatpak/overrides")).unwrap();
    fs::write(
        home.join(".local/share/flatpak/overrides/global"),
        b"[Context]\n",
    )
    .unwrap();

    // AppImages under Applications (one selected, one deselected) + external AppImage + desktop entry
    fs::create_dir_all(home.join("Applications")).unwrap();
    fs::write(home.join("Applications/Keep.AppImage"), b"keep-bin").unwrap();
    fs::write(home.join("Applications/Drop.AppImage"), b"drop-bin").unwrap();
    fs::write(home.join("Applications/readme.txt"), b"keep-txt").unwrap();
    fs::create_dir_all(home.join("opt")).unwrap();
    fs::write(home.join("opt/Standalone.AppImage"), b"standalone").unwrap();
    fs::create_dir_all(home.join(".local/share/applications")).unwrap();
    fs::write(
        home.join(".local/share/applications/keep.desktop"),
        b"[Desktop Entry]\n",
    )
    .unwrap();

    let mut plan = MigrationPlan::empty("sess-expand".into());
    plan.items = vec![
        TransferItem {
            rel_path: "Documents".into(),
            size_bytes: 5,
            is_dir: true,
            category: "files".into(),
        },
        TransferItem {
            rel_path: "Applications".into(),
            size_bytes: 16,
            is_dir: true,
            category: "files".into(),
        },
        TransferItem {
            rel_path: ".config/kdeglobals".into(),
            size_bytes: 10,
            is_dir: false,
            category: "configs".into(),
        },
        TransferItem {
            rel_path: ".config/kwinrc".into(),
            size_bytes: 10,
            is_dir: false,
            category: "configs".into(),
        },
        TransferItem {
            rel_path: ".local/share/fonts".into(),
            size_bytes: 4,
            is_dir: true,
            category: "configs".into(),
        },
    ];
    plan.de_transfer = DeTransferPlan {
        enabled_by_default: false,
        compatible: true,
        reason: "disabled by user".into(),
        items: vec![],
        apply_on_next_login: false,
    };
    plan.flatpaks = vec![FlatpakApp {
        id: "org.mozilla.firefox".into(),
        scope: FlatpakScope::User,
        data_bytes: 4,
    }];
    plan.heavy_flatpaks = vec![FlatpakApp {
        id: "com.valvesoftware.Steam".into(),
        scope: FlatpakScope::User,
        data_bytes: 10_000_000_000,
    }];
    plan.appimages = vec![
        AppImageInfo {
            name: "Keep".into(),
            path: "Applications/Keep.AppImage".into(),
            desktop_entry: Some(".local/share/applications/keep.desktop".into()),
            size_bytes: 8,
        },
        AppImageInfo {
            name: "Standalone".into(),
            path: home
                .join("opt/Standalone.AppImage")
                .to_string_lossy()
                .into_owned(),
            desktop_entry: None,
            size_bytes: 10,
        },
    ];

    let expanded = expand_transfer_items(&plan, home);
    let rels: Vec<&str> = expanded.iter().map(|i| i.rel_path.as_str()).collect();

    // DE-only items dropped when !enabled_by_default; generic fonts & Documents preserved
    assert!(!rels.contains(&".config/kdeglobals"));
    assert!(!rels.contains(&".config/kwinrc"));
    assert!(rels.contains(&"Documents"));
    assert!(rels.contains(&".local/share/fonts"));

    // Selected Flatpak data + overrides added; unselected heavy_flatpaks NOT added
    assert!(rels.contains(&".var/app/org.mozilla.firefox"));
    assert!(!rels.contains(&".var/app/com.valvesoftware.Steam"));
    assert!(rels.contains(&".local/share/flatpak/overrides"));

    // Selected AppImages + desktop entry included; deselected Drop.AppImage excluded
    assert!(rels.contains(&"Applications/Keep.AppImage"));
    assert!(rels.contains(&"Applications/readme.txt"));
    assert!(!rels.contains(&"Applications/Drop.AppImage"));
    assert!(!rels.contains(&"Applications"));
    assert!(rels.contains(&"opt/Standalone.AppImage"));
    assert!(rels.contains(&".local/share/applications/keep.desktop"));
}

#[test]
fn flatpak_rejects_flag_injection_and_inserts_double_dash_separator() {
    let tmp = tempfile::tempdir().unwrap();
    let stdout = "\
Name\tApplication ID\tBranch
Bad1\t--installation=foo\tstable
Bad2\t-v.bar\tstable
Good\torg.mozilla.firefox\tstable
";
    let parsed = parse_flatpak_list(stdout, FlatpakScope::User, tmp.path());
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].id, "org.mozilla.firefox");

    let cmds = flatpak_install_commands(
        &[
            FlatpakApp {
                id: "--installation=foo".into(),
                scope: FlatpakScope::User,
                data_bytes: 0,
            },
            FlatpakApp {
                id: "-v.bar".into(),
                scope: FlatpakScope::User,
                data_bytes: 0,
            },
            FlatpakApp {
                id: "org.mozilla.firefox".into(),
                scope: FlatpakScope::User,
                data_bytes: 100,
            },
        ],
        false,
    );
    assert_eq!(cmds.len(), 1);
    let dash_pos = cmds[0].iter().position(|a| a == "--").unwrap();
    let id_pos = cmds[0]
        .iter()
        .position(|a| a == "org.mozilla.firefox")
        .unwrap();
    assert!(dash_pos < id_pos);
}

#[test]
fn build_peer_comparison_reports_present_missing_mapped_unmapped_and_groups() {
    let mut sender =
        SystemProfile::sample_for_test(DistroFamily::DebianApt, DeKind::KdePlasma { major: 6 });
    sender.hostname = "old-thinkpad".into();
    sender.username = "alice".into();
    sender.has_flatpak = true;
    sender.has_snapd = true;
    sender.user_groups = vec![
        "alice".into(),
        "dialout".into(),
        "gamemode".into(),
        "sudo".into(),
    ];
    sender.home_entries = vec![
        HomeEntry {
            rel_path: "Documents".into(),
            size_bytes: 2_000,
            is_dir: true,
            is_hidden: false,
            selected_by_default: true,
        },
        HomeEntry {
            rel_path: "Projects".into(),
            size_bytes: 5_000,
            is_dir: true,
            is_hidden: false,
            selected_by_default: true,
        },
    ];
    sender.flatpaks = vec![
        FlatpakApp {
            id: "org.telegram.desktop".into(),
            scope: FlatpakScope::User,
            data_bytes: 100,
        },
        FlatpakApp {
            id: "org.gimp.GIMP".into(),
            scope: FlatpakScope::User,
            data_bytes: 200,
        },
    ];
    sender.appimages = vec![
        AppImageInfo {
            name: "Obsidian".into(),
            path: "Applications/Obsidian.AppImage".into(),
            desktop_entry: None,
            size_bytes: 100,
        },
        AppImageInfo {
            name: "Krita".into(),
            path: "Applications/Krita.AppImage".into(),
            desktop_entry: None,
            size_bytes: 150,
        },
    ];
    sender.snaps = vec![
        SnapApp {
            name: "code".into(),
            classic: true,
        },
        SnapApp {
            name: "spotify".into(),
            classic: false,
        },
    ];
    sender.packages = vec![
        "build-essential".into(),
        "ripgrep".into(),
        "custom-unknown-app".into(),
    ];
    sender.hosts_entries = vec![
        HostEntry {
            ip: "10.0.0.5".into(),
            hostname: "nas.local".into(),
        },
        HostEntry {
            ip: "10.0.0.6".into(),
            hostname: "dev.local".into(),
        },
    ];
    sender.printers = vec![
        CupsPrinter {
            name: "Office".into(),
            uri: "ipp://10.0.0.20/ipp/print".into(),
            paper: "A4".into(),
            is_default: true,
        },
        CupsPrinter {
            name: "HomeLaser".into(),
            uri: "socket://10.0.0.21:9100".into(),
            paper: "A4".into(),
            is_default: false,
        },
    ];

    let mut receiver = SystemProfile::sample_for_test(DistroFamily::ArchPacman, DeKind::Gnome);
    receiver.hostname = "new-framework".into();
    receiver.username = "bob".into();
    receiver.free_bytes = 250 * 1024 * 1024 * 1024;
    receiver.has_flatpak = false;
    receiver.has_libfuse2 = false;
    receiver.has_snapd = false;
    receiver.user_groups = vec!["bob".into(), "gamemode".into()];
    receiver.home_entries = vec![HomeEntry {
        rel_path: "Documents".into(),
        size_bytes: 900,
        is_dir: true,
        is_hidden: false,
        selected_by_default: true,
    }];
    receiver.flatpaks = vec![FlatpakApp {
        id: "org.telegram.desktop".into(),
        scope: FlatpakScope::User,
        data_bytes: 50,
    }];
    receiver.appimages = vec![AppImageInfo {
        name: "Obsidian".into(),
        path: "Apps/obsidian.appimage".into(),
        desktop_entry: None,
        size_bytes: 100,
    }];
    receiver.packages = vec!["ripgrep".into()];
    receiver.hosts_entries = vec![HostEntry {
        ip: "10.0.0.5".into(),
        hostname: "nas.local".into(),
    }];
    receiver.printers = vec![CupsPrinter {
        name: "Office".into(),
        uri: "ipp://10.0.0.20/ipp/print".into(),
        paper: "A4".into(),
        is_default: false,
    }];

    let plan = build_migration_plan("sess-cmp".into(), &sender, &receiver);
    assert_eq!(plan.system_ops.add_groups, vec!["dialout"]);

    let cmp = plan.comparison.expect("comparison populated");
    assert_eq!(cmp.sender.hostname, "old-thinkpad");
    assert_eq!(cmp.receiver.hostname, "new-framework");
    assert_eq!(cmp.receiver.free_bytes, 250 * 1024 * 1024 * 1024);
    assert!(!cmp.receiver.has_flatpak);
    assert!(!cmp.receiver.has_libfuse2);
    assert!(!cmp.receiver.has_snapd);

    let docs = cmp
        .item_statuses
        .iter()
        .find(|s| s.rel_path == "Documents")
        .unwrap();
    assert!(docs.exists_on_receiver);
    assert_eq!(docs.receiver_size_bytes, 900);
    let projects = cmp
        .item_statuses
        .iter()
        .find(|s| s.rel_path == "Projects")
        .unwrap();
    assert!(!projects.exists_on_receiver);

    assert_eq!(cmp.already_installed_flatpaks, vec!["org.telegram.desktop"]);
    assert_eq!(cmp.missing_flatpaks, vec!["org.gimp.GIMP"]);
    assert_eq!(
        cmp.already_installed_appimages,
        vec!["Applications/Obsidian.AppImage"]
    );
    assert_eq!(cmp.missing_appimages, vec!["Applications/Krita.AppImage"]);
    assert_eq!(cmp.skipped_snaps_no_snapd, 2);
    assert_eq!(cmp.already_installed_packages, vec!["ripgrep"]);
    assert!(cmp
        .mapped_packages
        .iter()
        .any(|m| m.source == "build-essential" && m.target == "base-devel"));
    assert_eq!(cmp.unmapped_packages, vec!["custom-unknown-app"]);
    assert_eq!(cmp.missing_groups, vec!["dialout"]);
    assert_eq!(cmp.already_in_groups, vec!["gamemode"]);
    assert_eq!(cmp.already_present_hosts.len(), 1);
    assert_eq!(cmp.already_present_hosts[0].hostname, "nas.local");
    assert_eq!(cmp.already_present_printers, vec!["Office"]);
}
