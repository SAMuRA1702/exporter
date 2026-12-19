use linmove_core::model::*;
use linmove_core::privileged::*;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn valid_baseline_plan(session_id: &str) -> SystemOpsPlan {
    SystemOpsPlan {
        session_id: session_id.to_string(),
        distro_family: DistroFamily::DebianApt,
        target_username: "bob".to_string(),
        install_packages: vec!["ripgrep".to_string(), "git".to_string()],
        install_snaps: vec![SnapApp {
            name: "code".to_string(),
            classic: true,
        }],
        hosts_entries: vec![HostEntry {
            ip: "192.168.1.50".to_string(),
            hostname: "nas.local".to_string(),
        }],
        cups_printers: vec![CupsPrinter {
            name: "office_hp".to_string(),
            uri: "ipp://192.168.1.60:631/ipp/print".to_string(),
            paper: "A4".to_string(),
            is_default: true,
        }],
        add_groups: vec!["dialout".to_string(), "gamemode".to_string()],
        enable_ntsync: true,
        set_vm_max_map_count: true,
        wifi_powersave_disable: true,
        dns_servers: vec!["1.1.1.1".to_string(), "2606:4700:4700::1111".to_string()],
        install_gpu_driver: Some("ubuntu-drivers".to_string()),
    }
}

#[test]
fn review_focus_rejects_shell_injection_bad_hosts_and_non_network_cups_uri() {
    let mut bad_pkg = SystemOpsPlan::empty("s1".into());
    bad_pkg.install_packages.push("vim; rm -rf /".into());
    assert!(validate_system_ops_plan(&bad_pkg).is_err());

    let mut bad_host = SystemOpsPlan::empty("s1".into());
    bad_host.hosts_entries.push(HostEntry {
        ip: "192.168.1.10".into(),
        hostname: "box\n127.0.0.1 evil".into(),
    });
    assert!(validate_system_ops_plan(&bad_host).is_err());

    let mut bad_printer = SystemOpsPlan::empty("s1".into());
    bad_printer.cups_printers.push(CupsPrinter {
        name: "hp".into(),
        uri: "file:///etc/shadow".into(),
        paper: "A4".into(),
        is_default: false,
    });
    assert!(validate_system_ops_plan(&bad_printer).is_err());

    let mut bad_group = SystemOpsPlan::empty("s1".into());
    bad_group.add_groups.push("wheel".into()); // not in allowlist (dialout, gamemode)
    assert!(validate_system_ops_plan(&bad_group).is_err());
}

#[test]
fn elevation_mode_falls_back_to_script_for_appimage_or_missing_polkit_agent() {
    assert_eq!(
        detect_elevation_mode(false, true),
        ElevationMode::PkexecHelper
    );
    assert_eq!(
        detect_elevation_mode(true, true),
        ElevationMode::GeneratedScript
    );
    assert_eq!(
        detect_elevation_mode(false, false),
        ElevationMode::GeneratedScript
    );
    assert_eq!(
        detect_elevation_mode(true, false),
        ElevationMode::GeneratedScript
    );
}

#[test]
fn validates_session_id_and_target_username_strictly() {
    let base = valid_baseline_plan("sess-2026_01");
    assert!(validate_system_ops_plan(&base).is_ok());

    for bad_sid in [
        "",
        "../etc",
        "a/b",
        "a..b",
        "-sess",
        "_sess",
        "sess 1",
        "sess\n1",
        &"a".repeat(65),
    ] {
        let mut p = valid_baseline_plan("ok");
        p.session_id = bad_sid.to_string();
        assert!(
            validate_system_ops_plan(&p).is_err(),
            "session_id `{bad_sid}` must fail"
        );
    }

    for bad_user in [
        "",
        "root",
        "Alice",
        "-bob",
        "bob;id",
        "bob\nid",
        "bob space",
        &"u".repeat(33),
    ] {
        let mut p = valid_baseline_plan("s1");
        p.target_username = bad_user.to_string();
        assert!(
            validate_system_ops_plan(&p).is_err(),
            "target_username `{bad_user}` must fail"
        );
    }

    let mut underscore_user = valid_baseline_plan("s1");
    underscore_user.target_username = "_svc-user_1".to_string();
    assert!(validate_system_ops_plan(&underscore_user).is_ok());
}

#[test]
fn validates_packages_snaps_groups_dns_and_gpu_driver_against_allowlists() {
    // Package edge cases
    for bad_pkg in [
        "",
        "-y",
        "--option",
        "vim; rm -rf /",
        "vim$(id)",
        "vim`id`",
        "vim|cat",
        "vim name",
        "foo:bar",
        "@evil-group",
        &"p".repeat(129),
    ] {
        let mut p = valid_baseline_plan("s1");
        p.install_packages = vec![bad_pkg.to_string()];
        assert!(
            validate_system_ops_plan(&p).is_err(),
            "package `{bad_pkg}` must fail"
        );
    }

    // Valid Debian packages including :i386 multi-arch
    let mut apt_p = valid_baseline_plan("s1");
    apt_p.distro_family = DistroFamily::DebianApt;
    apt_p.install_packages = vec!["libstdc++6".into(), "wine:i386".into(), "p7zip-full".into()];
    assert!(validate_system_ops_plan(&apt_p).is_ok());

    // `@development-tools` only allowed on FedoraDnf, rejected on DebianApt
    apt_p.install_packages = vec!["@development-tools".into()];
    assert!(validate_system_ops_plan(&apt_p).is_err());

    let mut dnf_p = valid_baseline_plan("s1");
    dnf_p.distro_family = DistroFamily::FedoraDnf;
    dnf_p.install_gpu_driver = Some("fedora-nvidia-akmod".into());
    dnf_p.install_packages = vec!["@development-tools".into(), "ImageMagick".into()];
    assert!(validate_system_ops_plan(&dnf_p).is_ok());

    dnf_p.install_packages = vec!["wine:i386".into()];
    assert!(validate_system_ops_plan(&dnf_p).is_err());

    // Snaps
    for bad_snap in [
        "",
        "-classic",
        "Code",
        "snap;id",
        "bad_name",
        &"s".repeat(65),
    ] {
        let mut p = valid_baseline_plan("s1");
        p.install_snaps = vec![SnapApp {
            name: bad_snap.to_string(),
            classic: false,
        }];
        assert!(
            validate_system_ops_plan(&p).is_err(),
            "snap `{bad_snap}` must fail"
        );
    }

    // Groups strictly dialout | gamemode
    for bad_group in ["wheel", "sudo", "docker", "adm", "root", "lpadmin", ""] {
        let mut p = valid_baseline_plan("s1");
        p.add_groups = vec![bad_group.to_string()];
        assert!(
            validate_system_ops_plan(&p).is_err(),
            "group `{bad_group}` must fail"
        );
    }

    // DNS servers must parse as IpAddr
    for bad_dns in [
        "",
        "not-an-ip",
        "1.1.1.1;id",
        " 1.1.1.1",
        "1.1.1.1\n8.8.8.8",
    ] {
        let mut p = valid_baseline_plan("s1");
        p.dns_servers = vec![bad_dns.to_string()];
        assert!(
            validate_system_ops_plan(&p).is_err(),
            "dns `{bad_dns}` must fail"
        );
    }

    // GPU driver allowlist + distro family compatibility
    let mut gpu_bad = valid_baseline_plan("s1");
    gpu_bad.install_gpu_driver = Some("sudo rm -rf /".into());
    assert!(validate_system_ops_plan(&gpu_bad).is_err());

    gpu_bad.install_gpu_driver = Some("fedora-nvidia-akmod".into()); // mismatch with DebianApt
    assert!(validate_system_ops_plan(&gpu_bad).is_err());

    let mut arch_gpu = valid_baseline_plan("s1");
    arch_gpu.distro_family = DistroFamily::ArchPacman;
    arch_gpu.install_gpu_driver = Some("arch-nvidia-dkms".into());
    assert!(validate_system_ops_plan(&arch_gpu).is_ok());

    arch_gpu.install_gpu_driver = Some("arch-nvidia".into());
    assert!(validate_system_ops_plan(&arch_gpu).is_ok());
}

#[test]
fn validates_hosts_and_cups_printers_against_injection() {
    for (ip, host) in [
        ("999.1.1.1", "nas.local"),
        ("192.168.1.10 # c", "nas.local"),
        (" 192.168.1.10", "nas.local"),
        ("192.168.1.10", "box\n127.0.0.1 evil"),
        ("192.168.1.10", "my box"),
        ("192.168.1.10", "box#evil"),
        ("192.168.1.10", "-bad.local"),
        ("192.168.1.10", "bad-.local"),
        ("192.168.1.10", "bad_host"),
        ("192.168.1.10", ""),
    ] {
        let mut p = valid_baseline_plan("s1");
        p.hosts_entries = vec![HostEntry {
            ip: ip.to_string(),
            hostname: host.to_string(),
        }];
        assert!(
            validate_system_ops_plan(&p).is_err(),
            "host ({ip}, {host}) must fail"
        );
    }

    for (name, uri, paper) in [
        ("-hp", "ipp://10.0.0.5/ipp/print", "A4"),
        ("hp;id", "ipp://10.0.0.5/ipp/print", "A4"),
        ("hp/1", "ipp://10.0.0.5/ipp/print", "A4"),
        ("hp", "file:///etc/shadow", "A4"),
        ("hp", "usb://HP/DeskJet", "A4"),
        ("hp", "ipp://", "A4"),
        ("hp", "ipp://10.0.0.5;rm -rf /", "A4"),
        ("hp", "ipp://10.0.0.5/ipp/print\n", "A4"),
        ("hp", "ipp://10.0.0.5/ipp/print", "-A4"),
        ("hp", "ipp://10.0.0.5/ipp/print", "A4;id"),
    ] {
        let mut p = valid_baseline_plan("s1");
        p.cups_printers = vec![CupsPrinter {
            name: name.to_string(),
            uri: uri.to_string(),
            paper: paper.to_string(),
            is_default: false,
        }];
        assert!(
            validate_system_ops_plan(&p).is_err(),
            "printer ({name}, {uri}, {paper}) must fail"
        );
    }

    let mut ok_printers = valid_baseline_plan("s1");
    ok_printers.cups_printers = vec![
        CupsPrinter {
            name: "sock_p".into(),
            uri: "socket://192.168.1.50:9100".into(),
            paper: "na_letter_8.5x11in".into(),
            is_default: false,
        },
        CupsPrinter {
            name: "ipps_p".into(),
            uri: "ipps://[::1]/printers/office".into(),
            paper: "A4".into(),
            is_default: true,
        },
        CupsPrinter {
            name: "lpd_p".into(),
            uri: "lpd://10.0.0.9/PASSTHRU".into(),
            paper: "Legal".into(),
            is_default: false,
        },
    ];
    assert!(validate_system_ops_plan(&ok_printers).is_ok());
}

#[test]
fn render_apply_script_validates_renders_auditable_bash_and_passes_bash_syntax_check() {
    let mut bad = valid_baseline_plan("s1");
    bad.add_groups.push("wheel".into());
    assert!(render_apply_script(&bad, "s1").is_err());

    let plan = valid_baseline_plan("sess-42");
    assert!(render_apply_script(&plan, "../escape").is_err());

    let script = render_apply_script(&plan, "sess-42").expect("valid plan renders");
    assert!(script.starts_with("#!/usr/bin/env bash\n"));
    assert!(script.contains("set -euo pipefail"));
    assert!(script.contains("# Added by LinMove (sess-42)"));
    assert!(script.contains("/var/lib/linmove/transactions/sess-42.json"));
    assert!(script.contains("/var/backups/linmove/sess-42"));
    assert!(script.contains("vm.max_map_count = 1048576"));
    assert!(script.contains("ntsync"));
    assert!(script.contains("wifi.powersave = 2"));
    assert!(script.contains("1.1.1.1,2606:4700:4700::1111"));
    assert!(script.contains("ubuntu-drivers"));
    assert!(script.contains("GPU_DRIVER_TOKEN='ubuntu-drivers'"));
    assert!(script.contains("GPU_INITRAMFS_TOKEN='update_initramfs'"));
    assert!(!script.to_ascii_lowercase().contains("password"));

    let tmp = tempfile::tempdir().unwrap();
    let script_path = write_apply_script(tmp.path(), &plan, "sess-42").unwrap();
    let check_out = Command::new("bash")
        .arg("-n")
        .arg(&script_path)
        .output()
        .expect("bash -n syntax check");
    assert!(
        check_out.status.success(),
        "bash -n failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );

    // Also verify FedoraDnf, ArchPacman, and Generic scripts pass `bash -n`.
    for (distro, pkgs, gpu) in [
        (
            DistroFamily::FedoraDnf,
            vec!["@development-tools".into(), "ripgrep".into()],
            Some("fedora-nvidia-akmod".into()),
        ),
        (
            DistroFamily::ArchPacman,
            vec!["base-devel".into(), "fd".into()],
            Some("arch-nvidia-dkms".into()),
        ),
        (DistroFamily::Generic, vec![], None),
    ] {
        let mut p = valid_baseline_plan("sess-distro");
        p.distro_family = distro;
        p.install_packages = pkgs;
        p.install_gpu_driver = gpu;
        let rendered = render_apply_script(&p, "sess-distro").unwrap();
        let distro_dir = tmp.path().join(format!("{distro:?}"));
        std::fs::create_dir_all(&distro_dir).unwrap();
        let sp = write_apply_script(&distro_dir, &p, "sess-distro").unwrap();
        let out = Command::new("bash").arg("-n").arg(&sp).output().unwrap();
        assert!(
            out.status.success(),
            "bash -n failed for {distro:?}: {}\n{}",
            String::from_utf8_lossy(&out.stderr),
            rendered
        );
    }
}

#[test]
fn write_apply_script_sets_0700_and_refuses_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let plan = valid_baseline_plan("sess-700");
    let path = write_apply_script(&home, &plan, "sess-700").unwrap();
    assert_eq!(path.file_name().unwrap(), "linmove-system-apply.sh");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o700
    );

    // Replace target with symlink -> must refuse to overwrite!
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(outside.join("pwned.sh"), &path).unwrap();
    let err = write_apply_script(&home, &plan, "sess-700").unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(!outside.join("pwned.sh").exists());
}

#[test]
fn system_transaction_journal_roundtrips_json() {
    let journal = SystemTransactionJournal {
        session_id: "sess-j1".into(),
        created_at_secs: 1_700_000_000,
        distro_family: DistroFamily::FedoraDnf,
        file_records: vec![SystemFileRecord {
            target_path: "/etc/hosts".into(),
            backup_path: Some("/var/backups/linmove/sess-j1/etc/hosts".into()),
            created_new: false,
            original_mode: Some(0o644),
        }],
        installed_packages: vec!["ripgrep".into()],
        installed_snaps: vec![],
        added_repos_and_keyrings: vec![],
        added_repo_packages: vec![
            "rpmfusion-free-release".into(),
            "rpmfusion-nonfree-release".into(),
        ],
        created_printers: vec!["office_hp".into()],
        previous_default_printer: Some("old_printer".into()),
        added_groups: vec![AddedGroupRecord {
            username: "bob".into(),
            group: "dialout".into(),
        }],
        gpu_driver: Some(GpuRollbackRecord {
            driver_action: "fedora-nvidia-akmod".into(),
            installed_packages: vec!["akmod-nvidia".into(), "xorg-x11-drv-nvidia-cuda".into()],
            modprobe_backups: vec![SystemFileRecord {
                target_path: "/etc/modprobe.d/blacklist-nouveau.conf".into(),
                backup_path: None,
                created_new: true,
                original_mode: None,
            }],
            initramfs_tool: Some(InitramfsTool::Dracut),
        }),
        rolled_back: false,
    };

    let json = serde_json::to_string_pretty(&journal).unwrap();
    let decoded: SystemTransactionJournal = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, journal);
}

#[test]
fn regression_cups_uri_rejects_userinfo_at_bad_percent_encoding_and_invalid_authority() {
    for bad_uri in [
        "ipp://user:pass@192.168.1.10/ipp/print",
        "ipp://user@printer.local/ipp/print",
        "ipp:///printers/hp",
        "ipp://bad host/ipp/print",
        "ipp://bad_host/ipp/print",
        "ipp://192.168.1.10:0/ipp/print",
        "ipp://192.168.1.10:70000/ipp/print",
        "ipp://[::1:631/ipp/print",
        "ipp://192.168.1.10/printers/HP%ZZ",
        "ipp://192.168.1.10/printers/HP%2",
        "ipp://192.168.1.10/printers/HP%0a",
        "ipp://192.168.1.10/printers/HP%0D",
        "ipp://192.168.1.10/printers/HP%00",
    ] {
        let mut p = valid_baseline_plan("s1");
        p.cups_printers = vec![CupsPrinter {
            name: "hp".into(),
            uri: bad_uri.into(),
            paper: "A4".into(),
            is_default: false,
        }];
        assert!(
            validate_system_ops_plan(&p).is_err(),
            "CUPS URI `{bad_uri}` must be rejected"
        );
    }

    let mut ok = valid_baseline_plan("s1");
    ok.cups_printers = vec![CupsPrinter {
        name: "hp_v6".into(),
        uri: "ipps://[fe80::1]:631/printers/HP%20LaserJet".into(),
        paper: "A4".into(),
        is_default: false,
    }];
    assert!(validate_system_ops_plan(&ok).is_ok());
}

#[test]
fn regression_render_apply_script_hardens_env_checks_symlinks_duplicate_session_and_dpkg_status() {
    let deb_plan = valid_baseline_plan("sess-harden");
    let deb_script = render_apply_script(&deb_plan, "sess-harden").unwrap();
    assert!(deb_script.contains("export PATH=/usr/sbin:/usr/bin:/sbin:/bin"));
    assert!(deb_script.contains("export LC_ALL=C LANG=C"));
    assert!(deb_script.contains("umask 022"));
    assert!(deb_script.contains("ensure_no_symlink_dir /var/lib/linmove 0700"));
    assert!(deb_script.contains("ensure_no_symlink_dir \"$JOURNAL_DIR\" 0700"));
    assert!(deb_script.contains("ensure_no_symlink_dir /var/backups/linmove 0700"));
    assert!(deb_script.contains("ensure_no_symlink_dir \"$BACKUP_DIR\" 0700"));
    assert!(deb_script.contains("chmod 0600 \"$tmp_journal\""));
    assert!(deb_script.contains("(umask 077;"));
    assert!(deb_script.contains("grep -Fxq -- \"$pkg\" <<< \"$PRE_NV\""));
    assert!(!deb_script.contains("printf '%s\\n' \"$PRE_NV\" | grep"));
    assert!(deb_script.contains("ensure_no_symlink_dir"));
    assert!(deb_script.contains("[ -f \"$target\" ]"));
    assert!(deb_script.contains("if [ -e \"$JOURNAL_PATH\" ] || [ -L \"$JOURNAL_PATH\" ] || [ -e \"$BACKUP_DIR\" ] || [ -L \"$BACKUP_DIR\" ]; then"));
    assert!(deb_script.contains("xserver-xorg-video-nvidia*"));
    assert!(deb_script.contains("${db:Status-Abbrev}"));
    assert!(deb_script.contains("update_gpu_journal"));

    let mut fed_plan = valid_baseline_plan("sess-fed-harden");
    fed_plan.distro_family = DistroFamily::FedoraDnf;
    fed_plan.install_gpu_driver = Some("fedora-nvidia-akmod".into());
    let fed_script = render_apply_script(&fed_plan, "sess-fed-harden").unwrap();
    assert!(fed_script.contains("[[ ! \"$FED_VER\" =~ ^[0-9]{1,3}$ ]]"));
}
