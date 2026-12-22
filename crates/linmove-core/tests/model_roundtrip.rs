use linmove_core::model::{
    AppImageInfo, BackupRecord, CupsPrinter, DeKind, DeTransferPlan, DistroFamily, ElevationMode,
    FileCheckpoint, FirewallStatus, FlatpakApp, FlatpakScope, GpuInfo, GpuVendor,
    HardwareRecommendation, HomeEntry, HostEntry, KeyringBackend, MigrationPlan, PendingOnlinePlan,
    Role, RunningAppWarning, SessionCheckpoint, SnapApp, SystemOpsPlan, SystemProfile,
    TransactionJournal, TransferItem,
};

#[test]
fn system_profile_and_plan_roundtrip_json() {
    let profile =
        SystemProfile::sample_for_test(DistroFamily::DebianApt, DeKind::KdePlasma { major: 6 });
    let json = serde_json::to_string(&profile).unwrap();
    let decoded: SystemProfile = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.distro_family, DistroFamily::DebianApt);
    assert_eq!(decoded.de, DeKind::KdePlasma { major: 6 });
    assert!(matches!(decoded.firewall, FirewallStatus::Open));

    let plan = MigrationPlan::empty("sess-001".into());
    let plan_json = serde_json::to_string(&plan).unwrap();
    let decoded_plan: MigrationPlan = serde_json::from_str(&plan_json).unwrap();
    assert_eq!(decoded_plan.session_id, "sess-001");
    assert_eq!(Role::Sender, Role::Sender);
}

#[test]
fn all_shared_models_roundtrip_and_match_wire_contract() {
    // Wire format verification for TypeScript compatibility
    let blocked = FirewallStatus::Blocked {
        backend: "ufw".into(),
        missing_ports: vec!["41791/tcp".into(), "41790/udp".into()],
        fix_command: "sudo ufw allow 41791/tcp && sudo ufw allow 41790/udp".into(),
    };
    let blocked_val = serde_json::to_value(&blocked).unwrap();
    assert_eq!(blocked_val["status"], "blocked");
    assert_eq!(blocked_val["backend"], "ufw");
    assert_eq!(
        serde_json::from_value::<FirewallStatus>(blocked_val).unwrap(),
        blocked
    );

    let open_val = serde_json::to_value(FirewallStatus::Open).unwrap();
    assert_eq!(open_val["status"], "open");
    assert_eq!(
        serde_json::to_value(FirewallStatus::Unknown).unwrap()["status"],
        "unknown"
    );

    assert_eq!(
        serde_json::to_value(ElevationMode::GeneratedScript).unwrap(),
        "generated_script"
    );
    assert_eq!(
        serde_json::to_value(ElevationMode::PkexecHelper).unwrap(),
        "pkexec_helper"
    );
    assert_eq!(serde_json::to_value(Role::Receiver).unwrap(), "receiver");
    assert_eq!(
        serde_json::to_value(DistroFamily::ArchPacman).unwrap(),
        "arch_pacman"
    );
    assert_eq!(
        serde_json::to_value(KeyringBackend::GnomeKeyring).unwrap(),
        "gnome_keyring"
    );

    let full_plan = MigrationPlan {
        session_id: "sess-wire".into(),
        sender_username: "alice".into(),
        receiver_username: "bob".into(),
        items: vec![TransferItem {
            rel_path: ".ssh/id_ed25519".into(),
            size_bytes: 512,
            is_dir: false,
            category: "keys".into(),
        }],
        de_transfer: DeTransferPlan {
            enabled_by_default: true,
            compatible: true,
            reason: "Matching Plasma 6".into(),
            items: vec![".config/kdeglobals".into()],
            apply_on_next_login: true,
        },
        include_keyring: true,
        keyring_warning: Some("best-effort".into()),
        flatpaks: vec![FlatpakApp {
            id: "org.telegram.desktop".into(),
            scope: FlatpakScope::User,
            data_bytes: 1024,
        }],
        heavy_flatpaks: vec![FlatpakApp {
            id: "com.valvesoftware.Steam".into(),
            scope: FlatpakScope::System,
            data_bytes: 12 * 1024 * 1024 * 1024,
        }],
        appimages: vec![AppImageInfo {
            name: "Obsidian".into(),
            path: "Applications/Obsidian.AppImage".into(),
            desktop_entry: Some(".local/share/applications/obsidian.desktop".into()),
            size_bytes: 150_000_000,
        }],
        snaps: vec![SnapApp {
            name: "code".into(),
            classic: true,
        }],
        system_ops: SystemOpsPlan {
            session_id: "sess-wire".into(),
            distro_family: DistroFamily::FedoraDnf,
            target_username: "bob".into(),
            install_packages: vec!["ripgrep".into()],
            install_snaps: vec![SnapApp {
                name: "code".into(),
                classic: true,
            }],
            hosts_entries: vec![HostEntry {
                ip: "10.0.0.5".into(),
                hostname: "nas.local".into(),
            }],
            cups_printers: vec![CupsPrinter {
                name: "office".into(),
                uri: "ipp://10.0.0.20/ipp/print".into(),
                paper: "A4".into(),
                is_default: true,
            }],
            add_groups: vec!["gamemode".into()],
            enable_ntsync: true,
            set_vm_max_map_count: true,
            wifi_powersave_disable: true,
            dns_servers: vec!["1.1.1.1".into()],
            install_gpu_driver: Some("akmod-nvidia".into()),
        },
        hardware_recommendations: vec![HardwareRecommendation {
            gpu: GpuInfo {
                vendor: GpuVendor::Nvidia,
                model: "RTX 4070".into(),
                active_driver: Some("nouveau".into()),
            },
            driver_summary: "Proprietary driver recommended".into(),
            install_hint: "sudo dnf install akmod-nvidia".into(),
            action_token: Some("fedora-nvidia-akmod".into()),
            secure_boot_warning: true,
            requires_admin: true,
        }],
        running_app_warnings: vec![RunningAppWarning {
            app_id: "google-chrome".into(),
            process_name: "chrome".into(),
            pid: 4321,
        }],
        total_selected_bytes: 2048,
        backup_estimate_bytes: 512,
        comparison: None,
    };
    let plan_json = serde_json::to_string(&full_plan).unwrap();
    let decoded_plan: MigrationPlan = serde_json::from_str(&plan_json).unwrap();
    assert_eq!(decoded_plan, full_plan);

    let checkpoint = SessionCheckpoint {
        session_id: "sess-wire".into(),
        peer_hostname: "old-laptop".into(),
        created_at_secs: 1_700_000_000,
        completed: false,
        files: vec![FileCheckpoint {
            rel_path: "Videos/clip.mkv".into(),
            size_bytes: 20_000_000,
            mtime_secs: 1_699_999_999,
            completed_chunks: vec![0, 1],
            file_blake3: None,
        }],
    };
    let ck_json = serde_json::to_string(&checkpoint).unwrap();
    assert_eq!(
        serde_json::from_str::<SessionCheckpoint>(&ck_json).unwrap(),
        checkpoint
    );

    let journal = TransactionJournal {
        session_id: "sess-wire".into(),
        created_at_secs: 1_700_000_100,
        user_home: "/home/bob".into(),
        backups: vec![BackupRecord {
            target_path: "/home/bob/.gitconfig".into(),
            backup_path: Some("/home/bob/.linmove-backup/sess-wire/.gitconfig".into()),
            created_new: false,
        }],
        installed_flatpaks: vec!["org.telegram.desktop".into()],
        dconf_snapshot_path: Some("/home/bob/.linmove-backup/sess-wire/dconf.ini".into()),
        system_journal_path: Some("/var/lib/linmove/transactions/sess-wire.json".into()),
        appimage_rollback_script: Some("/home/bob/linmove-rollback.sh".into()),
    };
    let journal_json = serde_json::to_string(&journal).unwrap();
    assert_eq!(
        serde_json::from_str::<TransactionJournal>(&journal_json).unwrap(),
        journal
    );

    let pending = PendingOnlinePlan::sample("sess-offline");
    let pending_json = serde_json::to_string(&pending).unwrap();
    let decoded_pending: PendingOnlinePlan = serde_json::from_str(&pending_json).unwrap();
    assert_eq!(decoded_pending, pending);

    let mut profile = SystemProfile::sample_for_test(DistroFamily::ArchPacman, DeKind::Gnome);
    profile.home_entries.push(HomeEntry {
        rel_path: "Documents".into(),
        size_bytes: 4096,
        is_dir: true,
        is_hidden: false,
        selected_by_default: true,
    });
    let prof_json = serde_json::to_string(&profile).unwrap();
    assert_eq!(
        serde_json::from_str::<SystemProfile>(&prof_json).unwrap(),
        profile
    );
}
