use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use linmove_core::model::{
    BackupRecord, DistroFamily, FlatpakApp, FlatpakScope, PendingOnlinePlan, SystemOpsPlan,
    TransactionJournal,
};
use linmove_core::offline::{
    check_internet_reachable, load_pending_online, mark_pending_online_completed,
    save_pending_online,
};
use linmove_core::rollback::{
    build_system_rollback_command, list_transactions, load_transaction_journal,
    rollback_user_layer, rollback_user_layer_with, save_transaction_journal,
    write_appimage_rollback_script, RollbackError,
};

fn make_journal(session_id: &str, created_at_secs: i64, user_home: &Path) -> TransactionJournal {
    TransactionJournal {
        session_id: session_id.to_string(),
        created_at_secs,
        user_home: user_home.to_string_lossy().into_owned(),
        backups: Vec::new(),
        installed_flatpaks: Vec::new(),
        dconf_snapshot_path: None,
        system_journal_path: None,
        appimage_rollback_script: None,
    }
}

#[test]
fn user_rollback_restores_overwritten_files_and_deletes_created_configs() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let gitconfig = home.join(".gitconfig");
    let backup_dir = home.join(".linmove-backup/sess-1");
    fs::create_dir_all(&backup_dir).unwrap();
    let backup_gitconfig = backup_dir.join(".gitconfig");
    fs::write(&backup_gitconfig, "old").unwrap();
    fs::set_permissions(&backup_gitconfig, fs::Permissions::from_mode(0o640)).unwrap();
    fs::write(&gitconfig, "new").unwrap();

    let new_conf = home.join(".config/newapp.conf");
    fs::create_dir_all(new_conf.parent().unwrap()).unwrap();
    fs::write(&new_conf, "created").unwrap();

    let missing_created = home.join(".config/already-gone.conf");

    let mut journal = make_journal("sess-1", 1_700_000_001, home);
    journal.backups = vec![
        BackupRecord {
            target_path: gitconfig.to_string_lossy().into_owned(),
            backup_path: Some(backup_gitconfig.to_string_lossy().into_owned()),
            created_new: false,
        },
        BackupRecord {
            target_path: new_conf.to_string_lossy().into_owned(),
            backup_path: None,
            created_new: true,
        },
        BackupRecord {
            target_path: missing_created.to_string_lossy().into_owned(),
            backup_path: None,
            created_new: true,
        },
    ];
    journal.system_journal_path = Some("/var/lib/linmove/transactions/sess-1.json".to_string());

    let report = rollback_user_layer(&journal, false).unwrap();

    assert_eq!(fs::read_to_string(&gitconfig).unwrap(), "old");
    assert_eq!(
        fs::metadata(&gitconfig).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert!(!new_conf.exists());
    assert_eq!(report.restored_files.len(), 1);
    assert_eq!(report.removed_files.len(), 1);
    assert_eq!(report.skipped_missing_files.len(), 1);
    assert!(report.system_rollback_needed);
    assert!(!report.dry_run);
}

#[test]
fn user_rollback_dry_run_validates_without_mutating_or_running_commands() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let target = home.join(".bashrc");
    let backup = home.join(".linmove-backup/sess-dry/.bashrc");
    fs::create_dir_all(backup.parent().unwrap()).unwrap();
    fs::write(&backup, "orig").unwrap();
    fs::write(&target, "modified").unwrap();

    let created = home.join(".config/created.ini");
    fs::create_dir_all(created.parent().unwrap()).unwrap();
    fs::write(&created, "x=1").unwrap();

    let dconf_snap = home.join(".linmove-backup/sess-dry/dconf.ini");
    fs::write(&dconf_snap, "[org/gnome/desktop/interface]\n").unwrap();

    let mut journal = make_journal("sess-dry", 1_700_000_010, home);
    journal.backups = vec![
        BackupRecord {
            target_path: target.to_string_lossy().into_owned(),
            backup_path: Some(backup.to_string_lossy().into_owned()),
            created_new: false,
        },
        BackupRecord {
            target_path: created.to_string_lossy().into_owned(),
            backup_path: None,
            created_new: true,
        },
    ];
    journal.dconf_snapshot_path = Some(dconf_snap.to_string_lossy().into_owned());
    journal.installed_flatpaks = vec!["org.telegram.desktop".to_string()];

    let mut called = Vec::new();
    let report = rollback_user_layer_with(&journal, true, |prog, args, _stdin| {
        called.push((prog.to_string(), args.to_vec()));
        Ok(())
    })
    .unwrap();

    assert!(called.is_empty());
    assert!(report.dry_run);
    assert_eq!(fs::read_to_string(&target).unwrap(), "modified");
    assert!(created.exists());
    assert!(report.dconf_restored);
    assert_eq!(report.uninstalled_flatpaks, vec!["org.telegram.desktop"]);
}

#[test]
fn user_rollback_restores_dconf_and_uninstalls_flatpaks_via_argv() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let dconf_snap = home.join(".linmove-backup/sess-apps/dconf.dump");
    fs::create_dir_all(dconf_snap.parent().unwrap()).unwrap();
    fs::write(
        &dconf_snap,
        "[org/gnome/shell]\nfavorite-apps=['a.desktop']\n",
    )
    .unwrap();

    let mut journal = make_journal("sess-apps", 1_700_000_020, home);
    journal.dconf_snapshot_path = Some(dconf_snap.to_string_lossy().into_owned());
    journal.installed_flatpaks = vec![
        "org.mozilla.firefox".to_string(),
        "org.telegram.desktop".to_string(),
    ];

    let mut calls = Vec::new();
    let report = rollback_user_layer_with(&journal, false, |prog, args, stdin| {
        calls.push((
            prog.to_string(),
            args.to_vec(),
            stdin.map(|b| String::from_utf8_lossy(b).into_owned()),
        ));
        Ok(())
    })
    .unwrap();

    assert!(report.dconf_restored);
    assert_eq!(
        report.uninstalled_flatpaks,
        vec!["org.mozilla.firefox", "org.telegram.desktop"]
    );
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0].0, "dconf");
    assert_eq!(calls[0].1, vec!["load", "/"]);
    assert_eq!(
        calls[0].2.as_deref(),
        Some("[org/gnome/shell]\nfavorite-apps=['a.desktop']\n")
    );
    assert_eq!(calls[1].0, "flatpak");
    assert_eq!(
        calls[1].1,
        vec!["uninstall", "-y", "--", "org.mozilla.firefox"]
    );
    assert_eq!(calls[2].0, "flatpak");
    assert_eq!(
        calls[2].1,
        vec!["uninstall", "-y", "--", "org.telegram.desktop"]
    );
}

#[test]
fn user_rollback_rejects_paths_outside_home_and_symlink_escapes() {
    let outer = tempfile::tempdir().unwrap();
    let home = outer.path().join("home");
    let outside_dir = outer.path().join("outside");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    let secret = outside_dir.join("secret.txt");
    fs::write(&secret, "do-not-touch").unwrap();

    // 1. Absolute path outside user_home
    let mut j_abs = make_journal("sess-abs", 1, &home);
    j_abs.backups.push(BackupRecord {
        target_path: secret.to_string_lossy().into_owned(),
        backup_path: None,
        created_new: true,
    });
    assert!(matches!(
        rollback_user_layer(&j_abs, false),
        Err(RollbackError::UnsafePath { .. })
    ));
    assert!(secret.exists());

    // 2. Relative traversal escaping user_home
    let mut j_trav = make_journal("sess-trav", 2, &home);
    j_trav.backups.push(BackupRecord {
        target_path: "../outside/secret.txt".to_string(),
        backup_path: None,
        created_new: true,
    });
    assert!(matches!(
        rollback_user_layer(&j_trav, false),
        Err(RollbackError::UnsafePath { .. })
    ));
    assert!(secret.exists());

    // 3. Symlink inside home pointing outside home
    let escape_link = home.join(".escape");
    symlink(&secret, &escape_link).unwrap();
    let mut j_link = make_journal("sess-link", 3, &home);
    j_link.backups.push(BackupRecord {
        target_path: escape_link.to_string_lossy().into_owned(),
        backup_path: None,
        created_new: true,
    });
    assert!(matches!(
        rollback_user_layer(&j_link, false),
        Err(RollbackError::UnsafePath { .. })
    ));
    assert!(secret.exists());
    assert!(escape_link.symlink_metadata().is_ok());

    // 4. dconf snapshot outside home
    let mut j_dconf = make_journal("sess-dconf-esc", 4, &home);
    j_dconf.dconf_snapshot_path = Some(secret.to_string_lossy().into_owned());
    assert!(matches!(
        rollback_user_layer_with(&j_dconf, false, |_, _, _| Ok(())),
        Err(RollbackError::UnsafePath { .. })
    ));
}

#[test]
fn user_rollback_unlinks_in_home_symlink_without_deleting_target() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let real_file = home.join("real.conf");
    let link_file = home.join(".config/link.conf");
    fs::create_dir_all(link_file.parent().unwrap()).unwrap();
    fs::write(&real_file, "keep-me").unwrap();
    symlink(&real_file, &link_file).unwrap();

    let mut journal = make_journal("sess-in-home-link", 10, home);
    journal.backups.push(BackupRecord {
        target_path: link_file.to_string_lossy().into_owned(),
        backup_path: None,
        created_new: true,
    });

    let report = rollback_user_layer(&journal, false).unwrap();
    assert_eq!(report.removed_files.len(), 1);
    assert!(link_file.symlink_metadata().is_err());
    assert_eq!(fs::read_to_string(&real_file).unwrap(), "keep-me");
}

#[test]
fn user_rollback_rejects_invalid_flatpak_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let mut journal = make_journal("sess-bad-fp", 10, tmp.path());
    journal.installed_flatpaks = vec!["--system;rm".to_string()];

    let mut invoked = false;
    let err = rollback_user_layer_with(&journal, false, |_, _, _| {
        invoked = true;
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(err, RollbackError::InvalidFlatpakId(_)));
    assert!(!invoked);
}

#[test]
fn user_rollback_replays_multiple_records_in_reverse_order() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let target = home.join(".profile");
    let backup1 = home.join(".linmove-backup/sess-rev/profile.v1");
    let backup2 = home.join(".linmove-backup/sess-rev/profile.v2");
    fs::create_dir_all(backup1.parent().unwrap()).unwrap();
    fs::write(&backup1, "original").unwrap();
    fs::write(&backup2, "intermediate").unwrap();
    fs::write(&target, "final").unwrap();

    let mut journal = make_journal("sess-rev", 10, home);
    journal.backups = vec![
        BackupRecord {
            target_path: target.to_string_lossy().into_owned(),
            backup_path: Some(backup1.to_string_lossy().into_owned()),
            created_new: false,
        },
        BackupRecord {
            target_path: target.to_string_lossy().into_owned(),
            backup_path: Some(backup2.to_string_lossy().into_owned()),
            created_new: false,
        },
    ];

    rollback_user_layer(&journal, false).unwrap();
    assert_eq!(fs::read_to_string(&target).unwrap(), "original");
}

#[test]
fn transaction_journal_persists_0600_and_lists_newest_first() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path();
    let home = state.join("home");
    fs::create_dir_all(&home).unwrap();

    let j_old = make_journal("sess-old", 1_700_000_001, &home);
    let mut j_new = make_journal("sess-new", 1_700_000_999, &home);
    j_new.installed_flatpaks = vec!["org.gimp.GIMP".to_string()];
    j_new.system_journal_path = Some("/var/lib/linmove/transactions/sess-new.json".to_string());

    let p_old = save_transaction_journal(state, &j_old).unwrap();
    let p_new = save_transaction_journal(state, &j_new).unwrap();
    assert_eq!(
        fs::metadata(&p_old).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&p_new).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let loaded = load_transaction_journal(state, "sess-new").unwrap();
    assert_eq!(loaded, j_new);

    let list = list_transactions(state).unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].session_id, "sess-new");
    assert_eq!(list[0].installed_flatpak_count, 1);
    assert!(list[0].has_system_journal);
    assert_eq!(list[1].session_id, "sess-old");

    // Rejects invalid session_id
    let j_bad = make_journal("../evil", 1, &home);
    assert!(save_transaction_journal(state, &j_bad).is_err());
    assert!(load_transaction_journal(state, "../evil").is_err());
}

#[test]
fn system_rollback_command_switches_between_sudo_and_pkexec() {
    let (prog_tty, args_tty) = build_system_rollback_command("sess-42", true).unwrap();
    assert_eq!(prog_tty, "sudo");
    assert_eq!(
        args_tty,
        vec!["/usr/libexec/linmove-helper", "--rollback", "sess-42"]
    );

    let (prog_gui, args_gui) = build_system_rollback_command("sess-42", false).unwrap();
    assert_eq!(prog_gui, "pkexec");
    assert_eq!(
        args_gui,
        vec!["/usr/libexec/linmove-helper", "--rollback", "sess-42"]
    );

    assert!(build_system_rollback_command("sess;id", true).is_err());
}

#[test]
fn generates_executable_0700_appimage_tty_rollback_script() {
    let tmp = tempfile::tempdir().unwrap();
    let script = write_appimage_rollback_script(
        tmp.path(),
        Path::new("/home/u/LinMove.AppImage"),
        "sess-42",
    )
    .unwrap();
    assert_eq!(script.file_name().unwrap(), "linmove-rollback.sh");
    assert_eq!(
        fs::metadata(&script).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let body = fs::read_to_string(&script).unwrap();
    assert!(body.contains("rollback --session sess-42"));

    let syntax = std::process::Command::new("bash")
        .arg("-n")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        syntax.status.success(),
        "bash -n failed: {}",
        String::from_utf8_lossy(&syntax.stderr)
    );
}

#[test]
fn appimage_rollback_script_quotes_special_paths_and_rejects_symlinks_and_bad_sessions() {
    let tmp = tempfile::tempdir().unwrap();
    let tricky_path = Path::new("/home/u/My 'Odd' $(id).AppImage");
    let script = write_appimage_rollback_script(tmp.path(), tricky_path, "sess_99").unwrap();
    let body = fs::read_to_string(&script).unwrap();
    assert!(body.contains("'/home/u/My '\\''Odd'\\'' $(id).AppImage'"));

    let syntax = std::process::Command::new("bash")
        .arg("-n")
        .arg(&script)
        .output()
        .unwrap();
    assert!(syntax.status.success());

    // Rejects invalid session_id
    assert!(write_appimage_rollback_script(tmp.path(), tricky_path, "sess;rm -rf /").is_err());

    // Refuses overwriting a symlink
    let sym_home = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("victim.sh");
    fs::write(&outside, "safe").unwrap();
    symlink(&outside, sym_home.path().join("linmove-rollback.sh")).unwrap();
    assert!(write_appimage_rollback_script(
        sym_home.path(),
        Path::new("/home/u/LinMove.AppImage"),
        "sess-1"
    )
    .is_err());
    assert_eq!(fs::read_to_string(&outside).unwrap(), "safe");
}

#[test]
fn offline_queue_persists_and_clears_pending_online_plan() {
    let tmp = tempfile::tempdir().unwrap();
    let plan = PendingOnlinePlan::sample("sess-offline");
    let saved = save_pending_online(tmp.path(), &plan).unwrap();
    assert_eq!(
        fs::metadata(&saved).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(load_pending_online(tmp.path()).unwrap().len(), 1);
    mark_pending_online_completed(tmp.path(), "sess-offline").unwrap();
    assert!(load_pending_online(tmp.path()).unwrap().is_empty());
    // Idempotent completion
    mark_pending_online_completed(tmp.path(), "sess-offline").unwrap();
}

#[test]
fn offline_queue_sorts_newest_first_and_rejects_invalid_inputs() {
    let tmp = tempfile::tempdir().unwrap();
    let mut older = PendingOnlinePlan::sample("sess-a");
    older.created_at_secs = 100;
    let mut newer = PendingOnlinePlan::sample("sess-b");
    newer.created_at_secs = 200;

    save_pending_online(tmp.path(), &older).unwrap();
    save_pending_online(tmp.path(), &newer).unwrap();

    let loaded = load_pending_online(tmp.path()).unwrap();
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[0].session_id, "sess-b");
    assert_eq!(loaded[1].session_id, "sess-a");

    // Rejects invalid session_id
    let bad = PendingOnlinePlan::sample("../escape");
    assert!(save_pending_online(tmp.path(), &bad).is_err());
    assert!(mark_pending_online_completed(tmp.path(), "../escape").is_err());

    // Rejects mismatched system_ops.session_id
    let mut mismatch = PendingOnlinePlan::sample("sess-ok");
    mismatch.system_ops.session_id = "sess-other".to_string();
    assert!(save_pending_online(tmp.path(), &mismatch).is_err());

    // Validates populated system_ops
    let mut bad_ops = PendingOnlinePlan {
        session_id: "sess-ops".to_string(),
        created_at_secs: 300,
        flatpaks: vec![FlatpakApp {
            id: "org.example.App".to_string(),
            scope: FlatpakScope::User,
            data_bytes: 0,
        }],
        system_ops: SystemOpsPlan::empty("sess-ops".to_string()),
    };
    bad_ops.system_ops.distro_family = DistroFamily::DebianApt;
    bad_ops.system_ops.target_username = "alice".to_string();
    bad_ops.system_ops.install_packages = vec!["pkg;evil".to_string()];
    assert!(save_pending_online(tmp.path(), &bad_ops).is_err());
}

#[test]
fn check_internet_reachable_detects_open_and_closed_loopback_ports() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let open_port = listener.local_addr().unwrap().port();
    assert!(check_internet_reachable(
        &[("127.0.0.1", open_port)],
        Duration::from_millis(200)
    ));

    let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    assert!(!check_internet_reachable(
        &[("127.0.0.1", closed_port)],
        Duration::from_millis(200)
    ));
    assert!(!check_internet_reachable(&[], Duration::from_millis(100)));
}

#[test]
fn regression_dconf_failure_in_tty_warns_and_still_uninstalls_flatpaks() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let dconf_snap = home.join(".linmove-backup/sess-tty/dconf.dump");
    fs::create_dir_all(dconf_snap.parent().unwrap()).unwrap();
    fs::write(&dconf_snap, "[org/gnome/desktop/interface]\n").unwrap();

    let mut journal = make_journal("sess-tty", 1_700_000_030, home);
    journal.dconf_snapshot_path = Some(dconf_snap.to_string_lossy().into_owned());
    journal.installed_flatpaks = vec![
        "org.mozilla.firefox".to_string(),
        "org.telegram.desktop".to_string(),
    ];

    let mut calls = Vec::new();
    let report = rollback_user_layer_with(&journal, false, |prog, args, _| {
        calls.push((prog.to_string(), args.to_vec()));
        if prog == "dconf" {
            return Err("cannot autolaunch D-Bus without X11 $DISPLAY".to_string());
        }
        Ok(())
    })
    .unwrap();

    assert!(!report.dconf_restored);
    assert_eq!(report.warnings.len(), 1);
    assert!(report.warnings[0].contains("dconf"));
    assert_eq!(
        report.uninstalled_flatpaks,
        vec!["org.mozilla.firefox", "org.telegram.desktop"]
    );
    assert_eq!(calls.len(), 3);
}

#[test]
fn regression_missing_flatpak_warns_and_continues_remaining_uninstalls() {
    let tmp = tempfile::tempdir().unwrap();
    let mut journal = make_journal("sess-fp-partial", 1_700_000_040, tmp.path());
    journal.installed_flatpaks = vec![
        "org.already.Removed".to_string(),
        "org.telegram.desktop".to_string(),
    ];

    let mut attempted = Vec::new();
    let report = rollback_user_layer_with(&journal, false, |prog, args, _| {
        assert_eq!(prog, "flatpak");
        attempted.push(args.last().unwrap().clone());
        if args.last().map(String::as_str) == Some("org.already.Removed") {
            return Err("error: No installed refs found for 'org.already.Removed'".to_string());
        }
        Ok(())
    })
    .unwrap();

    assert_eq!(
        attempted,
        vec!["org.already.Removed", "org.telegram.desktop"]
    );
    assert_eq!(report.uninstalled_flatpaks, vec!["org.telegram.desktop"]);
    assert_eq!(report.warnings.len(), 1);
    assert!(report.warnings[0].contains("org.already.Removed"));
}

#[test]
fn regression_appimage_rollback_script_runs_system_rollback_when_user_layer_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let fake_bin = tmp.path().join("bin");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&fake_bin).unwrap();

    let fake_appimage = tmp.path().join("LinMove.AppImage");
    fs::write(&fake_appimage, "#!/usr/bin/env bash\nexit 1\n").unwrap();
    fs::set_permissions(&fake_appimage, fs::Permissions::from_mode(0o700)).unwrap();

    let fake_journal = tmp.path().join("sys-sess-77.json");
    fs::write(&fake_journal, "{}\n").unwrap();

    let marker = tmp.path().join("helper-called.txt");
    let fake_helper = tmp.path().join("linmove-helper");
    fs::write(
        &fake_helper,
        format!(
            "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" > '{}'\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_helper, fs::Permissions::from_mode(0o700)).unwrap();

    let fake_sudo = fake_bin.join("sudo");
    fs::write(&fake_sudo, "#!/usr/bin/env bash\nexec \"$@\"\n").unwrap();
    fs::set_permissions(&fake_sudo, fs::Permissions::from_mode(0o700)).unwrap();

    let script = write_appimage_rollback_script(&home, &fake_appimage, "sess-77").unwrap();
    let syntax = std::process::Command::new("bash")
        .arg("-n")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        syntax.status.success(),
        "bash -n failed: {}",
        String::from_utf8_lossy(&syntax.stderr)
    );

    let body = fs::read_to_string(&script).unwrap();
    assert!(body.contains("USER_RC=0"));
    assert!(body.contains("|| USER_RC=$?"));
    assert!(body.contains("sudo \"$HELPER\" --rollback sess-77"));

    // Rewrite only the root-owned paths to temp fixtures and execute the real script flow.
    let test_script_body = body
        .replace(
            "/usr/libexec/linmove-helper",
            &fake_helper.to_string_lossy(),
        )
        .replace(
            "/var/lib/linmove/transactions/sess-77.json",
            &fake_journal.to_string_lossy(),
        );
    let test_script = tmp.path().join("run-rollback.sh");
    fs::write(&test_script, test_script_body).unwrap();
    fs::set_permissions(&test_script, fs::Permissions::from_mode(0o700)).unwrap();

    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = std::process::Command::new("bash")
        .arg(&test_script)
        .env("PATH", path_env)
        .output()
        .unwrap();

    assert!(
        !output.status.success(),
        "expected non-zero exit when user-layer rollback failed"
    );
    assert_eq!(
        fs::read_to_string(&marker).unwrap().trim(),
        "--rollback sess-77"
    );
}

#[test]
fn appimage_rollback_script_checks_path_and_appimage_dir_for_linmove_helper() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let app_dir = tmp.path().join("appdir");
    let path_bin = tmp.path().join("pathbin");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&app_dir).unwrap();
    fs::create_dir_all(&path_bin).unwrap();

    let fake_appimage = app_dir.join("LinMove.AppImage");
    fs::write(&fake_appimage, "#!/usr/bin/env bash\nexit 0\n").unwrap();
    fs::set_permissions(&fake_appimage, fs::Permissions::from_mode(0o700)).unwrap();

    let fake_journal = tmp.path().join("sys-sess-h.json");
    fs::write(&fake_journal, "{}").unwrap();

    let fake_sudo = path_bin.join("sudo");
    fs::write(&fake_sudo, "#!/usr/bin/env bash\nexec \"$@\"\n").unwrap();
    fs::set_permissions(&fake_sudo, fs::Permissions::from_mode(0o700)).unwrap();

    let script = write_appimage_rollback_script(&home, &fake_appimage, "sess-h").unwrap();
    let body = fs::read_to_string(&script).unwrap();
    assert!(body.contains("command -v linmove-helper"));
    assert!(body.contains("$(dirname \"$APPIMAGE\")/linmove-helper"));

    // Case 1: linmove-helper adjacent to $APPIMAGE when /usr/libexec/linmove-helper missing
    let marker_adj = tmp.path().join("marker_adj.txt");
    let adj_helper = app_dir.join("linmove-helper");
    fs::write(
        &adj_helper,
        format!(
            "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" > '{}'\n",
            marker_adj.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&adj_helper, fs::Permissions::from_mode(0o700)).unwrap();

    let patched = body
        .replace("/usr/libexec/linmove-helper", "/nonexistent/linmove-helper")
        .replace(
            "/var/lib/linmove/transactions/sess-h.json",
            &fake_journal.to_string_lossy(),
        );
    let run_adj = tmp.path().join("run_adj.sh");
    fs::write(&run_adj, &patched).unwrap();
    fs::set_permissions(&run_adj, fs::Permissions::from_mode(0o700)).unwrap();

    let out_adj = std::process::Command::new("bash")
        .arg(&run_adj)
        .env("PATH", format!("{}:/usr/bin:/bin", path_bin.display()))
        .output()
        .unwrap();
    assert!(
        out_adj.status.success(),
        "adjacent helper failed: {}",
        String::from_utf8_lossy(&out_adj.stderr)
    );
    assert_eq!(
        fs::read_to_string(&marker_adj).unwrap().trim(),
        "--rollback sess-h"
    );

    // Case 2: linmove-helper resolved via `command -v linmove-helper`
    fs::remove_file(&adj_helper).unwrap();
    let marker_path = tmp.path().join("marker_path.txt");
    let path_helper = path_bin.join("linmove-helper");
    fs::write(
        &path_helper,
        format!(
            "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" > '{}'\n",
            marker_path.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&path_helper, fs::Permissions::from_mode(0o700)).unwrap();

    let out_path = std::process::Command::new("bash")
        .arg(&run_adj)
        .env("PATH", format!("{}:/usr/bin:/bin", path_bin.display()))
        .output()
        .unwrap();
    assert!(
        out_path.status.success(),
        "PATH helper failed: {}",
        String::from_utf8_lossy(&out_path.stderr)
    );
    assert_eq!(
        fs::read_to_string(&marker_path).unwrap().trim(),
        "--rollback sess-h"
    );
}

#[test]
fn rollback_streams_files_larger_than_64_mib_and_dry_run_only_stats() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let target = home.join("big-backup.bin");
    let backup = home.join(".linmove-backup/sess-big/big-backup.bin");
    fs::create_dir_all(backup.parent().unwrap()).unwrap();

    let large_len: u64 = 65 * 1024 * 1024 + 123;
    let f = fs::File::create(&backup).unwrap();
    f.set_len(large_len).unwrap();
    drop(f);
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o640)).unwrap();
    fs::write(&target, b"overwritten").unwrap();

    let mut journal = make_journal("sess-big", 1_700_000_500, home);
    journal.backups.push(BackupRecord {
        target_path: target.to_string_lossy().into_owned(),
        backup_path: Some(backup.to_string_lossy().into_owned()),
        created_new: false,
    });

    let dry = rollback_user_layer(&journal, true).unwrap();
    assert_eq!(dry.restored_files.len(), 1);
    assert_eq!(fs::read(&target).unwrap(), b"overwritten");

    let real = rollback_user_layer(&journal, false).unwrap();
    assert_eq!(real.restored_files.len(), 1);
    let meta = fs::metadata(&target).unwrap();
    assert_eq!(meta.len(), large_len);
    assert_eq!(meta.permissions().mode() & 0o777, 0o640);
}
