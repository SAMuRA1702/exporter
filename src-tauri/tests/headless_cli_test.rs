use std::fs;
use std::process::Command;

use linmove_core::model::{BackupRecord, PendingOnlinePlan, TransactionJournal};
use linmove_core::offline::save_pending_online;
use linmove_core::rollback::save_transaction_journal;

fn linmove_cmd(state_home: &std::path::Path, home: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_linmove"));
    cmd.env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env("XDG_STATE_HOME", state_home)
        .env("HOME", home);
    cmd
}

#[test]
fn headless_rollback_list_works_without_display_or_wayland() {
    let tmp = tempfile::tempdir().unwrap();
    let out = linmove_cmd(tmp.path(), tmp.path())
        .args(["rollback", "--list"])
        .output()
        .expect("run linmove binary");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn headless_rollback_list_displays_saved_session() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("linmove");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&home_dir).unwrap();

    let journal = TransactionJournal {
        session_id: "sess-list-001".to_string(),
        created_at_secs: 1_700_000_123,
        user_home: home_dir.to_string_lossy().into_owned(),
        backups: Vec::new(),
        installed_flatpaks: Vec::new(),
        dconf_snapshot_path: None,
        system_journal_path: None,
        appimage_rollback_script: None,
    };
    save_transaction_journal(&state_dir, &journal).unwrap();

    let out = linmove_cmd(tmp.path(), &home_dir)
        .args(["rollback", "--list"])
        .output()
        .expect("run linmove binary");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("sess-list-001"),
        "expected session id in stdout, got: {stdout}"
    );
}

#[test]
fn headless_rollback_session_restores_backup_and_removes_created_file() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("linmove");
    let home_dir = tmp.path().join("home");
    let backup_dir = home_dir.join(".linmove-backup");
    fs::create_dir_all(&backup_dir).unwrap();

    let existing_target = home_dir.join("notes.txt");
    let backup_file = backup_dir.join("notes.txt.bak");
    let created_target = home_dir.join("new-from-migration.txt");

    fs::write(&existing_target, b"migrated contents").unwrap();
    fs::write(&backup_file, b"original contents").unwrap();
    fs::write(&created_target, b"newly created").unwrap();

    let journal = TransactionJournal {
        session_id: "sess-rb-001".to_string(),
        created_at_secs: 1_700_000_456,
        user_home: home_dir.to_string_lossy().into_owned(),
        backups: vec![
            BackupRecord {
                target_path: existing_target.to_string_lossy().into_owned(),
                backup_path: Some(backup_file.to_string_lossy().into_owned()),
                created_new: false,
            },
            BackupRecord {
                target_path: created_target.to_string_lossy().into_owned(),
                backup_path: None,
                created_new: true,
            },
        ],
        installed_flatpaks: Vec::new(),
        dconf_snapshot_path: None,
        system_journal_path: None,
        appimage_rollback_script: None,
    };
    save_transaction_journal(&state_dir, &journal).unwrap();

    // First verify dry-run leaves files untouched.
    let dry_out = linmove_cmd(tmp.path(), &home_dir)
        .args(["rollback", "--session", "sess-rb-001", "--dry-run"])
        .output()
        .expect("run linmove rollback --dry-run");
    assert!(
        dry_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    assert_eq!(fs::read(&existing_target).unwrap(), b"migrated contents");
    assert!(created_target.exists());

    // Now run actual rollback without DISPLAY or WAYLAND_DISPLAY.
    let out = linmove_cmd(tmp.path(), &home_dir)
        .args(["rollback", "--session", "sess-rb-001"])
        .output()
        .expect("run linmove rollback --session");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(&existing_target).unwrap(), b"original contents");
    assert!(
        !created_target.exists(),
        "expected newly created file to be removed"
    );
}

#[test]
fn headless_resume_online_list_works_without_display_or_wayland() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("linmove");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&home_dir).unwrap();

    save_pending_online(&state_dir, &PendingOnlinePlan::sample("sess-pending-001")).unwrap();

    let out = linmove_cmd(tmp.path(), &home_dir)
        .args(["resume-online", "--list"])
        .output()
        .expect("run linmove resume-online --list");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("sess-pending-001"),
        "expected pending session id in stdout, got: {stdout}"
    );
}

#[test]
fn headless_rollback_skips_system_rollback_when_system_journal_file_is_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("linmove");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&home_dir).unwrap();

    let created = home_dir.join("migrated-only.txt");
    fs::write(&created, b"temp").unwrap();

    let journal = TransactionJournal {
        session_id: "sess-missing-sys".to_string(),
        created_at_secs: 1_700_000_789,
        user_home: home_dir.to_string_lossy().into_owned(),
        backups: vec![BackupRecord {
            target_path: created.to_string_lossy().into_owned(),
            backup_path: None,
            created_new: true,
        }],
        installed_flatpaks: Vec::new(),
        dconf_snapshot_path: None,
        system_journal_path: Some("/nonexistent/linmove/transactions/sess-missing-sys.json".into()),
        appimage_rollback_script: None,
    };
    save_transaction_journal(&state_dir, &journal).unwrap();

    let out = linmove_cmd(tmp.path(), &home_dir)
        .args(["rollback", "--session", "sess-missing-sys"])
        .output()
        .expect("run linmove rollback --session");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!created.exists());
}
