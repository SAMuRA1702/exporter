use linmove_core::model::TransferItem;
use linmove_core::safety::*;
use std::path::Path;

#[test]
fn quarantine_and_always_excluded_rules_match_spec() {
    assert_eq!(
        check_excluded(Path::new(".ssh/authorized_keys")),
        Some(ExcludeReason::AuthKeys)
    );
    assert_eq!(
        check_excluded(Path::new(".config/kwinoutputconfig.json")),
        Some(ExcludeReason::HardwareQuarantine)
    );
    assert_eq!(
        check_excluded(Path::new(".config/monitors.xml")),
        Some(ExcludeReason::HardwareQuarantine)
    );
    assert_eq!(
        check_excluded(Path::new(".config/pulse/1234-default-sink")),
        Some(ExcludeReason::HardwareQuarantine)
    );
    assert_eq!(
        check_excluded(Path::new(".config/google-chrome/SingletonLock")),
        Some(ExcludeReason::LockFile)
    );
    assert_eq!(
        check_excluded(Path::new(".local/share/Steam/steam.pipe")),
        Some(ExcludeReason::LockFile)
    );
    assert_eq!(
        check_excluded(Path::new(".cache/thumbnails/a.png")),
        Some(ExcludeReason::Cache)
    );
    assert_eq!(check_excluded(Path::new(".ssh/id_ed25519")), None);
}

#[test]
fn quarantine_covers_flatpak_cache_trash_session_locks_and_pipewire_hardware() {
    // Caches & build clutter
    assert_eq!(
        check_excluded(Path::new(".var/app/org.telegram.desktop/cache/tmp.dat")),
        Some(ExcludeReason::Cache)
    );
    assert_eq!(
        check_excluded(Path::new("Projects/web/node_modules/lodash/index.js")),
        Some(ExcludeReason::Cache)
    );
    assert_eq!(
        check_excluded(Path::new("Projects/py/.venv/lib/python3.12/site.py")),
        Some(ExcludeReason::Cache)
    );
    assert_eq!(
        check_excluded(Path::new("Projects/rust/target/debug/app")),
        Some(ExcludeReason::Cache)
    );

    // Trash
    assert_eq!(
        check_excluded(Path::new(".local/share/Trash/files/deleted.txt")),
        Some(ExcludeReason::Trash)
    );

    // Lock files
    assert_eq!(
        check_excluded(Path::new(".config/discord/SingletonSocket")),
        Some(ExcludeReason::LockFile)
    );
    assert_eq!(
        check_excluded(Path::new(".config/chromium/SingletonCookie")),
        Some(ExcludeReason::LockFile)
    );
    assert_eq!(
        check_excluded(Path::new(".config/discord/Local Storage/leveldb/LOCK")),
        Some(ExcludeReason::LockFile)
    );
    assert_eq!(
        check_excluded(Path::new(".mozilla/firefox/abc.default/parent.lock")),
        Some(ExcludeReason::LockFile)
    );
    assert_eq!(
        check_excluded(Path::new(".local/share/Steam/steam.pid")),
        Some(ExcludeReason::LockFile)
    );
    // Developer dependency manifests must NOT be confused with runtime locks
    assert_eq!(
        check_excluded(Path::new("Projects/exporter/Cargo.lock")),
        None
    );

    // X11 / D-Bus / PipeWire / WirePlumber hardware-bound configs
    assert_eq!(
        check_excluded(Path::new(".Xauthority")),
        Some(ExcludeReason::HardwareQuarantine)
    );
    assert_eq!(
        check_excluded(Path::new(".ICEauthority")),
        Some(ExcludeReason::HardwareQuarantine)
    );
    assert_eq!(
        check_excluded(Path::new(".dbus/session-bus/abc-0")),
        Some(ExcludeReason::HardwareQuarantine)
    );
    assert_eq!(
        check_excluded(Path::new(".local/state/wireplumber/default-routes")),
        Some(ExcludeReason::HardwareQuarantine)
    );
    assert_eq!(
        check_excluded(Path::new(
            ".config/wireplumber/wireplumber.conf.d/50-alsa-pci-0000_00_1f.3.conf"
        )),
        Some(ExcludeReason::HardwareQuarantine)
    );
    assert_eq!(
        check_excluded(Path::new(
            ".config/pipewire/pipewire.conf.d/usb-dac-config.conf"
        )),
        Some(ExcludeReason::HardwareQuarantine)
    );
    assert_eq!(
        check_excluded(Path::new(
            ".config/wireplumber/bluetooth.lua.d/51-bluez-AA_BB_CC_DD_EE_FF.lua"
        )),
        Some(ExcludeReason::HardwareQuarantine)
    );
    // Non-hardware generic pipewire tuning remains allowed
    assert_eq!(
        check_excluded(Path::new(".config/pipewire/pipewire.conf.d/10-clock.conf")),
        None
    );

    // TransferItem integration helper
    let excluded_item = TransferItem {
        rel_path: ".ssh/authorized_keys".into(),
        size_bytes: 128,
        is_dir: false,
        category: "keys".into(),
    };
    assert_eq!(
        is_item_excluded(&excluded_item),
        Some(ExcludeReason::AuthKeys)
    );
}

#[test]
fn review_focus_rejects_path_traversal_and_symlink_escape() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home_user");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.txt"), "top-secret").unwrap();
    std::os::unix::fs::symlink(&outside, home.join("escape_link")).unwrap();
    std::os::unix::fs::symlink(outside.join("secret.txt"), home.join("direct_escape_file"))
        .unwrap();
    std::os::unix::fs::symlink(outside.join("nonexistent"), home.join("dangling_escape")).unwrap();

    let internal_target = home.join("real_subdir");
    std::fs::create_dir_all(&internal_target).unwrap();
    std::os::unix::fs::symlink(&internal_target, home.join("safe_link")).unwrap();

    assert!(validate_target_path(&home, Path::new("../../etc/cron.d/pwn")).is_err());
    assert!(validate_target_path(&home, Path::new("/etc/passwd")).is_err());
    assert!(validate_target_path(&home, Path::new("escape_link/evil.txt")).is_err());
    assert!(validate_target_path(&home, Path::new("direct_escape_file")).is_err());
    assert!(validate_target_path(&home, Path::new("dangling_escape")).is_err());
    assert!(validate_target_path(&home, Path::new("dangling_escape/sub.txt")).is_err());
    assert!(validate_target_path(&home, Path::new("")).is_err());
    assert!(validate_target_path(&home, Path::new(".")).is_err());
    assert!(validate_target_path(&home, Path::new("bad\0name.txt")).is_err());

    let ok_path = validate_target_path(&home, Path::new("Projects/app/main.rs")).unwrap();
    let canonical_home = std::fs::canonicalize(&home).unwrap();
    assert!(ok_path.starts_with(&canonical_home));
    let ok_internal = validate_target_path(&home, Path::new("safe_link/notes.txt")).unwrap();
    assert!(ok_internal.starts_with(&canonical_home));
}

#[test]
fn regression_rejects_dangling_symlink_parent_traversal_after_symlink_or_nonexistent() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let outside_xy = tmp.path().join("outside/x/y");
    let outside_home = tmp.path().join("outside/home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&outside_xy).unwrap();
    std::fs::create_dir_all(&outside_home).unwrap();

    // `home/escape` points outside `$HOME` to `outside/x/y`.
    std::os::unix::fs::symlink(&outside_xy, home.join("escape")).unwrap();
    // Critical #1 counterexample: POSIX resolves `escape` first (`outside/x/y`), then `../..`
    // lands at `outside`, so `outside/home/pwn` is outside `$HOME`.
    std::os::unix::fs::symlink("escape/../../home/pwn", home.join("dangling_escape_dotdot"))
        .unwrap();
    // Climbing out through an escaping symlink and back via `..` must also be rejected.
    std::os::unix::fs::symlink(
        "escape/../../../home/pwn",
        home.join("dangling_escape_roundtrip"),
    )
    .unwrap();
    // `..` after a nonexistent component cannot traverse in POSIX and must be rejected.
    std::os::unix::fs::symlink(
        "missing_dir/../inside.txt",
        home.join("dangling_missing_up"),
    )
    .unwrap();

    assert!(validate_target_path(&home, Path::new("dangling_escape_dotdot")).is_err());
    assert!(validate_target_path(&home, Path::new("dangling_escape_roundtrip")).is_err());
    assert!(validate_target_path(&home, Path::new("dangling_missing_up")).is_err());
}

#[test]
fn regression_allows_dangling_symlink_via_system_home_alias_like_silverblue() {
    let tmp = tempfile::tempdir().unwrap();
    let var_home = tmp.path().join("var/home");
    let var_alice = var_home.join("alice");
    let var_bob = var_home.join("bob");
    std::fs::create_dir_all(&var_alice).unwrap();
    std::fs::create_dir_all(&var_bob).unwrap();
    std::fs::write(var_alice.join("real.txt"), b"ok").unwrap();

    // Simulate `/home -> /var/home` system symlink above `$HOME`.
    let alias_home = tmp.path().join("home");
    std::os::unix::fs::symlink(&var_home, &alias_home).unwrap();

    let alice_via_alias = alias_home.join("alice");
    std::os::unix::fs::symlink(
        alice_via_alias.join("sub/missing.txt"),
        var_alice.join("dangling_abs"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
        alice_via_alias.join("real.txt"),
        var_alice.join("existing_abs"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
        alias_home.join("bob/secret.txt"),
        var_alice.join("escape_sibling"),
    )
    .unwrap();

    let canonical_alice = std::fs::canonicalize(&var_alice).unwrap();
    let resolved_dangling =
        validate_target_path(&alice_via_alias, Path::new("dangling_abs")).unwrap();
    assert!(resolved_dangling.starts_with(&canonical_alice));
    assert!(resolved_dangling.ends_with("sub/missing.txt"));

    let resolved_existing =
        validate_target_path(&alice_via_alias, Path::new("existing_abs")).unwrap();
    assert!(resolved_existing.starts_with(&canonical_alice));

    assert!(validate_target_path(&alice_via_alias, Path::new("escape_sibling")).is_err());
}

#[test]
fn review_focus_free_space_includes_backup_overhead_and_min_2gib_reserve() {
    let gib = 1024 * 1024 * 1024u64;
    // 10 GiB selected + 2 GiB min reserve = 12 GiB; add 3 GiB backup -> needs 15 GiB
    let err = check_free_space(14 * gib, 10 * gib, 3 * gib).unwrap_err();
    assert_eq!(err.shortfall_bytes, gib);
    assert_eq!(err.required_bytes, 15 * gib);
    assert!(check_free_space(15 * gib, 10 * gib, 3 * gib).is_ok());

    // 100 GiB selected -> 5% reserve is 5 GiB (> 2 GiB)
    let err_large = check_free_space(104 * gib, 100 * gib, 0).unwrap_err();
    assert_eq!(err_large.reserve_bytes, 5 * gib);
    assert_eq!(err_large.shortfall_bytes, gib);
    assert!(check_free_space(105 * gib, 100 * gib, 0).is_ok());
}

#[test]
fn query_available_space_reads_statvfs_for_existing_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let avail = query_available_space(tmp.path()).unwrap();
    assert!(avail > 0);
    assert!(query_available_space(&tmp.path().join("missing")).is_err());
}

#[test]
fn detects_running_browsers_and_messengers_from_proc_fixture() {
    let proc_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(proc_dir.path().join("1234")).unwrap();
    std::fs::write(proc_dir.path().join("1234/comm"), "chrome\n").unwrap();
    let warnings =
        detect_running_locked_apps(proc_dir.path(), &["google-chrome".into(), "firefox".into()]);
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].app_id, "google-chrome");
    assert_eq!(warnings[0].pid, 1234);
}

#[test]
fn detects_truncated_comm_and_cmdline_and_deduplicates_per_app() {
    let proc_dir = tempfile::tempdir().unwrap();
    // Chrome main process + renderer child (should prefer main and yield 1 warning)
    std::fs::create_dir_all(proc_dir.path().join("100")).unwrap();
    std::fs::write(proc_dir.path().join("100/comm"), "chrome\n").unwrap();
    std::fs::write(
        proc_dir.path().join("100/cmdline"),
        b"/opt/google/chrome/chrome\0--no-sandbox\0",
    )
    .unwrap();
    std::fs::create_dir_all(proc_dir.path().join("101")).unwrap();
    std::fs::write(proc_dir.path().join("101/comm"), "chrome\n").unwrap();
    std::fs::write(
        proc_dir.path().join("101/cmdline"),
        b"/opt/google/chrome/chrome\0--type=renderer\0",
    )
    .unwrap();

    // Linux 15-char TASK_COMM_LEN truncation for telegram-desktop
    std::fs::create_dir_all(proc_dir.path().join("200")).unwrap();
    std::fs::write(proc_dir.path().join("200/comm"), "telegram-deskto\n").unwrap();

    // Discord identified via cmdline
    std::fs::create_dir_all(proc_dir.path().join("300")).unwrap();
    std::fs::write(proc_dir.path().join("300/comm"), "Electron\n").unwrap();
    std::fs::write(
        proc_dir.path().join("300/cmdline"),
        b"/usr/share/discord/Discord\0",
    )
    .unwrap();

    // Steam
    std::fs::create_dir_all(proc_dir.path().join("400")).unwrap();
    std::fs::write(proc_dir.path().join("400/comm"), "steam\n").unwrap();

    // Non-numeric /proc entry ignored
    std::fs::create_dir_all(proc_dir.path().join("self")).unwrap();

    let warnings = detect_running_locked_apps(
        proc_dir.path(),
        &[
            "google-chrome".into(),
            "chromium".into(),
            "org.telegram.desktop".into(),
            "discord".into(),
            "steam".into(),
        ],
    );
    let ids: Vec<&str> = warnings.iter().map(|w| w.app_id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["google-chrome", "org.telegram.desktop", "discord", "steam"]
    );
    assert_eq!(warnings[0].pid, 100);
}

#[test]
fn scan_home_directories_discovers_arbitrary_dirs_and_dotfiles_safely() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("giant.bin"), vec![1u8; 5000]).unwrap();

    // Arbitrary visible folders (no hardcoded names)
    std::fs::create_dir_all(home.join("CustomVault")).unwrap();
    std::fs::write(home.join("CustomVault/key.txt"), b"12345").unwrap(); // 5 bytes

    // Visible project with build/cache clutter & symlink escape/loop
    std::fs::create_dir_all(home.join("CodeWork/app/src")).unwrap();
    std::fs::write(home.join("CodeWork/app/Cargo.toml"), b"[package]\n").unwrap(); // 10 bytes
    std::fs::write(home.join("CodeWork/app/src/main.rs"), b"fn main() {}").unwrap(); // 12 bytes
    std::fs::create_dir_all(home.join("CodeWork/app/node_modules/pkg")).unwrap();
    std::fs::write(
        home.join("CodeWork/app/node_modules/pkg/index.js"),
        vec![0u8; 1024],
    )
    .unwrap();
    std::fs::create_dir_all(home.join("CodeWork/app/.venv/lib")).unwrap();
    std::fs::write(home.join("CodeWork/app/.venv/lib/mod.so"), vec![0u8; 1024]).unwrap();
    std::fs::create_dir_all(home.join("CodeWork/app/target/debug")).unwrap();
    std::fs::write(home.join("CodeWork/app/target/debug/bin"), vec![0u8; 2048]).unwrap();
    std::os::unix::fs::symlink(&outside, home.join("CodeWork/escape_dir")).unwrap();
    std::os::unix::fs::symlink(home.join("CodeWork"), home.join("CodeWork/loop_dir")).unwrap();
    std::os::unix::fs::symlink("loop_b", home.join("CodeWork/loop_a")).unwrap();
    std::os::unix::fs::symlink("loop_a", home.join("CodeWork/loop_b")).unwrap();
    let loop_symlink_len = std::fs::symlink_metadata(home.join("CodeWork/loop_dir"))
        .unwrap()
        .len();

    // Empty dir and dir containing only excluded entries -> must NOT appear
    std::fs::create_dir_all(home.join("EmptyDir")).unwrap();
    std::fs::create_dir_all(home.join("OnlyClutter/node_modules/pkg")).unwrap();
    std::fs::write(
        home.join("OnlyClutter/node_modules/pkg/a.bin"),
        vec![0u8; 100],
    )
    .unwrap();
    std::fs::write(home.join("OnlyClutter/runtime.lock"), b"lock").unwrap();

    // Recognized dotfiles & dotdirs
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_ed25519"), b"PRIVATEKEY").unwrap(); // 10 bytes
    std::fs::write(home.join(".ssh/authorized_keys"), vec![b'A'; 500]).unwrap(); // excluded!
    std::fs::write(home.join(".gitconfig"), b"[user]\nname=a\n").unwrap();
    std::fs::write(home.join(".bashrc"), b"export PATH=$PATH\n").unwrap();
    std::fs::create_dir_all(home.join(".local/bin")).unwrap();
    std::fs::write(home.join(".local/bin/mytool"), b"#!/bin/sh\n").unwrap();
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::write(home.join(".claude/settings.json"), b"{}").unwrap();
    std::fs::create_dir_all(home.join(".arduino15")).unwrap();
    std::fs::write(home.join(".arduino15/preferences.txt"), b"board=uno").unwrap();

    // Excluded top-level hidden dirs -> must NOT appear
    std::fs::create_dir_all(home.join(".cache/pip")).unwrap();
    std::fs::write(home.join(".cache/pip/wheel"), vec![0u8; 999]).unwrap();

    let entries = scan_home_directories(&home).unwrap();
    let find = |rel: &str| entries.iter().find(|e| e.rel_path == rel);

    let custom = find("CustomVault").expect("CustomVault discovered");
    assert_eq!(custom.size_bytes, 5);
    assert!(custom.is_dir);
    assert!(!custom.is_hidden);
    assert!(custom.selected_by_default);

    let code = find("CodeWork").expect("CodeWork discovered");
    assert_eq!(code.size_bytes, 22 + loop_symlink_len); // Cargo.toml (10) + main.rs (12) + safe internal symlink; clutter/escapes/cycles skipped

    assert!(find("EmptyDir").is_none());
    assert!(find("OnlyClutter").is_none());
    assert!(find(".cache").is_none());

    let ssh = find(".ssh").expect(".ssh discovered");
    assert_eq!(ssh.size_bytes, 10); // authorized_keys excluded
    assert!(ssh.is_dir);
    assert!(ssh.is_hidden);

    assert!(find(".gitconfig").is_some());
    assert!(find(".bashrc").is_some());
    assert!(find(".local/bin").is_some());
    assert!(find(".claude").is_some());
    assert!(find(".arduino15").is_some());
}

#[test]
fn scan_home_directories_ignores_escaping_parent_symlink_for_nested_dotfiles() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(outside.join("bin")).unwrap();
    std::fs::write(outside.join("bin/evil"), b"secret").unwrap();
    std::os::unix::fs::symlink(&outside, home.join(".local")).unwrap();

    let entries = scan_home_directories(&home).unwrap();
    assert!(!entries.iter().any(|e| e.rel_path == ".local/bin"));
}
