use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;

use linmove_core::keyring::{
    check_cross_keyring_warning, receive_keyring_entries, send_keyring_entries,
    transfer_keyring_entries, InMemoryKeyringStore, KeyringError, KeyringStore, SecretEntry,
    SecretServiceStore,
};
use linmove_core::model::KeyringBackend;
use linmove_core::user_apply::{
    cleanup_lock_files, enforce_sensitive_permissions, refresh_desktop_caches,
    refresh_desktop_caches_with_path, rewrite_home_paths, rewrite_home_user_files,
};
use zeroize::{Zeroize, Zeroizing};

#[test]
fn rewrites_old_home_in_desktop_ssh_and_plasma_configs() {
    let tmp = tempfile::tempdir().unwrap();
    let ssh_cfg = tmp.path().join("config");
    fs::write(&ssh_cfg, "IdentityFile /home/alice/.ssh/id_ed25519\n").unwrap();
    assert!(rewrite_home_paths(&ssh_cfg, "/home/alice", "/home/bob").unwrap());
    assert_eq!(
        fs::read_to_string(&ssh_cfg).unwrap(),
        "IdentityFile /home/bob/.ssh/id_ed25519\n"
    );

    let desktop = tmp.path().join("app.desktop");
    fs::write(
        &desktop,
        "[Desktop Entry]\nExec=\"/home/alice/Applications/MyApp.AppImage\" --url=file:///home/alice/docs\nIcon=/home/alice/.local/share/icons/myapp.png\n",
    )
    .unwrap();
    assert!(rewrite_home_paths(&desktop, "/home/alice", "/home/bob").unwrap());
    assert_eq!(
        fs::read_to_string(&desktop).unwrap(),
        "[Desktop Entry]\nExec=\"/home/bob/Applications/MyApp.AppImage\" --url=file:///home/bob/docs\nIcon=/home/bob/.local/share/icons/myapp.png\n"
    );

    let plasma = tmp.path().join("plasma-org.kde.plasma.desktop-appletsrc");
    fs::write(
        &plasma,
        "[Wallpaper][org.kde.image][General]\nImage=file:///home/alice/Pictures/wall.jpg\n",
    )
    .unwrap();
    assert!(rewrite_home_paths(&plasma, "/home/alice", "/home/bob").unwrap());
    assert_eq!(
        fs::read_to_string(&plasma).unwrap(),
        "[Wallpaper][org.kde.image][General]\nImage=file:///home/bob/Pictures/wall.jpg\n"
    );
}

#[test]
fn rewrite_home_paths_respects_boundaries_and_does_not_corrupt_similar_prefixes() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("boundary.conf");
    let original = concat!(
        "Keep1=/home/alice2/data\n",
        "Keep2=/home/alice_old/bin\n",
        "Keep3=/home/alice-dev/work\n",
        "Keep4=/mnt/backup/home/alice/archive\n",
        "Rewrite1=/home/alice/.local/bin:/home/alice/bin\n",
        "Rewrite2=/home/alice"
    );
    fs::write(&file, original).unwrap();

    assert!(rewrite_home_paths(&file, "/home/alice", "/home/bob").unwrap());
    let updated = fs::read_to_string(&file).unwrap();
    assert_eq!(
        updated,
        concat!(
            "Keep1=/home/alice2/data\n",
            "Keep2=/home/alice_old/bin\n",
            "Keep3=/home/alice-dev/work\n",
            "Keep4=/mnt/backup/home/alice/archive\n",
            "Rewrite1=/home/bob/.local/bin:/home/bob/bin\n",
            "Rewrite2=/home/bob"
        )
    );

    // Calling a second time finds no remaining old_home references.
    assert!(!rewrite_home_paths(&file, "/home/alice", "/home/bob").unwrap());

    // Prefix that is already /home/alice2 must not be touched at all.
    let untouched = tmp.path().join("untouched.conf");
    fs::write(&untouched, "Dir=/home/alice2/docs\n").unwrap();
    assert!(!rewrite_home_paths(&untouched, "/home/alice", "/home/bob").unwrap());
    assert_eq!(
        fs::read_to_string(&untouched).unwrap(),
        "Dir=/home/alice2/docs\n"
    );
}

#[test]
fn rewrite_home_paths_preserves_permissions_and_refuses_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let script_cfg = tmp.path().join("custom.desktop");
    fs::write(&script_cfg, "Exec=/home/alice/bin/run\n").unwrap();
    fs::set_permissions(&script_cfg, fs::Permissions::from_mode(0o750)).unwrap();

    assert!(rewrite_home_paths(&script_cfg, "/home/alice", "/home/bob").unwrap());
    assert_eq!(
        fs::metadata(&script_cfg).unwrap().permissions().mode() & 0o777,
        0o750
    );

    let outside = tmp.path().join("outside_secret");
    fs::write(&outside, "Path=/home/alice/keep\n").unwrap();
    let link = tmp.path().join("evil.desktop");
    symlink(&outside, &link).unwrap();

    assert!(rewrite_home_paths(&link, "/home/alice", "/home/bob").is_err());
    assert_eq!(
        fs::read_to_string(&outside).unwrap(),
        "Path=/home/alice/keep\n"
    );
}

#[test]
fn rewrite_home_user_files_handles_configs_and_symlink_retargeting() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();

    fs::create_dir_all(home.join(".local/share/applications")).unwrap();
    fs::create_dir_all(home.join("Desktop")).unwrap();
    fs::create_dir_all(home.join(".ssh")).unwrap();
    fs::create_dir_all(home.join(".config")).unwrap();
    fs::create_dir_all(home.join("bin")).unwrap();

    fs::write(
        home.join(".local/share/applications/tool.desktop"),
        "Exec=/home/alice/bin/tool\n",
    )
    .unwrap();
    fs::write(
        home.join("Desktop/shortcut.desktop"),
        "Icon=/home/alice/.icons/tool.svg\n",
    )
    .unwrap();
    fs::write(
        home.join(".ssh/config"),
        "Host prod\n  IdentityFile /home/alice/.ssh/id_ed25519\n",
    )
    .unwrap();
    fs::write(
        home.join(".config/plasma-org.kde.plasma.desktop-appletsrc"),
        "image=/home/alice/wall.png\n",
    )
    .unwrap();
    symlink(
        "/home/alice/Documents/notes.md",
        home.join("bin/notes-link"),
    )
    .unwrap();
    // External system symlink (not pointing to old_home) is preserved safely.
    symlink("/usr/bin/env", home.join("bin/env-link")).unwrap();

    let count = rewrite_home_user_files(home, "/home/alice", "/home/bob").unwrap();
    assert_eq!(count, 5);

    assert_eq!(
        fs::read_to_string(home.join(".local/share/applications/tool.desktop")).unwrap(),
        "Exec=/home/bob/bin/tool\n"
    );
    assert_eq!(
        fs::read_to_string(home.join("Desktop/shortcut.desktop")).unwrap(),
        "Icon=/home/bob/.icons/tool.svg\n"
    );
    assert_eq!(
        fs::read_to_string(home.join(".ssh/config")).unwrap(),
        "Host prod\n  IdentityFile /home/bob/.ssh/id_ed25519\n"
    );
    assert_eq!(
        fs::read_to_string(home.join(".config/plasma-org.kde.plasma.desktop-appletsrc")).unwrap(),
        "image=/home/bob/wall.png\n"
    );
    assert_eq!(
        fs::read_link(home.join("bin/notes-link")).unwrap(),
        Path::new("/home/bob/Documents/notes.md")
    );
    assert_eq!(
        fs::read_link(home.join("bin/env-link")).unwrap(),
        Path::new("/usr/bin/env")
    );
}

#[test]
fn rewrite_home_user_files_rejects_escaping_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home_bob");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let outside_cfg = outside.join("config");
    fs::write(&outside_cfg, "IdentityFile /home/alice/.ssh/id_rsa\n").unwrap();

    // Escaping .ssh directory symlink must be rejected.
    symlink(&outside, home.join(".ssh")).unwrap();
    assert!(rewrite_home_user_files(&home, "/home/alice", "/home/bob").is_err());
    assert_eq!(
        fs::read_to_string(&outside_cfg).unwrap(),
        "IdentityFile /home/alice/.ssh/id_rsa\n"
    );

    // Traversal disguised inside an old_home symlink target must also be rejected.
    let home2 = tmp.path().join("home_bob2");
    fs::create_dir_all(&home2).unwrap();
    symlink("/home/alice/../../etc/passwd", home2.join("evil-link")).unwrap();
    assert!(rewrite_home_user_files(&home2, "/home/alice", "/home/bob").is_err());
}

#[test]
fn enforces_ssh_and_gnupg_permissions_and_preserves_authorized_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let ssh = tmp.path().join(".ssh");
    fs::create_dir_all(&ssh).unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(ssh.join("id_ed25519"), "PRIVATE").unwrap();
    fs::set_permissions(ssh.join("id_ed25519"), fs::Permissions::from_mode(0o644)).unwrap();

    fs::write(ssh.join("id_ed25519.pub"), "PUBLIC").unwrap();
    fs::set_permissions(
        ssh.join("id_ed25519.pub"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    fs::write(ssh.join("known_hosts"), "github.com ssh-ed25519 AAA\n").unwrap();
    fs::set_permissions(ssh.join("known_hosts"), fs::Permissions::from_mode(0o600)).unwrap();

    fs::write(ssh.join("config"), "Host *\n").unwrap();
    fs::set_permissions(ssh.join("config"), fs::Permissions::from_mode(0o644)).unwrap();

    let auth_keys_content = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIReceiverKey receiver@host\n";
    fs::write(ssh.join("authorized_keys"), auth_keys_content).unwrap();
    fs::set_permissions(
        ssh.join("authorized_keys"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();

    let gnupg = tmp.path().join(".gnupg");
    let priv_keys = gnupg.join("private-keys-v1.d");
    fs::create_dir_all(&priv_keys).unwrap();
    fs::set_permissions(&gnupg, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&priv_keys, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(gnupg.join("gpg.conf"), "use-agent\n").unwrap();
    fs::set_permissions(gnupg.join("gpg.conf"), fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(priv_keys.join("ABC123.key"), "KEYDATA").unwrap();
    fs::set_permissions(
        priv_keys.join("ABC123.key"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();

    enforce_sensitive_permissions(tmp.path()).unwrap();

    assert_eq!(
        fs::metadata(&ssh).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(ssh.join("id_ed25519"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(ssh.join("id_ed25519.pub"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(
        fs::metadata(ssh.join("known_hosts"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(
        fs::metadata(ssh.join("config"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(ssh.join("authorized_keys"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::read_to_string(ssh.join("authorized_keys")).unwrap(),
        auth_keys_content
    );

    assert_eq!(
        fs::metadata(&gnupg).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&priv_keys).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(gnupg.join("gpg.conf"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(priv_keys.join("ABC123.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn enforce_sensitive_permissions_rejects_symlink_escape() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();

    symlink(&outside, home.join(".gnupg")).unwrap();
    assert!(enforce_sensitive_permissions(&home).is_err());
    assert_eq!(
        fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
        0o755
    );
}

#[test]
fn cleanup_lock_files_removes_runtime_locks_without_following_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("home");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(root.join(".config/google-chrome/Default")).unwrap();
    fs::create_dir_all(root.join(".mozilla/firefox/abc.default")).unwrap();
    fs::create_dir_all(root.join(".local/share/Steam")).unwrap();
    fs::create_dir_all(root.join("projects/exporter")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // Chromium SingletonLock is typically a dangling symlink, SingletonSocket a Unix socket.
    symlink(
        "oldhost-1234",
        root.join(".config/google-chrome/SingletonLock"),
    )
    .unwrap();
    let _sock = UnixListener::bind(root.join(".config/google-chrome/SingletonSocket")).unwrap();
    fs::write(root.join(".config/google-chrome/SingletonCookie"), "").unwrap();
    fs::write(root.join(".config/google-chrome/Default/LOCK"), "").unwrap();
    fs::write(root.join(".mozilla/firefox/abc.default/.parentlock"), "").unwrap();
    fs::write(root.join(".local/share/Steam/steam.pipe"), "").unwrap();
    fs::write(root.join(".local/share/Steam/steam.pid"), "999").unwrap();
    fs::write(root.join(".local/share/Steam/runtime.lock"), "").unwrap();

    // Dev manifest lockfiles MUST NOT be removed.
    fs::write(root.join("projects/exporter/Cargo.lock"), "# cargo\n").unwrap();
    fs::write(root.join("projects/exporter/uv.lock"), "# uv\n").unwrap();

    // Symlinked directory pointing outside must NOT be traversed.
    fs::write(outside.join("app.lock"), "keep").unwrap();
    symlink(&outside, root.join("external_dir_link")).unwrap();

    let removed = cleanup_lock_files(&root).unwrap();
    assert_eq!(removed, 8);

    assert!(fs::symlink_metadata(root.join(".config/google-chrome/SingletonLock")).is_err());
    assert!(!root.join(".config/google-chrome/SingletonSocket").exists());
    assert!(!root.join(".config/google-chrome/SingletonCookie").exists());
    assert!(!root.join(".config/google-chrome/Default/LOCK").exists());
    assert!(!root
        .join(".mozilla/firefox/abc.default/.parentlock")
        .exists());
    assert!(!root.join(".local/share/Steam/steam.pipe").exists());
    assert!(!root.join(".local/share/Steam/steam.pid").exists());
    assert!(!root.join(".local/share/Steam/runtime.lock").exists());

    assert!(root.join("projects/exporter/Cargo.lock").is_file());
    assert!(root.join("projects/exporter/uv.lock").is_file());
    assert!(outside.join("app.lock").is_file());
}

#[test]
fn refresh_desktop_caches_is_best_effort_non_fatal() {
    let tmp = tempfile::tempdir().unwrap();
    let empty_bin = tmp.path().join("empty-bin");
    fs::create_dir_all(&empty_bin).unwrap();
    refresh_desktop_caches_with_path(Some(tmp.path()), Some(empty_bin.as_os_str()));
    refresh_desktop_caches();
}

#[test]
fn cross_keyring_emits_best_effort_browser_warning() {
    let warn = check_cross_keyring_warning(KeyringBackend::KWallet, KeyringBackend::GnomeKeyring);
    assert!(warn.is_some());
    let msg = warn.unwrap();
    assert!(
        msg.contains("Chromium") || msg.contains("Electron") || msg.contains("os_crypt"),
        "expected browser os_crypt note in warning: {msg}"
    );
    assert!(
        check_cross_keyring_warning(KeyringBackend::KWallet, KeyringBackend::KWallet).is_none()
    );
    assert!(
        check_cross_keyring_warning(KeyringBackend::GnomeKeyring, KeyringBackend::None).is_none()
    );
    assert!(check_cross_keyring_warning(KeyringBackend::None, KeyringBackend::KWallet).is_none());
}

#[test]
fn secret_entry_debug_redacts_secret_and_zeroizing_wipes() {
    let plaintext = b"super-secret-passphrase-123";
    let mut entry = SecretEntry {
        label: "GitHub Token".to_string(),
        attributes: BTreeMap::from([
            ("xdg:schema".to_string(), "org.example.Secret".to_string()),
            ("user".to_string(), "alice".to_string()),
        ]),
        secret: Zeroizing::new(plaintext.to_vec()),
    };

    let debug_str = format!("{entry:?}");
    assert!(debug_str.contains("GitHub Token"));
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains("super-secret-passphrase-123"));

    assert!(std::mem::needs_drop::<SecretEntry>());
    entry.zeroize();
    assert!(entry.secret.is_empty());

    let mut fixed = Zeroizing::new(*b"secret-bytes-123");
    fixed.zeroize();
    assert_eq!(&*fixed, &[0u8; 16]);
}

#[tokio::test]
async fn transfer_keyring_entries_round_trips_over_wire_and_redacts_store_debug() {
    let entries = vec![
        SecretEntry {
            label: "Chrome Safe Storage".to_string(),
            attributes: BTreeMap::from([
                ("application".to_string(), "chrome".to_string()),
                (
                    "xdg:schema".to_string(),
                    "chrome_libsecret_os_crypt_password_v2".to_string(),
                ),
            ]),
            secret: Zeroizing::new(b"chrome-key-material".to_vec()),
        },
        SecretEntry {
            label: "Binary Key".to_string(),
            attributes: BTreeMap::from([("type".to_string(), "blob".to_string())]),
            secret: Zeroizing::new(vec![0xff, 0x00, 0xfe, 0x42]),
        },
    ];

    let sender = InMemoryKeyringStore::with_entries(KeyringBackend::GnomeKeyring, entries);
    let receiver = InMemoryKeyringStore::new(KeyringBackend::KWallet);

    let sender_dbg = format!("{sender:?}");
    assert!(!sender_dbg.contains("chrome-key-material"));
    assert!(sender_dbg.contains("[REDACTED]"));

    let sender_dyn: &dyn KeyringStore = &sender;
    let receiver_dyn: &dyn KeyringStore = &receiver;
    assert_eq!(sender_dyn.backend(), KeyringBackend::GnomeKeyring);
    assert_eq!(receiver_dyn.backend(), KeyringBackend::KWallet);

    let summary = transfer_keyring_entries(sender_dyn, receiver_dyn)
        .await
        .unwrap();
    assert_eq!(summary.exported_count, 2);
    assert_eq!(summary.imported_count, 2);
    assert!(summary.warning.is_some());

    let imported = receiver.entries().await;
    assert_eq!(imported.len(), 2);
    assert_eq!(imported[0].label, "Chrome Safe Storage");
    assert_eq!(imported[0].secret.as_slice(), b"chrome-key-material");
    assert_eq!(imported[1].secret.as_slice(), &[0xff, 0x00, 0xfe, 0x42]);

    // Re-importing over the wire should be idempotent (replace by attributes, no duplicates).
    let (mut tx, mut rx) = tokio::io::duplex(4096);
    let (sent, recv) = tokio::try_join!(
        send_keyring_entries(&sender, &mut tx),
        receive_keyring_entries(&receiver, &mut rx),
    )
    .unwrap();
    assert_eq!(sent, 2);
    assert_eq!(recv, 2);
    assert_eq!(receiver.entries().await.len(), 2);
}

#[tokio::test]
async fn secret_service_store_rejects_none_backend() {
    let err = SecretServiceStore::connect(KeyringBackend::None)
        .await
        .unwrap_err();
    assert!(matches!(err, KeyringError::NoBackend));
}

#[tokio::test]
async fn wire_keyring_rejects_oversized_or_corrupt_frames() {
    let receiver = InMemoryKeyringStore::new(KeyringBackend::KWallet);
    let mut corrupt = std::io::Cursor::new(vec![0xff, 0xff, 0xff, 0xff]);
    let err = receive_keyring_entries(&receiver, &mut corrupt)
        .await
        .unwrap_err();
    assert!(matches!(err, KeyringError::WireProtocol(_)));
}
