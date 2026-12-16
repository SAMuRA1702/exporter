# LinMove Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven-development (recommended) or executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build **LinMove** (`linmove`), a native Linux desktop wizard and headless CLI application (Tauri v2: Rust + React/TypeScript) for zero-setup, secure, resumable, cross-distro laptop migration over LAN with full transactional rollback.

**Architecture:** A Cargo workspace splits the Rust backend into three focused units: `crates/linmove-core` (zero-GUI library containing models, discovery, TLS 1.3 + SPAKE2 transport, chunked `BLAKE3`/`zstd` transfer engine, OS/DE/App/Hardware profilers, smart diff, keyring bridge, and transaction/rollback engine), `crates/linmove-helper` (tiny standalone privileged binary invoked via `pkexec` with strict typed JSON over `stdin`), and `src-tauri` (thin Tauri v2 IPC shell + pre-GTK headless CLI dispatcher for `linmove rollback` and `linmove resume-online`). The React/TypeScript/Vite frontend in `src/` renders the 5-step wizard, Receiver confirmation, diff viewers, and RU/EN localization.

**Tech Stack:** Rust (2021 edition, `tokio`, `rustls`, `rcgen`, `spake2`, `mdns-sd`, `blake3`, `zstd`, `serde`, `toml`, `zbus`, `oo7`, `zeroize`, `clap`, `nix`), Tauri v2, React 19, TypeScript, Vite, Vitest + React Testing Library.

**Spec:** `docs/superpowers/specs/2026-12-15-linmove-design.md`

## Global Constraints

- **Target repository & binary:** `/home/fh/Projects/exporter`, product name `LinMove`, CLI/app binary `linmove`, privileged helper `/usr/libexec/linmove-helper`.
- **Platform:** Linux `x86_64` (future `aarch64`), Wayland and X11; headless CLI subcommands (`rollback`, `resume-online`) MUST execute without `$DISPLAY` or `$WAYLAND_DISPLAY`.
- **Privilege boundaries:** Sender NEVER requests `root` and NEVER reads `/etc/NetworkManager/system-connections/`. Receiver runs GUI and user-layer transfer strictly as an unprivileged user; elevation happens at most once for opted-in system items via `pkexec /usr/libexec/linmove-helper` (`.deb`/`.rpm`) or generated `~/linmove-system-apply.sh` (`0700`, `AppImage` or missing Polkit agent).
- **No SSH/rsync dependency:** Network discovery (`_linmove._tcp.local.`, `41790/udp`) and transport (`41791/tcp`) are built into `linmove`.
- **Security & secrecy:** 6-digit ephemeral PIN with TTL and max 5 failed attempts before reset; SPAKE2 bound to peer TLS 1.3 certificate fingerprints; receiver OS password NEVER enters the sender or network; secrets/passwords live only in `zeroize` RAM buffers and never hit logs, backups, or journals.
- **Free space check:** Receiver checks `statvfs` and blocks start if available bytes `< selected_bytes + backup_estimate_bytes + max(5% of selected_bytes, 2 GiB)`.
- **File safety:** Preserve `+x`, `mtime`, and relative symlinks; reject path traversal (`..`) and symlink escapes outside `$HOME`; never overwrite `~/.ssh/authorized_keys`; always exclude caches, lock files, and hardware-bound configs.
- **Transfer chunks & checkpoints:** 4 MiB chunks for files `> 16 MiB`; `BLAKE3` verification; session checkpoints in `~/.local/state/linmove/sessions/<session_id>.json`.
- **Localization:** Russian (`ru`) default, English (`en`) switchable at runtime.
- **Packaging:** `.deb`, `.rpm`, `AppImage` (~12–15 MB target).

## Review Focus

1. **Path traversal & symlink escape from a compromised/buggy sender** — a relative path containing `..` or writing through an incoming symlink pointing to `/etc` must be rejected before creating or opening any target file outside `$HOME` (pinned in Task 2).
2. **Disk space exhaustion due to backup overhead on a non-empty receiver** — when free space covers `selected_bytes + 5%` (`>= 2 GiB`) but NOT `backup_estimate_bytes` for overwritten files, start must be blocked with exact shortfall bytes (pinned in Task 2).
3. **PIN brute-force and MITM certificate substitution during pairing** — 5 failed PIN attempts must invalidate/rotate the PIN, and a valid PIN paired with mismatched TLS certificate fingerprints must fail channel-binding verification (pinned in Task 3).
4. **Source file mutated between interrupted transfer and resume** — if a file's `size` or `mtime` changed on the sender after a checkpoint was saved, resume must discard cached chunk progress for that file and re-transfer from byte 0 rather than producing a corrupted hybrid file (pinned in Task 4).
5. **Command/argument injection into `linmove-helper`** — malformed package names (`vim; rm -rf /`), newline-injected `/etc/hosts` entries, or non-network CUPS URIs (`file:///etc/shadow`) in the JSON plan must be rejected by strict allowlist validation before executing any external command or file write (pinned in Task 8).

---

## File Structure

```text
/home/fh/Projects/exporter/
├── Cargo.toml                                # Workspace root: linmove-core, linmove-helper, src-tauri
├── package.json                              # Frontend scripts (dev, build, test, tauri)
├── vite.config.ts                            # Vite + Vitest config
├── tsconfig.json                             # Strict TypeScript config
├── packaging/
│   └── polkit/
│       └── org.linmove.helper.policy         # Polkit action for /usr/libexec/linmove-helper
├── crates/
│   ├── linmove-core/
│   │   ├── Cargo.toml
│   │   ├── data/
│   │   │   └── packages-map.toml             # Declarative apt <-> dnf <-> pacman package map
│   │   └── src/
│   │       ├── lib.rs                        # Public crate exports
│   │       ├── model.rs                      # Shared wire/plan/profile/journal types
│   │       ├── safety.rs                     # Quarantine rules, path guard, statvfs, running-app check
│   │       ├── discovery.rs                  # mDNS + UDP broadcast + firewalld/ufw detector
│   │       ├── crypto.rs                     # Ephemeral TLS 1.3 + SPAKE2 + 6-digit PIN manager
│   │       ├── framing.rs                    # Length-prefixed async binary frames + adaptive zstd
│   │       ├── transfer.rs                   # Chunked BLAKE3 sender/receiver + persistent resume
│   │       ├── os_adapter.rs                 # apt / dnf / pacman / Generic parsers + cross-distro mapper
│   │       ├── de_adapter.rs                 # KDE Plasma / GNOME / Generic + staging/dconf
│   │       ├── apps_adapter.rs               # Flatpak / AppImage / Snap profilers
│   │       ├── hardware.rs                   # PCI GPU + driver + Secure Boot advisor
│   │       ├── diff.rs                       # SmartDiffEngine (Sender + Receiver -> MigrationPlan)
│   │       ├── user_apply.rs                 # Path rewriter, lock cleanup, chmod 700/600, desktop cache
│   │       ├── keyring.rs                    # Local Secret Service / KWallet D-Bus bridge (zeroize)
│   │       ├── privileged.rs                 # Helper plan validator, pkexec vs AppImage script runner
│   │       ├── rollback.rs                   # User+System transaction journal, full rollback, TTY script
│   │       └── offline.rs                    # Online reachability check + pending-online queue
│   └── linmove-helper/
│       ├── Cargo.toml
│       └── src/
│           ├── main.rs                       # Stdin JSON reader -> strict validator -> executor/rollback
│           ├── hosts.rs                      # /etc/hosts diff & merge (# Added by LinMove)
│           ├── cups.rs                       # Network CUPS printer apply/rollback
│           ├── system_ops.rs                 # Packages, repos, groups, sysctl/ntsync, NM tweaks
│           └── gpu.rs                        # GPU driver install + /etc/modprobe.d backup + initramfs rollback
├── src-tauri/
│   ├── Cargo.toml
│   ├── tauri.conf.json                       # Bundle config (.deb, .rpm, AppImage)
│   └── src/
│       ├── main.rs                           # Headless CLI (rollback, resume-online) BEFORE Tauri init
│       ├── cli.rs                            # CLI command handlers (TTY safe)
│       ├── state.rs                          # AppState holding discovery, pairing, transfer handles
│       └── commands.rs                       # Typed Tauri IPC commands + progress event emitters
└── src/
    ├── main.tsx
    ├── App.tsx                               # 5-step wizard shell + theme + language toggle
    ├── styles/tokens.css                     # Light/dark system-aware CSS tokens
    ├── i18n/
    │   ├── index.ts                          # RU (default) / EN lookup & hook
    │   ├── ru.json
    │   └── en.json
    ├── api/tauri.ts                          # Strongly typed wrappers over Tauri invoke/listen
    ├── store/wizardStore.ts                  # Wizard state machine & step transitions
    └── screens/
        ├── RoleDiscoveryScreen.tsx           # Screen 1: Role, LAN peers, firewall banner, Resume/Rollback
        ├── PairingScreen.tsx                 # Screen 2: 6-digit PIN display/input + SPAKE2 status
        ├── PlanScreen.tsx                    # Screen 3: Sender plan editor + Receiver confirm view
        ├── TransferScreen.tsx                # Screen 4: Live progress, ETA, pause/resume, script modal
        └── SummaryScreen.tsx                 # Screen 5: Verification report, Rollback CTA, TTY hint
```

---

## Phase 1 — Core Workspace, Safety, Secure Transport & Resumable Transfer

### Task 1: Workspace Scaffold, Toolchain Verification & Shared Domain Models

**Files:**
- Create: `Cargo.toml`
- Create: `crates/linmove-core/Cargo.toml`
- Create: `crates/linmove-core/src/lib.rs`
- Create: `crates/linmove-core/src/model.rs`
- Create: `crates/linmove-helper/Cargo.toml`
- Create: `crates/linmove-helper/src/main.rs`
- Test: `crates/linmove-core/tests/model_roundtrip.rs`

**Interfaces:**
- Consumes: none (foundation task)
- Produces (`linmove_core::model`):
  - `Role { Sender, Receiver }`
  - `DistroFamily { DebianApt, FedoraDnf, ArchPacman, Generic }`
  - `DeKind { KdePlasma { major: u8 }, Gnome, Generic }`
  - `FirewallStatus { Open, Blocked { backend: String, missing_ports: Vec<String>, fix_command: String }, Unknown }`
  - `SystemProfile { hostname, username, home_dir, distro_id, version_codename, distro_family, de, free_bytes, packages, aur_packages, flatpaks, appimages, snaps, printers, gpus, secure_boot, keyring_backend, firewall }`
  - `MigrationPlan`, `TransferItem`, `SystemOpsPlan`, `SessionCheckpoint`, `TransactionJournal`, `PendingOnlinePlan`

- [ ] **Step 1: Verify Linux build toolchain prerequisites**

Run:
```bash
rustc --version && cargo --version && node --version && pkg-config --modversion webkit2gtk-4.1 gtk+-3.0
```
Expected: All tools report installed versions. *(Note: on a fresh Debian/Ubuntu host without Rust or WebKitGTK dev headers, install `rustup` and `build-essential pkg-config libssl-dev libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev patchelf` before building `src-tauri`; `crates/linmove-core` and `crates/linmove-helper` require only `rustc`/`cargo` and `build-essential`.)*

- [ ] **Step 2: Create Cargo workspace manifests and stub crates (`linmove-core`, `linmove-helper`)**

Create root `Cargo.toml` with `members = ["crates/linmove-core", "crates/linmove-helper"]` (`src-tauri` added in Task 10 so Phase 1–3 tests run without WebKitGTK), plus `crates/linmove-core/Cargo.toml` and `crates/linmove-helper/Cargo.toml`.

- [ ] **Step 3: Write the failing model round-trip test**

In `crates/linmove-core/tests/model_roundtrip.rs`:
```rust
use linmove_core::model::{DeKind, DistroFamily, FirewallStatus, MigrationPlan, Role, SystemProfile};

#[test]
fn system_profile_and_plan_roundtrip_json() {
    let profile = SystemProfile::sample_for_test(DistroFamily::DebianApt, DeKind::KdePlasma { major: 6 });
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
```

- [ ] **Step 4: Run test to verify it fails**

Run: `cargo test -p linmove-core --test model_roundtrip`
Expected: FAIL (missing types in `linmove_core::model`).

- [ ] **Step 5: Implement `crates/linmove-core/src/model.rs` and export from `lib.rs`**

Define all `Serialize`/`Deserialize`/`Debug`/`Clone`/`PartialEq` structs and enums listed in `Produces`, using `#[serde(rename_all = "snake_case")]` for wire compatibility with TypeScript. Include `#[cfg(any(test, feature = "test-helpers"))]` helper `SystemProfile::sample_for_test` and `MigrationPlan::empty`.

- [ ] **Step 6: Run test to verify it passes**

Run: `cargo test -p linmove-core --test model_roundtrip`
Expected: PASS (1 passed).

- [ ] **Step 7: Commit**

```bash
git add Cargo.toml crates/linmove-core crates/linmove-helper
git commit -m "chore: scaffold Cargo workspace and core domain models"
```

---

### Task 2: Quarantine Filter, Path Traversal Guard, Home Scanner & Free Space Validator

**Files:**
- Create: `crates/linmove-core/src/safety.rs`
- Modify: `crates/linmove-core/src/lib.rs`
- Test: `crates/linmove-core/tests/safety_tests.rs`

**Interfaces:**
- Consumes: `linmove_core::model::TransferItem`
- Produces (`linmove_core::safety`):
  - `pub enum ExcludeReason { Cache, LockFile, AuthKeys, HardwareQuarantine, Trash }`
  - `pub fn check_excluded(rel_path: &Path) -> Option<ExcludeReason>`
  - `pub fn validate_target_path(home_dir: &Path, rel_path: &Path) -> Result<PathBuf, SafetyError>`
  - `pub fn scan_home_directories(home_dir: &Path) -> Result<Vec<HomeEntry>, SafetyError>`
  - `pub fn check_free_space(available_bytes: u64, selected_bytes: u64, backup_estimate_bytes: u64) -> Result<(), SpaceError>`
  - `pub fn detect_running_locked_apps(proc_root: &Path, selected_app_ids: &[String]) -> Vec<RunningAppWarning>`

- [ ] **Step 1: Write the failing tests (including Review Focus #1 and #2)**

In `crates/linmove-core/tests/safety_tests.rs`:
```rust
use linmove_core::safety::*;
use std::path::Path;

#[test]
fn quarantine_and_always_excluded_rules_match_spec() {
    assert_eq!(check_excluded(Path::new(".ssh/authorized_keys")), Some(ExcludeReason::AuthKeys));
    assert_eq!(check_excluded(Path::new(".config/kwinoutputconfig.json")), Some(ExcludeReason::HardwareQuarantine));
    assert_eq!(check_excluded(Path::new(".config/monitors.xml")), Some(ExcludeReason::HardwareQuarantine));
    assert_eq!(check_excluded(Path::new(".config/pulse/1234-default-sink")), Some(ExcludeReason::HardwareQuarantine));
    assert_eq!(check_excluded(Path::new(".config/google-chrome/SingletonLock")), Some(ExcludeReason::LockFile));
    assert_eq!(check_excluded(Path::new(".local/share/Steam/steam.pipe")), Some(ExcludeReason::LockFile));
    assert_eq!(check_excluded(Path::new(".cache/thumbnails/a.png")), Some(ExcludeReason::Cache));
    assert_eq!(check_excluded(Path::new(".ssh/id_ed25519")), None);
}

#[test]
fn review_focus_rejects_path_traversal_and_symlink_escape() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home_user");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, home.join("escape_link")).unwrap();

    assert!(validate_target_path(&home, Path::new("../../etc/cron.d/pwn")).is_err());
    assert!(validate_target_path(&home, Path::new("/etc/passwd")).is_err());
    assert!(validate_target_path(&home, Path::new("escape_link/evil.txt")).is_err());
    assert!(validate_target_path(&home, Path::new("Projects/app/main.rs")).is_ok());
}

#[test]
fn review_focus_free_space_includes_backup_overhead_and_min_2gib_reserve() {
    let gib = 1024 * 1024 * 1024u64;
    // 10 GiB selected + 2 GiB min reserve = 12 GiB; add 3 GiB backup -> needs 15 GiB
    assert!(check_free_space(14 * gib, 10 * gib, 3 * gib).is_err());
    assert!(check_free_space(15 * gib, 10 * gib, 3 * gib).is_ok());
    // 100 GiB selected -> 5% reserve is 5 GiB (> 2 GiB)
    assert!(check_free_space(104 * gib, 100 * gib, 0).is_err());
    assert!(check_free_space(105 * gib, 100 * gib, 0).is_ok());
}

#[test]
fn detects_running_browsers_and_messengers_from_proc_fixture() {
    let proc_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(proc_dir.path().join("1234")).unwrap();
    std::fs::write(proc_dir.path().join("1234/comm"), "chrome\n").unwrap();
    let warnings = detect_running_locked_apps(proc_dir.path(), &["google-chrome".into(), "firefox".into()]);
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].app_id, "google-chrome");
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p linmove-core --test safety_tests`
Expected: FAIL (`safety` module not found).

- [ ] **Step 3: Implement `crates/linmove-core/src/safety.rs`**

Implement all 5 public functions:
- `check_excluded`: match all spec exclusions (`~/.cache/`, `~/.var/app/*/cache/`, `~/.local/share/Trash/`, `.Xauthority`, `.ICEauthority`, `.dbus/`, `.ssh/authorized_keys`, `SingletonLock`, `SingletonSocket`, `SingletonCookie`, `*.lock`, `LOCK`, `steam.pipe`, `steam.pid`, `kwinoutputconfig.json`, `monitors.xml`, PipeWire/WirePlumber PCI/USB/MAC hardware configs, `.config/pulse/*`).
- `validate_target_path`: reject absolute paths and `Component::ParentDir`; walk existing ancestor prefixes via `fs::canonicalize` to ensure no symlink resolves outside canonical `home_dir`.
- `scan_home_directories`: dynamically enumerate non-empty visible user directories and recognized dotfiles in `$HOME` (no hardcoded personal directory names), skipping excluded entries while computing sizes.
- `check_free_space`: compute `reserve = max(selected_bytes / 20, 2 * 1024^3)`; require `available_bytes >= selected_bytes + backup_estimate_bytes + reserve`.
- `detect_running_locked_apps`: scan `<proc_root>/<pid>/comm` and `cmdline` against known SQLite/LevelDB app process names (`chrome`, `chromium`, `firefox`, `telegram-desktop`, `discord`, `steam`).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p linmove-core --test safety_tests`
Expected: PASS (4 passed).

- [ ] **Step 5: Commit**

```bash
git add crates/linmove-core/src/safety.rs crates/linmove-core/src/lib.rs crates/linmove-core/tests/safety_tests.rs
git commit -m "feat(core): add quarantine rules, path traversal guard, home scanner, and space check"
```

---

### Task 3: LAN Discovery, Firewall Detector & Secure Channel (TLS 1.3 + SPAKE2 + 6-digit PIN)

**Files:**
- Create: `crates/linmove-core/src/discovery.rs`
- Create: `crates/linmove-core/src/crypto.rs`
- Modify: `crates/linmove-core/src/lib.rs`
- Test: `crates/linmove-core/tests/crypto_discovery_tests.rs`

**Interfaces:**
- Consumes: `linmove_core::model::{FirewallStatus, Role, SystemProfile}`
- Produces:
  - `linmove_core::discovery`:
    - `pub const MDNS_SERVICE_TYPE: &str = "_linmove._tcp.local.";`
    - `pub const DISCOVERY_UDP_PORT: u16 = 41790;`
    - `pub const TRANSFER_TCP_PORT: u16 = 41791;`
    - `pub fn parse_firewalld_ports(active: bool, open_ports_stdout: &str) -> FirewallStatus`
    - `pub fn parse_ufw_status(stdout: &str) -> FirewallStatus`
    - `pub fn detect_firewall_status() -> FirewallStatus`
    - `pub struct LanDiscovery` (`advertise`, `browse`, `manual_peer`)
  - `linmove_core::crypto`:
    - `pub struct PinGate` (`new(ttl: Duration)`, `current_pin(&self) -> &str`, `record_failure(&mut self) -> PinGateOutcome`)
    - `pub fn generate_ephemeral_cert() -> Result<(CertifiedKey, [u8; 32]), CryptoError>`
    - `pub async fn pair_as_receiver(stream: TcpStream, pin_gate: Arc<Mutex<PinGate>>) -> Result<PairedChannel, CryptoError>`
    - `pub async fn pair_as_sender(stream: TcpStream, pin: &str) -> Result<PairedChannel, CryptoError>`

- [ ] **Step 1: Write the failing tests (including Review Focus #3)**

In `crates/linmove-core/tests/crypto_discovery_tests.rs`:
```rust
use linmove_core::crypto::*;
use linmove_core::discovery::*;
use linmove_core::model::FirewallStatus;
use std::time::Duration;

#[test]
fn review_focus_pin_gate_rotates_after_five_failures() {
    let mut gate = PinGate::new(Duration::from_secs(300));
    let initial = gate.current_pin().to_string();
    assert_eq!(initial.len(), 6);
    assert!(initial.chars().all(|c| c.is_ascii_digit()));
    for i in 0..4u8 {
        assert_eq!(gate.record_failure(), PinGateOutcome::RetryAllowed { remaining: 4 - i });
    }
    assert_eq!(gate.record_failure(), PinGateOutcome::Rotated);
    assert_ne!(gate.current_pin(), initial);
}

#[tokio::test]
async fn review_focus_spake2_tls_succeeds_and_rejects_cert_binding_mismatch() {
    // 1. Loopback TLS 1.3 + SPAKE2 with matching PIN succeeds and returns identical session key
    // 2. Wrong PIN fails handshake and decrements PinGate attempts
    // 3. Valid PIN with tampered peer cert fingerprint in channel-binding MAC fails verification
    let (a, b) = run_loopback_pairing_valid_pin().await.unwrap();
    assert_eq!(a.session_id_seed(), b.session_id_seed());
    assert!(run_loopback_pairing_wrong_pin().await.is_err());
    assert!(verify_channel_binding(&[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32]).is_err());
}

#[test]
fn firewall_parsers_detect_blocked_41791_tcp_and_41790_udp() {
    let blocked = parse_firewalld_ports(true, "22/tcp 5353/udp");
    assert!(matches!(blocked, FirewallStatus::Blocked { .. }));
    let open = parse_firewalld_ports(true, "41791/tcp 41790/udp");
    assert_eq!(open, FirewallStatus::Open);

    let ufw_blocked = parse_ufw_status("Status: active\n22/tcp ALLOW Anywhere\n");
    assert!(matches!(ufw_blocked, FirewallStatus::Blocked { .. }));
    let ufw_inactive = parse_ufw_status("Status: inactive\n");
    assert_eq!(ufw_inactive, FirewallStatus::Open);
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p linmove-core --test crypto_discovery_tests`
Expected: FAIL (`crypto`/`discovery` modules missing).

- [ ] **Step 3: Implement `crates/linmove-core/src/crypto.rs` and `crates/linmove-core/src/discovery.rs`**

- `crypto.rs`: Generate ephemeral self-signed ECDSA P-256 certs (`rcgen`), establish TLS 1.3 via `tokio-rustls` (custom verifier accepting ephemeral peer cert so SPAKE2 authenticates it), extract SHA-256 fingerprints of both certs, run `spake2::Ed25519Group` using `Zeroizing<String>` PIN + identity context containing both fingerprints (sorted/role-tagged), exchange explicit key-confirmation BLAKE3 keyed MACs bound to both cert fingerprints (`verify_channel_binding`). Enforce `PinGate` TTL (5 min) and max 5 failures → auto-rotate PIN.
- `discovery.rs`: `mdns-sd` announcer/browser for `_linmove._tcp.local.` with TXT records (`role`, `hostname`, `distro`, `de`, `free_gb`), UDP broadcast beacon/listener on `41790/udp`, manual `SocketAddr` builder (`41791/tcp`), plus `firewalld`/`ufw` status detection returning exact ready-to-run open-port command (`sudo firewall-cmd --add-port=41791/tcp --add-port=41790/udp` or `sudo ufw allow 41791/tcp && sudo ufw allow 41790/udp`).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p linmove-core --test crypto_discovery_tests`
Expected: PASS (3 passed).

- [ ] **Step 5: Commit**

```bash
git add crates/linmove-core/src/crypto.rs crates/linmove-core/src/discovery.rs crates/linmove-core/src/lib.rs crates/linmove-core/tests/crypto_discovery_tests.rs
git commit -m "feat(core): implement LAN discovery, firewall detector, and TLS 1.3 + SPAKE2 pairing"
```

---

### Task 4: Binary Framing, Adaptive `zstd`, Chunked `BLAKE3` Transfer & Persistent Resume

**Files:**
- Create: `crates/linmove-core/src/framing.rs`
- Create: `crates/linmove-core/src/transfer.rs`
- Modify: `crates/linmove-core/src/lib.rs`
- Test: `crates/linmove-core/tests/transfer_resume_tests.rs`

**Interfaces:**
- Consumes: `linmove_core::model::SessionCheckpoint`, `linmove_core::safety::{check_excluded, validate_target_path}`
- Produces:
  - `linmove_core::framing`:
    - `pub const CHUNK_SIZE: usize = 4 * 1024 * 1024;`
    - `pub const CHUNK_THRESHOLD: u64 = 16 * 1024 * 1024;`
    - `pub fn should_compress(path: &Path, sample: &[u8]) -> bool`
    - `pub enum WireFrame { Hello, FileMeta, Chunk, Ack, Pause, Resume, Done, Error }`
    - `pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: &WireFrame) -> io::Result<()>`
    - `pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<WireFrame>`
  - `linmove_core::transfer`:
    - `pub struct TransferProgress { bytes_done, total_bytes, files_done, total_files, speed_bps, current_path }`
    - `pub async fn run_sender(...) -> Result<TransferSummary, TransferError>`
    - `pub async fn run_receiver(...) -> Result<TransferSummary, TransferError>`

- [ ] **Step 1: Write the failing tests (including Review Focus #4)**

In `crates/linmove-core/tests/transfer_resume_tests.rs`:
```rust
use linmove_core::framing::should_compress;
use linmove_core::transfer::*;
use std::path::Path;

#[test]
fn adaptive_zstd_skips_incompressible_extensions_and_high_entropy() {
    assert!(!should_compress(Path::new("video.mp4"), b"hello hello hello"));
    assert!(!should_compress(Path::new("app.AppImage"), b"hello hello hello"));
    assert!(!should_compress(Path::new("archive.zst"), b"hello hello hello"));
    assert!(should_compress(Path::new("notes.txt"), &vec![b'a'; 4096]));
    let high_entropy: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8).collect();
    assert!(!should_compress(Path::new("blob.bin"), &high_entropy));
}

#[tokio::test]
async fn loopback_transfer_resumes_after_drop_and_preserves_metadata() {
    // Creates > 16 MiB file (20 MiB) + executable script (+x) + relative symlink
    // Drops connection after 2 chunks (8 MiB), restarts sender/receiver with same session_id
    // Asserts: resumed transfer sends only remaining chunks, final BLAKE3 matches,
    // script has mode 0o755, symlink target preserved, mtime preserved.
}

#[tokio::test]
async fn review_focus_source_file_modified_before_resume_invalidates_checkpoint() {
    // Transfers 1 chunk of a 20 MiB file, aborts, mutates bytes + mtime of source file,
    // resumes session -> asserts receiver discards stale partial file, re-transfers from byte 0,
    // and final destination BLAKE3 equals the NEW source file's BLAKE3.
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p linmove-core --test transfer_resume_tests`
Expected: FAIL (`framing`/`transfer` modules missing).

- [ ] **Step 3: Implement `framing.rs` and `transfer.rs`**

- `framing.rs`: length-prefixed (`u32` big-endian, capped at 8 MiB max frame) binary codec with `zstd` level 3 compression when `should_compress` returns `true` (skipping `.zip`, `.gz`, `.zst`, `.xz`, `.mp4`, `.mkv`, `.jpg`, `.png`, `.pak`, `.vpk`, `.AppImage` and Shannon entropy `> 7.5` bits/byte).
- `transfer.rs`: writes incoming files to `<target>.linmove.part` after `validate_target_path`, tracks per-file `(size, mtime_secs, completed_chunks, chunk_hashes)` in `~/.local/state/linmove/sessions/<session_id>.json`, verifies whole-file `BLAKE3` before atomic `rename`, backs up overwritten files into `~/.linmove-backup/<session_id>/`, restores `+x` mode, `mtime`, and relative symlinks, and handles `Pause`/`Resume` control signals via `tokio::sync::watch`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p linmove-core --test transfer_resume_tests`
Expected: PASS (3 passed).

- [ ] **Step 5: Commit**

```bash
git add crates/linmove-core/src/framing.rs crates/linmove-core/src/transfer.rs crates/linmove-core/src/lib.rs crates/linmove-core/tests/transfer_resume_tests.rs
git commit -m "feat(core): implement chunked BLAKE3/zstd transfer engine with persistent resume"
```

---

## Phase 2 — Profilers, Cross-Distro Smart Diff, DE/Apps & User-Layer Apply

### Task 5: OS Adapters (`apt`, `dnf`, `pacman`, `Generic`) & Cross-Distro Package Mapper

**Files:**
- Create: `crates/linmove-core/data/packages-map.toml`
- Create: `crates/linmove-core/src/os_adapter.rs`
- Modify: `crates/linmove-core/src/lib.rs`
- Test: `crates/linmove-core/tests/os_adapter_tests.rs`

**Interfaces:**
- Consumes: `linmove_core::model::DistroFamily`
- Produces (`linmove_core::os_adapter`):
  - `pub struct PackageDiff { pub install_native: Vec<String>, pub install_aur: Vec<String>, pub mapped_cross_distro: Vec<MappedPackage>, pub unmapped: Vec<String>, pub third_party_repos: Vec<ThirdPartyRepoDecision> }`
  - `pub fn parse_os_release(content: &str) -> OsReleaseInfo`
  - `pub fn filter_manual_packages(family: DistroFamily, raw_lines: &[String]) -> Vec<String>`
  - `pub fn evaluate_apt_repos(sender: &OsReleaseInfo, receiver: &OsReleaseInfo, repos: &[RepoSource]) -> Vec<ThirdPartyRepoDecision>`
  - `pub fn diff_packages(sender_family: DistroFamily, receiver_family: DistroFamily, sender_pkgs: &[String], sender_aur: &[String], receiver_pkgs: &[String]) -> PackageDiff`
  - `pub fn probe_local_os() -> Result<OsProbeResult, OsError>`

- [ ] **Step 1: Write the failing tests**

In `crates/linmove-core/tests/os_adapter_tests.rs`:
```rust
use linmove_core::model::DistroFamily;
use linmove_core::os_adapter::*;

#[test]
fn filters_kernel_drivers_and_de_metapackages_per_distro() {
    let apt_raw = vec!["linux-image-6.8.0".into(), "nvidia-driver-550".into(), "kubuntu-desktop".into(), "ripgrep".into(), "git".into()];
    assert_eq!(filter_manual_packages(DistroFamily::DebianApt, &apt_raw), vec!["ripgrep", "git"]);
}

#[test]
fn cross_distro_mapper_translates_known_packages_and_lists_unmapped() {
    let diff = diff_packages(
        DistroFamily::DebianApt,
        DistroFamily::ArchPacman,
        &["build-essential".into(), "fd-find".into(), "python3-pip".into(), "obscure-custom-pkg".into()],
        &[],
        &["python-pip".into()],
    );
    assert!(diff.mapped_cross_distro.iter().any(|m| m.source == "build-essential" && m.target == "base-devel"));
    assert!(diff.mapped_cross_distro.iter().any(|m| m.source == "fd-find" && m.target == "fd"));
    // python-pip already on receiver -> omitted
    assert!(!diff.mapped_cross_distro.iter().any(|m| m.target == "python-pip"));
    assert_eq!(diff.unmapped, vec!["obscure-custom-pkg"]);
}

#[test]
fn apt_third_party_repos_auto_transfer_only_when_id_and_codename_match() {
    let neon = parse_os_release("ID=neon\nVERSION_CODENAME=noble\n");
    let ubuntu = parse_os_release("ID=ubuntu\nVERSION_CODENAME=noble\n");
    let repos = vec![RepoSource { name: "docker.sources".into(), uri: "https://download.docker.com".into() }];
    assert!(evaluate_apt_repos(&neon, &neon, &repos)[0].auto_transfer);
    assert!(!evaluate_apt_repos(&neon, &ubuntu, &repos)[0].auto_transfer);
}

#[test]
fn arch_splits_official_and_aur_packages() {
    let diff = diff_packages(
        DistroFamily::ArchPacman,
        DistroFamily::ArchPacman,
        &["neovim".into(), "htop".into()],
        &["visual-studio-code-bin".into()],
        &["htop".into()],
    );
    assert_eq!(diff.install_native, vec!["neovim"]);
    assert_eq!(diff.install_aur, vec!["visual-studio-code-bin"]);
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p linmove-core --test os_adapter_tests`
Expected: FAIL (`os_adapter` missing).

- [ ] **Step 3: Create `crates/linmove-core/data/packages-map.toml` and implement `os_adapter.rs`**

Populate `packages-map.toml` with canonical cross-distro mappings (dev toolchains, compilers, CLI tools, archives, multimedia, gaming, Kvantum, FUSE) across `apt`, `dnf`, `pacman`. Implement parsers for `apt-mark showmanual`, `dnf repoquery --userinstalled`, `pacman -Qqen` / `pacman -Qqem`, plus base-system/kernel/GPU/DE-metapackage denylists and `ID` + `VERSION_CODENAME` repo safety checks.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p linmove-core --test os_adapter_tests`
Expected: PASS (4 passed).

- [ ] **Step 5: Commit**

```bash
git add crates/linmove-core/data/packages-map.toml crates/linmove-core/src/os_adapter.rs crates/linmove-core/src/lib.rs crates/linmove-core/tests/os_adapter_tests.rs
git commit -m "feat(core): add apt/dnf/pacman OS adapters and cross-distro package mapper"
```

---

### Task 6: DE Adapters, App Ecosystems, Hardware Advisor & `SmartDiffEngine`

**Files:**
- Create: `crates/linmove-core/src/de_adapter.rs`
- Create: `crates/linmove-core/src/apps_adapter.rs`
- Create: `crates/linmove-core/src/hardware.rs`
- Create: `crates/linmove-core/src/diff.rs`
- Modify: `crates/linmove-core/src/lib.rs`
- Test: `crates/linmove-core/tests/diff_and_adapters_tests.rs`

**Interfaces:**
- Consumes: `linmove_core::model::*`, `linmove_core::os_adapter::diff_packages`
- Produces:
  - `linmove_core::de_adapter`: `detect_de(env_desktop: &str) -> DeKind`, `collect_de_items(de: &DeKind, home: &Path) -> DeInventory`, `stage_kde_configs(...)`, `generate_kde_next_login_unit(...)`, `snapshot_and_apply_gnome_dconf(...)`
  - `linmove_core::apps_adapter`: `parse_flatpak_list(...)`, `split_heavy_app_profiles(apps, threshold_bytes: 5 GiB)`, `scan_appimages(home)`, `parse_snap_list(...)`
  - `linmove_core::hardware`: `advise_gpu_drivers(gpus: &[GpuInfo], distro: DistroFamily, secure_boot: bool) -> Vec<HardwareRecommendation>`
  - `linmove_core::diff`: `build_migration_plan(session_id: String, sender: &SystemProfile, receiver: &SystemProfile) -> MigrationPlan`

- [ ] **Step 1: Write the failing tests**

In `crates/linmove-core/tests/diff_and_adapters_tests.rs`:
```rust
use linmove_core::apps_adapter::*;
use linmove_core::diff::build_migration_plan;
use linmove_core::hardware::*;
use linmove_core::model::*;

#[test]
fn smart_diff_enables_de_on_match_and_disables_on_mismatch() {
    let kde_sender = SystemProfile::sample_for_test(DistroFamily::DebianApt, DeKind::KdePlasma { major: 6 });
    let kde_recv = SystemProfile::sample_for_test(DistroFamily::FedoraDnf, DeKind::KdePlasma { major: 6 });
    let gnome_recv = SystemProfile::sample_for_test(DistroFamily::FedoraDnf, DeKind::Gnome);

    assert!(build_migration_plan("s1".into(), &kde_sender, &kde_recv).de_transfer.enabled_by_default);
    assert!(!build_migration_plan("s2".into(), &kde_sender, &gnome_recv).de_transfer.enabled_by_default);
}

#[test]
fn flatpak_heavy_profiles_over_5gib_are_split_into_separate_toggle() {
    let apps = vec![
        FlatpakApp { id: "com.valvesoftware.Steam".into(), scope: FlatpakScope::User, data_bytes: 12 * 1024 * 1024 * 1024 },
        FlatpakApp { id: "org.telegram.desktop".into(), scope: FlatpakScope::User, data_bytes: 200 * 1024 * 1024 },
    ];
    let (normal, heavy) = split_heavy_app_profiles(&apps, 5 * 1024 * 1024 * 1024);
    assert_eq!(normal.len(), 1);
    assert_eq!(heavy.len(), 1);
    assert_eq!(heavy[0].id, "com.valvesoftware.Steam");
}

#[test]
fn hardware_advisor_flags_missing_nvidia_driver_and_secure_boot_warning() {
    let gpus = vec![GpuInfo { vendor: GpuVendor::Nvidia, model: "GeForce GTX 1660 Ti".into(), active_driver: Some("nouveau".into()) }];
    let recs = advise_gpu_drivers(&gpus, DistroFamily::FedoraDnf, true);
    assert_eq!(recs.len(), 1);
    assert!(recs[0].secure_boot_warning);
    assert!(recs[0].requires_admin);
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p linmove-core --test diff_and_adapters_tests`
Expected: FAIL (modules missing).

- [ ] **Step 3: Implement `de_adapter.rs`, `apps_adapter.rs`, `hardware.rs`, and `diff.rs`**

Implement each module cleanly:
- `de_adapter.rs`: KDE Plasma 5/6 themes/color-schemes/aurorae/icons/cursors/wallpapers/panels/widgets/shortcuts/Kvantum/GTK/user systemd units + staging dir + optional `linmove-apply-de.service` user oneshot; GNOME `dconf dump /` snapshot + filtered interface/extensions/shortcuts load; Generic fonts/icons/`.desktop`.
- `apps_adapter.rs`: Flatpak (`--user`/system + overrides + `flatpak update` hook), AppImage (`~/Applications` + `.desktop` + `libfuse2`/`libfuse2t64` check on receiver), Snap (`--classic` detection when `snapd` available on receiver).
- `hardware.rs`: inspect `/sys/bus/pci/devices` (vendor `0x10de` NVIDIA, `0x1002` AMD, `0x8086` Intel) and `/sys/firmware/efi/efivars/SecureBoot-*`; emit opt-in recommendations for `ubuntu-drivers install`, Fedora RPM Fusion, or Arch `nvidia-dkms`/`nvidia`.
- `diff.rs`: assemble `MigrationPlan` from sender + receiver profiles.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p linmove-core --test diff_and_adapters_tests`
Expected: PASS (3 passed).

- [ ] **Step 5: Commit**

```bash
git add crates/linmove-core/src/de_adapter.rs crates/linmove-core/src/apps_adapter.rs crates/linmove-core/src/hardware.rs crates/linmove-core/src/diff.rs crates/linmove-core/src/lib.rs crates/linmove-core/tests/diff_and_adapters_tests.rs
git commit -m "feat(core): add DE/App/Hardware adapters and SmartDiffEngine"
```

---

### Task 7: User-Layer Post-Processor, Path Rewriter & Local Secret Service Keyring Bridge

**Files:**
- Create: `crates/linmove-core/src/user_apply.rs`
- Create: `crates/linmove-core/src/keyring.rs`
- Modify: `crates/linmove-core/src/lib.rs`
- Test: `crates/linmove-core/tests/user_apply_keyring_tests.rs`

**Interfaces:**
- Consumes: `linmove_core::model::KeyringBackend`, `linmove_core::safety::check_excluded`
- Produces:
  - `linmove_core::user_apply`:
    - `pub fn rewrite_home_paths(file_path: &Path, old_home: &str, new_home: &str) -> Result<bool, io::Error>`
    - `pub fn enforce_sensitive_permissions(home_dir: &Path) -> Result<(), io::Error>`
    - `pub fn cleanup_lock_files(root: &Path) -> Result<usize, io::Error>`
  - `linmove_core::keyring`:
    - `pub struct SecretEntry { pub label: String, pub attributes: BTreeMap<String, String>, pub secret: Zeroizing<Vec<u8>> }`
    - `pub trait KeyringStore { async fn export_secrets(&self) -> Result<Vec<SecretEntry>, KeyringError>; async fn import_secrets(&self, entries: &[SecretEntry]) -> Result<usize, KeyringError>; fn backend(&self) -> KeyringBackend; }`
    - `pub fn check_cross_keyring_warning(sender: KeyringBackend, receiver: KeyringBackend) -> Option<String>`
    - `pub struct SecretServiceStore` (uses `oo7` / `zbus` local `org.freedesktop.secrets` & KWallet D-Bus; never accepts/transmits receiver OS account password over LAN)

- [ ] **Step 1: Write the failing tests**

In `crates/linmove-core/tests/user_apply_keyring_tests.rs`:
```rust
use linmove_core::keyring::*;
use linmove_core::model::KeyringBackend;
use linmove_core::user_apply::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn rewrites_old_home_in_desktop_ssh_and_plasma_configs() {
    let tmp = tempfile::tempdir().unwrap();
    let ssh_cfg = tmp.path().join("config");
    std::fs::write(&ssh_cfg, "IdentityFile /home/alice/.ssh/id_ed25519\n").unwrap();
    assert!(rewrite_home_paths(&ssh_cfg, "/home/alice", "/home/bob").unwrap());
    assert_eq!(std::fs::read_to_string(&ssh_cfg).unwrap(), "IdentityFile /home/bob/.ssh/id_ed25519\n");
}

#[test]
fn enforces_ssh_and_gnupg_permissions_and_preserves_authorized_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let ssh = tmp.path().join(".ssh");
    std::fs::create_dir_all(&ssh).unwrap();
    std::fs::write(ssh.join("id_ed25519"), "PRIVATE").unwrap();
    std::fs::write(ssh.join("id_ed25519.pub"), "PUBLIC").unwrap();
    enforce_sensitive_permissions(tmp.path()).unwrap();
    assert_eq!(std::fs::metadata(&ssh).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(std::fs::metadata(ssh.join("id_ed25519")).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(ssh.join("id_ed25519.pub")).unwrap().permissions().mode() & 0o777, 0o644);
}

#[test]
fn cross_keyring_emits_best_effort_browser_warning() {
    assert!(check_cross_keyring_warning(KeyringBackend::KWallet, KeyringBackend::GnomeKeyring).is_some());
    assert!(check_cross_keyring_warning(KeyringBackend::KWallet, KeyringBackend::KWallet).is_none());
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p linmove-core --test user_apply_keyring_tests`
Expected: FAIL (`user_apply`/`keyring` modules missing).

- [ ] **Step 3: Implement `user_apply.rs` and `keyring.rs`**

- `user_apply.rs`: targeted UTF-8 path rewrite for `.desktop`, `.ssh/config`, `plasma-org.kde.plasma.desktop-appletsrc`, and symlinks pointing into `old_home`; `chmod 0700` on `.ssh` & `.gnupg`, `0600` on private keys & configs, `0644` on `.pub`; recursive lock-file purge.
- `keyring.rs`: `SecretServiceStore` connecting to local session bus (`oo7::dbus::Service` / KWallet fallback), exporting/importing secrets with `Zeroizing<Vec<u8>>` so buffers wipe on drop and never serialize into logs/journals.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p linmove-core --test user_apply_keyring_tests`
Expected: PASS (3 passed).

- [ ] **Step 5: Commit**

```bash
git add crates/linmove-core/src/user_apply.rs crates/linmove-core/src/keyring.rs crates/linmove-core/src/lib.rs crates/linmove-core/tests/user_apply_keyring_tests.rs
git commit -m "feat(core): add user post-processor, path rewriter, and local keyring bridge"
```

---

## Phase 3 — Privileged Helper, System Layer, Full Transactional Rollback & Offline Queue

### Task 8: Privileged Helper (`linmove-helper`), Polkit Policy & AppImage/Fallback Script Generator

**Files:**
- Create: `crates/linmove-core/src/privileged.rs`
- Create: `crates/linmove-helper/src/hosts.rs`
- Create: `crates/linmove-helper/src/cups.rs`
- Create: `crates/linmove-helper/src/system_ops.rs`
- Create: `crates/linmove-helper/src/gpu.rs`
- Modify: `crates/linmove-helper/src/main.rs`
- Create: `packaging/polkit/org.linmove.helper.policy`
- Test: `crates/linmove-core/tests/privileged_validation_tests.rs`
- Test: `crates/linmove-helper/tests/hosts_and_ops_tests.rs`

**Interfaces:**
- Consumes: `linmove_core::model::{SystemOpsPlan, TransactionJournal}`
- Produces:
  - `linmove_core::privileged`:
    - `pub fn validate_system_ops_plan(plan: &SystemOpsPlan) -> Result<(), ValidationError>`
    - `pub fn detect_elevation_mode(is_appimage: bool, polkit_agent_active: bool) -> ElevationMode` (`PkexecHelper` | `GeneratedScript`)
    - `pub fn render_apply_script(plan: &SystemOpsPlan, session_id: &str) -> Result<String, ValidationError>`
    - `pub fn write_apply_script(home_dir: &Path, plan: &SystemOpsPlan, session_id: &str) -> Result<PathBuf, io::Error>` (`0700`)
  - `linmove-helper` CLI: accepts `--apply` or `--rollback <session_id>`, reads JSON plan strictly from `stdin`, writes system journal to `/var/lib/linmove/transactions/<session_id>.json` and backups to `/var/backups/linmove/<session_id>/`.

- [ ] **Step 1: Write the failing tests (including Review Focus #5)**

In `crates/linmove-core/tests/privileged_validation_tests.rs`:
```rust
use linmove_core::model::*;
use linmove_core::privileged::*;

#[test]
fn review_focus_rejects_shell_injection_bad_hosts_and_non_network_cups_uri() {
    let mut bad_pkg = SystemOpsPlan::empty("s1".into());
    bad_pkg.install_packages.push("vim; rm -rf /".into());
    assert!(validate_system_ops_plan(&bad_pkg).is_err());

    let mut bad_host = SystemOpsPlan::empty("s1".into());
    bad_host.hosts_entries.push(HostEntry { ip: "192.168.1.10".into(), hostname: "box\n127.0.0.1 evil".into() });
    assert!(validate_system_ops_plan(&bad_host).is_err());

    let mut bad_printer = SystemOpsPlan::empty("s1".into());
    bad_printer.cups_printers.push(CupsPrinter { name: "hp".into(), uri: "file:///etc/shadow".into(), paper: "A4".into(), is_default: false });
    assert!(validate_system_ops_plan(&bad_printer).is_err());

    let mut bad_group = SystemOpsPlan::empty("s1".into());
    bad_group.add_groups.push("wheel".into()); // not in allowlist (dialout, gamemode)
    assert!(validate_system_ops_plan(&bad_group).is_err());
}

#[test]
fn elevation_mode_falls_back_to_script_for_appimage_or_missing_polkit_agent() {
    assert_eq!(detect_elevation_mode(false, true), ElevationMode::PkexecHelper);
    assert_eq!(detect_elevation_mode(true, true), ElevationMode::GeneratedScript);
    assert_eq!(detect_elevation_mode(false, false), ElevationMode::GeneratedScript);
}
```
And in `crates/linmove-helper/tests/hosts_and_ops_tests.rs`, test `/etc/hosts` merge/rollback: skips `localhost` and `127.0.1.1 <old-host>`, appends entries under `# Added by LinMove (<session_id>)`, and restores original content cleanly on rollback.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p linmove-core --test privileged_validation_tests && cargo test -p linmove-helper`
Expected: FAIL (`privileged` / `hosts` missing).

- [ ] **Step 3: Implement `privileged.rs`, `linmove-helper` modules, and `org.linmove.helper.policy`**

- Strict allowlist regexes: package names `^[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,127}$`, CUPS URIs strictly `socket://|ipp://|ipps://|lpd://`, groups strictly `dialout|gamemode`, valid `IpAddr` + RFC 1123 hostname for `/etc/hosts`, zero shell interpolation (`Command::new` with argv slices only).
- `gpu.rs`: backs up `/etc/modprobe.d/*` before installing NVIDIA driver (`ubuntu-drivers install` / Fedora RPM Fusion / Arch `nvidia-dkms`) and records exact installed package list + `initramfs` tool (`update-initramfs`, `dracut`, `mkinitcpio`) into the system transaction journal.
- `packaging/polkit/org.linmove.helper.policy`: `auth_admin_keep` policy for `/usr/libexec/linmove-helper` with RU/EN descriptions.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p linmove-core --test privileged_validation_tests && cargo test -p linmove-helper`
Expected: PASS (all passed).

- [ ] **Step 5: Commit**

```bash
git add crates/linmove-core/src/privileged.rs crates/linmove-core/tests/privileged_validation_tests.rs crates/linmove-helper packaging/polkit
git commit -m "feat(helper): add allowlisted privileged helper, Polkit policy, and AppImage fallback script"
```

---

### Task 9: Full Transactional Rollback (User + System + GPU/`initramfs`) & Offline Pending-Online Queue

**Files:**
- Create: `crates/linmove-core/src/rollback.rs`
- Create: `crates/linmove-core/src/offline.rs`
- Modify: `crates/linmove-core/src/lib.rs`
- Test: `crates/linmove-core/tests/rollback_offline_tests.rs`

**Interfaces:**
- Consumes: `linmove_core::model::{PendingOnlinePlan, TransactionJournal}`
- Produces:
  - `linmove_core::rollback`:
    - `pub fn list_transactions(state_dir: &Path) -> Result<Vec<TransactionSummary>, RollbackError>`
    - `pub fn rollback_user_layer(journal: &TransactionJournal, dry_run: bool) -> Result<RollbackReport, RollbackError>`
    - `pub fn write_appimage_rollback_script(home_dir: &Path, appimage_path: &Path, session_id: &str) -> Result<PathBuf, io::Error>` (`0700`)
  - `linmove_core::offline`:
    - `pub fn save_pending_online(state_dir: &Path, plan: &PendingOnlinePlan) -> Result<PathBuf, io::Error>`
    - `pub fn load_pending_online(state_dir: &Path) -> Result<Vec<PendingOnlinePlan>, io::Error>`
    - `pub fn mark_pending_online_completed(state_dir: &Path, session_id: &str) -> Result<(), io::Error>`

- [ ] **Step 1: Write the failing tests**

In `crates/linmove-core/tests/rollback_offline_tests.rs`:
```rust
use linmove_core::offline::*;
use linmove_core::rollback::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn user_rollback_restores_overwritten_files_and_deletes_created_configs() {
    // Sets up temp home with original ~/.gitconfig ("old"), simulates overwrite ("new") + backup
    // plus newly created ~/.config/newapp.conf recorded in TransactionJournal.
    // Runs rollback_user_layer -> asserts ~/.gitconfig == "old" and ~/.config/newapp.conf removed.
}

#[test]
fn generates_executable_0700_appimage_tty_rollback_script() {
    let tmp = tempfile::tempdir().unwrap();
    let script = write_appimage_rollback_script(tmp.path(), std::path::Path::new("/home/u/LinMove.AppImage"), "sess-42").unwrap();
    assert_eq!(script.file_name().unwrap(), "linmove-rollback.sh");
    assert_eq!(std::fs::metadata(&script).unwrap().permissions().mode() & 0o777, 0o700);
    let body = std::fs::read_to_string(&script).unwrap();
    assert!(body.contains("rollback --session sess-42"));
}

#[test]
fn offline_queue_persists_and_clears_pending_online_plan() {
    let tmp = tempfile::tempdir().unwrap();
    let plan = PendingOnlinePlan::sample("sess-offline");
    save_pending_online(tmp.path(), &plan).unwrap();
    assert_eq!(load_pending_online(tmp.path()).unwrap().len(), 1);
    mark_pending_online_completed(tmp.path(), "sess-offline").unwrap();
    assert!(load_pending_online(tmp.path()).unwrap().is_empty());
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p linmove-core --test rollback_offline_tests`
Expected: FAIL (`rollback`/`offline` modules missing).

- [ ] **Step 3: Implement `rollback.rs` and `offline.rs` (plus system rollback dispatch in `linmove-helper`)**

Ensure `rollback_user_layer` restores backed-up files, removes newly created configs/shortcuts, restores GNOME `dconf` snapshot or stages Plasma rollback, and invokes `flatpak uninstall` for session-installed Flatpaks; ensure `linmove-helper --rollback <session_id>` removes session system packages/repos/snaps/CUPS printers/groups, restores `/etc/hosts` and `/etc/modprobe.d/*`, and triggers `update-initramfs`/`dracut`/`mkinitcpio` when a GPU driver was installed.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p linmove-core --test rollback_offline_tests`
Expected: PASS (3 passed).

- [ ] **Step 5: Commit**

```bash
git add crates/linmove-core/src/rollback.rs crates/linmove-core/src/offline.rs crates/linmove-core/src/lib.rs crates/linmove-core/tests/rollback_offline_tests.rs
git commit -m "feat(core): add full transactional rollback, TTY script generator, and offline queue"
```

---

## Phase 4 — Tauri v2 Bridge, Headless CLI, React 5-Step Wizard & Packaging

### Task 10: Tauri v2 Shell, Typed IPC Commands & Pre-GTK Headless CLI

**Files:**
- Modify: `Cargo.toml` (add `src-tauri` to workspace members)
- Create: `src-tauri/Cargo.toml`
- Create: `src-tauri/tauri.conf.json`
- Create: `src-tauri/src/cli.rs`
- Create: `src-tauri/src/state.rs`
- Create: `src-tauri/src/commands.rs`
- Create: `src-tauri/src/main.rs`
- Test: `src-tauri/tests/headless_cli_test.rs`

**Interfaces:**
- Consumes: `linmove_core::*`
- Produces:
  - CLI subcommands (dispatched BEFORE `tauri::Builder`): `linmove rollback [--list | --session <id>]`, `linmove resume-online [--session <id>]`
  - Tauri IPC commands (`#[tauri::command]`): `get_initial_state`, `start_discovery`, `stop_discovery`, `connect_manual_ip`, `start_pairing`, `submit_pin`, `get_migration_plan`, `close_running_apps`, `submit_plan_to_receiver`, `confirm_and_start_transfer`, `pause_transfer`, `resume_transfer`, `execute_system_layer`, `rollback_session`, `resume_online_session`
  - Tauri Events: `discovery://peer`, `pairing://status`, `plan://ready`, `transfer://progress`, `transfer://log`, `transfer://done`

- [ ] **Step 1: Write the failing headless TTY CLI test**

In `src-tauri/tests/headless_cli_test.rs`:
```rust
use std::process::Command;

#[test]
fn headless_rollback_list_works_without_display_or_wayland() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_linmove"))
        .args(["rollback", "--list"])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env("XDG_STATE_HOME", tmp.path())
        .output()
        .expect("run linmove binary");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
}
```

- [ ] **Step 2: Implement `src-tauri` scaffold, pre-GTK `cli.rs`, `state.rs`, `commands.rs`, and `main.rs`**

In `main.rs`: parse `std::env::args()` via `clap` **before** touching Tauri/GTK; if a CLI subcommand (`rollback` or `resume-online`) is present, execute it and `std::process::exit(...)`. Otherwise apply safe WebKitGTK Wayland/NVIDIA env fallback (`WEBKIT_DISABLE_DMABUF_RENDERER=1` when Wayland + NVIDIA detected and env unset) and launch `tauri::Builder`.

- [ ] **Step 3: Run headless CLI test to verify it passes without display server**

Run: `cargo test -p linmove --test headless_cli_test`
Expected: PASS (exits 0 with no `DISPLAY`/`WAYLAND_DISPLAY`).

- [ ] **Step 4: Commit**

```bash
git add Cargo.toml src-tauri
git commit -m "feat(tauri): add Tauri v2 IPC bridge and pre-GTK headless CLI"
```

---

### Task 11: Frontend Foundation, i18n (RU/EN) & Wizard Screens 1–2 (Role, Discovery, Firewall, Pairing)

**Files:**
- Create: `package.json`, `tsconfig.json`, `vite.config.ts`, `index.html`
- Create: `src/styles/tokens.css`
- Create: `src/i18n/ru.json`, `src/i18n/en.json`, `src/i18n/index.ts`
- Create: `src/api/tauri.ts`
- Create: `src/store/wizardStore.ts`
- Create: `src/screens/RoleDiscoveryScreen.tsx`
- Create: `src/screens/PairingScreen.tsx`
- Create: `src/App.tsx`, `src/main.tsx`
- Test: `src/screens/__tests__/RolePairing.test.tsx`

**Interfaces:**
- Consumes: Tauri IPC commands/events from Task 10
- Produces: Typed `linmoveApi` (`src/api/tauri.ts`), `useI18n()` (`ru` default, `en` switchable), `useWizardStore()`, Screens 1 and 2.

- [ ] **Step 1: Initialize npm packages & Vitest configuration**

Install `react`, `react-dom`, `@tauri-apps/api`, `lucide-react`, plus devDeps `typescript`, `vite`, `@vitejs/plugin-react`, `vitest`, `@testing-library/react`, `@testing-library/jest-dom`, `jsdom`.

- [ ] **Step 2: Write the failing frontend tests (i18n parity + Screen 1 firewall/banners + Screen 2 PIN)**

In `src/screens/__tests__/RolePairing.test.tsx`:
- Assert `Object.keys(ru)` and `Object.keys(en)` match 100% (no missing translations).
- Assert default locale is `ru` and language toggle switches labels to `en`.
- Assert selecting Receiver role when `firewall.status === 'blocked'` renders the firewall warning banner with the exact copyable command (`firewall-cmd` / `ufw`).
- Assert Screen 1 shows conditional action buttons when `interruptedSession`, `pendingOnline`, or `transactions` exist.
- Assert Screen 2 validates 6-digit PIN input before enabling submit.

- [ ] **Step 3: Run tests to verify they fail**

Run: `npm test -- --run`
Expected: FAIL (modules missing).

- [ ] **Step 4: Implement `tokens.css`, `i18n`, `api/tauri.ts`, `wizardStore.ts`, `RoleDiscoveryScreen.tsx`, `PairingScreen.tsx`, and `App.tsx`**

Implement auto light/dark CSS tokens (`prefers-color-scheme`), 5-step wizard header/stepper, Screen 1 (role picker, peer cards with `hostname`/IP/OS/DE/free space, firewall banner, manual IP modal, conditional Resume/Pending-Online/Rollback cards), and Screen 2 (Receiver 6-digit PIN + TTL + attempts counter; Sender PIN entry).

- [ ] **Step 5: Run tests to verify they pass**

Run: `npm test -- --run`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add package.json package-lock.json tsconfig.json vite.config.ts index.html src
git commit -m "feat(ui): add frontend foundation, RU/EN i18n, and wizard screens 1-2"
```

---

### Task 12: Frontend Wizard Screens 3–5 (Smart Plan, Receiver Confirm, Live Transfer, Summary & Rollback)

**Files:**
- Create: `src/screens/PlanScreen.tsx`
- Create: `src/screens/TransferScreen.tsx`
- Create: `src/screens/SummaryScreen.tsx`
- Modify: `src/App.tsx`, `src/i18n/ru.json`, `src/i18n/en.json`
- Test: `src/screens/__tests__/PlanTransferSummary.test.tsx`

**Interfaces:**
- Consumes: `linmoveApi`, `useI18n`, `useWizardStore` from Task 11
- Produces: Complete 5-step wizard UI covering Sender plan customization, Receiver confirmation gate, live transfer/script modal, verification summary, and rollback trigger.

- [ ] **Step 1: Write the failing frontend tests**

In `src/screens/__tests__/PlanTransferSummary.test.tsx`:
- Assert Screen 3 displays pre-flight open-app banner with "Закрыть перед переносом" when Chrome/Telegram are running.
- Assert Screen 3 disables start button when `selected + backup + reserve > receiver.free_bytes`.
- Assert Screen 3 Keyring opt-in displays local unlock note and cross-keyring *best-effort* browser warning (and NEVER renders a receiver OS password input on Sender).
- Assert Receiver sees confirmation screen with `/etc/hosts` diff & total size before transfer begins.
- Assert Screen 4 renders Pause/Resume, speed/ETA, and AppImage `~/linmove-system-apply.sh` code viewer modal when `elevation_mode === 'generated_script'`.
- Assert Screen 5 renders verification checklist, transaction ID, "Откатить этот переезд" button, and `linmove rollback` TTY hint.

- [ ] **Step 2: Run tests to verify they fail**

Run: `npm test -- --run`
Expected: FAIL (`PlanScreen`/`TransferScreen`/`SummaryScreen` missing).

- [ ] **Step 3: Implement `PlanScreen.tsx`, `TransferScreen.tsx`, `SummaryScreen.tsx` and wire into `App.tsx`**

Cover all 6 plan categories (Files, Keys/Configs + opt-in Keyring, Apps Flatpak/AppImage/Snap/System Packages + AUR + unmapped list, DE compatibility section, Shield-badged System Layer with `/etc/hosts` diff and Hardware Advisor cards), Receiver confirmation view, live transfer telemetry + script modal, and Summary/Rollback screen.

- [ ] **Step 4: Run tests and TypeScript/Vite build to verify everything passes**

Run: `npm test -- --run && npm run build`
Expected: All tests PASS and `dist/` builds cleanly with zero TS errors.

- [ ] **Step 5: Commit**

```bash
git add src
git commit -m "feat(ui): implement wizard screens 3-5, diff viewer, script modal, and rollback UI"
```

---

### Task 13: Packaging (`.deb`, `.rpm`, `AppImage`) & End-to-End Verification

**Files:**
- Modify: `src-tauri/tauri.conf.json`
- Create: `scripts/verify-all.sh`
- Create: `README.md` (concise build, test, and TTY rollback usage)

**Interfaces:**
- Consumes: built `linmove` binary, `linmove-helper` binary, `packaging/polkit/org.linmove.helper.policy`, `dist/` frontend bundle
- Produces: Installable `.deb`, `.rpm`, and `AppImage` bundles + single verification entry point `scripts/verify-all.sh`.

- [ ] **Step 1: Configure Tauri v2 Linux bundlers in `src-tauri/tauri.conf.json`**

Configure `bundle.targets = ["deb", "rpm", "appimage"]`; map `files` in `.deb` and `.rpm` to install `linmove-helper` to `/usr/libexec/linmove-helper` (`0755`, root-owned) and `packaging/polkit/org.linmove.helper.policy` to `/usr/share/polkit-1/actions/org.linmove.helper.policy`, while keeping `AppImage` free of `pkexec` assumptions.

- [ ] **Step 2: Create `scripts/verify-all.sh` and run full verification suite**

Run:
```bash
cargo test --workspace && npm test -- --run && npm run build
```
Expected: All Rust unit/integration/loopback/headless-CLI tests PASS, all Vitest UI & i18n parity tests PASS, frontend builds cleanly.

- [ ] **Step 3: Build Linux packages (`.deb`, `.rpm`, `AppImage`) and verify bundle metadata**

Run: `npm run tauri build`
Expected: `.deb` and `.AppImage` (and `.rpm` if `rpmbuild` present) generated in `src-tauri/target/release/bundle/`; `.deb` contents verified via `dpkg-deb -c` to include `/usr/bin/linmove`, `/usr/libexec/linmove-helper`, and `/usr/share/polkit-1/actions/org.linmove.helper.policy`.

- [ ] **Step 4: Commit**

```bash
git add src-tauri/tauri.conf.json scripts/verify-all.sh README.md
git commit -m "build: configure .deb/.rpm/AppImage packaging and full verification script"
```
