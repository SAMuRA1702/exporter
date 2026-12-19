use std::cell::RefCell;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use linmove_core::model::{CupsPrinter, DistroFamily, HostEntry, SnapApp, SystemOpsPlan};
use linmove_core::privileged::{InitramfsTool, SystemTransactionJournal};
use linmove_helper::gpu::{apply_gpu_driver, rollback_gpu_driver};
use linmove_helper::hosts::{apply_hosts, merge_hosts_content};
use linmove_helper::system_ops::{
    apply_system_ops, read_system_journal, rollback_system_ops, CommandExecutor, CommandOutput,
    CommandSpec, HelperError, HelperPaths,
};

type RunHook = Box<dyn Fn(&CommandSpec)>;

struct RecordingExecutor {
    calls: RefCell<Vec<CommandSpec>>,
    available_bins: Vec<String>,
    canned: RefCell<Vec<(String, CommandOutput)>>,
    on_run: Option<RunHook>,
}

impl RecordingExecutor {
    fn new(available_bins: &[&str]) -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
            available_bins: available_bins.iter().map(|s| (*s).to_string()).collect(),
            canned: RefCell::new(Vec::new()),
            on_run: None,
        }
    }

    fn with_output(&self, program: &str, stdout: &str, success: bool) {
        self.canned.borrow_mut().push((
            program.to_string(),
            CommandOutput {
                status_code: Some(if success { 0 } else { 1 }),
                success,
                stdout: stdout.to_string(),
                stderr: String::new(),
            },
        ));
    }

    fn recorded(&self) -> Vec<CommandSpec> {
        self.calls.borrow().clone()
    }
}

impl CommandExecutor for RecordingExecutor {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, HelperError> {
        self.calls.borrow_mut().push(spec.clone());
        if let Some(hook) = &self.on_run {
            hook(spec);
        }
        let mut canned = self.canned.borrow_mut();
        if let Some(pos) = canned.iter().position(|(prog, _)| prog == &spec.program) {
            return Ok(canned.remove(pos).1);
        }
        Ok(CommandOutput {
            status_code: Some(0),
            success: true,
            stdout: String::new(),
            stderr: String::new(),
        })
    }

    fn command_exists(&self, program: &str) -> bool {
        self.available_bins.iter().any(|b| b == program)
    }
}

fn make_paths(root: &Path) -> HelperPaths {
    HelperPaths {
        etc_root: root.join("etc"),
        var_lib_root: root.join("var/lib/linmove"),
        var_backups_root: root.join("var/backups/linmove"),
    }
}

#[test]
fn etc_hosts_merge_skips_localhost_and_old_host_and_rollback_restores_original() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = make_paths(tmp.path());
    fs::create_dir_all(&paths.etc_root).unwrap();

    let original_hosts = "127.0.0.1\tlocalhost\n127.0.1.1\tnew-laptop\n10.0.0.1\texisting.lan\n";
    let hosts_path = paths.etc_root.join("hosts");
    fs::write(&hosts_path, original_hosts).unwrap();
    fs::set_permissions(&hosts_path, fs::Permissions::from_mode(0o644)).unwrap();

    let entries = vec![
        HostEntry {
            ip: "127.0.0.1".into(),
            hostname: "localhost".into(),
        },
        HostEntry {
            ip: "::1".into(),
            hostname: "ip6-localhost".into(),
        },
        HostEntry {
            ip: "127.0.1.1".into(),
            hostname: "old-laptop".into(),
        },
        HostEntry {
            ip: "10.0.0.1".into(),
            hostname: "existing.lan".into(),
        },
        HostEntry {
            ip: "192.168.1.50".into(),
            hostname: "nas.local".into(),
        },
        HostEntry {
            ip: "10.0.0.99".into(),
            hostname: "printer.lan".into(),
        },
    ];

    let rec = apply_hosts(&paths, "sess-hosts-1", &entries, Some("old-laptop"))
        .unwrap()
        .expect("hosts should be updated");

    let merged = fs::read_to_string(&hosts_path).unwrap();
    assert!(merged.starts_with(original_hosts));
    assert!(merged.contains("# Added by LinMove (sess-hosts-1)"));
    assert!(merged.contains("192.168.1.50\tnas.local"));
    assert!(merged.contains("10.0.0.99\tprinter.lan"));
    assert!(!merged.contains("old-laptop"));
    assert_eq!(merged.matches("localhost").count(), 1);
    assert_eq!(merged.matches("existing.lan").count(), 1);

    let backup_path = PathBuf::from(rec.backup_path.as_ref().unwrap());
    assert_eq!(fs::read_to_string(&backup_path).unwrap(), original_hosts);

    // Rollback restores exact original `/etc/hosts`.
    let exec = RecordingExecutor::new(&[]);
    let journal = SystemTransactionJournal {
        session_id: "sess-hosts-1".into(),
        created_at_secs: 1_700_000_000,
        distro_family: DistroFamily::DebianApt,
        file_records: vec![rec],
        installed_packages: vec![],
        installed_snaps: vec![],
        added_repos_and_keyrings: vec![],
        added_repo_packages: vec![],
        created_printers: vec![],
        previous_default_printer: None,
        added_groups: vec![],
        gpu_driver: None,
        rolled_back: false,
    };
    linmove_helper::system_ops::write_system_journal(&paths, &journal).unwrap();
    rollback_system_ops(&paths, &exec, "sess-hosts-1").unwrap();

    assert_eq!(fs::read_to_string(&hosts_path).unwrap(), original_hosts);

    // Also test pure merge helper returns None/0 added when all entries are skipped.
    let (unchanged, added) = merge_hosts_content(
        original_hosts,
        &[HostEntry {
            ip: "127.0.0.1".into(),
            hostname: "localhost".into(),
        }],
        "sess-noop",
        None,
    );
    assert_eq!(added, 0);
    assert_eq!(unchanged, original_hosts);
}

#[test]
fn etc_hosts_refuses_symlink_target() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = make_paths(tmp.path());
    fs::create_dir_all(&paths.etc_root).unwrap();
    let outside = tmp.path().join("outside-secret");
    fs::write(&outside, "DO_NOT_TOUCH").unwrap();
    std::os::unix::fs::symlink(&outside, paths.etc_root.join("hosts")).unwrap();

    let res = apply_hosts(
        &paths,
        "sess-sym",
        &[HostEntry {
            ip: "10.0.0.5".into(),
            hostname: "nas".into(),
        }],
        None,
    );
    assert!(res.is_err());
    assert_eq!(fs::read_to_string(&outside).unwrap(), "DO_NOT_TOUCH");
}

#[test]
fn system_ops_applies_configs_packages_snaps_cups_groups_and_rolls_back_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = make_paths(tmp.path());
    fs::create_dir_all(&paths.etc_root).unwrap();
    fs::write(paths.etc_root.join("hosts"), "127.0.0.1\tlocalhost\n").unwrap();

    let exec = RecordingExecutor::new(&[
        "apt-get",
        "dpkg-query",
        "snap",
        "lpadmin",
        "lpstat",
        "id",
        "usermod",
        "gpasswd",
        "sysctl",
        "modprobe",
        "nmcli",
    ]);
    // Pre-existing dpkg status: `git` is already installed, `ripgrep` is not.
    exec.with_output("dpkg-query", "ii\tgit\tgit\n", true);
    // Pre-existing snaps: empty
    exec.with_output("snap", "", true);
    // Pre-existing CUPS printers (`lpstat -v`) and default printer (`lpstat -d`)
    exec.with_output("lpstat", "device for old_usb: usb://HP/old\n", true);
    exec.with_output("lpstat", "system default destination: old_usb\n", true);
    // User `bob` is already in `gamemode`, NOT yet in `dialout`.
    exec.with_output("id", "bob gamemode\n", true);

    let plan = SystemOpsPlan {
        session_id: "sess-ops-1".into(),
        distro_family: DistroFamily::DebianApt,
        target_username: "bob".into(),
        install_packages: vec!["git".into(), "ripgrep".into()],
        install_snaps: vec![SnapApp {
            name: "code".into(),
            classic: true,
        }],
        hosts_entries: vec![HostEntry {
            ip: "192.168.1.25".into(),
            hostname: "fileserver".into(),
        }],
        cups_printers: vec![CupsPrinter {
            name: "office_ipp".into(),
            uri: "ipp://192.168.1.30:631/ipp/print".into(),
            paper: "A4".into(),
            is_default: true,
        }],
        add_groups: vec!["dialout".into(), "gamemode".into()],
        enable_ntsync: true,
        set_vm_max_map_count: true,
        wifi_powersave_disable: true,
        dns_servers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
        install_gpu_driver: None,
    };

    let journal = apply_system_ops(&paths, &exec, &plan).unwrap();

    // Check generated system config files
    let sysctl_file = paths.etc_root.join("sysctl.d/99-linmove-gaming.conf");
    let ntsync_file = paths.etc_root.join("modules-load.d/99-linmove-ntsync.conf");
    let wifi_file = paths
        .etc_root
        .join("NetworkManager/conf.d/99-linmove-wifi-powersave.conf");
    let dns_file = paths
        .etc_root
        .join("NetworkManager/conf.d/99-linmove-dns.conf");

    assert!(fs::read_to_string(&sysctl_file)
        .unwrap()
        .contains("vm.max_map_count = 1048576"));
    assert!(fs::read_to_string(&ntsync_file).unwrap().contains("ntsync"));
    assert!(fs::read_to_string(&wifi_file)
        .unwrap()
        .contains("wifi.powersave = 2"));
    assert!(fs::read_to_string(&dns_file)
        .unwrap()
        .contains("servers=1.1.1.1,8.8.8.8"));

    // Only missing package (`ripgrep`), missing group (`dialout`), and new printer recorded
    assert_eq!(journal.installed_packages, vec!["ripgrep"]);
    assert_eq!(journal.installed_snaps, vec!["code"]);
    assert_eq!(journal.created_printers, vec!["office_ipp"]);
    assert_eq!(journal.previous_default_printer.as_deref(), Some("old_usb"));
    assert_eq!(journal.added_groups.len(), 1);
    assert_eq!(journal.added_groups[0].group, "dialout");

    // Journal persisted at `<var_lib_root>/transactions/sess-ops-1.json`
    let saved = read_system_journal(&paths, "sess-ops-1").unwrap();
    assert_eq!(saved, journal);

    // Check argv-based commands (never `sh -c`)
    let apply_calls = exec.recorded();
    assert!(!apply_calls.iter().any(|c| c.program == "sh"));
    assert!(apply_calls
        .iter()
        .any(|c| { c.program == "apt-get" && c.args == ["install", "-y", "--", "ripgrep"] }));
    assert!(apply_calls
        .iter()
        .any(|c| { c.program == "snap" && c.args == ["install", "code", "--classic"] }));
    assert!(apply_calls
        .iter()
        .any(|c| { c.program == "usermod" && c.args == ["-aG", "dialout", "--", "bob"] }));
    assert!(!apply_calls
        .iter()
        .any(|c| { c.program == "usermod" && c.args.contains(&"gamemode".to_string()) }));

    // Rollback restores `/etc/hosts`, deletes created `.conf` files, removes pkg/snap/printer/group, restores default printer
    let rb_exec = RecordingExecutor::new(&[
        "apt-get", "snap", "lpadmin", "gpasswd", "sysctl", "modprobe", "nmcli",
    ]);
    rollback_system_ops(&paths, &rb_exec, "sess-ops-1").unwrap();

    assert_eq!(
        fs::read_to_string(paths.etc_root.join("hosts")).unwrap(),
        "127.0.0.1\tlocalhost\n"
    );
    assert!(!sysctl_file.exists());
    assert!(!ntsync_file.exists());
    assert!(!wifi_file.exists());
    assert!(!dns_file.exists());

    let rb_calls = rb_exec.recorded();
    assert!(rb_calls
        .iter()
        .any(|c| { c.program == "apt-get" && c.args == ["remove", "-y", "--", "ripgrep"] }));
    assert!(rb_calls
        .iter()
        .any(|c| { c.program == "snap" && c.args == ["remove", "code"] }));
    assert!(rb_calls
        .iter()
        .any(|c| { c.program == "lpadmin" && c.args == ["-x", "office_ipp"] }));
    assert!(rb_calls
        .iter()
        .any(|c| { c.program == "lpadmin" && c.args == ["-d", "old_usb"] }));
    assert!(rb_calls
        .iter()
        .any(|c| { c.program == "gpasswd" && c.args == ["-d", "bob", "dialout"] }));
    assert!(
        read_system_journal(&paths, "sess-ops-1")
            .unwrap()
            .rolled_back
    );
}

#[test]
fn gpu_modprobe_backup_install_and_rollback_triggers_initramfs_per_distro() {
    // 1. Debian / Ubuntu
    {
        let tmp = tempfile::tempdir().unwrap();
        let paths = make_paths(tmp.path());
        let modprobe_dir = paths.etc_root.join("modprobe.d");
        fs::create_dir_all(&modprobe_dir).unwrap();
        fs::write(modprobe_dir.join("custom.conf"), "options custom=1\n").unwrap();

        let etc_clone = paths.etc_root.clone();
        let mut exec = RecordingExecutor::new(&[
            "ubuntu-drivers",
            "dpkg-query",
            "update-initramfs",
            "apt-get",
        ]);
        exec.with_output("dpkg-query", "", true); // pre
        exec.with_output(
            "dpkg-query",
            "ii\tnvidia-driver-550\tnvidia-driver-550\n",
            true,
        ); // post
        exec.on_run = Some(Box::new(move |spec| {
            if spec.program == "ubuntu-drivers" {
                fs::write(etc_clone.join("modprobe.d/custom.conf"), "modified\n").unwrap();
                fs::write(
                    etc_clone.join("modprobe.d/nvidia-blacklist.conf"),
                    "blacklist nouveau\n",
                )
                .unwrap();
            }
        }));

        let gpu_res = apply_gpu_driver(
            &paths,
            &exec,
            "sess-deb",
            DistroFamily::DebianApt,
            "ubuntu-drivers",
        )
        .unwrap();
        let gpu_rec = gpu_res.record;
        assert_eq!(gpu_rec.initramfs_tool, Some(InitramfsTool::UpdateInitramfs));
        assert_eq!(gpu_rec.installed_packages, vec!["nvidia-driver-550"]);

        let rb_exec = RecordingExecutor::new(&["apt-get", "update-initramfs"]);
        rollback_gpu_driver(
            &paths,
            &rb_exec,
            "sess-deb",
            DistroFamily::DebianApt,
            &gpu_rec,
            &gpu_res.added_repo_packages,
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(modprobe_dir.join("custom.conf")).unwrap(),
            "options custom=1\n"
        );
        assert!(!modprobe_dir.join("nvidia-blacklist.conf").exists());
        assert!(rb_exec.recorded().iter().any(|c| {
            c.program == "apt-get" && c.args == ["remove", "-y", "--", "nvidia-driver-550"]
        }));
        assert!(rb_exec
            .recorded()
            .iter()
            .any(|c| { c.program == "update-initramfs" && c.args == ["-u"] }));
    }

    // 2. Fedora RPM Fusion -> dracut --force
    {
        let tmp = tempfile::tempdir().unwrap();
        let paths = make_paths(tmp.path());
        fs::create_dir_all(paths.etc_root.join("modprobe.d")).unwrap();

        let exec = RecordingExecutor::new(&["rpm", "dnf", "dracut"]);
        exec.with_output("rpm", "", false); // rpmfusion-free not installed
        exec.with_output("rpm", "", false); // rpmfusion-nonfree not installed
        exec.with_output("rpm", "41\n", true); // rpm -E %fedora
        exec.with_output("rpm", "", false); // akmod-nvidia not installed
        exec.with_output("rpm", "", false); // xorg-x11-drv-nvidia-cuda not installed

        let gpu_res = apply_gpu_driver(
            &paths,
            &exec,
            "sess-fed",
            DistroFamily::FedoraDnf,
            "fedora-nvidia-akmod",
        )
        .unwrap();
        let gpu_rec = gpu_res.record;
        assert_eq!(gpu_rec.initramfs_tool, Some(InitramfsTool::Dracut));
        assert!(gpu_rec
            .installed_packages
            .contains(&"akmod-nvidia".to_string()));
        assert_eq!(
            gpu_res.added_repo_packages,
            vec!["rpmfusion-free-release", "rpmfusion-nonfree-release"]
        );

        let rb_exec = RecordingExecutor::new(&["dnf", "dracut"]);
        rollback_gpu_driver(
            &paths,
            &rb_exec,
            "sess-fed",
            DistroFamily::FedoraDnf,
            &gpu_rec,
            &gpu_res.added_repo_packages,
        )
        .unwrap();
        assert!(rb_exec.recorded().iter().any(|c| {
            c.program == "dnf"
                && c.args
                    == [
                        "remove",
                        "-y",
                        "--",
                        "rpmfusion-free-release",
                        "rpmfusion-nonfree-release",
                    ]
        }));
        assert!(rb_exec
            .recorded()
            .iter()
            .any(|c| { c.program == "dracut" && c.args == ["--force"] }));
    }

    // 3. Arch nvidia-dkms -> mkinitcpio -P
    {
        let tmp = tempfile::tempdir().unwrap();
        let paths = make_paths(tmp.path());
        fs::create_dir_all(paths.etc_root.join("modprobe.d")).unwrap();

        let exec = RecordingExecutor::new(&["pacman", "mkinitcpio"]);
        exec.with_output("pacman", "", true); // pacman -Qq pre-check

        let gpu_res = apply_gpu_driver(
            &paths,
            &exec,
            "sess-arch",
            DistroFamily::ArchPacman,
            "arch-nvidia-dkms",
        )
        .unwrap();
        let gpu_rec = gpu_res.record;
        assert_eq!(gpu_rec.initramfs_tool, Some(InitramfsTool::Mkinitcpio));
        assert_eq!(
            gpu_rec.installed_packages,
            vec!["nvidia-dkms", "nvidia-utils"]
        );

        let rb_exec = RecordingExecutor::new(&["pacman", "mkinitcpio"]);
        rb_exec.with_output("pacman", "nvidia-dkms\nnvidia-utils\n", true);
        rollback_gpu_driver(
            &paths,
            &rb_exec,
            "sess-arch",
            DistroFamily::ArchPacman,
            &gpu_rec,
            &gpu_res.added_repo_packages,
        )
        .unwrap();
        assert!(rb_exec.recorded().iter().any(|c| {
            c.program == "pacman"
                && c.args == ["-R", "--noconfirm", "--", "nvidia-dkms", "nvidia-utils"]
        }));
        assert!(rb_exec
            .recorded()
            .iter()
            .any(|c| { c.program == "mkinitcpio" && c.args == ["-P"] }));
    }
}

#[test]
fn helper_cli_rejects_invalid_args_injection_stdin_and_bad_rollback_session_id() {
    let bin = env!("CARGO_BIN_EXE_linmove-helper");

    // Missing args -> exits non-zero
    let no_args = Command::new(bin).output().unwrap();
    assert!(!no_args.status.success());

    // Traversal in --rollback -> exits non-zero
    let bad_rb = Command::new(bin)
        .args(["--rollback", "../etc/passwd"])
        .output()
        .unwrap();
    assert!(!bad_rb.status.success());

    // Injection in --apply stdin -> exits non-zero
    let mut bad_plan = SystemOpsPlan::empty("sess-cli-bad".into());
    bad_plan.target_username = "bob".into();
    bad_plan.add_groups.push("wheel".into());
    let json = serde_json::to_vec(&bad_plan).unwrap();

    let mut child = Command::new(bin)
        .arg("--apply")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(&json).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());

    // Oversized stdin (> 4 MiB) -> exits non-zero cleanly
    let oversized = vec![b' '; 4 * 1024 * 1024 + 64];
    let mut child_big = Command::new(bin)
        .arg("--apply")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child_big.stdin.as_mut().unwrap().write_all(&oversized);
    drop(child_big.stdin.take());
    let big_out = child_big.wait_with_output().unwrap();
    assert!(!big_out.status.success());
    assert!(String::from_utf8_lossy(&big_out.stderr).contains("maximum allowed size"));
}

#[test]
fn regression_partial_gpu_failure_preserves_modprobe_backups_and_repo_packages() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = make_paths(tmp.path());
    let modprobe_dir = paths.etc_root.join("modprobe.d");
    fs::create_dir_all(&modprobe_dir).unwrap();
    fs::write(modprobe_dir.join("custom.conf"), "options custom=1\n").unwrap();

    let etc_clone = paths.etc_root.clone();
    let mut exec = RecordingExecutor::new(&["rpm", "dnf", "dracut"]);
    exec.with_output("rpm", "", false); // rpmfusion-free-release not installed
    exec.with_output("rpm", "", false); // rpmfusion-nonfree-release not installed
    exec.with_output("rpm", "41\n", true); // rpm -E %fedora
    exec.with_output("dnf", "", true); // dnf install rpmfusion repos succeeds
    exec.with_output("rpm", "", false); // akmod-nvidia not installed
    exec.with_output("rpm", "", false); // xorg-x11-drv-nvidia-cuda not installed
    exec.with_output("dnf", "", false); // dnf install akmod-nvidia FAILS!
    exec.on_run = Some(Box::new(move |spec| {
        if spec.program == "dnf" && spec.args.contains(&"akmod-nvidia".to_string()) {
            fs::write(etc_clone.join("modprobe.d/custom.conf"), "broken\n").unwrap();
        }
    }));

    let mut plan = SystemOpsPlan::empty("sess-gpu-fail".into());
    plan.distro_family = DistroFamily::FedoraDnf;
    plan.target_username = "bob".into();
    plan.install_gpu_driver = Some("fedora-nvidia-akmod".into());

    assert!(apply_system_ops(&paths, &exec, &plan).is_err());

    let journal = read_system_journal(&paths, "sess-gpu-fail").unwrap();
    assert_eq!(
        journal.added_repo_packages,
        vec!["rpmfusion-free-release", "rpmfusion-nonfree-release"]
    );
    let gpu = journal.gpu_driver.expect("gpu rollback record preserved");
    assert_eq!(gpu.initramfs_tool, Some(InitramfsTool::Dracut));
    assert_eq!(gpu.modprobe_backups.len(), 1);

    let rb_exec = RecordingExecutor::new(&["dnf", "dracut"]);
    rollback_system_ops(&paths, &rb_exec, "sess-gpu-fail").unwrap();
    assert_eq!(
        fs::read_to_string(modprobe_dir.join("custom.conf")).unwrap(),
        "options custom=1\n"
    );
    assert!(rb_exec
        .recorded()
        .iter()
        .any(|c| c.program == "dracut" && c.args == ["--force"]));
    assert!(rb_exec.recorded().iter().any(|c| {
        c.program == "dnf"
            && c.args
                == [
                    "remove",
                    "-y",
                    "--",
                    "rpmfusion-free-release",
                    "rpmfusion-nonfree-release",
                ]
    }));
}

#[test]
fn regression_dpkg_query_filters_rc_packages_and_matches_multiarch_i386() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = make_paths(tmp.path());
    fs::create_dir_all(&paths.etc_root).unwrap();

    let exec = RecordingExecutor::new(&["dpkg-query", "apt-get"]);
    exec.with_output(
        "dpkg-query",
        "rc\tremoved-pkg\tremoved-pkg\n\
         ii\twine\twine:i386\n\
         ii\tlibfoo\tlibfoo:amd64\n\
         ii\tgit\tgit\n",
        true,
    );

    let mut plan = SystemOpsPlan::empty("sess-dpkg".into());
    plan.distro_family = DistroFamily::DebianApt;
    plan.target_username = "bob".into();
    plan.install_packages = vec![
        "removed-pkg".into(),
        "wine:i386".into(),
        "wine".into(),
        "libfoo".into(),
        "git".into(),
    ];

    let journal = apply_system_ops(&paths, &exec, &plan).unwrap();
    assert_eq!(journal.installed_packages, vec!["removed-pkg", "wine"]);
    assert!(exec.recorded().iter().any(|c| {
        c.program == "apt-get" && c.args == ["install", "-y", "--", "removed-pkg", "wine"]
    }));
}

#[test]
fn regression_apply_rejects_duplicate_session_id() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = make_paths(tmp.path());
    fs::create_dir_all(&paths.etc_root).unwrap();
    fs::write(paths.etc_root.join("hosts"), "127.0.0.1\tlocalhost\n").unwrap();

    let exec = RecordingExecutor::new(&[]);
    let mut plan = SystemOpsPlan::empty("sess-dup".into());
    plan.distro_family = DistroFamily::DebianApt;
    plan.target_username = "bob".into();
    plan.hosts_entries.push(HostEntry {
        ip: "10.0.0.5".into(),
        hostname: "nas".into(),
    });

    apply_system_ops(&paths, &exec, &plan).unwrap();
    let err = apply_system_ops(&paths, &exec, &plan).unwrap_err();
    assert!(err.to_string().contains("already exists"));
    // Original backup remains untouched
    let backup = paths.backup_session_dir("sess-dup").join("etc/hosts");
    assert_eq!(
        fs::read_to_string(backup).unwrap(),
        "127.0.0.1\tlocalhost\n"
    );
}

#[test]
fn regression_rollback_prevalidates_scope_printers_and_parent_symlinks_before_mutating() {
    // 1. Out-of-scope `/etc/shadow` in file_records rejects BEFORE calling `lpadmin -x`
    {
        let tmp = tempfile::tempdir().unwrap();
        let paths = make_paths(tmp.path());
        fs::create_dir_all(&paths.etc_root).unwrap();
        let exec = RecordingExecutor::new(&["lpadmin"]);
        let mut j = SystemTransactionJournal::new(
            "sess-shadow".into(),
            1_700_000_000,
            DistroFamily::DebianApt,
        );
        j.created_printers.push("p1".into());
        j.file_records
            .push(linmove_core::privileged::SystemFileRecord {
                target_path: paths.etc_root.join("shadow").to_string_lossy().into_owned(),
                backup_path: None,
                created_new: true,
                original_mode: None,
            });
        linmove_helper::system_ops::write_system_journal(&paths, &j).unwrap();
        assert!(rollback_system_ops(&paths, &exec, "sess-shadow").is_err());
        assert!(exec.recorded().is_empty());
    }

    // 2. Invalid printer name in created_printers or previous_default_printer rejects BEFORE mutating
    {
        let tmp = tempfile::tempdir().unwrap();
        let paths = make_paths(tmp.path());
        fs::create_dir_all(&paths.etc_root).unwrap();
        let exec = RecordingExecutor::new(&["apt-get", "lpadmin"]);
        let mut j = SystemTransactionJournal::new(
            "sess-bad-p".into(),
            1_700_000_000,
            DistroFamily::DebianApt,
        );
        j.installed_packages.push("ripgrep".into());
        j.created_printers.push("-evil".into());
        linmove_helper::system_ops::write_system_journal(&paths, &j).unwrap();
        assert!(rollback_system_ops(&paths, &exec, "sess-bad-p").is_err());
        assert!(exec.recorded().is_empty());
    }

    // 3. `/etc/hosts` inside `gpu_driver.modprobe_backups` rejects BEFORE removing GPU packages
    {
        let tmp = tempfile::tempdir().unwrap();
        let paths = make_paths(tmp.path());
        fs::create_dir_all(&paths.etc_root).unwrap();
        let exec = RecordingExecutor::new(&["apt-get"]);
        let mut j = SystemTransactionJournal::new(
            "sess-bad-mod".into(),
            1_700_000_000,
            DistroFamily::DebianApt,
        );
        j.gpu_driver = Some(linmove_core::privileged::GpuRollbackRecord {
            driver_action: "ubuntu-drivers".into(),
            installed_packages: vec!["nvidia-driver-550".into()],
            modprobe_backups: vec![linmove_core::privileged::SystemFileRecord {
                target_path: paths.etc_root.join("hosts").to_string_lossy().into_owned(),
                backup_path: None,
                created_new: true,
                original_mode: None,
            }],
            initramfs_tool: Some(InitramfsTool::UpdateInitramfs),
        });
        linmove_helper::system_ops::write_system_journal(&paths, &j).unwrap();
        assert!(rollback_system_ops(&paths, &exec, "sess-bad-mod").is_err());
        assert!(exec.recorded().is_empty());
    }

    // 4. Intermediate symlinked parent dir `etc/sysctl.d` refuses write without escaping
    {
        let tmp = tempfile::tempdir().unwrap();
        let paths = make_paths(tmp.path());
        fs::create_dir_all(&paths.etc_root).unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, paths.etc_root.join("sysctl.d")).unwrap();

        let exec = RecordingExecutor::new(&["sysctl"]);
        let mut plan = SystemOpsPlan::empty("sess-parent-sym".into());
        plan.distro_family = DistroFamily::DebianApt;
        plan.target_username = "bob".into();
        plan.set_vm_max_map_count = true;

        assert!(apply_system_ops(&paths, &exec, &plan).is_err());
        assert!(!outside.join("99-linmove-gaming.conf").exists());
    }
}

#[test]
fn regression_cups_deduplicates_duplicate_printer_names() {
    let exec = RecordingExecutor::new(&["lpstat", "lpadmin"]);
    exec.with_output("lpstat", "", true); // lpstat -v
    exec.with_output("lpstat", "", true); // lpstat -d

    let printers = vec![
        CupsPrinter {
            name: "office_hp".into(),
            uri: "ipp://10.0.0.10/ipp/print".into(),
            paper: "A4".into(),
            is_default: false,
        },
        CupsPrinter {
            name: "office_hp".into(),
            uri: "ipp://10.0.0.10/ipp/print".into(),
            paper: "A4".into(),
            is_default: true,
        },
    ];

    let res = linmove_helper::cups::apply_cups_printers(&exec, &printers).unwrap();
    assert_eq!(res.created_printers, vec!["office_hp"]);
    let add_calls = exec
        .recorded()
        .into_iter()
        .filter(|c| c.program == "lpadmin" && c.args.first().map(String::as_str) == Some("-p"))
        .count();
    assert_eq!(add_calls, 1);
}

#[test]
fn regression_dpkg_query_nvidia_handles_exit_1_partial_glob_match() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = make_paths(tmp.path());
    fs::create_dir_all(paths.etc_root.join("modprobe.d")).unwrap();

    let exec = RecordingExecutor::new(&["ubuntu-drivers", "dpkg-query", "update-initramfs"]);
    // Pre-install: nothing matched -> dpkg-query exits 1 with empty stdout
    exec.with_output("dpkg-query", "", false);
    // Post-install: nvidia-driver-550 + libnvidia-gl-550 matched, xserver-xorg-video-nvidia* did not
    // -> dpkg-query prints matched lines to stdout and exits 1 (success = false)
    exec.with_output(
        "dpkg-query",
        "ii \tnvidia-driver-550\tnvidia-driver-550:amd64\n\
         ii \tlibnvidia-gl-550\tlibnvidia-gl-550:amd64\n\
         ii \tlibnvidia-gl-550\tlibnvidia-gl-550:i386\n\
         rc \tnvidia-driver-535\tnvidia-driver-535\n",
        false,
    );

    let res = apply_gpu_driver(
        &paths,
        &exec,
        "sess-deb-exit1",
        DistroFamily::DebianApt,
        "ubuntu-drivers",
    )
    .unwrap();

    assert_eq!(
        res.record.installed_packages,
        vec![
            "nvidia-driver-550",
            "libnvidia-gl-550",
            "libnvidia-gl-550:i386"
        ]
    );
}
