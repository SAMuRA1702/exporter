use linmove_core::model::DistroFamily;
use linmove_core::os_adapter::*;

#[test]
fn filters_kernel_drivers_and_de_metapackages_per_distro() {
    let apt_raw = vec![
        "linux-image-6.8.0".into(),
        "nvidia-driver-550".into(),
        "kubuntu-desktop".into(),
        "ripgrep".into(),
        "git".into(),
    ];
    assert_eq!(
        filter_manual_packages(DistroFamily::DebianApt, &apt_raw),
        vec!["ripgrep", "git"]
    );
}

#[test]
fn filters_dnf_nevra_and_arch_kernel_driver_packages() {
    let dnf_raw = vec![
        "kernel-core-0:6.11.4-301.fc41.x86_64".into(),
        "akmod-nvidia-3:560.35.03-1.fc41.x86_64".into(),
        "plasma-desktop-0:6.2.2-1.fc41.x86_64".into(),
        "ripgrep-0:14.1.0-1.fc41.x86_64".into(),
        "neovim".into(),
        "neovim".into(),
    ];
    assert_eq!(
        filter_manual_packages(DistroFamily::FedoraDnf, &dnf_raw),
        vec!["ripgrep", "neovim"]
    );

    let arch_raw = vec![
        "linux".into(),
        "linux-headers".into(),
        "nvidia-dkms".into(),
        "plasma-meta".into(),
        "base".into(),
        "fd".into(),
        "alacritty".into(),
    ];
    assert_eq!(
        filter_manual_packages(DistroFamily::ArchPacman, &arch_raw),
        vec!["fd", "alacritty"]
    );
}

#[test]
fn cross_distro_mapper_translates_known_packages_and_lists_unmapped() {
    let diff = diff_packages(
        DistroFamily::DebianApt,
        DistroFamily::ArchPacman,
        &[
            "build-essential".into(),
            "fd-find".into(),
            "python3-pip".into(),
            "obscure-custom-pkg".into(),
        ],
        &[],
        &["python-pip".into()],
    );
    assert!(diff
        .mapped_cross_distro
        .iter()
        .any(|m| m.source == "build-essential" && m.target == "base-devel"));
    assert!(diff
        .mapped_cross_distro
        .iter()
        .any(|m| m.source == "fd-find" && m.target == "fd"));
    // python-pip already on receiver -> omitted
    assert!(!diff
        .mapped_cross_distro
        .iter()
        .any(|m| m.target == "python-pip"));
    assert_eq!(diff.unmapped, vec!["obscure-custom-pkg"]);
}

#[test]
fn cross_distro_mapper_handles_aliases_and_dnf_translations() {
    let diff = diff_packages(
        DistroFamily::ArchPacman,
        DistroFamily::FedoraDnf,
        &[
            "base-devel".into(),
            "fuse2".into(),
            "kvantum".into(),
            "ripgrep".into(),
        ],
        &["yay-bin".into()],
        &["ripgrep".into()],
    );
    assert!(diff
        .mapped_cross_distro
        .iter()
        .any(|m| m.source == "base-devel" && m.target == "@development-tools"));
    assert!(diff
        .mapped_cross_distro
        .iter()
        .any(|m| m.source == "fuse2" && m.target == "fuse-libs"));
    assert!(diff
        .mapped_cross_distro
        .iter()
        .any(|m| m.source == "kvantum" && m.target == "kvantum"));
    assert!(!diff
        .mapped_cross_distro
        .iter()
        .any(|m| m.target == "ripgrep"));
    assert_eq!(diff.unmapped, vec!["yay-bin"]);
}

#[test]
fn apt_third_party_repos_auto_transfer_only_when_id_and_codename_match() {
    let neon = parse_os_release("ID=neon\nVERSION_CODENAME=noble\n");
    let ubuntu = parse_os_release("ID=ubuntu\nVERSION_CODENAME=noble\n");
    let ubuntu_jammy = parse_os_release("ID=ubuntu\nVERSION_CODENAME=jammy\n");
    let missing_codename = parse_os_release("ID=debian\n");
    let repos = vec![RepoSource {
        name: "docker.sources".into(),
        uri: "https://download.docker.com".into(),
    }];

    assert!(evaluate_apt_repos(&neon, &neon, &repos)[0].auto_transfer);
    assert!(!evaluate_apt_repos(&neon, &ubuntu, &repos)[0].auto_transfer);
    assert!(!evaluate_apt_repos(&ubuntu, &ubuntu_jammy, &repos)[0].auto_transfer);
    assert!(!evaluate_apt_repos(&missing_codename, &missing_codename, &repos)[0].auto_transfer);
}

#[test]
fn parses_os_release_quotes_id_like_and_classifies_distro_family() {
    let fedora = parse_os_release(
        "NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=\"41\"\nPRETTY_NAME=\"Fedora Linux 41 (KDE Plasma)\"\n",
    );
    assert_eq!(fedora.id, "fedora");
    assert_eq!(fedora.version_id.as_deref(), Some("41"));
    assert_eq!(fedora.distro_family, DistroFamily::FedoraDnf);

    let mint = parse_os_release(
        "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_CODENAME=wilma\nPRETTY_NAME=\"Linux Mint 22\"\n",
    );
    assert_eq!(mint.id, "linuxmint");
    assert_eq!(mint.id_like, vec!["ubuntu", "debian"]);
    assert_eq!(mint.version_codename.as_deref(), Some("wilma"));
    assert_eq!(mint.distro_family, DistroFamily::DebianApt);

    let endeavour = parse_os_release("ID=endeavouros\nID_LIKE=arch\n");
    assert_eq!(endeavour.distro_family, DistroFamily::ArchPacman);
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

#[test]
fn same_family_apt_and_dnf_compute_filtered_set_difference() {
    let apt_diff = diff_packages(
        DistroFamily::DebianApt,
        DistroFamily::DebianApt,
        &[
            "linux-image-6.8.0".into(),
            "git".into(),
            "tmux".into(),
            "btop".into(),
        ],
        &[],
        &["git".into()],
    );
    assert_eq!(apt_diff.install_native, vec!["tmux", "btop"]);
    assert!(apt_diff.install_aur.is_empty());
    assert!(apt_diff.mapped_cross_distro.is_empty());
    assert!(apt_diff.unmapped.is_empty());
}

#[test]
fn parses_apt_list_and_deb822_sources_files() {
    let list_content = "\
# comment
deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable
deb-src https://download.docker.com/linux/ubuntu noble stable
";
    let parsed_list = parse_apt_repo_file("docker.list", list_content);
    assert_eq!(
        parsed_list,
        vec![RepoSource {
            name: "docker.list".into(),
            uri: "https://download.docker.com/linux/ubuntu".into(),
        }]
    );

    let sources_content = "\
Types: deb\r
URIs: https://pkgs.tailscale.com/stable/ubuntu\r
Suites: noble\r
Components: main\r
Enabled: yes\r
\r
Types: deb\r
URIs: https://disabled.example.com/apt\r
Suites: noble\r
Components: main\r
Enabled: no\r
";
    let parsed_sources = parse_apt_repo_file("tailscale.sources", sources_content);
    assert_eq!(
        parsed_sources,
        vec![RepoSource {
            name: "tailscale.sources".into(),
            uri: "https://pkgs.tailscale.com/stable/ubuntu".into(),
        }]
    );
}

#[test]
fn cross_distro_deduplicates_convergent_target_packages() {
    let diff = diff_packages(
        DistroFamily::DebianApt,
        DistroFamily::ArchPacman,
        &["rustc".into(), "cargo".into()],
        &[],
        &[],
    );
    assert_eq!(diff.mapped_cross_distro.len(), 1);
    assert_eq!(diff.mapped_cross_distro[0].target, "rust");
}

#[test]
fn os_adapter_structs_roundtrip_snake_case_json() {
    let diff = PackageDiff {
        install_native: vec!["git".into()],
        install_aur: vec!["yay".into()],
        mapped_cross_distro: vec![MappedPackage {
            canonical: "fd".into(),
            source: "fd-find".into(),
            target: "fd".into(),
        }],
        unmapped: vec!["custom-pkg".into()],
        third_party_repos: vec![ThirdPartyRepoDecision {
            name: "docker.sources".into(),
            uri: "https://download.docker.com".into(),
            auto_transfer: false,
            reason: "distro mismatch".into(),
        }],
    };
    let json = serde_json::to_string(&diff).expect("serialize PackageDiff");
    assert!(json.contains("\"install_native\""));
    assert!(json.contains("\"mapped_cross_distro\""));
    assert!(json.contains("\"third_party_repos\""));
    assert!(json.contains("\"auto_transfer\""));
    let decoded: PackageDiff = serde_json::from_str(&json).expect("deserialize PackageDiff");
    assert_eq!(decoded, diff);
}

#[test]
fn probe_local_os_succeeds_on_host_without_panicking() {
    let probed = probe_local_os().expect("probe_local_os should succeed on Linux host");
    assert!(!probed.os_release.id.is_empty());
    assert_eq!(probed.distro_family, probed.os_release.distro_family);
}

#[test]
fn dnf_probe_command_spec_includes_trailing_newline_in_queryformat() {
    let (native_cmd, aur_cmd) = package_probe_commands(DistroFamily::FedoraDnf);
    let spec = native_cmd.expect("FedoraDnf should have a native probe command");
    assert!(aur_cmd.is_none());
    assert_eq!(spec.program, "dnf");
    assert_eq!(
        spec.args,
        &["repoquery", "--userinstalled", "--qf", "%{name}\n"]
    );
    assert!(!spec.allow_empty_exit_one);
}

#[test]
fn pacman_command_interpreter_handles_empty_exit_one_vs_real_errors() {
    let (native_cmd, aur_cmd) = package_probe_commands(DistroFamily::ArchPacman);
    let native_spec = native_cmd.expect("ArchPacman should have a native probe command");
    let aur_spec = aur_cmd.expect("ArchPacman should have an AUR probe command");
    assert!(native_spec.allow_empty_exit_one);
    assert!(aur_spec.allow_empty_exit_one);

    // Clean exit 1 with empty stdout and empty stderr -> empty list (no AUR/foreign packages).
    let empty_ok = interpret_command_lines(
        "pacman -Qqem",
        Some(1),
        b"",
        b"",
        aur_spec.allow_empty_exit_one,
    )
    .expect("exit 1 with empty stdout/stderr should yield empty package list");
    assert!(empty_ok.is_empty());

    // Exit 1 with stderr error message -> CommandFailed.
    let err_stderr = interpret_command_lines(
        "pacman -Qqem",
        Some(1),
        b"",
        b"error: failed to initialize alpm library\n",
        aur_spec.allow_empty_exit_one,
    )
    .expect_err("exit 1 with non-empty stderr must fail");
    assert!(matches!(err_stderr, OsError::CommandFailed { .. }));

    // Exit 1 with non-empty stdout -> CommandFailed.
    let err_stdout = interpret_command_lines(
        "pacman -Qqem",
        Some(1),
        b"partial-pkg\n",
        b"",
        aur_spec.allow_empty_exit_one,
    )
    .expect_err("exit 1 with non-empty stdout must fail");
    assert!(matches!(err_stdout, OsError::CommandFailed { .. }));

    // Exit 2 (even with empty stderr) -> CommandFailed.
    let err_exit2 = interpret_command_lines(
        "pacman -Qqem",
        Some(2),
        b"",
        b"",
        aur_spec.allow_empty_exit_one,
    )
    .expect_err("exit 2 must fail");
    assert!(matches!(err_exit2, OsError::CommandFailed { .. }));

    // Non-pacman commands (allow_empty_exit_one = false) must fail on exit 1 even when empty.
    let apt_err = interpret_command_lines("apt-mark showmanual", Some(1), b"", b"", false)
        .expect_err("apt-mark exit 1 must fail");
    assert!(matches!(apt_err, OsError::CommandFailed { .. }));
}
