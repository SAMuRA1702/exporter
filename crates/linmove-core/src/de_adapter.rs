//! Desktop Environment (DE) detection, inventory collection, KDE staging /
//! `linmove-apply-de.service` unit generation, and GNOME `dconf` filtering.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::DeKind;
use crate::safety::{check_excluded, validate_target_path};

/// Errors produced while staging KDE configurations or applying GNOME `dconf` settings.
#[derive(Debug, Error)]
pub enum DeError {
    #[error("invalid or unsafe relative DE config path: {0}")]
    InvalidConfigPath(String),
    #[error("invalid path for systemd unit: {0}")]
    InvalidUnitPath(String),
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("DE command `{command}` failed: {reason}")]
    CommandFailed { command: String, reason: String },
}

/// Discovered desktop-environment configuration paths and ecosystem flags for `$HOME`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DeInventory {
    pub de: DeKind,
    pub items: Vec<String>,
    pub needs_kvantum_package: bool,
    pub includes_dconf: bool,
}

/// Result of snapshotting and applying a filtered GNOME `dconf` configuration dump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct GnomeDconfApplyResult {
    pub snapshot_path: PathBuf,
    pub filtered_dump: String,
    pub applied: bool,
}

const GENERIC_DE_PATHS: &[&str] = &[
    ".local/share/fonts",
    ".fonts",
    ".local/share/icons",
    ".icons",
    ".local/share/applications",
];

const GNOME_DE_PATHS: &[&str] = &[
    ".local/share/gnome-shell/extensions",
    ".themes",
    ".local/share/themes",
    ".local/share/backgrounds",
    ".local/share/wallpapers",
    ".config/gtk-3.0",
    ".config/gtk-4.0",
    ".gtkrc-2.0",
    ".config/systemd/user",
];

const KDE_DE_PATHS: &[&str] = &[
    ".local/share/plasma",
    ".local/share/color-schemes",
    ".local/share/aurorae",
    ".local/share/wallpapers",
    ".themes",
    ".local/share/themes",
    ".config/Kvantum",
    ".local/share/Kvantum",
    ".config/gtk-3.0",
    ".config/gtk-4.0",
    ".gtkrc-2.0",
    ".config/systemd/user",
    ".config/kwinrc",
    ".config/kdeglobals",
    ".config/kglobalshortcutsrc",
    ".config/kcminputrc",
    ".config/kscreenlockerrc",
    ".config/ksmserverrc",
    ".config/breezerc",
    ".config/dolphinrc",
    ".config/konsolerc",
    ".config/plasma-org.kde.plasma.desktop-appletsrc",
    ".config/plasmashellrc",
    ".config/plasmarc",
];

/// Detects [`DeKind`] from an `XDG_CURRENT_DESKTOP`-style value using local environment
/// (`PLASMA_VERSION`) or `kplasmashell`/`plasmashell` if KDE is active, defaulting KDE major to `6`.
pub fn detect_de(env_desktop: &str) -> DeKind {
    let plasma_ver = env::var("PLASMA_VERSION")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            env::var("KDE_SESSION_VERSION")
                .ok()
                .filter(|v| !v.trim().is_empty())
        });

    let shell_stdout = if is_kde_desktop_token(env_desktop) && plasma_ver.is_none() {
        probe_plasmashell_version()
    } else {
        None
    };

    detect_de_with(env_desktop, plasma_ver.as_deref(), shell_stdout.as_deref())
}

/// Pure testable [`DeKind`] classifier accepting explicit Plasma version metadata.
pub fn detect_de_with(
    env_desktop: &str,
    plasma_version_env: Option<&str>,
    kplasmashell_stdout: Option<&str>,
) -> DeKind {
    let tokens: Vec<String> = env_desktop
        .split(':')
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|part| !part.is_empty())
        .collect();

    if tokens.iter().any(|t| {
        matches!(t.as_str(), "kde" | "plasma" | "plasma5" | "plasma6") || t.starts_with("plasma")
    }) {
        let major = plasma_version_env
            .and_then(parse_plasma_major)
            .or_else(|| kplasmashell_stdout.and_then(parse_plasma_major))
            .or_else(|| {
                if tokens.iter().any(|t| t == "plasma5") {
                    Some(5)
                } else if tokens.iter().any(|t| t == "plasma6") {
                    Some(6)
                } else {
                    None
                }
            })
            .unwrap_or(6);
        return DeKind::KdePlasma { major };
    }

    if tokens
        .iter()
        .any(|t| t == "gnome" || t.starts_with("gnome-"))
    {
        return DeKind::Gnome;
    }

    DeKind::Generic
}

/// Probes the local session environment variables (`XDG_CURRENT_DESKTOP`, `DESKTOP_SESSION`) to detect [`DeKind`].
pub fn probe_local_de() -> DeKind {
    let desktop = env::var("XDG_CURRENT_DESKTOP")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            env::var("DESKTOP_SESSION")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_default();
    detect_de(&desktop)
}

fn is_kde_desktop_token(env_desktop: &str) -> bool {
    env_desktop.split(':').any(|part| {
        let lower = part.trim().to_ascii_lowercase();
        matches!(lower.as_str(), "kde" | "plasma" | "plasma5" | "plasma6")
            || lower.starts_with("plasma")
    })
}

fn probe_plasmashell_version() -> Option<String> {
    for bin in ["kplasmashell", "plasmashell"] {
        if let Ok(output) = Command::new(bin)
            .arg("--version")
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !text.is_empty() {
                    return Some(text);
                }
            }
        }
    }
    None
}

fn parse_plasma_major(raw: &str) -> Option<u8> {
    for token in raw.split_whitespace() {
        let trimmed = token.trim_start_matches('v');
        let Some(first_part) = trimmed.split('.').next() else {
            continue;
        };
        if !first_part.is_empty() && first_part.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(major) = first_part.parse::<u8>() {
                if major > 0 {
                    return Some(major);
                }
            }
        }
    }
    None
}

/// Collects transferable desktop-environment configuration paths under `home` while strictly
/// omitting hardware-quarantined, cached, and lock files.
pub fn collect_de_items(de: &DeKind, home: &Path) -> DeInventory {
    let mut candidates: Vec<String> = GENERIC_DE_PATHS.iter().map(|s| (*s).to_string()).collect();

    match de {
        DeKind::KdePlasma { .. } => {
            candidates.extend(KDE_DE_PATHS.iter().map(|s| (*s).to_string()));
            // Also pick up any additional `~/.config/plasma*` entries on disk.
            if let Ok(entries) = fs::read_dir(home.join(".config")) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        if name.starts_with("plasma") {
                            candidates.push(format!(".config/{name}"));
                        }
                    }
                }
            }
        }
        DeKind::Gnome => {
            candidates.extend(GNOME_DE_PATHS.iter().map(|s| (*s).to_string()));
        }
        DeKind::Generic => {}
    }

    let mut found = BTreeSet::new();
    for rel in candidates {
        let rel_path = Path::new(&rel);
        if check_excluded(rel_path).is_some() {
            continue;
        }
        let Ok(resolved) = validate_target_path(home, rel_path) else {
            continue;
        };
        if resolved.exists() {
            found.insert(rel);
        }
    }

    let needs_kvantum_package = matches!(de, DeKind::KdePlasma { .. })
        && (found.contains(".config/Kvantum")
            || found.contains(".local/share/Kvantum")
            || kdeglobals_mentions_kvantum(home));

    DeInventory {
        de: *de,
        items: found.into_iter().collect(),
        needs_kvantum_package,
        includes_dconf: matches!(de, DeKind::Gnome),
    }
}

fn kdeglobals_mentions_kvantum(home: &Path) -> bool {
    let Ok(path) = validate_target_path(home, Path::new(".config/kdeglobals")) else {
        return false;
    };
    let Ok(content) = fs::read_to_string(path) else {
        return false;
    };
    content.lines().any(|line| {
        let lower = line.trim().to_ascii_lowercase();
        (lower.starts_with("widgetstyle=") || lower.starts_with("style="))
            && lower.contains("kvantum")
    })
}

/// Stages KDE configuration blobs into `staging_dir`, validating relative paths and
/// skipping hardware-quarantined or excluded files such as `kwinoutputconfig.json`.
pub fn stage_kde_configs(
    staging_dir: &Path,
    config_files: &[(String, Vec<u8>)],
) -> Result<Vec<PathBuf>, DeError> {
    fs::create_dir_all(staging_dir).map_err(|source| DeError::Io {
        path: staging_dir.to_path_buf(),
        source,
    })?;

    let mut staged_paths = Vec::new();
    for (raw_rel, bytes) in config_files {
        let clean_rel = normalize_safe_relative_path(raw_rel)?;
        let config_prefixed = Path::new(".config").join(&clean_rel);
        if check_excluded(&clean_rel).is_some() || check_excluded(&config_prefixed).is_some() {
            continue;
        }

        let target = validate_target_path(staging_dir, &clean_rel)
            .map_err(|_| DeError::InvalidConfigPath(raw_rel.clone()))?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|source| DeError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        fs::write(&target, bytes).map_err(|source| DeError::Io {
            path: target.clone(),
            source,
        })?;
        staged_paths.push(target);
    }

    Ok(staged_paths)
}

fn normalize_safe_relative_path(raw: &str) -> Result<PathBuf, DeError> {
    if raw.is_empty() || raw.as_bytes().contains(&0) {
        return Err(DeError::InvalidConfigPath(raw.to_string()));
    }
    let mut clean = PathBuf::new();
    let mut has_normal = false;
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(part) => {
                clean.push(part);
                has_normal = true;
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DeError::InvalidConfigPath(raw.to_string()));
            }
        }
    }
    if !has_normal {
        return Err(DeError::InvalidConfigPath(raw.to_string()));
    }
    Ok(clean)
}

/// Generates the systemd user oneshot unit (`linmove-apply-de.service`) that copies staged
/// KDE Plasma configs into `$HOME/.config` and `$HOME/.local` before `plasmashell` starts,
/// refreshes `kbuildsycoca6`, and disables itself.
pub fn generate_kde_next_login_unit(
    staging_dir: &Path,
    home_dir: &Path,
) -> Result<String, DeError> {
    let staging_str = validate_systemd_path(staging_dir)?;
    let home_str = validate_systemd_path(home_dir)?;

    let condition_path = escape_systemd_specifiers(&staging_str);
    let staging_arg = systemd_c_quote_arg(&staging_str);
    let home_arg = systemd_c_quote_arg(&home_str);

    Ok(format!(
        "[Unit]\n\
         Description=LinMove Apply Staged KDE Plasma Configuration\n\
         ConditionPathExists={condition_path}\n\
         Before=plasma-plasmashell.service plasma-kwin_wayland.service plasma-kwin_x11.service graphical-session.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart=/bin/sh -c 'set -e; mkdir -p \"$2/.config\"; for d in .config .local .themes .icons .fonts; do if [ -d \"$1/$d\" ]; then mkdir -p \"$2/$d\"; cp -a \"$1/$d/.\" \"$2/$d/\"; fi; done; for f in \"$1\"/* \"$1\"/.[!.]* \"$1\"/..?*; do [ -e \"$f\" ] || [ -L \"$f\" ] || continue; case \"${{f##*/}}\" in .config|.local|.themes|.icons|.fonts) ;; .gtkrc-2.0) cp -a \"$f\" \"$2/\" ;; *) cp -a \"$f\" \"$2/.config/\" ;; esac; done' linmove-apply {staging_arg} {home_arg}\n\
         ExecStartPost=-/bin/sh -c 'command -v kbuildsycoca6 >/dev/null 2>&1 && kbuildsycoca6 --noincremental || true'\n\
         ExecStartPost=-/usr/bin/env systemctl --user disable linmove-apply-de.service\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    ))
}

fn validate_systemd_path(path: &Path) -> Result<String, DeError> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty()
        || bytes
            .iter()
            .any(|&b| b == 0 || b == b'\n' || b == b'\r' || b < 0x20 || b == 0x7f)
    {
        return Err(DeError::InvalidUnitPath(
            path.to_string_lossy().into_owned(),
        ));
    }
    path.to_str()
        .map(ToString::to_string)
        .ok_or_else(|| DeError::InvalidUnitPath(path.to_string_lossy().into_owned()))
}

fn escape_systemd_specifiers(raw: &str) -> String {
    raw.replace('%', "%%")
}

fn systemd_c_quote_arg(raw: &str) -> String {
    let escaped = raw
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    format!("\"{escaped}\"")
}

/// Filters a `dconf dump /` text snapshot, keeping safe user interface, extension,
/// keybinding, and theme sections while stripping hardware, monitor, power, and display sections.
pub fn filter_gnome_dconf_dump(raw_dump: &str) -> String {
    let mut kept_blocks: Vec<String> = Vec::new();
    let mut current_section: Option<String> = None;
    let mut current_lines: Vec<&str> = Vec::new();

    let flush_block = |section: &Option<String>, lines: &mut Vec<&str>, out: &mut Vec<String>| {
        if let Some(sec) = section {
            if should_keep_dconf_section(sec) {
                while lines.last().is_some_and(|l| l.trim().is_empty()) {
                    lines.pop();
                }
                if !lines.is_empty() {
                    let mut block = format!("[{sec}]\n");
                    block.push_str(&lines.join("\n"));
                    out.push(block);
                }
            }
        }
        lines.clear();
    };

    for raw_line in raw_dump.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() >= 2 {
            flush_block(&current_section, &mut current_lines, &mut kept_blocks);
            current_section = Some(trimmed[1..trimmed.len() - 1].to_string());
        } else if current_section.is_some() {
            current_lines.push(raw_line.trim_end_matches('\r'));
        }
    }
    flush_block(&current_section, &mut current_lines, &mut kept_blocks);

    if kept_blocks.is_empty() {
        String::new()
    } else {
        let mut out = kept_blocks.join("\n\n");
        out.push('\n');
        out
    }
}

fn should_keep_dconf_section(section: &str) -> bool {
    let normalized = section.trim_matches('/').to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }

    let has_forbidden_segment = normalized.split('/').any(|seg| {
        matches!(
            seg,
            "power"
                | "peripherals"
                | "monitor"
                | "monitors"
                | "display"
                | "displays"
                | "hardware"
                | "color"
                | "wacom"
                | "bluetooth"
                | "night-light"
                | "nvidia"
                | "gpu"
                | "audio"
                | "alsa"
                | "pulse"
                | "pipewire"
                | "nm-applet"
        )
    });
    if has_forbidden_segment
        || normalized.contains("kwinoutputconfig")
        || normalized.contains("monitors.xml")
    {
        return false;
    }

    const ALLOWED_EXACT_OR_PREFIX: &[&str] = &[
        "org/gnome/desktop/interface",
        "org/gnome/desktop/background",
        "org/gnome/desktop/screensaver",
        "org/gnome/desktop/wm/preferences",
        "org/gnome/desktop/wm/keybindings",
        "org/gnome/desktop/input-sources",
        "org/gnome/desktop/calendar",
        "org/gnome/desktop/notifications",
        "org/gnome/desktop/sound",
        "org/gnome/desktop/a11y",
        "org/gnome/shell/extensions",
        "org/gnome/shell/keybindings",
        "org/gnome/shell/app-switcher",
        "org/gnome/mutter/keybindings",
        "org/gnome/mutter/wayland/keybindings",
        "org/gnome/settings-daemon/plugins/media-keys",
        "org/gnome/nautilus",
        "org/gnome/texteditor",
        "org/gnome/console",
        "org/gnome/terminal",
        "org/gtk/settings",
        "org/gtk/gtk4/settings",
    ];

    if normalized == "org/gnome/shell" {
        return true;
    }

    if ALLOWED_EXACT_OR_PREFIX
        .iter()
        .any(|prefix| normalized == *prefix || normalized.starts_with(&format!("{prefix}/")))
    {
        return true;
    }

    normalized.starts_with("org/gnome/")
        && normalized
            .split('/')
            .any(|seg| matches!(seg, "keybindings" | "extensions" | "theme"))
}

/// Saves a pre-migration snapshot of the live `dconf dump /` to `snapshot_path`, then applies
/// the filtered `raw_dconf_dump` via `dconf load /`.
pub fn snapshot_and_apply_gnome_dconf(
    snapshot_path: &Path,
    raw_dconf_dump: &str,
) -> Result<GnomeDconfApplyResult, DeError> {
    snapshot_and_apply_gnome_dconf_with(
        snapshot_path,
        raw_dconf_dump,
        || {
            let output = Command::new("dconf")
                .args(["dump", "/"])
                .env("LC_ALL", "C")
                .output()
                .map_err(|err| DeError::CommandFailed {
                    command: "dconf dump /".to_string(),
                    reason: err.to_string(),
                })?;
            if !output.status.success() {
                return Err(DeError::CommandFailed {
                    command: "dconf dump /".to_string(),
                    reason: String::from_utf8_lossy(&output.stderr).trim().to_string(),
                });
            }
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        },
        |filtered| {
            let mut child = Command::new("dconf")
                .args(["load", "/"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|err| DeError::CommandFailed {
                    command: "dconf load /".to_string(),
                    reason: err.to_string(),
                })?;

            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(filtered.as_bytes())
                    .map_err(|err| DeError::CommandFailed {
                        command: "dconf load /".to_string(),
                        reason: err.to_string(),
                    })?;
            }

            let output = child
                .wait_with_output()
                .map_err(|err| DeError::CommandFailed {
                    command: "dconf load /".to_string(),
                    reason: err.to_string(),
                })?;

            if !output.status.success() {
                return Err(DeError::CommandFailed {
                    command: "dconf load /".to_string(),
                    reason: String::from_utf8_lossy(&output.stderr).trim().to_string(),
                });
            }
            Ok(())
        },
    )
}

/// Dependency-injected helper for [`snapshot_and_apply_gnome_dconf`] so tests can verify
/// snapshot-before-load ordering and filtering without mutating the host desktop session.
pub fn snapshot_and_apply_gnome_dconf_with<DumpFn, LoadFn>(
    snapshot_path: &Path,
    raw_dconf_dump: &str,
    mut dump_current: DumpFn,
    mut apply_filtered: LoadFn,
) -> Result<GnomeDconfApplyResult, DeError>
where
    DumpFn: FnMut() -> Result<String, DeError>,
    LoadFn: FnMut(&str) -> Result<(), DeError>,
{
    let current_snapshot = dump_current()?;
    if let Some(parent) = snapshot_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| DeError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    fs::write(snapshot_path, current_snapshot.as_bytes()).map_err(|source| DeError::Io {
        path: snapshot_path.to_path_buf(),
        source,
    })?;

    let filtered_dump = filter_gnome_dconf_dump(raw_dconf_dump);
    let applied = if filtered_dump.is_empty() {
        false
    } else {
        apply_filtered(&filtered_dump)?;
        true
    };

    Ok(GnomeDconfApplyResult {
        snapshot_path: snapshot_path.to_path_buf(),
        filtered_dump,
        applied,
    })
}
