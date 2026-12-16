//! File-system safety guards: quarantine exclusions, path-traversal protection,
//! dynamic `$HOME` scanning, disk-space validation, and running-app lock detection.

use std::borrow::Cow;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

use crate::model::{HomeEntry, RunningAppWarning, TransferItem};

/// Minimum free-space reserve (2 GiB) required on the receiver after transfer and backups.
pub const MIN_SPACE_RESERVE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

const MAX_SYMLINK_DEPTH: u8 = 40;

const DEV_MANIFEST_LOCKFILES: &[&str] = &[
    "Cargo.lock",
    "yarn.lock",
    "poetry.lock",
    "uv.lock",
    "Gemfile.lock",
    "composer.lock",
    "flake.lock",
    "pdm.lock",
    "mix.lock",
    "bun.lock",
    "Pipfile.lock",
    "Podfile.lock",
];

const RECOGNIZED_DOT_ENTRIES: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".bashrc",
    ".bash_profile",
    ".bash_aliases",
    ".bash_logout",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".profile",
    ".inputrc",
    ".aliases",
    ".exports",
    ".gitconfig",
    ".gitignore_global",
    ".gitignore",
    ".gitattributes",
    ".editorconfig",
    ".vimrc",
    ".vim",
    ".nanorc",
    ".tmux.conf",
    ".tmux",
    ".config/git",
    ".config/gh",
    ".config/nvim",
    ".config/helix",
    ".config/fish",
    ".config/starship.toml",
    ".config/alacritty",
    ".config/kitty",
    ".config/wezterm",
    ".local/bin",
    ".gemini",
    ".claude",
    ".agents",
    ".codex",
    ".cursor",
    ".opencode",
    ".config/opencode",
    ".arduino15",
    ".npmrc",
    ".curlrc",
    ".wgetrc",
    ".cargo/config.toml",
    ".docker/config.json",
    ".kube",
    ".aws",
];

/// Reason a relative `$HOME` path is excluded from transfer or post-processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExcludeReason {
    Cache,
    LockFile,
    AuthKeys,
    HardwareQuarantine,
    Trash,
}

/// Errors produced by path safety validation, `$HOME` scanning, or `statvfs` queries.
#[derive(Debug, Error)]
pub enum SafetyError {
    #[error("relative target path must not be empty")]
    EmptyPath,
    #[error("path contains an interior NUL byte")]
    NulByteInPath,
    #[error("absolute target path is not allowed: {0}")]
    AbsolutePath(PathBuf),
    #[error("path traversal (`..`) is not allowed: {0}")]
    PathTraversal(PathBuf),
    #[error("target path resolves outside home directory {home}: {resolved}")]
    SymlinkEscape { home: PathBuf, resolved: PathBuf },
    #[error("I/O error while inspecting {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("statvfs failed for {path}: {source}")]
    Statvfs {
        path: PathBuf,
        #[source]
        source: nix::errno::Errno,
    },
}

/// Error returned when receiver available disk space cannot fit transfer, backups, and reserve.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error(
    "insufficient disk space: available {available_bytes} bytes, required {required_bytes} bytes \
     (selected {selected_bytes} + backup {backup_estimate_bytes} + reserve {reserve_bytes}), \
     short by {shortfall_bytes} bytes"
)]
pub struct SpaceError {
    pub available_bytes: u64,
    pub required_bytes: u64,
    pub selected_bytes: u64,
    pub backup_estimate_bytes: u64,
    pub reserve_bytes: u64,
    pub shortfall_bytes: u64,
}

/// Classifies a relative path under `$HOME` against LinMove's mandatory exclusion and quarantine rules.
pub fn check_excluded(rel_path: &Path) -> Option<ExcludeReason> {
    let comps: Vec<Cow<'_, str>> = rel_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(part) => Some(part.to_string_lossy()),
            _ => None,
        })
        .collect();

    if comps.is_empty() {
        return None;
    }

    if is_auth_keys(&comps) {
        return Some(ExcludeReason::AuthKeys);
    }
    if is_trash(&comps) {
        return Some(ExcludeReason::Trash);
    }
    if is_hardware_quarantine(&comps) {
        return Some(ExcludeReason::HardwareQuarantine);
    }
    if is_cache(&comps) {
        return Some(ExcludeReason::Cache);
    }
    if is_lock_file(&comps) {
        return Some(ExcludeReason::LockFile);
    }

    None
}

/// Checks whether a [`TransferItem`] is excluded by LinMove's quarantine/exclusion rules.
pub fn is_item_excluded(item: &TransferItem) -> Option<ExcludeReason> {
    check_excluded(Path::new(&item.rel_path))
}

fn is_auth_keys(comps: &[Cow<'_, str>]) -> bool {
    comps.len() == 2
        && comps[0] == ".ssh"
        && matches!(comps[1].as_ref(), "authorized_keys" | "authorized_keys2")
}

fn is_trash(comps: &[Cow<'_, str>]) -> bool {
    comps.len() >= 3 && comps[0] == ".local" && comps[1] == "share" && comps[2] == "Trash"
}

fn is_cache(comps: &[Cow<'_, str>]) -> bool {
    if comps[0] == ".cache" {
        return true;
    }
    if comps.len() >= 4 && comps[0] == ".var" && comps[1] == "app" && comps[3] == "cache" {
        return true;
    }
    if comps.iter().any(|c| {
        matches!(
            c.as_ref(),
            "node_modules"
                | ".venv"
                | "__pycache__"
                | ".pytest_cache"
                | ".mypy_cache"
                | ".ruff_cache"
                | ".tox"
        )
    }) {
        return true;
    }
    // Match Cargo `target/{debug,release,CACHEDIR.TAG,.rustc_info.json}` inside visible projects
    // without falsely excluding unrelated user folders named `target`.
    if !comps[0].starts_with('.') {
        for (idx, c) in comps.iter().enumerate().skip(1) {
            if c == "target"
                && comps.get(idx + 1).is_some_and(|next| {
                    matches!(
                        next.as_ref(),
                        "debug" | "release" | "CACHEDIR.TAG" | ".rustc_info.json"
                    )
                })
            {
                return true;
            }
        }
    }
    false
}

fn is_hardware_quarantine(comps: &[Cow<'_, str>]) -> bool {
    if matches!(comps[0].as_ref(), ".Xauthority" | ".ICEauthority" | ".dbus") {
        return true;
    }
    if comps[0] == ".config" && comps.len() >= 2 {
        match comps[1].as_ref() {
            "kwinoutputconfig.json" | "monitors.xml" if comps.len() == 2 => return true,
            "pulse" => return true,
            "pipewire" | "wireplumber" | "pipewire-media-session"
                if comps[2..].iter().any(|p| has_hardware_binding_marker(p)) =>
            {
                return true;
            }
            _ => {}
        }
    }
    if comps.len() >= 3 && comps[0] == ".local" {
        if comps[1] == "state" && comps[2] == "wireplumber" {
            return true;
        }
        if comps[1] == "share" && comps[2] == "kscreen" {
            return true;
        }
    }
    false
}

fn has_hardware_binding_marker(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "pci-",
        "pci_",
        "0000:",
        "0000_",
        "usb-",
        "usb_",
        "alsa_card",
        "alsa_output",
        "alsa_input",
        "bluez_card",
        "bluez_output",
        "bluez_input",
        "bluez",
        "default-routes",
        "default-profile",
        "default-nodes",
        "restore-stream",
        "hardware",
        "hw-",
        "hw_",
        "mac-",
        "mac_",
    ];
    MARKERS.iter().any(|m| lower.contains(m)) || contains_mac_address(&lower)
}

fn contains_mac_address(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 17 {
        return false;
    }
    for win in bytes.windows(17) {
        let sep = win[2];
        if !matches!(sep, b':' | b'-' | b'_') {
            continue;
        }
        let valid = (0..6).all(|i| {
            let off = i * 3;
            win[off].is_ascii_hexdigit()
                && win[off + 1].is_ascii_hexdigit()
                && (i == 5 || win[off + 2] == sep)
        });
        if valid {
            return true;
        }
    }
    false
}

fn is_lock_file(comps: &[Cow<'_, str>]) -> bool {
    if comps.iter().any(|c| {
        matches!(
            c.as_ref(),
            "SingletonLock"
                | "SingletonSocket"
                | "SingletonCookie"
                | "LOCK"
                | ".parentlock"
                | "steam.pipe"
                | "steam.pid"
        )
    }) {
        return true;
    }
    let Some(file_name) = comps.last().map(Cow::as_ref) else {
        return false;
    };
    if matches!(
        file_name,
        ".Xauthority-c" | ".Xauthority-l" | ".ICEauthority-c" | ".ICEauthority-l"
    ) {
        return true;
    }
    file_name.ends_with(".lock") && !DEV_MANIFEST_LOCKFILES.contains(&file_name)
}

/// Validates that `rel_path` stays strictly inside `home_dir`, rejecting empty paths,
/// NUL bytes, absolute paths, `..` traversal, and any existing (even dangling) symlink escape.
pub fn validate_target_path(home_dir: &Path, rel_path: &Path) -> Result<PathBuf, SafetyError> {
    if home_dir.as_os_str().as_bytes().contains(&0) || rel_path.as_os_str().as_bytes().contains(&0)
    {
        return Err(SafetyError::NulByteInPath);
    }

    let mut clean_rel = PathBuf::new();
    let mut has_normal = false;
    for comp in rel_path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                return Err(SafetyError::AbsolutePath(rel_path.to_path_buf()));
            }
            Component::ParentDir => {
                return Err(SafetyError::PathTraversal(rel_path.to_path_buf()));
            }
            Component::CurDir => {}
            Component::Normal(part) => {
                clean_rel.push(part);
                has_normal = true;
            }
        }
    }
    if !has_normal {
        return Err(SafetyError::EmptyPath);
    }

    let canonical_home = fs::canonicalize(home_dir).map_err(|source| SafetyError::Io {
        path: home_dir.to_path_buf(),
        source,
    })?;

    let (resolved, _) = resolve_posix(&canonical_home, &clean_rel, &canonical_home, 0)?;
    if !resolved.starts_with(&canonical_home) {
        return Err(SafetyError::SymlinkEscape {
            home: canonical_home,
            resolved,
        });
    }
    Ok(resolved)
}

/// Validates that a relative `target` path evaluated from `safe_parent` (already inside `home_dir`)
/// resolves strictly inside `home_dir` under POSIX symlink and `..` rules.
pub fn validate_relative_target_from_dir(
    home_dir: &Path,
    safe_parent: &Path,
    target: &Path,
) -> Result<PathBuf, SafetyError> {
    if home_dir.as_os_str().as_bytes().contains(&0)
        || safe_parent.as_os_str().as_bytes().contains(&0)
        || target.as_os_str().as_bytes().contains(&0)
    {
        return Err(SafetyError::NulByteInPath);
    }

    for comp in target.components() {
        if matches!(comp, Component::Prefix(_) | Component::RootDir) {
            return Err(SafetyError::AbsolutePath(target.to_path_buf()));
        }
    }

    let canonical_home = fs::canonicalize(home_dir).map_err(|source| SafetyError::Io {
        path: home_dir.to_path_buf(),
        source,
    })?;
    let canonical_parent = fs::canonicalize(safe_parent).map_err(|source| SafetyError::Io {
        path: safe_parent.to_path_buf(),
        source,
    })?;
    if !canonical_parent.starts_with(&canonical_home) {
        return Err(SafetyError::SymlinkEscape {
            home: canonical_home,
            resolved: canonical_parent,
        });
    }

    let (resolved, _) = resolve_posix(&canonical_parent, target, &canonical_home, 0)?;
    if !resolved.starts_with(&canonical_home) {
        return Err(SafetyError::SymlinkEscape {
            home: canonical_home,
            resolved,
        });
    }
    Ok(resolved)
}

fn verify_symlink_within_home(
    link_path: &Path,
    canonical_home: &Path,
) -> Result<PathBuf, SafetyError> {
    let parent = link_path.parent().unwrap_or(canonical_home);
    let Some(name) = link_path.file_name() else {
        return Err(SafetyError::EmptyPath);
    };
    let (resolved, _) = resolve_posix(parent, Path::new(name), canonical_home, 0)?;
    if resolved.starts_with(canonical_home) {
        Ok(resolved)
    } else {
        Err(SafetyError::SymlinkEscape {
            home: canonical_home.to_path_buf(),
            resolved,
        })
    }
}

/// Resolves `path` from `base_dir` left-to-right following POSIX symlink and `..` rules,
/// dereferencing every existing symlink component before applying subsequent `..` segments
/// and rejecting `..` after any nonexistent component.
fn resolve_posix(
    base_dir: &Path,
    path: &Path,
    canonical_home: &Path,
    depth: u8,
) -> Result<(PathBuf, bool), SafetyError> {
    let mut current = base_dir.to_path_buf();
    let mut in_nonexistent_tail = false;

    for comp in path.components() {
        match comp {
            Component::RootDir => {
                current = PathBuf::from("/");
                in_nonexistent_tail = false;
            }
            Component::Prefix(p) => {
                current = PathBuf::from(p.as_os_str());
                in_nonexistent_tail = false;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if in_nonexistent_tail {
                    return Err(SafetyError::PathTraversal(path.to_path_buf()));
                }
                let meta = fs::symlink_metadata(&current).map_err(|source| SafetyError::Io {
                    path: current.clone(),
                    source,
                })?;
                if !meta.is_dir() {
                    return Err(SafetyError::Io {
                        path: current.clone(),
                        source: std::io::Error::new(
                            ErrorKind::NotADirectory,
                            "cannot traverse `..` through non-directory",
                        ),
                    });
                }
                current.pop();
            }
            Component::Normal(part) => {
                if in_nonexistent_tail {
                    current.push(part);
                    continue;
                }
                let candidate = current.join(part);
                match fs::symlink_metadata(&candidate) {
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        current = candidate;
                        in_nonexistent_tail = true;
                    }
                    Err(source) => {
                        return Err(SafetyError::Io {
                            path: candidate,
                            source,
                        });
                    }
                    Ok(meta) if meta.file_type().is_symlink() => {
                        if depth >= MAX_SYMLINK_DEPTH {
                            return Err(SafetyError::Io {
                                path: candidate,
                                source: std::io::Error::new(
                                    ErrorKind::InvalidInput,
                                    "too many levels of symbolic links",
                                ),
                            });
                        }
                        let target =
                            fs::read_link(&candidate).map_err(|source| SafetyError::Io {
                                path: candidate.clone(),
                                source,
                            })?;
                        if target.as_os_str().as_bytes().contains(&0) {
                            return Err(SafetyError::NulByteInPath);
                        }
                        let (resolved_target, target_nonexistent) =
                            resolve_posix(&current, &target, canonical_home, depth + 1)?;
                        // Reject symlinks inside `$HOME` that escape `$HOME`, while allowing
                        // system prefix symlinks above `$HOME` (e.g. `/home -> /var/home`)
                        // whose full resolved target still lands inside `canonical_home`.
                        if candidate.starts_with(canonical_home)
                            && !resolved_target.starts_with(canonical_home)
                        {
                            return Err(SafetyError::SymlinkEscape {
                                home: canonical_home.to_path_buf(),
                                resolved: resolved_target,
                            });
                        }
                        current = resolved_target;
                        in_nonexistent_tail = target_nonexistent;
                    }
                    Ok(_) => {
                        current =
                            fs::canonicalize(&candidate).map_err(|source| SafetyError::Io {
                                path: candidate,
                                source,
                            })?;
                    }
                }
            }
        }
    }

    Ok((current, in_nonexistent_tail))
}

/// Dynamically scans `$HOME` for all non-empty visible user directories and recognized dotfiles,
/// excluding quarantine/cache/lock/build-clutter entries and never following escaping or looping symlinks.
pub fn scan_home_directories(home_dir: &Path) -> Result<Vec<HomeEntry>, SafetyError> {
    let canonical_home = fs::canonicalize(home_dir).map_err(|source| SafetyError::Io {
        path: home_dir.to_path_buf(),
        source,
    })?;

    let mut entries = Vec::new();
    let dir_iter = fs::read_dir(&canonical_home).map_err(|source| SafetyError::Io {
        path: canonical_home.clone(),
        source,
    })?;

    for item in dir_iter {
        let entry = item.map_err(|source| SafetyError::Io {
            path: canonical_home.clone(),
            source,
        })?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let rel = Path::new(name);
        if check_excluded(rel).is_some() {
            continue;
        }
        let meta = match fs::symlink_metadata(entry.path()) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(SafetyError::Io {
                    path: entry.path(),
                    source,
                });
            }
        };
        if !meta.file_type().is_dir() {
            continue;
        }

        let mut visited = HashSet::new();
        let (size_bytes, has_content) =
            measure_dir(&entry.path(), rel, &canonical_home, &mut visited)?;
        if has_content {
            entries.push(HomeEntry {
                rel_path: name.to_string(),
                size_bytes,
                is_dir: true,
                is_hidden: false,
                selected_by_default: true,
            });
        }
    }

    for &dot_rel_str in RECOGNIZED_DOT_ENTRIES {
        let dot_rel = Path::new(dot_rel_str);
        if check_excluded(dot_rel).is_some() {
            continue;
        }
        // Validate every ancestor prefix first so an escaping `.local`/`.config` symlink cannot
        // redirect `symlink_metadata` into a target outside `$HOME`.
        let Ok(full_path) = validate_target_path(&canonical_home, dot_rel) else {
            continue;
        };
        let sym_meta = match fs::symlink_metadata(&full_path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(SafetyError::Io {
                    path: full_path,
                    source,
                });
            }
        };

        let (resolved_path, meta) = if sym_meta.file_type().is_symlink() {
            let Ok(resolved) = verify_symlink_within_home(&full_path, &canonical_home) else {
                continue;
            };
            let Ok(target_meta) = fs::metadata(&resolved) else {
                continue;
            };
            (resolved, target_meta)
        } else {
            (full_path, sym_meta)
        };

        if meta.is_dir() {
            let mut visited = HashSet::new();
            let (size_bytes, has_content) =
                measure_dir(&resolved_path, dot_rel, &canonical_home, &mut visited)?;
            if has_content {
                entries.push(HomeEntry {
                    rel_path: dot_rel_str.to_string(),
                    size_bytes,
                    is_dir: true,
                    is_hidden: true,
                    selected_by_default: true,
                });
            }
        } else if meta.is_file() {
            entries.push(HomeEntry {
                rel_path: dot_rel_str.to_string(),
                size_bytes: meta.len(),
                is_dir: false,
                is_hidden: true,
                selected_by_default: true,
            });
        }
    }

    entries.sort_by(|a, b| {
        a.is_hidden
            .cmp(&b.is_hidden)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    Ok(entries)
}

fn measure_dir(
    dir_path: &Path,
    rel_dir: &Path,
    canonical_home: &Path,
    visited: &mut HashSet<(u64, u64)>,
) -> Result<(u64, bool), SafetyError> {
    let dir_meta = match fs::symlink_metadata(dir_path) {
        Ok(m) => m,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::PermissionDenied) => {
            return Ok((0, false));
        }
        Err(source) => {
            return Err(SafetyError::Io {
                path: dir_path.to_path_buf(),
                source,
            });
        }
    };
    if !visited.insert((dir_meta.dev(), dir_meta.ino())) {
        return Ok((0, false));
    }

    let read_dir = match fs::read_dir(dir_path) {
        Ok(rd) => rd,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::PermissionDenied) => {
            return Ok((0, false));
        }
        Err(source) => {
            return Err(SafetyError::Io {
                path: dir_path.to_path_buf(),
                source,
            });
        }
    };

    let mut total_bytes = 0u64;
    let mut has_content = false;

    for item in read_dir {
        let entry = match item {
            Ok(e) => e,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => continue,
            Err(source) => {
                return Err(SafetyError::Io {
                    path: dir_path.to_path_buf(),
                    source,
                });
            }
        };
        let child_name = entry.file_name();
        let child_rel = rel_dir.join(&child_name);
        if check_excluded(&child_rel).is_some() {
            continue;
        }

        let child_path = entry.path();
        let child_meta = match fs::symlink_metadata(&child_path) {
            Ok(m) => m,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::PermissionDenied) => {
                continue;
            }
            Err(source) => {
                return Err(SafetyError::Io {
                    path: child_path,
                    source,
                });
            }
        };

        if child_meta.file_type().is_symlink() {
            if verify_symlink_within_home(&child_path, canonical_home).is_ok() {
                total_bytes = total_bytes.saturating_add(child_meta.len());
                has_content = true;
            }
            continue;
        }

        if child_meta.file_type().is_dir() {
            if is_rust_target_clutter(&child_path, dir_path, &child_rel, &child_name) {
                continue;
            }
            let (sub_bytes, sub_has_content) =
                measure_dir(&child_path, &child_rel, canonical_home, visited)?;
            total_bytes = total_bytes.saturating_add(sub_bytes);
            has_content |= sub_has_content;
        } else if child_meta.file_type().is_file() {
            total_bytes = total_bytes.saturating_add(child_meta.len());
            has_content = true;
        }
    }

    Ok((total_bytes, has_content))
}

fn is_rust_target_clutter(
    dir_path: &Path,
    parent_dir: &Path,
    rel_dir: &Path,
    dir_name: &OsStr,
) -> bool {
    if dir_name != OsStr::new("target") {
        return false;
    }
    let in_visible_dir = rel_dir
        .components()
        .next()
        .is_some_and(|c| !c.as_os_str().as_bytes().starts_with(b"."));
    if !in_visible_dir {
        return false;
    }
    parent_dir.join("Cargo.toml").is_file()
        || dir_path.join("CACHEDIR.TAG").is_file()
        || dir_path.join(".rustc_info.json").is_file()
        || dir_path.join("debug").is_dir()
        || dir_path.join("release").is_dir()
}

/// Queries unprivileged available disk bytes for `path` via `statvfs(2)`.
pub fn query_available_space(path: &Path) -> Result<u64, SafetyError> {
    let stat = nix::sys::statvfs::statvfs(path).map_err(|source| SafetyError::Statvfs {
        path: path.to_path_buf(),
        source,
    })?;
    let unit = if stat.fragment_size() > 0 {
        stat.fragment_size()
    } else {
        stat.block_size()
    };
    #[allow(clippy::unnecessary_cast)]
    let bytes = (unit as u64).saturating_mul(stat.blocks_available() as u64);
    Ok(bytes)
}

/// Validates that `available_bytes >= selected_bytes + backup_estimate_bytes + max(5% of selected_bytes, 2 GiB)`.
pub fn check_free_space(
    available_bytes: u64,
    selected_bytes: u64,
    backup_estimate_bytes: u64,
) -> Result<(), SpaceError> {
    let reserve_bytes = (selected_bytes / 20).max(MIN_SPACE_RESERVE_BYTES);
    let total_required =
        u128::from(selected_bytes) + u128::from(backup_estimate_bytes) + u128::from(reserve_bytes);
    let available_u128 = u128::from(available_bytes);

    if available_u128 < total_required {
        let shortfall_bytes = (total_required - available_u128).min(u128::from(u64::MAX)) as u64;
        let required_bytes = total_required.min(u128::from(u64::MAX)) as u64;
        return Err(SpaceError {
            available_bytes,
            required_bytes,
            selected_bytes,
            backup_estimate_bytes,
            reserve_bytes,
            shortfall_bytes,
        });
    }

    Ok(())
}

struct KnownLockedApp {
    aliases: &'static [&'static str],
    proc_names: &'static [&'static str],
}

const KNOWN_LOCKED_APPS: &[KnownLockedApp] = &[
    KnownLockedApp {
        aliases: &[
            "google-chrome",
            "google-chrome-stable",
            "google-chrome-beta",
            "google-chrome-unstable",
            "com.google.chrome",
        ],
        proc_names: &["chrome", "google-chrome", "google-chrome-stable"],
    },
    KnownLockedApp {
        aliases: &[
            "chromium",
            "chromium-browser",
            "org.chromium.chromium",
            "ungoogled-chromium",
        ],
        proc_names: &[
            "chromium",
            "chromium-browser",
            "chromium-bin",
            "ungoogled-chromium",
        ],
    },
    KnownLockedApp {
        aliases: &["firefox", "firefox-esr", "org.mozilla.firefox"],
        proc_names: &["firefox", "firefox-esr", "firefox-bin"],
    },
    KnownLockedApp {
        aliases: &["thunderbird", "org.mozilla.thunderbird"],
        proc_names: &["thunderbird", "thunderbird-bin"],
    },
    KnownLockedApp {
        aliases: &["telegram", "telegram-desktop", "org.telegram.desktop"],
        proc_names: &["telegram-desktop", "telegram"],
    },
    KnownLockedApp {
        aliases: &[
            "discord",
            "com.discordapp.discord",
            "vesktop",
            "dev.vencord.vesktop",
        ],
        proc_names: &["discord", "discordcanary", "discordptb", "vesktop"],
    },
    KnownLockedApp {
        aliases: &["steam", "com.valvesoftware.steam"],
        proc_names: &["steam", "steamwebhelper"],
    },
    KnownLockedApp {
        aliases: &["signal-desktop", "signal", "org.signal.signal"],
        proc_names: &["signal-desktop", "signal"],
    },
    KnownLockedApp {
        aliases: &["slack", "com.slack.slack"],
        proc_names: &["slack"],
    },
    KnownLockedApp {
        aliases: &["brave", "brave-browser", "com.brave.browser"],
        proc_names: &["brave", "brave-browser"],
    },
    KnownLockedApp {
        aliases: &["vivaldi", "vivaldi-stable", "com.vivaldi.vivaldi"],
        proc_names: &["vivaldi", "vivaldi-bin", "vivaldi-stable"],
    },
    KnownLockedApp {
        aliases: &["obsidian", "md.obsidian.obsidian"],
        proc_names: &["obsidian"],
    },
    KnownLockedApp {
        aliases: &["element-desktop", "element", "im.riot.riot"],
        proc_names: &["element-desktop", "element"],
    },
];

struct ProcSnapshot {
    pid: u32,
    comm: String,
    cmdline_args: Vec<String>,
}

/// Scans `proc_root` (typically `/proc`) for running browsers, messengers, and gaming clients
/// matching `selected_app_ids` so the user can close them before SQLite/LevelDB files are copied.
pub fn detect_running_locked_apps(
    proc_root: &Path,
    selected_app_ids: &[String],
) -> Vec<RunningAppWarning> {
    if selected_app_ids.is_empty() {
        return Vec::new();
    }

    let Ok(proc_entries) = fs::read_dir(proc_root) else {
        return Vec::new();
    };

    let mut procs = Vec::new();
    for entry in proc_entries.flatten() {
        let fname = entry.file_name();
        let Some(pid) = fname.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let proc_dir = entry.path();
        let comm = fs::read_to_string(proc_dir.join("comm"))
            .map(|s| s.trim_end_matches(['\n', '\r']).to_string())
            .unwrap_or_default();
        let cmdline_args: Vec<String> = fs::read(proc_dir.join("cmdline"))
            .map(|bytes| {
                bytes
                    .split(|&b| b == 0)
                    .filter(|slice| !slice.is_empty())
                    .map(|slice| String::from_utf8_lossy(slice).into_owned())
                    .collect()
            })
            .unwrap_or_default();

        if comm.is_empty() && cmdline_args.is_empty() {
            continue;
        }
        procs.push(ProcSnapshot {
            pid,
            comm,
            cmdline_args,
        });
    }

    // Sort by (is_child_process, pid) so primary processes win deduplication deterministically.
    procs.sort_by_key(|p| {
        let is_child = p.cmdline_args.iter().any(|arg| arg.starts_with("--type="));
        (is_child, p.pid)
    });

    let mut seen_app_ids = HashSet::new();
    let mut warnings = Vec::new();

    for app_id in selected_app_ids {
        let app_lower = app_id.to_ascii_lowercase();
        if !seen_app_ids.insert(app_lower.clone()) {
            continue;
        }

        let matched = if let Some(rule) = KNOWN_LOCKED_APPS
            .iter()
            .find(|r| r.aliases.contains(&app_lower.as_str()))
        {
            find_matching_proc(&procs, rule.proc_names.iter().copied())
        } else {
            let fallback = build_fallback_proc_names(&app_lower);
            find_matching_proc(&procs, fallback.iter().map(String::as_str))
        };

        if let Some((process_name, pid)) = matched {
            warnings.push(RunningAppWarning {
                app_id: app_id.clone(),
                process_name,
                pid,
            });
        }
    }

    warnings
}

fn build_fallback_proc_names(app_lower: &str) -> Vec<String> {
    let mut names = vec![app_lower.to_string()];
    if let Some(last) = app_lower.rsplit('.').next() {
        if last != app_lower && !last.is_empty() {
            names.push(last.to_string());
        }
    }
    names
}

fn find_matching_proc<'a, I>(procs: &[ProcSnapshot], needles: I) -> Option<(String, u32)>
where
    I: IntoIterator<Item = &'a str> + Clone,
{
    for proc in procs {
        if proc_matches(proc, needles.clone()) {
            let process_name = if !proc.comm.is_empty() {
                proc.comm.clone()
            } else {
                proc.cmdline_args
                    .first()
                    .and_then(|arg| Path::new(arg).file_name())
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default()
            };
            return Some((process_name, proc.pid));
        }
    }
    None
}

fn proc_matches<'a, I>(proc: &ProcSnapshot, needles: I) -> bool
where
    I: IntoIterator<Item = &'a str>,
{
    let comm_lower = proc.comm.to_ascii_lowercase();
    let arg0_lower = proc
        .cmdline_args
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let arg0_base = Path::new(&arg0_lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let is_electron_host = arg0_base.starts_with("electron");

    for needle in needles {
        // Linux `/proc/<pid>/comm` truncates `TASK_COMM_LEN` to 15 bytes.
        let comm_limit = needle
            .char_indices()
            .take_while(|&(i, c)| i + c.len_utf8() <= 15)
            .last()
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        let needle_trunc = &needle[..comm_limit];

        if !comm_lower.is_empty() && (comm_lower == needle || comm_lower == needle_trunc) {
            return true;
        }
        if arg0_base == needle {
            return true;
        }
        if is_electron_host
            && proc.cmdline_args.iter().skip(1).any(|arg| {
                Path::new(&arg.to_ascii_lowercase())
                    .components()
                    .any(|c| c.as_os_str().to_str() == Some(needle))
            })
        {
            return true;
        }
    }
    false
}
