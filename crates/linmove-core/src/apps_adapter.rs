//! Application ecosystem adapters for Flatpak (`--user`/system + overrides),
//! AppImage (`~/Applications` + `.desktop` + `libfuse2`), and Snap (`--classic`).

use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::model::{AppImageInfo, FlatpakApp, FlatpakScope, SnapApp};
use crate::safety::{check_excluded, validate_target_path};

/// Default threshold (5 GiB) above which Flatpak user data profiles are split into `heavy_flatpaks`.
pub const DEFAULT_HEAVY_FLATPAK_THRESHOLD_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Parses `flatpak list` output (either single-column `--columns=application` or
/// tab-separated `Name\tApplication ID\t...`) and measures each app's data footprint under `data_root`.
pub fn parse_flatpak_list(stdout: &str, scope: FlatpakScope, data_root: &Path) -> Vec<FlatpakApp> {
    let mut seen = HashSet::new();
    let mut apps = Vec::new();

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(app_id) = extract_flatpak_app_id(line) else {
            continue;
        };
        if !seen.insert(app_id.clone()) {
            continue;
        }
        let app_data_dir = data_root.join(&app_id);
        let data_bytes = measure_flatpak_data_dir(&app_data_dir);
        apps.push(FlatpakApp {
            id: app_id,
            scope,
            data_bytes,
        });
    }

    apps
}

fn extract_flatpak_app_id(line: &str) -> Option<String> {
    if line.eq_ignore_ascii_case("application id") || line.starts_with("Name\t") {
        return None;
    }

    if line.contains('\t') {
        let cols: Vec<&str> = line.split('\t').map(str::trim).collect();
        if cols.len() >= 3 {
            if let Some(col1) = cols.get(1).copied().filter(|c| looks_like_flatpak_id(c)) {
                return Some(col1.to_string());
            }
            if let Some(rdns) = cols
                .iter()
                .find(|c| c.split('.').count() >= 3 && looks_like_flatpak_id(c))
            {
                return Some((*rdns).to_string());
            }
        } else if cols.len() == 2 {
            let c0 = cols[0];
            let c1 = cols[1];
            if matches!(c1, "user" | "system") && looks_like_flatpak_id(c0) {
                return Some(c0.to_string());
            }
            if looks_like_flatpak_id(c1) {
                return Some(c1.to_string());
            }
            if looks_like_flatpak_id(c0) {
                return Some(c0.to_string());
            }
        }
        return cols
            .iter()
            .find(|c| looks_like_flatpak_id(c))
            .map(|s| (*s).to_string());
    }

    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() == 1 {
        let tok = tokens[0];
        if looks_like_flatpak_id(tok) {
            return Some(tok.to_string());
        }
        return None;
    }

    tokens
        .into_iter()
        .find(|t| looks_like_flatpak_id(t))
        .map(ToString::to_string)
}

fn looks_like_flatpak_id(token: &str) -> bool {
    if token.is_empty() || token.contains('/') || token.contains(char::is_whitespace) {
        return false;
    }
    let parts: Vec<&str> = token.split('.').collect();
    parts.len() >= 2
        && parts.iter().all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

fn measure_flatpak_data_dir(dir: &Path) -> u64 {
    let Ok(canonical_root) = fs::canonicalize(dir) else {
        return 0;
    };
    let mut visited = HashSet::new();
    measure_dir_excluding_cache(&canonical_root, &canonical_root, true, &mut visited)
}

fn measure_dir_excluding_cache(
    dir: &Path,
    canonical_root: &Path,
    is_app_root: bool,
    visited: &mut HashSet<(u64, u64)>,
) -> u64 {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return 0;
    };
    if !meta.file_type().is_dir() || !visited.insert((meta.dev(), meta.ino())) {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };

    let mut total = 0u64;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if is_app_root && name == "cache" {
            continue;
        }
        let path = entry.path();
        let Ok(child_meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if child_meta.file_type().is_symlink() {
            continue;
        }
        if child_meta.file_type().is_dir() {
            if let Ok(resolved) = fs::canonicalize(&path) {
                if resolved.starts_with(canonical_root) {
                    total = total.saturating_add(measure_dir_excluding_cache(
                        &resolved,
                        canonical_root,
                        false,
                        visited,
                    ));
                }
            }
        } else if child_meta.file_type().is_file() {
            total = total.saturating_add(child_meta.len());
        }
    }
    total
}

/// Splits Flatpak applications into `(normal, heavy)` where entries strictly exceeding
/// `threshold_bytes` (typically 5 GiB) are moved into `heavy` for a separate UI toggle.
pub fn split_heavy_app_profiles(
    apps: &[FlatpakApp],
    threshold_bytes: u64,
) -> (Vec<FlatpakApp>, Vec<FlatpakApp>) {
    let mut normal = Vec::new();
    let mut heavy = Vec::new();

    for app in apps {
        if app.data_bytes > threshold_bytes {
            heavy.push(app.clone());
        } else {
            normal.push(app.clone());
        }
    }

    (normal, heavy)
}

/// Lists Flatpak permission override files inside `~/.local/share/flatpak/overrides`,
/// rejecting escaping symlinks via [`validate_target_path`].
pub fn find_flatpak_overrides(home: &Path) -> Vec<String> {
    let Ok(canonical_home) = fs::canonicalize(home) else {
        return Vec::new();
    };
    let Ok(overrides_dir) =
        validate_target_path(&canonical_home, Path::new(".local/share/flatpak/overrides"))
    else {
        return Vec::new();
    };
    if !overrides_dir.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(&overrides_dir) else {
        return Vec::new();
    };
    let mut results = Vec::new();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(ToString::to_string) else {
            continue;
        };
        let rel = format!(".local/share/flatpak/overrides/{name}");
        let rel_path = Path::new(&rel);
        if check_excluded(rel_path).is_some() {
            continue;
        }
        let Ok(resolved) = validate_target_path(&canonical_home, rel_path) else {
            continue;
        };
        let Ok(meta) = fs::metadata(&resolved) else {
            continue;
        };
        if meta.is_file() {
            results.push(rel);
        }
    }
    results.sort();
    results
}

/// Builds non-interactive `flatpak install` commands and an optional `flatpak update`
/// GPU runtime sync command for Receiver application setup.
pub fn flatpak_install_commands(
    apps: &[FlatpakApp],
    include_gpu_runtime_update: bool,
) -> Vec<Vec<String>> {
    let mut cmds: Vec<Vec<String>> = apps
        .iter()
        .map(|app| {
            let scope_flag = match app.scope {
                FlatpakScope::User => "--user",
                FlatpakScope::System => "--system",
            };
            vec![
                "flatpak".to_string(),
                "install".to_string(),
                "-y".to_string(),
                "--noninteractive".to_string(),
                scope_flag.to_string(),
                "flathub".to_string(),
                app.id.clone(),
            ]
        })
        .collect();

    if include_gpu_runtime_update && !apps.is_empty() {
        cmds.push(vec![
            "flatpak".to_string(),
            "update".to_string(),
            "-y".to_string(),
            "--noninteractive".to_string(),
        ]);
    }

    cmds
}

/// Probes locally installed user and system Flatpaks via `flatpak list`, degrading gracefully
/// to an empty list when `flatpak` is absent.
pub fn probe_local_flatpaks(home: &Path) -> Vec<FlatpakApp> {
    let data_root = home.join(".var/app");
    let mut all = Vec::new();
    let mut seen = HashSet::new();

    for (scope, scope_flag) in [
        (FlatpakScope::User, "--user"),
        (FlatpakScope::System, "--system"),
    ] {
        let Ok(output) = Command::new("flatpak")
            .args(["list", "--app", scope_flag, "--columns=application"])
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .output()
        else {
            return all;
        };
        if !output.status.success() {
            continue;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for app in parse_flatpak_list(&stdout, scope, &data_root) {
            if seen.insert((app.id.clone(), matches!(app.scope, FlatpakScope::User))) {
                all.push(app);
            }
        }
    }

    all
}

/// Scans `~/Applications` and `~/.local/share/applications/*.desktop` for `.AppImage` binaries
/// inside `$HOME`, skipping symlinks that escape `$HOME` and attaching matching `.desktop` paths.
pub fn scan_appimages(home: &Path) -> Vec<AppImageInfo> {
    let Ok(canonical_home) = fs::canonicalize(home) else {
        return Vec::new();
    };

    let mut discovered: BTreeMap<String, AppImageInfo> = BTreeMap::new();
    let applications_dir = canonical_home.join("Applications");
    if applications_dir.is_dir() {
        let mut visited = HashSet::new();
        collect_appimages_in_dir(
            &applications_dir,
            &canonical_home,
            &mut visited,
            &mut discovered,
        );
    }

    let desktop_dir = canonical_home.join(".local/share/applications");
    if let Ok(entries) = fs::read_dir(&desktop_dir) {
        let mut desktop_files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|ext| ext.to_str()) == Some("desktop"))
            .collect();
        desktop_files.sort();

        for desktop_path in desktop_files {
            let Ok(canonical_desktop) = fs::canonicalize(&desktop_path) else {
                continue;
            };
            if !canonical_desktop.starts_with(&canonical_home) || !canonical_desktop.is_file() {
                continue;
            }
            let Ok(rel_desktop) = canonical_desktop.strip_prefix(&canonical_home) else {
                continue;
            };
            let Ok(content) = fs::read_to_string(&canonical_desktop) else {
                continue;
            };
            let Some(exec_target) = extract_desktop_appimage_path(&content, home, &canonical_home)
            else {
                continue;
            };

            let Ok(canonical_target) = fs::canonicalize(&exec_target) else {
                continue;
            };
            if !canonical_target.starts_with(&canonical_home) || !canonical_target.is_file() {
                continue;
            }
            let Ok(rel_target) = canonical_target.strip_prefix(&canonical_home) else {
                continue;
            };
            let rel_target_str = rel_target.to_string_lossy().into_owned();
            let rel_desktop_str = rel_desktop.to_string_lossy().into_owned();
            let size_bytes = fs::metadata(&canonical_target)
                .map(|m| m.len())
                .unwrap_or(0);
            let name = appimage_display_name(&canonical_target);

            discovered
                .entry(rel_target_str.clone())
                .and_modify(|info| {
                    if info.desktop_entry.is_none() {
                        info.desktop_entry = Some(rel_desktop_str.clone());
                    }
                })
                .or_insert(AppImageInfo {
                    name,
                    path: rel_target_str,
                    desktop_entry: Some(rel_desktop_str),
                    size_bytes,
                });
        }
    }

    discovered.into_values().collect()
}

fn collect_appimages_in_dir(
    dir: &Path,
    canonical_home: &Path,
    visited: &mut HashSet<(u64, u64)>,
    out: &mut BTreeMap<String, AppImageInfo>,
) {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if !meta.file_type().is_dir() || !visited.insert((meta.dev(), meta.ino())) {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(sym_meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if sym_meta.file_type().is_symlink() {
            let Ok(resolved) = fs::canonicalize(&path) else {
                continue;
            };
            if !resolved.starts_with(canonical_home) {
                continue;
            }
            if resolved.is_dir() {
                collect_appimages_in_dir(&resolved, canonical_home, visited, out);
            } else if resolved.is_file() && is_appimage_filename(&resolved) {
                insert_appimage_record(&resolved, canonical_home, out);
            }
            continue;
        }

        if sym_meta.file_type().is_dir() {
            collect_appimages_in_dir(&path, canonical_home, visited, out);
        } else if sym_meta.file_type().is_file() && is_appimage_filename(&path) {
            insert_appimage_record(&path, canonical_home, out);
        }
    }
}

fn insert_appimage_record(
    file_path: &Path,
    canonical_home: &Path,
    out: &mut BTreeMap<String, AppImageInfo>,
) {
    let Ok(canonical_file) = fs::canonicalize(file_path) else {
        return;
    };
    if !canonical_file.starts_with(canonical_home) {
        return;
    }
    let Ok(rel_path) = canonical_file.strip_prefix(canonical_home) else {
        return;
    };
    let rel_str = rel_path.to_string_lossy().into_owned();
    let size_bytes = fs::metadata(&canonical_file).map(|m| m.len()).unwrap_or(0);
    let name = appimage_display_name(&canonical_file);
    out.entry(rel_str.clone()).or_insert(AppImageInfo {
        name,
        path: rel_str,
        desktop_entry: None,
        size_bytes,
    });
}

fn is_appimage_filename(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("appimage"))
}

fn appimage_display_name(path: &Path) -> String {
    path.file_stem()
        .or_else(|| path.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "AppImage".to_string())
}

fn extract_desktop_appimage_path(
    content: &str,
    raw_home: &Path,
    canonical_home: &Path,
) -> Option<PathBuf> {
    let mut in_desktop_entry = false;
    let mut exec_line = None;
    let mut try_exec_line = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        if let Some(val) = line.strip_prefix("Exec=") {
            exec_line = Some(val.trim().to_string());
        } else if let Some(val) = line.strip_prefix("TryExec=") {
            try_exec_line = Some(val.trim().to_string());
        }
    }

    let raw_exec = exec_line.or(try_exec_line)?;
    let tokens = split_desktop_exec_tokens(&raw_exec);
    let mut iter = tokens.into_iter().peekable();
    if iter.peek().is_some_and(|t| t == "env") {
        iter.next();
        while iter
            .peek()
            .is_some_and(|t| t.contains('=') && !t.starts_with('/'))
        {
            iter.next();
        }
    }
    let cmd_token = iter.next()?;
    let expanded = expand_home_prefix(&cmd_token, raw_home, canonical_home);
    if !is_appimage_filename(&expanded) {
        return None;
    }
    Some(expanded)
}

fn expand_home_prefix(token: &str, raw_home: &Path, canonical_home: &Path) -> PathBuf {
    if let Some(rest) = token.strip_prefix("~/") {
        return canonical_home.join(rest);
    }
    if let Some(rest) = token.strip_prefix("$HOME/") {
        return canonical_home.join(rest);
    }
    if let Some(rest) = token.strip_prefix("${HOME}/") {
        return canonical_home.join(rest);
    }
    let p = PathBuf::from(token);
    if let Ok(rest) = p.strip_prefix(raw_home) {
        return canonical_home.join(rest);
    }
    p
}

fn split_desktop_exec_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            } else if ch == '"' {
                in_double = false;
            } else {
                current.push(ch);
            }
            continue;
        }

        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            '\\' => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            c if c.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            other => current.push(other),
        }
    }

    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Checks whether FUSE 2 (`libfuse.so.2`, needed by AppImage type-2 runtime) is present on the host.
pub fn check_libfuse2_available() -> bool {
    const LIB_DIRS: &[&str] = &[
        "/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu",
        "/lib/aarch64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/lib64",
        "/usr/lib64",
        "/lib",
        "/usr/lib",
    ];
    let dir_refs: Vec<&Path> = LIB_DIRS.iter().map(Path::new).collect();
    let ldconfig_stdout = query_ldconfig_cache();
    check_libfuse2_in_paths(&dir_refs, ldconfig_stdout.as_deref())
}

/// Testable FUSE 2 check across explicit library directories and optional `ldconfig -p` output.
pub fn check_libfuse2_in_paths(lib_dirs: &[&Path], ldconfig_stdout: Option<&str>) -> bool {
    for dir in lib_dirs {
        let direct = dir.join("libfuse.so.2");
        if direct.exists() {
            return true;
        }
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if name == "libfuse.so.2" || name.starts_with("libfuse.so.2.") {
                        return true;
                    }
                }
            }
        }
    }

    if let Some(stdout) = ldconfig_stdout {
        return stdout.lines().any(|line| {
            let trimmed = line.trim();
            trimmed.contains("libfuse.so.2 ") || trimmed.ends_with("libfuse.so.2")
        });
    }

    false
}

fn query_ldconfig_cache() -> Option<String> {
    for bin in ["ldconfig", "/sbin/ldconfig", "/usr/sbin/ldconfig"] {
        if let Ok(output) = Command::new(bin)
            .arg("-p")
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .output()
        {
            if output.status.success() {
                return Some(String::from_utf8_lossy(&output.stdout).into_owned());
            }
        }
    }
    None
}

/// Parses `snap list` output into [`SnapApp`] entries, skipping base/core/snapd/bare/
/// `gtk-common-themes`/`gnome-*` runtime snaps and detecting `classic` confinement in Notes.
pub fn parse_snap_list(stdout: &str) -> Vec<SnapApp> {
    let mut seen = HashSet::new();
    let mut apps = Vec::new();

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let name = cols[0];
        let rev = cols[2];
        if rev.is_empty() || !rev.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }

        let notes = cols[cols.len() - 1];

        if is_snap_runtime_or_base(name, notes) {
            continue;
        }

        if seen.insert(name.to_string()) {
            let classic = notes
                .split(',')
                .any(|note| note.trim().eq_ignore_ascii_case("classic"));
            apps.push(SnapApp {
                name: name.to_string(),
                classic,
            });
        }
    }

    apps
}

fn is_snap_runtime_or_base(name: &str, notes: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "base" | "bare" | "core" | "snapd" | "gtk-common-themes"
    ) {
        return true;
    }
    if lower
        .strip_prefix("core")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    {
        return true;
    }
    if lower.starts_with("gnome-") {
        return true;
    }

    notes.split(',').any(|note| {
        let trimmed = note.trim().to_ascii_lowercase();
        matches!(trimmed.as_str(), "base" | "snapd" | "core")
    })
}

/// Probes whether `snapd` is available locally and collects user Snap applications.
pub fn probe_local_snaps() -> (bool, Vec<SnapApp>) {
    let snap_bin = find_snap_executable();
    let Some(bin) = snap_bin else {
        return (false, Vec::new());
    };

    let Ok(output) = Command::new(bin)
        .arg("list")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .output()
    else {
        return (false, Vec::new());
    };

    if !output.status.success() {
        return (false, Vec::new());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    (true, parse_snap_list(&stdout))
}

fn find_snap_executable() -> Option<PathBuf> {
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("snap");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    for fixed in ["/usr/bin/snap", "/snap/bin/snap"] {
        let p = Path::new(fixed);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}
