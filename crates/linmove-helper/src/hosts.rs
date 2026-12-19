//! `/etc/hosts` safe diffing, merging (`# Added by LinMove (<session_id>)`), backup,
//! and rollback restoration.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;

use linmove_core::diff::parse_etc_hosts;
use linmove_core::model::HostEntry;
use linmove_core::privileged::{
    is_loopback_default_hostname, validate_host_entry, validate_session_id, SystemFileRecord,
};

use crate::system_ops::{
    backup_or_mark_new, safe_atomic_write_under_root, safe_read_under_root_optional, HelperError,
    HelperPaths,
};

/// Merges `entries` into `existing` `/etc/hosts` text, skipping `localhost*` aliases,
/// `127.0.1.1 <old_hostname>`, and entries already present in `existing`.
/// Returns `(merged_content, added_count)`.
pub fn merge_hosts_content(
    existing: &str,
    entries: &[HostEntry],
    session_id: &str,
    old_hostname: Option<&str>,
) -> (String, usize) {
    let existing_entries = parse_etc_hosts(existing);
    let existing_set: HashSet<(IpAddr, String)> = existing_entries
        .into_iter()
        .filter_map(|e| {
            e.ip.parse::<IpAddr>()
                .ok()
                .map(|ip| (ip, e.hostname.trim().to_ascii_lowercase()))
        })
        .collect();

    let old_host_lower = old_hostname
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty());
    let old_short_lower = old_host_lower
        .as_deref()
        .and_then(|h| h.split('.').next())
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut seen_new = HashSet::new();
    let mut to_append = Vec::new();

    for entry in entries {
        let Ok(ip) = entry.ip.trim().parse::<IpAddr>() else {
            continue;
        };
        let host = entry.hostname.trim();
        if host.is_empty() || is_loopback_default_hostname(host) {
            continue;
        }
        let host_lower = host.to_ascii_lowercase();
        let entry_short_lower = host_lower.split('.').next().unwrap_or("");

        if entry.ip.trim() == "127.0.1.1" {
            if let Some(old_full) = old_host_lower.as_deref() {
                if host_lower == old_full
                    || old_short_lower
                        .as_deref()
                        .is_some_and(|s| entry_short_lower == s)
                {
                    continue;
                }
            }
        }

        let key = (ip, host_lower);
        if existing_set.contains(&key) || !seen_new.insert(key) {
            continue;
        }

        to_append.push((entry.ip.trim().to_string(), host.to_string()));
    }

    if to_append.is_empty() {
        return (existing.to_string(), 0);
    }

    let mut out = String::from(existing);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!("# Added by LinMove ({session_id})\n"));
    for (ip, host) in &to_append {
        out.push_str(&format!("{ip}\t{host}\n"));
    }

    (out, to_append.len())
}

/// Backs up `<etc_root>/hosts` (if present) and atomically merges new `entries` under
/// `# Added by LinMove (<session_id>)`. Returns `Ok(None)` when no new entries remain after filtering.
pub fn apply_hosts(
    paths: &HelperPaths,
    session_id: &str,
    entries: &[HostEntry],
    old_hostname: Option<&str>,
) -> Result<Option<SystemFileRecord>, HelperError> {
    validate_session_id(session_id)?;
    for entry in entries {
        validate_host_entry(entry)?;
    }

    if entries.is_empty() {
        return Ok(None);
    }

    let hosts_rel = Path::new("hosts");
    let hosts_path = paths.etc_root.join(hosts_rel);
    let existing = match safe_read_under_root_optional(&paths.etc_root, hosts_rel, 4 * 1024 * 1024)?
    {
        Some((bytes, _mode)) => String::from_utf8(bytes).map_err(|_| {
            HelperError::InvalidData(format!("{} is not valid UTF-8", hosts_path.display()))
        })?,
        None => String::new(),
    };

    let (merged, added_count) = merge_hosts_content(&existing, entries, session_id, old_hostname);
    if added_count == 0 {
        return Ok(None);
    }

    let record = backup_or_mark_new(paths, session_id, hosts_rel)?;
    let target_mode = record.original_mode.unwrap_or(0o644);
    safe_atomic_write_under_root(&paths.etc_root, hosts_rel, merged.as_bytes(), target_mode)?;

    Ok(Some(record))
}
