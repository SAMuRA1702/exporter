//! Chunked `BLAKE3` transfer engine with persistent resume checkpoints,
//! path-traversal/symlink-escape validation, backup recording, metadata preservation,
//! and `Pause`/`Resume`/`Cancelled` control over generic `AsyncRead + AsyncWrite`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nix::fcntl::AT_FDCWD;
use nix::sys::stat::{utimensat, UtimensatFlags};
use nix::sys::time::TimeSpec;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadHalf, WriteHalf};
use tokio::sync::watch;

use crate::framing::{
    decode_frame_payload, should_compress, write_frame, TransferFileKind, WireFrame, CHUNK_SIZE,
    CHUNK_THRESHOLD, MAX_FRAME_LEN, PROTOCOL_HEADER_LEN,
};
use crate::model::{BackupRecord, FileCheckpoint, Role, SessionCheckpoint, TransferItem};
use crate::safety::{
    check_excluded, validate_relative_target_from_dir, validate_target_path, ExcludeReason,
    SafetyError,
};

const PROTOCOL_VERSION: u32 = 1;
const MAX_SESSION_ID_LEN: usize = 128;
const MAX_PENDING_PAUSED_FRAMES: usize = 4;
const CHECKPOINT_BATCH_FILES: usize = 32;
const CHECKPOINT_FLUSH_INTERVAL: Duration = Duration::from_secs(2);

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Live transfer progress emitted to UI/CLI callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct TransferProgress {
    pub bytes_done: u64,
    pub total_bytes: u64,
    pub files_done: u64,
    pub total_files: u64,
    pub speed_bps: u64,
    pub current_path: String,
}

/// Runtime control signal watched by sender and receiver transfer loops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferControl {
    Running,
    Paused,
    Cancelled,
}

/// Configuration for [`run_sender`].
#[derive(Debug, Clone)]
pub struct SenderConfig {
    pub session_id: String,
    pub local_hostname: String,
    pub source_home: PathBuf,
    pub items: Vec<TransferItem>,
    pub state_dir: PathBuf,
}

/// Configuration for [`run_receiver`].
#[derive(Debug, Clone)]
pub struct ReceiverConfig {
    pub session_id: String,
    pub local_hostname: String,
    pub dest_home: PathBuf,
    pub state_dir: PathBuf,
    pub backup_dir: PathBuf,
}

/// Summary returned after [`run_sender`] or [`run_receiver`] completes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct TransferSummary {
    pub session_id: String,
    pub files_transferred: u64,
    pub files_skipped_resumed: u64,
    pub files_excluded: u64,
    pub bytes_total: u64,
    pub bytes_transferred: u64,
    pub chunks_sent_or_received: u64,
    pub discarded_stale_checkpoints: u64,
    pub backups: Vec<BackupRecord>,
    pub checkpoint_path: PathBuf,
}

/// Errors returned by the chunked transfer engine.
#[derive(Debug, Error)]
pub enum TransferError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("path safety check failed for {path}: {source}")]
    Safety {
        path: PathBuf,
        #[source]
        source: SafetyError,
    },
    #[error("excluded path rejected: {path} ({reason:?})")]
    ExcludedPath {
        path: PathBuf,
        reason: ExcludeReason,
    },
    #[error("escaping symlink target rejected for {link_path}: {target}")]
    SymlinkEscape { link_path: PathBuf, target: String },
    #[error("invalid session id `{0}`")]
    InvalidSessionId(String),
    #[error("session mismatch: expected `{expected}`, peer sent `{actual}`")]
    SessionMismatch { expected: String, actual: String },
    #[error("transfer protocol error: {0}")]
    Protocol(String),
    #[error("chunk {chunk_index} BLAKE3 mismatch for `{rel_path}`")]
    ChunkHashMismatch { rel_path: String, chunk_index: u32 },
    #[error("whole-file BLAKE3 mismatch for `{rel_path}`")]
    FileHashMismatch { rel_path: String },
    #[error("peer reported error ({code}): {message}")]
    PeerError { code: String, message: String },
    #[error("transfer cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ResumeSidecar {
    chunk_hashes: BTreeMap<String, BTreeMap<u32, String>>,
    expected_file_blake3: BTreeMap<String, String>,
    mtime_nanos: BTreeMap<String, u32>,
    backups: Vec<BackupRecord>,
}

#[derive(Debug, Clone)]
struct SenderEntry {
    rel_path: String,
    abs_path: PathBuf,
    kind: TransferFileKind,
    size_bytes: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    mode: u32,
}

#[derive(Debug, Clone)]
struct SafeTargetPaths {
    canonical_home: PathBuf,
    safe_parent: PathBuf,
    leaf_path: PathBuf,
    resolved_full: PathBuf,
}

struct PreparedRegularFile {
    size_bytes: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    mode: u32,
    chunk_count: u32,
    file_blake3: [u8; 32],
    cached_chunk0: Option<Vec<u8>>,
}

/// Returns the default LinMove state directory (`$XDG_STATE_HOME/linmove` or `~/.local/state/linmove`).
pub fn default_state_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("linmove");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".local/state/linmove");
    }
    PathBuf::from("/tmp/linmove-state")
}

/// Returns the default LinMove backup directory (`<home_dir>/.linmove-backup`).
pub fn default_backup_dir(home_dir: &Path) -> PathBuf {
    home_dir.join(".linmove-backup")
}

fn validate_session_id(session_id: &str) -> Result<(), TransferError> {
    if session_id.is_empty()
        || session_id.len() > MAX_SESSION_ID_LEN
        || !session_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(TransferError::InvalidSessionId(session_id.to_string()));
    }
    Ok(())
}

/// Computes the canonical checkpoint JSON path `<state_dir>/sessions/<session_id>.json`.
pub fn session_checkpoint_path(
    state_dir: &Path,
    session_id: &str,
) -> Result<PathBuf, TransferError> {
    validate_session_id(session_id)?;
    Ok(state_dir
        .join("sessions")
        .join(format!("{session_id}.json")))
}

fn session_sidecar_path(state_dir: &Path, session_id: &str) -> Result<PathBuf, TransferError> {
    validate_session_id(session_id)?;
    Ok(state_dir
        .join("sessions")
        .join(format!("{session_id}.resume.json")))
}

/// Loads an existing [`SessionCheckpoint`] from `<state_dir>/sessions/<session_id>.json`.
pub fn load_session_checkpoint(
    state_dir: &Path,
    session_id: &str,
) -> Result<Option<SessionCheckpoint>, TransferError> {
    let path = session_checkpoint_path(state_dir, session_id)?;
    match fs::read(&path) {
        Ok(bytes) => {
            let ck = serde_json::from_slice(&bytes)
                .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
            Ok(Some(ck))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(TransferError::Io(e)),
    }
}

/// Scans `<state_dir>/sessions/*.json` (skipping `*.resume.json` and completed sessions)
/// and returns incomplete session IDs sorted newest-first by `created_at_secs`.
pub fn list_incomplete_sessions(state_dir: &Path) -> Vec<String> {
    let sessions_dir = state_dir.join("sessions");
    let Ok(read_dir) = fs::read_dir(&sessions_dir) else {
        return Vec::new();
    };

    let mut incomplete: Vec<(i64, String)> = Vec::new();
    for entry in read_dir.flatten() {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if name.starts_with('.') || name.ends_with(".resume.json") {
            continue;
        }
        let Some(stem) = name.strip_suffix(".json") else {
            continue;
        };
        if crate::privileged::validate_session_id(stem).is_err() {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(cp) = serde_json::from_slice::<SessionCheckpoint>(&bytes) else {
            continue;
        };
        if cp.session_id != stem || cp.completed {
            continue;
        }
        let tx_journal = state_dir.join("transactions").join(format!("{stem}.json"));
        if tx_journal.exists() {
            continue;
        }
        incomplete.push((cp.created_at_secs, cp.session_id));
    }

    incomplete.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    incomplete.into_iter().map(|(_, id)| id).collect()
}

fn load_resume_sidecar(path: &Path) -> Result<ResumeSidecar, TransferError> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| TransferError::Io(io::Error::new(ErrorKind::InvalidData, e))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(ResumeSidecar::default()),
        Err(e) => Err(TransferError::Io(e)),
    }
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "checkpoint path missing parent"))?;
    fs::create_dir_all(parent)?;

    let bytes =
        serde_json::to_vec_pretty(value).map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.json");
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }

    fs::rename(&tmp_path, path)?;
    Ok(())
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn blake3_hex(digest: &[u8; 32]) -> String {
    blake3::Hash::from_bytes(*digest).to_hex().to_string()
}

fn expected_chunk_count(size_bytes: u64) -> Result<u32, TransferError> {
    let count = if size_bytes == 0 {
        0
    } else {
        size_bytes.div_ceil(CHUNK_SIZE as u64)
    };
    u32::try_from(count).map_err(|_| {
        TransferError::Protocol(format!(
            "file size {size_bytes} exceeds maximum supported chunk count"
        ))
    })
}

fn expected_chunk_len(size_bytes: u64, chunk_index: u32) -> Result<usize, TransferError> {
    let offset = u64::from(chunk_index) * CHUNK_SIZE as u64;
    if offset >= size_bytes {
        return Err(TransferError::Protocol(format!(
            "chunk index {chunk_index} out of bounds for size {size_bytes}"
        )));
    }
    Ok(((size_bytes - offset).min(CHUNK_SIZE as u64)) as usize)
}

fn mtime_nanos_clamped(meta: &fs::Metadata) -> u32 {
    u32::try_from(meta.mtime_nsec().clamp(0, 999_999_999)).unwrap_or(0)
}

fn hash_file_blake3(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

fn prepare_regular_file(path: &Path) -> io::Result<PreparedRegularFile> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("expected regular file at `{}`", path.display()),
        ));
    }
    let size_bytes = meta.len();
    let chunk_count = expected_chunk_count(size_bytes)
        .map_err(|e| io::Error::new(ErrorKind::InvalidInput, e.to_string()))?;
    let mtime_secs = meta.mtime();
    let mtime_nanos = mtime_nanos_clamped(&meta);
    let mode = meta.mode() & 0o777;

    if size_bytes <= CHUNK_SIZE as u64 {
        let mut buf = Vec::with_capacity(size_bytes as usize);
        File::open(path)?.read_to_end(&mut buf)?;
        let file_blake3 = *blake3::hash(&buf).as_bytes();
        let cached_chunk0 = if size_bytes > 0 { Some(buf) } else { None };
        Ok(PreparedRegularFile {
            size_bytes,
            mtime_secs,
            mtime_nanos,
            mode,
            chunk_count,
            file_blake3,
            cached_chunk0,
        })
    } else {
        let file_blake3 = hash_file_blake3(path)?;
        Ok(PreparedRegularFile {
            size_bytes,
            mtime_secs,
            mtime_nanos,
            mode,
            chunk_count,
            file_blake3,
            cached_chunk0: None,
        })
    }
}

fn read_chunk_from_file(path: &Path, chunk_index: u32, size_bytes: u64) -> io::Result<Vec<u8>> {
    let expected_len = expected_chunk_len(size_bytes, chunk_index)
        .map_err(|e| io::Error::new(ErrorKind::UnexpectedEof, e.to_string()))?;
    let offset = u64::from(chunk_index) * CHUNK_SIZE as u64;
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; expected_len];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn write_chunk_to_part(path: &Path, chunk_index: u32, data: &[u8]) -> io::Result<()> {
    let offset = u64::from(chunk_index) * CHUNK_SIZE as u64;
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(data)?;
    file.flush()?;
    Ok(())
}

fn set_mtime_nofollow(path: &Path, mtime_secs: i64, mtime_nanos: u32) -> io::Result<()> {
    let nanos = i64::from(mtime_nanos.min(999_999_999));
    let mtime = TimeSpec::new(mtime_secs, nanos);
    utimensat(
        AT_FDCWD,
        path,
        &TimeSpec::UTIME_OMIT,
        &mtime,
        UtimensatFlags::NoFollowSymlink,
    )
    .map_err(|e| io::Error::from_raw_os_error(e as i32))
}

fn part_file_path(target_path: &Path) -> PathBuf {
    let mut os = target_path.as_os_str().to_os_string();
    os.push(".linmove.part");
    PathBuf::from(os)
}

fn resolve_leaf_path_safely(
    home_dir: &Path,
    rel_path: &Path,
) -> Result<SafeTargetPaths, TransferError> {
    let canonical_home = fs::canonicalize(home_dir).map_err(|source| TransferError::Safety {
        path: home_dir.to_path_buf(),
        source: SafetyError::Io {
            path: home_dir.to_path_buf(),
            source,
        },
    })?;
    let resolved_full = validate_target_path(&canonical_home, rel_path).map_err(|source| {
        TransferError::Safety {
            path: rel_path.to_path_buf(),
            source,
        }
    })?;
    let norm = normalize_rel_path(rel_path)?;
    let norm_path = Path::new(&norm);
    let file_name = norm_path.file_name().ok_or_else(|| TransferError::Safety {
        path: rel_path.to_path_buf(),
        source: SafetyError::EmptyPath,
    })?;
    let safe_parent = match norm_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => validate_target_path(&canonical_home, parent).map_err(|source| {
            TransferError::Safety {
                path: rel_path.to_path_buf(),
                source,
            }
        })?,
        None => canonical_home.clone(),
    };
    let leaf_path = safe_parent.join(file_name);
    Ok(SafeTargetPaths {
        canonical_home,
        safe_parent,
        leaf_path,
        resolved_full,
    })
}

fn check_all_excluded(raw_rel: &Path, safe: &SafeTargetPaths) -> Option<ExcludeReason> {
    if let Some(reason) = check_excluded(raw_rel) {
        return Some(reason);
    }
    if let Ok(leaf_rel) = safe.leaf_path.strip_prefix(&safe.canonical_home) {
        if let Some(reason) = check_excluded(leaf_rel) {
            return Some(reason);
        }
    }
    if let Ok(resolved_rel) = safe.resolved_full.strip_prefix(&safe.canonical_home) {
        if let Some(reason) = check_excluded(resolved_rel) {
            return Some(reason);
        }
    }
    None
}

fn validate_incoming_symlink_target(
    safe: &SafeTargetPaths,
    rel_link_path: &Path,
    target: &str,
    create_parent_dir: bool,
) -> Result<(), TransferError> {
    if target.is_empty() || target.contains('\0') {
        return Err(TransferError::SymlinkEscape {
            link_path: rel_link_path.to_path_buf(),
            target: target.to_string(),
        });
    }

    let target_path = Path::new(target);
    if target_path.is_absolute() {
        return Err(TransferError::SymlinkEscape {
            link_path: rel_link_path.to_path_buf(),
            target: target.to_string(),
        });
    }

    let parent_rel = safe
        .safe_parent
        .strip_prefix(&safe.canonical_home)
        .map_err(|_| TransferError::SymlinkEscape {
            link_path: rel_link_path.to_path_buf(),
            target: target.to_string(),
        })?;
    let mut depth = parent_rel
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();

    for comp in target_path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                return Err(TransferError::SymlinkEscape {
                    link_path: rel_link_path.to_path_buf(),
                    target: target.to_string(),
                });
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if depth == 0 {
                    return Err(TransferError::SymlinkEscape {
                        link_path: rel_link_path.to_path_buf(),
                        target: target.to_string(),
                    });
                }
                depth -= 1;
            }
            Component::Normal(_) => {
                depth += 1;
            }
        }
    }

    if create_parent_dir {
        fs::create_dir_all(&safe.safe_parent)?;
    }

    validate_relative_target_from_dir(&safe.canonical_home, &safe.safe_parent, target_path)
        .map_err(|_| TransferError::SymlinkEscape {
            link_path: rel_link_path.to_path_buf(),
            target: target.to_string(),
        })?;

    Ok(())
}

fn normalize_rel_path(rel_path: &Path) -> Result<String, TransferError> {
    let mut parts = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(p) => {
                let s = p.to_str().ok_or_else(|| {
                    TransferError::Protocol("non-UTF-8 path is not supported".to_string())
                })?;
                parts.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(TransferError::Safety {
                    path: rel_path.to_path_buf(),
                    source: SafetyError::PathTraversal(rel_path.to_path_buf()),
                });
            }
        }
    }
    if parts.is_empty() {
        return Err(TransferError::Safety {
            path: rel_path.to_path_buf(),
            source: SafetyError::EmptyPath,
        });
    }
    Ok(parts.join("/"))
}

fn collect_sender_entries(
    source_home: &Path,
    items: &[TransferItem],
) -> Result<(Vec<SenderEntry>, u64), TransferError> {
    let canonical_home = fs::canonicalize(source_home).map_err(|source| TransferError::Safety {
        path: source_home.to_path_buf(),
        source: SafetyError::Io {
            path: source_home.to_path_buf(),
            source,
        },
    })?;

    let mut entries = Vec::new();
    let mut seen_rel = HashSet::new();
    let mut excluded_count = 0u64;

    for item in items {
        let rel = Path::new(&item.rel_path);
        if check_excluded(rel).is_some() {
            excluded_count += 1;
            continue;
        }
        let safe = resolve_leaf_path_safely(&canonical_home, rel)?;
        if check_all_excluded(rel, &safe).is_some() {
            excluded_count += 1;
            continue;
        }
        let resolved_rel = safe
            .leaf_path
            .strip_prefix(&canonical_home)
            .map(Path::to_path_buf)
            .unwrap_or_else(|_| rel.to_path_buf());
        let norm_rel = normalize_rel_path(&resolved_rel)?;
        let mut visited_dirs = HashSet::new();
        collect_path_recursive(
            &canonical_home,
            &safe.safe_parent,
            &safe.leaf_path,
            Path::new(&norm_rel),
            &mut seen_rel,
            &mut visited_dirs,
            &mut entries,
            &mut excluded_count,
        )?;
    }

    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok((entries, excluded_count))
}

#[allow(clippy::too_many_arguments)]
fn collect_path_recursive(
    canonical_home: &Path,
    parent_dir: &Path,
    abs_path: &Path,
    rel_path: &Path,
    seen_rel: &mut HashSet<String>,
    visited_dirs: &mut HashSet<(u64, u64)>,
    entries: &mut Vec<SenderEntry>,
    excluded_count: &mut u64,
) -> Result<(), TransferError> {
    if check_excluded(rel_path).is_some() {
        *excluded_count += 1;
        return Ok(());
    }
    let meta = fs::symlink_metadata(abs_path)?;
    let rel_str = rel_path.to_string_lossy().into_owned();

    if meta.file_type().is_symlink() {
        let raw_target = fs::read_link(abs_path)?;
        let Some(target_str) = raw_target.to_str() else {
            return Ok(());
        };
        let safe_for_link = SafeTargetPaths {
            canonical_home: canonical_home.to_path_buf(),
            safe_parent: parent_dir.to_path_buf(),
            leaf_path: abs_path.to_path_buf(),
            resolved_full: abs_path.to_path_buf(),
        };
        if validate_incoming_symlink_target(&safe_for_link, rel_path, target_str, false).is_err() {
            return Ok(());
        }
        if seen_rel.insert(rel_str.clone()) {
            entries.push(SenderEntry {
                rel_path: rel_str,
                abs_path: abs_path.to_path_buf(),
                kind: TransferFileKind::Symlink {
                    target: target_str.to_string(),
                },
                size_bytes: 0,
                mtime_secs: meta.mtime(),
                mtime_nanos: mtime_nanos_clamped(&meta),
                mode: meta.mode() & 0o777,
            });
        }
        return Ok(());
    }

    if meta.file_type().is_dir() {
        if !visited_dirs.insert((meta.dev(), meta.ino())) {
            return Ok(());
        }
        if seen_rel.insert(rel_str.clone()) {
            entries.push(SenderEntry {
                rel_path: rel_str,
                abs_path: abs_path.to_path_buf(),
                kind: TransferFileKind::Directory,
                size_bytes: 0,
                mtime_secs: meta.mtime(),
                mtime_nanos: mtime_nanos_clamped(&meta),
                mode: meta.mode() & 0o777,
            });
        }
        for child in fs::read_dir(abs_path)? {
            let child = child?;
            let child_name = child.file_name();
            if child_name.as_bytes().ends_with(b".linmove.part") {
                continue;
            }
            let child_rel = rel_path.join(&child_name);
            let child_abs = child.path();
            if child_name == std::ffi::OsStr::new("target")
                && child.file_type().is_ok_and(|ft| ft.is_dir())
                && is_sender_rust_target(abs_path, &child_abs, &child_rel)
            {
                *excluded_count += 1;
                continue;
            }
            collect_path_recursive(
                canonical_home,
                abs_path,
                &child_abs,
                &child_rel,
                seen_rel,
                visited_dirs,
                entries,
                excluded_count,
            )?;
        }
        return Ok(());
    }

    if meta.file_type().is_file() && seen_rel.insert(rel_str.clone()) {
        let size_bytes = meta.len();
        let _ = expected_chunk_count(size_bytes)?;
        entries.push(SenderEntry {
            rel_path: rel_str,
            abs_path: abs_path.to_path_buf(),
            kind: TransferFileKind::Regular,
            size_bytes,
            mtime_secs: meta.mtime(),
            mtime_nanos: mtime_nanos_clamped(&meta),
            mode: meta.mode() & 0o777,
        });
    }

    Ok(())
}

fn is_sender_rust_target(parent_dir: &Path, dir_path: &Path, rel_dir: &Path) -> bool {
    let in_visible_dir = rel_dir
        .components()
        .next()
        .is_some_and(|c| !c.as_os_str().as_bytes().starts_with(b"."));
    in_visible_dir
        && (parent_dir.join("Cargo.toml").is_file()
            || dir_path.join("CACHEDIR.TAG").is_file()
            || dir_path.join(".rustc_info.json").is_file()
            || dir_path.join("debug").is_dir()
            || dir_path.join("release").is_dir())
}

struct StreamFrameReader {
    len_buf: [u8; 4],
    len_pos: usize,
    body_buf: Vec<u8>,
    body_pos: usize,
}

impl StreamFrameReader {
    fn new() -> Self {
        Self {
            len_buf: [0u8; 4],
            len_pos: 0,
            body_buf: Vec::new(),
            body_pos: 0,
        }
    }

    async fn read_next<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> io::Result<WireFrame> {
        while self.len_pos < 4 {
            let n = reader.read(&mut self.len_buf[self.len_pos..]).await?;
            if n == 0 {
                return Err(io::Error::new(ErrorKind::UnexpectedEof, "early eof"));
            }
            self.len_pos += n;
        }

        if self.body_buf.is_empty() {
            let payload_len = u32::from_be_bytes(self.len_buf) as usize;
            if !(PROTOCOL_HEADER_LEN..=MAX_FRAME_LEN).contains(&payload_len) {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    format!("invalid frame length {payload_len} (max {MAX_FRAME_LEN})"),
                ));
            }
            self.body_buf = vec![0u8; payload_len];
            self.body_pos = 0;
        }

        while self.body_pos < self.body_buf.len() {
            let n = reader.read(&mut self.body_buf[self.body_pos..]).await?;
            if n == 0 {
                return Err(io::Error::new(ErrorKind::UnexpectedEof, "early eof"));
            }
            self.body_pos += n;
        }

        self.len_pos = 0;
        self.body_pos = 0;
        let raw = std::mem::take(&mut self.body_buf);
        decode_frame_payload(&raw)
    }
}

struct ControlChannel<S> {
    reader: ReadHalf<S>,
    writer: WriteHalf<S>,
    frame_reader: StreamFrameReader,
    control_rx: watch::Receiver<TransferControl>,
    watch_closed: bool,
    local_paused: bool,
    peer_paused: bool,
    pending_frames: VecDeque<WireFrame>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> ControlChannel<S> {
    fn new(stream: S, control_rx: watch::Receiver<TransferControl>) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader,
            writer,
            frame_reader: StreamFrameReader::new(),
            control_rx,
            watch_closed: false,
            local_paused: false,
            peer_paused: false,
            pending_frames: VecDeque::new(),
        }
    }

    fn is_pause_pending(&self) -> bool {
        !self.watch_closed && *self.control_rx.borrow() == TransferControl::Paused
    }

    async fn send_frame(&mut self, frame: &WireFrame) -> Result<(), TransferError> {
        write_frame(&mut self.writer, frame)
            .await
            .map_err(TransferError::Io)
    }

    async fn send_error(&mut self, code: &str, message: &str) {
        let _ = write_frame(
            &mut self.writer,
            &WireFrame::Error {
                code: code.to_string(),
                message: message.to_string(),
            },
        )
        .await;
    }

    async fn handle_local_control_transition(&mut self) -> Result<(), TransferError> {
        if self.watch_closed {
            return Ok(());
        }
        handle_control_parts(&mut self.writer, &self.control_rx, &mut self.local_paused).await
    }

    async fn wait_until_unpaused(&mut self) -> Result<(), TransferError> {
        self.handle_local_control_transition().await?;
        while self.local_paused || self.peer_paused {
            let ControlChannel {
                reader,
                writer,
                frame_reader,
                control_rx,
                watch_closed,
                local_paused,
                peer_paused,
                pending_frames,
            } = self;
            tokio::select! {
                frame_res = frame_reader.read_next(reader) => {
                    match frame_res? {
                        WireFrame::Resume => {
                            *peer_paused = false;
                        }
                        WireFrame::Pause => {
                            *peer_paused = true;
                        }
                        WireFrame::Error { code, message } => {
                            return Err(map_peer_error(code, message));
                        }
                        other => {
                            if pending_frames.len() >= MAX_PENDING_PAUSED_FRAMES {
                                return Err(TransferError::Protocol(format!(
                                    "too many in-flight frames while paused (limit {MAX_PENDING_PAUSED_FRAMES}): {other:?}"
                                )));
                            }
                            pending_frames.push_back(other);
                        }
                    }
                }
                changed = control_rx.changed(), if !*watch_closed => {
                    if changed.is_err() {
                        *watch_closed = true;
                        if *local_paused {
                            *local_paused = false;
                            write_frame(writer, &WireFrame::Resume)
                                .await
                                .map_err(TransferError::Io)?;
                        }
                    } else {
                        handle_control_parts(writer, control_rx, local_paused).await?;
                    }
                }
            }
        }
        Ok(())
    }

    async fn read_next_data_frame(&mut self) -> Result<WireFrame, TransferError> {
        self.handle_local_control_transition().await?;
        if let Some(frame) = self.pending_frames.pop_front() {
            return Ok(frame);
        }
        loop {
            let ControlChannel {
                reader,
                writer,
                frame_reader,
                control_rx,
                watch_closed,
                local_paused,
                peer_paused,
                ..
            } = self;
            let frame = tokio::select! {
                frame_res = frame_reader.read_next(reader) => frame_res?,
                changed = control_rx.changed(), if !*watch_closed => {
                    if changed.is_err() {
                        *watch_closed = true;
                        if *local_paused {
                            *local_paused = false;
                            write_frame(writer, &WireFrame::Resume)
                                .await
                                .map_err(TransferError::Io)?;
                        }
                    } else {
                        handle_control_parts(writer, control_rx, local_paused).await?;
                    }
                    continue;
                }
            };

            match frame {
                WireFrame::Pause => {
                    *peer_paused = true;
                }
                WireFrame::Resume => {
                    *peer_paused = false;
                }
                WireFrame::Error { code, message } => {
                    return Err(map_peer_error(code, message));
                }
                other => return Ok(other),
            }
        }
    }
}

async fn handle_control_parts<S: AsyncRead + AsyncWrite + Unpin>(
    writer: &mut WriteHalf<S>,
    control_rx: &watch::Receiver<TransferControl>,
    local_paused: &mut bool,
) -> Result<(), TransferError> {
    let state = *control_rx.borrow();
    match state {
        TransferControl::Cancelled => {
            let _ = write_frame(
                writer,
                &WireFrame::Error {
                    code: "cancelled".to_string(),
                    message: "transfer cancelled by local request".to_string(),
                },
            )
            .await;
            Err(TransferError::Cancelled)
        }
        TransferControl::Paused => {
            if !*local_paused {
                *local_paused = true;
                write_frame(writer, &WireFrame::Pause)
                    .await
                    .map_err(TransferError::Io)?;
            }
            Ok(())
        }
        TransferControl::Running => {
            if *local_paused {
                *local_paused = false;
                write_frame(writer, &WireFrame::Resume)
                    .await
                    .map_err(TransferError::Io)?;
            }
            Ok(())
        }
    }
}

fn map_peer_error(code: String, message: String) -> TransferError {
    if code == "cancelled" {
        TransferError::Cancelled
    } else {
        TransferError::PeerError { code, message }
    }
}

fn upsert_file_checkpoint(
    checkpoint: &mut SessionCheckpoint,
    index_map: &mut BTreeMap<String, usize>,
    file_cp: FileCheckpoint,
) {
    if let Some(&idx) = index_map.get(&file_cp.rel_path) {
        checkpoint.files[idx] = file_cp;
    } else {
        let idx = checkpoint.files.len();
        index_map.insert(file_cp.rel_path.clone(), idx);
        checkpoint.files.push(file_cp);
    }
}

fn build_index_map(checkpoint: &SessionCheckpoint) -> BTreeMap<String, usize> {
    checkpoint
        .files
        .iter()
        .enumerate()
        .map(|(i, f)| (f.rel_path.clone(), i))
        .collect()
}

fn compute_speed_bps(start: Instant, bytes_this_run: u64) -> u64 {
    let secs = start.elapsed().as_secs_f64();
    if secs > 0.001 {
        (bytes_this_run as f64 / secs) as u64
    } else {
        0
    }
}

struct SenderFlushState {
    checkpoint_path: PathBuf,
    checkpoint: SessionCheckpoint,
    cp_index: BTreeMap<String, usize>,
    dirty_files: usize,
    last_flush: Instant,
}

impl SenderFlushState {
    fn maybe_flush(&mut self, force: bool) -> Result<(), TransferError> {
        if self.dirty_files == 0 {
            return Ok(());
        }
        if force
            || self.dirty_files >= CHECKPOINT_BATCH_FILES
            || self.last_flush.elapsed() >= CHECKPOINT_FLUSH_INTERVAL
        {
            write_json_atomic(&self.checkpoint_path, &self.checkpoint)?;
            self.dirty_files = 0;
            self.last_flush = Instant::now();
        }
        Ok(())
    }
}

/// Runs the Sender transfer state machine over any `AsyncRead + AsyncWrite + Unpin` stream.
pub async fn run_sender<S, F>(
    stream: S,
    config: SenderConfig,
    control_rx: watch::Receiver<TransferControl>,
    mut on_progress: F,
) -> Result<TransferSummary, TransferError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(TransferProgress),
{
    let checkpoint_path = session_checkpoint_path(&config.state_dir, &config.session_id)?;
    let source_home = config.source_home.clone();
    let items = config.items.clone();
    let (entries, files_excluded) =
        tokio::task::spawn_blocking(move || collect_sender_entries(&source_home, &items))
            .await
            .map_err(|e| TransferError::Io(io::Error::other(e)))??;

    let checkpoint = load_session_checkpoint(&config.state_dir, &config.session_id)?
        .unwrap_or_else(|| SessionCheckpoint {
            session_id: config.session_id.clone(),
            peer_hostname: String::new(),
            created_at_secs: now_unix_secs(),
            completed: false,
            files: Vec::new(),
        });
    let cp_index = build_index_map(&checkpoint);
    let mut state = SenderFlushState {
        checkpoint_path: checkpoint_path.clone(),
        checkpoint,
        cp_index,
        dirty_files: 0,
        last_flush: Instant::now(),
    };

    let res = run_sender_loop(
        stream,
        &config,
        &entries,
        files_excluded,
        control_rx,
        &mut state,
        &mut on_progress,
    )
    .await;

    let flush_res = state.maybe_flush(true);
    match res {
        Ok(summary) => {
            flush_res?;
            Ok(summary)
        }
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_sender_loop<S, F>(
    stream: S,
    config: &SenderConfig,
    entries: &[SenderEntry],
    files_excluded: u64,
    control_rx: watch::Receiver<TransferControl>,
    state: &mut SenderFlushState,
    on_progress: &mut F,
) -> Result<TransferSummary, TransferError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(TransferProgress),
{
    let total_files = entries.len() as u64;
    let mut total_bytes: u64 = entries.iter().map(|e| e.size_bytes).sum();

    let mut ch = ControlChannel::new(stream, control_rx);
    if ch.is_pause_pending() {
        state.maybe_flush(true)?;
    }
    ch.wait_until_unpaused().await?;

    ch.send_frame(&WireFrame::Hello {
        session_id: config.session_id.clone(),
        peer_hostname: config.local_hostname.clone(),
        role: Role::Sender,
        protocol_version: PROTOCOL_VERSION,
        total_files,
        total_bytes,
    })
    .await?;

    match ch.read_next_data_frame().await? {
        WireFrame::Hello {
            session_id,
            peer_hostname,
            role: Role::Receiver,
            protocol_version: PROTOCOL_VERSION,
            ..
        } => {
            if session_id != config.session_id {
                return Err(TransferError::SessionMismatch {
                    expected: config.session_id.clone(),
                    actual: session_id,
                });
            }
            state.checkpoint.peer_hostname = peer_hostname;
        }
        other => {
            return Err(TransferError::Protocol(format!(
                "expected Receiver Hello, got {other:?}"
            )));
        }
    }

    let start = Instant::now();
    let mut bytes_done = 0u64;
    let mut files_done = 0u64;
    let mut files_transferred = 0u64;
    let mut files_skipped_resumed = 0u64;
    let mut bytes_transferred = 0u64;
    let mut chunks_sent = 0u64;
    let mut discarded_stale_checkpoints = 0u64;

    for (idx, entry) in entries.iter().enumerate() {
        if ch.is_pause_pending() {
            state.maybe_flush(true)?;
        }
        ch.wait_until_unpaused().await?;

        let file_index = u32::try_from(idx).map_err(|_| {
            TransferError::Protocol("number of transfer entries exceeds u32".to_string())
        })?;

        let (
            live_size,
            live_mtime_secs,
            live_mtime_nanos,
            live_mode,
            live_chunk_count,
            live_file_blake3,
            mut cached_chunk0,
        ) = match entry.kind {
            TransferFileKind::Regular => {
                let abs = entry.abs_path.clone();
                let prep = tokio::task::spawn_blocking(move || prepare_regular_file(&abs))
                    .await
                    .map_err(|e| TransferError::Io(io::Error::other(e)))??;
                if prep.size_bytes != entry.size_bytes {
                    total_bytes = total_bytes
                        .saturating_sub(entry.size_bytes)
                        .saturating_add(prep.size_bytes);
                }
                (
                    prep.size_bytes,
                    prep.mtime_secs,
                    prep.mtime_nanos,
                    prep.mode,
                    prep.chunk_count,
                    Some(prep.file_blake3),
                    prep.cached_chunk0,
                )
            }
            TransferFileKind::Directory | TransferFileKind::Symlink { .. } => (
                0,
                entry.mtime_secs,
                entry.mtime_nanos,
                entry.mode,
                0,
                None,
                None,
            ),
        };

        ch.send_frame(&WireFrame::FileMeta {
            file_index,
            rel_path: entry.rel_path.clone(),
            kind: entry.kind.clone(),
            size_bytes: live_size,
            mtime_secs: live_mtime_secs,
            mtime_nanos: live_mtime_nanos,
            mode: live_mode,
            chunk_count: live_chunk_count,
            file_blake3: live_file_blake3,
        })
        .await?;

        let (mut next_chunk, mut file_complete, discarded) = match ch.read_next_data_frame().await?
        {
            WireFrame::Ack {
                file_index: ack_idx,
                next_chunk_index,
                file_complete,
                discarded_stale_checkpoint,
            } if ack_idx == file_index => {
                (next_chunk_index, file_complete, discarded_stale_checkpoint)
            }
            other => {
                return Err(TransferError::Protocol(format!(
                    "expected Ack for file {file_index}, got {other:?}"
                )));
            }
        };

        if discarded {
            discarded_stale_checkpoints += 1;
        }

        if file_complete {
            bytes_done = bytes_done.saturating_add(live_size);
            files_done += 1;
            if live_chunk_count > 0 {
                files_skipped_resumed += 1;
            } else {
                files_transferred += 1;
            }
            upsert_file_checkpoint(
                &mut state.checkpoint,
                &mut state.cp_index,
                FileCheckpoint {
                    rel_path: entry.rel_path.clone(),
                    size_bytes: live_size,
                    mtime_secs: live_mtime_secs,
                    completed_chunks: (0..live_chunk_count).collect(),
                    file_blake3: live_file_blake3.as_ref().map(blake3_hex),
                },
            );
            state.dirty_files += 1;
            state.maybe_flush(live_size > CHUNK_THRESHOLD)?;

            on_progress(TransferProgress {
                bytes_done,
                total_bytes,
                files_done,
                total_files,
                speed_bps: compute_speed_bps(start, bytes_transferred),
                current_path: entry.rel_path.clone(),
            });
            continue;
        }

        let resumed_bytes = (u64::from(next_chunk) * CHUNK_SIZE as u64).min(live_size);
        bytes_done = bytes_done.saturating_add(resumed_bytes);

        let mut completed_chunks: Vec<u32> = (0..next_chunk).collect();
        while !file_complete && next_chunk < live_chunk_count {
            if ch.is_pause_pending() {
                state.maybe_flush(true)?;
            }
            ch.wait_until_unpaused().await?;

            let abs_path = entry.abs_path.clone();
            let chunk_idx = next_chunk;
            let rel_path_owned = entry.rel_path.clone();
            let preloaded = if chunk_idx == 0 {
                cached_chunk0.take()
            } else {
                None
            };
            let (chunk_bytes, chunk_hash, compressed) = tokio::task::spawn_blocking(move || {
                let data = match preloaded {
                    Some(buf) => buf,
                    None => read_chunk_from_file(&abs_path, chunk_idx, live_size)?,
                };
                let hash = *blake3::hash(&data).as_bytes();
                let compress = should_compress(Path::new(&rel_path_owned), &data);
                Ok::<_, io::Error>((data, hash, compress))
            })
            .await
            .map_err(|e| TransferError::Io(io::Error::other(e)))??;

            let chunk_len = chunk_bytes.len() as u64;
            ch.send_frame(&WireFrame::Chunk {
                file_index,
                chunk_index: chunk_idx,
                blake3: chunk_hash,
                compressed,
                data: chunk_bytes,
            })
            .await?;

            let ack = match ch.read_next_data_frame().await? {
                WireFrame::Ack {
                    file_index: ack_idx,
                    next_chunk_index,
                    file_complete: done,
                    ..
                } if ack_idx == file_index => (next_chunk_index, done),
                other => {
                    return Err(TransferError::Protocol(format!(
                        "expected chunk Ack for file {file_index}, got {other:?}"
                    )));
                }
            };

            completed_chunks.push(chunk_idx);
            next_chunk = ack.0;
            file_complete = ack.1;
            chunks_sent += 1;
            bytes_transferred = bytes_transferred.saturating_add(chunk_len);
            bytes_done = bytes_done.saturating_add(chunk_len);

            if live_size > CHUNK_THRESHOLD || file_complete {
                upsert_file_checkpoint(
                    &mut state.checkpoint,
                    &mut state.cp_index,
                    FileCheckpoint {
                        rel_path: entry.rel_path.clone(),
                        size_bytes: live_size,
                        mtime_secs: live_mtime_secs,
                        completed_chunks: completed_chunks.clone(),
                        file_blake3: if file_complete {
                            live_file_blake3.as_ref().map(blake3_hex)
                        } else {
                            None
                        },
                    },
                );
                state.dirty_files += 1;
                state.maybe_flush(live_size > CHUNK_THRESHOLD)?;
            }

            on_progress(TransferProgress {
                bytes_done,
                total_bytes,
                files_done: if file_complete {
                    files_done + 1
                } else {
                    files_done
                },
                total_files,
                speed_bps: compute_speed_bps(start, bytes_transferred),
                current_path: entry.rel_path.clone(),
            });
        }

        if !file_complete {
            return Err(TransferError::Protocol(format!(
                "receiver did not finalize `{}` after all chunks",
                entry.rel_path
            )));
        }
        files_done += 1;
        files_transferred += 1;
    }

    if ch.is_pause_pending() {
        state.maybe_flush(true)?;
    }
    ch.wait_until_unpaused().await?;
    state.maybe_flush(true)?;

    ch.send_frame(&WireFrame::Done {
        files_done,
        bytes_done,
    })
    .await?;

    match ch.read_next_data_frame().await? {
        WireFrame::Done { .. } => {
            state.checkpoint.completed = true;
            state.dirty_files += 1;
            state.maybe_flush(true)?;
        }
        other => {
            return Err(TransferError::Protocol(format!(
                "expected Receiver Done confirmation, got {other:?}"
            )));
        }
    }

    Ok(TransferSummary {
        session_id: config.session_id.clone(),
        files_transferred,
        files_skipped_resumed,
        files_excluded,
        bytes_total: total_bytes,
        bytes_transferred,
        chunks_sent_or_received: chunks_sent,
        discarded_stale_checkpoints,
        backups: Vec::new(),
        checkpoint_path: state.checkpoint_path.clone(),
    })
}

fn build_backup_index(backups: &[BackupRecord]) -> HashMap<String, usize> {
    backups
        .iter()
        .enumerate()
        .map(|(i, b)| (b.target_path.clone(), i))
        .collect()
}

fn maybe_backup_existing_target(
    target_path: &Path,
    backup_root_for_session: &Path,
    rel_path: &Path,
    existing_backup: Option<BackupRecord>,
) -> Result<BackupRecord, TransferError> {
    let target_str = target_path.to_string_lossy().into_owned();
    let meta = match fs::symlink_metadata(target_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(prev) = existing_backup {
                return Ok(prev);
            }
            return Ok(BackupRecord {
                target_path: target_str,
                backup_path: None,
                created_new: true,
            });
        }
        Err(e) => return Err(TransferError::Io(e)),
    };

    if meta.file_type().is_dir() {
        return Err(TransferError::Protocol(format!(
            "cannot overwrite existing directory `{}` with file/symlink",
            target_path.display()
        )));
    }
    if !meta.file_type().is_symlink() && !meta.file_type().is_file() {
        return Err(TransferError::Protocol(format!(
            "refusing to overwrite special file `{}`",
            target_path.display()
        )));
    }

    if let Some(prev) = existing_backup {
        return Ok(prev);
    }

    let backup_path = backup_root_for_session.join(rel_path);
    let backup_str = backup_path.to_string_lossy().into_owned();
    if fs::symlink_metadata(&backup_path).is_ok() {
        return Ok(BackupRecord {
            target_path: target_str,
            backup_path: Some(backup_str),
            created_new: false,
        });
    }

    if let Some(parent) = backup_path.parent() {
        fs::create_dir_all(parent)?;
    }

    if meta.file_type().is_symlink() {
        let link_target = fs::read_link(target_path)?;
        std::os::unix::fs::symlink(link_target, &backup_path)?;
        let mtime_secs = meta.mtime();
        let mtime_nanos = mtime_nanos_clamped(&meta);
        let _ = set_mtime_nofollow(&backup_path, mtime_secs, mtime_nanos);
    } else {
        let mut tmp_os = backup_path.as_os_str().to_os_string();
        tmp_os.push(".linmove.bak.tmp");
        let tmp_backup = PathBuf::from(tmp_os);
        let _ = fs::remove_file(&tmp_backup);
        fs::copy(target_path, &tmp_backup)?;
        fs::set_permissions(&tmp_backup, fs::Permissions::from_mode(meta.mode() & 0o777))?;
        let mtime_secs = meta.mtime();
        let mtime_nanos = mtime_nanos_clamped(&meta);
        set_mtime_nofollow(&tmp_backup, mtime_secs, mtime_nanos)?;
        fs::rename(&tmp_backup, &backup_path)?;
    }

    Ok(BackupRecord {
        target_path: target_str,
        backup_path: Some(backup_str),
        created_new: false,
    })
}

fn verify_and_prepare_backup(
    part_path: &Path,
    target_path: &Path,
    backup_session_dir: &Path,
    rel_path: &Path,
    expected_blake3: [u8; 32],
    existing_backup: Option<BackupRecord>,
) -> Result<BackupRecord, TransferError> {
    let actual_blake3 = hash_file_blake3(part_path)?;
    if actual_blake3 != expected_blake3 {
        return Err(TransferError::FileHashMismatch {
            rel_path: rel_path.to_string_lossy().into_owned(),
        });
    }
    maybe_backup_existing_target(target_path, backup_session_dir, rel_path, existing_backup)
}

fn commit_part_to_target(
    part_path: &Path,
    target_path: &Path,
    mode: u32,
    mtime_secs: i64,
    mtime_nanos: u32,
) -> io::Result<()> {
    fs::set_permissions(part_path, fs::Permissions::from_mode(mode & 0o777))?;
    set_mtime_nofollow(part_path, mtime_secs, mtime_nanos)?;
    fs::rename(part_path, target_path)
}

fn truncate_part_file(part_path: &Path) -> io::Result<()> {
    if let Some(parent) = part_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(part_path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "refusing to write through symlink at .linmove.part path",
            ));
        }
    }
    let f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(part_path)?;
    f.sync_all()?;
    Ok(())
}

struct ResumeCheckResult {
    next_chunk_index: u32,
    file_complete: bool,
    discarded_stale: bool,
}

struct ResumeEvalParams<'a> {
    checkpoint: &'a SessionCheckpoint,
    cp_index: &'a BTreeMap<String, usize>,
    sidecar: &'a ResumeSidecar,
    rel_path: &'a str,
    target_path: &'a Path,
    part_path: &'a Path,
    size_bytes: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    chunk_count: u32,
    expected_blake3: [u8; 32],
}

fn evaluate_regular_resume(
    params: ResumeEvalParams<'_>,
) -> Result<ResumeCheckResult, TransferError> {
    let ResumeEvalParams {
        checkpoint,
        cp_index,
        sidecar,
        rel_path,
        target_path,
        part_path,
        size_bytes,
        mtime_secs,
        mtime_nanos,
        chunk_count,
        expected_blake3,
    } = params;

    let Some(&idx) = cp_index.get(rel_path) else {
        truncate_part_file(part_path)?;
        return Ok(ResumeCheckResult {
            next_chunk_index: 0,
            file_complete: false,
            discarded_stale: false,
        });
    };

    let cp = &checkpoint.files[idx];
    let expected_hex = blake3_hex(&expected_blake3);

    let metadata_matches = cp.size_bytes == size_bytes
        && cp.mtime_secs == mtime_secs
        && sidecar
            .mtime_nanos
            .get(rel_path)
            .is_none_or(|&n| n == mtime_nanos)
        && sidecar
            .expected_file_blake3
            .get(rel_path)
            .is_none_or(|h| h == &expected_hex);

    if !metadata_matches {
        truncate_part_file(part_path)?;
        return Ok(ResumeCheckResult {
            next_chunk_index: 0,
            file_complete: false,
            discarded_stale: true,
        });
    }

    if let Some(ref done_hex) = cp.file_blake3 {
        if done_hex == &expected_hex {
            if let Ok(meta) = fs::symlink_metadata(target_path) {
                if meta.file_type().is_file()
                    && meta.len() == size_bytes
                    && hash_file_blake3(target_path).is_ok_and(|h| h == expected_blake3)
                {
                    return Ok(ResumeCheckResult {
                        next_chunk_index: chunk_count,
                        file_complete: true,
                        discarded_stale: false,
                    });
                }
            }
        }
        truncate_part_file(part_path)?;
        return Ok(ResumeCheckResult {
            next_chunk_index: 0,
            file_complete: false,
            discarded_stale: true,
        });
    }

    let part_meta = match fs::symlink_metadata(part_path) {
        Ok(m) if m.file_type().is_file() => m,
        _ => {
            truncate_part_file(part_path)?;
            return Ok(ResumeCheckResult {
                next_chunk_index: 0,
                file_complete: false,
                discarded_stale: !cp.completed_chunks.is_empty(),
            });
        }
    };

    let completed_set: HashSet<u32> = cp.completed_chunks.iter().copied().collect();
    let mut contiguous = 0u32;
    while contiguous < chunk_count && completed_set.contains(&contiguous) {
        contiguous += 1;
    }

    if contiguous == 0 {
        truncate_part_file(part_path)?;
        return Ok(ResumeCheckResult {
            next_chunk_index: 0,
            file_complete: false,
            discarded_stale: !cp.completed_chunks.is_empty(),
        });
    }

    let expected_partial_len = (u64::from(contiguous) * CHUNK_SIZE as u64).min(size_bytes);
    if part_meta.len() < expected_partial_len || part_meta.len() > size_bytes {
        truncate_part_file(part_path)?;
        return Ok(ResumeCheckResult {
            next_chunk_index: 0,
            file_complete: false,
            discarded_stale: true,
        });
    }

    // Require recorded per-chunk hashes in sidecar whenever contiguous > 0.
    let Some(chunk_map) = sidecar.chunk_hashes.get(rel_path) else {
        truncate_part_file(part_path)?;
        return Ok(ResumeCheckResult {
            next_chunk_index: 0,
            file_complete: false,
            discarded_stale: true,
        });
    };

    for chunk_idx in 0..contiguous {
        let Some(saved_hex) = chunk_map.get(&chunk_idx) else {
            truncate_part_file(part_path)?;
            return Ok(ResumeCheckResult {
                next_chunk_index: 0,
                file_complete: false,
                discarded_stale: true,
            });
        };
        let chunk_bytes = read_chunk_from_file(part_path, chunk_idx, size_bytes)?;
        let actual_hex = blake3_hex(blake3::hash(&chunk_bytes).as_bytes());
        if &actual_hex != saved_hex {
            truncate_part_file(part_path)?;
            return Ok(ResumeCheckResult {
                next_chunk_index: 0,
                file_complete: false,
                discarded_stale: true,
            });
        }
    }

    Ok(ResumeCheckResult {
        next_chunk_index: contiguous,
        file_complete: false,
        discarded_stale: false,
    })
}

struct ReceiverFlushState {
    checkpoint_path: PathBuf,
    sidecar_path: PathBuf,
    checkpoint: SessionCheckpoint,
    sidecar: ResumeSidecar,
    cp_index: BTreeMap<String, usize>,
    backup_index: HashMap<String, usize>,
    dirty_entries: usize,
    last_flush: Instant,
}

impl ReceiverFlushState {
    fn existing_backup(&self, target_path: &Path) -> Option<BackupRecord> {
        let key = target_path.to_string_lossy();
        self.backup_index
            .get(key.as_ref())
            .map(|&idx| self.sidecar.backups[idx].clone())
    }

    fn record_backup(&mut self, new_record: BackupRecord) {
        if let Some(&idx) = self.backup_index.get(&new_record.target_path) {
            let existing = &mut self.sidecar.backups[idx];
            if !existing.created_new
                && existing.backup_path.is_none()
                && new_record.backup_path.is_some()
            {
                *existing = new_record;
            }
            return;
        }
        let idx = self.sidecar.backups.len();
        self.backup_index
            .insert(new_record.target_path.clone(), idx);
        self.sidecar.backups.push(new_record);
    }

    fn flush_sidecar_only(&self) -> Result<(), TransferError> {
        write_json_atomic(&self.sidecar_path, &self.sidecar).map_err(TransferError::Io)
    }

    fn maybe_flush(&mut self, force: bool) -> Result<(), TransferError> {
        if self.dirty_entries == 0 {
            return Ok(());
        }
        if force
            || self.dirty_entries >= CHECKPOINT_BATCH_FILES
            || self.last_flush.elapsed() >= CHECKPOINT_FLUSH_INTERVAL
        {
            // Persist sidecar (chunk hashes & backup records) BEFORE checkpoint JSON.
            write_json_atomic(&self.sidecar_path, &self.sidecar)?;
            write_json_atomic(&self.checkpoint_path, &self.checkpoint)?;
            self.dirty_entries = 0;
            self.last_flush = Instant::now();
        }
        Ok(())
    }
}

/// Runs the Receiver transfer state machine over any `AsyncRead + AsyncWrite + Unpin` stream.
pub async fn run_receiver<S, F>(
    stream: S,
    config: ReceiverConfig,
    control_rx: watch::Receiver<TransferControl>,
    mut on_progress: F,
) -> Result<TransferSummary, TransferError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(TransferProgress),
{
    let checkpoint_path = session_checkpoint_path(&config.state_dir, &config.session_id)?;
    let sidecar_path = session_sidecar_path(&config.state_dir, &config.session_id)?;
    fs::create_dir_all(&config.dest_home)?;

    let checkpoint = load_session_checkpoint(&config.state_dir, &config.session_id)?
        .unwrap_or_else(|| SessionCheckpoint {
            session_id: config.session_id.clone(),
            peer_hostname: String::new(),
            created_at_secs: now_unix_secs(),
            completed: false,
            files: Vec::new(),
        });
    let sidecar = load_resume_sidecar(&sidecar_path)?;
    let cp_index = build_index_map(&checkpoint);
    let backup_index = build_backup_index(&sidecar.backups);

    let mut state = ReceiverFlushState {
        checkpoint_path,
        sidecar_path,
        checkpoint,
        sidecar,
        cp_index,
        backup_index,
        dirty_entries: 0,
        last_flush: Instant::now(),
    };

    let res = run_receiver_loop(stream, &config, control_rx, &mut state, &mut on_progress).await;
    let flush_res = state.maybe_flush(true);

    match res {
        Ok(summary) => {
            flush_res?;
            Ok(summary)
        }
        Err(err) => Err(err),
    }
}

async fn run_receiver_loop<S, F>(
    stream: S,
    config: &ReceiverConfig,
    control_rx: watch::Receiver<TransferControl>,
    state: &mut ReceiverFlushState,
    on_progress: &mut F,
) -> Result<TransferSummary, TransferError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(TransferProgress),
{
    let backup_session_dir = config.backup_dir.join(&config.session_id);
    let mut ch = ControlChannel::new(stream, control_rx);
    if ch.is_pause_pending() {
        state.maybe_flush(true)?;
    }
    ch.wait_until_unpaused().await?;

    let (declared_total_files, declared_total_bytes) = match ch.read_next_data_frame().await? {
        WireFrame::Hello {
            session_id,
            peer_hostname,
            role: Role::Sender,
            protocol_version: PROTOCOL_VERSION,
            total_files,
            total_bytes,
        } => {
            if session_id != config.session_id {
                ch.send_error("session_mismatch", "session ID mismatch")
                    .await;
                return Err(TransferError::SessionMismatch {
                    expected: config.session_id.clone(),
                    actual: session_id,
                });
            }
            state.checkpoint.peer_hostname = peer_hostname;
            (total_files, total_bytes)
        }
        other => {
            ch.send_error("protocol_error", "expected Sender Hello")
                .await;
            return Err(TransferError::Protocol(format!(
                "expected Sender Hello, got {other:?}"
            )));
        }
    };

    ch.send_frame(&WireFrame::Hello {
        session_id: config.session_id.clone(),
        peer_hostname: config.local_hostname.clone(),
        role: Role::Receiver,
        protocol_version: PROTOCOL_VERSION,
        total_files: 0,
        total_bytes: 0,
    })
    .await?;

    let start = Instant::now();
    let mut files_transferred = 0u64;
    let mut files_skipped_resumed = 0u64;
    let mut observed_bytes = 0u64;
    let mut bytes_done_overall = 0u64;
    let mut bytes_transferred = 0u64;
    let mut chunks_received = 0u64;
    let mut discarded_stale_checkpoints = 0u64;
    let mut pending_dir_metadata: Vec<(PathBuf, u32, i64, u32)> = Vec::new();

    loop {
        let frame = ch.read_next_data_frame().await?;
        match frame {
            WireFrame::Done {
                files_done,
                bytes_done,
            } => {
                if ch.is_pause_pending() {
                    state.maybe_flush(true)?;
                }
                ch.wait_until_unpaused().await?;
                apply_pending_dir_metadata_deepest_first(&mut pending_dir_metadata)?;
                state.checkpoint.completed = true;
                state.dirty_entries += 1;
                state.maybe_flush(true)?;
                ch.send_frame(&WireFrame::Done {
                    files_done,
                    bytes_done,
                })
                .await?;
                return Ok(TransferSummary {
                    session_id: config.session_id.clone(),
                    files_transferred,
                    files_skipped_resumed,
                    files_excluded: 0,
                    bytes_total: declared_total_bytes
                        .max(observed_bytes)
                        .max(bytes_done_overall),
                    bytes_transferred,
                    chunks_sent_or_received: chunks_received,
                    discarded_stale_checkpoints,
                    backups: state.sidecar.backups.clone(),
                    checkpoint_path: state.checkpoint_path.clone(),
                });
            }
            WireFrame::FileMeta {
                file_index,
                rel_path,
                kind,
                size_bytes,
                mtime_secs,
                mtime_nanos,
                mode,
                chunk_count,
                file_blake3,
            } => {
                let rel_path_buf = PathBuf::from(&rel_path);
                let safe = match resolve_leaf_path_safely(&config.dest_home, &rel_path_buf) {
                    Ok(s) => s,
                    Err(err) => {
                        ch.send_error("unsafe_path", &err.to_string()).await;
                        return Err(err);
                    }
                };
                if let Some(reason) = check_all_excluded(&rel_path_buf, &safe) {
                    ch.send_error("excluded_path", &format!("excluded path: {rel_path}"))
                        .await;
                    return Err(TransferError::ExcludedPath {
                        path: rel_path_buf,
                        reason,
                    });
                }

                let target_path = safe.leaf_path.clone();

                match kind {
                    TransferFileKind::Directory => {
                        if size_bytes != 0 || chunk_count != 0 {
                            let msg = format!(
                                "invalid Directory metadata for `{rel_path}`: non-zero size/chunks"
                            );
                            ch.send_error("protocol_error", &msg).await;
                            return Err(TransferError::Protocol(msg));
                        }

                        let already_done = state
                            .cp_index
                            .get(&rel_path)
                            .and_then(|&i| state.checkpoint.files[i].file_blake3.as_ref())
                            .is_some()
                            && fs::symlink_metadata(&target_path)
                                .is_ok_and(|m| m.file_type().is_dir());

                        if already_done {
                            files_skipped_resumed += 1;
                            let _ = fs::set_permissions(
                                &target_path,
                                fs::Permissions::from_mode((mode & 0o777) | 0o700),
                            );
                        } else {
                            match fs::symlink_metadata(&target_path) {
                                Ok(m) if m.file_type().is_dir() => {
                                    fs::set_permissions(
                                        &target_path,
                                        fs::Permissions::from_mode((mode & 0o777) | 0o700),
                                    )?;
                                }
                                Ok(_) => {
                                    let msg = format!(
                                        "cannot replace non-directory `{}` with directory",
                                        target_path.display()
                                    );
                                    ch.send_error("protocol_error", &msg).await;
                                    return Err(TransferError::Protocol(msg));
                                }
                                Err(e) if e.kind() == ErrorKind::NotFound => {
                                    fs::create_dir_all(&target_path)?;
                                    fs::set_permissions(
                                        &target_path,
                                        fs::Permissions::from_mode((mode & 0o777) | 0o700),
                                    )?;
                                    state.record_backup(BackupRecord {
                                        target_path: target_path.to_string_lossy().into_owned(),
                                        backup_path: None,
                                        created_new: true,
                                    });
                                }
                                Err(e) => return Err(TransferError::Io(e)),
                            }

                            files_transferred += 1;
                            upsert_file_checkpoint(
                                &mut state.checkpoint,
                                &mut state.cp_index,
                                FileCheckpoint {
                                    rel_path: rel_path.clone(),
                                    size_bytes: 0,
                                    mtime_secs,
                                    completed_chunks: Vec::new(),
                                    file_blake3: Some(String::new()),
                                },
                            );
                            state.dirty_entries += 1;
                            state.maybe_flush(false)?;
                        }
                        pending_dir_metadata.push((
                            target_path.clone(),
                            mode & 0o777,
                            mtime_secs,
                            mtime_nanos,
                        ));

                        if ch.is_pause_pending() {
                            state.maybe_flush(true)?;
                        }
                        ch.wait_until_unpaused().await?;
                        ch.send_frame(&WireFrame::Ack {
                            file_index,
                            next_chunk_index: 0,
                            file_complete: true,
                            discarded_stale_checkpoint: false,
                        })
                        .await?;
                        let done_files = files_transferred + files_skipped_resumed;
                        on_progress(TransferProgress {
                            bytes_done: bytes_done_overall,
                            total_bytes: declared_total_bytes
                                .max(observed_bytes)
                                .max(bytes_done_overall),
                            files_done: done_files,
                            total_files: declared_total_files.max(done_files),
                            speed_bps: compute_speed_bps(start, bytes_transferred),
                            current_path: rel_path,
                        });
                    }
                    TransferFileKind::Symlink { target } => {
                        if size_bytes != 0 || chunk_count != 0 {
                            let msg = format!(
                                "invalid Symlink metadata for `{rel_path}`: non-zero size/chunks"
                            );
                            ch.send_error("protocol_error", &msg).await;
                            return Err(TransferError::Protocol(msg));
                        }

                        if let Err(err) =
                            validate_incoming_symlink_target(&safe, &rel_path_buf, &target, true)
                        {
                            ch.send_error("symlink_escape", &err.to_string()).await;
                            return Err(err);
                        }

                        let already_done = state
                            .cp_index
                            .get(&rel_path)
                            .and_then(|&i| state.checkpoint.files[i].file_blake3.as_ref())
                            .is_some()
                            && fs::symlink_metadata(&target_path)
                                .is_ok_and(|m| m.file_type().is_symlink())
                            && fs::read_link(&target_path).is_ok_and(|t| t == Path::new(&target));

                        if already_done {
                            files_skipped_resumed += 1;
                        } else {
                            let existing_backup = state.existing_backup(&target_path);
                            let backup_rec = match maybe_backup_existing_target(
                                &target_path,
                                &backup_session_dir,
                                &rel_path_buf,
                                existing_backup,
                            ) {
                                Ok(r) => r,
                                Err(err) => {
                                    ch.send_error("backup_error", &err.to_string()).await;
                                    return Err(err);
                                }
                            };
                            let was_overwrite = !backup_rec.created_new;
                            state.record_backup(backup_rec);
                            if was_overwrite {
                                state.flush_sidecar_only()?;
                            }

                            let tmp_link = part_file_path(&target_path);
                            let _ = fs::remove_file(&tmp_link);
                            std::os::unix::fs::symlink(&target, &tmp_link)?;
                            set_mtime_nofollow(&tmp_link, mtime_secs, mtime_nanos)?;
                            fs::rename(&tmp_link, &target_path)?;

                            files_transferred += 1;
                            upsert_file_checkpoint(
                                &mut state.checkpoint,
                                &mut state.cp_index,
                                FileCheckpoint {
                                    rel_path: rel_path.clone(),
                                    size_bytes: 0,
                                    mtime_secs,
                                    completed_chunks: Vec::new(),
                                    file_blake3: Some(String::new()),
                                },
                            );
                            state.dirty_entries += 1;
                            state.maybe_flush(was_overwrite)?;
                        }

                        if ch.is_pause_pending() {
                            state.maybe_flush(true)?;
                        }
                        ch.wait_until_unpaused().await?;
                        ch.send_frame(&WireFrame::Ack {
                            file_index,
                            next_chunk_index: 0,
                            file_complete: true,
                            discarded_stale_checkpoint: false,
                        })
                        .await?;
                        let done_files = files_transferred + files_skipped_resumed;
                        on_progress(TransferProgress {
                            bytes_done: bytes_done_overall,
                            total_bytes: declared_total_bytes
                                .max(observed_bytes)
                                .max(bytes_done_overall),
                            files_done: done_files,
                            total_files: declared_total_files.max(done_files),
                            speed_bps: compute_speed_bps(start, bytes_transferred),
                            current_path: rel_path,
                        });
                    }
                    TransferFileKind::Regular => {
                        let expected_count = match expected_chunk_count(size_bytes) {
                            Ok(c) => c,
                            Err(err) => {
                                ch.send_error("protocol_error", &err.to_string()).await;
                                return Err(err);
                            }
                        };
                        if chunk_count != expected_count {
                            let msg = format!(
                                "chunk_count mismatch for `{rel_path}`: declared {chunk_count}, expected {expected_count} for {size_bytes} bytes"
                            );
                            ch.send_error("protocol_error", &msg).await;
                            return Err(TransferError::Protocol(msg));
                        }

                        let expected_blake3 = match file_blake3 {
                            Some(h) => h,
                            None => {
                                let msg =
                                    format!("missing file_blake3 in FileMeta for `{rel_path}`");
                                ch.send_error("protocol_error", &msg).await;
                                return Err(TransferError::Protocol(msg));
                            }
                        };
                        let expected_hex = blake3_hex(&expected_blake3);
                        let part_path = part_file_path(&target_path);
                        observed_bytes = observed_bytes.saturating_add(size_bytes);

                        let resume_check = {
                            let ck_clone = state.checkpoint.clone();
                            let idx_clone = state.cp_index.clone();
                            let sc_clone = state.sidecar.clone();
                            let rel_owned = rel_path.clone();
                            let target_owned = target_path.clone();
                            let part_owned = part_path.clone();
                            tokio::task::spawn_blocking(move || {
                                evaluate_regular_resume(ResumeEvalParams {
                                    checkpoint: &ck_clone,
                                    cp_index: &idx_clone,
                                    sidecar: &sc_clone,
                                    rel_path: &rel_owned,
                                    target_path: &target_owned,
                                    part_path: &part_owned,
                                    size_bytes,
                                    mtime_secs,
                                    mtime_nanos,
                                    chunk_count,
                                    expected_blake3,
                                })
                            })
                            .await
                            .map_err(|e| TransferError::Io(io::Error::other(e)))??
                        };

                        if resume_check.discarded_stale {
                            discarded_stale_checkpoints += 1;
                            state.sidecar.chunk_hashes.remove(&rel_path);
                        }
                        state
                            .sidecar
                            .expected_file_blake3
                            .insert(rel_path.clone(), expected_hex.clone());
                        state
                            .sidecar
                            .mtime_nanos
                            .insert(rel_path.clone(), mtime_nanos);

                        if resume_check.file_complete {
                            files_skipped_resumed += 1;
                            bytes_done_overall = bytes_done_overall.saturating_add(size_bytes);
                            if ch.is_pause_pending() {
                                state.maybe_flush(true)?;
                            }
                            ch.wait_until_unpaused().await?;
                            ch.send_frame(&WireFrame::Ack {
                                file_index,
                                next_chunk_index: chunk_count,
                                file_complete: true,
                                discarded_stale_checkpoint: false,
                            })
                            .await?;
                            let done_files = files_transferred + files_skipped_resumed;
                            on_progress(TransferProgress {
                                bytes_done: bytes_done_overall,
                                total_bytes: declared_total_bytes
                                    .max(observed_bytes)
                                    .max(bytes_done_overall),
                                files_done: done_files,
                                total_files: declared_total_files.max(done_files),
                                speed_bps: compute_speed_bps(start, bytes_transferred),
                                current_path: rel_path,
                            });
                            continue;
                        }

                        if chunk_count == 0 {
                            let part_owned = part_path.clone();
                            let target_owned = target_path.clone();
                            let backup_owned = backup_session_dir.clone();
                            let rel_buf = rel_path_buf.clone();
                            let existing_backup = state.existing_backup(&target_path);
                            let backup_rec = tokio::task::spawn_blocking(move || {
                                verify_and_prepare_backup(
                                    &part_owned,
                                    &target_owned,
                                    &backup_owned,
                                    &rel_buf,
                                    expected_blake3,
                                    existing_backup,
                                )
                            })
                            .await
                            .map_err(|e| TransferError::Io(io::Error::other(e)))?;
                            let backup_rec = match backup_rec {
                                Ok(r) => r,
                                Err(err) => {
                                    ch.send_error("finalize_error", &err.to_string()).await;
                                    return Err(err);
                                }
                            };
                            let was_overwrite = !backup_rec.created_new;
                            state.record_backup(backup_rec);
                            if was_overwrite {
                                state.flush_sidecar_only()?;
                            }
                            let part_owned = part_path.clone();
                            let target_owned = target_path.clone();
                            tokio::task::spawn_blocking(move || {
                                commit_part_to_target(
                                    &part_owned,
                                    &target_owned,
                                    mode,
                                    mtime_secs,
                                    mtime_nanos,
                                )
                            })
                            .await
                            .map_err(|e| TransferError::Io(io::Error::other(e)))??;

                            files_transferred += 1;
                            upsert_file_checkpoint(
                                &mut state.checkpoint,
                                &mut state.cp_index,
                                FileCheckpoint {
                                    rel_path: rel_path.clone(),
                                    size_bytes: 0,
                                    mtime_secs,
                                    completed_chunks: Vec::new(),
                                    file_blake3: Some(expected_hex),
                                },
                            );
                            state.dirty_entries += 1;
                            state.maybe_flush(was_overwrite)?;

                            if ch.is_pause_pending() {
                                state.maybe_flush(true)?;
                            }
                            ch.wait_until_unpaused().await?;
                            ch.send_frame(&WireFrame::Ack {
                                file_index,
                                next_chunk_index: 0,
                                file_complete: true,
                                discarded_stale_checkpoint: resume_check.discarded_stale,
                            })
                            .await?;
                            let done_files = files_transferred + files_skipped_resumed;
                            on_progress(TransferProgress {
                                bytes_done: bytes_done_overall,
                                total_bytes: declared_total_bytes
                                    .max(observed_bytes)
                                    .max(bytes_done_overall),
                                files_done: done_files,
                                total_files: declared_total_files.max(done_files),
                                speed_bps: compute_speed_bps(start, bytes_transferred),
                                current_path: rel_path,
                            });
                            continue;
                        }

                        let resumed_bytes = (u64::from(resume_check.next_chunk_index)
                            * CHUNK_SIZE as u64)
                            .min(size_bytes);
                        bytes_done_overall = bytes_done_overall.saturating_add(resumed_bytes);

                        let mut completed_chunks: Vec<u32> =
                            (0..resume_check.next_chunk_index).collect();
                        upsert_file_checkpoint(
                            &mut state.checkpoint,
                            &mut state.cp_index,
                            FileCheckpoint {
                                rel_path: rel_path.clone(),
                                size_bytes,
                                mtime_secs,
                                completed_chunks: completed_chunks.clone(),
                                file_blake3: None,
                            },
                        );
                        state.dirty_entries += 1;
                        if resume_check.discarded_stale && size_bytes > CHUNK_THRESHOLD {
                            state.maybe_flush(true)?;
                        }

                        if ch.is_pause_pending() {
                            state.maybe_flush(true)?;
                        }
                        ch.wait_until_unpaused().await?;
                        ch.send_frame(&WireFrame::Ack {
                            file_index,
                            next_chunk_index: resume_check.next_chunk_index,
                            file_complete: false,
                            discarded_stale_checkpoint: resume_check.discarded_stale,
                        })
                        .await?;

                        let mut next_expected = resume_check.next_chunk_index;
                        while next_expected < chunk_count {
                            let chunk_frame = ch.read_next_data_frame().await?;
                            let (recv_file_idx, chunk_idx, chunk_hash, data) = match chunk_frame {
                                WireFrame::Chunk {
                                    file_index: f_idx,
                                    chunk_index: c_idx,
                                    blake3,
                                    data,
                                    ..
                                } => (f_idx, c_idx, blake3, data),
                                other => {
                                    return Err(TransferError::Protocol(format!(
                                        "expected Chunk for file {file_index}, got {other:?}"
                                    )));
                                }
                            };

                            if recv_file_idx != file_index || chunk_idx != next_expected {
                                let msg = format!(
                                    "out-of-order chunk: expected ({file_index}, {next_expected}), got ({recv_file_idx}, {chunk_idx})"
                                );
                                ch.send_error("protocol_error", &msg).await;
                                return Err(TransferError::Protocol(msg));
                            }

                            let expected_len = match expected_chunk_len(size_bytes, chunk_idx) {
                                Ok(l) => l,
                                Err(err) => {
                                    ch.send_error("protocol_error", &err.to_string()).await;
                                    return Err(err);
                                }
                            };
                            if data.len() != expected_len {
                                let msg = format!(
                                    "chunk {chunk_idx} size mismatch for `{rel_path}`: got {}, expected {expected_len}",
                                    data.len()
                                );
                                ch.send_error("protocol_error", &msg).await;
                                return Err(TransferError::Protocol(msg));
                            }

                            let part_owned = part_path.clone();
                            let rel_owned = rel_path.clone();
                            let data_len = data.len() as u64;
                            let actual_chunk_hash = tokio::task::spawn_blocking(
                                move || -> Result<[u8; 32], TransferError> {
                                    let actual = *blake3::hash(&data).as_bytes();
                                    if actual != chunk_hash {
                                        return Err(TransferError::ChunkHashMismatch {
                                            rel_path: rel_owned,
                                            chunk_index: chunk_idx,
                                        });
                                    }
                                    write_chunk_to_part(&part_owned, chunk_idx, &data)?;
                                    Ok(actual)
                                },
                            )
                            .await
                            .map_err(|e| TransferError::Io(io::Error::other(e)))??;

                            chunks_received += 1;
                            bytes_transferred = bytes_transferred.saturating_add(data_len);
                            bytes_done_overall = bytes_done_overall.saturating_add(data_len);
                            completed_chunks.push(chunk_idx);
                            state
                                .sidecar
                                .chunk_hashes
                                .entry(rel_path.clone())
                                .or_default()
                                .insert(chunk_idx, blake3_hex(&actual_chunk_hash));
                            next_expected += 1;

                            let is_last_chunk = next_expected == chunk_count;
                            let mut completed_hex = None;
                            let mut was_overwrite = false;
                            if is_last_chunk {
                                let part_owned = part_path.clone();
                                let target_owned = target_path.clone();
                                let backup_owned = backup_session_dir.clone();
                                let rel_buf = rel_path_buf.clone();
                                let existing_backup = state.existing_backup(&target_path);
                                let backup_rec = tokio::task::spawn_blocking(move || {
                                    verify_and_prepare_backup(
                                        &part_owned,
                                        &target_owned,
                                        &backup_owned,
                                        &rel_buf,
                                        expected_blake3,
                                        existing_backup,
                                    )
                                })
                                .await
                                .map_err(|e| TransferError::Io(io::Error::other(e)))?;
                                let backup_rec = match backup_rec {
                                    Ok(r) => r,
                                    Err(err) => {
                                        ch.send_error("finalize_error", &err.to_string()).await;
                                        return Err(err);
                                    }
                                };
                                was_overwrite = !backup_rec.created_new;
                                state.record_backup(backup_rec);
                                if was_overwrite {
                                    state.flush_sidecar_only()?;
                                }

                                let part_owned = part_path.clone();
                                let target_owned = target_path.clone();
                                tokio::task::spawn_blocking(move || {
                                    commit_part_to_target(
                                        &part_owned,
                                        &target_owned,
                                        mode,
                                        mtime_secs,
                                        mtime_nanos,
                                    )
                                })
                                .await
                                .map_err(|e| TransferError::Io(io::Error::other(e)))??;

                                completed_hex = Some(expected_hex.clone());
                                files_transferred += 1;
                            }

                            if size_bytes > CHUNK_THRESHOLD || is_last_chunk {
                                upsert_file_checkpoint(
                                    &mut state.checkpoint,
                                    &mut state.cp_index,
                                    FileCheckpoint {
                                        rel_path: rel_path.clone(),
                                        size_bytes,
                                        mtime_secs,
                                        completed_chunks: completed_chunks.clone(),
                                        file_blake3: completed_hex,
                                    },
                                );
                                state.dirty_entries += 1;
                                state.maybe_flush(size_bytes > CHUNK_THRESHOLD || was_overwrite)?;
                            }

                            if ch.is_pause_pending() {
                                state.maybe_flush(true)?;
                            }
                            ch.wait_until_unpaused().await?;
                            ch.send_frame(&WireFrame::Ack {
                                file_index,
                                next_chunk_index: next_expected,
                                file_complete: is_last_chunk,
                                discarded_stale_checkpoint: false,
                            })
                            .await?;

                            let done_files = files_transferred + files_skipped_resumed;
                            on_progress(TransferProgress {
                                bytes_done: bytes_done_overall,
                                total_bytes: declared_total_bytes
                                    .max(observed_bytes)
                                    .max(bytes_done_overall),
                                files_done: done_files,
                                total_files: declared_total_files.max(done_files),
                                speed_bps: compute_speed_bps(start, bytes_transferred),
                                current_path: rel_path.clone(),
                            });
                        }
                    }
                }
            }
            other => {
                return Err(TransferError::Protocol(format!(
                    "expected FileMeta or Done, got {other:?}"
                )));
            }
        }
    }
}

fn apply_pending_dir_metadata_deepest_first(
    pending: &mut [(PathBuf, u32, i64, u32)],
) -> io::Result<()> {
    pending.sort_by(|a, b| {
        b.0.components()
            .count()
            .cmp(&a.0.components().count())
            .then_with(|| b.0.cmp(&a.0))
    });
    for (dir_path, mode, mtime_secs, mtime_nanos) in pending.iter() {
        fs::set_permissions(dir_path, fs::Permissions::from_mode(*mode & 0o777))?;
        set_mtime_nofollow(dir_path, *mtime_secs, *mtime_nanos)?;
    }
    Ok(())
}
