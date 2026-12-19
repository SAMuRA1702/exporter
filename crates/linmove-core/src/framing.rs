//! Length-prefixed binary wire framing with adaptive `zstd` level 3 compression
//! and strict decompressed-size caps to protect against OOM/zip-bomb frames.

use std::io::{self, Cursor, ErrorKind, Read};
use std::path::Path;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::model::Role;

/// Fixed 4 MiB chunk size for files transmitted over the transfer engine.
pub const CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// File size threshold (16 MiB) above which per-chunk persistent resume checkpoints are emphasized.
pub const CHUNK_THRESHOLD: u64 = 16 * 1024 * 1024;

/// Hard maximum encoded frame length (8 MiB) enforced before allocating read buffers.
pub const MAX_FRAME_LEN: usize = 8 * 1024 * 1024;

pub(crate) const PROTOCOL_HEADER_LEN: usize = 2;
const CHUNK_HEADER_LEN: usize = 4 + 4 + 32;
const ZSTD_LEVEL: i32 = 3;
const MAX_ZSTD_WINDOW_LOG: u32 = 23; // 8 MiB max decompression window
const SHANNON_ENTROPY_THRESHOLD: f64 = 7.5;

const TAG_HELLO: u8 = 1;
const TAG_FILE_META: u8 = 2;
const TAG_CHUNK: u8 = 3;
const TAG_ACK: u8 = 4;
const TAG_PAUSE: u8 = 5;
const TAG_RESUME: u8 = 6;
const TAG_DONE: u8 = 7;
const TAG_ERROR: u8 = 8;

const FLAG_WIRE_ZSTD: u8 = 0x01;
const FLAG_COMPRESSED_HINT: u8 = 0x02;

const INCOMPRESSIBLE_EXTENSIONS: &[&str] = &[
    "zip", "gz", "zst", "xz", "mp4", "mkv", "jpg", "png", "pak", "vpk", "appimage",
];

/// Entry kind carried inside [`WireFrame::FileMeta`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferFileKind {
    Regular,
    Symlink { target: String },
    Directory,
}

/// Framed binary protocol messages exchanged during a transfer session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireFrame {
    Hello {
        session_id: String,
        peer_hostname: String,
        role: Role,
        protocol_version: u32,
        total_files: u64,
        total_bytes: u64,
    },
    FileMeta {
        file_index: u32,
        rel_path: String,
        kind: TransferFileKind,
        size_bytes: u64,
        mtime_secs: i64,
        mtime_nanos: u32,
        mode: u32,
        chunk_count: u32,
        file_blake3: Option<[u8; 32]>,
    },
    Chunk {
        file_index: u32,
        chunk_index: u32,
        blake3: [u8; 32],
        compressed: bool,
        data: Vec<u8>,
    },
    Ack {
        file_index: u32,
        next_chunk_index: u32,
        file_complete: bool,
        discarded_stale_checkpoint: bool,
    },
    Pause,
    Resume,
    Done {
        files_done: u64,
        bytes_done: u64,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Serialize)]
struct HelloBody<'a> {
    session_id: &'a str,
    peer_hostname: &'a str,
    role: Role,
    protocol_version: u32,
    total_files: u64,
    total_bytes: u64,
}

#[derive(Serialize, Deserialize)]
struct HelloOwned {
    session_id: String,
    peer_hostname: String,
    role: Role,
    protocol_version: u32,
    #[serde(default)]
    total_files: u64,
    #[serde(default)]
    total_bytes: u64,
}

#[derive(Serialize)]
struct FileMetaBody<'a> {
    file_index: u32,
    rel_path: &'a str,
    kind: &'a TransferFileKind,
    size_bytes: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    mode: u32,
    chunk_count: u32,
    file_blake3: Option<[u8; 32]>,
}

#[derive(Serialize, Deserialize)]
struct FileMetaOwned {
    file_index: u32,
    rel_path: String,
    kind: TransferFileKind,
    size_bytes: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    mode: u32,
    chunk_count: u32,
    file_blake3: Option<[u8; 32]>,
}

#[derive(Serialize, Deserialize)]
struct AckBody {
    file_index: u32,
    next_chunk_index: u32,
    file_complete: bool,
    discarded_stale_checkpoint: bool,
}

#[derive(Serialize, Deserialize)]
struct DoneBody {
    files_done: u64,
    bytes_done: u64,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
}

#[derive(Serialize, Deserialize)]
struct ErrorOwned {
    code: String,
    message: String,
}

/// Computes Shannon entropy in bits/byte over `sample` (`0.0..=8.0`).
pub fn shannon_entropy(sample: &[u8]) -> f64 {
    if sample.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in sample {
        counts[usize::from(byte)] += 1;
    }
    let total = sample.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &counts {
        if count > 0 {
            let p = (count as f64) / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Returns `true` when `path` and `sample` are good candidates for `zstd` level 3 compression.
pub fn should_compress(path: &Path, sample: &[u8]) -> bool {
    if sample.is_empty() {
        return false;
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if INCOMPRESSIBLE_EXTENSIONS
            .iter()
            .any(|skip| ext.eq_ignore_ascii_case(skip))
        {
            return false;
        }
    }
    shannon_entropy(sample) <= SHANNON_ENTROPY_THRESHOLD
}

/// Encodes and writes a length-prefixed [`WireFrame`] (`u32` BE, `<= MAX_FRAME_LEN`) and flushes.
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: &WireFrame) -> io::Result<()> {
    let mut out = vec![0u8; 4 + PROTOCOL_HEADER_LEN];
    let (tag, flags) = match frame {
        WireFrame::Hello {
            session_id,
            peer_hostname,
            role,
            protocol_version,
            total_files,
            total_bytes,
        } => {
            let body = serde_json::to_vec(&HelloBody {
                session_id,
                peer_hostname,
                role: *role,
                protocol_version: *protocol_version,
                total_files: *total_files,
                total_bytes: *total_bytes,
            })
            .map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
            out.extend_from_slice(&body);
            (TAG_HELLO, 0)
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
            let body = serde_json::to_vec(&FileMetaBody {
                file_index: *file_index,
                rel_path,
                kind,
                size_bytes: *size_bytes,
                mtime_secs: *mtime_secs,
                mtime_nanos: *mtime_nanos,
                mode: *mode,
                chunk_count: *chunk_count,
                file_blake3: *file_blake3,
            })
            .map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
            out.extend_from_slice(&body);
            (TAG_FILE_META, 0)
        }
        WireFrame::Chunk {
            file_index,
            chunk_index,
            blake3,
            compressed,
            data,
        } => {
            if data.len() > CHUNK_SIZE {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("chunk size {} exceeds CHUNK_SIZE {CHUNK_SIZE}", data.len()),
                ));
            }
            out.extend_from_slice(&file_index.to_be_bytes());
            out.extend_from_slice(&chunk_index.to_be_bytes());
            out.extend_from_slice(blake3);

            let mut wire_flags = if *compressed { FLAG_COMPRESSED_HINT } else { 0 };
            if *compressed && !data.is_empty() {
                let encoded = zstd::stream::encode_all(Cursor::new(data), ZSTD_LEVEL)?;
                if encoded.len() < data.len() {
                    wire_flags |= FLAG_WIRE_ZSTD;
                    out.extend_from_slice(&encoded);
                } else {
                    out.extend_from_slice(data);
                }
            } else {
                out.extend_from_slice(data);
            }
            (TAG_CHUNK, wire_flags)
        }
        WireFrame::Ack {
            file_index,
            next_chunk_index,
            file_complete,
            discarded_stale_checkpoint,
        } => {
            let body = serde_json::to_vec(&AckBody {
                file_index: *file_index,
                next_chunk_index: *next_chunk_index,
                file_complete: *file_complete,
                discarded_stale_checkpoint: *discarded_stale_checkpoint,
            })
            .map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
            out.extend_from_slice(&body);
            (TAG_ACK, 0)
        }
        WireFrame::Pause => (TAG_PAUSE, 0),
        WireFrame::Resume => (TAG_RESUME, 0),
        WireFrame::Done {
            files_done,
            bytes_done,
        } => {
            let body = serde_json::to_vec(&DoneBody {
                files_done: *files_done,
                bytes_done: *bytes_done,
            })
            .map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
            out.extend_from_slice(&body);
            (TAG_DONE, 0)
        }
        WireFrame::Error { code, message } => {
            let body = serde_json::to_vec(&ErrorBody { code, message })
                .map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
            out.extend_from_slice(&body);
            (TAG_ERROR, 0)
        }
    };

    let payload_len = out.len() - 4;
    if payload_len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("frame length {payload_len} exceeds MAX_FRAME_LEN {MAX_FRAME_LEN}"),
        ));
    }
    let payload_len_u32 = u32::try_from(payload_len)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "frame length overflows u32"))?;
    out[0..4].copy_from_slice(&payload_len_u32.to_be_bytes());
    out[4] = tag;
    out[5] = flags;

    w.write_all(&out).await?;
    w.flush().await
}

/// Validates and decodes an encoded frame payload (`[tag, flags, body...]`).
pub(crate) fn decode_frame_payload(buf: &[u8]) -> io::Result<WireFrame> {
    if buf.len() < PROTOCOL_HEADER_LEN {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "frame payload shorter than protocol header",
        ));
    }

    let tag = buf[0];
    let flags = buf[1];
    let body = &buf[PROTOCOL_HEADER_LEN..];

    match tag {
        TAG_HELLO => {
            let parsed: HelloOwned = serde_json::from_slice(body)
                .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
            Ok(WireFrame::Hello {
                session_id: parsed.session_id,
                peer_hostname: parsed.peer_hostname,
                role: parsed.role,
                protocol_version: parsed.protocol_version,
                total_files: parsed.total_files,
                total_bytes: parsed.total_bytes,
            })
        }
        TAG_FILE_META => {
            let parsed: FileMetaOwned = serde_json::from_slice(body)
                .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
            Ok(WireFrame::FileMeta {
                file_index: parsed.file_index,
                rel_path: parsed.rel_path,
                kind: parsed.kind,
                size_bytes: parsed.size_bytes,
                mtime_secs: parsed.mtime_secs,
                mtime_nanos: parsed.mtime_nanos,
                mode: parsed.mode,
                chunk_count: parsed.chunk_count,
                file_blake3: parsed.file_blake3,
            })
        }
        TAG_CHUNK => {
            if body.len() < CHUNK_HEADER_LEN {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "truncated Chunk header",
                ));
            }
            let file_index = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
            let chunk_index = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
            let mut blake3 = [0u8; 32];
            blake3.copy_from_slice(&body[8..40]);
            let payload = &body[CHUNK_HEADER_LEN..];

            let wire_zstd = (flags & FLAG_WIRE_ZSTD) != 0;
            let compressed = (flags & FLAG_COMPRESSED_HINT) != 0;
            let data = if wire_zstd {
                decompress_chunk_bounded(payload)?
            } else {
                if payload.len() > CHUNK_SIZE {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        format!(
                            "uncompressed chunk size {} exceeds CHUNK_SIZE {CHUNK_SIZE}",
                            payload.len()
                        ),
                    ));
                }
                payload.to_vec()
            };

            Ok(WireFrame::Chunk {
                file_index,
                chunk_index,
                blake3,
                compressed,
                data,
            })
        }
        TAG_ACK => {
            let parsed: AckBody = serde_json::from_slice(body)
                .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
            Ok(WireFrame::Ack {
                file_index: parsed.file_index,
                next_chunk_index: parsed.next_chunk_index,
                file_complete: parsed.file_complete,
                discarded_stale_checkpoint: parsed.discarded_stale_checkpoint,
            })
        }
        TAG_PAUSE => {
            if !body.is_empty() {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "unexpected payload in Pause frame",
                ));
            }
            Ok(WireFrame::Pause)
        }
        TAG_RESUME => {
            if !body.is_empty() {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "unexpected payload in Resume frame",
                ));
            }
            Ok(WireFrame::Resume)
        }
        TAG_DONE => {
            let parsed: DoneBody = serde_json::from_slice(body)
                .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
            Ok(WireFrame::Done {
                files_done: parsed.files_done,
                bytes_done: parsed.bytes_done,
            })
        }
        TAG_ERROR => {
            let parsed: ErrorOwned = serde_json::from_slice(body)
                .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
            Ok(WireFrame::Error {
                code: parsed.code,
                message: parsed.message,
            })
        }
        other => Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("unknown wire frame tag {other}"),
        )),
    }
}

/// Reads and decodes a length-prefixed [`WireFrame`] (`<= MAX_FRAME_LEN`),
/// enforcing bounded `zstd` decompression capped at [`CHUNK_SIZE`].
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<WireFrame> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let payload_len = u32::from_be_bytes(len_buf) as usize;
    if !(PROTOCOL_HEADER_LEN..=MAX_FRAME_LEN).contains(&payload_len) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("invalid frame length {payload_len} (max {MAX_FRAME_LEN})"),
        ));
    }

    let mut buf = vec![0u8; payload_len];
    r.read_exact(&mut buf).await?;
    decode_frame_payload(&buf)
}

fn decompress_chunk_bounded(compressed: &[u8]) -> io::Result<Vec<u8>> {
    match zstd::zstd_safe::get_frame_content_size(compressed) {
        Ok(Some(declared_size)) if declared_size > CHUNK_SIZE as u64 => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("zstd frame content size {declared_size} exceeds CHUNK_SIZE {CHUNK_SIZE}"),
            ));
        }
        Ok(_) => {}
        Err(err) => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("invalid zstd frame header: {err:?}"),
            ));
        }
    }

    let mut decoder = zstd::stream::read::Decoder::new(Cursor::new(compressed))?;
    decoder.window_log_max(MAX_ZSTD_WINDOW_LOG)?;

    let mut limited = decoder.take((CHUNK_SIZE + 1) as u64);
    let mut out = Vec::with_capacity(compressed.len().min(CHUNK_SIZE));
    limited.read_to_end(&mut out)?;
    if out.len() > CHUNK_SIZE {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("decompressed zstd chunk exceeds CHUNK_SIZE {CHUNK_SIZE}"),
        ));
    }
    Ok(out)
}
