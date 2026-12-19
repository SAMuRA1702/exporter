use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use linmove_core::crypto::{pair_as_receiver, pair_as_sender, PinGate};
use linmove_core::framing::{
    read_frame, should_compress, write_frame, TransferFileKind, WireFrame, CHUNK_SIZE,
    MAX_FRAME_LEN,
};
use linmove_core::model::{BackupRecord, Role, TransferItem};
use linmove_core::transfer::{
    load_session_checkpoint, run_receiver, run_sender, ReceiverConfig, SenderConfig,
    TransferControl, TransferError, TransferProgress,
};
use nix::fcntl::AT_FDCWD;
use nix::sys::stat::{utimensat, UtimensatFlags};
use nix::sys::time::TimeSpec;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex as AsyncMutex};

struct KillableStream {
    inner: DuplexStream,
    killed: Arc<AtomicBool>,
}

impl KillableStream {
    fn new(inner: DuplexStream, killed: Arc<AtomicBool>) -> Self {
        Self { inner, killed }
    }
}

impl AsyncRead for KillableStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.killed.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "simulated drop",
            )));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for KillableStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.killed.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated drop",
            )));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.killed.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated drop",
            )));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn make_deterministic_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push((state >> 24) as u8);
    }
    out
}

fn set_mtime_secs(path: &Path, secs: i64) {
    let mtime = TimeSpec::new(secs, 0);
    utimensat(
        AT_FDCWD,
        path,
        &TimeSpec::UTIME_OMIT,
        &mtime,
        UtimensatFlags::NoFollowSymlink,
    )
    .expect("utimensat");
}

fn file_blake3(path: &Path) -> [u8; 32] {
    let bytes = fs::read(path).expect("read file for blake3");
    *blake3::hash(&bytes).as_bytes()
}

#[test]
fn adaptive_zstd_skips_incompressible_extensions_and_high_entropy() {
    assert!(!should_compress(
        Path::new("video.mp4"),
        b"hello hello hello"
    ));
    assert!(!should_compress(
        Path::new("video.MKV"),
        b"hello hello hello"
    ));
    assert!(!should_compress(
        Path::new("photo.jpg"),
        b"hello hello hello"
    ));
    assert!(!should_compress(
        Path::new("icon.PNG"),
        b"hello hello hello"
    ));
    assert!(!should_compress(
        Path::new("app.AppImage"),
        b"hello hello hello"
    ));
    assert!(!should_compress(
        Path::new("archive.zst"),
        b"hello hello hello"
    ));
    assert!(!should_compress(
        Path::new("archive.zip"),
        b"hello hello hello"
    ));
    assert!(!should_compress(
        Path::new("archive.gz"),
        b"hello hello hello"
    ));
    assert!(!should_compress(
        Path::new("archive.xz"),
        b"hello hello hello"
    ));
    assert!(!should_compress(
        Path::new("game.pak"),
        b"hello hello hello"
    ));
    assert!(!should_compress(
        Path::new("game.vpk"),
        b"hello hello hello"
    ));

    assert!(should_compress(Path::new("notes.txt"), &vec![b'a'; 4096]));

    let high_entropy: Vec<u8> = (0..4096u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 24) as u8)
        .collect();
    assert!(!should_compress(Path::new("blob.bin"), &high_entropy));
}

#[tokio::test]
async fn framing_roundtrips_variants_compresses_chunks_and_rejects_oversized_or_zipbomb() {
    let frames = vec![
        WireFrame::Hello {
            session_id: "sess-1".into(),
            peer_hostname: "sender-box".into(),
            role: Role::Sender,
            protocol_version: 1,
            total_files: 1,
            total_bytes: 1024,
        },
        WireFrame::FileMeta {
            file_index: 0,
            rel_path: "docs/readme.md".into(),
            kind: TransferFileKind::Regular,
            size_bytes: 1024,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 0,
            mode: 0o644,
            chunk_count: 1,
            file_blake3: Some([7u8; 32]),
        },
        WireFrame::Chunk {
            file_index: 0,
            chunk_index: 0,
            blake3: [9u8; 32],
            compressed: true,
            data: vec![b'z'; 1024 * 1024],
        },
        WireFrame::Chunk {
            file_index: 0,
            chunk_index: 1,
            blake3: [3u8; 32],
            compressed: false,
            data: vec![1, 2, 3, 4, 5],
        },
        WireFrame::Ack {
            file_index: 0,
            next_chunk_index: 2,
            file_complete: false,
            discarded_stale_checkpoint: false,
        },
        WireFrame::Pause,
        WireFrame::Resume,
        WireFrame::Done {
            files_done: 1,
            bytes_done: 1024,
        },
        WireFrame::Error {
            code: "test".into(),
            message: "msg".into(),
        },
    ];

    let mut wire_buf = Vec::new();
    for frame in &frames {
        write_frame(&mut wire_buf, frame).await.unwrap();
    }
    // 1 MiB of 'z' compresses far below 1 MiB on the wire.
    assert!(wire_buf.len() < 64 * 1024);

    let mut cursor = io::Cursor::new(wire_buf);
    for expected in &frames {
        let decoded = read_frame(&mut cursor).await.unwrap();
        assert_eq!(&decoded, expected);
    }

    // Reject oversized length prefix BEFORE reading body.
    let bad_len = (MAX_FRAME_LEN as u32 + 1).to_be_bytes();
    let mut bad_cursor = io::Cursor::new(bad_len.to_vec());
    let err = read_frame(&mut bad_cursor).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // Reject zstd zip-bomb whose decompressed payload exceeds CHUNK_SIZE.
    let bomb_raw = vec![0u8; CHUNK_SIZE + 4096];
    let bomb_zstd = zstd::stream::encode_all(io::Cursor::new(bomb_raw), 3).unwrap();
    assert!(bomb_zstd.len() < 16 * 1024);
    let mut bomb_payload = Vec::with_capacity(2 + 40 + bomb_zstd.len());
    bomb_payload.push(3u8); // Chunk tag
    bomb_payload.push(0x03); // wire_zstd | compressed flag
    bomb_payload.extend_from_slice(&0u32.to_be_bytes());
    bomb_payload.extend_from_slice(&0u32.to_be_bytes());
    bomb_payload.extend_from_slice(&[0u8; 32]);
    bomb_payload.extend_from_slice(&bomb_zstd);

    let mut framed_bomb = Vec::with_capacity(4 + bomb_payload.len());
    framed_bomb.extend_from_slice(&(bomb_payload.len() as u32).to_be_bytes());
    framed_bomb.extend_from_slice(&bomb_payload);

    let mut bomb_cursor = io::Cursor::new(framed_bomb);
    let bomb_err = read_frame(&mut bomb_cursor).await.unwrap_err();
    assert_eq!(bomb_err.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn loopback_transfer_resumes_after_drop_and_preserves_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let src_home = tmp.path().join("src_home");
    let dst_home = tmp.path().join("dst_home");
    let src_state = tmp.path().join("src_state");
    let dst_state = tmp.path().join("dst_state");
    let backup_dir = tmp.path().join("backup");

    fs::create_dir_all(src_home.join("bin")).unwrap();
    fs::create_dir_all(src_home.join("links")).unwrap();
    fs::create_dir_all(&dst_home).unwrap();

    // Pre-existing file on destination to verify backup & BackupRecord creation.
    fs::write(dst_home.join("existing.conf"), b"old config").unwrap();
    fs::write(src_home.join("existing.conf"), b"new config").unwrap();
    set_mtime_secs(&src_home.join("existing.conf"), 1_700_000_111);

    // 20 MiB file (> 16 MiB CHUNK_THRESHOLD -> 5 chunks of 4 MiB).
    let big_bytes = make_deterministic_bytes(20 * 1024 * 1024, 42);
    fs::write(src_home.join("00_big.bin"), &big_bytes).unwrap();
    set_mtime_secs(&src_home.join("00_big.bin"), 1_700_000_222);

    // Executable script (+x).
    let script_path = src_home.join("bin/run.sh");
    fs::write(&script_path, b"#!/bin/sh\necho ok\n").unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    set_mtime_secs(&script_path, 1_700_000_333);

    // Relative symlink.
    let link_path = src_home.join("links/latest.sh");
    std::os::unix::fs::symlink("../bin/run.sh", &link_path).unwrap();
    set_mtime_secs(&link_path, 1_700_000_444);

    let items = vec![
        TransferItem {
            rel_path: "00_big.bin".into(),
            size_bytes: big_bytes.len() as u64,
            is_dir: false,
            category: "files".into(),
        },
        TransferItem {
            rel_path: "bin/run.sh".into(),
            size_bytes: 18,
            is_dir: false,
            category: "bin".into(),
        },
        TransferItem {
            rel_path: "existing.conf".into(),
            size_bytes: 10,
            is_dir: false,
            category: "config".into(),
        },
        TransferItem {
            rel_path: "links/latest.sh".into(),
            size_bytes: 13,
            is_dir: false,
            category: "links".into(),
        },
    ];

    let session_id = "sess-resume-01".to_string();

    // First attempt: drop connection right after 2 chunks (8 MiB) of 00_big.bin are acked.
    let (s_stream, r_stream) = tokio::io::duplex(256 * 1024);
    let killed = Arc::new(AtomicBool::new(false));
    let s_kill = KillableStream::new(s_stream, Arc::clone(&killed));
    let r_kill = KillableStream::new(r_stream, Arc::clone(&killed));

    let (_s_tx, s_ctrl) = watch::channel(TransferControl::Running);
    let (_r_tx, r_ctrl) = watch::channel(TransferControl::Running);

    let killed_cb = Arc::clone(&killed);
    let sender_fut = run_sender(
        s_kill,
        SenderConfig {
            session_id: session_id.clone(),
            local_hostname: "old-laptop".into(),
            source_home: src_home.clone(),
            items: items.clone(),
            state_dir: src_state.clone(),
        },
        s_ctrl,
        move |prog: TransferProgress| {
            if prog.current_path == "00_big.bin" && prog.bytes_done >= 8 * 1024 * 1024 {
                killed_cb.store(true, Ordering::SeqCst);
            }
        },
    );
    let receiver_fut = run_receiver(
        r_kill,
        ReceiverConfig {
            session_id: session_id.clone(),
            local_hostname: "new-laptop".into(),
            dest_home: dst_home.clone(),
            state_dir: dst_state.clone(),
            backup_dir: backup_dir.clone(),
        },
        r_ctrl,
        |_| {},
    );

    let (s_res, r_res) = tokio::join!(sender_fut, receiver_fut);
    assert!(s_res.is_err());
    assert!(r_res.is_err());

    // Verify persistent checkpoint on disk recorded chunks [0, 1] for 00_big.bin.
    let ck = load_session_checkpoint(&dst_state, &session_id)
        .unwrap()
        .expect("checkpoint persisted");
    let big_ck = ck
        .files
        .iter()
        .find(|f| f.rel_path == "00_big.bin")
        .expect("00_big.bin in checkpoint");
    assert_eq!(big_ck.completed_chunks, vec![0, 1]);
    assert_eq!(big_ck.file_blake3, None);
    assert!(dst_home.join("00_big.bin.linmove.part").exists());

    // Resume session over a fresh loopback connection.
    let (s_stream2, r_stream2) = tokio::io::duplex(256 * 1024);
    let (_s_tx2, s_ctrl2) = watch::channel(TransferControl::Running);
    let (_r_tx2, r_ctrl2) = watch::channel(TransferControl::Running);

    let (s_sum, r_sum) = tokio::join!(
        run_sender(
            s_stream2,
            SenderConfig {
                session_id: session_id.clone(),
                local_hostname: "old-laptop".into(),
                source_home: src_home.clone(),
                items,
                state_dir: src_state,
            },
            s_ctrl2,
            |_| {},
        ),
        run_receiver(
            r_stream2,
            ReceiverConfig {
                session_id: session_id.clone(),
                local_hostname: "new-laptop".into(),
                dest_home: dst_home.clone(),
                state_dir: dst_state.clone(),
                backup_dir: backup_dir.clone(),
            },
            r_ctrl2,
            |_| {},
        ),
    );
    let s_sum = s_sum.unwrap();
    let r_sum = r_sum.unwrap();

    // Resumed transfer only sent remaining 3 chunks (12 MiB) for 00_big.bin + 2 small regular files.
    assert_eq!(s_sum.chunks_sent_or_received, 3 + 2);
    assert_eq!(s_sum.bytes_transferred, (12 * 1024 * 1024 + 18 + 10) as u64);
    assert_eq!(r_sum.discarded_stale_checkpoints, 0);

    // Final BLAKE3 and metadata checks.
    assert_eq!(
        file_blake3(&dst_home.join("00_big.bin")),
        file_blake3(&src_home.join("00_big.bin"))
    );
    assert!(!dst_home.join("00_big.bin.linmove.part").exists());

    let dst_big_meta = fs::symlink_metadata(dst_home.join("00_big.bin")).unwrap();
    let src_big_meta = fs::symlink_metadata(src_home.join("00_big.bin")).unwrap();
    assert_eq!(
        dst_big_meta.modified().unwrap(),
        src_big_meta.modified().unwrap()
    );

    let dst_script_meta = fs::symlink_metadata(dst_home.join("bin/run.sh")).unwrap();
    assert_eq!(dst_script_meta.permissions().mode() & 0o777, 0o755);

    let dst_link = dst_home.join("links/latest.sh");
    assert!(fs::symlink_metadata(&dst_link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        fs::read_link(&dst_link).unwrap(),
        Path::new("../bin/run.sh")
    );

    // Backup checks for overwritten existing.conf and newly created targets.
    let expected_backup_path = backup_dir.join(&session_id).join("existing.conf");
    assert_eq!(fs::read(&expected_backup_path).unwrap(), b"old config");
    assert_eq!(
        fs::read(dst_home.join("existing.conf")).unwrap(),
        b"new config"
    );
    assert!(r_sum.backups.contains(&BackupRecord {
        target_path: dst_home
            .join("existing.conf")
            .to_string_lossy()
            .into_owned(),
        backup_path: Some(expected_backup_path.to_string_lossy().into_owned()),
        created_new: false,
    }));
    assert!(r_sum.backups.contains(&BackupRecord {
        target_path: dst_home.join("00_big.bin").to_string_lossy().into_owned(),
        backup_path: None,
        created_new: true,
    }));
}

#[tokio::test]
async fn review_focus_source_file_modified_before_resume_invalidates_checkpoint() {
    let tmp = tempfile::tempdir().unwrap();
    let src_home = tmp.path().join("src_home");
    let dst_home = tmp.path().join("dst_home");
    let src_state = tmp.path().join("src_state");
    let dst_state = tmp.path().join("dst_state");
    let backup_dir = tmp.path().join("backup");

    fs::create_dir_all(&src_home).unwrap();
    fs::create_dir_all(&dst_home).unwrap();

    let src_file = src_home.join("payload.bin");
    let initial_bytes = make_deterministic_bytes(20 * 1024 * 1024, 100);
    fs::write(&src_file, &initial_bytes).unwrap();
    set_mtime_secs(&src_file, 1_700_000_000);

    let items = vec![TransferItem {
        rel_path: "payload.bin".into(),
        size_bytes: initial_bytes.len() as u64,
        is_dir: false,
        category: "files".into(),
    }];
    let session_id = "sess-mutated-01".to_string();

    // Attempt 1: transfer 1 chunk (4 MiB) then abort.
    let (s_stream, r_stream) = tokio::io::duplex(256 * 1024);
    let killed = Arc::new(AtomicBool::new(false));
    let s_kill = KillableStream::new(s_stream, Arc::clone(&killed));
    let r_kill = KillableStream::new(r_stream, Arc::clone(&killed));
    let (_s_tx, s_ctrl) = watch::channel(TransferControl::Running);
    let (_r_tx, r_ctrl) = watch::channel(TransferControl::Running);

    let killed_cb = Arc::clone(&killed);
    let (s_res, r_res) = tokio::join!(
        run_sender(
            s_kill,
            SenderConfig {
                session_id: session_id.clone(),
                local_hostname: "old-laptop".into(),
                source_home: src_home.clone(),
                items: items.clone(),
                state_dir: src_state.clone(),
            },
            s_ctrl,
            move |p| {
                if p.bytes_done >= CHUNK_SIZE as u64 {
                    killed_cb.store(true, Ordering::SeqCst);
                }
            },
        ),
        run_receiver(
            r_kill,
            ReceiverConfig {
                session_id: session_id.clone(),
                local_hostname: "new-laptop".into(),
                dest_home: dst_home.clone(),
                state_dir: dst_state.clone(),
                backup_dir: backup_dir.clone(),
            },
            r_ctrl,
            |_| {},
        ),
    );
    assert!(s_res.is_err());
    assert!(r_res.is_err());

    // Mutate bytes (including chunk 0 AND later chunks) and mtime of source file while keeping 20 MiB size.
    let mut mutated_bytes = initial_bytes;
    mutated_bytes[128] ^= 0xFF;
    mutated_bytes[13 * 1024 * 1024] ^= 0xAA;
    fs::write(&src_file, &mutated_bytes).unwrap();
    set_mtime_secs(&src_file, 1_700_000_050);

    let expected_new_hash = *blake3::hash(&mutated_bytes).as_bytes();

    // Resume session -> must invalidate stale checkpoint and re-transfer all 5 chunks from byte 0.
    let (s_stream2, r_stream2) = tokio::io::duplex(256 * 1024);
    let (_s_tx2, s_ctrl2) = watch::channel(TransferControl::Running);
    let (_r_tx2, r_ctrl2) = watch::channel(TransferControl::Running);

    let (s_sum, r_sum) = tokio::join!(
        run_sender(
            s_stream2,
            SenderConfig {
                session_id: session_id.clone(),
                local_hostname: "old-laptop".into(),
                source_home: src_home.clone(),
                items,
                state_dir: src_state,
            },
            s_ctrl2,
            |_| {},
        ),
        run_receiver(
            r_stream2,
            ReceiverConfig {
                session_id,
                local_hostname: "new-laptop".into(),
                dest_home: dst_home.clone(),
                state_dir: dst_state,
                backup_dir,
            },
            r_ctrl2,
            |_| {},
        ),
    );
    let s_sum = s_sum.unwrap();
    let r_sum = r_sum.unwrap();

    assert_eq!(r_sum.discarded_stale_checkpoints, 1);
    assert_eq!(s_sum.chunks_sent_or_received, 5);
    assert_eq!(s_sum.bytes_transferred, 20 * 1024 * 1024);
    assert_eq!(
        file_blake3(&dst_home.join("payload.bin")),
        expected_new_hash
    );
}

#[tokio::test]
async fn resume_invalidates_corrupted_or_truncated_partial_file() {
    let tmp = tempfile::tempdir().unwrap();
    let src_home = tmp.path().join("src_home");
    let dst_home = tmp.path().join("dst_home");
    let src_state = tmp.path().join("src_state");
    let dst_state = tmp.path().join("dst_state");
    let backup_dir = tmp.path().join("backup");

    fs::create_dir_all(&src_home).unwrap();
    fs::create_dir_all(&dst_home).unwrap();

    let src_file = src_home.join("data.bin");
    let data = make_deterministic_bytes(20 * 1024 * 1024, 999);
    fs::write(&src_file, &data).unwrap();
    set_mtime_secs(&src_file, 1_700_000_777);

    let items = vec![TransferItem {
        rel_path: "data.bin".into(),
        size_bytes: data.len() as u64,
        is_dir: false,
        category: "files".into(),
    }];
    let session_id = "sess-corrupt-part".to_string();

    let (s_stream, r_stream) = tokio::io::duplex(256 * 1024);
    let killed = Arc::new(AtomicBool::new(false));
    let s_kill = KillableStream::new(s_stream, Arc::clone(&killed));
    let r_kill = KillableStream::new(r_stream, Arc::clone(&killed));
    let (_s_tx, s_ctrl) = watch::channel(TransferControl::Running);
    let (_r_tx, r_ctrl) = watch::channel(TransferControl::Running);
    let killed_cb = Arc::clone(&killed);

    let _ = tokio::join!(
        run_sender(
            s_kill,
            SenderConfig {
                session_id: session_id.clone(),
                local_hostname: "old".into(),
                source_home: src_home.clone(),
                items: items.clone(),
                state_dir: src_state.clone(),
            },
            s_ctrl,
            move |p| {
                if p.bytes_done >= 8 * 1024 * 1024 {
                    killed_cb.store(true, Ordering::SeqCst);
                }
            },
        ),
        run_receiver(
            r_kill,
            ReceiverConfig {
                session_id: session_id.clone(),
                local_hostname: "new".into(),
                dest_home: dst_home.clone(),
                state_dir: dst_state.clone(),
                backup_dir: backup_dir.clone(),
            },
            r_ctrl,
            |_| {},
        ),
    );

    // Corrupt a byte inside .linmove.part on disk without changing source file.
    let part_path = dst_home.join("data.bin.linmove.part");
    let mut part_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&part_path)
        .unwrap();
    part_file.write_all(b"CORRUPT").unwrap();
    drop(part_file);

    let (s_stream2, r_stream2) = tokio::io::duplex(256 * 1024);
    let (_s_tx2, s_ctrl2) = watch::channel(TransferControl::Running);
    let (_r_tx2, r_ctrl2) = watch::channel(TransferControl::Running);

    let (s_sum, r_sum) = tokio::join!(
        run_sender(
            s_stream2,
            SenderConfig {
                session_id: session_id.clone(),
                local_hostname: "old".into(),
                source_home: src_home.clone(),
                items,
                state_dir: src_state,
            },
            s_ctrl2,
            |_| {},
        ),
        run_receiver(
            r_stream2,
            ReceiverConfig {
                session_id,
                local_hostname: "new".into(),
                dest_home: dst_home.clone(),
                state_dir: dst_state,
                backup_dir,
            },
            r_ctrl2,
            |_| {},
        ),
    );

    let s_sum = s_sum.unwrap();
    let r_sum = r_sum.unwrap();
    assert_eq!(r_sum.discarded_stale_checkpoints, 1);
    assert_eq!(s_sum.chunks_sent_or_received, 5);
    assert_eq!(
        file_blake3(&dst_home.join("data.bin")),
        file_blake3(&src_file)
    );
}

#[tokio::test]
async fn receiver_rejects_excluded_paths_traversal_and_escaping_symlinks() {
    let malicious_metas = vec![
        WireFrame::FileMeta {
            file_index: 0,
            rel_path: ".ssh/authorized_keys".into(),
            kind: TransferFileKind::Regular,
            size_bytes: 4,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 0,
            mode: 0o600,
            chunk_count: 1,
            file_blake3: Some([1u8; 32]),
        },
        WireFrame::FileMeta {
            file_index: 0,
            rel_path: "../../etc/cron.d/pwn".into(),
            kind: TransferFileKind::Regular,
            size_bytes: 4,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 0,
            mode: 0o644,
            chunk_count: 1,
            file_blake3: Some([1u8; 32]),
        },
        WireFrame::FileMeta {
            file_index: 0,
            rel_path: "sub/escape_link".into(),
            kind: TransferFileKind::Symlink {
                target: "../../outside".into(),
            },
            size_bytes: 0,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 0,
            mode: 0o777,
            chunk_count: 0,
            file_blake3: None,
        },
        WireFrame::FileMeta {
            file_index: 0,
            rel_path: "abs_link".into(),
            kind: TransferFileKind::Symlink {
                target: "/etc/passwd".into(),
            },
            size_bytes: 0,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 0,
            mode: 0o777,
            chunk_count: 0,
            file_blake3: None,
        },
    ];

    for (idx, meta) in malicious_metas.into_iter().enumerate() {
        let tmp = tempfile::tempdir().unwrap();
        let dst_home = tmp.path().join("dst");
        fs::create_dir_all(&dst_home).unwrap();
        let state_dir = tmp.path().join("state");
        let backup_dir = tmp.path().join("backup");

        let (mut s_stream, r_stream) = tokio::io::duplex(64 * 1024);
        let (_tx, ctrl) = watch::channel(TransferControl::Running);
        let session_id = format!("sess-sec-{idx}");

        let recv_handle = tokio::spawn(run_receiver(
            r_stream,
            ReceiverConfig {
                session_id: session_id.clone(),
                local_hostname: "new".into(),
                dest_home: dst_home.clone(),
                state_dir,
                backup_dir,
            },
            ctrl,
            |_| {},
        ));

        write_frame(
            &mut s_stream,
            &WireFrame::Hello {
                session_id,
                peer_hostname: "evil".into(),
                role: Role::Sender,
                protocol_version: 1,
                total_files: 1,
                total_bytes: 0,
            },
        )
        .await
        .unwrap();
        let _hello_back = read_frame(&mut s_stream).await.unwrap();
        write_frame(&mut s_stream, &meta).await.unwrap();
        let reply = read_frame(&mut s_stream).await.unwrap();
        assert!(matches!(reply, WireFrame::Error { .. }));
        drop(s_stream);

        let recv_res = recv_handle.await.unwrap();
        assert!(recv_res.is_err());
        assert!(!dst_home.join("sub/escape_link").exists());
        assert!(!dst_home.join("abs_link").exists());
        assert!(!dst_home.join(".ssh/authorized_keys").exists());
    }
}

#[tokio::test]
async fn pause_resume_and_cancel_via_watch_channels() {
    let tmp = tempfile::tempdir().unwrap();
    let src_home = tmp.path().join("src");
    let dst_home = tmp.path().join("dst");
    let src_state = tmp.path().join("src_state");
    let dst_state = tmp.path().join("dst_state");
    let backup_dir = tmp.path().join("backup");

    fs::create_dir_all(&src_home).unwrap();
    fs::create_dir_all(&dst_home).unwrap();

    let data = make_deterministic_bytes(20 * 1024 * 1024, 55);
    fs::write(src_home.join("big.bin"), &data).unwrap();
    let items = vec![TransferItem {
        rel_path: "big.bin".into(),
        size_bytes: data.len() as u64,
        is_dir: false,
        category: "files".into(),
    }];

    // Test Pause -> Resume.
    let (s_stream, r_stream) = tokio::io::duplex(256 * 1024);
    let (s_tx, s_ctrl) = watch::channel(TransferControl::Running);
    let (_r_tx, r_ctrl) = watch::channel(TransferControl::Running);

    let progress_log = Arc::new(Mutex::new(Vec::new()));
    let progress_log_cb = Arc::clone(&progress_log);
    let s_tx_cb = s_tx.clone();
    let paused_once = Arc::new(AtomicBool::new(false));
    let paused_once_cb = Arc::clone(&paused_once);

    let sender_task = tokio::spawn(run_sender(
        s_stream,
        SenderConfig {
            session_id: "sess-pause".into(),
            local_hostname: "old".into(),
            source_home: src_home.clone(),
            items: items.clone(),
            state_dir: src_state.clone(),
        },
        s_ctrl,
        move |p| {
            progress_log_cb.lock().unwrap().push(p.bytes_done);
            if p.bytes_done >= CHUNK_SIZE as u64 && !paused_once_cb.swap(true, Ordering::SeqCst) {
                let _ = s_tx_cb.send(TransferControl::Paused);
            }
        },
    ));
    let receiver_task = tokio::spawn(run_receiver(
        r_stream,
        ReceiverConfig {
            session_id: "sess-pause".into(),
            local_hostname: "new".into(),
            dest_home: dst_home.clone(),
            state_dir: dst_state.clone(),
            backup_dir: backup_dir.clone(),
        },
        r_ctrl,
        |_| {},
    ));

    // Wait until pause triggers, confirm transfer stays paused, then resume.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !paused_once.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(!sender_task.is_finished(), "transfer must remain paused");
    let bytes_while_paused = *progress_log.lock().unwrap().last().unwrap();
    assert!(bytes_while_paused < 20 * 1024 * 1024);

    s_tx.send(TransferControl::Running).unwrap();
    let (s_res, r_res) = tokio::join!(sender_task, receiver_task);
    s_res.unwrap().unwrap();
    r_res.unwrap().unwrap();
    assert_eq!(
        file_blake3(&dst_home.join("big.bin")),
        file_blake3(&src_home.join("big.bin"))
    );

    // Test Cancel.
    let (s_stream2, r_stream2) = tokio::io::duplex(256 * 1024);
    let (s_tx2, s_ctrl2) = watch::channel(TransferControl::Running);
    let (_r_tx2, r_ctrl2) = watch::channel(TransferControl::Running);
    let s_tx2_cb = s_tx2.clone();
    let cancel_once = Arc::new(AtomicBool::new(false));
    let cancel_once_cb = Arc::clone(&cancel_once);

    let (s_cancel, r_cancel) = tokio::join!(
        run_sender(
            s_stream2,
            SenderConfig {
                session_id: "sess-cancel".into(),
                local_hostname: "old".into(),
                source_home: src_home,
                items,
                state_dir: src_state,
            },
            s_ctrl2,
            move |p| {
                if p.bytes_done >= CHUNK_SIZE as u64 && !cancel_once_cb.swap(true, Ordering::SeqCst)
                {
                    let _ = s_tx2_cb.send(TransferControl::Cancelled);
                }
            },
        ),
        run_receiver(
            r_stream2,
            ReceiverConfig {
                session_id: "sess-cancel".into(),
                local_hostname: "new".into(),
                dest_home: dst_home,
                state_dir: dst_state,
                backup_dir,
            },
            r_ctrl2,
            |_| {},
        ),
    );
    assert!(matches!(s_cancel, Err(TransferError::Cancelled)));
    assert!(r_cancel.is_err());
}

#[tokio::test]
async fn works_directly_over_paired_tls_spake2_channel() {
    let tmp = tempfile::tempdir().unwrap();
    let src_home = tmp.path().join("src");
    let dst_home = tmp.path().join("dst");
    let src_state = tmp.path().join("src_state");
    let dst_state = tmp.path().join("dst_state");
    let backup_dir = tmp.path().join("backup");

    fs::create_dir_all(&src_home).unwrap();
    fs::create_dir_all(&dst_home).unwrap();
    fs::write(src_home.join("hello.txt"), b"hello over tls13+spake2").unwrap();

    let gate = Arc::new(AsyncMutex::new(PinGate::new(Duration::from_secs(300))));
    let pin = gate.lock().await.current_pin().to_string();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let recv_pair = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        pair_as_receiver(tcp, gate).await.unwrap()
    });
    let send_pair = tokio::spawn(async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
        pair_as_sender(tcp, &pin).await.unwrap()
    });

    let (sender_channel, receiver_channel) = tokio::join!(send_pair, recv_pair);
    let sender_channel = sender_channel.unwrap();
    let receiver_channel = receiver_channel.unwrap();

    let session_id = "sess-tls-paired".to_string();
    let (_s_tx, s_ctrl) = watch::channel(TransferControl::Running);
    let (_r_tx, r_ctrl) = watch::channel(TransferControl::Running);

    let (s_sum, r_sum) = tokio::join!(
        run_sender(
            sender_channel,
            SenderConfig {
                session_id: session_id.clone(),
                local_hostname: "sender-tls".into(),
                source_home: src_home.clone(),
                items: vec![TransferItem {
                    rel_path: "hello.txt".into(),
                    size_bytes: 23,
                    is_dir: false,
                    category: "files".into(),
                }],
                state_dir: src_state,
            },
            s_ctrl,
            |_| {},
        ),
        run_receiver(
            receiver_channel,
            ReceiverConfig {
                session_id,
                local_hostname: "receiver-tls".into(),
                dest_home: dst_home.clone(),
                state_dir: dst_state,
                backup_dir,
            },
            r_ctrl,
            |_| {},
        ),
    );

    s_sum.unwrap();
    r_sum.unwrap();
    assert_eq!(
        fs::read_to_string(dst_home.join("hello.txt")).unwrap(),
        "hello over tls13+spake2"
    );
}

#[tokio::test]
async fn transfers_directory_trees_empty_files_and_skips_excluded_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let src_home = tmp.path().join("src");
    let dst_home = tmp.path().join("dst");
    let src_state = tmp.path().join("src_state");
    let dst_state = tmp.path().join("dst_state");
    let backup_dir = tmp.path().join("backup");

    fs::create_dir_all(src_home.join("project/src")).unwrap();
    fs::create_dir_all(src_home.join("project/empty_dir")).unwrap();
    fs::create_dir_all(src_home.join("project/target/debug")).unwrap();
    fs::create_dir_all(src_home.join("project/node_modules/pkg")).unwrap();
    fs::create_dir_all(&dst_home).unwrap();

    fs::write(
        src_home.join("project/Cargo.toml"),
        b"[package]\nname=\"p\"\n",
    )
    .unwrap();
    fs::write(src_home.join("project/src/main.rs"), b"fn main() {}\n").unwrap();
    fs::write(src_home.join("project/empty.txt"), b"").unwrap();
    fs::write(src_home.join("project/target/debug/bin"), b"build artifact").unwrap();
    fs::write(
        src_home.join("project/node_modules/pkg/index.js"),
        b"clutter",
    )
    .unwrap();

    let items = vec![
        TransferItem {
            rel_path: "project".into(),
            size_bytes: 0,
            is_dir: true,
            category: "files".into(),
        },
        TransferItem {
            rel_path: ".cache/ignored.bin".into(),
            size_bytes: 0,
            is_dir: false,
            category: "cache".into(),
        },
    ];

    let (s_stream, r_stream) = tokio::io::duplex(64 * 1024);
    let (_s_tx, s_ctrl) = watch::channel(TransferControl::Running);
    let (_r_tx, r_ctrl) = watch::channel(TransferControl::Running);

    let (s_sum, r_sum) = tokio::join!(
        run_sender(
            s_stream,
            SenderConfig {
                session_id: "sess-dir-tree".into(),
                local_hostname: "old".into(),
                source_home: src_home.clone(),
                items,
                state_dir: src_state,
            },
            s_ctrl,
            |_| {},
        ),
        run_receiver(
            r_stream,
            ReceiverConfig {
                session_id: "sess-dir-tree".into(),
                local_hostname: "new".into(),
                dest_home: dst_home.clone(),
                state_dir: dst_state,
                backup_dir,
            },
            r_ctrl,
            |_| {},
        ),
    );

    let s_sum = s_sum.unwrap();
    let _r_sum = r_sum.unwrap();
    assert!(s_sum.files_excluded >= 3);
    assert!(dst_home.join("project/empty_dir").is_dir());
    assert_eq!(fs::read(dst_home.join("project/empty.txt")).unwrap(), b"");
    assert_eq!(
        fs::read_to_string(dst_home.join("project/src/main.rs")).unwrap(),
        "fn main() {}\n"
    );
    assert!(!dst_home.join("project/target/debug/bin").exists());
    assert!(!dst_home.join("project/node_modules").exists());
    assert!(!dst_home.join(".cache/ignored.bin").exists());
}

#[tokio::test]
async fn resume_invalidates_truncated_part_and_size_changed_with_same_mtime() {
    let tmp = tempfile::tempdir().unwrap();
    let src_home = tmp.path().join("src");
    let dst_home = tmp.path().join("dst");
    let src_state = tmp.path().join("src_state");
    let dst_state = tmp.path().join("dst_state");
    let backup_dir = tmp.path().join("backup");

    fs::create_dir_all(&src_home).unwrap();
    fs::create_dir_all(&dst_home).unwrap();

    let src_file = src_home.join("asset.bin");
    let data = make_deterministic_bytes(20 * 1024 * 1024, 314);
    fs::write(&src_file, &data).unwrap();
    set_mtime_secs(&src_file, 1_700_000_888);

    let items = vec![TransferItem {
        rel_path: "asset.bin".into(),
        size_bytes: data.len() as u64,
        is_dir: false,
        category: "files".into(),
    }];
    let session_id = "sess-trunc-size".to_string();

    let (s_stream, r_stream) = tokio::io::duplex(256 * 1024);
    let killed = Arc::new(AtomicBool::new(false));
    let s_kill = KillableStream::new(s_stream, Arc::clone(&killed));
    let r_kill = KillableStream::new(r_stream, Arc::clone(&killed));
    let (_s_tx, s_ctrl) = watch::channel(TransferControl::Running);
    let (_r_tx, r_ctrl) = watch::channel(TransferControl::Running);
    let killed_cb = Arc::clone(&killed);

    let _ = tokio::join!(
        run_sender(
            s_kill,
            SenderConfig {
                session_id: session_id.clone(),
                local_hostname: "old".into(),
                source_home: src_home.clone(),
                items: items.clone(),
                state_dir: src_state.clone(),
            },
            s_ctrl,
            move |p| {
                if p.bytes_done >= 8 * 1024 * 1024 {
                    killed_cb.store(true, Ordering::SeqCst);
                }
            },
        ),
        run_receiver(
            r_kill,
            ReceiverConfig {
                session_id: session_id.clone(),
                local_hostname: "new".into(),
                dest_home: dst_home.clone(),
                state_dir: dst_state.clone(),
                backup_dir: backup_dir.clone(),
            },
            r_ctrl,
            |_| {},
        ),
    );

    // Truncate .linmove.part below checkpointed 8 MiB AND change source file size while keeping same mtime.
    let part_path = dst_home.join("asset.bin.linmove.part");
    fs::OpenOptions::new()
        .write(true)
        .truncate(false)
        .open(&part_path)
        .unwrap()
        .set_len(1024 * 1024)
        .unwrap();

    let resized = make_deterministic_bytes(18 * 1024 * 1024, 271);
    fs::write(&src_file, &resized).unwrap();
    set_mtime_secs(&src_file, 1_700_000_888);

    let (s_stream2, r_stream2) = tokio::io::duplex(256 * 1024);
    let (_s_tx2, s_ctrl2) = watch::channel(TransferControl::Running);
    let (_r_tx2, r_ctrl2) = watch::channel(TransferControl::Running);

    let (s_sum, r_sum) = tokio::join!(
        run_sender(
            s_stream2,
            SenderConfig {
                session_id: session_id.clone(),
                local_hostname: "old".into(),
                source_home: src_home.clone(),
                items,
                state_dir: src_state,
            },
            s_ctrl2,
            |_| {},
        ),
        run_receiver(
            r_stream2,
            ReceiverConfig {
                session_id,
                local_hostname: "new".into(),
                dest_home: dst_home.clone(),
                state_dir: dst_state,
                backup_dir,
            },
            r_ctrl2,
            |_| {},
        ),
    );

    let s_sum = s_sum.unwrap();
    let r_sum = r_sum.unwrap();
    assert_eq!(r_sum.discarded_stale_checkpoints, 1);
    assert_eq!(s_sum.chunks_sent_or_received, 5);
    assert_eq!(s_sum.bytes_transferred, 18 * 1024 * 1024);
    assert_eq!(
        file_blake3(&dst_home.join("asset.bin")),
        file_blake3(&src_file)
    );
}

#[tokio::test]
async fn receiver_initiated_pause_and_resume_works() {
    let tmp = tempfile::tempdir().unwrap();
    let src_home = tmp.path().join("src");
    let dst_home = tmp.path().join("dst");
    let src_state = tmp.path().join("src_state");
    let dst_state = tmp.path().join("dst_state");
    let backup_dir = tmp.path().join("backup");

    fs::create_dir_all(&src_home).unwrap();
    fs::create_dir_all(&dst_home).unwrap();

    let data = make_deterministic_bytes(20 * 1024 * 1024, 88);
    fs::write(src_home.join("movie.bin"), &data).unwrap();
    let items = vec![TransferItem {
        rel_path: "movie.bin".into(),
        size_bytes: data.len() as u64,
        is_dir: false,
        category: "files".into(),
    }];

    let (s_stream, r_stream) = tokio::io::duplex(256 * 1024);
    let (_s_tx, s_ctrl) = watch::channel(TransferControl::Running);
    let (r_tx, r_ctrl) = watch::channel(TransferControl::Running);

    let paused_once = Arc::new(AtomicBool::new(false));
    let paused_once_cb = Arc::clone(&paused_once);
    let r_tx_cb = r_tx.clone();

    let sender_task = tokio::spawn(run_sender(
        s_stream,
        SenderConfig {
            session_id: "sess-recv-pause".into(),
            local_hostname: "old".into(),
            source_home: src_home.clone(),
            items,
            state_dir: src_state,
        },
        s_ctrl,
        |_| {},
    ));
    let receiver_task = tokio::spawn(run_receiver(
        r_stream,
        ReceiverConfig {
            session_id: "sess-recv-pause".into(),
            local_hostname: "new".into(),
            dest_home: dst_home.clone(),
            state_dir: dst_state,
            backup_dir,
        },
        r_ctrl,
        move |p| {
            if p.bytes_done >= CHUNK_SIZE as u64 && !paused_once_cb.swap(true, Ordering::SeqCst) {
                let _ = r_tx_cb.send(TransferControl::Paused);
            }
        },
    ));

    tokio::time::timeout(Duration::from_secs(5), async {
        while !paused_once.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(!receiver_task.is_finished(), "receiver must remain paused");

    r_tx.send(TransferControl::Running).unwrap();
    let (s_res, r_res) = tokio::join!(sender_task, receiver_task);
    s_res.unwrap().unwrap();
    r_res.unwrap().unwrap();

    assert_eq!(
        file_blake3(&dst_home.join("movie.bin")),
        file_blake3(&src_home.join("movie.bin"))
    );
}

#[tokio::test]
async fn regression_rejects_symlink_depth_mismatch_and_posix_dotdot_escape() {
    // Vector 1: d/sub -> .. (resolves to dst_home), then d/sub/escape -> ../.. (escapes dst_home).
    {
        let tmp = tempfile::tempdir().unwrap();
        let dst_home = tmp.path().join("dst");
        fs::create_dir_all(&dst_home).unwrap();
        let state_dir = tmp.path().join("state");
        let backup_dir = tmp.path().join("backup");

        let (mut s_stream, r_stream) = tokio::io::duplex(64 * 1024);
        let (_tx, ctrl) = watch::channel(TransferControl::Running);
        let session_id = "sess-vec1".to_string();

        let recv_handle = tokio::spawn(run_receiver(
            r_stream,
            ReceiverConfig {
                session_id: session_id.clone(),
                local_hostname: "new".into(),
                dest_home: dst_home.clone(),
                state_dir,
                backup_dir,
            },
            ctrl,
            |_| {},
        ));

        write_frame(
            &mut s_stream,
            &WireFrame::Hello {
                session_id,
                peer_hostname: "evil".into(),
                role: Role::Sender,
                protocol_version: 1,
                total_files: 1,
                total_bytes: 0,
            },
        )
        .await
        .unwrap();
        let _ = read_frame(&mut s_stream).await.unwrap();

        write_frame(
            &mut s_stream,
            &WireFrame::FileMeta {
                file_index: 0,
                rel_path: "d/sub".into(),
                kind: TransferFileKind::Symlink {
                    target: "..".into(),
                },
                size_bytes: 0,
                mtime_secs: 1_700_000_000,
                mtime_nanos: 0,
                mode: 0o777,
                chunk_count: 0,
                file_blake3: None,
            },
        )
        .await
        .unwrap();
        let ack = read_frame(&mut s_stream).await.unwrap();
        assert!(matches!(ack, WireFrame::Ack { .. }));

        write_frame(
            &mut s_stream,
            &WireFrame::FileMeta {
                file_index: 1,
                rel_path: "d/sub/escape".into(),
                kind: TransferFileKind::Symlink {
                    target: "../..".into(),
                },
                size_bytes: 0,
                mtime_secs: 1_700_000_000,
                mtime_nanos: 0,
                mode: 0o777,
                chunk_count: 0,
                file_blake3: None,
            },
        )
        .await
        .unwrap();
        let reply = read_frame(&mut s_stream).await.unwrap();
        assert!(
            matches!(reply, WireFrame::Error { .. }),
            "expected Error for depth mismatch escape, got {reply:?}"
        );
        drop(s_stream);

        let recv_res = recv_handle.await.unwrap();
        assert!(matches!(recv_res, Err(TransferError::SymlinkEscape { .. })));
        assert!(fs::symlink_metadata(dst_home.join("escape")).is_err());
    }

    // Vector 2: a/foo -> .. (points to dst_home), then a/link -> foo/../.. (POSIX escapes dst_home).
    {
        let tmp = tempfile::tempdir().unwrap();
        let dst_home = tmp.path().join("dst");
        fs::create_dir_all(dst_home.join("a")).unwrap();
        std::os::unix::fs::symlink("..", dst_home.join("a/foo")).unwrap();
        let state_dir = tmp.path().join("state");
        let backup_dir = tmp.path().join("backup");

        let (mut s_stream, r_stream) = tokio::io::duplex(64 * 1024);
        let (_tx, ctrl) = watch::channel(TransferControl::Running);
        let session_id = "sess-vec2".to_string();

        let recv_handle = tokio::spawn(run_receiver(
            r_stream,
            ReceiverConfig {
                session_id: session_id.clone(),
                local_hostname: "new".into(),
                dest_home: dst_home.clone(),
                state_dir,
                backup_dir,
            },
            ctrl,
            |_| {},
        ));

        write_frame(
            &mut s_stream,
            &WireFrame::Hello {
                session_id,
                peer_hostname: "evil".into(),
                role: Role::Sender,
                protocol_version: 1,
                total_files: 1,
                total_bytes: 0,
            },
        )
        .await
        .unwrap();
        let _ = read_frame(&mut s_stream).await.unwrap();

        write_frame(
            &mut s_stream,
            &WireFrame::FileMeta {
                file_index: 0,
                rel_path: "a/link".into(),
                kind: TransferFileKind::Symlink {
                    target: "foo/../..".into(),
                },
                size_bytes: 0,
                mtime_secs: 1_700_000_000,
                mtime_nanos: 0,
                mode: 0o777,
                chunk_count: 0,
                file_blake3: None,
            },
        )
        .await
        .unwrap();
        let reply = read_frame(&mut s_stream).await.unwrap();
        assert!(
            matches!(reply, WireFrame::Error { .. }),
            "expected Error for POSIX foo/../.. escape, got {reply:?}"
        );
        drop(s_stream);

        let recv_res = recv_handle.await.unwrap();
        assert!(matches!(recv_res, Err(TransferError::SymlinkEscape { .. })));
        assert!(fs::symlink_metadata(dst_home.join("a/link")).is_err());
    }

    // Positive dangling relative symlink whose target directory does not exist yet still transfers.
    {
        let tmp = tempfile::tempdir().unwrap();
        let src_home = tmp.path().join("src");
        let dst_home = tmp.path().join("dst");
        fs::create_dir_all(src_home.join("links")).unwrap();
        fs::create_dir_all(src_home.join("z_bin")).unwrap();
        fs::create_dir_all(&dst_home).unwrap();
        fs::write(src_home.join("z_bin/run.sh"), b"#!/bin/sh\n").unwrap();
        std::os::unix::fs::symlink("../z_bin/run.sh", src_home.join("links/a_first.sh")).unwrap();

        let (s_stream, r_stream) = tokio::io::duplex(64 * 1024);
        let (_s_tx, s_ctrl) = watch::channel(TransferControl::Running);
        let (_r_tx, r_ctrl) = watch::channel(TransferControl::Running);
        let (s_res, r_res) = tokio::join!(
            run_sender(
                s_stream,
                SenderConfig {
                    session_id: "sess-dangling-ok".into(),
                    local_hostname: "old".into(),
                    source_home: src_home,
                    items: vec![
                        TransferItem {
                            rel_path: "links/a_first.sh".into(),
                            size_bytes: 0,
                            is_dir: false,
                            category: "links".into(),
                        },
                        TransferItem {
                            rel_path: "z_bin/run.sh".into(),
                            size_bytes: 10,
                            is_dir: false,
                            category: "bin".into(),
                        },
                    ],
                    state_dir: tmp.path().join("src_state"),
                },
                s_ctrl,
                |_| {},
            ),
            run_receiver(
                r_stream,
                ReceiverConfig {
                    session_id: "sess-dangling-ok".into(),
                    local_hostname: "new".into(),
                    dest_home: dst_home.clone(),
                    state_dir: tmp.path().join("dst_state"),
                    backup_dir: tmp.path().join("backup"),
                },
                r_ctrl,
                |_| {},
            ),
        );
        s_res.unwrap();
        r_res.unwrap();
        assert_eq!(
            fs::read_link(dst_home.join("links/a_first.sh")).unwrap(),
            Path::new("../z_bin/run.sh")
        );
    }
}

#[tokio::test]
async fn regression_rejects_quarantine_and_authorized_keys_via_internal_symlink() {
    // Receiver side: x -> .ssh, then x/authorized_keys must be rejected as ExcludedPath.
    let tmp = tempfile::tempdir().unwrap();
    let dst_home = tmp.path().join("dst");
    fs::create_dir_all(dst_home.join(".ssh")).unwrap();
    fs::write(dst_home.join(".ssh/authorized_keys"), b"ORIGINAL_KEY\n").unwrap();
    let state_dir = tmp.path().join("state");
    let backup_dir = tmp.path().join("backup");

    let (mut s_stream, r_stream) = tokio::io::duplex(64 * 1024);
    let (_tx, ctrl) = watch::channel(TransferControl::Running);
    let session_id = "sess-auth-bypass".to_string();

    let recv_handle = tokio::spawn(run_receiver(
        r_stream,
        ReceiverConfig {
            session_id: session_id.clone(),
            local_hostname: "new".into(),
            dest_home: dst_home.clone(),
            state_dir,
            backup_dir,
        },
        ctrl,
        |_| {},
    ));

    write_frame(
        &mut s_stream,
        &WireFrame::Hello {
            session_id,
            peer_hostname: "evil".into(),
            role: Role::Sender,
            protocol_version: 1,
            total_files: 2,
            total_bytes: 20,
        },
    )
    .await
    .unwrap();
    let _ = read_frame(&mut s_stream).await.unwrap();

    write_frame(
        &mut s_stream,
        &WireFrame::FileMeta {
            file_index: 0,
            rel_path: "x".into(),
            kind: TransferFileKind::Symlink {
                target: ".ssh".into(),
            },
            size_bytes: 0,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 0,
            mode: 0o777,
            chunk_count: 0,
            file_blake3: None,
        },
    )
    .await
    .unwrap();
    let ack = read_frame(&mut s_stream).await.unwrap();
    assert!(matches!(ack, WireFrame::Ack { .. }));

    let pwn_data = b"ssh-ed25519 AAAA_PWNED\n";
    write_frame(
        &mut s_stream,
        &WireFrame::FileMeta {
            file_index: 1,
            rel_path: "x/authorized_keys".into(),
            kind: TransferFileKind::Regular,
            size_bytes: pwn_data.len() as u64,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 0,
            mode: 0o600,
            chunk_count: 1,
            file_blake3: Some(*blake3::hash(pwn_data).as_bytes()),
        },
    )
    .await
    .unwrap();

    let reply = read_frame(&mut s_stream).await.unwrap();
    assert!(
        matches!(reply, WireFrame::Error { .. }),
        "expected Error for authorized_keys via symlink, got {reply:?}"
    );
    drop(s_stream);

    let recv_res = recv_handle.await.unwrap();
    assert!(matches!(recv_res, Err(TransferError::ExcludedPath { .. })));
    assert_eq!(
        fs::read_to_string(dst_home.join(".ssh/authorized_keys")).unwrap(),
        "ORIGINAL_KEY\n"
    );

    // Sender side: symlink x -> .ssh pointing to authorized_keys must also be excluded.
    let src_home = tmp.path().join("src");
    fs::create_dir_all(src_home.join(".ssh")).unwrap();
    fs::write(src_home.join(".ssh/authorized_keys"), b"SECRET\n").unwrap();
    std::os::unix::fs::symlink(".ssh", src_home.join("x")).unwrap();

    let dst2 = tmp.path().join("dst2");
    fs::create_dir_all(&dst2).unwrap();
    let (s_stream2, r_stream2) = tokio::io::duplex(64 * 1024);
    let (_s_tx2, s_ctrl2) = watch::channel(TransferControl::Running);
    let (_r_tx2, r_ctrl2) = watch::channel(TransferControl::Running);
    let (s_sum, r_sum) = tokio::join!(
        run_sender(
            s_stream2,
            SenderConfig {
                session_id: "sess-sender-excl".into(),
                local_hostname: "old".into(),
                source_home: src_home,
                items: vec![TransferItem {
                    rel_path: "x/authorized_keys".into(),
                    size_bytes: 7,
                    is_dir: false,
                    category: "keys".into(),
                }],
                state_dir: tmp.path().join("src_state2"),
            },
            s_ctrl2,
            |_| {},
        ),
        run_receiver(
            r_stream2,
            ReceiverConfig {
                session_id: "sess-sender-excl".into(),
                local_hostname: "new".into(),
                dest_home: dst2.clone(),
                state_dir: tmp.path().join("dst_state2"),
                backup_dir: tmp.path().join("backup2"),
            },
            r_ctrl2,
            |_| {},
        ),
    );
    let s_sum = s_sum.unwrap();
    r_sum.unwrap();
    assert_eq!(s_sum.files_excluded, 1);
    assert!(!dst2.join(".ssh/authorized_keys").exists());
    assert!(!dst2.join("x/authorized_keys").exists());
}

#[tokio::test]
async fn regression_resume_preserves_created_new_backup_record_and_skips_completed_symlink() {
    let tmp = tempfile::tempdir().unwrap();
    let src_home = tmp.path().join("src");
    let dst_home = tmp.path().join("dst");
    let src_state = tmp.path().join("src_state");
    let dst_state = tmp.path().join("dst_state");
    let backup_dir = tmp.path().join("backup");

    fs::create_dir_all(src_home.join("links")).unwrap();
    fs::create_dir_all(&dst_home).unwrap();

    let fresh_path = src_home.join("00_fresh.bin");
    fs::write(&fresh_path, b"initial fresh").unwrap();
    set_mtime_secs(&fresh_path, 1_700_000_001);

    let link_path = src_home.join("links/01_alias");
    std::os::unix::fs::symlink("../00_fresh.bin", &link_path).unwrap();
    set_mtime_secs(&link_path, 1_700_000_002);

    let big_bytes = make_deterministic_bytes(20 * 1024 * 1024, 77);
    let big_path = src_home.join("zz_big.bin");
    fs::write(&big_path, &big_bytes).unwrap();
    set_mtime_secs(&big_path, 1_700_000_003);

    let items = vec![
        TransferItem {
            rel_path: "00_fresh.bin".into(),
            size_bytes: 13,
            is_dir: false,
            category: "files".into(),
        },
        TransferItem {
            rel_path: "links/01_alias".into(),
            size_bytes: 0,
            is_dir: false,
            category: "links".into(),
        },
        TransferItem {
            rel_path: "zz_big.bin".into(),
            size_bytes: big_bytes.len() as u64,
            is_dir: false,
            category: "files".into(),
        },
    ];
    let session_id = "sess-backup-preserve".to_string();

    // Attempt 1: 00_fresh.bin & links/01_alias finish (both created_new: true), drop after 1 chunk of 02_big.bin.
    let (s_stream, r_stream) = tokio::io::duplex(256 * 1024);
    let killed = Arc::new(AtomicBool::new(false));
    let s_kill = KillableStream::new(s_stream, Arc::clone(&killed));
    let r_kill = KillableStream::new(r_stream, Arc::clone(&killed));
    let (_s_tx, s_ctrl) = watch::channel(TransferControl::Running);
    let (_r_tx, r_ctrl) = watch::channel(TransferControl::Running);
    let killed_cb = Arc::clone(&killed);

    let _ = tokio::join!(
        run_sender(
            s_kill,
            SenderConfig {
                session_id: session_id.clone(),
                local_hostname: "old".into(),
                source_home: src_home.clone(),
                items: items.clone(),
                state_dir: src_state.clone(),
            },
            s_ctrl,
            move |p| {
                if p.current_path == "zz_big.bin" && p.bytes_done >= (13 + CHUNK_SIZE) as u64 {
                    killed_cb.store(true, Ordering::SeqCst);
                }
            },
        ),
        run_receiver(
            r_kill,
            ReceiverConfig {
                session_id: session_id.clone(),
                local_hostname: "new".into(),
                dest_home: dst_home.clone(),
                state_dir: dst_state.clone(),
                backup_dir: backup_dir.clone(),
            },
            r_ctrl,
            |_| {},
        ),
    );

    // Mutate 00_fresh.bin on source so it invalidates and re-transfers on resume.
    fs::write(&fresh_path, b"updated fresh content").unwrap();
    set_mtime_secs(&fresh_path, 1_700_000_099);

    let (s_stream2, r_stream2) = tokio::io::duplex(256 * 1024);
    let (_s_tx2, s_ctrl2) = watch::channel(TransferControl::Running);
    let (_r_tx2, r_ctrl2) = watch::channel(TransferControl::Running);

    let (s_sum, r_sum) = tokio::join!(
        run_sender(
            s_stream2,
            SenderConfig {
                session_id: session_id.clone(),
                local_hostname: "old".into(),
                source_home: src_home.clone(),
                items,
                state_dir: src_state,
            },
            s_ctrl2,
            |_| {},
        ),
        run_receiver(
            r_stream2,
            ReceiverConfig {
                session_id: session_id.clone(),
                local_hostname: "new".into(),
                dest_home: dst_home.clone(),
                state_dir: dst_state,
                backup_dir: backup_dir.clone(),
            },
            r_ctrl2,
            |_| {},
        ),
    );
    s_sum.unwrap();
    let r_sum = r_sum.unwrap();

    // Symlink must have been skipped on resume (not re-backed-up).
    assert!(r_sum.files_skipped_resumed >= 1);
    assert!(!backup_dir.join(&session_id).join("00_fresh.bin").exists());
    assert!(!backup_dir.join(&session_id).join("links/01_alias").exists());
    assert!(r_sum.backups.contains(&BackupRecord {
        target_path: dst_home.join("00_fresh.bin").to_string_lossy().into_owned(),
        backup_path: None,
        created_new: true,
    }));
    assert!(r_sum.backups.contains(&BackupRecord {
        target_path: dst_home
            .join("links/01_alias")
            .to_string_lossy()
            .into_owned(),
        backup_path: None,
        created_new: true,
    }));
}

#[tokio::test]
async fn regression_missing_sidecar_invalidates_partial_checkpoint() {
    let tmp = tempfile::tempdir().unwrap();
    let src_home = tmp.path().join("src");
    let dst_home = tmp.path().join("dst");
    let src_state = tmp.path().join("src_state");
    let dst_state = tmp.path().join("dst_state");
    let backup_dir = tmp.path().join("backup");

    fs::create_dir_all(&src_home).unwrap();
    fs::create_dir_all(&dst_home).unwrap();

    let data = make_deterministic_bytes(20 * 1024 * 1024, 515);
    let src_file = src_home.join("big.bin");
    fs::write(&src_file, &data).unwrap();
    set_mtime_secs(&src_file, 1_700_000_555);

    let items = vec![TransferItem {
        rel_path: "big.bin".into(),
        size_bytes: data.len() as u64,
        is_dir: false,
        category: "files".into(),
    }];
    let session_id = "sess-missing-sidecar".to_string();

    let (s_stream, r_stream) = tokio::io::duplex(256 * 1024);
    let killed = Arc::new(AtomicBool::new(false));
    let s_kill = KillableStream::new(s_stream, Arc::clone(&killed));
    let r_kill = KillableStream::new(r_stream, Arc::clone(&killed));
    let (_s_tx, s_ctrl) = watch::channel(TransferControl::Running);
    let (_r_tx, r_ctrl) = watch::channel(TransferControl::Running);
    let killed_cb = Arc::clone(&killed);

    let _ = tokio::join!(
        run_sender(
            s_kill,
            SenderConfig {
                session_id: session_id.clone(),
                local_hostname: "old".into(),
                source_home: src_home.clone(),
                items: items.clone(),
                state_dir: src_state.clone(),
            },
            s_ctrl,
            move |p| {
                if p.bytes_done >= 8 * 1024 * 1024 {
                    killed_cb.store(true, Ordering::SeqCst);
                }
            },
        ),
        run_receiver(
            r_kill,
            ReceiverConfig {
                session_id: session_id.clone(),
                local_hostname: "new".into(),
                dest_home: dst_home.clone(),
                state_dir: dst_state.clone(),
                backup_dir: backup_dir.clone(),
            },
            r_ctrl,
            |_| {},
        ),
    );

    // Delete sidecar `.resume.json` while keeping `<session_id>.json`.
    let sidecar_path = dst_state
        .join("sessions")
        .join(format!("{session_id}.resume.json"));
    assert!(sidecar_path.exists());
    fs::remove_file(&sidecar_path).unwrap();

    let (s_stream2, r_stream2) = tokio::io::duplex(256 * 1024);
    let (_s_tx2, s_ctrl2) = watch::channel(TransferControl::Running);
    let (_r_tx2, r_ctrl2) = watch::channel(TransferControl::Running);
    let (s_sum, r_sum) = tokio::join!(
        run_sender(
            s_stream2,
            SenderConfig {
                session_id: session_id.clone(),
                local_hostname: "old".into(),
                source_home: src_home,
                items,
                state_dir: src_state,
            },
            s_ctrl2,
            |_| {},
        ),
        run_receiver(
            r_stream2,
            ReceiverConfig {
                session_id,
                local_hostname: "new".into(),
                dest_home: dst_home.clone(),
                state_dir: dst_state,
                backup_dir,
            },
            r_ctrl2,
            |_| {},
        ),
    );
    let s_sum = s_sum.unwrap();
    let r_sum = r_sum.unwrap();
    assert_eq!(r_sum.discarded_stale_checkpoints, 1);
    assert_eq!(s_sum.chunks_sent_or_received, 5);
    assert_eq!(
        file_blake3(&dst_home.join("big.bin")),
        file_blake3(&src_file)
    );
}

#[tokio::test]
async fn regression_rejects_mismatched_chunk_count_chunk_len_and_special_file_overwrite() {
    // Subcase A: mismatched chunk_count in FileMeta.
    {
        let tmp = tempfile::tempdir().unwrap();
        let dst_home = tmp.path().join("dst");
        fs::create_dir_all(&dst_home).unwrap();
        let (mut s_stream, r_stream) = tokio::io::duplex(64 * 1024);
        let (_tx, ctrl) = watch::channel(TransferControl::Running);
        let session_id = "sess-bad-count".to_string();

        let recv_handle = tokio::spawn(run_receiver(
            r_stream,
            ReceiverConfig {
                session_id: session_id.clone(),
                local_hostname: "new".into(),
                dest_home: dst_home.clone(),
                state_dir: tmp.path().join("state"),
                backup_dir: tmp.path().join("backup"),
            },
            ctrl,
            |_| {},
        ));
        write_frame(
            &mut s_stream,
            &WireFrame::Hello {
                session_id,
                peer_hostname: "evil".into(),
                role: Role::Sender,
                protocol_version: 1,
                total_files: 1,
                total_bytes: 0,
            },
        )
        .await
        .unwrap();
        let _ = read_frame(&mut s_stream).await.unwrap();
        write_frame(
            &mut s_stream,
            &WireFrame::FileMeta {
                file_index: 0,
                rel_path: "f.bin".into(),
                kind: TransferFileKind::Regular,
                size_bytes: 100,
                mtime_secs: 1_700_000_000,
                mtime_nanos: 0,
                mode: 0o644,
                chunk_count: 5,
                file_blake3: Some([0u8; 32]),
            },
        )
        .await
        .unwrap();
        let reply = read_frame(&mut s_stream).await.unwrap();
        assert!(matches!(reply, WireFrame::Error { .. }));
        drop(s_stream);
        assert!(recv_handle.await.unwrap().is_err());
    }

    // Subcase B: mismatched Chunk data.len() vs declared size_bytes.
    {
        let tmp = tempfile::tempdir().unwrap();
        let dst_home = tmp.path().join("dst");
        fs::create_dir_all(&dst_home).unwrap();
        let (mut s_stream, r_stream) = tokio::io::duplex(64 * 1024);
        let (_tx, ctrl) = watch::channel(TransferControl::Running);
        let session_id = "sess-bad-len".to_string();

        let recv_handle = tokio::spawn(run_receiver(
            r_stream,
            ReceiverConfig {
                session_id: session_id.clone(),
                local_hostname: "new".into(),
                dest_home: dst_home.clone(),
                state_dir: tmp.path().join("state"),
                backup_dir: tmp.path().join("backup"),
            },
            ctrl,
            |_| {},
        ));
        write_frame(
            &mut s_stream,
            &WireFrame::Hello {
                session_id,
                peer_hostname: "evil".into(),
                role: Role::Sender,
                protocol_version: 1,
                total_files: 1,
                total_bytes: 0,
            },
        )
        .await
        .unwrap();
        let _ = read_frame(&mut s_stream).await.unwrap();
        let bad_chunk = vec![1u8; 50];
        write_frame(
            &mut s_stream,
            &WireFrame::FileMeta {
                file_index: 0,
                rel_path: "f.bin".into(),
                kind: TransferFileKind::Regular,
                size_bytes: 100,
                mtime_secs: 1_700_000_000,
                mtime_nanos: 0,
                mode: 0o644,
                chunk_count: 1,
                file_blake3: Some(*blake3::hash(&[1u8; 100]).as_bytes()),
            },
        )
        .await
        .unwrap();
        let ack = read_frame(&mut s_stream).await.unwrap();
        assert!(matches!(ack, WireFrame::Ack { .. }));

        write_frame(
            &mut s_stream,
            &WireFrame::Chunk {
                file_index: 0,
                chunk_index: 0,
                blake3: *blake3::hash(&bad_chunk).as_bytes(),
                compressed: false,
                data: bad_chunk,
            },
        )
        .await
        .unwrap();
        let reply = read_frame(&mut s_stream).await.unwrap();
        assert!(matches!(reply, WireFrame::Error { .. }));
        drop(s_stream);
        assert!(recv_handle.await.unwrap().is_err());
    }

    // Subcase C: pre-existing FIFO special file at target must not block fs::copy.
    {
        let tmp = tempfile::tempdir().unwrap();
        let src_home = tmp.path().join("src");
        let dst_home = tmp.path().join("dst");
        fs::create_dir_all(&src_home).unwrap();
        fs::create_dir_all(&dst_home).unwrap();
        fs::write(src_home.join("fifo_target"), b"regular").unwrap();
        nix::unistd::mkfifo(&dst_home.join("fifo_target"), nix::sys::stat::Mode::S_IRWXU).unwrap();

        let (s_stream, r_stream) = tokio::io::duplex(64 * 1024);
        let (_s_tx, s_ctrl) = watch::channel(TransferControl::Running);
        let (_r_tx, r_ctrl) = watch::channel(TransferControl::Running);

        let (_s_res, r_res) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                run_sender(
                    s_stream,
                    SenderConfig {
                        session_id: "sess-fifo".into(),
                        local_hostname: "old".into(),
                        source_home: src_home,
                        items: vec![TransferItem {
                            rel_path: "fifo_target".into(),
                            size_bytes: 7,
                            is_dir: false,
                            category: "files".into(),
                        }],
                        state_dir: tmp.path().join("src_state"),
                    },
                    s_ctrl,
                    |_| {},
                ),
                run_receiver(
                    r_stream,
                    ReceiverConfig {
                        session_id: "sess-fifo".into(),
                        local_hostname: "new".into(),
                        dest_home: dst_home,
                        state_dir: tmp.path().join("dst_state"),
                        backup_dir: tmp.path().join("backup"),
                    },
                    r_ctrl,
                    |_| {},
                ),
            )
        })
        .await
        .expect("transfer must fail promptly instead of hanging on FIFO");
        assert!(r_res.is_err());
    }
}

#[tokio::test]
async fn regression_paused_peer_unblocks_on_remote_cancel_or_watch_drop() {
    let tmp = tempfile::tempdir().unwrap();
    let src_home = tmp.path().join("src");
    let dst_home = tmp.path().join("dst");
    fs::create_dir_all(&src_home).unwrap();
    fs::create_dir_all(&dst_home).unwrap();

    let data = make_deterministic_bytes(20 * 1024 * 1024, 404);
    fs::write(src_home.join("big.bin"), &data).unwrap();
    let items = vec![TransferItem {
        rel_path: "big.bin".into(),
        size_bytes: data.len() as u64,
        is_dir: false,
        category: "files".into(),
    }];

    // Subcase A: Sender paused locally, Receiver cancels -> Sender must exit promptly without hanging.
    {
        let (s_stream, r_stream) = tokio::io::duplex(256 * 1024);
        let (s_tx, s_ctrl) = watch::channel(TransferControl::Running);
        let (r_tx, r_ctrl) = watch::channel(TransferControl::Running);
        let paused = Arc::new(AtomicBool::new(false));
        let paused_cb = Arc::clone(&paused);
        let s_tx_cb = s_tx.clone();

        let s_handle = tokio::spawn(run_sender(
            s_stream,
            SenderConfig {
                session_id: "sess-pause-cancel".into(),
                local_hostname: "old".into(),
                source_home: src_home.clone(),
                items: items.clone(),
                state_dir: tmp.path().join("src_state_a"),
            },
            s_ctrl,
            move |p| {
                if p.bytes_done >= CHUNK_SIZE as u64 && !paused_cb.swap(true, Ordering::SeqCst) {
                    let _ = s_tx_cb.send(TransferControl::Paused);
                }
            },
        ));
        let r_handle = tokio::spawn(run_receiver(
            r_stream,
            ReceiverConfig {
                session_id: "sess-pause-cancel".into(),
                local_hostname: "new".into(),
                dest_home: dst_home.clone(),
                state_dir: tmp.path().join("dst_state_a"),
                backup_dir: tmp.path().join("backup_a"),
            },
            r_ctrl,
            |_| {},
        ));

        tokio::time::timeout(Duration::from_secs(3), async {
            while !paused.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        r_tx.send(TransferControl::Cancelled).unwrap();
        let (s_res, r_res) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(s_handle, r_handle)
        })
        .await
        .expect("paused sender must unblock promptly on remote cancel");
        assert!(matches!(s_res.unwrap(), Err(TransferError::Cancelled)));
        assert!(matches!(r_res.unwrap(), Err(TransferError::Cancelled)));
    }

    // Subcase B: Sender paused locally and watch::Sender is dropped -> sends Resume & finishes cleanly.
    {
        let (s_stream, r_stream) = tokio::io::duplex(256 * 1024);
        let (s_tx, s_ctrl) = watch::channel(TransferControl::Running);
        let (_r_tx, r_ctrl) = watch::channel(TransferControl::Running);
        let s_tx_slot = Arc::new(Mutex::new(Some(s_tx)));
        let s_tx_slot_cb = Arc::clone(&s_tx_slot);

        let (s_res, r_res) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                run_sender(
                    s_stream,
                    SenderConfig {
                        session_id: "sess-pause-drop".into(),
                        local_hostname: "old".into(),
                        source_home: src_home.clone(),
                        items,
                        state_dir: tmp.path().join("src_state_b"),
                    },
                    s_ctrl,
                    move |p| {
                        if p.bytes_done >= CHUNK_SIZE as u64 {
                            if let Some(tx) = s_tx_slot_cb.lock().unwrap().take() {
                                let _ = tx.send(TransferControl::Paused);
                                drop(tx);
                            }
                        }
                    },
                ),
                run_receiver(
                    r_stream,
                    ReceiverConfig {
                        session_id: "sess-pause-drop".into(),
                        local_hostname: "new".into(),
                        dest_home: dst_home.clone(),
                        state_dir: tmp.path().join("dst_state_b"),
                        backup_dir: tmp.path().join("backup_b"),
                    },
                    r_ctrl,
                    |_| {},
                ),
            )
        })
        .await
        .expect("dropping watch::Sender while paused must not deadlock");
        s_res.unwrap();
        r_res.unwrap();
        assert_eq!(
            file_blake3(&dst_home.join("big.bin")),
            file_blake3(&src_home.join("big.bin"))
        );
    }
}

#[tokio::test]
async fn regression_per_file_hashing_and_batched_checkpoint_persistence() {
    let tmp = tempfile::tempdir().unwrap();
    let src_home = tmp.path().join("src");
    let dst_home = tmp.path().join("dst");
    let src_state = tmp.path().join("src_state");
    let dst_state = tmp.path().join("dst_state");
    let backup_dir = tmp.path().join("backup");

    fs::create_dir_all(&src_home).unwrap();
    fs::create_dir_all(&dst_home).unwrap();

    let mut items = Vec::new();
    for i in 0..80u32 {
        let name = format!("f_{i:03}.txt");
        let content = format!("file {i}");
        fs::write(src_home.join(&name), content.as_bytes()).unwrap();
        items.push(TransferItem {
            rel_path: name,
            size_bytes: content.len() as u64,
            is_dir: false,
            category: "files".into(),
        });
    }
    fs::write(src_home.join("z_last.txt"), b"initial").unwrap();
    items.push(TransferItem {
        rel_path: "z_last.txt".into(),
        size_bytes: 7,
        is_dir: false,
        category: "files".into(),
    });

    let (s_stream, r_stream) = tokio::io::duplex(64 * 1024);
    let (s_tx, s_ctrl) = watch::channel(TransferControl::Running);
    let (_r_tx, r_ctrl) = watch::channel(TransferControl::Running);

    let paused = Arc::new(AtomicBool::new(false));
    let paused_cb = Arc::clone(&paused);
    let s_tx_cb = s_tx.clone();

    let s_handle = tokio::spawn(run_sender(
        s_stream,
        SenderConfig {
            session_id: "sess-batch-hash".into(),
            local_hostname: "old".into(),
            source_home: src_home.clone(),
            items,
            state_dir: src_state.clone(),
        },
        s_ctrl,
        move |p| {
            if p.current_path == "f_000.txt" && !paused_cb.swap(true, Ordering::SeqCst) {
                let _ = s_tx_cb.send(TransferControl::Paused);
            }
        },
    ));
    let r_handle = tokio::spawn(run_receiver(
        r_stream,
        ReceiverConfig {
            session_id: "sess-batch-hash".into(),
            local_hostname: "new".into(),
            dest_home: dst_home.clone(),
            state_dir: dst_state.clone(),
            backup_dir,
        },
        r_ctrl,
        |_| {},
    ));

    tokio::time::timeout(Duration::from_secs(3), async {
        while !paused.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // Update z_last.txt after Hello/f_000.txt while paused; per-file hashing must send updated bytes.
    fs::write(src_home.join("z_last.txt"), b"modified_after_hello").unwrap();
    s_tx.send(TransferControl::Running).unwrap();

    let (s_res, r_res) = tokio::join!(s_handle, r_handle);
    s_res.unwrap().unwrap();
    r_res.unwrap().unwrap();

    assert_eq!(
        fs::read_to_string(dst_home.join("z_last.txt")).unwrap(),
        "modified_after_hello"
    );
    let ck = load_session_checkpoint(&dst_state, "sess-batch-hash")
        .unwrap()
        .unwrap();
    assert_eq!(ck.files.len(), 81);
}

#[tokio::test]
async fn regression_receiver_starting_paused_buffers_hello_and_resumes_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let src_home = tmp.path().join("src");
    let dst_home = tmp.path().join("dst");
    fs::create_dir_all(&src_home).unwrap();
    fs::create_dir_all(&dst_home).unwrap();

    fs::write(src_home.join("note.txt"), b"hello paused receiver").unwrap();
    let items = vec![TransferItem {
        rel_path: "note.txt".into(),
        size_bytes: 21,
        is_dir: false,
        category: "files".into(),
    }];

    let (s_stream, r_stream) = tokio::io::duplex(64 * 1024);
    let (_s_tx, s_ctrl) = watch::channel(TransferControl::Running);
    // Receiver starts in Paused state while Sender immediately writes Hello.
    let (r_tx, r_ctrl) = watch::channel(TransferControl::Paused);

    let s_handle = tokio::spawn(run_sender(
        s_stream,
        SenderConfig {
            session_id: "sess-recv-start-paused".into(),
            local_hostname: "old".into(),
            source_home: src_home.clone(),
            items,
            state_dir: tmp.path().join("src_state"),
        },
        s_ctrl,
        |_| {},
    ));
    let r_handle = tokio::spawn(run_receiver(
        r_stream,
        ReceiverConfig {
            session_id: "sess-recv-start-paused".into(),
            local_hostname: "new".into(),
            dest_home: dst_home.clone(),
            state_dir: tmp.path().join("dst_state"),
            backup_dir: tmp.path().join("backup"),
        },
        r_ctrl,
        |_| {},
    ));

    // Allow Sender's Hello frame to arrive while Receiver is paused.
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !r_handle.is_finished(),
        "receiver must stay paused without erroring on in-flight Hello"
    );

    r_tx.send(TransferControl::Running).unwrap();
    let (s_res, r_res) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(s_handle, r_handle)
    })
    .await
    .expect("resumed receiver must complete promptly");

    s_res.unwrap().unwrap();
    r_res.unwrap().unwrap();
    assert_eq!(
        fs::read_to_string(dst_home.join("note.txt")).unwrap(),
        "hello paused receiver"
    );
}

#[tokio::test]
async fn regression_paused_receiver_rejects_excessive_in_flight_frames() {
    let tmp = tempfile::tempdir().unwrap();
    let dst_home = tmp.path().join("dst");
    fs::create_dir_all(&dst_home).unwrap();

    let (mut s_stream, r_stream) = tokio::io::duplex(64 * 1024);
    let (_r_tx, r_ctrl) = watch::channel(TransferControl::Paused);

    let recv_handle = tokio::spawn(run_receiver(
        r_stream,
        ReceiverConfig {
            session_id: "sess-paused-flood".into(),
            local_hostname: "new".into(),
            dest_home: dst_home,
            state_dir: tmp.path().join("dst_state"),
            backup_dir: tmp.path().join("backup"),
        },
        r_ctrl,
        |_| {},
    ));

    // Read Receiver's initial Pause notification, then send > 4 unrequested data frames while paused.
    let first = read_frame(&mut s_stream).await.unwrap();
    assert!(matches!(first, WireFrame::Pause));
    for i in 0..5 {
        let frame = WireFrame::Hello {
            session_id: "sess-paused-flood".into(),
            peer_hostname: format!("peer-{i}"),
            role: Role::Sender,
            protocol_version: 1,
            total_files: 0,
            total_bytes: 0,
        };
        if write_frame(&mut s_stream, &frame).await.is_err() {
            break;
        }
    }

    let recv_res = tokio::time::timeout(Duration::from_secs(3), recv_handle)
        .await
        .expect("receiver must reject frame flood promptly")
        .unwrap();
    assert!(matches!(recv_res, Err(TransferError::Protocol(_))));
}

#[tokio::test]
async fn receiver_preserves_0555_dir_permissions_and_mtime_with_child_files() {
    let tmp = tempfile::tempdir().unwrap();
    let src_home = tmp.path().join("src");
    let dst_home = tmp.path().join("dst");
    let src_state = tmp.path().join("src_state");
    let dst_state = tmp.path().join("dst_state");
    let backup_dir = tmp.path().join("backup");

    fs::create_dir_all(src_home.join("ro_dir/nested")).unwrap();
    fs::create_dir_all(&dst_home).unwrap();

    let child = src_home.join("ro_dir/nested/file.txt");
    fs::write(&child, b"inside readonly dir").unwrap();

    let expected_mtime = 1_650_000_000i64;
    set_mtime_secs(&src_home.join("ro_dir/nested"), expected_mtime);
    set_mtime_secs(&src_home.join("ro_dir"), expected_mtime);
    fs::set_permissions(
        src_home.join("ro_dir/nested"),
        fs::Permissions::from_mode(0o555),
    )
    .unwrap();
    fs::set_permissions(src_home.join("ro_dir"), fs::Permissions::from_mode(0o555)).unwrap();

    let (s_stream, r_stream) = tokio::io::duplex(256 * 1024);
    let (_s_tx, s_ctrl) = watch::channel(TransferControl::Running);
    let (_r_tx, r_ctrl) = watch::channel(TransferControl::Running);

    let s_handle = tokio::spawn(run_sender(
        s_stream,
        SenderConfig {
            session_id: "sess-ro-dir".into(),
            local_hostname: "old".into(),
            source_home: src_home.clone(),
            items: vec![TransferItem {
                rel_path: "ro_dir".into(),
                size_bytes: 0,
                is_dir: true,
                category: "files".into(),
            }],
            state_dir: src_state,
        },
        s_ctrl,
        |_| {},
    ));

    let r_handle = tokio::spawn(run_receiver(
        r_stream,
        ReceiverConfig {
            session_id: "sess-ro-dir".into(),
            local_hostname: "new".into(),
            dest_home: dst_home.clone(),
            state_dir: dst_state,
            backup_dir,
        },
        r_ctrl,
        |_| {},
    ));

    let (s_res, r_res) = tokio::join!(s_handle, r_handle);
    s_res.unwrap().unwrap();
    r_res.unwrap().unwrap();

    // Restore write bit on src_home dirs so TempDir cleanup succeeds cleanly
    let _ = fs::set_permissions(src_home.join("ro_dir"), fs::Permissions::from_mode(0o755));
    let _ = fs::set_permissions(
        src_home.join("ro_dir/nested"),
        fs::Permissions::from_mode(0o755),
    );

    let dst_dir = dst_home.join("ro_dir");
    let dst_nested = dst_home.join("ro_dir/nested");
    assert_eq!(
        fs::read_to_string(dst_nested.join("file.txt")).unwrap(),
        "inside readonly dir"
    );

    use std::os::unix::fs::MetadataExt;
    let dir_meta = fs::metadata(&dst_dir).unwrap();
    let nested_meta = fs::metadata(&dst_nested).unwrap();
    assert_eq!(dir_meta.mode() & 0o777, 0o555);
    assert_eq!(nested_meta.mode() & 0o777, 0o555);
    assert_eq!(dir_meta.mtime(), expected_mtime);
    assert_eq!(nested_meta.mtime(), expected_mtime);

    // Restore write bit on dst_home dirs so TempDir cleanup succeeds cleanly
    let _ = fs::set_permissions(&dst_dir, fs::Permissions::from_mode(0o755));
    let _ = fs::set_permissions(&dst_nested, fs::Permissions::from_mode(0o755));
}

#[tokio::test]
async fn receiver_reports_hello_totals_clamped_and_emits_progress_for_zero_byte_files() {
    let tmp = tempfile::tempdir().unwrap();
    let src_home = tmp.path().join("src");
    let dst_home = tmp.path().join("dst");
    fs::create_dir_all(&src_home).unwrap();
    fs::create_dir_all(&dst_home).unwrap();

    fs::write(src_home.join("a-empty.txt"), b"").unwrap();
    fs::write(src_home.join("b-data.txt"), b"1234567890").unwrap();

    let (s_stream, r_stream) = tokio::io::duplex(256 * 1024);
    let (_s_tx, s_ctrl) = watch::channel(TransferControl::Running);
    let (_r_tx, r_ctrl) = watch::channel(TransferControl::Running);

    let recv_events: Arc<Mutex<Vec<TransferProgress>>> = Arc::new(Mutex::new(Vec::new()));
    let recv_events_clone = Arc::clone(&recv_events);

    let s_handle = tokio::spawn(run_sender(
        s_stream,
        SenderConfig {
            session_id: "sess-progress-totals".into(),
            local_hostname: "old".into(),
            source_home: src_home,
            items: vec![
                TransferItem {
                    rel_path: "a-empty.txt".into(),
                    size_bytes: 0,
                    is_dir: false,
                    category: "files".into(),
                },
                TransferItem {
                    rel_path: "b-data.txt".into(),
                    size_bytes: 10,
                    is_dir: false,
                    category: "files".into(),
                },
            ],
            state_dir: tmp.path().join("src_state"),
        },
        s_ctrl,
        |_| {},
    ));

    let r_handle = tokio::spawn(run_receiver(
        r_stream,
        ReceiverConfig {
            session_id: "sess-progress-totals".into(),
            local_hostname: "new".into(),
            dest_home: dst_home.clone(),
            state_dir: tmp.path().join("dst_state"),
            backup_dir: tmp.path().join("backup"),
        },
        r_ctrl,
        move |p| {
            recv_events_clone.lock().unwrap().push(p);
        },
    ));

    let (s_res, r_res) = tokio::join!(s_handle, r_handle);
    s_res.unwrap().unwrap();
    r_res.unwrap().unwrap();

    let events = recv_events.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].current_path, "a-empty.txt");
    assert_eq!(events[0].files_done, 1);
    assert_eq!(events[0].total_files, 2);
    assert_eq!(events[0].bytes_done, 0);
    assert_eq!(events[0].total_bytes, 10);

    assert_eq!(events[1].current_path, "b-data.txt");
    assert_eq!(events[1].files_done, 2);
    assert_eq!(events[1].total_files, 2);
    assert_eq!(events[1].bytes_done, 10);
    assert_eq!(events[1].total_bytes, 10);
}

#[test]
fn list_incomplete_sessions_skips_resume_sidecars_and_completed_sessions() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path();
    let sessions_dir = state_dir.join("sessions");
    let tx_dir = state_dir.join("transactions");
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::create_dir_all(&tx_dir).unwrap();

    // 1. Completed via `completed: true`
    let completed_cp = linmove_core::model::SessionCheckpoint {
        session_id: "sess-done-flag".into(),
        peer_hostname: "peer".into(),
        created_at_secs: 5000,
        completed: true,
        files: vec![],
    };
    fs::write(
        sessions_dir.join("sess-done-flag.json"),
        serde_json::to_vec(&completed_cp).unwrap(),
    )
    .unwrap();

    // 2. Completed via transaction journal (legacy checkpoint without `completed`)
    fs::write(
        sessions_dir.join("sess-done-journal.json"),
        br#"{"session_id":"sess-done-journal","peer_hostname":"p","created_at_secs":4000,"files":[]}"#,
    )
    .unwrap();
    fs::write(tx_dir.join("sess-done-journal.json"), b"{}").unwrap();

    // 3. Resume sidecar (must be skipped)
    fs::write(sessions_dir.join("sess-incomplete-old.resume.json"), b"{}").unwrap();

    // 4. Two incomplete sessions
    let old_inc = linmove_core::model::SessionCheckpoint {
        session_id: "sess-incomplete-old".into(),
        peer_hostname: "peer".into(),
        created_at_secs: 1000,
        completed: false,
        files: vec![],
    };
    let new_inc = linmove_core::model::SessionCheckpoint {
        session_id: "sess-incomplete-new".into(),
        peer_hostname: "peer".into(),
        created_at_secs: 2000,
        completed: false,
        files: vec![],
    };
    fs::write(
        sessions_dir.join("sess-incomplete-old.json"),
        serde_json::to_vec(&old_inc).unwrap(),
    )
    .unwrap();
    fs::write(
        sessions_dir.join("sess-incomplete-new.json"),
        serde_json::to_vec(&new_inc).unwrap(),
    )
    .unwrap();

    let incomplete = linmove_core::transfer::list_incomplete_sessions(state_dir);
    assert_eq!(
        incomplete,
        vec![
            "sess-incomplete-new".to_string(),
            "sess-incomplete-old".to_string()
        ]
    );
}
