//! Local Secret Service (`org.freedesktop.secrets`) keyring bridge with `Zeroizing` secret
//! buffers, redacted `Debug` formatting, cross-keyring browser warnings, and wire framing.

use std::collections::BTreeMap;
use std::fmt;
use std::io;

use async_trait::async_trait;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(any(test, feature = "test-helpers"))]
use tokio::sync::RwLock;
use zeroize::{Zeroize, Zeroizing};

use crate::model::KeyringBackend;

const KEYRING_WIRE_MAGIC: &[u8; 4] = b"LMKR";
const KEYRING_WIRE_VERSION: u32 = 1;
const MAX_KEYRING_WIRE_BYTES: usize = 16 * 1024 * 1024;
const MAX_KEYRING_ENTRIES: usize = 100_000;

/// Errors produced when reading, writing, or transmitting local keyring entries.
#[derive(Debug, Error)]
pub enum KeyringError {
    #[error("no local keyring backend is active")]
    NoBackend,
    #[error("local Secret Service daemon is unavailable: {0}")]
    ServiceUnavailable(String),
    #[error("keyring collection or item is locked: {0}")]
    Locked(String),
    #[error("local Secret Service unlock prompt was dismissed")]
    PromptDismissed,
    #[error("Secret Service operation failed: {0}")]
    SecretService(String),
    #[error("invalid keyring wire payload: {0}")]
    WireProtocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Exported or imported secret entry from the local Secret Service default collection.
///
/// `secret` is wrapped in [`Zeroizing<Vec<u8>>`] so plaintext secret material is wiped on
/// drop and manually redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct SecretEntry {
    pub label: String,
    pub attributes: BTreeMap<String, String>,
    pub secret: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for SecretEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretEntry")
            .field("label", &self.label)
            .field("attributes", &self.attributes)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl Zeroize for SecretEntry {
    fn zeroize(&mut self) {
        self.secret.zeroize();
    }
}

/// Summary returned by [`transfer_keyring_entries`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyringTransferSummary {
    pub exported_count: usize,
    pub imported_count: usize,
    pub warning: Option<String>,
}

/// Abstract local keyring store supporting Secret Service (`oo7::dbus::Service`) and mock stores.
#[async_trait]
pub trait KeyringStore: Send + Sync {
    async fn export_secrets(&self) -> Result<Vec<SecretEntry>, KeyringError>;
    async fn import_secrets(&self, entries: &[SecretEntry]) -> Result<usize, KeyringError>;
    fn backend(&self) -> KeyringBackend;
}

/// Emits a *best-effort* browser (`Chromium`/`Electron` `os_crypt`) warning when migrating
/// between differing active keyring backends (e.g. `KWallet <-> GnomeKeyring`).
pub fn check_cross_keyring_warning(
    sender: KeyringBackend,
    receiver: KeyringBackend,
) -> Option<String> {
    if sender != receiver && sender != KeyringBackend::None && receiver != KeyringBackend::None {
        Some(format!(
            "Cross-keyring migration ({sender:?} -> {receiver:?}): Chromium and Electron browser secrets rely on differing os_crypt backends and will be migrated on a best-effort basis."
        ))
    } else {
        None
    }
}

/// Local D-Bus `org.freedesktop.secrets` store backed by `oo7::dbus::Service`.
///
/// Uses the already PAM-unlocked default collection or triggers a local Secret Service
/// unlock prompt on the host desktop — never accepting or transmitting OS passwords over LAN.
pub struct SecretServiceStore {
    service: oo7::dbus::Service,
    backend: KeyringBackend,
}

impl fmt::Debug for SecretServiceStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretServiceStore")
            .field("backend", &self.backend)
            .finish()
    }
}

impl SecretServiceStore {
    /// Connects to the local session D-Bus `org.freedesktop.secrets` service for `backend`.
    pub async fn connect(backend: KeyringBackend) -> Result<Self, KeyringError> {
        if backend == KeyringBackend::None {
            return Err(KeyringError::NoBackend);
        }
        let service = oo7::dbus::Service::new().await.map_err(map_oo7_error)?;
        Ok(Self { service, backend })
    }
}

#[async_trait]
impl KeyringStore for SecretServiceStore {
    async fn export_secrets(&self) -> Result<Vec<SecretEntry>, KeyringError> {
        let Some(collection) = self
            .service
            .with_alias(oo7::dbus::Service::DEFAULT_COLLECTION)
            .await
            .map_err(map_oo7_error)?
        else {
            return Ok(Vec::new());
        };

        ensure_collection_unlocked(&collection).await?;
        let items = collection.items().await.map_err(map_oo7_error)?;
        let mut entries = Vec::with_capacity(items.len());

        for item in items {
            if item.is_locked().await.map_err(map_oo7_error)? {
                item.unlock(None).await.map_err(map_oo7_error)?;
                if item.is_locked().await.map_err(map_oo7_error)? {
                    return Err(KeyringError::Locked(
                        "keyring item remained locked after local unlock prompt".to_string(),
                    ));
                }
            }
            let label = item.label().await.map_err(map_oo7_error)?;
            let attrs = item.attributes().await.map_err(map_oo7_error)?;
            let attributes: BTreeMap<String, String> = attrs.into_iter().collect();
            let secret = item.secret().await.map_err(map_oo7_error)?;
            let secret_bytes = Zeroizing::new(secret.as_bytes().to_vec());
            entries.push(SecretEntry {
                label,
                attributes,
                secret: secret_bytes,
            });
        }

        Ok(entries)
    }

    async fn import_secrets(&self, entries: &[SecretEntry]) -> Result<usize, KeyringError> {
        if entries.is_empty() {
            return Ok(0);
        }

        let collection = self
            .service
            .default_collection()
            .await
            .map_err(map_oo7_error)?;
        ensure_collection_unlocked(&collection).await?;

        let mut imported = 0usize;
        for entry in entries {
            let secret = match std::str::from_utf8(entry.secret.as_slice()) {
                Ok(text) => oo7::Secret::text(text),
                Err(_) => oo7::Secret::blob(entry.secret.as_slice()),
            };
            collection
                .create_item(&entry.label, &entry.attributes, secret, true, None)
                .await
                .map_err(map_oo7_error)?;
            imported += 1;
        }

        Ok(imported)
    }

    fn backend(&self) -> KeyringBackend {
        self.backend
    }
}

async fn ensure_collection_unlocked(
    collection: &oo7::dbus::Collection,
) -> Result<(), KeyringError> {
    if collection.is_locked().await.map_err(map_oo7_error)? {
        collection.unlock(None).await.map_err(map_oo7_error)?;
        if collection.is_locked().await.map_err(map_oo7_error)? {
            return Err(KeyringError::Locked(
                "default keyring collection remained locked after local unlock prompt".to_string(),
            ));
        }
    }
    Ok(())
}

fn map_oo7_error(err: oo7::dbus::Error) -> KeyringError {
    match err {
        oo7::dbus::Error::Dismissed => KeyringError::PromptDismissed,
        oo7::dbus::Error::Service(oo7::dbus::ServiceError::IsLocked(msg)) => {
            KeyringError::Locked(msg)
        }
        oo7::dbus::Error::ZBus(zbus_err) => KeyringError::ServiceUnavailable(zbus_err.to_string()),
        oo7::dbus::Error::IO(io_err) => KeyringError::Io(io_err),
        other => KeyringError::SecretService(other.to_string()),
    }
}

/// Exports entries from `store` and serializes them into a `Zeroizing` binary frame over `writer`.
pub async fn send_keyring_entries<S, W>(store: &S, writer: &mut W) -> Result<usize, KeyringError>
where
    S: KeyringStore + ?Sized,
    W: AsyncWrite + Unpin,
{
    let entries = store.export_secrets().await?;
    let payload = encode_entries_wire(&entries)?;
    let frame_len: u32 = payload.len().try_into().map_err(|_| {
        KeyringError::WireProtocol("keyring payload length exceeds u32 frame limit".to_string())
    })?;
    writer.write_all(&frame_len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(entries.len())
}

/// Reads a bounded `Zeroizing` keyring wire frame from `reader` and imports entries into `store`.
pub async fn receive_keyring_entries<D, R>(store: &D, reader: &mut R) -> Result<usize, KeyringError>
where
    D: KeyringStore + ?Sized,
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len > MAX_KEYRING_WIRE_BYTES {
        return Err(KeyringError::WireProtocol(format!(
            "keyring frame size {frame_len} exceeds max {MAX_KEYRING_WIRE_BYTES}"
        )));
    }
    let mut payload = Zeroizing::new(vec![0u8; frame_len]);
    reader.read_exact(&mut payload).await?;
    let entries = decode_entries_wire(&payload)?;
    store.import_secrets(&entries).await
}

/// Transfers keyring entries between any two [`KeyringStore`] implementations across an
/// in-memory wire pipe, wiping transient buffers via [`Zeroizing`] and returning any
/// cross-keyring browser compatibility warning.
pub async fn transfer_keyring_entries<S, D>(
    source: &S,
    dest: &D,
) -> Result<KeyringTransferSummary, KeyringError>
where
    S: KeyringStore + ?Sized,
    D: KeyringStore + ?Sized,
{
    let warning = check_cross_keyring_warning(source.backend(), dest.backend());
    let (mut tx, mut rx) = tokio::io::duplex(64 * 1024);
    let (exported_count, imported_count) = tokio::try_join!(
        send_keyring_entries(source, &mut tx),
        receive_keyring_entries(dest, &mut rx),
    )?;
    Ok(KeyringTransferSummary {
        exported_count,
        imported_count,
        warning,
    })
}

fn encode_entries_wire(entries: &[SecretEntry]) -> Result<Zeroizing<Vec<u8>>, KeyringError> {
    if entries.len() > MAX_KEYRING_ENTRIES {
        return Err(KeyringError::WireProtocol(format!(
            "entry count {} exceeds max {MAX_KEYRING_ENTRIES}",
            entries.len()
        )));
    }

    // Precompute exact wire length so the Zeroizing buffer never reallocates while holding secrets.
    let mut total_len = KEYRING_WIRE_MAGIC.len() + 4 + 4;
    for entry in entries {
        let mut entry_len = 4usize
            .checked_add(entry.label.len())
            .and_then(|n| n.checked_add(4))
            .ok_or_else(|| KeyringError::WireProtocol("encoded length overflow".to_string()))?;
        for (k, v) in &entry.attributes {
            entry_len = entry_len
                .checked_add(4)
                .and_then(|n| n.checked_add(k.len()))
                .and_then(|n| n.checked_add(4))
                .and_then(|n| n.checked_add(v.len()))
                .ok_or_else(|| KeyringError::WireProtocol("encoded length overflow".to_string()))?;
        }
        entry_len = entry_len
            .checked_add(4)
            .and_then(|n| n.checked_add(entry.secret.len()))
            .ok_or_else(|| KeyringError::WireProtocol("encoded length overflow".to_string()))?;
        total_len = total_len
            .checked_add(entry_len)
            .ok_or_else(|| KeyringError::WireProtocol("encoded length overflow".to_string()))?;
        if total_len > MAX_KEYRING_WIRE_BYTES {
            return Err(KeyringError::WireProtocol(format!(
                "encoded keyring payload exceeds max {MAX_KEYRING_WIRE_BYTES} bytes"
            )));
        }
    }

    let mut buf = Zeroizing::new(Vec::with_capacity(total_len));
    buf.extend_from_slice(KEYRING_WIRE_MAGIC);
    buf.extend_from_slice(&KEYRING_WIRE_VERSION.to_be_bytes());
    let count: u32 = entries
        .len()
        .try_into()
        .map_err(|_| KeyringError::WireProtocol("entry count exceeds u32".to_string()))?;
    buf.extend_from_slice(&count.to_be_bytes());

    for entry in entries {
        push_bytes_field(&mut buf, entry.label.as_bytes())?;
        let attr_count: u32 =
            entry.attributes.len().try_into().map_err(|_| {
                KeyringError::WireProtocol("attribute count exceeds u32".to_string())
            })?;
        buf.extend_from_slice(&attr_count.to_be_bytes());
        for (k, v) in &entry.attributes {
            push_bytes_field(&mut buf, k.as_bytes())?;
            push_bytes_field(&mut buf, v.as_bytes())?;
        }
        push_bytes_field(&mut buf, entry.secret.as_slice())?;
    }

    debug_assert_eq!(buf.len(), total_len);
    Ok(buf)
}

fn push_bytes_field(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), KeyringError> {
    let len: u32 = bytes
        .len()
        .try_into()
        .map_err(|_| KeyringError::WireProtocol("field length exceeds u32".to_string()))?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

fn decode_entries_wire(payload: &[u8]) -> Result<Vec<SecretEntry>, KeyringError> {
    let mut cursor = 0usize;
    let magic = take_slice(payload, &mut cursor, KEYRING_WIRE_MAGIC.len())?;
    if magic != KEYRING_WIRE_MAGIC {
        return Err(KeyringError::WireProtocol(
            "invalid keyring wire magic".to_string(),
        ));
    }

    let version = take_u32(payload, &mut cursor)?;
    if version != KEYRING_WIRE_VERSION {
        return Err(KeyringError::WireProtocol(format!(
            "unsupported keyring wire version {version}"
        )));
    }

    let count = take_u32(payload, &mut cursor)? as usize;
    if count > MAX_KEYRING_ENTRIES {
        return Err(KeyringError::WireProtocol(format!(
            "entry count {count} exceeds max {MAX_KEYRING_ENTRIES}"
        )));
    }

    let mut entries = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let label = take_utf8_string(payload, &mut cursor)?;
        let attr_count = take_u32(payload, &mut cursor)? as usize;
        if attr_count > MAX_KEYRING_ENTRIES {
            return Err(KeyringError::WireProtocol(format!(
                "attribute count {attr_count} exceeds max {MAX_KEYRING_ENTRIES}"
            )));
        }
        let mut attributes = BTreeMap::new();
        for _ in 0..attr_count {
            let k = take_utf8_string(payload, &mut cursor)?;
            let v = take_utf8_string(payload, &mut cursor)?;
            attributes.insert(k, v);
        }
        let secret_len = take_u32(payload, &mut cursor)? as usize;
        let secret_slice = take_slice(payload, &mut cursor, secret_len)?;
        entries.push(SecretEntry {
            label,
            attributes,
            secret: Zeroizing::new(secret_slice.to_vec()),
        });
    }

    if cursor != payload.len() {
        return Err(KeyringError::WireProtocol(
            "trailing bytes in keyring wire payload".to_string(),
        ));
    }

    Ok(entries)
}

fn take_slice<'a>(buf: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8], KeyringError> {
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| KeyringError::WireProtocol("integer overflow in wire frame".to_string()))?;
    if end > buf.len() {
        return Err(KeyringError::WireProtocol(
            "truncated keyring wire payload".to_string(),
        ));
    }
    let slice = &buf[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn take_u32(buf: &[u8], cursor: &mut usize) -> Result<u32, KeyringError> {
    let bytes = take_slice(buf, cursor, 4)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn take_utf8_string(buf: &[u8], cursor: &mut usize) -> Result<String, KeyringError> {
    let len = take_u32(buf, cursor)? as usize;
    let slice = take_slice(buf, cursor, len)?;
    std::str::from_utf8(slice)
        .map(ToString::to_string)
        .map_err(|_| KeyringError::WireProtocol("non-UTF-8 string in keyring payload".to_string()))
}

/// In-memory mock [`KeyringStore`] for unit and integration tests.
#[cfg(any(test, feature = "test-helpers"))]
#[derive(Debug)]
pub struct InMemoryKeyringStore {
    backend: KeyringBackend,
    entries: RwLock<Vec<SecretEntry>>,
}

#[cfg(any(test, feature = "test-helpers"))]
impl InMemoryKeyringStore {
    /// Creates an empty in-memory keyring store for `backend`.
    pub fn new(backend: KeyringBackend) -> Self {
        Self {
            backend,
            entries: RwLock::new(Vec::new()),
        }
    }

    /// Creates an in-memory keyring store pre-populated with `entries`.
    pub fn with_entries(backend: KeyringBackend, entries: Vec<SecretEntry>) -> Self {
        Self {
            backend,
            entries: RwLock::new(entries),
        }
    }

    /// Returns a snapshot of currently stored entries.
    pub async fn entries(&self) -> Vec<SecretEntry> {
        self.entries.read().await.clone()
    }
}

#[cfg(any(test, feature = "test-helpers"))]
#[async_trait]
impl KeyringStore for InMemoryKeyringStore {
    async fn export_secrets(&self) -> Result<Vec<SecretEntry>, KeyringError> {
        Ok(self.entries.read().await.clone())
    }

    async fn import_secrets(&self, entries: &[SecretEntry]) -> Result<usize, KeyringError> {
        let mut guard = self.entries.write().await;
        let mut count = 0usize;
        for entry in entries {
            let match_idx = guard.iter().position(|existing| {
                if !entry.attributes.is_empty() {
                    existing.attributes == entry.attributes
                } else {
                    existing.label == entry.label && existing.attributes.is_empty()
                }
            });
            match match_idx {
                Some(idx) => guard[idx] = entry.clone(),
                None => guard.push(entry.clone()),
            }
            count += 1;
        }
        Ok(count)
    }

    fn backend(&self) -> KeyringBackend {
        self.backend
    }
}
