//! Local Secret Service (`org.freedesktop.secrets`) and legacy `org.kde.KWallet` D-Bus
//! keyring bridge with `Zeroizing` secret buffers, redacted `Debug` formatting,
//! cross-keyring browser warnings, and wire framing.

use std::collections::BTreeMap;
use std::fmt;
use std::io;

use async_trait::async_trait;
use oo7::zbus;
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

const KWALLET_INTERFACE: &str = "org.kde.KWallet";
const KWALLET_APP_ID: &str = "LinMove";
const KWALLET_DEFAULT_FOLDER: &str = "Passwords";
const KWALLET_DEFAULT_WALLET: &str = "kdewallet";
const KWALLET_ENDPOINTS: &[(&str, &str)] = &[
    ("org.kde.kwalletd6", "/modules/kwalletd6"),
    ("org.kde.kwalletd5", "/modules/kwalletd5"),
];

pub const KWALLET_SCHEMA_ATTR: &str = "xdg:schema";
pub const KWALLET_SCHEMA_VALUE: &str = "org.kde.KWallet.Entry";
pub const KWALLET_FOLDER_ATTR: &str = "kwallet:folder";
pub const KWALLET_KEY_ATTR: &str = "kwallet:key";
pub const KWALLET_ENTRY_TYPE_ATTR: &str = "kwallet:type";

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

/// Exported or imported secret entry from the local Secret Service default collection
/// or KWallet fallback store.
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

/// KDE KWallet entry type (`KWallet::Wallet::EntryType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KWalletEntryType {
    Unknown,
    Password,
    Stream,
    Map,
}

impl KWalletEntryType {
    /// Parses the integer `EntryType` returned by `org.kde.KWallet.entryType`.
    pub fn from_dbus(raw: i32) -> Self {
        match raw {
            1 => Self::Password,
            2 => Self::Stream,
            3 => Self::Map,
            _ => Self::Unknown,
        }
    }

    /// Returns the integer `EntryType` expected by `org.kde.KWallet.writeEntry`.
    pub fn to_dbus(self) -> i32 {
        match self {
            Self::Unknown => 0,
            Self::Password => 1,
            Self::Stream => 2,
            Self::Map => 3,
        }
    }

    /// Canonical lowercase representation stored in [`KWALLET_ENTRY_TYPE_ATTR`].
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Password => "password",
            Self::Stream => "stream",
            Self::Map => "map",
        }
    }

    /// Parses [`KWALLET_ENTRY_TYPE_ATTR`] back into [`KWalletEntryType`].
    pub fn from_attr_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "password" => Self::Password,
            "stream" => Self::Stream,
            "map" => Self::Map,
            _ => Self::Unknown,
        }
    }
}

/// Resolved KWallet destination `(folder, key, entry_type)` for importing a [`SecretEntry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KWalletEntryTarget {
    pub folder: String,
    pub key: String,
    pub entry_type: KWalletEntryType,
}

/// Maps a legacy `org.kde.KWallet` `(folder, key, entry_type, secret)` entry into a [`SecretEntry`].
pub fn kwallet_entry_to_secret_entry(
    folder: &str,
    key: &str,
    entry_type: KWalletEntryType,
    secret: Zeroizing<Vec<u8>>,
) -> SecretEntry {
    let label = if folder.is_empty() {
        key.to_string()
    } else {
        format!("{folder}/{key}")
    };
    let mut attributes = BTreeMap::new();
    attributes.insert(
        KWALLET_SCHEMA_ATTR.to_string(),
        KWALLET_SCHEMA_VALUE.to_string(),
    );
    attributes.insert(KWALLET_FOLDER_ATTR.to_string(), folder.to_string());
    attributes.insert(KWALLET_KEY_ATTR.to_string(), key.to_string());
    attributes.insert(
        KWALLET_ENTRY_TYPE_ATTR.to_string(),
        entry_type.as_str().to_string(),
    );
    SecretEntry {
        label,
        attributes,
        secret,
    }
}

/// Maps a [`SecretEntry`] (from KWallet or GNOME Keyring) into a `(folder, key, entry_type)` target.
pub fn secret_entry_to_kwallet_target(entry: &SecretEntry) -> KWalletEntryTarget {
    let folder = entry
        .attributes
        .get(KWALLET_FOLDER_ATTR)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| KWALLET_DEFAULT_FOLDER.to_string());

    let key = entry
        .attributes
        .get(KWALLET_KEY_ATTR)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            if !entry.label.trim().is_empty() {
                entry.label.clone()
            } else {
                "linmove-entry".to_string()
            }
        });

    let entry_type = entry
        .attributes
        .get(KWALLET_ENTRY_TYPE_ATTR)
        .map(|s| KWalletEntryType::from_attr_str(s))
        .unwrap_or_else(|| {
            if std::str::from_utf8(entry.secret.as_slice()).is_ok() {
                KWalletEntryType::Password
            } else {
                KWalletEntryType::Stream
            }
        });

    KWalletEntryTarget {
        folder,
        key,
        entry_type,
    }
}

/// Summary returned by [`transfer_keyring_entries`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyringTransferSummary {
    pub exported_count: usize,
    pub imported_count: usize,
    pub warning: Option<String>,
}

/// Abstract local keyring store supporting Secret Service (`oo7::dbus::Service`),
/// legacy `org.kde.KWallet`, and mock stores.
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

enum StoreBackend {
    SecretService(oo7::dbus::Service),
    KWalletDbus {
        connection: zbus::Connection,
        bus_name: String,
        object_path: String,
    },
}

/// Local D-Bus keyring store backed by `org.freedesktop.secrets` (`oo7::dbus::Service`),
/// with automatic fallback to `org.kde.KWallet` (`/modules/kwalletd6` and `/modules/kwalletd5`)
/// when `backend == KeyringBackend::KWallet`.
///
/// Uses the locally unlocked wallet/default collection or triggers a local desktop unlock
/// prompt — never accepting or transmitting OS account passwords over LAN.
pub struct SecretServiceStore {
    inner: StoreBackend,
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
    /// Connects to the local session D-Bus `org.freedesktop.secrets` service, falling back
    /// to `org.kde.KWallet` (`kwalletd6` / `kwalletd5`) when `backend == KeyringBackend::KWallet`
    /// and Secret Service is unavailable.
    pub async fn connect(backend: KeyringBackend) -> Result<Self, KeyringError> {
        if backend == KeyringBackend::None {
            return Err(KeyringError::NoBackend);
        }

        match oo7::dbus::Service::new().await {
            Ok(service) => Ok(Self {
                inner: StoreBackend::SecretService(service),
                backend,
            }),
            Err(oo7_err) if backend == KeyringBackend::KWallet => {
                match Self::connect_kwallet_session().await {
                    Ok(store) => Ok(store),
                    Err(_) => Err(map_oo7_error(oo7_err)),
                }
            }
            Err(oo7_err) => Err(map_oo7_error(oo7_err)),
        }
    }

    /// Connects to an existing D-Bus [`zbus::Connection`] serving `org.kde.KWallet` at
    /// `bus_name` and `object_path` (used by session fallback and peer-to-peer tests).
    pub async fn from_kwallet_connection(
        connection: zbus::Connection,
        bus_name: impl Into<String>,
        object_path: impl Into<String>,
    ) -> Result<Self, KeyringError> {
        let bus_name = bus_name.into();
        let object_path = object_path.into();
        let proxy = build_kwallet_proxy(&connection, &bus_name, &object_path).await?;
        let enabled: bool = proxy.call("isEnabled", &()).await.map_err(map_zbus_error)?;
        if !enabled {
            return Err(KeyringError::ServiceUnavailable(
                "KWallet service reports isEnabled=false".to_string(),
            ));
        }
        Ok(Self {
            inner: StoreBackend::KWalletDbus {
                connection,
                bus_name,
                object_path,
            },
            backend: KeyringBackend::KWallet,
        })
    }

    async fn connect_kwallet_session() -> Result<Self, KeyringError> {
        let connection = zbus::Connection::session().await.map_err(map_zbus_error)?;
        let mut last_err = None;
        for &(bus_name, object_path) in KWALLET_ENDPOINTS {
            match Self::from_kwallet_connection(connection.clone(), bus_name, object_path).await {
                Ok(store) => return Ok(store),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            KeyringError::ServiceUnavailable("no org.kde.KWallet D-Bus service found".to_string())
        }))
    }
}

#[async_trait]
impl KeyringStore for SecretServiceStore {
    async fn export_secrets(&self) -> Result<Vec<SecretEntry>, KeyringError> {
        match &self.inner {
            StoreBackend::SecretService(service) => export_oo7_secrets(service).await,
            StoreBackend::KWalletDbus {
                connection,
                bus_name,
                object_path,
            } => export_kwallet_secrets(connection, bus_name, object_path).await,
        }
    }

    async fn import_secrets(&self, entries: &[SecretEntry]) -> Result<usize, KeyringError> {
        if entries.is_empty() {
            return Ok(0);
        }
        match &self.inner {
            StoreBackend::SecretService(service) => import_oo7_secrets(service, entries).await,
            StoreBackend::KWalletDbus {
                connection,
                bus_name,
                object_path,
            } => import_kwallet_secrets(connection, bus_name, object_path, entries).await,
        }
    }

    fn backend(&self) -> KeyringBackend {
        self.backend
    }
}

async fn export_oo7_secrets(
    service: &oo7::dbus::Service,
) -> Result<Vec<SecretEntry>, KeyringError> {
    let Some(collection) = service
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

async fn import_oo7_secrets(
    service: &oo7::dbus::Service,
    entries: &[SecretEntry],
) -> Result<usize, KeyringError> {
    let collection = service.default_collection().await.map_err(map_oo7_error)?;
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

async fn build_kwallet_proxy<'a>(
    connection: &'a zbus::Connection,
    bus_name: &'a str,
    object_path: &'a str,
) -> Result<zbus::Proxy<'a>, KeyringError> {
    zbus::proxy::Builder::new(connection)
        .destination(bus_name)
        .path(object_path)
        .interface(KWALLET_INTERFACE)
        .build()
        .await
        .map_err(map_zbus_error)
}

async fn open_kwallet_handle(proxy: &zbus::Proxy<'_>) -> Result<i32, KeyringError> {
    let wallet_name: String = proxy
        .call("networkWallet", &())
        .await
        .unwrap_or_else(|_| KWALLET_DEFAULT_WALLET.to_string());
    let effective_wallet = if wallet_name.trim().is_empty() {
        KWALLET_DEFAULT_WALLET
    } else {
        wallet_name.trim()
    };
    let handle: i32 = proxy
        .call("open", &(effective_wallet, 0i64, KWALLET_APP_ID))
        .await
        .map_err(map_zbus_error)?;
    if handle < 0 {
        return Err(KeyringError::Locked(
            "KWallet wallet remained locked or local unlock prompt was cancelled".to_string(),
        ));
    }
    Ok(handle)
}

async fn close_kwallet_handle(proxy: &zbus::Proxy<'_>, handle: i32) {
    let _: Result<i32, _> = proxy.call("close", &(handle, false, KWALLET_APP_ID)).await;
}

async fn export_kwallet_secrets(
    connection: &zbus::Connection,
    bus_name: &str,
    object_path: &str,
) -> Result<Vec<SecretEntry>, KeyringError> {
    let proxy = build_kwallet_proxy(connection, bus_name, object_path).await?;
    let handle = open_kwallet_handle(&proxy).await?;

    let result = async {
        let folders: Vec<String> = proxy
            .call("folderList", &(handle, KWALLET_APP_ID))
            .await
            .map_err(map_zbus_error)?;
        let mut entries = Vec::new();
        for folder in folders {
            let keys: Vec<String> = proxy
                .call("entryList", &(handle, &folder, KWALLET_APP_ID))
                .await
                .map_err(map_zbus_error)?;
            for key in keys {
                let raw_type: i32 = proxy
                    .call("entryType", &(handle, &folder, &key, KWALLET_APP_ID))
                    .await
                    .map_err(map_zbus_error)?;
                let kind = KWalletEntryType::from_dbus(raw_type);
                let secret = match kind {
                    KWalletEntryType::Password => {
                        let pw: Zeroizing<String> = Zeroizing::new(
                            proxy
                                .call("readPassword", &(handle, &folder, &key, KWALLET_APP_ID))
                                .await
                                .map_err(map_zbus_error)?,
                        );
                        Zeroizing::new(pw.as_bytes().to_vec())
                    }
                    KWalletEntryType::Map => {
                        let bytes: Vec<u8> = proxy
                            .call("readMap", &(handle, &folder, &key, KWALLET_APP_ID))
                            .await
                            .map_err(map_zbus_error)?;
                        Zeroizing::new(bytes)
                    }
                    KWalletEntryType::Stream | KWalletEntryType::Unknown => {
                        let bytes: Vec<u8> = proxy
                            .call("readEntry", &(handle, &folder, &key, KWALLET_APP_ID))
                            .await
                            .map_err(map_zbus_error)?;
                        Zeroizing::new(bytes)
                    }
                };
                entries.push(kwallet_entry_to_secret_entry(&folder, &key, kind, secret));
            }
        }
        Ok(entries)
    }
    .await;

    close_kwallet_handle(&proxy, handle).await;
    result
}

async fn import_kwallet_secrets(
    connection: &zbus::Connection,
    bus_name: &str,
    object_path: &str,
    entries: &[SecretEntry],
) -> Result<usize, KeyringError> {
    let proxy = build_kwallet_proxy(connection, bus_name, object_path).await?;
    let handle = open_kwallet_handle(&proxy).await?;

    let result = async {
        let mut imported = 0usize;
        for entry in entries {
            let target = secret_entry_to_kwallet_target(entry);
            let has_folder: bool = proxy
                .call("hasFolder", &(handle, &target.folder, KWALLET_APP_ID))
                .await
                .map_err(map_zbus_error)?;
            if !has_folder {
                let created: bool = proxy
                    .call("createFolder", &(handle, &target.folder, KWALLET_APP_ID))
                    .await
                    .map_err(map_zbus_error)?;
                if !created {
                    return Err(KeyringError::SecretService(format!(
                        "failed to create KWallet folder `{}`",
                        target.folder
                    )));
                }
            }

            let rc: i32 = match target.entry_type {
                KWalletEntryType::Password => match std::str::from_utf8(entry.secret.as_slice()) {
                    Ok(text) => {
                        let pw = Zeroizing::new(text.to_owned());
                        proxy
                            .call(
                                "writePassword",
                                &(
                                    handle,
                                    &target.folder,
                                    &target.key,
                                    pw.as_str(),
                                    KWALLET_APP_ID,
                                ),
                            )
                            .await
                            .map_err(map_zbus_error)?
                    }
                    Err(_) => proxy
                        .call(
                            "writeEntry",
                            &(
                                handle,
                                &target.folder,
                                &target.key,
                                entry.secret.as_slice(),
                                KWalletEntryType::Stream.to_dbus(),
                                KWALLET_APP_ID,
                            ),
                        )
                        .await
                        .map_err(map_zbus_error)?,
                },
                KWalletEntryType::Map => proxy
                    .call(
                        "writeMap",
                        &(
                            handle,
                            &target.folder,
                            &target.key,
                            entry.secret.as_slice(),
                            KWALLET_APP_ID,
                        ),
                    )
                    .await
                    .map_err(map_zbus_error)?,
                KWalletEntryType::Stream | KWalletEntryType::Unknown => proxy
                    .call(
                        "writeEntry",
                        &(
                            handle,
                            &target.folder,
                            &target.key,
                            entry.secret.as_slice(),
                            target.entry_type.to_dbus(),
                            KWALLET_APP_ID,
                        ),
                    )
                    .await
                    .map_err(map_zbus_error)?,
            };

            if rc != 0 {
                return Err(KeyringError::SecretService(format!(
                    "KWallet refused writing entry `{}/{}` (code {rc})",
                    target.folder, target.key
                )));
            }
            imported += 1;
        }
        Ok(imported)
    }
    .await;

    close_kwallet_handle(&proxy, handle).await;
    result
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

fn map_zbus_error(err: zbus::Error) -> KeyringError {
    KeyringError::ServiceUnavailable(err.to_string())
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
