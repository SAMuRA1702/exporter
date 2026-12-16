//! Ephemeral mutual TLS 1.3 + SPAKE2 pairing over a 6-digit PIN with
//! certificate-fingerprint channel binding and brute-force rate limiting.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rcgen::{CertificateParams, CertifiedKey, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use zeroize::{Zeroize, Zeroizing};

/// Maximum consecutive failed PIN attempts before `PinGate` automatically rotates the PIN.
pub const MAX_PIN_ATTEMPTS: u8 = 5;

/// Default time-to-live (5 minutes) for an active pairing PIN.
pub const DEFAULT_PIN_TTL: Duration = Duration::from_secs(300);

const HANDSHAKE_IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_SPAKE_MSG_BYTES: usize = 256;
const MAC_BYTES: usize = 32;

const MSG_SPAKE_A: u8 = 0x01;
const MSG_SPAKE_B: u8 = 0x02;
const MSG_CONFIRM_A: u8 = 0x03;
const MSG_CONFIRM_B: u8 = 0x04;
const MSG_ERR: u8 = 0xFF;

const ERR_AUTH_FAILED: u8 = 0x01;
const ERR_PIN_EXPIRED: u8 = 0x02;
const ERR_RATE_LIMITED: u8 = 0x03;

/// Outcome returned by [`PinGate::record_failure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinGateOutcome {
    /// Pairing failed, but retries remain before the PIN rotates.
    RetryAllowed { remaining: u8 },
    /// Maximum attempts reached (or PIN expired); the PIN has been rotated.
    Rotated,
}

/// Errors produced during certificate generation, TLS 1.3 setup, or SPAKE2 pairing.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("ephemeral certificate generation failed: {0}")]
    CertGeneration(String),
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    #[error("I/O error during pairing handshake: {0}")]
    Io(#[from] io::Error),
    #[error("pairing handshake timed out")]
    HandshakeTimeout,
    #[error("peer did not present a TLS certificate")]
    MissingPeerCertificate,
    #[error("TLS certificate fingerprint mismatch during channel binding")]
    ChannelBindingMismatch,
    #[error("SPAKE2 key exchange error: {0}")]
    Spake2(String),
    #[error("pairing PIN expired and was rotated")]
    PinExpired,
    #[error("pairing authentication failed ({outcome:?})")]
    AuthenticationFailed { outcome: PinGateOutcome },
    #[error("too many concurrent pairing attempts in progress")]
    RateLimited,
    #[error("malformed pairing handshake message: {0}")]
    InvalidHandshakeMessage(String),
    #[error("CSPRNG failure while generating pairing PIN: {0}")]
    RngFailure(String),
}

/// Rate-limited, TTL-enforced 6-digit pairing PIN manager on the Receiver.
pub struct PinGate {
    pin: Zeroizing<String>,
    ttl: Duration,
    created_at: Instant,
    failed_attempts: u8,
    in_flight: u8,
    max_attempts: u8,
    generation: u64,
}

impl std::fmt::Debug for PinGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinGate")
            .field("pin", &"[REDACTED]")
            .field("ttl", &self.ttl)
            .field("created_at", &self.created_at)
            .field("failed_attempts", &self.failed_attempts)
            .field("in_flight", &self.in_flight)
            .field("max_attempts", &self.max_attempts)
            .field("generation", &self.generation)
            .finish()
    }
}

enum PinReservation {
    Reserved {
        pin: Zeroizing<String>,
        generation: u64,
    },
    Expired,
    RateLimited,
}

struct AttemptGuard {
    pin_gate: Arc<Mutex<PinGate>>,
    generation: u64,
    settled: bool,
}

impl AttemptGuard {
    fn new(pin_gate: Arc<Mutex<PinGate>>, generation: u64) -> Self {
        Self {
            pin_gate,
            generation,
            settled: false,
        }
    }

    async fn settle_success(mut self) -> Result<(), CryptoError> {
        self.settled = true;
        let mut gate = self.pin_gate.lock().await;
        gate.finish_success(self.generation)
    }

    async fn settle_failure(mut self) -> Option<PinGateOutcome> {
        self.settled = true;
        let mut gate = self.pin_gate.lock().await;
        gate.finish_failure(self.generation)
    }
}

impl Drop for AttemptGuard {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        let generation = self.generation;
        if let Ok(mut gate) = self.pin_gate.try_lock() {
            let _ = gate.finish_failure(generation);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let pin_gate = Arc::clone(&self.pin_gate);
            handle.spawn(async move {
                let mut gate = pin_gate.lock().await;
                let _ = gate.finish_failure(generation);
            });
        }
    }
}

impl PinGate {
    /// Creates a new `PinGate` with a fresh cryptographically random 6-digit PIN and `ttl`.
    pub fn new(ttl: Duration) -> Self {
        let pin = generate_six_digit_pin(None).unwrap_or_else(|e| {
            panic!("failed to generate cryptographic pairing PIN: {e}");
        });
        Self {
            pin,
            ttl,
            created_at: Instant::now(),
            failed_attempts: 0,
            in_flight: 0,
            max_attempts: MAX_PIN_ATTEMPTS,
            generation: 0,
        }
    }

    /// Returns the currently active 6-digit PIN.
    pub fn current_pin(&self) -> &str {
        &self.pin
    }

    /// Returns the remaining attempts before the current PIN is automatically rotated.
    pub fn remaining_attempts(&self) -> u8 {
        self.max_attempts.saturating_sub(self.failed_attempts)
    }

    /// Returns the number of pairing attempts currently in flight for the active PIN generation.
    pub fn in_flight_attempts(&self) -> u8 {
        self.in_flight
    }

    /// Returns `true` if the current PIN has exceeded its configured TTL.
    pub fn is_expired(&self) -> bool {
        self.created_at.elapsed() >= self.ttl
    }

    /// Forces immediate generation of a fresh 6-digit PIN and resets the attempt counter.
    pub fn rotate(&mut self) {
        let next = generate_six_digit_pin(Some(self.pin.as_str())).unwrap_or_else(|e| {
            panic!("failed to rotate cryptographic pairing PIN: {e}");
        });
        self.pin = next;
        self.created_at = Instant::now();
        self.failed_attempts = 0;
        self.in_flight = 0;
        self.generation = self.generation.wrapping_add(1);
    }

    /// Rotates the PIN if its TTL has elapsed; returns `true` when rotation occurred.
    pub fn rotate_if_expired(&mut self) -> bool {
        if self.is_expired() {
            self.rotate();
            true
        } else {
            false
        }
    }

    /// Records a failed pairing attempt, automatically rotating the PIN after 5 failures or expiry.
    pub fn record_failure(&mut self) -> PinGateOutcome {
        if self.rotate_if_expired() {
            return PinGateOutcome::Rotated;
        }
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        if self.failed_attempts >= self.max_attempts {
            self.rotate();
            PinGateOutcome::Rotated
        } else {
            PinGateOutcome::RetryAllowed {
                remaining: self.max_attempts - self.failed_attempts,
            }
        }
    }

    fn reserve_attempt(&mut self) -> PinReservation {
        if self.rotate_if_expired() {
            return PinReservation::Expired;
        }
        if self.failed_attempts.saturating_add(self.in_flight) >= self.max_attempts {
            return PinReservation::RateLimited;
        }
        self.in_flight = self.in_flight.saturating_add(1);
        PinReservation::Reserved {
            pin: Zeroizing::new(self.pin.as_str().to_string()),
            generation: self.generation,
        }
    }

    fn finish_success(&mut self, attempt_gen: u64) -> Result<(), CryptoError> {
        if attempt_gen != self.generation {
            return Err(CryptoError::PinExpired);
        }
        self.in_flight = self.in_flight.saturating_sub(1);
        if self.rotate_if_expired() {
            return Err(CryptoError::PinExpired);
        }
        self.failed_attempts = 0;
        Ok(())
    }

    fn finish_failure(&mut self, attempt_gen: u64) -> Option<PinGateOutcome> {
        if attempt_gen != self.generation {
            return None;
        }
        self.in_flight = self.in_flight.saturating_sub(1);
        Some(self.record_failure())
    }
}

/// Generates a cryptographically random 6-digit PIN (`000000..=999999`) without modulo bias.
fn generate_six_digit_pin(avoid: Option<&str>) -> Result<Zeroizing<String>, CryptoError> {
    const RANGE: u64 = 1_000_000;
    const LIMIT: u64 = (u32::MAX as u64 + 1) - ((u32::MAX as u64 + 1) % RANGE);

    loop {
        let mut buf = [0u8; 4];
        getrandom::fill(&mut buf).map_err(|e| CryptoError::RngFailure(e.to_string()))?;
        let val = u32::from_le_bytes(buf) as u64;
        buf.zeroize();
        if val >= LIMIT {
            continue;
        }
        let candidate = Zeroizing::new(format!("{:06}", val % RANGE));
        if avoid.is_some_and(|prev| prev == candidate.as_str()) {
            continue;
        }
        return Ok(candidate);
    }
}

/// Computes the SHA-256 fingerprint of a DER-encoded X.509 certificate.
pub fn cert_fingerprint_sha256(cert_der: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(cert_der);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Generates an ephemeral self-signed ECDSA P-256 certificate and its SHA-256 fingerprint.
pub fn generate_ephemeral_cert() -> Result<(CertifiedKey, [u8; 32]), CryptoError> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| CryptoError::CertGeneration(e.to_string()))?;
    let params = CertificateParams::new(vec!["linmove.local".to_string()])
        .map_err(|e| CryptoError::CertGeneration(e.to_string()))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| CryptoError::CertGeneration(e.to_string()))?;
    let fingerprint = cert_fingerprint_sha256(cert.der().as_ref());
    Ok((CertifiedKey { cert, key_pair }, fingerprint))
}

/// Computes the BLAKE3 keyed channel-binding MAC over both TLS certificate fingerprints.
pub fn compute_channel_binding_mac(
    shared_key: &[u8; 32],
    signer_fp: &[u8; 32],
    verifier_fp: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(shared_key);
    hasher.update(b"linmove-v1-channel-binding\x00");
    hasher.update(signer_fp);
    hasher.update(verifier_fp);
    *hasher.finalize().as_bytes()
}

/// Verifies a peer's channel-binding MAC in constant time against `signer_fp` and `verifier_fp`.
pub fn verify_channel_binding(
    shared_key: &[u8; 32],
    signer_fp: &[u8; 32],
    verifier_fp: &[u8; 32],
    peer_mac: &[u8; 32],
) -> Result<(), CryptoError> {
    let expected = compute_channel_binding_mac(shared_key, signer_fp, verifier_fp);
    if bool::from(expected.ct_eq(peer_mac)) {
        Ok(())
    } else {
        Err(CryptoError::ChannelBindingMismatch)
    }
}

/// Authenticated, TLS 1.3-encrypted peer channel ready for Task 4 transfer framing.
#[derive(Debug)]
pub struct PairedChannel {
    stream: TlsStream<TcpStream>,
    session_id_seed: [u8; 32],
    local_cert_fingerprint: [u8; 32],
    peer_cert_fingerprint: [u8; 32],
}

impl PairedChannel {
    /// Deterministic 32-byte seed derived from the SPAKE2 key and both certificate fingerprints.
    pub fn session_id_seed(&self) -> [u8; 32] {
        self.session_id_seed
    }

    /// SHA-256 fingerprint of the local ephemeral certificate.
    pub fn local_cert_fingerprint(&self) -> [u8; 32] {
        self.local_cert_fingerprint
    }

    /// SHA-256 fingerprint of the peer's ephemeral certificate.
    pub fn peer_cert_fingerprint(&self) -> [u8; 32] {
        self.peer_cert_fingerprint
    }

    /// Mutable borrow of the underlying encrypted TLS 1.3 stream.
    pub fn stream(&mut self) -> &mut TlsStream<TcpStream> {
        &mut self.stream
    }

    /// Consumes `PairedChannel` and returns the underlying encrypted TLS 1.3 stream.
    pub fn into_stream(self) -> TlsStream<TcpStream> {
        self.stream
    }

    /// Splits the encrypted TLS 1.3 stream into independent read and write halves.
    pub fn into_split(
        self,
    ) -> (
        ReadHalf<TlsStream<TcpStream>>,
        WriteHalf<TlsStream<TcpStream>>,
    ) {
        tokio::io::split(self.stream)
    }
}

impl AsyncRead for PairedChannel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for PairedChannel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[derive(Debug)]
struct EphemeralServerVerifier {
    provider: Arc<CryptoProvider>,
    recorded_peer_fp: Arc<OnceLock<[u8; 32]>>,
}

impl ServerCertVerifier for EphemeralServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::BadEncoding,
            ));
        }
        let fp = cert_fingerprint_sha256(end_entity.as_ref());
        let _ = self.recorded_peer_fp.set(fp);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "TLS 1.2 is disabled; TLS 1.3 is required".to_string(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct EphemeralClientVerifier {
    provider: Arc<CryptoProvider>,
    recorded_peer_fp: Arc<OnceLock<[u8; 32]>>,
}

impl ClientCertVerifier for EphemeralClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if end_entity.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::BadEncoding,
            ));
        }
        let fp = cert_fingerprint_sha256(end_entity.as_ref());
        let _ = self.recorded_peer_fp.set(fp);
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "TLS 1.2 is disabled; TLS 1.3 is required".to_string(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn ring_crypto_provider() -> Arc<CryptoProvider> {
    // Intentionally use rustls's pure-ring provider instead of aws-lc-rs to avoid cmake/nasm
    // build dependencies on Linux x86_64 hosts; SPAKE2+TLS 1.3 provides pairing security.
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

fn cert_and_private_key_der(
    certified: CertifiedKey,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let cert_der = certified.cert.into();
    let key_der =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    (cert_der, key_der)
}

fn verified_peer_fingerprint(
    recorded_fp: &OnceLock<[u8; 32]>,
    stream: &TlsStream<TcpStream>,
    local_fp: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    let verifier_fp = recorded_fp
        .get()
        .copied()
        .ok_or(CryptoError::MissingPeerCertificate)?;
    let session_cert = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or(CryptoError::MissingPeerCertificate)?;
    let session_fp = cert_fingerprint_sha256(session_cert.as_ref());
    if !bool::from(verifier_fp.ct_eq(&session_fp)) {
        return Err(CryptoError::ChannelBindingMismatch);
    }
    if bool::from(local_fp.ct_eq(&session_fp)) {
        return Err(CryptoError::ChannelBindingMismatch);
    }
    Ok(session_fp)
}

fn build_spake2_identities(sender_fp: &[u8; 32], receiver_fp: &[u8; 32]) -> (Identity, Identity) {
    let mut id_a = Vec::with_capacity(18 + 32 + 1 + 32);
    id_a.extend_from_slice(b"linmove-v1-sender:");
    id_a.extend_from_slice(sender_fp);
    id_a.push(b':');
    id_a.extend_from_slice(receiver_fp);

    let mut id_b = Vec::with_capacity(20 + 32 + 1 + 32);
    id_b.extend_from_slice(b"linmove-v1-receiver:");
    id_b.extend_from_slice(receiver_fp);
    id_b.push(b':');
    id_b.extend_from_slice(sender_fp);

    (Identity::new(&id_a), Identity::new(&id_b))
}

fn derive_session_id_seed(
    shared_key: &[u8; 32],
    sender_fp: &[u8; 32],
    receiver_fp: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("linmove-v1-session-id-seed");
    hasher.update(shared_key);
    hasher.update(sender_fp);
    hasher.update(receiver_fp);
    *hasher.finalize().as_bytes()
}

fn finish_spake2_key(
    state: Spake2<Ed25519Group>,
    peer_msg: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut raw = state
        .finish(peer_msg)
        .map_err(|e| CryptoError::Spake2(format!("{e:?}")))?;
    if raw.len() != 32 {
        raw.zeroize();
        return Err(CryptoError::Spake2(
            "unexpected SPAKE2 derived key length".into(),
        ));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&raw);
    raw.zeroize();
    Ok(key)
}

async fn write_spake_msg(
    stream: &mut TlsStream<TcpStream>,
    tag: u8,
    payload: &[u8],
) -> Result<(), CryptoError> {
    if payload.len() > MAX_SPAKE_MSG_BYTES {
        return Err(CryptoError::InvalidHandshakeMessage(
            "outbound SPAKE2 payload exceeds limit".into(),
        ));
    }
    let len = payload.len() as u16;
    let mut frame = Vec::with_capacity(3 + payload.len());
    frame.push(tag);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, async {
        stream.write_all(&frame).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| CryptoError::HandshakeTimeout)?
    .map_err(CryptoError::Io)
}

async fn write_mac_msg(
    stream: &mut TlsStream<TcpStream>,
    tag: u8,
    mac: &[u8; 32],
) -> Result<(), CryptoError> {
    let mut frame = [0u8; 1 + MAC_BYTES];
    frame[0] = tag;
    frame[1..].copy_from_slice(mac);
    tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, async {
        stream.write_all(&frame).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| CryptoError::HandshakeTimeout)?
    .map_err(CryptoError::Io)
}

async fn write_err_msg(
    stream: &mut TlsStream<TcpStream>,
    code: u8,
    detail: u8,
) -> Result<(), CryptoError> {
    let frame = [MSG_ERR, code, detail];
    tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, async {
        stream.write_all(&frame).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| CryptoError::HandshakeTimeout)?
    .map_err(CryptoError::Io)
}

enum PeerErrorOrPayload {
    Payload(Vec<u8>),
    PeerError(CryptoError),
}

async fn read_spake_or_err(
    stream: &mut TlsStream<TcpStream>,
    expected_tag: u8,
) -> Result<PeerErrorOrPayload, CryptoError> {
    let tag = tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, stream.read_u8())
        .await
        .map_err(|_| CryptoError::HandshakeTimeout)?
        .map_err(CryptoError::Io)?;
    if tag == MSG_ERR {
        let mut err_buf = [0u8; 2];
        tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, stream.read_exact(&mut err_buf))
            .await
            .map_err(|_| CryptoError::HandshakeTimeout)?
            .map_err(CryptoError::Io)?;
        return Ok(PeerErrorOrPayload::PeerError(decode_peer_error(
            err_buf[0], err_buf[1],
        )));
    }
    if tag != expected_tag {
        return Err(CryptoError::InvalidHandshakeMessage(format!(
            "expected handshake tag {expected_tag:#x}, got {tag:#x}"
        )));
    }
    let len = tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, stream.read_u16())
        .await
        .map_err(|_| CryptoError::HandshakeTimeout)?
        .map_err(CryptoError::Io)? as usize;
    if len == 0 || len > MAX_SPAKE_MSG_BYTES {
        return Err(CryptoError::InvalidHandshakeMessage(format!(
            "invalid SPAKE2 payload length {len}"
        )));
    }
    let mut payload = vec![0u8; len];
    tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, stream.read_exact(&mut payload))
        .await
        .map_err(|_| CryptoError::HandshakeTimeout)?
        .map_err(CryptoError::Io)?;
    Ok(PeerErrorOrPayload::Payload(payload))
}

async fn read_mac_or_err(
    stream: &mut TlsStream<TcpStream>,
    expected_tag: u8,
) -> Result<[u8; 32], CryptoError> {
    let tag = tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, stream.read_u8())
        .await
        .map_err(|_| CryptoError::HandshakeTimeout)?
        .map_err(CryptoError::Io)?;
    if tag == MSG_ERR {
        let mut err_buf = [0u8; 2];
        tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, stream.read_exact(&mut err_buf))
            .await
            .map_err(|_| CryptoError::HandshakeTimeout)?
            .map_err(CryptoError::Io)?;
        return Err(decode_peer_error(err_buf[0], err_buf[1]));
    }
    if tag != expected_tag {
        return Err(CryptoError::InvalidHandshakeMessage(format!(
            "expected MAC tag {expected_tag:#x}, got {tag:#x}"
        )));
    }
    let mut mac = [0u8; MAC_BYTES];
    tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, stream.read_exact(&mut mac))
        .await
        .map_err(|_| CryptoError::HandshakeTimeout)?
        .map_err(CryptoError::Io)?;
    Ok(mac)
}

fn decode_peer_error(code: u8, detail: u8) -> CryptoError {
    match code {
        ERR_PIN_EXPIRED => CryptoError::PinExpired,
        ERR_RATE_LIMITED => CryptoError::RateLimited,
        ERR_AUTH_FAILED => {
            let outcome = if detail == u8::MAX {
                PinGateOutcome::Rotated
            } else {
                PinGateOutcome::RetryAllowed { remaining: detail }
            };
            CryptoError::AuthenticationFailed { outcome }
        }
        other => {
            CryptoError::InvalidHandshakeMessage(format!("unknown peer error code {other:#x}"))
        }
    }
}

fn outcome_detail(outcome: PinGateOutcome) -> u8 {
    match outcome {
        PinGateOutcome::RetryAllowed { remaining } => remaining,
        PinGateOutcome::Rotated => u8::MAX,
    }
}

/// Completes TLS 1.3 mTLS + SPAKE2 pairing as the Receiver (server) gated by `pin_gate`.
pub async fn pair_as_receiver(
    stream: TcpStream,
    pin_gate: Arc<Mutex<PinGate>>,
) -> Result<PairedChannel, CryptoError> {
    let (certified, receiver_fp) = generate_ephemeral_cert()?;
    let (cert_der, key_der) = cert_and_private_key_der(certified);

    let provider = ring_crypto_provider();
    let recorded_sender_fp = Arc::new(OnceLock::new());
    let verifier = Arc::new(EphemeralClientVerifier {
        provider: Arc::clone(&provider),
        recorded_peer_fp: Arc::clone(&recorded_sender_fp),
    });

    let server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CryptoError::TlsConfig(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| CryptoError::TlsConfig(e.to_string()))?;

    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let server_tls = tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, acceptor.accept(stream))
        .await
        .map_err(|_| CryptoError::HandshakeTimeout)?
        .map_err(CryptoError::Io)?;
    let mut tls_stream = TlsStream::Server(server_tls);
    if tls_stream.get_ref().1.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return Err(CryptoError::TlsConfig(
            "negotiated TLS protocol version is not TLS 1.3".into(),
        ));
    }

    let sender_fp = verified_peer_fingerprint(&recorded_sender_fp, &tls_stream, &receiver_fp)?;
    let spake_a_msg = match read_spake_or_err(&mut tls_stream, MSG_SPAKE_A).await? {
        PeerErrorOrPayload::Payload(msg) => msg,
        PeerErrorOrPayload::PeerError(err) => return Err(err),
    };

    // Reserve an in-flight slot under a short synchronous lock; never hold PinGate across I/O.
    let (pin_bytes, guard) = {
        let mut gate = pin_gate.lock().await;
        match gate.reserve_attempt() {
            PinReservation::Reserved { pin, generation } => {
                (pin, AttemptGuard::new(Arc::clone(&pin_gate), generation))
            }
            PinReservation::Expired => {
                drop(gate);
                let _ = write_err_msg(&mut tls_stream, ERR_PIN_EXPIRED, u8::MAX).await;
                return Err(CryptoError::PinExpired);
            }
            PinReservation::RateLimited => {
                drop(gate);
                let _ = write_err_msg(&mut tls_stream, ERR_RATE_LIMITED, 0).await;
                return Err(CryptoError::RateLimited);
            }
        }
    };

    let password = Password::new(&*pin_bytes);
    let (id_a, id_b) = build_spake2_identities(&sender_fp, &receiver_fp);
    let (spake_state, outbound_b) = Spake2::<Ed25519Group>::start_b(&password, &id_a, &id_b);

    // Validate inbound SPAKE2 payload immediately before sending MSG_SPAKE_B or waiting on MAC.
    let shared_key = match finish_spake2_key(spake_state, &spake_a_msg) {
        Ok(key) => key,
        Err(err) => {
            let outcome = guard.settle_failure().await;
            let detail = outcome.map_or(u8::MAX, outcome_detail);
            let _ = write_err_msg(&mut tls_stream, ERR_AUTH_FAILED, detail).await;
            return Err(err);
        }
    };

    if let Err(err) = write_spake_msg(&mut tls_stream, MSG_SPAKE_B, &outbound_b).await {
        let _ = guard.settle_failure().await;
        return Err(err);
    }
    let sender_mac = match read_mac_or_err(&mut tls_stream, MSG_CONFIRM_A).await {
        Ok(mac) => mac,
        Err(err) => {
            let _ = guard.settle_failure().await;
            return Err(err);
        }
    };

    if verify_channel_binding(&shared_key, &sender_fp, &receiver_fp, &sender_mac).is_err() {
        let Some(outcome) = guard.settle_failure().await else {
            let _ = write_err_msg(&mut tls_stream, ERR_PIN_EXPIRED, u8::MAX).await;
            return Err(CryptoError::PinExpired);
        };
        let _ = write_err_msg(&mut tls_stream, ERR_AUTH_FAILED, outcome_detail(outcome)).await;
        return Err(CryptoError::AuthenticationFailed { outcome });
    }

    if let Err(err) = guard.settle_success().await {
        let _ = write_err_msg(&mut tls_stream, ERR_PIN_EXPIRED, u8::MAX).await;
        return Err(err);
    }

    let receiver_mac = compute_channel_binding_mac(&shared_key, &receiver_fp, &sender_fp);
    write_mac_msg(&mut tls_stream, MSG_CONFIRM_B, &receiver_mac).await?;

    let session_id_seed = derive_session_id_seed(&shared_key, &sender_fp, &receiver_fp);
    Ok(PairedChannel {
        stream: tls_stream,
        session_id_seed,
        local_cert_fingerprint: receiver_fp,
        peer_cert_fingerprint: sender_fp,
    })
}

/// Completes TLS 1.3 mTLS + SPAKE2 pairing as the Sender (client) using the user-supplied `pin`.
pub async fn pair_as_sender(stream: TcpStream, pin: &str) -> Result<PairedChannel, CryptoError> {
    let pin_bytes = Zeroizing::new(pin.as_bytes().to_vec());
    let (certified, sender_fp) = generate_ephemeral_cert()?;
    let (cert_der, key_der) = cert_and_private_key_der(certified);

    let provider = ring_crypto_provider();
    let recorded_receiver_fp = Arc::new(OnceLock::new());
    let verifier = Arc::new(EphemeralServerVerifier {
        provider: Arc::clone(&provider),
        recorded_peer_fp: Arc::clone(&recorded_receiver_fp),
    });

    let client_config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CryptoError::TlsConfig(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![cert_der], key_der)
        .map_err(|e| CryptoError::TlsConfig(e.to_string()))?;

    let server_name =
        ServerName::try_from("linmove.local").map_err(|e| CryptoError::TlsConfig(e.to_string()))?;
    let connector = TlsConnector::from(Arc::new(client_config));
    let client_tls =
        tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, connector.connect(server_name, stream))
            .await
            .map_err(|_| CryptoError::HandshakeTimeout)?
            .map_err(CryptoError::Io)?;
    let mut tls_stream = TlsStream::Client(client_tls);
    if tls_stream.get_ref().1.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return Err(CryptoError::TlsConfig(
            "negotiated TLS protocol version is not TLS 1.3".into(),
        ));
    }

    let receiver_fp = verified_peer_fingerprint(&recorded_receiver_fp, &tls_stream, &sender_fp)?;

    let password = Password::new(&*pin_bytes);
    let (id_a, id_b) = build_spake2_identities(&sender_fp, &receiver_fp);
    let (spake_state, outbound_a) = Spake2::<Ed25519Group>::start_a(&password, &id_a, &id_b);

    write_spake_msg(&mut tls_stream, MSG_SPAKE_A, &outbound_a).await?;
    let spake_b_msg = match read_spake_or_err(&mut tls_stream, MSG_SPAKE_B).await? {
        PeerErrorOrPayload::Payload(msg) => msg,
        PeerErrorOrPayload::PeerError(err) => return Err(err),
    };

    let shared_key = finish_spake2_key(spake_state, &spake_b_msg)?;
    let sender_mac = compute_channel_binding_mac(&shared_key, &sender_fp, &receiver_fp);
    write_mac_msg(&mut tls_stream, MSG_CONFIRM_A, &sender_mac).await?;

    let receiver_mac = read_mac_or_err(&mut tls_stream, MSG_CONFIRM_B).await?;
    verify_channel_binding(&shared_key, &receiver_fp, &sender_fp, &receiver_mac)?;

    let session_id_seed = derive_session_id_seed(&shared_key, &sender_fp, &receiver_fp);
    Ok(PairedChannel {
        stream: tls_stream,
        session_id_seed,
        local_cert_fingerprint: sender_fp,
        peer_cert_fingerprint: receiver_fp,
    })
}
