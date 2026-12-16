use linmove_core::crypto::*;
use linmove_core::discovery::*;
use linmove_core::model::{DeKind, DistroFamily, FirewallStatus, Role, SystemProfile};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

async fn run_loopback_pairing_valid_pin() -> Result<(PairedChannel, PairedChannel), CryptoError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let pin_gate = Arc::new(Mutex::new(PinGate::new(Duration::from_secs(300))));
    let pin = pin_gate.lock().await.current_pin().to_string();

    let gate_clone = Arc::clone(&pin_gate);
    let receiver_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        pair_as_receiver(stream, gate_clone).await
    });

    let sender_stream = TcpStream::connect(addr).await?;
    let sender_res = pair_as_sender(sender_stream, &pin).await;
    let receiver_res = receiver_task
        .await
        .map_err(|e| CryptoError::Io(std::io::Error::other(e.to_string())))?;

    Ok((sender_res?, receiver_res?))
}

async fn run_loopback_pairing_wrong_pin() -> Result<(), CryptoError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let pin_gate = Arc::new(Mutex::new(PinGate::new(Duration::from_secs(300))));
    let real_pin = pin_gate.lock().await.current_pin().to_string();

    // Flip first digit so wrong_pin is guaranteed 6 digits and != real_pin.
    let wrong_first = if real_pin.starts_with('0') { '1' } else { '0' };
    let wrong_pin = format!("{wrong_first}{}", &real_pin[1..]);

    let gate_clone = Arc::clone(&pin_gate);
    let receiver_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        pair_as_receiver(stream, gate_clone).await
    });

    let sender_stream = TcpStream::connect(addr).await?;
    let sender_res = pair_as_sender(sender_stream, &wrong_pin).await;
    let receiver_res = receiver_task
        .await
        .map_err(|e| CryptoError::Io(std::io::Error::other(e.to_string())))?;

    assert!(sender_res.is_err(), "sender must fail on wrong PIN");
    assert!(receiver_res.is_err(), "receiver must fail on wrong PIN");
    assert_eq!(pin_gate.lock().await.remaining_attempts(), 4);
    assert_eq!(pin_gate.lock().await.current_pin(), real_pin);

    receiver_res.map(|_| ())
}

#[test]
fn review_focus_pin_gate_rotates_after_five_failures() {
    let mut gate = PinGate::new(Duration::from_secs(300));
    let initial = gate.current_pin().to_string();
    assert_eq!(initial.len(), 6);
    assert!(initial.chars().all(|c| c.is_ascii_digit()));
    for i in 0..4u8 {
        assert_eq!(
            gate.record_failure(),
            PinGateOutcome::RetryAllowed { remaining: 4 - i }
        );
    }
    assert_eq!(gate.record_failure(), PinGateOutcome::Rotated);
    assert_ne!(gate.current_pin(), initial);
    assert_eq!(gate.remaining_attempts(), 5);
}

#[tokio::test]
async fn review_focus_spake2_tls_succeeds_and_rejects_cert_binding_mismatch() {
    // 1. Loopback TLS 1.3 + SPAKE2 with matching PIN succeeds and returns identical session key
    // 2. Wrong PIN fails handshake and decrements PinGate attempts
    // 3. Valid PIN with tampered peer cert fingerprint in channel-binding MAC fails verification
    let (mut a, mut b) = run_loopback_pairing_valid_pin().await.unwrap();
    assert_eq!(a.session_id_seed(), b.session_id_seed());
    assert_ne!(a.local_cert_fingerprint(), a.peer_cert_fingerprint());
    assert_eq!(a.local_cert_fingerprint(), b.peer_cert_fingerprint());
    assert_eq!(a.peer_cert_fingerprint(), b.local_cert_fingerprint());
    assert_eq!(
        a.stream().get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        b.stream().get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );

    // Confirm encrypted stream works bi-directionally for Task 4 TransferEngine framing
    a.stream().write_all(b"linmove-tls13-ok").await.unwrap();
    a.stream().flush().await.unwrap();
    let mut buf = [0u8; 16];
    b.stream().read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"linmove-tls13-ok");

    // Also verify into_split() exposes usable ReadHalf/WriteHalf for Task 4
    let (mut a_rd, mut a_wr) = a.into_split();
    let (b_rd, mut b_wr) = b.into_split();
    b_wr.write_all(b"split-ok").await.unwrap();
    b_wr.flush().await.unwrap();
    let mut split_buf = [0u8; 8];
    a_rd.read_exact(&mut split_buf).await.unwrap();
    assert_eq!(&split_buf, b"split-ok");
    a_wr.shutdown().await.unwrap();
    drop(b_rd);

    assert!(run_loopback_pairing_wrong_pin().await.is_err());
    assert!(verify_channel_binding(&[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32]).is_err());

    // Positive & tampered fingerprint verification on computed channel-binding MAC
    let shared_key = [42u8; 32];
    let sender_fp = [11u8; 32];
    let receiver_fp = [22u8; 32];
    let mac = compute_channel_binding_mac(&shared_key, &sender_fp, &receiver_fp);
    assert!(verify_channel_binding(&shared_key, &sender_fp, &receiver_fp, &mac).is_ok());

    let mut tampered_receiver_fp = receiver_fp;
    tampered_receiver_fp[0] ^= 0xff;
    assert!(verify_channel_binding(&shared_key, &sender_fp, &tampered_receiver_fp, &mac).is_err());
}

#[tokio::test]
async fn five_wrong_pin_attempts_over_loopback_rotate_pin() {
    let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
    let addr = listener.local_addr().unwrap();
    let pin_gate = Arc::new(Mutex::new(PinGate::new(Duration::from_secs(300))));
    let initial_pin = pin_gate.lock().await.current_pin().to_string();
    let wrong_first = if initial_pin.starts_with('0') {
        '1'
    } else {
        '0'
    };
    let wrong_pin = format!("{wrong_first}{}", &initial_pin[1..]);

    for attempt in 1..=5u8 {
        let gate_clone = Arc::clone(&pin_gate);
        let listener_clone = Arc::clone(&listener);
        let receiver_task = tokio::spawn(async move {
            let (stream, _) = listener_clone.accept().await.unwrap();
            pair_as_receiver(stream, gate_clone).await
        });

        let sender_stream = TcpStream::connect(addr).await.unwrap();
        let sender_res = pair_as_sender(sender_stream, &wrong_pin).await;
        let receiver_res = receiver_task.await.unwrap();

        assert!(sender_res.is_err());
        assert!(receiver_res.is_err());
        if attempt < 5 {
            assert_eq!(pin_gate.lock().await.remaining_attempts(), 5 - attempt);
            assert_eq!(pin_gate.lock().await.current_pin(), initial_pin);
        } else {
            assert_eq!(pin_gate.lock().await.remaining_attempts(), 5);
            assert_ne!(pin_gate.lock().await.current_pin(), initial_pin);
        }
    }
}

#[tokio::test]
async fn tls_terminating_mitm_proxy_is_rejected_even_with_valid_pin() {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
    };
    use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
    use rustls::{
        ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme,
    };
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    #[derive(Debug)]
    struct AcceptAnyMitm;
    impl ServerCertVerifier for AcceptAnyMitm {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            unreachable!()
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            #[allow(deprecated)]
            let p = rustls::crypto::ring::default_provider();
            rustls::crypto::verify_tls13_signature(m, c, d, &p.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            #[allow(deprecated)]
            let p = rustls::crypto::ring::default_provider();
            p.signature_verification_algorithms.supported_schemes()
        }
    }
    impl ClientCertVerifier for AcceptAnyMitm {
        fn root_hint_subjects(&self) -> &[DistinguishedName] {
            &[]
        }
        fn verify_client_cert(
            &self,
            _e: &CertificateDer<'_>,
            _i: &[CertificateDer<'_>],
            _n: UnixTime,
        ) -> Result<ClientCertVerified, rustls::Error> {
            Ok(ClientCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            unreachable!()
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            #[allow(deprecated)]
            let p = rustls::crypto::ring::default_provider();
            rustls::crypto::verify_tls13_signature(m, c, d, &p.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            #[allow(deprecated)]
            let p = rustls::crypto::ring::default_provider();
            p.signature_verification_algorithms.supported_schemes()
        }
    }

    let receiver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let receiver_addr = receiver_listener.local_addr().unwrap();
    let mitm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mitm_addr = mitm_listener.local_addr().unwrap();

    let pin_gate = Arc::new(Mutex::new(PinGate::new(Duration::from_secs(300))));
    let valid_pin = pin_gate.lock().await.current_pin().to_string();

    let gate_clone = Arc::clone(&pin_gate);
    let receiver_task = tokio::spawn(async move {
        let (stream, _) = receiver_listener.accept().await.unwrap();
        pair_as_receiver(stream, gate_clone).await
    });

    let mitm_task = tokio::spawn(async move {
        let (sender_tcp, _) = mitm_listener.accept().await.unwrap();
        let receiver_tcp = TcpStream::connect(receiver_addr).await.unwrap();

        let (m_srv_cert, _) = generate_ephemeral_cert().unwrap();
        let (m_cli_cert, _) = generate_ephemeral_cert().unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        let srv_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(Arc::new(AcceptAnyMitm))
            .with_single_cert(
                vec![m_srv_cert.cert.into()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    m_srv_cert.key_pair.serialize_der(),
                )),
            )
            .unwrap();
        let cli_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyMitm))
            .with_client_auth_cert(
                vec![m_cli_cert.cert.into()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    m_cli_cert.key_pair.serialize_der(),
                )),
            )
            .unwrap();

        let mut mitm_from_sender = TlsAcceptor::from(Arc::new(srv_cfg))
            .accept(sender_tcp)
            .await
            .unwrap();
        let mut mitm_to_receiver = TlsConnector::from(Arc::new(cli_cfg))
            .connect(ServerName::try_from("linmove.local").unwrap(), receiver_tcp)
            .await
            .unwrap();

        // Blindly relay all plaintext TLS application bytes between Sender and Receiver
        let _ = tokio::io::copy_bidirectional(&mut mitm_from_sender, &mut mitm_to_receiver).await;
    });

    let sender_tcp = TcpStream::connect(mitm_addr).await.unwrap();
    let sender_res = pair_as_sender(sender_tcp, &valid_pin).await;
    let receiver_res = receiver_task.await.unwrap();
    let _ = mitm_task.await;

    assert!(sender_res.is_err(), "sender must reject MITM channel");
    assert!(receiver_res.is_err(), "receiver must reject MITM channel");
}

#[tokio::test]
async fn tls12_client_hello_is_rejected_by_receiver() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let pin_gate = Arc::new(Mutex::new(PinGate::new(Duration::from_secs(300))));

    let receiver_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        pair_as_receiver(stream, pin_gate).await
    });

    // Minimal valid TLS 1.2 ClientHello without TLS 1.3 supported_versions extension
    let mut client_hello = Vec::with_capacity(52);
    client_hello.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x2f]); // TLS record header (47 bytes)
    client_hello.extend_from_slice(&[0x01, 0x00, 0x00, 0x2b]); // Handshake ClientHello (43 bytes)
    client_hello.extend_from_slice(&[0x03, 0x03]); // Legacy TLS 1.2
    client_hello.extend_from_slice(&[0x11; 32]); // Random
    client_hello.push(0x00); // Session ID len = 0
    client_hello.extend_from_slice(&[0x00, 0x02, 0xc0, 0x2b]); // Cipher suite: ECDHE_ECDSA_AES_128_GCM_SHA256
    client_hello.extend_from_slice(&[0x01, 0x00]); // Compression: null
    client_hello.extend_from_slice(&[0x00, 0x00]); // Extensions len = 0

    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(&client_hello).await.unwrap();
    tcp.flush().await.unwrap();

    let receiver_res = tokio::time::timeout(Duration::from_secs(3), receiver_task)
        .await
        .expect("receiver did not reject TLS 1.2 promptly")
        .unwrap();
    assert!(
        receiver_res.is_err(),
        "TLS 1.2 ClientHello must be rejected"
    );
}

#[tokio::test]
async fn expired_pin_rotates_and_rejects_pairing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let pin_gate = Arc::new(Mutex::new(PinGate::new(Duration::from_millis(15))));
    let initial_pin = pin_gate.lock().await.current_pin().to_string();

    tokio::time::sleep(Duration::from_millis(35)).await;

    let gate_clone = Arc::clone(&pin_gate);
    let receiver_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        pair_as_receiver(stream, gate_clone).await
    });

    let sender_stream = TcpStream::connect(addr).await.unwrap();
    let sender_res = pair_as_sender(sender_stream, &initial_pin).await;
    let receiver_res = receiver_task.await.unwrap();

    assert!(sender_res.is_err());
    assert!(receiver_res.is_err());
    assert_ne!(pin_gate.lock().await.current_pin(), initial_pin);
}

#[test]
fn ephemeral_certs_are_unique_p256_certs() {
    let (cert_a, fp_a) = generate_ephemeral_cert().unwrap();
    let (cert_b, fp_b) = generate_ephemeral_cert().unwrap();
    assert_ne!(fp_a, [0u8; 32]);
    assert_ne!(fp_a, fp_b);
    assert_ne!(cert_a.cert.der().as_ref(), cert_b.cert.der().as_ref());
}

#[test]
fn pin_gate_debug_redacts_plaintext_pin() {
    let gate = PinGate::new(Duration::from_secs(300));
    let debug_out = format!("{gate:?}");
    assert!(
        !debug_out.contains(gate.current_pin()),
        "Debug output must not expose plaintext PIN: {debug_out}"
    );
    assert!(
        debug_out.contains("[REDACTED]"),
        "Debug output must show [REDACTED]: {debug_out}"
    );
}

async fn connect_raw_tls13_client(addr: SocketAddr) -> tokio_rustls::client::TlsStream<TcpStream> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
    };
    use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
    use tokio_rustls::TlsConnector;

    #[derive(Debug)]
    struct AcceptAnyServer;
    impl ServerCertVerifier for AcceptAnyServer {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            unreachable!()
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            #[allow(deprecated)]
            let p = rustls::crypto::ring::default_provider();
            rustls::crypto::verify_tls13_signature(m, c, d, &p.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            #[allow(deprecated)]
            let p = rustls::crypto::ring::default_provider();
            p.signature_verification_algorithms.supported_schemes()
        }
    }

    let (cli_cert, _) = generate_ephemeral_cert().unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cli_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServer))
        .with_client_auth_cert(
            vec![cli_cert.cert.into()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cli_cert.key_pair.serialize_der())),
        )
        .unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    TlsConnector::from(Arc::new(cli_cfg))
        .connect(ServerName::try_from("linmove.local").unwrap(), tcp)
        .await
        .unwrap()
}

fn encode_spake_a_frame(payload: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(3 + payload.len());
    msg.push(0x01);
    msg.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    msg.extend_from_slice(payload);
    msg
}

#[tokio::test]
async fn stalling_client_does_not_block_pin_gate_or_valid_sender() {
    use spake2::{Ed25519Group, Identity, Password, Spake2};

    let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
    let addr = listener.local_addr().unwrap();
    let pin_gate = Arc::new(Mutex::new(PinGate::new(Duration::from_secs(300))));
    let valid_pin = pin_gate.lock().await.current_pin().to_string();

    // 1. Spawn receiver for stalling attacker
    let gate_stall = Arc::clone(&pin_gate);
    let listener_stall = Arc::clone(&listener);
    let stall_receiver = tokio::spawn(async move {
        let (stream, _) = listener_stall.accept().await.unwrap();
        pair_as_receiver(stream, gate_stall).await
    });

    // Stalling client connects over mTLS 1.3, sends MSG_SPAKE_A, reads MSG_SPAKE_B, then hangs
    let mut tls_stall = connect_raw_tls13_client(addr).await;
    let (_, outbound_a) = Spake2::<Ed25519Group>::start_a(
        &Password::new(b"000000"),
        &Identity::new(b"a"),
        &Identity::new(b"b"),
    );
    tls_stall
        .write_all(&encode_spake_a_frame(&outbound_a))
        .await
        .unwrap();
    tls_stall.flush().await.unwrap();

    // Read MSG_SPAKE_B so we know receiver is now actively blocked waiting for MSG_CONFIRM_A
    let tag_b = tls_stall.read_u8().await.unwrap();
    assert_eq!(tag_b, 0x02);
    let len_b = tls_stall.read_u16().await.unwrap() as usize;
    let mut buf_b = vec![0u8; len_b];
    tls_stall.read_exact(&mut buf_b).await.unwrap();

    // Verify PinGate mutex is NOT held across network I/O and in_flight == 1
    {
        let guard = pin_gate
            .try_lock()
            .expect("PinGate mutex must not be held during network I/O");
        assert_eq!(guard.in_flight_attempts(), 1);
    }

    // 2. Concurrent legitimate sender with valid PIN succeeds promptly despite stalling client
    let gate_valid = Arc::clone(&pin_gate);
    let listener_valid = Arc::clone(&listener);
    let valid_receiver = tokio::spawn(async move {
        let (stream, _) = listener_valid.accept().await.unwrap();
        pair_as_receiver(stream, gate_valid).await
    });
    let valid_tcp = TcpStream::connect(addr).await.unwrap();
    let (sender_res, receiver_res) = tokio::time::timeout(Duration::from_secs(2), async {
        let s = pair_as_sender(valid_tcp, &valid_pin).await;
        let r = valid_receiver.await.unwrap();
        (s, r)
    })
    .await
    .expect("legitimate sender must not be blocked by stalling client");
    assert_eq!(
        sender_res.unwrap().session_id_seed(),
        receiver_res.unwrap().session_id_seed()
    );

    // 3. Dropping the stalling client releases in_flight and counts a failed attempt
    drop(tls_stall);
    let stall_res = tokio::time::timeout(Duration::from_secs(2), stall_receiver)
        .await
        .unwrap()
        .unwrap();
    assert!(stall_res.is_err());
    let guard = pin_gate.lock().await;
    assert_eq!(guard.in_flight_attempts(), 0);
    assert_eq!(guard.remaining_attempts(), 4);
}

#[tokio::test]
async fn concurrent_in_flight_cap_enforces_max_five_attempts() {
    use spake2::{Ed25519Group, Identity, Password, Spake2};

    let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
    let addr = listener.local_addr().unwrap();
    let pin_gate = Arc::new(Mutex::new(PinGate::new(Duration::from_secs(300))));
    let valid_pin = pin_gate.lock().await.current_pin().to_string();

    let mut receivers = Vec::new();
    let mut stalled_clients = Vec::new();

    for _ in 0..5 {
        let gate_clone = Arc::clone(&pin_gate);
        let listener_clone = Arc::clone(&listener);
        receivers.push(tokio::spawn(async move {
            let (stream, _) = listener_clone.accept().await.unwrap();
            pair_as_receiver(stream, gate_clone).await
        }));

        let mut tls = connect_raw_tls13_client(addr).await;
        let (_, outbound_a) = Spake2::<Ed25519Group>::start_a(
            &Password::new(b"000000"),
            &Identity::new(b"a"),
            &Identity::new(b"b"),
        );
        tls.write_all(&encode_spake_a_frame(&outbound_a))
            .await
            .unwrap();
        tls.flush().await.unwrap();
        assert_eq!(tls.read_u8().await.unwrap(), 0x02);
        let len_b = tls.read_u16().await.unwrap() as usize;
        let mut buf_b = vec![0u8; len_b];
        tls.read_exact(&mut buf_b).await.unwrap();
        stalled_clients.push(tls);
    }

    assert_eq!(pin_gate.lock().await.in_flight_attempts(), 5);

    // 6th concurrent attempt is rejected immediately as RateLimited even with valid PIN
    let gate_6 = Arc::clone(&pin_gate);
    let listener_6 = Arc::clone(&listener);
    let recv_6 = tokio::spawn(async move {
        let (stream, _) = listener_6.accept().await.unwrap();
        pair_as_receiver(stream, gate_6).await
    });
    let tcp_6 = TcpStream::connect(addr).await.unwrap();
    let send_6_res = pair_as_sender(tcp_6, &valid_pin).await;
    let recv_6_res = recv_6.await.unwrap();
    assert!(matches!(send_6_res, Err(CryptoError::RateLimited)));
    assert!(matches!(recv_6_res, Err(CryptoError::RateLimited)));

    // Dropping the 5 stalled attempts settles 5 failures and rotates the PIN
    drop(stalled_clients);
    for recv in receivers {
        assert!(recv.await.unwrap().is_err());
    }
    let guard = pin_gate.lock().await;
    assert_eq!(guard.in_flight_attempts(), 0);
    assert_eq!(guard.remaining_attempts(), 5);
    assert_ne!(guard.current_pin(), valid_pin);
}

#[tokio::test]
async fn aborted_receiver_handshake_releases_in_flight_slot_and_counts_failure() {
    use spake2::{Ed25519Group, Identity, Password, Spake2};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let pin_gate = Arc::new(Mutex::new(PinGate::new(Duration::from_secs(300))));

    let gate_clone = Arc::clone(&pin_gate);
    let receiver_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        pair_as_receiver(stream, gate_clone).await
    });

    let mut tls = connect_raw_tls13_client(addr).await;
    let (_, outbound_a) = Spake2::<Ed25519Group>::start_a(
        &Password::new(b"000000"),
        &Identity::new(b"a"),
        &Identity::new(b"b"),
    );
    tls.write_all(&encode_spake_a_frame(&outbound_a))
        .await
        .unwrap();
    tls.flush().await.unwrap();

    let tag_b = tls.read_u8().await.unwrap();
    assert_eq!(tag_b, 0x02);

    // Abort receiver task mid-handshake and confirm RAII AttemptGuard releases slot + records failure
    receiver_task.abort();
    let _ = receiver_task.await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    let guard = pin_gate.lock().await;
    assert_eq!(guard.in_flight_attempts(), 0);
    assert_eq!(guard.remaining_attempts(), 4);
}

#[tokio::test]
async fn malformed_spake_a_is_rejected_before_sending_spake_b() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let pin_gate = Arc::new(Mutex::new(PinGate::new(Duration::from_secs(300))));

    let gate_clone = Arc::clone(&pin_gate);
    let receiver_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        pair_as_receiver(stream, gate_clone).await
    });

    let mut tls = connect_raw_tls13_client(addr).await;

    // Send malformed 4-byte MSG_SPAKE_A
    tls.write_all(&encode_spake_a_frame(&[0xde, 0xad, 0xbe, 0xef]))
        .await
        .unwrap();
    tls.flush().await.unwrap();

    // Receiver must reject immediately with MSG_ERR (0xFF), never MSG_SPAKE_B (0x02)
    let reply_tag = tls.read_u8().await.unwrap();
    assert_eq!(reply_tag, 0xFF);
    assert!(receiver_task.await.unwrap().is_err());
    assert_eq!(pin_gate.lock().await.remaining_attempts(), 4);
}

#[test]
fn ufw_missing_from_path_with_enabled_conf_returns_unknown_not_open() {
    let tmp = tempfile::tempdir().unwrap();
    let missing_conf = tmp.path().join("missing-ufw.conf");
    assert_eq!(
        detect_ufw_status_from(&["/nonexistent/bin/ufw"], &missing_conf),
        FirewallStatus::Open
    );

    let enabled_conf = tmp.path().join("ufw-enabled.conf");
    std::fs::write(
        &enabled_conf,
        "# /etc/ufw/ufw.conf\nENABLED=yes\nLOGLEVEL=low\n",
    )
    .unwrap();
    assert_eq!(
        detect_ufw_status_from(&["/nonexistent/bin/ufw"], &enabled_conf),
        FirewallStatus::Unknown
    );

    let disabled_conf = tmp.path().join("ufw-disabled.conf");
    std::fs::write(&disabled_conf, "ENABLED=no\n").unwrap();
    assert_eq!(
        detect_ufw_status_from(&["/nonexistent/bin/ufw"], &disabled_conf),
        FirewallStatus::Open
    );

    // Non-standard / unknown content in ufw.conf when binary is inaccessible must stay Unknown
    let weird_conf = tmp.path().join("ufw-weird.conf");
    std::fs::write(&weird_conf, "# empty\n").unwrap();
    assert_eq!(
        detect_ufw_status_from(&["/nonexistent/bin/ufw"], &weird_conf),
        FirewallStatus::Unknown
    );
}

#[test]
fn firewall_parsers_detect_blocked_41791_tcp_and_41790_udp() {
    let blocked = parse_firewalld_ports(true, "22/tcp 5353/udp");
    assert_eq!(
        blocked,
        FirewallStatus::Blocked {
            backend: "firewalld".into(),
            missing_ports: vec!["41791/tcp".into(), "41790/udp".into()],
            fix_command: "sudo firewall-cmd --add-port=41791/tcp --add-port=41790/udp".into(),
        }
    );
    let open = parse_firewalld_ports(true, "41791/tcp 41790/udp");
    assert_eq!(open, FirewallStatus::Open);
    assert_eq!(parse_firewalld_ports(false, ""), FirewallStatus::Open);

    let ufw_blocked = parse_ufw_status("Status: active\n22/tcp ALLOW Anywhere\n");
    assert_eq!(
        ufw_blocked,
        FirewallStatus::Blocked {
            backend: "ufw".into(),
            missing_ports: vec!["41791/tcp".into(), "41790/udp".into()],
            fix_command: "sudo ufw allow 41791/tcp && sudo ufw allow 41790/udp".into(),
        }
    );
    let ufw_open = parse_ufw_status(
        "Status: active\n\nTo                         Action      From\n--                         ------      ----\n41791/tcp                  ALLOW       Anywhere\n41790/udp                  ALLOW IN    Anywhere\n",
    );
    assert_eq!(ufw_open, FirewallStatus::Open);
    let ufw_denied =
        parse_ufw_status("Status: active\n41791/tcp DENY Anywhere\n41790/udp ALLOW Anywhere\n");
    assert!(matches!(ufw_denied, FirewallStatus::Blocked { .. }));
    let ufw_outbound = parse_ufw_status(
        "Status: active\n41791/tcp ALLOW OUT Anywhere\n41790/udp ALLOW Anywhere\n",
    );
    assert!(matches!(ufw_outbound, FirewallStatus::Blocked { .. }));
    let ufw_inactive = parse_ufw_status("Status: inactive\n");
    assert_eq!(ufw_inactive, FirewallStatus::Open);

    // detect_firewall_status must return a valid FirewallStatus without panicking
    let _status = detect_firewall_status();
}

#[tokio::test]
async fn manual_peer_and_udp_loopback_discovery_work() {
    assert_eq!(
        LanDiscovery::manual_peer("192.168.1.42").unwrap(),
        SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
            TRANSFER_TCP_PORT
        )
    );
    assert_eq!(
        LanDiscovery::manual_peer("192.168.1.42:45000").unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), 45000)
    );
    assert_eq!(
        LanDiscovery::manual_peer("::1").unwrap(),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), TRANSFER_TCP_PORT)
    );
    assert_eq!(
        LanDiscovery::manual_peer("[::1]:42001").unwrap(),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 42001)
    );
    assert!(LanDiscovery::manual_peer("not-a-valid-ip").is_err());

    // Bind an ephemeral port to pick a free UDP port for deterministic loopback discovery test
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let test_udp_port = probe.local_addr().unwrap().port();
    drop(probe);

    let browser_disc = LanDiscovery::with_ports(test_udp_port, TRANSFER_TCP_PORT);
    let mut browse = browser_disc.browse().await.unwrap();

    let adv_disc = LanDiscovery::with_ports(test_udp_port, TRANSFER_TCP_PORT);
    let mut profile = SystemProfile::sample_for_test(DistroFamily::FedoraDnf, DeKind::Gnome);
    profile.hostname = format!("linmove-loopback-{}", std::process::id());
    let adv = adv_disc.advertise(&profile, Role::Receiver).await.unwrap();

    let peer = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(p) = browse.rx.recv().await {
                if p.hostname == profile.hostname && p.role == Role::Receiver {
                    break p;
                }
            }
        }
    })
    .await
    .expect("timed out waiting for UDP/mDNS discovered peer");

    assert_eq!(peer.distro, "fedora");
    assert_eq!(peer.de, "gnome");
    assert_eq!(peer.free_gb, 100);
    assert_eq!(peer.addr.port(), TRANSFER_TCP_PORT);

    adv.stop().await;
    browse.stop().await;
}
