//! The pins of a certificate: the verifier that checks them, the configuration that carries them,
//! and real handshakes with a pin that fits and one that does not.
//! Included via `#[path]` in `http_client_tests.rs` (`mod pinning`). ⛔ PATH TRAP: `super::` is
//! `http_client::tests` here, NOT `http_client`.

use super::*;

// -- PinningServerCertVerifier (layer 1) --
//
// The attacker controls the net and can make any certificate, but does not know the private key of
// the real one and cannot change the pins. Two ways are open to them, and both are refused: a
// certificate that passes the CAs but fits no pin, and one that fits a pin but does not pass the
// CAs.
//
// Two others do not exist here: TLS 1.3 has no change of the certificate of the server after the
// handshake (RFC 8446), and data before the handshake (0-RTT) is off, see
// tls_config_pinned_does_not_enable_early_data.

/// A verifier of the chain that always passes or always fails, as `ca_valid` says.
#[derive(Debug)]
struct MockCaVerifier {
    ca_valid: bool,
}

impl ServerCertVerifier for MockCaVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self.ca_valid {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("mock: CA chain invalid".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("mock: TLS 1.2 not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "mock: not needed in unit test".into(),
        ))
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![]
    }
}

/// Calls verify_server_cert with the certificate `cert_der`.
fn call_verify_server_cert(
    verifier: &PinningServerCertVerifier,
    cert_der: &[u8],
) -> Result<ServerCertVerified, rustls::Error> {
    let end_entity = CertificateDer::from(cert_der.to_vec());
    let server_name: ServerName<'_> =
        rustls::pki_types::ServerName::try_from("test.example.com").unwrap();
    verifier.verify_server_cert(&end_entity, &[], &server_name, &[], UnixTime::now())
}

/// SHA-256 of `data` in hex.
fn test_sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    crate::release::hex_encode(&Sha256::digest(data))
}

// -- The pins --

/// The chain is valid, but the pin differs in its last character: refused, with an error of a TYPE
/// of its own that carries the real hash.
#[test]
fn pinning_rejects_near_miss_fingerprint() {
    let cert_der = b"test-cert-for-near-miss-pinning-verification";
    let real_hash = test_sha256_hex(cert_der);

    // Only the last character is another one.
    let mut near_miss = real_hash.clone();
    let last_char = near_miss.pop().unwrap();
    near_miss.push(if last_char == '0' { '1' } else { '0' });
    assert_eq!(near_miss.len(), 64, "near-miss must be valid 64-char hex");
    assert_ne!(near_miss, real_hash, "near-miss must differ from real hash");

    let verifier = PinningServerCertVerifier {
        inner: Arc::new(MockCaVerifier { ca_valid: true }),
        fingerprints: vec![near_miss],
    };

    let result = call_verify_server_cert(&verifier, cert_der);
    assert!(result.is_err(), "near-miss fingerprint MUST be rejected");

    // For the text see `pinning_mismatch_error_is_typed`.
    let err = result.unwrap_err();
    let typed = match &err {
        rustls::Error::InvalidCertificate(rustls::CertificateError::Other(o)) => {
            o.0.downcast_ref::<CertPinMismatch>().cloned()
        }
        other => panic!("error must be a typed pin mismatch, got: {other}"),
    };
    assert_eq!(
        typed,
        Some(CertPinMismatch {
            leaf_sha256: real_hash,
            configured: 1
        }),
        "error must carry the actual leaf hash for forensics"
    );
}

/// The right pin is accepted, and the same one with another last character is not.
#[test]
fn pinning_accepts_matching_fingerprint() {
    let cert_der = b"test-cert-for-matching-pinning-verification";
    let real_hash = test_sha256_hex(cert_der);

    let verifier = PinningServerCertVerifier {
        inner: Arc::new(MockCaVerifier { ca_valid: true }),
        fingerprints: vec![real_hash.clone()],
    };

    let result = call_verify_server_cert(&verifier, cert_der);
    assert!(result.is_ok(), "matching fingerprint MUST be accepted");

    // The counterpart.
    let mut flipped = real_hash;
    let last = flipped.pop().unwrap();
    flipped.push(if last == '0' { '1' } else { '0' });
    let verifier_flipped = PinningServerCertVerifier {
        inner: Arc::new(MockCaVerifier { ca_valid: true }),
        fingerprints: vec![flipped],
    };
    assert!(
        call_verify_server_cert(&verifier_flipped, cert_der).is_err(),
        "flipped fingerprint MUST be rejected (control)"
    );
}

/// If the chain does not pass the CAs, the certificate is refused although its pin fits: the pins
/// come on top and replace nothing.
#[test]
fn pinning_propagates_ca_chain_error() {
    let cert_der = b"test-cert-for-ca-error-propagation";
    let real_hash = test_sha256_hex(cert_der);

    let verifier = PinningServerCertVerifier {
        inner: Arc::new(MockCaVerifier { ca_valid: false }),
        fingerprints: vec![real_hash], // The pin fits.
    };

    let result = call_verify_server_cert(&verifier, cert_der);
    assert!(
        result.is_err(),
        "CA-invalid MUST be denied even with correct fingerprint"
    );

    assert_eq!(
        result.unwrap_err(),
        rustls::Error::General("mock: CA chain invalid".into()),
        "error must originate from CA verifier"
    );
}

/// A pin in upper case fits too, and another one in upper case does not.
#[test]
fn pinning_fingerprint_case_insensitive() {
    let cert_der = b"test-cert-for-case-insensitive-pinning";
    let real_hash = test_sha256_hex(cert_der);

    // `release.rs::hex_encode` writes lower case.
    let upper_hash = real_hash.to_ascii_uppercase();
    assert_ne!(
        upper_hash, real_hash,
        "uppercase must differ from lowercase for test validity"
    );

    let verifier = PinningServerCertVerifier {
        inner: Arc::new(MockCaVerifier { ca_valid: true }),
        fingerprints: vec![upper_hash.clone()],
    };

    let result = call_verify_server_cert(&verifier, cert_der);
    assert!(
        result.is_ok(),
        "case-insensitive fingerprint comparison MUST accept uppercase"
    );

    // The counterpart.
    let wrong_upper = "A".repeat(64);
    assert_ne!(wrong_upper, upper_hash, "test validity");
    let verifier_wrong = PinningServerCertVerifier {
        inner: Arc::new(MockCaVerifier { ca_valid: true }),
        fingerprints: vec![wrong_upper],
    };
    assert!(
        call_verify_server_cert(&verifier_wrong, cert_der).is_err(),
        "wrong uppercase fingerprint MUST be rejected (control)"
    );
}

/// One of several pins is enough, also the last one, as when a certificate is being replaced.
/// Without it the certificate is refused.
#[test]
fn pinning_any_of_multiple_fingerprints_suffices() {
    let cert_der = b"test-cert-for-multi-fingerprint-pinning";
    let real_hash = test_sha256_hex(cert_der);

    // Two others, and the right one as the third.
    let fake1 = "a".repeat(64);
    let fake2 = "b".repeat(64);
    assert_ne!(fake1, real_hash);
    assert_ne!(fake2, real_hash);

    let verifier = PinningServerCertVerifier {
        inner: Arc::new(MockCaVerifier { ca_valid: true }),
        fingerprints: vec![fake1.clone(), fake2.clone(), real_hash],
    };

    let result = call_verify_server_cert(&verifier, cert_der);
    assert!(
        result.is_ok(),
        "third fingerprint matches — any-match MUST suffice"
    );

    // The counterpart: only the two others.
    let verifier_no_match = PinningServerCertVerifier {
        inner: Arc::new(MockCaVerifier { ca_valid: true }),
        fingerprints: vec![fake1, fake2],
    };
    assert!(
        call_verify_server_cert(&verifier_no_match, cert_der).is_err(),
        "without matching fingerprint, must DENY (control)"
    );
}

/// The verifier hashes exactly the bytes of the leaf certificate; the hash without its first byte
/// does not fit.
#[test]
fn pinning_verifier_hashes_exact_end_entity_bytes() {
    // What the bytes mean does not matter here.
    let cert_der: &[u8] = &[
        0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00,
    ];
    let expected_hash = test_sha256_hex(cert_der);

    let verifier = PinningServerCertVerifier {
        inner: Arc::new(MockCaVerifier { ca_valid: true }),
        fingerprints: vec![expected_hash.clone()],
    };

    let result = call_verify_server_cert(&verifier, cert_der);
    assert!(
        result.is_ok(),
        "verifier must hash exact end_entity bytes — SHA-256 of {:?} is {}",
        cert_der,
        expected_hash
    );

    // The counterpart: without the first byte.
    let wrong_hash = test_sha256_hex(&cert_der[1..]);
    assert_ne!(
        wrong_hash, expected_hash,
        "truncated input must produce different hash (test validity)"
    );

    let verifier_wrong = PinningServerCertVerifier {
        inner: Arc::new(MockCaVerifier { ca_valid: true }),
        fingerprints: vec![wrong_hash],
    };

    let result_wrong = call_verify_server_cert(&verifier_wrong, cert_der);
    assert!(
        result_wrong.is_err(),
        "truncated-input hash must NOT match full end_entity hash"
    );
}

/// Without pins tls_config_pinned is an error of the caller: such a configuration would refuse
/// every certificate.
#[test]
fn tls_config_pinned_rejects_empty_fingerprints() {
    let result = tls_config_pinned(&[]);
    assert!(
        result.is_err(),
        "tls_config_pinned with empty fingerprints must return Err, got Ok"
    );
    let err = result.unwrap_err();
    // The text gets into records and to the terminal, so it must stay printable ASCII.
    assert_eq!(
        err, "tls_config_pinned called with empty fingerprints - use tls_config()",
        "error message must mention empty fingerprints, got: {err}"
    );
}

/// ⛔ 0-RTT must stay off: it sends data BEFORE verify_server_cert, so before the pins are checked.
#[test]
fn tls_config_pinned_does_not_enable_early_data() {
    let config = tls_config_pinned(&["a".repeat(64)])
        .expect("tls_config_pinned must succeed with valid fingerprint");

    assert!(
        !config.enable_early_data,
        "pinned config MUST NOT enable 0-RTT early data — \
             0-RTT sends application data BEFORE verify_server_cert, \
             bypassing the cert-pinning check entirely"
    );
}

/// Each call builds a configuration of its own, so no two calls share any state. That no session is
/// resumed shows tls_config_pinned_no_session_resumption.
#[test]
fn tls_config_pinned_creates_fresh_config_per_call() {
    let fps = ["a".repeat(64)];
    let config1 = tls_config_pinned(&fps).expect("first call must succeed");
    let config2 = tls_config_pinned(&fps).expect("second call must succeed");

    assert!(
        !std::sync::Arc::ptr_eq(&config1, &config2),
        "each call to tls_config_pinned MUST create a NEW ClientConfig, \
             so that no two calls share any state"
    );
}

// -- Real handshakes --
//
// The server is that of `make_tls_test_server`. The client trusts its CA, so without the pins every
// handshake here would succeed.

/// A server for one connection in a thread of its own: how many bytes of data have arrived, or
/// `None` if the handshake failed or nothing came.
fn spawn_reading_server(
    listener: std::net::TcpListener,
    server_config: Arc<rustls::ServerConfig>,
) -> std::thread::JoinHandle<Option<usize>> {
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        match accept_tls(&listener, &server_config).read(&mut buf) {
            Ok(n) if n > 0 => Some(n),
            _ => None,
        }
    })
}

/// A client that trusts the CA of these cells and has the pins `fingerprints`, built by hand.
fn make_pinning_client_config(fingerprints: Vec<String>) -> Arc<ClientConfig> {
    let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(
        test_ca_roots(),
        client_provider(),
    )
    .build()
    .expect("build webpki verifier");

    let pinning = PinningServerCertVerifier {
        inner: webpki,
        fingerprints,
    };

    let config = client_builder(client_provider())
        .expect("fixture: the builder")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(pinning))
        .with_no_client_auth();
    Arc::new(config)
}

/// As [`post_tls`], with a key in a header and a body that must not get out.
fn post_secret(
    config: &Arc<ClientConfig>,
    addr: SocketAddr,
) -> Result<(HttpResponse, TlsConnectionInfo), HttpError> {
    let (name, path) = (server_name("pinning-test.local"), api_path("/v1/secret"));
    let (port, body) = (addr.port(), b"sensitive prompt data");
    let key = [crate::config::header_for_test(
        "Authorization",
        "Bearer sk-SECRET-KEY",
    )];
    let end = ample_deadline();
    post(
        config, addr, &name, port, &path, &key, body, FIVE_S, FIVE_S, end, 65_536,
    )
}

/// With a pin that does not fit, the handshake ends before the server gets a byte of the request.
#[test]
fn tls_pinning_mismatch_aborts_handshake_no_data_leak() {
    let (listener, server_config) = make_tls_test_server();
    let addr = listener.local_addr().unwrap();

    let server_handle = spawn_reading_server(listener, server_config);

    // The pin does not fit.
    let wrong_fp = "a".repeat(64);
    let config = make_pinning_client_config(vec![wrong_fp]);

    let result = post_secret(&config, addr);

    assert!(
        result.is_err(),
        "wrong fingerprint MUST abort the connection"
    );
    // The reason is the pin, and neither the CA nor a timeout.
    assert!(
        matches!(&result, Err(HttpError::CertPinMismatch(_))),
        "fixture: the abort MUST be the pin mismatch, got: {:?}",
        result.as_ref().err().map(|e| e.to_string())
    );

    // Without the pins the request with its key would have arrived here.
    let server_received = server_handle.join().expect("server thread");
    assert_eq!(
        server_received,
        None,
        "server MUST NOT receive any application data — \
             if Some(n), {} bytes of secret data leaked to the server",
        server_received.unwrap_or(0)
    );
}

/// The error of the same handshake has a TYPE of its own. The reason_code depends on the type: an
/// ordinary error of writing would look like a problem of the net and not like one of the
/// certificate. The record itself (`CERT_PIN_MISMATCH`) checks
/// `egress_tests.rs::deny_transport_books_pin_mismatch_by_type_and_transport_otherwise`.
#[test]
fn tls_pinning_mismatch_is_typed_cert_pin_mismatch() {
    let (listener, server_config) = make_tls_test_server();
    let addr = listener.local_addr().unwrap();
    let server_handle = spawn_reading_server(listener, server_config);

    let wrong_fp = "a".repeat(64);
    let config = make_pinning_client_config(vec![wrong_fp]);
    let result = post_secret(&config, addr);
    server_handle.join().expect("server thread");

    let err = match result {
        Err(e) => e,
        Ok(_) => panic!("wrong fingerprint MUST abort the connection"),
    };
    match err {
        HttpError::CertPinMismatch(m) => {
            assert_eq!(
                m.leaf_sha256, TEST_CERT_SHA256,
                "the type carries the REAL hash of the leaf (for the forensics)"
            );
            assert_eq!(m.configured, 1, "the type carries the number of pins");
        }
        other => panic!(
            "the audit reason_code needs this type: HttpError::CertPinMismatch, got: {other}"
        ),
    }
}

/// The verifier gives the error as `InvalidCertificate(Other)`, with a `CertPinMismatch` inside
/// that has the real hash and the number of pins; `HttpError` makes the text of it that the egress
/// books.
#[test]
fn pinning_mismatch_error_is_typed() {
    let cert_der = b"test-cert-for-typed-pin-mismatch";
    let real_hash = test_sha256_hex(cert_der);
    let verifier = PinningServerCertVerifier {
        inner: Arc::new(MockCaVerifier { ca_valid: true }),
        fingerprints: vec!["a".repeat(64), "b".repeat(64)],
    };
    let err = call_verify_server_cert(&verifier, cert_der).expect_err("mismatch MUST err");
    let typed = match &err {
        rustls::Error::InvalidCertificate(rustls::CertificateError::Other(o)) => {
            o.0.downcast_ref::<CertPinMismatch>().cloned()
        }
        other => panic!("MUST be InvalidCertificate(Other), got: {other}"),
    };
    assert_eq!(
        typed,
        Some(CertPinMismatch {
            leaf_sha256: real_hash.clone(),
            configured: 2
        }),
        "the downcast MUST give the type with the real hash of the leaf and the number of pins"
    );
    let http = HttpError::CertPinMismatch(typed.expect("typed above"));
    assert_eq!(
        http.to_string(),
        format!("cert pin mismatch: leaf SHA-256 {real_hash} not in 2 configured fingerprint(s)")
    );
}

/// `map_write_error` knows a pin that does not fit ONLY by its type. Another error of rustls with
/// the same `ErrorKind::InvalidData` is `Tls` or `CertInvalid`, even with the text "cert pin
/// mismatch", and an error that is not from rustls is `Write`.
#[test]
fn map_write_error_classifies_pin_mismatch_by_type() {
    let m = CertPinMismatch {
        leaf_sha256: "c".repeat(64),
        configured: 1,
    };
    let tls = rustls::Error::InvalidCertificate(rustls::CertificateError::Other(
        rustls::OtherError(Arc::new(m.clone())),
    ));
    match map_write_error(io::Error::new(io::ErrorKind::InvalidData, tls)) {
        HttpError::CertPinMismatch(got) => assert_eq!(got, m),
        other => panic!("typed pin mismatch MUST map to CertPinMismatch, got: {other}"),
    }
    // Another error of rustls with that text.
    match map_write_error(io::Error::new(
        io::ErrorKind::InvalidData,
        rustls::Error::General("cert pin mismatch".into()),
    )) {
        HttpError::Tls(rustls::Error::General(_)) => {}
        other => panic!("General must be the TLS class, not a pin mismatch, got: {other}"),
    }
    // No error of rustls.
    match map_write_error(io::Error::new(io::ErrorKind::InvalidData, "plain")) {
        HttpError::Write(_) => {}
        other => panic!("non-rustls InvalidData must stay Write, got: {other}"),
    }
    // An error of the certificate that is not `Other`.
    match map_write_error(io::Error::new(
        io::ErrorKind::InvalidData,
        rustls::Error::InvalidCertificate(rustls::CertificateError::Expired),
    )) {
        HttpError::CertInvalid(rustls::CertificateError::Expired) => {}
        other => panic!("InvalidCertificate(Expired) must be CertInvalid, got: {other}"),
    }
    // `Other` with ANOTHER type inside, even with that text.
    match map_write_error(io::Error::new(
        io::ErrorKind::InvalidData,
        rustls::Error::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
            Arc::new(io::Error::other("cert pin mismatch")),
        ))),
    )) {
        HttpError::CertInvalid(rustls::CertificateError::Other(_)) => {}
        other => panic!("Other with a foreign payload must be CertInvalid, got: {other}"),
    }
    // An error of the operating system, with nothing inside.
    match map_write_error(io::Error::from_raw_os_error(104)) {
        HttpError::Write(e) => assert_eq!(e.raw_os_error(), Some(104)),
        other => panic!("raw OS error must stay Write, got: {other}"),
    }
}

/// An unknown CA, as with a man in the middle and no pin, is an error of the certificate and never
/// one of reading or writing.
///
/// Fixture trap: the client has the root CAs of the program, which do not know the CA of the
/// server, and a pin that FITS, so the error cannot come from the pin.
#[test]
fn tls_unknown_ca_is_typed_cert_invalid_not_transport() {
    let (listener, server_config) = make_tls_test_server();
    let addr = listener.local_addr().unwrap();
    let server_handle = spawn_reading_server(listener, server_config);

    let config = tls_config_pinned(&[TEST_CERT_SHA256.to_string()])
        .expect("pinned config with the production root store");
    let result = post_secret(&config, addr);
    server_handle.join().expect("server thread");

    let err = match result {
        Err(e) => e,
        Ok(_) => panic!("unknown CA MUST abort the connection"),
    };
    assert!(
        !matches!(err, HttpError::CertPinMismatch(_)),
        "fixture: the pin is right, so the abort MUST come from the CA path; got: {err}"
    );
    assert!(
        !matches!(err, HttpError::Write(_) | HttpError::Read(_)),
        "THE CORE: an error of the certificate is a class of its own, no transport; got: {err}"
    );
    match err {
        HttpError::CertInvalid(rustls::CertificateError::UnknownIssuer) => {}
        other => panic!("MUST be CertInvalid(UnknownIssuer), got: {other}"),
    }
}

/// The same in reading: after the first write the handshake is not always decided, and then the
/// verifier only runs in the first read (see `map_io_error`). Without these classes E10 would book
/// such an error as `TRANSPORT_ERROR`.
///
/// The type decides here too: another error of rustls is `Tls` or `CertInvalid`, and one that is
/// not from rustls is `Read`.
#[test]
fn map_read_error_classifies_pin_mismatch_by_type() {
    let m = CertPinMismatch {
        leaf_sha256: "d".repeat(64),
        configured: 3,
    };
    let tls = rustls::Error::InvalidCertificate(rustls::CertificateError::Other(
        rustls::OtherError(Arc::new(m.clone())),
    ));
    match map_read_error(io::Error::new(io::ErrorKind::InvalidData, tls)) {
        HttpError::CertPinMismatch(got) => assert_eq!(got, m),
        other => panic!("typed pin mismatch in READ must map to CertPinMismatch, got: {other}"),
    }
    match map_read_error(io::Error::new(
        io::ErrorKind::InvalidData,
        rustls::Error::General("cert pin mismatch".into()),
    )) {
        HttpError::Tls(rustls::Error::General(_)) => {}
        other => panic!("General must be the TLS class in READ, got: {other}"),
    }
    // An unknown CA.
    match map_read_error(io::Error::new(
        io::ErrorKind::InvalidData,
        rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
    )) {
        HttpError::CertInvalid(rustls::CertificateError::UnknownIssuer) => {}
        other => panic!("UnknownIssuer must be CertInvalid in READ, got: {other}"),
    }
    match map_read_error(io::Error::new(io::ErrorKind::InvalidData, "plain")) {
        HttpError::Read(_) => {}
        other => panic!("non-rustls InvalidData must stay Read, got: {other}"),
    }
}

/// With a pin that fits, the handshake succeeds and the request arrives.
#[test]
fn tls_pinning_correct_fingerprint_handshake_succeeds() {
    let (listener, server_config) = make_tls_test_server();
    let addr = listener.local_addr().unwrap();

    let server_handle = spawn_reading_server(listener, server_config);

    // post() fails all the same, since the server sends no HTTP response; but the handshake
    // succeeds, and the request is sent.
    let config = make_pinning_client_config(vec![TEST_CERT_SHA256.to_string()]);

    let result = post_tls(&config, addr, FIVE_S, ample_deadline());

    // The counterpart: tls_pinning_mismatch_aborts_handshake_no_data_leak.
    let server_received = server_handle.join().expect("server thread");
    assert!(
        server_received.is_some() && server_received.unwrap() > 0,
        "server MUST receive application data with correct fingerprint, \
             client result: {:?}",
        result
            .as_ref()
            .map(|r| r.0.status)
            .map_err(|e| format!("{e:?}"))
    );
}

// -- I-15: the configuration of the program checks the pins --
//
// The cells above build their client by hand (make_pinning_client_config); these take
// tls_config_pinned_with_roots, as the program does.

#[test]
fn i15_production_pinning_wrong_fp_rejects() {
    let (listener, server_config) = make_tls_test_server();
    let addr = listener.local_addr().unwrap();

    let server_handle = spawn_reading_server(listener, server_config);

    // The pin does not fit.
    let wrong_fp = "a".repeat(64);
    let config = tls_config_pinned_with_roots(&[wrong_fp], test_ca_roots())
        .expect("tls_config_pinned_with_roots must succeed with valid fingerprint format");
    let result = post_secret(&config, addr);

    assert!(
        result.is_err(),
        "wrong fingerprint via production path MUST reject"
    );

    let server_received = server_handle.join().expect("server thread");
    assert_eq!(
        server_received, None,
        "server MUST NOT receive application data — production pinning path must abort handshake"
    );
}

#[test]
fn i15_production_pinning_correct_fp_succeeds() {
    let (listener, server_config) = make_tls_test_server();
    let addr = listener.local_addr().unwrap();

    let server_handle = spawn_reading_server(listener, server_config);

    // The pin fits.
    let config = tls_config_pinned_with_roots(&[TEST_CERT_SHA256.to_string()], test_ca_roots())
        .expect("tls_config_pinned_with_roots must succeed");
    let result = post_tls(&config, addr, FIVE_S, ample_deadline());

    let server_received = server_handle.join().expect("server thread");
    assert!(
        server_received.is_some() && server_received.unwrap() > 0,
        "server MUST receive data with correct fingerprint via production path, \
             client result: {:?}",
        result
            .as_ref()
            .map(|r| r.0.status)
            .map_err(|e| format!("{e:?}"))
    );
}

// -- I-15: no session is resumed --

/// Two connections with THE SAME configuration both make a full handshake, so both check the pins.
#[test]
fn tls_config_pinned_no_session_resumption() {
    // The configuration of the program, with a pin that fits.
    let config = tls_config_pinned_with_roots(&[TEST_CERT_SHA256.to_string()], test_ca_roots())
        .expect("production config must build");

    // The server accepts two connections and reports the kind of each handshake.
    let (listener, server_config) = make_tls_test_server();
    let addr = listener.local_addr().unwrap();

    let server_handle = std::thread::spawn(move || {
        let mut kinds = Vec::new();
        for _ in 0..2 {
            let mut stream = accept_tls(&listener, &server_config);
            let mut buf = [0u8; 4096];
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the kind of handshake is measured; reading only drives it on"
            )]
            let _ = stream.read(&mut buf);
            kinds.push(stream.conn.handshake_kind());
        }
        kinds
    });

    // The first connection.
    let _r1 = post_tls(&config, addr, FIVE_S, ample_deadline());

    // The second one, with THE SAME configuration.
    let _r2 = post_tls(&config, addr, FIVE_S, ample_deadline());

    let kinds = server_handle.join().expect("server thread");
    assert_eq!(kinds.len(), 2, "server must see exactly 2 connections");

    // For a resumed session the second one would be `Resumed`, without a call of
    // verify_server_cert.
    assert!(
        matches!(kinds[0], Some(rustls::HandshakeKind::Full)),
        "connection 1 must be a full handshake, got {:?}",
        kinds[0]
    );
    assert!(
        matches!(kinds[1], Some(rustls::HandshakeKind::Full)),
        "connection 2 MUST also be a full handshake (not resumed) — \
             if Resumed, PSK session resumption bypassed verify_server_cert \
             and the cert-pinning invariant I-15 is violated. Got {:?}",
        kinds[1]
    );
}
