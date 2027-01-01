//! The tests of `http_client`, included via `#[path]` in `http_client.rs` (`mod tests`;
//! `super::` = `http_client`): the helpers that several child modules use, among them a real TLS
//! server, the child modules, and the cells about TLS: what the client offers, which roots it
//! trusts, and what it reports about a finished connection.

use super::*;

/// A path, through the rule of the config.
fn api_path(path: &str) -> ApiPath {
    ApiPath::parse(path, "test").expect("fixture: the path passes the rule")
}

/// A deadline that no cell reaches unless it is about deadlines.
fn ample_deadline() -> Instant {
    deadline_in(Duration::from_secs(120))
}

/// The server name of a host for TLS; its text is in the `Host` header. Fixture trap: a host that
/// rustls does not accept as a server name fails here.
fn server_name(host: &str) -> ServerName<'static> {
    ServerName::try_from(host.to_owned()).expect("fixture: the host is a TLS server name")
}

/// The deadline `after` from now.
pub(crate) fn deadline_in(after: Duration) -> Instant {
    Instant::now()
        .checked_add(after)
        .expect("fixture: a deadline")
}

/// A listener on a free loopback port, with its address.
fn loopback() -> (std::net::TcpListener, SocketAddr) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("fixture: bind loopback");
    let addr = listener.local_addr().expect("fixture: the address");
    (listener, addr)
}

/// The time for a call in the cells that do not measure it.
const FIVE_S: Duration = Duration::from_secs(5);

// -- A real TLS server --
//
// It listens on the loopback address and has a certificate for `pinning-test.local` from a CA of
// its own; both are valid until 2126.

/// The CA: P-256, self-signed, CN=Test Pinning CA.
const TEST_CA_DER: &[u8] = &[
    0x30, 0x82, 0x01, 0x8b, 0x30, 0x82, 0x01, 0x31, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x5c,
    0xe8, 0x16, 0xf3, 0x9a, 0x72, 0xb2, 0x4b, 0x2d, 0xed, 0xd7, 0xec, 0xe5, 0xfe, 0x2a, 0x2b, 0xa3,
    0x1e, 0x20, 0xc8, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x1a, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f, 0x54, 0x65, 0x73, 0x74,
    0x20, 0x50, 0x69, 0x6e, 0x6e, 0x69, 0x6e, 0x67, 0x20, 0x43, 0x41, 0x30, 0x20, 0x17, 0x0d, 0x32,
    0x36, 0x30, 0x34, 0x31, 0x30, 0x31, 0x37, 0x32, 0x36, 0x35, 0x38, 0x5a, 0x18, 0x0f, 0x32, 0x31,
    0x32, 0x36, 0x30, 0x33, 0x31, 0x37, 0x31, 0x37, 0x32, 0x36, 0x35, 0x38, 0x5a, 0x30, 0x1a, 0x31,
    0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f, 0x54, 0x65, 0x73, 0x74, 0x20, 0x50,
    0x69, 0x6e, 0x6e, 0x69, 0x6e, 0x67, 0x20, 0x43, 0x41, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    0x03, 0x42, 0x00, 0x04, 0x65, 0x17, 0xd8, 0xcc, 0xe3, 0x63, 0xfd, 0xe5, 0xff, 0xbc, 0x25, 0xb2,
    0x05, 0x56, 0x4b, 0xc7, 0x3f, 0xaf, 0xee, 0x09, 0x5a, 0x31, 0x1c, 0x3b, 0x78, 0xa1, 0x51, 0x1a,
    0xb0, 0x33, 0xbd, 0x0b, 0xb8, 0xae, 0x1d, 0x7c, 0x9b, 0xb6, 0x69, 0x2a, 0xf9, 0x98, 0xf9, 0x78,
    0xe5, 0x96, 0x6f, 0x74, 0xb5, 0x55, 0x02, 0xfb, 0xc8, 0x2a, 0x19, 0xee, 0x00, 0x8a, 0x16, 0xf5,
    0x9c, 0xa6, 0x23, 0xd6, 0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04,
    0x16, 0x04, 0x14, 0x29, 0x12, 0xf2, 0x12, 0x36, 0x74, 0xb0, 0xaf, 0x33, 0x8f, 0xba, 0x1b, 0xd6,
    0xce, 0x86, 0xb0, 0x3b, 0xba, 0xa5, 0x72, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18,
    0x30, 0x16, 0x80, 0x14, 0x29, 0x12, 0xf2, 0x12, 0x36, 0x74, 0xb0, 0xaf, 0x33, 0x8f, 0xba, 0x1b,
    0xd6, 0xce, 0x86, 0xb0, 0x3b, 0xba, 0xa5, 0x72, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01,
    0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x21, 0x00, 0xd4, 0x7f, 0xc0,
    0xa1, 0x8b, 0xd4, 0xa0, 0x26, 0x89, 0x93, 0x94, 0x71, 0x72, 0xe6, 0xc3, 0x4a, 0xa1, 0x55, 0x37,
    0xb8, 0x42, 0x30, 0x9a, 0xbc, 0x1b, 0xbb, 0xf4, 0x15, 0xa0, 0x5d, 0xa8, 0x04, 0x02, 0x20, 0x57,
    0xf0, 0x7a, 0x9a, 0x9f, 0x38, 0x70, 0xd5, 0xbd, 0xfc, 0xa6, 0x77, 0x27, 0xab, 0x0b, 0x21, 0x95,
    0xfc, 0x70, 0x45, 0x7c, 0x38, 0xcd, 0x55, 0xa4, 0x08, 0x48, 0x3c, 0xc4, 0x33, 0x71, 0x0e,
];

/// The leaf certificate: P-256, SAN=DNS:pinning-test.local, signed by the CA. Its SHA-256 is
/// `TEST_CERT_SHA256`.
const TEST_CERT_DER: &[u8] = &[
    0x30, 0x82, 0x01, 0xb4, 0x30, 0x82, 0x01, 0x5a, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x28,
    0xa4, 0x9f, 0xbd, 0x51, 0xc5, 0x31, 0x29, 0x8e, 0x47, 0x03, 0x6f, 0x77, 0x15, 0x25, 0xf3, 0x67,
    0x45, 0xb1, 0xad, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x1a, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f, 0x54, 0x65, 0x73, 0x74,
    0x20, 0x50, 0x69, 0x6e, 0x6e, 0x69, 0x6e, 0x67, 0x20, 0x43, 0x41, 0x30, 0x20, 0x17, 0x0d, 0x32,
    0x36, 0x30, 0x34, 0x31, 0x30, 0x31, 0x37, 0x32, 0x36, 0x35, 0x38, 0x5a, 0x18, 0x0f, 0x32, 0x31,
    0x32, 0x36, 0x30, 0x33, 0x31, 0x37, 0x31, 0x37, 0x32, 0x36, 0x35, 0x38, 0x5a, 0x30, 0x1d, 0x31,
    0x1b, 0x30, 0x19, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x12, 0x70, 0x69, 0x6e, 0x6e, 0x69, 0x6e,
    0x67, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x59, 0x30, 0x13,
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x64, 0x6c, 0x11, 0x4f, 0x5e, 0x89, 0x5a, 0x9b, 0x51,
    0xc9, 0x32, 0x75, 0x2a, 0xec, 0xa7, 0x27, 0xad, 0x3f, 0xce, 0x31, 0x5f, 0x0b, 0x2b, 0x0f, 0x1d,
    0x4a, 0x97, 0x5f, 0x7a, 0x7f, 0x20, 0x1a, 0x23, 0x2f, 0xeb, 0x44, 0xc4, 0xd4, 0x64, 0x85, 0xc7,
    0x0a, 0x94, 0xf3, 0x4f, 0xd9, 0x93, 0x0a, 0xa9, 0x67, 0xd2, 0xaf, 0x13, 0x68, 0x15, 0x82, 0xaf,
    0x43, 0x66, 0x28, 0x51, 0xfa, 0x60, 0x2c, 0xa3, 0x79, 0x30, 0x77, 0x30, 0x1d, 0x06, 0x03, 0x55,
    0x1d, 0x11, 0x04, 0x16, 0x30, 0x14, 0x82, 0x12, 0x70, 0x69, 0x6e, 0x6e, 0x69, 0x6e, 0x67, 0x2d,
    0x74, 0x65, 0x73, 0x74, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x09, 0x06, 0x03, 0x55, 0x1d,
    0x13, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x04, 0x04, 0x03, 0x02,
    0x07, 0x80, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x94, 0x27, 0x20,
    0x13, 0xad, 0xb0, 0x5d, 0xcd, 0x20, 0xa7, 0xc6, 0xb2, 0x70, 0x65, 0x17, 0x04, 0x25, 0x46, 0x5b,
    0x5f, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x29, 0x12,
    0xf2, 0x12, 0x36, 0x74, 0xb0, 0xaf, 0x33, 0x8f, 0xba, 0x1b, 0xd6, 0xce, 0x86, 0xb0, 0x3b, 0xba,
    0xa5, 0x72, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48,
    0x00, 0x30, 0x45, 0x02, 0x21, 0x00, 0xe3, 0x57, 0xea, 0xbb, 0x83, 0x28, 0x5f, 0x2e, 0x42, 0x9e,
    0xbd, 0x40, 0x0e, 0x73, 0xec, 0x0f, 0xa6, 0xd6, 0x38, 0x16, 0xeb, 0xb8, 0x53, 0xbe, 0x52, 0xcb,
    0x19, 0x4c, 0xbe, 0xb9, 0x60, 0x3d, 0x02, 0x20, 0x19, 0x0c, 0x2f, 0x78, 0x73, 0xbc, 0x3a, 0xc1,
    0xa8, 0x72, 0x3f, 0x26, 0x63, 0x37, 0x50, 0xdd, 0xc8, 0xdd, 0x8f, 0x6b, 0xd4, 0xbe, 0xff, 0x20,
    0x70, 0x88, 0x8e, 0xb6, 0x0d, 0x82, 0x1f, 0x97,
];

/// The private key of TEST_CERT_DER (P-256, PKCS #8).
const TEST_KEY_DER: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20, 0x5f, 0x2f, 0xeb, 0xca, 0x03, 0x7c, 0x2e, 0xe8, 0xcf, 0x03, 0x11, 0x63,
    0x65, 0x6c, 0x99, 0x83, 0x03, 0xac, 0x59, 0x4f, 0xdd, 0x02, 0x80, 0x5d, 0xce, 0x7d, 0x5c, 0x5c,
    0x7a, 0x7a, 0x4b, 0x23, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x64, 0x6c, 0x11, 0x4f, 0x5e, 0x89,
    0x5a, 0x9b, 0x51, 0xc9, 0x32, 0x75, 0x2a, 0xec, 0xa7, 0x27, 0xad, 0x3f, 0xce, 0x31, 0x5f, 0x0b,
    0x2b, 0x0f, 0x1d, 0x4a, 0x97, 0x5f, 0x7a, 0x7f, 0x20, 0x1a, 0x23, 0x2f, 0xeb, 0x44, 0xc4, 0xd4,
    0x64, 0x85, 0xc7, 0x0a, 0x94, 0xf3, 0x4f, 0xd9, 0x93, 0x0a, 0xa9, 0x67, 0xd2, 0xaf, 0x13, 0x68,
    0x15, 0x82, 0xaf, 0x43, 0x66, 0x28, 0x51, 0xfa, 0x60, 0x2c,
];

const TEST_CERT_SHA256: &str = "68cde8790034e4e5361e3fb24d80a49754ce53f91737aaf6d179e8e034ec709e";

/// The configuration of a TLS server with only TLS 1.3: it sends `chain`, its own certificate
/// first, and signs with `key` (PKCS #8).
fn tls_server_config(
    provider: rustls::crypto::CryptoProvider,
    chain: &[&[u8]],
    key: &[u8],
) -> rustls::ServerConfig {
    let chain = chain.iter().map(|der| CertificateDer::from(der.to_vec()));
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key.to_vec());
    rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(ALLOWED_TLS_VERSIONS)
        .expect("fixture: the version")
        .with_no_client_auth()
        .with_single_cert(chain.collect(), key.into())
        .expect("fixture: the certificate and its key")
}

/// A TLS server on the loopback address with the certificate above and the provider of the client:
/// the listener and its configuration.
pub(crate) fn make_tls_test_server() -> (std::net::TcpListener, Arc<rustls::ServerConfig>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let config = tls_server_config(
        (*client_provider()).clone(),
        &[TEST_CERT_DER, TEST_CA_DER],
        TEST_KEY_DER,
    );
    (listener, Arc::new(config))
}

/// Accepts a connection as a TLS server; each read may take 5 s.
fn accept_tls(
    listener: &std::net::TcpListener,
    server_config: &Arc<rustls::ServerConfig>,
) -> rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream> {
    let (tcp, _) = listener.accept().expect("fixture: accept");
    tcp.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("fixture: read timeout");
    let conn = rustls::ServerConnection::new(server_config.clone()).expect("fixture: server conn");
    rustls::StreamOwned::new(conn, tcp)
}

/// Root CAs that only have the CA of these cells.
fn test_ca_roots() -> Arc<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(TEST_CA_DER.to_vec()))
        .expect("fixture: the test CA");
    Arc::new(roots)
}

/// [`post`] to the TLS server of the cells at `addr`.
fn post_tls(
    config: &Arc<ClientConfig>,
    addr: SocketAddr,
    read_timeout: Duration,
    end: impl Into<ExchangeEnd>,
) -> Result<(HttpResponse, TlsConnectionInfo), HttpError> {
    let (name, path) = (server_name("pinning-test.local"), api_path("/v1/test"));
    let (port, body) = (addr.port(), b"test body");
    post(
        config,
        addr,
        &name,
        port,
        &path,
        &[],
        body,
        FIVE_S,
        read_timeout,
        end,
        65_536,
    )
}

/// As [`post_tls`], for a stream.
fn open_tls(
    config: &Arc<ClientConfig>,
    addr: SocketAddr,
    read_timeout: Duration,
    end: impl Into<ExchangeEnd>,
) -> Result<(HttpBodyStream, TlsConnectionInfo), HttpError> {
    let (name, path) = (server_name("pinning-test.local"), api_path("/v1/test"));
    let (port, body) = (addr.port(), b"test body");
    post_streaming(
        config,
        addr,
        &name,
        port,
        &path,
        &[],
        body,
        FIVE_S,
        read_timeout,
        end,
    )
}

/// The body of the stream `open`, with the number of its bytes and its end.
fn received(
    open: HttpBodyStream,
) -> Result<(Vec<u8>, u64, StreamBodyEnd<std::convert::Infallible>), HttpError> {
    let mut got = Vec::new();
    let (bytes, end) = open.stream_to(&mut |c: &[u8]| {
        got.extend_from_slice(c);
        Ok(())
    })?;
    Ok((got, bytes, end))
}

/// A TLS server of the cells that takes `times` connections, reads the request of each and answers
/// after `pause` with `answer`.
fn answering_tls_server(
    times: usize,
    pause: Duration,
    answer: &'static [u8],
) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let (listener, server_config) = make_tls_test_server();
    let addr = listener.local_addr().expect("fixture: the address");
    let server = std::thread::spawn(move || {
        for _ in 0..times {
            let mut stream = accept_tls(&listener, &server_config);
            let read = stream.read(&mut [0; 4096]);
            assert!(read.expect("fixture: the request arrives") > 0);
            std::thread::sleep(pause);
            let sent = stream.write_all(answer).and_then(|()| stream.flush());
            sent.expect("fixture: the answer is sent");
        }
    });
    (addr, server)
}

/// A server that accepts a connection, reads the request and stays silent, until the client closes
/// or nothing has come for `hold`.
pub(crate) fn silent_server(hold: Duration) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let (listener, addr) = loopback();
    let handle = std::thread::spawn(move || {
        let Ok((mut conn, _)) = listener.accept() else {
            return;
        };
        if conn.set_read_timeout(Some(hold)).is_err() {
            return;
        }
        let mut buf = [0u8; 4096];
        while let Ok(n) = conn.read(&mut buf) {
            if n == 0 {
                return;
            }
        }
    });
    (addr, handle)
}

// -- How a response is read --

#[path = "http_client_responses_tests.rs"]
mod responses;

// -- How a request is written --

#[path = "http_client_requests_tests.rs"]
mod requests;

// -- The time limits of a socket, and the deadline of an exchange --

#[path = "http_client_deadlines_tests.rs"]
mod deadlines;

// -- The pins of a certificate --

#[path = "http_client_pinning_tests.rs"]
mod pinning;

// -- TLS --

/// The library `webpki_roots` has the root CAs of Mozilla. LIMIT: that tls_config() loads them is
/// not shown here. A server with an unknown CA is refused in
/// `tls_unknown_ca_is_typed_cert_invalid_not_transport`.
#[test]
fn tls_dependency_webpki_roots_has_cas() {
    assert!(
        webpki_roots::TLS_SERVER_ROOTS.len() >= 100,
        "the Mozilla root store must contain a relevant number of CAs, has: {}",
        webpki_roots::TLS_SERVER_ROOTS.len()
    );
}

/// "emSign ECC Root CA - G3" is not among the root CAs: the private keys of its withdrawn
/// intermediate CAs are public. Fixture trap: the name is ASCII in the subject (PrintableString);
/// in another encoding this search would not find it.
#[test]
fn the_shared_root_store_carries_no_emsign_ecc_root_ca_g3() {
    let store = shared_root_store();
    assert!(
        !store.roots.is_empty(),
        "fixture: the store carries no roots"
    );
    let name: &[u8] = b"emSign ECC Root CA - G3";
    let carries_name = |subject: &[u8]| subject.windows(name.len()).any(|w| w == name);
    let carrying = store
        .roots
        .iter()
        .filter(|anchor| carries_name(anchor.subject.as_ref()))
        .count();
    assert_eq!(carrying, 0, "the store carries emSign ECC Root CA - G3");
}

/// post() always uses TLS: a server that answers in plain text gets no request through.
#[test]
fn post_tls_enforced_against_plaintext_server() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    // The same server as in the counterpart below; only the client differs.
    let handle = std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .expect("fixture: the server answers");
            let mut buf = [0u8; 4096];
            loop {
                match conn.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
        }
    });

    let tls_cfg = tls_config().expect("fixture: the configuration");
    let result = post(
        &tls_cfg,
        addr,
        &server_name("localhost"),
        addr.port(),
        &api_path("/test"),
        &[],
        b"{}",
        Duration::from_secs(2),
        Duration::from_secs(2),
        ample_deadline(),
        1024,
    );

    // Which error it is does not matter. That the server does answer shows
    // post_plaintext_counterproof_succeeds.
    assert!(
        result.is_err(),
        "post() to a plaintext server must NOT succeed: TLS is enforced"
    );

    handle.join().expect("fixture: the server ends");
}

/// The counterpart: post_plaintext() gets the answer of the same server.
#[test]
fn post_plaintext_counterproof_succeeds() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            // It answers at once.
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .expect("fixture: the server answers");
            // ⛔ It must keep the connection open until the client closes it; otherwise the client
            // can get a ConnectionReset in writing.
            let mut buf = [0u8; 4096];
            loop {
                match conn.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
        }
    });

    let resp = post_plaintext(
        addr,
        &server_name("localhost"),
        addr.port(),
        &api_path("/test"),
        &[],
        b"{}",
        Duration::from_secs(2),
        Duration::from_secs(2),
        ample_deadline(),
        1024,
    )
    .expect("post_plaintext() to a plaintext server MUST succeed");

    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"ok");

    handle.join().expect("fixture: the server ends");
}

// -- What the client offers --
//
// These cells read the bytes and not what rustls says about itself. LIMIT: no cell shows that the
// client refuses a ServerHello with TLS 1.2; that must be read again in the source of rustls after
// every update (`DEPENDENCIES.md`, »TLS-Trigger H«).

/// A field with its length in the `N` bytes before it (RFC 8446 §3.4): its content, and what
/// follows.
fn vector<const N: usize>(bytes: &[u8]) -> (&[u8], &[u8]) {
    let (len, rest) = bytes.split_first_chunk::<N>().expect("a length field");
    let len = len
        .iter()
        .fold(0, |sum, &byte| sum << 8 | usize::from(byte));
    rest.split_at_checked(len)
        .expect("the bytes a length names")
}

/// The codes of two bytes each, in their order.
fn codes(bytes: &[u8]) -> Vec<u16> {
    let (pairs, rest) = bytes.as_chunks::<2>();
    assert!(rest.is_empty(), "two bytes per code");
    pairs.iter().map(|&pair| u16::from_be_bytes(pair)).collect()
}

/// A ClientHello or ServerHello (RFC 8446 §4.1.2, §4.1.3).
struct Hello {
    /// The suites on offer; for a server the one that it has chosen.
    suites: Vec<u16>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl Hello {
    /// Reads the first record of `bytes`; the cell panics if its structure is broken.
    fn read(bytes: &[u8]) -> Self {
        const VERSION_AND_RANDOM: usize = 2 + 32;
        assert_eq!(bytes.first(), Some(&0x16), "a handshake record");
        let (fragment, _) = vector::<2>(&bytes[3..]);
        let (kind, rest) = fragment.split_first().expect("a handshake message");
        let (body, _) = vector::<3>(rest);
        let (_session_id, rest) = vector::<1>(&body[VERSION_AND_RANDOM..]);
        let (suites, rest) = match kind {
            1 => {
                let (suites, rest) = vector::<2>(rest);
                (suites, vector::<1>(rest).1)
            }
            2 => (&rest[..2], &rest[3..]),
            other => panic!("neither a ClientHello nor a ServerHello: {other}"),
        };
        let (mut rest, after) = vector::<2>(rest);
        assert!(after.is_empty(), "the extensions end the message");
        let mut extensions = Vec::new();
        while let Some((&kind, tail)) = rest.split_first_chunk::<2>() {
            let (data, next) = vector::<2>(tail);
            extensions.push((u16::from_be_bytes(kind), data.to_vec()));
            rest = next;
        }
        Self {
            suites: codes(suites),
            extensions,
        }
    }

    fn extension(&self, wanted: u16) -> &[u8] {
        let found = self.extensions.iter().find(|(kind, _)| *kind == wanted);
        &found
            .unwrap_or_else(|| panic!("no extension {wanted:#06x}"))
            .1
    }

    /// `supported_versions` of the client (RFC 8446 §4.2.1).
    fn versions(&self) -> Vec<u16> {
        codes(vector::<1>(self.extension(0x002b)).0)
    }

    /// `supported_groups` of the client (RFC 8446 §4.2.7).
    fn groups(&self) -> Vec<u16> {
        codes(vector::<2>(self.extension(0x000a)).0)
    }

    /// `key_share` of the client (RFC 8446 §4.2.8): the group and the length of each key.
    fn key_shares(&self) -> Vec<(u16, usize)> {
        let (mut rest, _) = vector::<2>(self.extension(0x0033));
        let mut shares = Vec::new();
        while let Some((&group, tail)) = rest.split_first_chunk::<2>() {
            let (key, next) = vector::<2>(tail);
            shares.push((u16::from_be_bytes(group), key.len()));
            rest = next;
        }
        shares
    }

    /// `signature_algorithms` of the client (RFC 8446 §4.2.3).
    fn signatures(&self) -> Vec<u16> {
        codes(vector::<2>(self.extension(0x000d)).0)
    }

    /// `key_share` of the server: the group that it has chosen and the length of its key.
    fn chosen_share(&self) -> (u16, usize) {
        let (&group, tail) = self
            .extension(0x0033)
            .split_first_chunk::<2>()
            .expect("the group the server chose");
        (u16::from_be_bytes(group), vector::<2>(tail).0.len())
    }
}

/// The ClientHello that a new client with `config` writes, without the net; `test.invalid` is
/// reserved (RFC 2606).
fn client_hello_of(config: Arc<ClientConfig>) -> Hello {
    let mut client = rustls::ClientConnection::new(config, server_name("test.invalid"))
        .expect("fixture: the client");
    let mut hello = Vec::new();
    client
        .write_tls(&mut hello)
        .expect("fixture: the ClientHello");
    Hello::read(&hello)
}

/// What the client offers without a pin.
fn plain_offer() -> Hello {
    client_hello_of(tls_config().expect("fixture: the configuration"))
}

/// What the client offers with a pin.
fn pinned_offer() -> Hello {
    client_hello_of(tls_config_pinned(&["a".repeat(64)]).expect("fixture: the pinned config"))
}

/// The client offers only TLS 1.3 (0x0304) and not TLS 1.2 (0x0303), so a server can choose nothing
/// older.
///
/// Three things ensure this: rustls without the feature `tls12`, only suites of TLS 1.3 in the
/// provider, and `ALLOWED_TLS_VERSIONS`. If only one of them changes, the cell does not fail.
#[test]
fn tls_config_offers_only_tls_1_3_in_client_hello() {
    assert_eq!(plain_offer().versions(), [0x0304]);
}

/// The same version with a pin.
#[test]
fn tls_config_pinned_offers_only_tls_1_3() {
    assert_eq!(pinned_offer().versions(), [0x0304]);
}

/// The client offers only the suites with AES-GCM, the stronger one first: 0x1302
/// `TLS_AES_256_GCM_SHA384` and 0x1301 `TLS_AES_128_GCM_SHA256`, which every implementation must
/// have (RFC 8446 §9.1). It does not offer 0x1303 `TLS_CHACHA20_POLY1305_SHA256`.
#[test]
fn tls_config_offers_only_the_aes_gcm_suites_in_client_hello() {
    assert_eq!(plain_offer().suites, [0x1302, 0x1301]);
}

/// The same suites with a pin.
#[test]
fn tls_config_pinned_offers_only_the_aes_gcm_suites_in_client_hello() {
    assert_eq!(pinned_offer().suites, [0x1302, 0x1301]);
}

/// The groups of the key exchange by the list of the IANA ("TLS Supported Groups"): X25519MLKEM768,
/// secp384r1, x25519, secp256r1.
const OFFERED_GROUPS: [u16; 4] = [0x11ec, 0x0018, 0x001d, 0x0017];

/// The client sends a key for the group that is safe against quantum computers and one for P-384.
/// The lengths follow from the algorithms: 1184 bytes of ML-KEM-768 (FIPS 203) and 32 bytes of
/// X25519; an uncompressed point on P-384 has 1 + 2 · 48.
const SENT_KEY_SHARES: [(u16, usize); 2] = [(0x11ec, 1184 + 32), (0x0018, 97)];

/// The client offers the exchange that is safe against quantum computers first, and sends the key
/// for it at once.
#[test]
fn tls_config_offers_the_quantum_safe_exchange_first() {
    let offer = plain_offer();
    assert_eq!(offer.groups(), OFFERED_GROUPS);
    assert_eq!(offer.key_shares(), SENT_KEY_SHARES);
}

/// The same offer with a pin.
#[test]
fn tls_config_pinned_offers_the_quantum_safe_exchange_first() {
    let offer = pinned_offer();
    assert_eq!(offer.groups(), OFFERED_GROUPS);
    assert_eq!(offer.key_shares(), SENT_KEY_SHARES);
}

/// The signatures that the client checks (RFC 8446 §4.2.3): ECDSA on P-384 and P-256, Ed25519,
/// RSA-PSS and RSA with PKCS #1 v1.5, but neither ECDSA on P-521 (0x0603) nor ML-DSA (0x0904 to
/// 0x0906).
const OFFERED_SIGNATURES: [u16; 9] = [
    0x0503, 0x0403, 0x0807, 0x0806, 0x0805, 0x0804, 0x0601, 0x0501, 0x0401,
];

/// The client offers only these signatures, with a pin and without.
#[test]
fn tls_config_offers_only_the_classical_signatures() {
    assert_eq!(plain_offer().signatures(), OFFERED_SIGNATURES);
    assert_eq!(pinned_offer().signatures(), OFFERED_SIGNATURES);
}

/// A whole handshake in memory with a server that only has the groups `groups`: what the server has
/// sent first, and the client afterwards.
fn handshake_with_a_server_of(groups: &[u16]) -> (Hello, rustls::ClientConnection) {
    use rustls::crypto::aws_lc_rs::{default_provider, ALL_KX_GROUPS};
    let mut provider = default_provider();
    provider.kx_groups = ALL_KX_GROUPS
        .iter()
        .copied()
        .filter(|group| groups.contains(&u16::from(group.name())))
        .collect();
    let server = tls_server_config(provider, &[TEST_CERT_DER, TEST_CA_DER], TEST_KEY_DER);
    let config = tls_config_with_roots(test_ca_roots()).expect("fixture: the configuration");
    handshake(server, config).expect("the client agrees")
}

/// A whole handshake in memory between `server` and a client with `config` for
/// `pinning-test.local`: what the server has sent first and the client afterwards, or the error of
/// the client.
fn handshake(
    server: rustls::ServerConfig,
    config: Arc<ClientConfig>,
) -> Result<(Hello, rustls::ClientConnection), rustls::Error> {
    let mut server = rustls::ServerConnection::new(Arc::new(server)).expect("fixture: the server");
    let mut client = rustls::ClientConnection::new(config, server_name("pinning-test.local"))
        .expect("fixture: the client");
    let mut first_answer = None;
    while client.is_handshaking() || server.is_handshaking() {
        let mut to_server = Vec::new();
        client.write_tls(&mut to_server).expect("fixture: memory");
        server
            .read_tls(&mut to_server.as_slice())
            .expect("fixture: memory");
        server.process_new_packets().expect("the server agrees");
        let mut to_client = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut to_client).expect("fixture: memory");
        }
        assert!(
            !(to_server.is_empty() && to_client.is_empty()),
            "the handshake stands still"
        );
        if first_answer.is_none() {
            first_answer = Some(Hello::read(&to_client));
        }
        let mut incoming = to_client.as_slice();
        while !incoming.is_empty() {
            client.read_tls(&mut incoming).expect("fixture: memory");
            client.process_new_packets()?;
        }
    }
    Ok((first_answer.expect("the server answered"), client))
}

/// If the server knows the exchange that is safe against quantum computers, it is used, without a
/// second round trip: the ServerHello names 0x11ec and has 1088 bytes of ML-KEM-768 (FIPS 203) and
/// 32 bytes of X25519.
#[test]
fn a_server_with_the_quantum_safe_exchange_gets_it() {
    let (answer, client) = handshake_with_a_server_of(&OFFERED_GROUPS);
    assert_eq!(answer.chosen_share(), (0x11ec, 1088 + 32));
    assert_eq!(client.handshake_kind(), Some(rustls::HandshakeKind::Full));
}

/// A server that only has one classic group can still be reached; for X25519 and P-256 it asks for
/// a key and needs a second round trip.
#[test]
fn a_server_with_one_classical_group_stays_reachable() {
    use rustls::HandshakeKind::{Full, FullWithHelloRetryRequest};
    for (group, kind) in [
        (0x0018, Full),
        (0x001d, FullWithHelloRetryRequest),
        (0x0017, FullWithHelloRetryRequest),
    ] {
        let (_, client) = handshake_with_a_server_of(&[group]);
        let agreed = client
            .negotiated_key_exchange_group()
            .map(|agreed| u16::from(agreed.name()));
        assert_eq!(agreed, Some(group));
        assert_eq!(client.handshake_kind(), Some(kind), "group {group:#06x}");
    }
}

/// A chain signed with ECDSA over SHA-512: a CA with a key on P-384, under it the certificate for
/// `pinning-test.local` with a key on P-256, and that key (PKCS #8). Fixture trap: it is valid from
/// 20 December 2026 on.
const SHA512_CA_HEX: &str = concat!(
    "308201d73082015ea00302010202146cd91249c1e6d6c8e47ee1b72e116144a5737312300a06082a",
    "8648ce3d040304301a3118301606035504030c0f54657374205348412d3531322043413020170d32",
    "36313232303230353835385a180f32313236313132363230353835385a301a311830160603550403",
    "0c0f54657374205348412d3531322043413076301006072a8648ce3d020106052b81040022036200",
    "0404707ed3e74b576841cbae5a6a0944c05d9c034a9fca05bf5447c877c9f4529910fd595e23c533",
    "7ded219e37097d8ee44565ec92514c2155201de0278c7b6752f8691765c0ac99e28fc7f3d8dae9f0",
    "852e9374d4f6c8cf27df829a763778359fa3633061301d0603551d0e0416041404d96213b2ec0398",
    "0eac23cad6a47da3c8b5254a301f0603551d2304183016801404d96213b2ec03980eac23cad6a47d",
    "a3c8b5254a300f0603551d130101ff040530030101ff300e0603551d0f0101ff040403020204300a",
    "06082a8648ce3d040304036700306402303c664f8bade92a4d58f5b5069771eb4f5b1f588e66e165",
    "22386b93486deb671cc3eed104b603ec60bc5029ba325b993c0230403842af867bc1a3b9c6991fca",
    "e745f35beb69b696140764f2c1222eb8124a031334ef1bc2743603e4b36ca730069107",
);
const SHA512_LEAF_HEX: &str = concat!(
    "308201dc30820161a003020102020102300a06082a8648ce3d040304301a3118301606035504030c",
    "0f54657374205348412d3531322043413020170d3236313232303230353835385a180f3231323631",
    "3132363230353835385a301d311b301906035504030c1270696e6e696e672d746573742e6c6f6361",
    "6c3059301306072a8648ce3d020106082a8648ce3d03010703420004b8f96334ed38ba15e6105d3a",
    "87bdc12bc4a76de1dbb8b54a5213e68fab82b5623d5d73f829ee9d3dd5b12497eb23f145633fe6b3",
    "20ac15d0d2a51fcadde26838a3819230818f301d0603551d1104163014821270696e6e696e672d74",
    "6573742e6c6f63616c30090603551d1304023000300e0603551d0f0101ff04040302078030130603",
    "551d25040c300a06082b06010505070301301d0603551d0e04160414719d2e12f2d999b7d8f6e480",
    "da682c1aa614af4b301f0603551d2304183016801404d96213b2ec03980eac23cad6a47da3c8b525",
    "4a300a06082a8648ce3d0403040369003066023100b47c62259fdc07a4356f72e564b25334442fd5",
    "4329defe837d45a1e5f5f54d69faeb9fd8bf34da5de47c2e08df9a3067023100b9a689b7d2b5e3b2",
    "78750767c67ce0eb9f413255cc8cb3f06fc0e50a62ac794c395ad0952ba0c2cb683584c54535d124",
);
const SHA512_LEAF_KEY_HEX: &str = concat!(
    "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104208e39e312",
    "d3001dab9d2e4c095182007dd9f3fc69c3195aac1c33cdaef3e28e36a14403420004b8f96334ed38",
    "ba15e6105d3a87bdc12bc4a76de1dbb8b54a5213e68fab82b5623d5d73f829ee9d3dd5b12497eb23",
    "f145633fe6b320ac15d0d2a51fcadde26838",
);

/// ECDSA over SHA-512 as the content of the `AlgorithmIdentifier` (RFC 5758 §3.2): the id
/// 1.2.840.10045.4.3.4 without parameters.
const ECDSA_WITH_SHA512: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];

/// The client refuses a chain with ECDSA over SHA-512 before it computes anything, since the
/// algorithm is not on its list. The counterpart: with the signatures of the default of AWS-LC the
/// same client accepts it.
#[test]
fn a_chain_signed_with_sha512_is_refused() {
    let [ca, leaf, key] = [SHA512_CA_HEX, SHA512_LEAF_HEX, SHA512_LEAF_KEY_HEX]
        .map(|hex| crate::release::hex_decode(hex).expect("fixture: hex"));
    let chain = [leaf.as_slice(), ca.as_slice()];
    let server = || tls_server_config((*client_provider()).clone(), &chain, &key);
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca.clone()))
        .expect("fixture: the CA");
    let roots = Arc::new(roots);

    let config = tls_config_with_roots(roots.clone()).expect("fixture: the configuration");
    let Err(refused) = handshake(server(), config) else {
        panic!("the chain passed");
    };
    let rustls::Error::InvalidCertificate(
        rustls::CertificateError::UnsupportedSignatureAlgorithmContext {
            signature_algorithm_id,
            ..
        },
    ) = refused
    else {
        panic!("refused for another reason: {refused:?}");
    };
    assert_eq!(signature_algorithm_id, ECDSA_WITH_SHA512);

    let all_signatures = rustls::crypto::CryptoProvider {
        signature_verification_algorithms: rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms,
        ..(*client_provider()).clone()
    };
    let config = client_builder(Arc::new(all_signatures))
        .expect("fixture: the builder")
        .with_root_certificates(roots)
        .with_no_client_auth();
    handshake(server(), Arc::new(config)).expect("the chain is valid");
}

/// A provider without a suite for TLS 1.3 gives an error and no panic. Fixture trap: only the
/// suites are missing and the rest is as in the program, so the error does come from the check of
/// the suites.
#[test]
fn a_provider_without_suites_yields_an_error_not_a_panic() {
    let provider = Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: Vec::new(),
        ..(*client_provider()).clone()
    });
    let Err(err) = client_builder(provider) else {
        panic!("a configuration without a suite");
    };
    assert_eq!(
        err,
        "TLS config failed: unexpected error: no usable cipher suites configured"
    );
}

// -- compute_cert_hashes --

#[test]
fn cert_hash_deterministic() {
    // The same certificates give the same hashes.
    let cert_a = b"fake-cert-der-bytes-leaf";
    let cert_b = b"fake-cert-der-bytes-intermediate";
    let first = compute_cert_hashes(&[cert_a, cert_b]);
    let second = compute_cert_hashes(&[cert_a, cert_b]);
    assert_eq!(first.chain, second.chain, "chain hash not deterministic");
    assert_eq!(first.leaf, second.leaf, "leaf hash not deterministic");
    assert_eq!(first.chain.len(), 64, "SHA-256 hex must be 64 chars");
    assert_eq!(first.leaf.len(), 64, "SHA-256 hex must be 64 chars");
}

#[test]
fn cert_hash_chain_differs_from_leaf() {
    // With more than one certificate the two hashes differ.
    let cert_a = b"leaf-cert";
    let cert_b = b"intermediate-cert";
    let CertHashes { chain, leaf } = compute_cert_hashes(&[cert_a, cert_b]);
    assert_ne!(chain, leaf, "chain hash must differ from leaf when >1 cert");
}

#[test]
fn cert_hash_single_cert_chain_equals_leaf() {
    // With exactly one certificate they are the same.
    let cert = b"single-cert-der";
    let CertHashes { chain, leaf } = compute_cert_hashes(&[cert]);
    assert_eq!(chain, leaf, "single cert: chain must equal leaf");
}

#[test]
fn cert_hash_empty_returns_empty_strings() {
    // Without certificates both are empty.
    let CertHashes { chain, leaf } = compute_cert_hashes(&[]);
    assert!(
        chain.is_empty(),
        "empty certs must produce empty chain hash"
    );
    assert!(leaf.is_empty(), "empty certs must produce empty leaf hash");
}

#[test]
fn cert_hash_different_certs_different_hash() {
    // Other certificates give other hashes.
    let alpha = compute_cert_hashes(&[b"cert-alpha"]);
    let beta = compute_cert_hashes(&[b"cert-beta"]);
    assert_ne!(
        alpha.chain, beta.chain,
        "different certs must have different chain hash"
    );
    assert_ne!(
        alpha.leaf, beta.leaf,
        "different certs must have different leaf hash"
    );
}

#[test]
fn cert_hash_order_matters() {
    // The order counts for the hash of the chain.
    let cert_a = b"cert-alpha";
    let cert_b = b"cert-beta";
    let alpha_first = compute_cert_hashes(&[cert_a, cert_b]);
    let beta_first = compute_cert_hashes(&[cert_b, cert_a]);
    assert_ne!(
        alpha_first.chain, beta_first.chain,
        "cert order must affect chain hash"
    );
}

#[test]
fn cert_hash_known_value() {
    // The hash is SHA-256 over the bytes of the certificate. The values of an external oracle are
    // in a_finished_connection_names_its_leaf_and_its_whole_chain.
    use sha2::{Digest, Sha256};
    let cert = b"test-cert-for-known-hash";
    let expected = crate::release::hex_encode(&Sha256::digest(cert));
    let CertHashes { chain, leaf } = compute_cert_hashes(&[cert]);
    assert_eq!(leaf, expected, "leaf hash must match direct SHA-256");
    assert_eq!(
        chain, expected,
        "single-cert chain hash must match direct SHA-256"
    );
}

/// The leaf is the first certificate of the chain.
#[test]
fn cert_hash_leaf_is_the_first_cert_of_the_chain() {
    use sha2::{Digest, Sha256};
    let leaf_cert = b"leaf-cert-der";
    let intermediate = b"intermediate-cert-der";
    let CertHashes { leaf, .. } = compute_cert_hashes(&[leaf_cert, intermediate]);
    assert_eq!(leaf, crate::release::hex_encode(&Sha256::digest(leaf_cert)));
}

/// After the response the hashes of the leaf and of the whole chain, the version and the suite are
/// known, for a whole response and for a stream.
///
/// ⛔ Fixture trap: the server shows two certificates, the leaf and the CA; with only one both
/// hashes would be the same. The expected values come from `sha256sum` over the DER bytes, for the
/// chain one after the other.
#[test]
fn a_finished_connection_names_its_leaf_and_its_whole_chain() {
    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    let (addr, server) = answering_tls_server(2, Duration::ZERO, answer);
    let config = tls_config_with_roots(test_ca_roots()).expect("fixture: the configuration");
    let (_, collected) =
        post_tls(&config, addr, FIVE_S, ample_deadline()).expect("the answer arrives over TLS");
    let (_, streamed) =
        open_tls(&config, addr, FIVE_S, ample_deadline()).expect("the head arrives over TLS");
    server.join().expect("fixture: the server ends");

    for (way, info) in [("collected", collected), ("streamed", streamed)] {
        assert_eq!(info.leaf_cert_sha256, TEST_CERT_SHA256, "{way}: the leaf");
        assert_eq!(
            info.cert_chain_sha256,
            "edc84c63d8cea1922aca6d98ac4e3e80c4a3aded7433d912a8790c3f3ec8a0d8",
            "{way}: the chain"
        );
        assert_eq!(info.tls_version, "TLSv1_3", "{way}: the version");
        assert_eq!(
            info.cipher_suite, "TLS13_AES_256_GCM_SHA384",
            "{way}: the suite"
        );
    }
}

/// Two connections with the same configuration without a pin both make a full handshake, so both
/// check the certificate.
#[test]
fn tls_config_with_roots_makes_a_full_handshake_each_time() {
    let config = tls_config_with_roots(test_ca_roots()).expect("fixture: the configuration");

    let (listener, server_config) = make_tls_test_server();
    let port = listener.local_addr().expect("fixture: the address").port();
    let server = std::thread::spawn(move || {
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

    let addr = std::net::SocketAddr::new("127.0.0.1".parse().expect("fixture: loopback"), port);
    for body in [b"one".as_slice(), b"two".as_slice()] {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the kind of handshake at the server is measured, not the answer"
        )]
        let _ = post(
            &config,
            addr,
            &server_name("pinning-test.local"),
            port,
            &api_path("/v1/test"),
            &[],
            body,
            Duration::from_secs(5),
            Duration::from_secs(5),
            ample_deadline(),
            65536,
        );
    }
    let kinds = server.join().expect("fixture: the server ends");
    assert!(
        matches!(
            kinds.as_slice(),
            [
                Some(rustls::HandshakeKind::Full),
                Some(rustls::HandshakeKind::Full)
            ]
        ),
        "both connections make a full handshake, got: {kinds:?}"
    );
}
