//! A local upstream with `proxy_protocol` gets the PROXY protocol header of the
//! public client before the first byte of the connection.

#![cfg(feature = "proxy-protocol")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

use tuyau_server::{
    ConfigError, ProxyProtocol, ServerConfig, ServerError, TlsMode, TunnelServer, UpstreamEntry,
};

const TIMEOUT: Duration = Duration::from_secs(5);

/// A backend that sends the first `len` bytes of its first connection.
async fn spawn_capture(len: usize) -> (SocketAddr, oneshot::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut got = vec![0u8; len];
        stream.read_exact(&mut got).await.unwrap();
        tx.send(got).unwrap();
        // Keep the connection open until the test ends
        let _ = stream.read(&mut [0u8; 1]).await;
    });
    (addr, rx)
}

fn upstream(
    backend: SocketAddr,
    tls_mode: TlsMode,
    proxy_protocol: Option<ProxyProtocol>,
) -> UpstreamEntry {
    let mut upstream = UpstreamEntry::tcp("mail.example.com", backend, tls_mode);
    upstream.proxy_protocol = proxy_protocol;
    upstream
}

fn config(dir: &tempfile::TempDir, upstream: UpstreamEntry) -> ServerConfig {
    ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        public_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        tunnel_cert_dir: Some(dir.path().to_path_buf()),
        upstreams: vec![upstream],
        ..Default::default()
    }
}

#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn connector() -> TlsConnector {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(tls))
}

fn server_name() -> rustls::pki_types::ServerName<'static> {
    rustls::pki_types::ServerName::try_from("mail.example.com").unwrap()
}

#[tokio::test]
async fn test_a_passthrough_upstream_gets_a_v1_line_then_the_client_hello() {
    let dir = tempfile::TempDir::new().unwrap();
    // The ports are not known yet: read up to the 0x16 of the ClientHello
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        let mut byte = [0u8; 1];
        while got.last() != Some(&0x16) && got.len() < 108 {
            stream.read_exact(&mut byte).await.unwrap();
            got.push(byte[0]);
        }
        tx.send(got).unwrap();
        let _ = stream.read(&mut [0u8; 1]).await;
    });
    let server = TunnelServer::start(config(
        &dir,
        upstream(backend, TlsMode::Passthrough, Some(ProxyProtocol::V1)),
    ))
    .await
    .unwrap();
    let public = server.public_local_addr().unwrap();

    let tcp = TcpStream::connect(public).await.unwrap();
    let client = tcp.local_addr().unwrap();
    // The backend never answers the handshake
    let handshake = tokio::spawn(async move { connector().connect(server_name(), tcp).await });
    let got = tokio::time::timeout(TIMEOUT, rx).await.unwrap().unwrap();

    let line = format!(
        "PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\r\n",
        client.port(),
        public.port()
    );
    assert_eq!(&got[..got.len() - 1], line.as_bytes());
    assert_eq!(
        got.last(),
        Some(&0x16),
        "the ClientHello follows the header"
    );
    handshake.abort();
    server.shutdown().await;
}

#[tokio::test]
async fn test_a_tls_offload_upstream_gets_a_v2_header_then_the_plaintext() {
    let payload = b"EHLO client.example.org\r\n";
    let (backend, rx) = spawn_capture(28 + payload.len()).await;
    let dir = tempfile::TempDir::new().unwrap();
    let server = TunnelServer::start(config(
        &dir,
        upstream(backend, TlsMode::TlsOffload, Some(ProxyProtocol::V2)),
    ))
    .await
    .unwrap();
    let public = server.public_local_addr().unwrap();

    let tcp = TcpStream::connect(public).await.unwrap();
    let client = tcp.local_addr().unwrap();
    let mut tls = connector().connect(server_name(), tcp).await.unwrap();
    tls.write_all(payload).await.unwrap();
    tls.flush().await.unwrap();
    let got = tokio::time::timeout(TIMEOUT, rx).await.unwrap().unwrap();

    let mut header = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    header.extend_from_slice(&[0x21, 0x11, 0, 12]);
    header.extend_from_slice(&[127, 0, 0, 1, 127, 0, 0, 1]);
    header.extend_from_slice(&client.port().to_be_bytes());
    header.extend_from_slice(&public.port().to_be_bytes());
    assert_eq!(&got[..28], header.as_slice());
    assert_eq!(&got[28..], payload);
    server.shutdown().await;
}

#[tokio::test]
async fn test_an_upstream_without_proxy_protocol_gets_the_client_hello_first() {
    let (backend, rx) = spawn_capture(1).await;
    let dir = tempfile::TempDir::new().unwrap();
    let server = TunnelServer::start(config(&dir, upstream(backend, TlsMode::Passthrough, None)))
        .await
        .unwrap();
    let public = server.public_local_addr().unwrap();

    let tcp = TcpStream::connect(public).await.unwrap();
    let handshake = tokio::spawn(async move { connector().connect(server_name(), tcp).await });
    let got = tokio::time::timeout(TIMEOUT, rx).await.unwrap().unwrap();

    assert_eq!(got, [0x16]);
    handshake.abort();
    server.shutdown().await;
}

#[tokio::test]
async fn test_a_terminated_upstream_refuses_proxy_protocol() {
    let dir = tempfile::TempDir::new().unwrap();
    let backend = "127.0.0.1:1".parse().unwrap();
    let cfg = config(
        &dir,
        upstream(backend, TlsMode::Terminated, Some(ProxyProtocol::V1)),
    );

    let err = TunnelServer::start(cfg).await.err().unwrap();

    assert!(
        matches!(
            err,
            ServerError::Config(ConfigError::ProxyProtocolTerminated(ref host)) if host == "mail.example.com"
        ),
        "{err}"
    );
}

#[test]
fn test_the_toml_takes_v1_and_v2() {
    let toml = r#"
        listen_addr = "127.0.0.1:0"

        [[upstreams]]
        host = "imap.example.com"
        local_addr = "127.0.0.1:10993"
        tls_mode = "passthrough"
        proxy_protocol = "v2"

        [[upstreams]]
        host = "pop.example.com"
        local_addr = "127.0.0.1:10995"
        tls_mode = "tls_offload"
        proxy_protocol = "v1"

        [[upstreams]]
        host = "web.example.com"
        local_addr = "127.0.0.1:8080"
    "#;

    let cfg = ServerConfig::from_toml_str(toml).unwrap();

    let versions: Vec<_> = cfg.upstreams.iter().map(|u| u.proxy_protocol).collect();
    assert_eq!(
        versions,
        [Some(ProxyProtocol::V2), Some(ProxyProtocol::V1), None]
    );
    cfg.validate().unwrap();
}

#[test]
fn test_the_toml_refuses_an_unknown_version() {
    let toml = r#"
        listen_addr = "127.0.0.1:0"

        [[upstreams]]
        host = "imap.example.com"
        local_addr = "127.0.0.1:10993"
        tls_mode = "passthrough"
        proxy_protocol = "v3"
    "#;

    assert!(ServerConfig::from_toml_str(toml).is_err());
}
