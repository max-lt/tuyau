//! Mutual TLS per host: a host with `client_ca` asks for a client cert signed
//! by that CA, and tells its HTTP upstream who the client is.

#![cfg(feature = "mtls")]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Bytes;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

use tuyau_server::{
    ClientAuth, ClientCaEntry, ConfigError, ServerConfig, ServerError, TlsMode, TunnelServer,
    UpstreamEntry,
};

const HEADERS: [&str; 5] = [
    "x-client-cert-verified",
    "x-client-cert-subject",
    "x-client-cert-issuer",
    "x-client-cert-serial",
    "x-client-cert-fingerprint",
];

/// A CA in `dir`, and a client cert it signs for `CN=laptop`.
struct Pki {
    ca_file: PathBuf,
    laptop: CertificateDer<'static>,
    laptop_key: rcgen::KeyPair,
}

fn pki(dir: &Path, name: &str) -> Pki {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, format!("{name} root"));
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let ca_file = dir.join(format!("{name}.pem"));
    std::fs::write(&ca_file, ca.pem()).unwrap();

    let laptop_key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "laptop");
    params.serial_number = Some(rcgen::SerialNumber::from(vec![0x2a]));
    let laptop = params.signed_by(&laptop_key, &ca, &ca_key).unwrap();

    Pki {
        ca_file,
        laptop: laptop.der().clone(),
        laptop_key,
    }
}

/// An h1 backend that answers its `X-Client-Cert-*` headers, `|`-separated,
/// `-` for a missing one.
async fn spawn_cert_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = hyper::service::service_fn(
                    |req: hyper::Request<hyper::body::Incoming>| async move {
                        let body: Vec<String> = HEADERS
                            .iter()
                            .map(|name| {
                                req.headers()
                                    .get(*name)
                                    .map_or("-".into(), |v| v.to_str().unwrap().to_string())
                            })
                            .collect();
                        Ok::<_, hyper::Error>(hyper::Response::new(Full::new(Bytes::from(
                            body.join("|"),
                        ))))
                    },
                );
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), service)
                    .await
                    .ok();
            });
        }
    });
    addr
}

async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok(n) = tcp.read(&mut buf).await {
                    if n == 0 || tcp.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

fn mutual(
    host: &str,
    backend: SocketAddr,
    tls_mode: TlsMode,
    auth: Option<ClientAuth>,
) -> UpstreamEntry {
    UpstreamEntry {
        client_ca: Some("home".into()),
        client_auth: auth,
        ..UpstreamEntry::tcp(host, backend, tls_mode)
    }
}

async fn start(dir: &Path, ca_file: PathBuf, upstreams: Vec<UpstreamEntry>) -> TunnelServer {
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        public_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        tunnel_cert_dir: Some(dir.to_path_buf()),
        upstreams,
        client_cas: vec![ClientCaEntry {
            name: "home".into(),
            cert_file: ca_file,
        }],
        ..Default::default()
    };
    TunnelServer::start(cfg).await.unwrap()
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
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
        cert: &CertificateDer<'_>,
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

fn connector(alpn: &[u8], cert: Option<&Pki>) -> TlsConnector {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(provider)));
    let mut tls = match cert {
        Some(pki) => {
            let key = PrivateKeyDer::try_from(pki.laptop_key.serialize_der()).unwrap();
            builder
                .with_client_auth_cert(vec![pki.laptop.clone()], key)
                .unwrap()
        }
        None => builder.with_no_client_auth(),
    };
    if !alpn.is_empty() {
        tls.alpn_protocols = vec![alpn.to_vec()];
    }
    TlsConnector::from(Arc::new(tls))
}

/// GET / on `sni` with `cert` and `headers`: what the backend saw, or `None`
/// when the connection fails.
async fn backend_saw(
    public: SocketAddr,
    sni: &str,
    alpn: &[u8],
    cert: Option<&Pki>,
    headers: &[(&str, &str)],
) -> Option<String> {
    let tcp = TcpStream::connect(public).await.unwrap();
    let name = ServerName::try_from(sni.to_string()).unwrap();
    let tls = connector(alpn, cert).connect(name, tcp).await.ok()?;
    let io = TokioIo::new(tls);

    let mut req = hyper::Request::builder().uri(format!("https://{sni}/"));
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    if alpn != b"h2" {
        req = req.header("host", sni);
    }
    let req = req.body(Empty::<Bytes>::new()).unwrap();

    let resp = tokio::time::timeout(Duration::from_secs(5), async {
        if alpn == b"h2" {
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                    .await
                    .ok()?;
            tokio::spawn(conn);
            sender.send_request(req).await.ok()
        } else {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.ok()?;
            tokio::spawn(conn);
            sender.send_request(req).await.ok()
        }
    })
    .await
    .ok()??;

    let body = resp.into_body().collect().await.ok()?.to_bytes();
    Some(String::from_utf8(body.to_vec()).unwrap())
}

/// Whether "ping" sent to `sni` with `cert`, without ALPN, comes back.
async fn echoes(public: SocketAddr, sni: &str, cert: Option<&Pki>) -> bool {
    let tcp = TcpStream::connect(public).await.unwrap();
    let name = ServerName::try_from(sni.to_string()).unwrap();
    let Ok(mut stream) = connector(b"", cert).connect(name, tcp).await else {
        return false;
    };
    if stream.write_all(b"ping").await.is_err() || stream.flush().await.is_err() {
        return false;
    }
    let mut buf = [0u8; 4];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf)).await;
    matches!(read, Ok(Ok(_))) && &buf == b"ping"
}

#[tokio::test]
async fn test_a_required_host_tells_the_upstream_who_the_client_is() {
    let dir = tempfile::TempDir::new().unwrap();
    let home = pki(dir.path(), "home");
    let backend = spawn_cert_backend().await;
    let upstream = mutual("app.test", backend, TlsMode::Terminated, None);
    let server = start(dir.path(), home.ca_file.clone(), vec![upstream]).await;
    let public = server.public_local_addr().unwrap();

    let fingerprint = hex::encode(Sha256::digest(&home.laptop));
    let expected = format!("SUCCESS|CN=laptop|CN=home root|2a|{fingerprint}");
    for alpn in [b"http/1.1".as_slice(), b"h2", b""] {
        let saw = backend_saw(public, "app.test", alpn, Some(&home), &[]).await;
        assert_eq!(saw.as_deref(), Some(expected.as_str()), "{alpn:?}");
    }
    server.shutdown().await;
}

#[tokio::test]
async fn test_a_required_host_closes_a_client_without_a_good_cert() {
    let dir = tempfile::TempDir::new().unwrap();
    let home = pki(dir.path(), "home");
    let stranger = pki(dir.path(), "stranger");
    let backend = spawn_cert_backend().await;
    let upstream = mutual("app.test", backend, TlsMode::Terminated, None);
    let server = start(dir.path(), home.ca_file.clone(), vec![upstream]).await;
    let public = server.public_local_addr().unwrap();

    for alpn in [b"http/1.1".as_slice(), b"h2"] {
        let no_cert = backend_saw(public, "app.test", alpn, None, &[]).await;
        let other_ca = backend_saw(public, "app.test", alpn, Some(&stranger), &[]).await;

        assert_eq!(no_cert, None, "{alpn:?}");
        assert_eq!(other_ca, None, "{alpn:?}");
    }
    server.shutdown().await;
}

#[tokio::test]
async fn test_an_optional_host_lets_a_client_without_a_cert_in() {
    let dir = tempfile::TempDir::new().unwrap();
    let home = pki(dir.path(), "home");
    let backend = spawn_cert_backend().await;
    let upstream = mutual(
        "app.test",
        backend,
        TlsMode::Terminated,
        Some(ClientAuth::Optional),
    );
    let server = start(dir.path(), home.ca_file.clone(), vec![upstream]).await;
    let public = server.public_local_addr().unwrap();

    let forged = [
        ("x-client-cert-verified", "SUCCESS"),
        ("x-client-cert-subject", "CN=admin"),
    ];
    let saw = backend_saw(public, "app.test", b"http/1.1", None, &forged).await;

    assert_eq!(saw.as_deref(), Some("NONE|-|-|-|-"));
    server.shutdown().await;
}

#[tokio::test]
async fn test_a_host_without_client_ca_drops_the_headers_of_the_client() {
    let dir = tempfile::TempDir::new().unwrap();
    let home = pki(dir.path(), "home");
    let backend = spawn_cert_backend().await;
    let upstream = UpstreamEntry::tcp("plain.test", backend, TlsMode::Terminated);
    let server = start(dir.path(), home.ca_file.clone(), vec![upstream]).await;
    let public = server.public_local_addr().unwrap();

    let forged = [
        ("x-client-cert-verified", "SUCCESS"),
        ("x-client-cert-fingerprint", "00"),
    ];
    for alpn in [b"http/1.1".as_slice(), b"h2"] {
        let saw = backend_saw(public, "plain.test", alpn, None, &forged).await;
        assert_eq!(saw.as_deref(), Some("-|-|-|-|-"), "{alpn:?}");
    }
    server.shutdown().await;
}

#[tokio::test]
async fn test_a_tls_offload_host_checks_the_cert_too() {
    let dir = tempfile::TempDir::new().unwrap();
    let home = pki(dir.path(), "home");
    let upstream = mutual("db.test", spawn_echo().await, TlsMode::TlsOffload, None);
    let server = start(dir.path(), home.ca_file.clone(), vec![upstream]).await;
    let public = server.public_local_addr().unwrap();

    assert!(echoes(public, "db.test", Some(&home)).await);
    assert!(!echoes(public, "db.test", None).await);
    server.shutdown().await;
}

#[tokio::test]
async fn test_a_reload_without_client_ca_opens_the_host() {
    let dir = tempfile::TempDir::new().unwrap();
    let home = pki(dir.path(), "home");
    let backend = spawn_cert_backend().await;
    let upstream = mutual("app.test", backend, TlsMode::Terminated, None);
    let server = start(dir.path(), home.ca_file.clone(), vec![upstream]).await;
    let public = server.public_local_addr().unwrap();
    assert_eq!(
        backend_saw(public, "app.test", b"http/1.1", None, &[]).await,
        None
    );

    let cfg = ServerConfig {
        listen_addr: server.local_addr().unwrap(),
        public_listen_addr: Some(public),
        tunnel_cert_dir: Some(dir.path().to_path_buf()),
        upstreams: vec![UpstreamEntry::tcp("app.test", backend, TlsMode::Terminated)],
        ..Default::default()
    };
    server.reload(cfg).unwrap();
    let saw = backend_saw(public, "app.test", b"http/1.1", None, &[]).await;

    assert_eq!(saw.as_deref(), Some("-|-|-|-|-"));
    server.shutdown().await;
}

fn config_with(upstream: UpstreamEntry, client_cas: Vec<ClientCaEntry>) -> ServerConfig {
    ServerConfig {
        upstreams: vec![upstream],
        client_cas,
        ..Default::default()
    }
}

fn home(cert_file: &str) -> ClientCaEntry {
    ClientCaEntry {
        name: "home".into(),
        cert_file: cert_file.into(),
    }
}

#[test]
fn test_the_config_refuses_a_client_ca_it_cannot_use() {
    let backend = "127.0.0.1:1".parse().unwrap();
    let unknown = config_with(mutual("a.test", backend, TlsMode::Terminated, None), vec![]);
    let passthrough = config_with(
        mutual("a.test", backend, TlsMode::Passthrough, None),
        vec![home("/ca.pem")],
    );
    let auth_alone = config_with(
        UpstreamEntry {
            client_auth: Some(ClientAuth::Optional),
            ..UpstreamEntry::tcp("a.test", backend, TlsMode::Terminated)
        },
        vec![],
    );
    let twice = config_with(
        UpstreamEntry::tcp("a.test", backend, TlsMode::Terminated),
        vec![home("/a.pem"), home("/b.pem")],
    );

    assert!(matches!(
        unknown.validate(),
        Err(ConfigError::UnknownClientCa { .. })
    ));
    assert!(matches!(
        passthrough.validate(),
        Err(ConfigError::ClientCaPassthrough(_))
    ));
    assert!(matches!(
        auth_alone.validate(),
        Err(ConfigError::ClientAuthWithoutCa(_))
    ));
    assert!(matches!(
        twice.validate(),
        Err(ConfigError::DuplicateClientCa(_))
    ));
}

#[tokio::test]
async fn test_a_client_ca_file_that_does_not_load_fails_the_start() {
    let dir = tempfile::TempDir::new().unwrap();
    let missing = dir.path().join("missing.pem");
    let backend = "127.0.0.1:1".parse().unwrap();
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        public_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        tunnel_cert_dir: Some(dir.path().to_path_buf()),
        upstreams: vec![mutual("a.test", backend, TlsMode::Terminated, None)],
        client_cas: vec![ClientCaEntry {
            name: "home".into(),
            cert_file: missing,
        }],
        ..Default::default()
    };

    let err = TunnelServer::start(cfg).await.err().unwrap();

    assert!(matches!(err, ServerError::Cert(_)), "{err}");
}

#[test]
fn test_the_toml_takes_client_cas_and_client_auth() {
    let toml = r#"
        listen_addr = "127.0.0.1:0"

        [[client_cas]]
        name = "home"
        cert_file = "/etc/tuyau/home-root.pem"

        [[upstreams]]
        host = "admin.example.com"
        local_addr = "127.0.0.1:3110"
        tls_mode = "terminated"
        client_ca = "home"
        client_auth = "optional"
    "#;

    let cfg = ServerConfig::from_toml_str(toml).unwrap();

    cfg.validate().unwrap();
    assert_eq!(cfg.client_cas[0].name, "home");
    assert_eq!(cfg.upstreams[0].client_ca.as_deref(), Some("home"));
    assert_eq!(cfg.upstreams[0].client_auth, Some(ClientAuth::Optional));
}

#[cfg(feature = "dynamic")]
struct NoClients;

#[cfg(feature = "dynamic")]
#[tuyau_server::async_trait]
impl tuyau_server::RoutingBackend for NoClients {
    async fn admit(&self, _token: &[u8; 32]) -> Option<tuyau_server::ClientGrant> {
        None
    }
}

/// A terminated host of the embedder, with no tunnel: past the handshake it
/// gets the 502 page.
#[cfg(feature = "dynamic")]
#[tokio::test]
async fn test_an_embedder_sets_the_client_cas_and_the_host_that_asks_for_one() {
    let dir = tempfile::TempDir::new().unwrap();
    let home = pki(dir.path(), "home");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        public_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        tunnel_cert_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let server = TunnelServer::start_with(Arc::new(NoClients), cfg)
        .await
        .unwrap();
    let public = server.public_local_addr().unwrap();
    server.set_terminated_domains(vec![tuyau_server::TerminatedHost {
        host: "app.test".into(),
        client_ca: Some("home".into()),
        ..Default::default()
    }]);

    // No CA of that name yet: refused, cert or not
    let unknown_ca = backend_saw(public, "app.test", b"http/1.1", Some(&home), &[]).await;
    server
        .set_client_cas(vec![ClientCaEntry {
            name: "home".into(),
            cert_file: home.ca_file.clone(),
        }])
        .unwrap();
    let with_cert = backend_saw(public, "app.test", b"http/1.1", Some(&home), &[]).await;
    let no_cert = backend_saw(public, "app.test", b"http/1.1", None, &[]).await;

    assert_eq!(unknown_ca, None);
    assert!(
        with_cert.is_some_and(|page| page.contains("502")),
        "the 502 page"
    );
    assert_eq!(no_cert, None);
    server.shutdown().await;
}
