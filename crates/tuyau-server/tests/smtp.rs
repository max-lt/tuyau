//! SMTP listeners: the first recipient of a transaction picks the target, and
//! the target gets the session of the client from its `EHLO`.

#![cfg(feature = "smtp")]

use std::net::SocketAddr;
use std::sync::Arc;

use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use tuyau_server::{
    ClientEntry, HostnameEntry, ListenerEntry, ProxyProtocol, ServerConfig, TlsMode, TunnelServer,
    UpstreamEntry,
};

/// A target that accepts every recipient but `reject@...`, and sends the
/// bytes of each connection on the channel when it closes.
async fn target() -> (SocketAddr, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();

    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            tokio::spawn(async move {
                let _ = tx.send(serve_target(stream).await);
            });
        }
    });
    (addr, rx)
}

async fn serve_target(stream: TcpStream) -> String {
    let mut stream = BufReader::new(stream);
    let mut seen = String::new();
    stream.get_mut().write_all(b"220 target\r\n").await.unwrap();

    let mut in_data = false;
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
            return seen;
        }
        seen.push_str(&line);

        let reply: &[u8] = match line.get(..4).unwrap_or_default() {
            _ if in_data && line == ".\r\n" => {
                in_data = false;
                b"250 2.0.0 queued\r\n"
            }
            _ if in_data => continue,
            "EHLO" => b"250-target\r\n250 PIPELINING\r\n",
            "RCPT" if line.contains("reject@") => b"550 5.1.1 no such user\r\n",
            "DATA" => {
                in_data = true;
                b"354 go on\r\n"
            }
            "QUIT" => {
                let _ = stream.get_mut().write_all(b"221 bye\r\n").await;
                return seen;
            }
            _ if line.starts_with("PROXY ") => continue,
            _ => b"250 OK\r\n",
        };
        stream.get_mut().write_all(reply).await.unwrap();
    }
}

/// An SMTP client that reads a whole reply per command.
struct Client<S> {
    stream: BufReader<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    async fn reply(&mut self) -> String {
        let mut reply = String::new();
        loop {
            let mut line = String::new();
            assert!(
                self.stream.read_line(&mut line).await.unwrap() > 0,
                "{reply}"
            );
            reply.push_str(&line);
            if line.as_bytes().get(3) != Some(&b'-') {
                return reply;
            }
        }
    }

    async fn send(&mut self, command: &str) -> String {
        self.stream
            .get_mut()
            .write_all(command.as_bytes())
            .await
            .unwrap();
        self.reply().await
    }
}

async fn connect(addr: SocketAddr) -> Client<TcpStream> {
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut client = Client {
        stream: BufReader::new(stream),
    };
    assert_eq!(client.reply().await, "220 mx.example.com ESMTP\r\n");
    client
}

async fn start(
    hostnames: Vec<HostnameEntry>,
    upstreams: Vec<UpstreamEntry>,
) -> (TunnelServer, TempDir) {
    let dir = TempDir::new().unwrap();
    let config = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        tunnel_cert_dir: Some(dir.path().to_path_buf()),
        clients: vec![ClientEntry {
            name: "home".into(),
            token: [7; 32],
            ..Default::default()
        }],
        hostnames,
        upstreams,
        listeners: vec![ListenerEntry {
            name: "mx".into(),
            addr: "127.0.0.1:0".parse().unwrap(),
            server_name: "mx.example.com".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    (TunnelServer::start(config).await.unwrap(), dir)
}

fn on_mx(host: &str, addr: SocketAddr) -> UpstreamEntry {
    UpstreamEntry {
        listener: Some("mx".into()),
        ..UpstreamEntry::tcp(host, addr, TlsMode::Terminated)
    }
}

#[tokio::test]
async fn test_a_recipient_routes_the_session_of_the_client_to_its_target() {
    let (addr, mut seen) = target().await;
    let proxied = UpstreamEntry {
        proxy_protocol: Some(ProxyProtocol::V1),
        ..on_mx("example.com", addr)
    };
    let (server, _dir) = start(vec![], vec![proxied]).await;
    let mut client = connect(server.listener_addr("mx").unwrap()).await;

    assert!(
        client
            .send("EHLO sender.org\r\n")
            .await
            .contains("250 STARTTLS")
    );
    assert_eq!(
        client.send("MAIL FROM:<a@sender.org>\r\n").await,
        "250 2.1.0 OK\r\n"
    );
    assert_eq!(
        client.send("RCPT TO:<b@Example.com>\r\n").await,
        "250 OK\r\n"
    );
    assert_eq!(
        client.send("RCPT TO:<reject@example.com>\r\n").await,
        "550 5.1.1 no such user\r\n"
    );
    assert_eq!(client.send("DATA\r\n").await, "354 go on\r\n");
    assert_eq!(
        client.send("Subject: hi\r\n\r\n..dot\r\n.\r\n").await,
        "250 2.0.0 queued\r\n"
    );
    assert_eq!(client.send("QUIT\r\n").await, "221 2.0.0 Bye\r\n");

    let seen = seen.recv().await.unwrap();
    let proxy = seen.lines().next().unwrap();
    assert!(
        proxy.starts_with("PROXY TCP4 127.0.0.1 127.0.0.1 "),
        "{seen}"
    );
    assert_eq!(
        seen.split_once("\r\n").unwrap().1,
        "EHLO sender.org\r\nMAIL FROM:<a@sender.org>\r\nRCPT TO:<b@Example.com>\r\n\
         RCPT TO:<reject@example.com>\r\nDATA\r\nSubject: hi\r\n\r\n..dot\r\n.\r\nQUIT\r\n"
    );
}

#[tokio::test]
async fn test_a_domain_without_a_route_is_refused_and_one_without_a_tunnel_waits() {
    let mail = HostnameEntry {
        host: "home.example.com".into(),
        client: "home".into(),
        listener: Some("mx".into()),
        ..Default::default()
    };
    let (addr, _seen) = target().await;
    let (server, _dir) = start(vec![mail], vec![on_mx("example.com", addr)]).await;
    let mut client = connect(server.listener_addr("mx").unwrap()).await;

    assert_eq!(
        client.send("MAIL FROM:<a@sender.org>\r\n").await,
        "503 5.5.1 Send EHLO first\r\n"
    );
    client.send("EHLO sender.org\r\n").await;
    client.send("MAIL FROM:<a@sender.org>\r\n").await;

    assert_eq!(
        client.send("RCPT TO:<b@other.org>\r\n").await,
        "550 5.7.1 Relay access denied\r\n"
    );
    assert!(
        client
            .send("RCPT TO:<b@home.example.com>\r\n")
            .await
            .starts_with("451 4.4.1 ")
    );
    assert_eq!(
        client.send("DATA\r\n").await,
        "554 5.5.1 No valid recipients\r\n"
    );
}

#[tokio::test]
async fn test_a_recipient_of_another_target_waits_for_its_own_transaction() {
    let (one, mut seen_one) = target().await;
    let (two, mut seen_two) = target().await;
    let (server, _dir) = start(vec![], vec![on_mx("one.org", one), on_mx("*", two)]).await;
    let mut client = connect(server.listener_addr("mx").unwrap()).await;

    client.send("EHLO sender.org\r\n").await;
    client.send("MAIL FROM:<a@sender.org>\r\n").await;
    assert_eq!(client.send("RCPT TO:<x@one.org>\r\n").await, "250 OK\r\n");
    assert!(
        client
            .send("RCPT TO:<y@two.org>\r\n")
            .await
            .starts_with("452 4.5.3 ")
    );
    client.send("DATA\r\n").await;
    client.send("one\r\n.\r\n").await;

    client.send("MAIL FROM:<a@sender.org>\r\n").await;
    assert_eq!(client.send("RCPT TO:<y@two.org>\r\n").await, "250 OK\r\n");
    assert_eq!(client.send("RCPT TO:<z@three.org>\r\n").await, "250 OK\r\n");
    client.send("DATA\r\n").await;
    client.send("two\r\n.\r\n").await;
    client.send("QUIT\r\n").await;

    let one = seen_one.recv().await.unwrap();
    let two = seen_two.recv().await.unwrap();
    assert!(
        one.contains("RCPT TO:<x@one.org>\r\nDATA\r\none\r\n.\r\nQUIT\r\n"),
        "{one}"
    );
    assert!(!one.contains("two.org"), "{one}");
    assert_eq!(
        two,
        "EHLO sender.org\r\nMAIL FROM:<a@sender.org>\r\nRCPT TO:<y@two.org>\r\n\
         RCPT TO:<z@three.org>\r\nDATA\r\ntwo\r\n.\r\nQUIT\r\n"
    );
}

#[tokio::test]
async fn test_a_bare_lf_in_a_message_closes_the_session() {
    let (addr, mut seen) = target().await;
    let (server, _dir) = start(vec![], vec![on_mx("example.com", addr)]).await;
    let mut client = connect(server.listener_addr("mx").unwrap()).await;

    client.send("EHLO sender.org\r\n").await;
    client.send("MAIL FROM:<a@sender.org>\r\n").await;
    client.send("RCPT TO:<b@example.com>\r\n").await;
    client.send("DATA\r\n").await;

    let smuggled = "a\n.\nMAIL FROM:<x@evil.org>\r\nRCPT TO:<c@example.com>\r\n";
    assert_eq!(
        client.send(smuggled).await,
        "554 5.5.2 Bare CR or LF in the message\r\n"
    );

    let seen = seen.recv().await.unwrap();
    assert!(!seen.contains("evil.org"), "{seen}");
}

#[derive(Debug)]
struct AcceptAny;

impl ServerCertVerifier for AcceptAny {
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
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[tokio::test]
async fn test_starttls_serves_the_cert_of_the_server_name_without_sni() {
    let (addr, mut seen) = target().await;
    let (server, _dir) = start(vec![], vec![on_mx("example.com", addr)]).await;
    let mut client = connect(server.listener_addr("mx").unwrap()).await;

    client.send("EHLO sender.org\r\n").await;
    // Sent before the handshake: the listener drops it
    assert_eq!(
        client.send("STARTTLS\r\nMAIL FROM:<x@evil.org>\r\n").await,
        "220 2.0.0 Ready to start TLS\r\n"
    );

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    tls.enable_sni = false;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let name = ServerName::try_from("ignored.invalid").unwrap();
    let stream = connector
        .connect(name, client.stream.into_inner())
        .await
        .unwrap();

    let der = stream.get_ref().1.peer_certificates().unwrap()[0].to_vec();
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    let san = cert.subject_alternative_name().unwrap().unwrap();
    let names: Vec<String> = san
        .value
        .general_names
        .iter()
        .map(|n| n.to_string())
        .collect();
    assert_eq!(names, ["DNSName(mx.example.com)"]);

    let mut client = Client {
        stream: BufReader::new(stream),
    };
    let ehlo = client.send("EHLO sender.org\r\n").await;
    assert!(!ehlo.contains("STARTTLS"), "{ehlo}");
    assert_eq!(
        client.send("MAIL FROM:<a@sender.org>\r\n").await,
        "250 2.1.0 OK\r\n"
    );
    assert_eq!(
        client.send("RCPT TO:<b@example.com>\r\n").await,
        "250 OK\r\n"
    );
    client.send("QUIT\r\n").await;

    let seen = seen.recv().await.unwrap();
    assert!(!seen.contains("evil.org"), "{seen}");
}

/// Without a route on the public listener, the name of a listener still
/// takes a TLS-ALPN-01 challenge there.
#[tokio::test]
async fn test_the_public_listener_answers_the_acme_challenge_of_a_server_name() {
    let dir = TempDir::new().unwrap();
    let (addr, _seen) = target().await;
    let config = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        public_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        tunnel_cert_dir: Some(dir.path().to_path_buf()),
        upstreams: vec![on_mx("example.com", addr)],
        listeners: vec![ListenerEntry {
            name: "mx".into(),
            addr: "127.0.0.1:0".parse().unwrap(),
            server_name: "mx.example.com".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let server = TunnelServer::start(config).await.unwrap();

    let handshake = |alpn: &[u8]| {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth();
        tls.alpn_protocols = vec![alpn.to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
        let public = server.public_local_addr().unwrap();
        async move {
            let stream = TcpStream::connect(public).await.unwrap();
            let name = ServerName::try_from("mx.example.com").unwrap();
            connector.connect(name, stream).await
        }
    };

    let challenge = handshake(b"acme-tls/1").await.unwrap();
    assert_eq!(
        challenge.get_ref().1.alpn_protocol(),
        Some(&b"acme-tls/1"[..])
    );
    assert!(handshake(b"h2").await.is_err());
}
