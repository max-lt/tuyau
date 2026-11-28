//! A domain of an SMTP listener through a tunnel: the client takes the
//! stream to the ingress rule of the listener, not to the one of the public
//! listener.

use std::time::Duration;

use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use tuyau_client::{ClientConfig, IngressRule, TunnelClient};
use tuyau_server::{ClientEntry, HostnameEntry, ListenerEntry, ServerConfig, TunnelServer};

const TOKEN: [u8; 32] = [0x42; 32];

/// A target that greets, accepts each command, and returns what it got.
async fn target(listener: TcpListener) -> String {
    let (stream, _) = listener.accept().await.unwrap();
    let mut stream = BufReader::new(stream);
    stream.get_mut().write_all(b"220 home\r\n").await.unwrap();

    let mut seen = String::new();
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await.unwrap() == 0 || line == "QUIT\r\n" {
            return seen;
        }
        seen.push_str(&line);
        stream.get_mut().write_all(b"250 OK\r\n").await.unwrap();
    }
}

async fn reply(stream: &mut BufReader<TcpStream>) -> String {
    let mut reply = String::new();
    loop {
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        reply.push_str(&line);
        if line.as_bytes().get(3) != Some(&b'-') {
            return reply;
        }
    }
}

#[tokio::test]
async fn test_a_mail_domain_reaches_the_ingress_rule_of_its_listener() {
    let dir = TempDir::new().unwrap();
    let host = |listener: Option<&str>| HostnameEntry {
        host: "example.com".into(),
        client: "service-a".into(),
        listener: listener.map(str::to_owned),
        ..Default::default()
    };
    let config = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        public_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        tunnel_cert_dir: Some(dir.path().to_path_buf()),
        clients: vec![ClientEntry {
            name: "service-a".into(),
            token: TOKEN,
            ..Default::default()
        }],
        hostnames: vec![host(None), host(Some("mx"))],
        listeners: vec![ListenerEntry {
            name: "mx".into(),
            addr: "127.0.0.1:0".parse().unwrap(),
            server_name: "mx.example.com".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let server = TunnelServer::start(config).await.unwrap();

    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mail = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ingress = vec![
        IngressRule {
            host: "example.com".into(),
            local_addr: web.local_addr().unwrap().to_string(),
            ..Default::default()
        },
        IngressRule {
            host: "example.com".into(),
            local_addr: mail.local_addr().unwrap().to_string(),
            listener: Some("mx".into()),
        },
    ];
    let tunnel = TunnelClient::connect(ClientConfig {
        server_addr: server.local_addr().unwrap().to_string(),
        server_cert_fingerprint_sha256: server.cert_fingerprint(),
        token: TOKEN,
        client_name: "service-a".into(),
        ingress,
    })
    .await
    .unwrap();
    tokio::spawn(async move { tunnel.serve().await });
    let seen = tokio::spawn(target(mail));

    let stream = TcpStream::connect(server.listener_addr("mx").unwrap())
        .await
        .unwrap();
    let mut client = BufReader::new(stream);
    reply(&mut client).await;
    for command in [
        "EHLO sender.org\r\n",
        "MAIL FROM:<a@sender.org>\r\n",
        "RCPT TO:<b@example.com>\r\n",
    ] {
        client
            .get_mut()
            .write_all(command.as_bytes())
            .await
            .unwrap();
        assert!(reply(&mut client).await.starts_with("250"), "{command}");
    }
    client.get_mut().write_all(b"QUIT\r\n").await.unwrap();

    let seen = tokio::time::timeout(Duration::from_secs(5), seen)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        seen,
        "EHLO sender.org\r\nMAIL FROM:<a@sender.org>\r\nRCPT TO:<b@example.com>\r\n"
    );
}
