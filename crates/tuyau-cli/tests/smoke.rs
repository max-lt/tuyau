//! End-to-end smoke test: spin up TunnelServer + TunnelClient in-process and
//! verify a successful handshake plus the M5a routing-table lifecycle.

use std::time::Duration;

use tempfile::TempDir;

use tuyau_client::{ClientConfig, TunnelClient};
use tuyau_server::{ClientEntry, HostnameEntry, ServerConfig, TlsMode, TunnelServer};

const TOKEN: [u8; 32] = [0x42; 32];

#[tokio::test]
async fn end_to_end_handshake() {
    let dir = TempDir::new().unwrap();

    let mut server_cfg = ServerConfig::new("127.0.0.1:0".parse().unwrap());
    server_cfg.tunnel_cert_dir = Some(dir.path().to_path_buf());
    server_cfg.clients = vec![ClientEntry::new("service-a", TOKEN)];
    server_cfg.hostnames = vec![HostnameEntry::new(
        "alpha.example.com",
        "service-a",
        TlsMode::Terminated,
    )];

    let server = TunnelServer::start(server_cfg).await.unwrap();
    let server_port = server.local_addr().unwrap().port();
    let fingerprint = server.cert_fingerprint();

    assert!(
        server.active_hostnames().is_empty(),
        "routing table should be empty before any client connects"
    );

    let client_cfg = ClientConfig::new(
        format!("127.0.0.1:{server_port}"),
        fingerprint,
        TOKEN,
        "service-a",
    );

    let client = TunnelClient::connect(client_cfg)
        .await
        .expect("client should connect after a valid handshake");

    assert_eq!(
        server.active_hostnames(),
        vec!["alpha.example.com".to_string()],
        "routing table should be populated while the client is connected"
    );

    client.shutdown().await;

    // Server's cleanup runs asynchronously after observing conn.closed().
    for _ in 0..50 {
        if server.active_hostnames().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        server.active_hostnames().is_empty(),
        "routing table should clear after the client disconnects"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn example_configs_parse() {
    let server_toml = include_str!("../../../examples/server.toml");
    ServerConfig::from_toml_str(server_toml).expect("examples/server.toml must parse");

    let client_toml = include_str!("../../../examples/client.toml");
    ClientConfig::from_toml_str(client_toml).expect("examples/client.toml must parse");
}
