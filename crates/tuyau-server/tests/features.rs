//! A build reports its optional parts, and refuses a config that needs one it
//! does not have.

use tuyau_server::TunnelServer;

#[test]
fn test_the_capabilities_follow_the_features() {
    let capabilities = TunnelServer::capabilities();

    assert_eq!(capabilities.mutual_tls, cfg!(feature = "mtls"));
    assert_eq!(
        capabilities.proxy_protocol,
        cfg!(feature = "proxy-protocol")
    );
}

#[cfg(not(feature = "mtls"))]
#[test]
fn test_without_mtls_a_client_ca_is_refused() {
    let toml = r#"
        listen_addr = "127.0.0.1:0"

        [[client_cas]]
        name = "home"
        cert_file = "/etc/tuyau/home-root.pem"

        [[upstreams]]
        host = "admin.example.com"
        local_addr = "127.0.0.1:3110"
        client_ca = "home"
    "#;

    let err = tuyau_server::ServerConfig::from_toml_str(toml)
        .unwrap()
        .validate()
        .unwrap_err();

    assert!(err.to_string().contains("`mtls` feature"), "{err}");
}

#[cfg(not(feature = "proxy-protocol"))]
#[test]
fn test_without_proxy_protocol_the_setting_is_refused() {
    let cfg = tuyau_server::ServerConfig {
        upstreams: vec![tuyau_server::UpstreamEntry {
            proxy_protocol: Some(tuyau_server::ProxyProtocol::V2),
            ..tuyau_server::UpstreamEntry::tcp(
                "imap.example.com",
                "127.0.0.1:10993".parse().unwrap(),
                tuyau_server::TlsMode::Passthrough,
            )
        }],
        ..Default::default()
    };

    let err = cfg.validate().unwrap_err();

    assert!(
        err.to_string().contains("`proxy-protocol` feature"),
        "{err}"
    );
}

#[cfg(not(feature = "smtp"))]
#[test]
fn test_without_smtp_a_listener_is_refused() {
    let cfg = tuyau_server::ServerConfig {
        listeners: vec![tuyau_server::ListenerEntry {
            name: "mx".into(),
            server_name: "mx.example.com".into(),
            ..Default::default()
        }],
        upstreams: vec![tuyau_server::UpstreamEntry::tcp(
            "example.com",
            "127.0.0.1:2525".parse().unwrap(),
            tuyau_server::TlsMode::Terminated,
        )],
        ..Default::default()
    };

    let err = cfg.validate().unwrap_err();

    assert!(err.to_string().contains("`smtp` feature"), "{err}");
}
