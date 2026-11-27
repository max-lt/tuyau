use async_trait::async_trait;
use parking_lot::RwLock;
use subtle::ConstantTimeEq;

use crate::config::{Balance, ClientEntry, HostnameEntry, ProxyProtocol, ServerConfig, TlsMode};

/// What the core needs to admit a client tunnel: who it is, how to balance
/// several tunnels of that identity, and which hostnames it serves.
#[derive(Debug, Clone, Default)]
pub struct ClientGrant {
    pub client_name: String,
    pub balance: Balance,
    pub hostnames: Vec<GrantedHost>,
}

/// One hostname of a [`ClientGrant`], with how the core serves it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantedHost {
    pub host: String,
    pub tls_mode: TlsMode,
    /// As `proxy_protocol` of [`HostnameEntry`]. The core writes the header at
    /// the start of the tunnel stream, so the client passes it to its upstream.
    /// Ignored in `terminated` mode, except on a listener.
    pub proxy_protocol: Option<ProxyProtocol>,
    /// As `listener` of [`HostnameEntry`]: the route takes the connections of
    /// this listener; `None` for the public one.
    pub listener: Option<String>,
}

/// The core's sole policy input. The server calls [`RoutingBackend::admit`] when
/// a client tunnel connects; on `Some(grant)` it installs the granted routes and
/// forwards public users to that tunnel by SNI. The core knows nothing else
/// about identity or authorization.
///
/// Two implementations: [`StaticBackend`] (config-file / `server.toml`, the
/// self-host mode) and — once the `dynamic` feature exposes [`crate`] for
/// embedding — whatever the embedder (e.g. a managed control plane) injects.
#[async_trait]
pub trait RoutingBackend: Send + Sync {
    /// Decide whether a tunnel presenting `token` is admitted, and if so what it
    /// serves. `None` rejects the connection.
    async fn admit(&self, token: &[u8; 32]) -> Option<ClientGrant>;
}

/// Static, config-backed backend — the historical behaviour. The server config
/// is the source of truth for token → client and client → hostnames.
pub struct StaticBackend {
    config: RwLock<StaticConfig>,
}

struct StaticConfig {
    clients: Vec<ClientEntry>,
    hostnames: Vec<HostnameEntry>,
}

impl StaticBackend {
    pub fn new(cfg: &ServerConfig) -> Self {
        Self {
            config: RwLock::new(StaticConfig::of(cfg)),
        }
    }

    /// Admit with the clients and hostnames of `cfg` from now on; a connected
    /// tunnel keeps its grant until it reconnects.
    pub(crate) fn replace(&self, cfg: &ServerConfig) {
        *self.config.write() = StaticConfig::of(cfg);
    }
}

#[async_trait]
impl RoutingBackend for StaticBackend {
    async fn admit(&self, token: &[u8; 32]) -> Option<ClientGrant> {
        self.config.read().grant(token)
    }
}

impl StaticConfig {
    fn of(cfg: &ServerConfig) -> Self {
        Self {
            clients: cfg.clients.clone(),
            hostnames: cfg.hostnames.clone(),
        }
    }

    fn grant(&self, token: &[u8; 32]) -> Option<ClientGrant> {
        // Constant-time comparison against every entry; the last match wins
        // (preserves the prior `match_token` behaviour).
        let mut matched: Option<&ClientEntry> = None;
        for c in &self.clients {
            if token.ct_eq(&c.token).into() {
                matched = Some(c);
            }
        }
        let client = matched?;

        let hostnames = self
            .hostnames
            .iter()
            .filter(|h| h.client == client.name)
            .map(|h| GrantedHost {
                host: h.host.clone(),
                tls_mode: h.tls_mode,
                proxy_protocol: h.proxy_protocol,
                listener: h.listener.clone(),
            })
            .collect();

        Some(ClientGrant {
            client_name: client.name.clone(),
            balance: client.balance,
            hostnames,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOK_A: [u8; 32] = [0xAA; 32];
    const TOK_B: [u8; 32] = [0xBB; 32];
    const TOK_C: [u8; 32] = [0xCC; 32];

    fn client(name: &str, token: [u8; 32], balance: Balance) -> ClientEntry {
        ClientEntry {
            name: name.into(),
            token,
            balance,
        }
    }

    fn host(h: &str, client: &str, mode: TlsMode) -> HostnameEntry {
        HostnameEntry {
            host: h.into(),
            client: client.into(),
            tls_mode: mode,
            ..Default::default()
        }
    }

    fn cfg(clients: Vec<ClientEntry>, hostnames: Vec<HostnameEntry>) -> ServerConfig {
        ServerConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            clients,
            hostnames,
            ..Default::default()
        }
    }

    fn backend(clients: Vec<ClientEntry>, hostnames: Vec<HostnameEntry>) -> StaticBackend {
        StaticBackend::new(&cfg(clients, hostnames))
    }

    #[tokio::test]
    async fn valid_token_is_admitted_with_its_name() {
        let b = backend(vec![client("a", TOK_A, Balance::LastWriteWins)], vec![]);
        let grant = b.admit(&TOK_A).await.expect("admitted");
        assert_eq!(grant.client_name, "a");
    }

    #[tokio::test]
    async fn unknown_token_is_rejected() {
        let b = backend(vec![client("a", TOK_A, Balance::LastWriteWins)], vec![]);
        assert!(b.admit(&TOK_B).await.is_none());
    }

    #[tokio::test]
    async fn empty_client_list_rejects_everything() {
        let b = backend(vec![], vec![]);
        assert!(b.admit(&TOK_A).await.is_none());
    }

    #[tokio::test]
    async fn token_off_by_one_byte_is_rejected() {
        let mut almost = TOK_A;
        almost[31] ^= 0x01;
        let b = backend(vec![client("a", TOK_A, Balance::LastWriteWins)], vec![]);
        assert!(b.admit(&almost).await.is_none());
    }

    #[tokio::test]
    async fn default_balance_is_propagated() {
        let b = backend(vec![client("a", TOK_A, Balance::default())], vec![]);
        let grant = b.admit(&TOK_A).await.unwrap();
        assert_eq!(grant.balance, Balance::LastWriteWins);
    }

    #[tokio::test]
    async fn round_robin_balance_is_propagated() {
        let b = backend(vec![client("a", TOK_A, Balance::RoundRobin)], vec![]);
        let grant = b.admit(&TOK_A).await.unwrap();
        assert_eq!(grant.balance, Balance::RoundRobin);
    }

    #[tokio::test]
    async fn hostnames_are_filtered_to_the_owning_client() {
        let b = backend(
            vec![
                client("a", TOK_A, Balance::LastWriteWins),
                client("b", TOK_B, Balance::LastWriteWins),
            ],
            vec![
                host("a1.example", "a", TlsMode::Terminated),
                host("b1.example", "b", TlsMode::Terminated),
                host("a2.example", "a", TlsMode::Terminated),
            ],
        );
        let grant = b.admit(&TOK_A).await.unwrap();
        let hosts: Vec<&str> = grant.hostnames.iter().map(|h| h.host.as_str()).collect();
        assert_eq!(hosts, vec!["a1.example", "a2.example"]);
    }

    #[tokio::test]
    async fn other_clients_hostnames_are_excluded() {
        let b = backend(
            vec![
                client("a", TOK_A, Balance::LastWriteWins),
                client("b", TOK_B, Balance::LastWriteWins),
            ],
            vec![host("b1.example", "b", TlsMode::Terminated)],
        );
        let grant = b.admit(&TOK_A).await.unwrap();
        assert!(grant.hostnames.is_empty(), "a owns no hostnames");
    }

    #[tokio::test]
    async fn tls_mode_is_preserved_per_hostname() {
        let b = backend(
            vec![client("a", TOK_A, Balance::LastWriteWins)],
            vec![
                host("term.example", "a", TlsMode::Terminated),
                host("pass.example", "a", TlsMode::Passthrough),
            ],
        );
        let grant = b.admit(&TOK_A).await.unwrap();
        assert_eq!(
            grant.hostnames,
            vec![
                GrantedHost {
                    host: "term.example".into(),
                    tls_mode: TlsMode::Terminated,
                    ..Default::default()
                },
                GrantedHost {
                    host: "pass.example".into(),
                    tls_mode: TlsMode::Passthrough,
                    ..Default::default()
                },
            ]
        );
    }

    #[tokio::test]
    async fn client_without_hostnames_is_still_admitted() {
        let b = backend(vec![client("a", TOK_A, Balance::LastWriteWins)], vec![]);
        let grant = b.admit(&TOK_A).await.expect("admitted");
        assert_eq!(grant.client_name, "a");
        assert!(grant.hostnames.is_empty());
    }

    #[tokio::test]
    async fn multiple_clients_resolve_independently() {
        let b = backend(
            vec![
                client("a", TOK_A, Balance::LastWriteWins),
                client("b", TOK_B, Balance::RoundRobin),
            ],
            vec![
                host("a.example", "a", TlsMode::Terminated),
                host("b.example", "b", TlsMode::Passthrough),
            ],
        );
        let ga = b.admit(&TOK_A).await.unwrap();
        assert_eq!(ga.client_name, "a");
        assert_eq!(ga.balance, Balance::LastWriteWins);
        assert_eq!(
            ga.hostnames,
            vec![GrantedHost {
                host: "a.example".into(),
                tls_mode: TlsMode::Terminated,
                ..Default::default()
            }]
        );

        let gb = b.admit(&TOK_B).await.unwrap();
        assert_eq!(gb.client_name, "b");
        assert_eq!(gb.balance, Balance::RoundRobin);
        assert_eq!(
            gb.hostnames,
            vec![GrantedHost {
                host: "b.example".into(),
                tls_mode: TlsMode::Passthrough,
                ..Default::default()
            }]
        );

        assert!(b.admit(&TOK_C).await.is_none());
    }

    #[tokio::test]
    async fn duplicate_token_last_entry_wins() {
        // Two entries share a token: the last one wins (documented behaviour).
        let b = backend(
            vec![
                client("first", TOK_A, Balance::LastWriteWins),
                client("second", TOK_A, Balance::RoundRobin),
            ],
            vec![
                host("first.example", "first", TlsMode::Terminated),
                host("second.example", "second", TlsMode::Terminated),
            ],
        );
        let grant = b.admit(&TOK_A).await.unwrap();
        assert_eq!(grant.client_name, "second");
        assert_eq!(grant.balance, Balance::RoundRobin);
        assert_eq!(
            grant.hostnames,
            vec![GrantedHost {
                host: "second.example".into(),
                tls_mode: TlsMode::Terminated,
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn hostname_order_is_preserved() {
        let b = backend(
            vec![client("a", TOK_A, Balance::LastWriteWins)],
            vec![
                host("z.example", "a", TlsMode::Terminated),
                host("m.example", "a", TlsMode::Terminated),
                host("a.example", "a", TlsMode::Terminated),
            ],
        );
        let grant = b.admit(&TOK_A).await.unwrap();
        let hosts: Vec<&str> = grant.hostnames.iter().map(|h| h.host.as_str()).collect();
        assert_eq!(hosts, vec!["z.example", "m.example", "a.example"]);
    }

    #[tokio::test]
    async fn backend_snapshots_config_at_construction() {
        // new() clones; later mutating the source config must not affect it.
        let mut c = cfg(vec![client("a", TOK_A, Balance::LastWriteWins)], vec![]);
        let b = StaticBackend::new(&c);
        c.clients.clear();
        c.hostnames
            .push(host("late.example", "a", TlsMode::Terminated));
        let grant = b.admit(&TOK_A).await.expect("still admitted from snapshot");
        assert_eq!(grant.client_name, "a");
        assert!(
            grant.hostnames.is_empty(),
            "snapshot ignores later mutations"
        );
    }

    #[tokio::test]
    async fn a_grant_keeps_the_listener_of_a_hostname() {
        let mail = HostnameEntry {
            listener: Some("mx".into()),
            ..host("example.com", "a", TlsMode::Terminated)
        };
        let b = backend(
            vec![client("a", TOK_A, Balance::LastWriteWins)],
            vec![host("example.com", "a", TlsMode::Terminated), mail],
        );

        let grant = b.admit(&TOK_A).await.expect("admitted");

        let listeners: Vec<_> = grant
            .hostnames
            .iter()
            .map(|h| h.listener.as_deref())
            .collect();
        assert_eq!(listeners, [None, Some("mx")]);
    }
}
