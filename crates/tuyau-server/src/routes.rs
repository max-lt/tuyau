use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

// parking_lot locks DON'T poison: if a thread panics while holding a guard, the
// next acquirer still gets the lock (with whatever state was left — always a
// valid map, never UB). A std lock would poison and every later `.expect()`
// would panic, cascading one stray panic into "all routing dead" — which would
// take down everything this server fronts. Never reintroduce a poisoning lock here.
use parking_lot::RwLock;

use crate::backend::GrantedHost;
use crate::config::{Balance, HostnameEntry, ProxyProtocol, TlsMode, UpstreamEntry};

/// A single resolved tunnel route: the connection chosen to serve one public
/// connection, plus the metadata the public listener needs.
#[derive(Debug, Clone)]
pub struct RouteEntry {
    pub client_name: String,
    pub tls_mode: TlsMode,
    pub proxy_protocol: Option<ProxyProtocol>,
    pub conn: quinn::Connection,
}

/// The destination of a local upstream: a TCP address, a Unix socket path, or
/// the name of an internal listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamTarget {
    Tcp(SocketAddr),
    Unix(PathBuf),
    Internal(String),
}

/// Where a hostname's public traffic goes: a client tunnel, or a static local
/// upstream the server forwards to directly. Whether to terminate TLS is decided
/// separately, from the routing table's terminated set ([`RoutingTable::is_terminated`]).
#[derive(Debug, Clone)]
pub enum Route {
    Tunnel(RouteEntry),
    Local {
        target: UpstreamTarget,
        proxy_protocol: Option<ProxyProtocol>,
    },
}

/// A static local upstream resolved for a hostname (from [`UpstreamEntry`]).
#[derive(Debug, Clone)]
struct LocalUpstream {
    target: UpstreamTarget,
    tls_mode: TlsMode,
    proxy_protocol: Option<ProxyProtocol>,
}

/// The entry keys a lowercase `host` matches, most specific first: the host,
/// the wildcard of its parent (`*.example.com` for `a.example.com`), and the
/// catch-all `*`. A wildcard covers one label, as in TLS.
pub(crate) fn host_patterns(host: &str) -> Vec<String> {
    let mut patterns = vec![host.to_string()];

    if let Some((_, parent)) = host.split_once('.') {
        patterns.push(format!("*.{parent}"));
    }

    patterns.push("*".to_string());
    patterns
}

/// All tunnels currently serving one hostname. A hostname is owned by exactly
/// one client (identity) at a time: with `last-write-wins` there is ever only
/// one connection; with `round-robin` there may be several from the *same*
/// client (active-active), and `cursor` spreads public connections across them.
/// A grant from a different client takes the host over entirely (see `install`).
#[derive(Debug)]
struct HostRoutes {
    client_name: String,
    tls_mode: TlsMode,
    proxy_protocol: Option<ProxyProtocol>,
    conns: Vec<quinn::Connection>,
    cursor: AtomicUsize,
}

/// A route: its listener (`None` for the public one) and its lowercase host or
/// pattern.
type RouteKey = (Option<String>, String);

fn key(listener: Option<&str>, host: &str) -> RouteKey {
    (listener.map(str::to_owned), host.to_owned())
}

/// A listener terminates TLS and gives its routes the plaintext.
fn route_mode(tls_mode: TlsMode, listener: &Option<String>) -> TlsMode {
    match listener {
        Some(_) => TlsMode::TlsOffload,
        None => tls_mode,
    }
}

#[derive(Debug, Default)]
struct ConfigRoutes {
    /// Static local upstreams. An exact upstream takes precedence over tunnels
    /// in `lookup`; a `*.domain` or `*` upstream serves only hosts that no
    /// exact entry of its listener names.
    local: HashMap<RouteKey, LocalUpstream>,
    /// The config hostnames of the tunnels. Such a host never falls back to a
    /// wildcard upstream, also while no tunnel serves it.
    tunnel_hosts: HashSet<RouteKey>,
}

#[derive(Debug, Clone, Default)]
pub struct RoutingTable {
    inner: Arc<RwLock<HashMap<RouteKey, HostRoutes>>>,
    /// The routes of the config; a reload replaces them at once.
    config: Arc<RwLock<ConfigRoutes>>,
    /// Hostnames the server terminates TLS for — the KNOWN set (config + the
    /// dynamic seam). The public listener decides "terminate this SNI?" from
    /// this (so an ACME challenge / the cert is served regardless of whether a
    /// tunnel is currently routed), and the ACME domain list mirrors it. Holds
    /// BOTH `terminated` (HTTP) and `tls_offload` hostnames — both terminate TLS
    /// and need a cert; they differ only in what happens *after* termination.
    terminated: Arc<RwLock<HashSet<String>>>,
    /// The subset of terminated hostnames in `tls_offload` mode: after TLS
    /// termination the plaintext is byte-piped to the backend with no HTTP
    /// parsing (no h2 bridge, no HTTP 502). Config-only (static) — the dynamic
    /// seam provisions HTTP-terminated hosts and never touches this set, so a
    /// configured offload host survives a dynamic `set_terminated` replacement.
    offload: Arc<RwLock<HashSet<String>>>,
    /// The lowercase `server_name` of each listener. The public listener
    /// answers their TLS-ALPN-01 challenges.
    listener_names: Arc<HashSet<String>>,
}

impl RoutingTable {
    /// Build a table from config: static local upstreams + the terminated-set
    /// seed. Config validation guarantees each upstream names exactly one target;
    /// an entry with neither is defensively skipped. In dynamic mode `hostnames`
    /// is empty (the backend owns them) and the seam seeds the terminated set.
    pub fn from_config(hostnames: &[HostnameEntry], upstreams: &[UpstreamEntry]) -> Self {
        let (config, terminated, offload) = config_routes(hostnames, upstreams);

        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
            config: Arc::new(RwLock::new(config)),
            terminated: Arc::new(RwLock::new(terminated)),
            offload: Arc::new(RwLock::new(offload)),
            listener_names: Arc::default(),
        }
    }

    /// A restart changes the listeners, so a reload keeps their names.
    pub(crate) fn with_listener_names<'a>(mut self, names: impl Iterator<Item = &'a str>) -> Self {
        self.listener_names = Arc::new(names.map(str::to_ascii_lowercase).collect());
        self
    }

    pub(crate) fn is_listener_name(&self, host: &str) -> bool {
        self.listener_names.contains(&host.to_ascii_lowercase())
    }

    /// Replace the routes of the config. Tunnels keep the routes they hold until
    /// they reconnect. `Terminated::Replace` also resets the terminated set to
    /// the config; `Terminated::Extend` adds to it, for the dynamic seam to set
    /// the rest.
    pub fn replace_config(
        &self,
        hostnames: &[HostnameEntry],
        upstreams: &[UpstreamEntry],
        seed: Terminated,
    ) {
        let (config, terminated, offload) = config_routes(hostnames, upstreams);

        *self.config.write() = config;
        *self.offload.write() = offload;

        match seed {
            Terminated::Replace => *self.terminated.write() = terminated,
            Terminated::Extend => self.terminated.write().extend(terminated),
        }
    }
}

/// How a config reload changes the terminated set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Terminated {
    /// The config holds every terminated hostname (static mode).
    Replace,
    /// The dynamic seam sets the hostnames of the backend after the reload.
    #[cfg_attr(not(feature = "dynamic"), allow(dead_code))]
    Extend,
}

type HostSet = HashSet<String>;

/// The routes, terminated set and offload set of a config. Config validation
/// guarantees each upstream names exactly one target; an entry with neither is
/// defensively skipped.
fn config_routes(
    hostnames: &[HostnameEntry],
    upstreams: &[UpstreamEntry],
) -> (ConfigRoutes, HostSet, HostSet) {
    let local = upstreams
        .iter()
        .filter_map(|u| {
            let target = match (&u.local_socket, u.local_addr, &u.internal_upstream) {
                (Some(path), _, _) => UpstreamTarget::Unix(path.clone()),
                (None, Some(addr), _) => UpstreamTarget::Tcp(addr),
                (None, None, Some(name)) => UpstreamTarget::Internal(name.clone()),
                (None, None, None) => return None,
            };
            let upstream = LocalUpstream {
                target,
                tls_mode: route_mode(u.tls_mode, &u.listener),
                proxy_protocol: u.proxy_protocol,
            };
            let host = u.host.to_ascii_lowercase();
            Some(((u.listener.clone(), host), upstream))
        })
        .collect();
    // A hostname needs TLS termination (a cert) in both `terminated` and
    // `tls_offload` mode — they only diverge after the handshake. Seed the
    // termination set with both, from tunnel routes AND local upstreams.
    // Both sets are of the public listener: another listener holds its cert.
    let public = hostnames
        .iter()
        .filter(|h| h.listener.is_none())
        .map(|h| (&h.host, h.tls_mode))
        .chain(
            upstreams
                .iter()
                .filter(|u| u.listener.is_none())
                .map(|u| (&u.host, u.tls_mode)),
        );
    let terminates = |m: TlsMode| matches!(m, TlsMode::Terminated | TlsMode::TlsOffload);
    let terminated = public
        .clone()
        .filter(|(_, mode)| terminates(*mode))
        .map(|(host, _)| host.to_ascii_lowercase())
        .collect();
    // The offload subset: terminate TLS, then byte-pipe plaintext (no HTTP).
    let offload = public
        .filter(|(_, mode)| *mode == TlsMode::TlsOffload)
        .map(|(host, _)| host.to_ascii_lowercase())
        .collect();
    let tunnel_hosts = hostnames
        .iter()
        .map(|h| (h.listener.clone(), h.host.to_ascii_lowercase()))
        .collect();

    (
        ConfigRoutes {
            local,
            tunnel_hosts,
        },
        terminated,
        offload,
    )
}

impl RoutingTable {
    /// Whether the server terminates TLS for `host` (it's in the known set).
    /// True for both HTTP-`terminated` and `tls_offload` hostnames — both hold a
    /// cert and complete the handshake here. Case-insensitive — DNS hostnames
    /// are, and clients/LE lowercase the SNI.
    pub fn is_terminated(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();

        if self.terminated.read().contains(&host) {
            return true;
        }

        self.wildcard_upstream(None, &host)
            .is_some_and(|up| matches!(up.tls_mode, TlsMode::Terminated | TlsMode::TlsOffload))
    }

    /// Whether `host` is in `tls_offload` mode: terminate TLS, then byte-pipe
    /// the plaintext with no HTTP parsing. A subset of `is_terminated`.
    pub fn is_offload(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();

        if self.offload.read().contains(&host) {
            return true;
        }

        self.wildcard_upstream(None, &host)
            .is_some_and(|up| up.tls_mode == TlsMode::TlsOffload)
    }

    /// Whether `host` goes to a local upstream (exact, wildcard or catch-all)
    /// rather than to a tunnel. Does not touch the tunnel round-robin.
    pub fn routes_to_upstream(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();

        self.config.read().local.contains_key(&key(None, &host))
            || self.wildcard_upstream(None, &host).is_some()
    }

    /// The `*.domain` or `*` upstream of a lowercase `host` on `listener` that
    /// no exact entry (upstream, tunnel or provisioned hostname) names.
    fn wildcard_upstream(&self, listener: Option<&str>, host: &str) -> Option<LocalUpstream> {
        let config = self.config.read();
        let exact = key(listener, host);
        let named = config.local.contains_key(&exact)
            || config.tunnel_hosts.contains(&exact)
            || (listener.is_none() && self.terminated.read().contains(host))
            || self.inner.read().contains_key(&exact);

        if named {
            return None;
        }

        host_patterns(host)
            .iter()
            .skip(1)
            .find_map(|pattern| config.local.get(&key(listener, pattern)))
            .cloned()
    }

    /// The hostnames the server terminates TLS for (config and dynamic seam).
    pub fn terminated_hosts(&self) -> Vec<String> {
        self.terminated.read().iter().cloned().collect()
    }

    /// Replace the whole terminated set. The caller (the dynamic seam) passes the
    /// full set it knows (config-terminated ∪ backend-provisioned terminated).
    #[cfg(feature = "dynamic")]
    pub fn set_terminated(&self, full: Vec<String>) {
        let mut g = self.terminated.write();
        *g = full.into_iter().map(|s| s.to_ascii_lowercase()).collect();
    }

    /// Install routes for a freshly authenticated connection, applying the
    /// client's `balance` policy:
    ///
    /// - `LastWriteWins`: the new connection replaces any previous ones for
    ///   each host; the displaced connections are returned so the caller can
    ///   close them.
    /// - `RoundRobin`: the new connection is *added* to each host's set and
    ///   coexists with the others; nothing is displaced.
    ///
    /// Returns the connections that were displaced (empty under `RoundRobin`,
    /// or when nothing was holding the hosts yet).
    pub fn install(
        &self,
        hosts: Vec<GrantedHost>,
        client_name: &str,
        balance: Balance,
        conn: &quinn::Connection,
    ) -> Vec<quinn::Connection> {
        if hosts.is_empty() {
            return Vec::new();
        }

        let mut guard = self.inner.write();
        let new_id = conn.stable_id();
        let mut displaced: Vec<quinn::Connection> = Vec::new();

        for granted in hosts {
            // A terminated host shares upstream connections between clients;
            // a listener writes the header once per connection of a client
            let proxy_protocol = match (granted.tls_mode, &granted.listener) {
                (TlsMode::Passthrough | TlsMode::TlsOffload, _) | (_, Some(_)) => {
                    granted.proxy_protocol
                }
                _ => None,
            };
            if proxy_protocol.is_some() && !cfg!(feature = "proxy-protocol") {
                tracing::warn!(host = %granted.host, "proxy_protocol needs the `proxy-protocol` feature, ignored");
            }
            let proxy_protocol = proxy_protocol.filter(|_| cfg!(feature = "proxy-protocol"));
            let tls_mode = route_mode(granted.tls_mode, &granted.listener);
            let route = (granted.listener, granted.host);
            let entry = guard.entry(route).or_insert_with(|| HostRoutes {
                client_name: client_name.to_string(),
                tls_mode,
                proxy_protocol,
                conns: Vec::new(),
                cursor: AtomicUsize::new(0),
            });

            // A grant from a *different* client takes the hostname over
            // entirely: connections from two identities must never coexist under
            // one host (round-robin would cross-route traffic between them, and
            // last-write-wins would silently kick the rightful owner with no
            // takeover semantics). Evict the incumbent's connections. In static
            // mode config validation guarantees one client per host, so this
            // only fires for a dynamic backend reassigning a host.
            if entry.client_name != client_name {
                tracing::warn!(
                    previous_client = %entry.client_name,
                    new_client = %client_name,
                    "hostname reassigned to a different client; evicting previous owner's tunnels"
                );
                displaced.append(&mut entry.conns);
                entry.client_name = client_name.to_string();
            }
            entry.tls_mode = tls_mode;
            entry.proxy_protocol = proxy_protocol;

            match balance {
                Balance::LastWriteWins => {
                    for c in entry.conns.drain(..) {
                        if c.stable_id() != new_id {
                            displaced.push(c);
                        }
                    }
                    entry.conns.push(conn.clone());
                }
                Balance::RoundRobin => {
                    if !entry.conns.iter().any(|c| c.stable_id() == new_id) {
                        entry.conns.push(conn.clone());
                    }
                }
            }
        }

        displaced
    }

    /// Remove every connection matching `stable_id` from all hosts, dropping
    /// any host left with no connections. Called when a tunnel closes
    /// (peer-initiated, timeout, or shutdown).
    pub fn remove_conn(&self, stable_id: usize) {
        let mut guard = self.inner.write();
        guard.retain(|_, entry| {
            entry.conns.retain(|c| c.stable_id() != stable_id);
            !entry.conns.is_empty()
        });
    }

    /// Remove every hostname owned by `client_name` and return that client's
    /// unique connections (deduplicated, since one tunnel can serve several
    /// hosts) so the caller can close them. Used for control-plane revocation.
    #[cfg(feature = "dynamic")]
    pub fn kick(&self, client_name: &str) -> Vec<quinn::Connection> {
        let mut guard = self.inner.write();
        let mut conns: Vec<quinn::Connection> = Vec::new();
        let mut seen: HashSet<usize> = HashSet::new();
        guard.retain(|_, entry| {
            if entry.client_name == client_name {
                for c in &entry.conns {
                    if seen.insert(c.stable_id()) {
                        conns.push(c.clone());
                    }
                }
                false // drop this host entry
            } else {
                true
            }
        });
        conns
    }

    /// Sorted snapshot of the active hostnames of the public listener: those
    /// with a tunnel, plus every static local upstream.
    pub fn active_hostnames(&self) -> Vec<String> {
        let guard = self.inner.read();
        let config = self.config.read();
        let mut hosts: Vec<String> = guard
            .keys()
            .chain(config.local.keys())
            .filter(|(listener, _)| listener.is_none())
            .map(|(_, host)| host.clone())
            .collect();
        hosts.sort();
        hosts.dedup();
        hosts
    }

    /// `host` has a route on `listener`, also while no tunnel serves it.
    #[cfg_attr(not(feature = "smtp"), allow(dead_code))]
    pub(crate) fn knows(&self, listener: Option<&str>, host: &str) -> bool {
        let lowercase = host.to_ascii_lowercase();
        let exact = key(listener, &lowercase);
        let config = self.config.read();

        config.local.contains_key(&exact)
            || config.tunnel_hosts.contains(&exact)
            || self.inner.read().contains_key(&exact)
            || host_patterns(&lowercase)
                .iter()
                .skip(1)
                .any(|pattern| config.local.contains_key(&key(listener, pattern)))
    }

    /// Resolve `host` on `listener` (`None` for the public one) to a route. A
    /// static local upstream wins over any tunnel for the same host (so a
    /// dynamic client can't hijack a fronted hostname). Otherwise round-robins
    /// across the host's tunnels: successive lookups cycle through them,
    /// skipping any already known closed; if every one is dead, returns `None`.
    pub fn lookup(&self, listener: Option<&str>, host: &str) -> Option<Route> {
        let lowercase = host.to_ascii_lowercase();

        let exact = self
            .config
            .read()
            .local
            .get(&key(listener, &lowercase))
            .cloned();
        let upstream = exact.or_else(|| self.wildcard_upstream(listener, &lowercase));

        if let Some(up) = upstream {
            return Some(Route::Local {
                target: up.target,
                proxy_protocol: up.proxy_protocol,
            });
        }

        let guard = self.inner.read();
        let entry = guard.get(&key(listener, host))?;
        let n = entry.conns.len();
        if n == 0 {
            return None;
        }
        for _ in 0..n {
            let idx = entry.cursor.fetch_add(1, Ordering::Relaxed) % n;
            let conn = &entry.conns[idx];
            if conn.close_reason().is_none() {
                return Some(Route::Tunnel(RouteEntry {
                    client_name: entry.client_name.clone(),
                    tls_mode: entry.tls_mode,
                    proxy_protocol: entry.proxy_protocol,
                    conn: conn.clone(),
                }));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upstream(host: &str, port: u16, tls_mode: TlsMode) -> UpstreamEntry {
        UpstreamEntry::tcp(host, SocketAddr::from(([127, 0, 0, 1], port)), tls_mode)
    }

    fn port(route: Option<Route>) -> Option<u16> {
        match route? {
            Route::Local {
                target: UpstreamTarget::Tcp(addr),
                ..
            } => Some(addr.port()),
            _ => None,
        }
    }

    #[test]
    fn an_exact_upstream_wins_over_a_wildcard_and_a_wildcard_over_the_catch_all() {
        let table = RoutingTable::from_config(
            &[],
            &[
                upstream("*", 1, TlsMode::Passthrough),
                upstream("*.Example.com", 2, TlsMode::Terminated),
                upstream("api.example.com", 3, TlsMode::Passthrough),
            ],
        );

        assert_eq!(port(table.lookup(None, "api.example.com")), Some(3));
        assert_eq!(port(table.lookup(None, "WWW.example.COM")), Some(2));
        assert_eq!(port(table.lookup(None, "a.b.example.com")), Some(1));
        assert_eq!(port(table.lookup(None, "example.com")), Some(1));
        assert_eq!(port(table.lookup(None, "other.org")), Some(1));
    }

    #[test]
    fn a_host_takes_the_tls_mode_of_the_entry_that_routes_it() {
        let table = RoutingTable::from_config(
            &[],
            &[
                upstream("*", 1, TlsMode::Passthrough),
                upstream("*.example.com", 2, TlsMode::TlsOffload),
                upstream("api.example.com", 3, TlsMode::Passthrough),
            ],
        );

        assert!(table.is_terminated("www.example.com"));
        assert!(table.is_offload("www.example.com"));
        assert!(!table.is_terminated("api.example.com"));
        assert!(!table.is_terminated("other.org"));
        assert!(!table.is_offload("other.org"));
    }

    #[test]
    fn a_tunnel_hostname_never_falls_back_to_a_wildcard_upstream() {
        let tunnel = HostnameEntry {
            host: "app.example.com".into(),
            client: "a".into(),
            tls_mode: TlsMode::Passthrough,
            ..Default::default()
        };
        let table = RoutingTable::from_config(
            &[tunnel],
            &[upstream("*.example.com", 2, TlsMode::Terminated)],
        );

        // No tunnel is connected: the host has no route, not the wildcard's
        assert!(table.lookup(None, "app.example.com").is_none());
        assert!(!table.is_terminated("app.example.com"));
        assert_eq!(port(table.lookup(None, "www.example.com")), Some(2));
    }

    /// The SPOF guard: a panic while a routing-table guard is held must NOT
    /// wedge the table. With a std (poisoning) lock the post-panic calls below
    /// would themselves panic, cascading one stray panic into "all routing dead"
    /// — and this server fronts other services. parking_lot doesn't poison, so
    /// the table keeps working. If this test ever panics, a poisoning lock was
    /// reintroduced.
    #[test]
    fn panic_while_holding_a_guard_does_not_wedge_the_table() {
        let table = RoutingTable::default();

        // Panic in another thread while holding the inner (routes) write guard.
        let t = table.clone();
        let res = std::thread::spawn(move || {
            let _g = t.inner.write();
            panic!("boom while holding the routes lock");
        })
        .join();
        assert!(res.is_err(), "the spawned thread was expected to panic");

        // Same for the terminated set.
        let t = table.clone();
        let res = std::thread::spawn(move || {
            let _g = t.terminated.write();
            panic!("boom while holding the terminated lock");
        })
        .join();
        assert!(res.is_err());

        // The table must still answer — not panic on a poisoned lock.
        assert!(table.lookup(None, "anything.example.com").is_none());
        assert!(!table.is_terminated("anything.example.com"));
        assert!(table.active_hostnames().is_empty());
    }

    fn on(listener: &str, mut entry: UpstreamEntry) -> UpstreamEntry {
        entry.listener = Some(listener.into());
        entry
    }

    #[test]
    fn a_host_routes_apart_on_each_listener() {
        let table = RoutingTable::from_config(
            &[],
            &[
                upstream("example.com", 1, TlsMode::Terminated),
                on("mx", upstream("example.com", 2, TlsMode::Terminated)),
                on("mx", upstream("*", 3, TlsMode::Terminated)),
            ],
        );

        assert_eq!(port(table.lookup(None, "example.com")), Some(1));
        assert_eq!(port(table.lookup(Some("mx"), "example.com")), Some(2));
        assert_eq!(port(table.lookup(Some("mx"), "other.org")), Some(3));
        assert!(table.lookup(None, "other.org").is_none());
        assert!(table.lookup(Some("imap"), "example.com").is_none());
        assert!(table.knows(Some("mx"), "Other.org"));
        assert!(!table.knows(None, "other.org"));
    }

    #[test]
    fn a_tunnel_host_of_a_listener_is_known_without_a_tunnel() {
        let mail = HostnameEntry {
            host: "example.com".into(),
            client: "home".into(),
            listener: Some("mx".into()),
            ..Default::default()
        };
        let table = RoutingTable::from_config(&[mail], &[]);

        assert!(table.lookup(Some("mx"), "example.com").is_none());
        assert!(table.knows(Some("mx"), "example.com"));
        assert!(!table.knows(None, "example.com"));
    }

    #[test]
    fn a_route_of_another_listener_needs_no_cert_on_the_public_one() {
        let table = RoutingTable::from_config(
            &[],
            &[on("mx", upstream("example.com", 2, TlsMode::Terminated))],
        );

        assert!(!table.is_terminated("example.com"));
        assert!(!table.routes_to_upstream("example.com"));
        assert!(table.active_hostnames().is_empty());
    }
}
