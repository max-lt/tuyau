use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use quinn::{Endpoint, ServerConfig as QuinnServerConfig, crypto::rustls::QuicServerConfig};
use rustls::ServerConfig as RustlsServerConfig;
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tokio_util::sync::CancellationToken;

use tuyau_protocol::{ALPN, FrameCodec, Hello, HelloResponse};

use crate::backend::{RoutingBackend, StaticBackend};
use crate::cert::{self, CertMaterial};
use crate::client_ca::ClientCas;
#[cfg(feature = "dynamic")]
use crate::config::{ClientCaEntry, IssuerEntry, TerminatedHost};
use crate::config::{ListenerEntry, ServerConfig};
use crate::control::{Control, TunnelInfo};
use crate::error::ServerError;
use crate::host_certs::{HostCertResolver, HostCerts};
use crate::internal::Internal;
#[cfg(feature = "dynamic")]
use crate::internal::InternalUpstream;
#[cfg(feature = "dynamic")]
use crate::issuers::HostIssuer;
use crate::issuers::{self, Issuers};
use crate::public;
use crate::routes::{RoutingTable, Terminated};
#[cfg(feature = "dynamic")]
use std::collections::HashMap;

const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
// Tunnel liveness. A silently-dead tunnel (killed process, severed network) is
// detected only once MAX_IDLE elapses with no packets received, so MAX_IDLE
// bounds how long a dead round-robin member stays in rotation. KEEP_ALIVE must
// sit comfortably below the peer's MAX_IDLE (the client mirrors these values)
// so a healthy tunnel is never falsely dropped — here ~3 keep-alives fit in one
// idle window.
const KEEP_ALIVE: Duration = Duration::from_secs(7);
const MAX_IDLE: Duration = Duration::from_secs(20);
// How long to keep a rejected connection open so its reject frame can flush and
// the peer can close, before force-closing it. Bounds the resource a peer that
// never closes can pin (it must not be held until MAX_IDLE).
const REJECT_LINGER: Duration = Duration::from_secs(2);
// Upper bound on a RoutingBackend admit decision. A dynamic backend may do I/O
// (DB / control-plane lookup); without a bound a hung backend would stall the
// handler forever (keep-alives stop the idle timeout from reaping it).
const ADMIT_TIMEOUT: Duration = Duration::from_secs(5);

pub struct TunnelServer {
    endpoint: Endpoint,
    fingerprint: [u8; 32],
    routes: RoutingTable,
    // Read only via the `dynamic`-gated tunnels()/subscribe(); still populated
    // (no-op) without the feature so the accept loop can notify it.
    #[cfg_attr(not(feature = "dynamic"), allow(dead_code))]
    control: Control,
    public_addr: Option<SocketAddr>,
    cancel: CancellationToken,
    accept_handle: JoinHandle<()>,
    public_handle: Option<JoinHandle<()>>,
    // The cert issuers of the public listener. Their ACME tasks are tied to
    // `cancel`, so shutdown stops them without an explicit await.
    issuers: Option<Arc<Issuers>>,
    // The certs of the entries with a cert file, before the issuers
    host_certs: Option<Arc<HostCertResolver>>,
    // The client CAs of the public listener and the hosts that ask for them
    client_cas: Option<Arc<ClientCas>>,
    /// The `[[listeners]]`, by name
    listeners: Vec<(String, public::ListenerHandle)>,
    mode: Mode,
    fixed: Fixed,
    internal: Internal,
}

/// Where the clients and hostnames of the tunnels come from.
enum Mode {
    /// The config, which a reload replaces
    Static(Arc<StaticBackend>),
    /// The backend of the embedder
    #[cfg(feature = "dynamic")]
    Dynamic,
}

/// The settings that only a restart changes: they open the sockets or build
/// the TLS config of the public listener.
#[derive(Debug, Clone, PartialEq)]
struct Fixed {
    listen_addr: SocketAddr,
    public_listen_addr: Option<SocketAddr>,
    tunnel_cert_dir: Option<PathBuf>,
    client_ca_file: Option<PathBuf>,
    error_502_file: Option<PathBuf>,
    max_public_connections: Option<usize>,
    listeners: Vec<ListenerEntry>,
}

impl Fixed {
    fn of(config: &ServerConfig) -> Self {
        Self {
            listen_addr: config.listen_addr,
            public_listen_addr: config.public_listen_addr,
            tunnel_cert_dir: config.tunnel_cert_dir.clone(),
            client_ca_file: config.client_ca_file.clone(),
            error_502_file: config.error_502_file.clone(),
            max_public_connections: config.max_public_connections,
            listeners: config.listeners.clone(),
        }
    }
}

impl TunnelServer {
    pub async fn start(config: ServerConfig) -> Result<Self, ServerError> {
        config.validate()?;
        let backend = Arc::new(StaticBackend::new(&config));
        Self::start_inner(backend.clone(), Mode::Static(backend), config).await
    }

    /// Start with a caller-provided [`RoutingBackend`] instead of the static
    /// config-file one. Available with the `dynamic` feature. The backend owns
    /// identity + routing decisions, so `config.clients` and `config.hostnames`
    /// are ignored — everything else (listen addrs, certs, ACME) still applies.
    #[cfg(feature = "dynamic")]
    pub async fn start_with(
        backend: Arc<dyn RoutingBackend>,
        config: ServerConfig,
    ) -> Result<Self, ServerError> {
        config.validate_dynamic()?;
        Self::start_inner(backend, Mode::Dynamic, config).await
    }

    /// Check `config` as a start would: validate it, and load its cert files,
    /// keys and issuers. Opens no socket and orders no cert.
    pub fn check(config: &ServerConfig) -> Result<(), ServerError> {
        config.validate()?;
        check_files(config)
    }

    /// [`TunnelServer::check`] for a config given to
    /// [`TunnelServer::start_with`]. Behind the `dynamic` feature.
    #[cfg(feature = "dynamic")]
    pub fn check_dynamic(config: &ServerConfig) -> Result<(), ServerError> {
        config.validate_dynamic()?;
        check_files(config)
    }

    /// Serve `config` without a restart: the routes, the cert files of the
    /// entries, the issuers and, in static mode, the clients and hostnames.
    /// Everything loads first, so an error changes nothing. A connected tunnel
    /// keeps its routes until it reconnects. The listen addresses, the tunnel
    /// cert, `client_ca_file`, `error_502_file`, `max_public_connections` and
    /// `listeners` need a restart: a change to them is logged and left out. In dynamic
    /// mode, call [`TunnelServer::set_terminated_domains`] after it.
    pub fn reload(&self, config: ServerConfig) -> Result<(), ServerError> {
        let (static_backend, seed) = match &self.mode {
            Mode::Static(backend) => {
                config.validate()?;
                (Some(backend), Terminated::Replace)
            }
            #[cfg(feature = "dynamic")]
            Mode::Dynamic => {
                config.validate_dynamic()?;
                (None, Terminated::Extend)
            }
        };

        let host_certs = match &self.host_certs {
            Some(_) => Some(HostCerts::load(&config)?),
            None => None,
        };
        let prepared = match &self.issuers {
            Some(issuers) => Some(issuers.prepare(config.effective_issuers())?),
            None => None,
        };
        let client_cas = match &self.client_cas {
            Some(cas) => Some(cas.prepare(&config.client_cas)?),
            None => None,
        };

        if Fixed::of(&config) != self.fixed {
            tracing::warn!(
                "reload leaves out listen_addr, public_listen_addr, tunnel_cert_dir, \
                 client_ca_file, error_502_file, max_public_connections and listeners: \
                 they need a restart"
            );
        }

        if let Some(backend) = static_backend {
            backend.replace(&config);
        }

        self.routes
            .replace_config(&config.hostnames, &config.upstreams, seed);

        if let (Some(resolver), Some(certs)) = (&self.host_certs, host_certs) {
            resolver.replace(certs);
        }

        if let (Some(cas), Some(prepared)) = (&self.client_cas, client_cas) {
            cas.replace(prepared);
            cas.set_config_hosts(&config);
        }

        if let (Some(issuers), Some(prepared)) = (&self.issuers, prepared) {
            issuers.reload(&config, prepared);
            issuers.plan_acme(&self.routes.terminated_hosts());
        }

        tracing::info!(
            upstreams = config.upstreams.len(),
            hostnames = config.hostnames.len(),
            "config reloaded"
        );

        Ok(())
    }

    async fn start_inner(
        backend: Arc<dyn RoutingBackend>,
        mode: Mode,
        config: ServerConfig,
    ) -> Result<Self, ServerError> {
        let cert_dir = resolve_cert_dir(&config.tunnel_cert_dir);
        let material = cert::load_or_generate(&cert_dir)?;

        tracing::info!(
            fingerprint = %hex::encode(material.fingerprint),
            listen_addr = %config.listen_addr,
            clients = config.clients.len(),
            hostnames = config.hostnames.len(),
            cert_dir = %cert_dir.display(),
            "starting tuyau-server"
        );

        let rustls_config = build_rustls_config(&material)?;
        let quinn_config = build_quinn_config(rustls_config)?;

        let endpoint = Endpoint::server(quinn_config, config.listen_addr)?;
        let fingerprint = material.fingerprint;

        let cancel = CancellationToken::new();
        let routes = RoutingTable::from_config(&config.hostnames, &config.upstreams)
            .with_listener_names(config.listeners.iter().map(|l| l.server_name.as_str()));
        let internal = Internal::default();
        let max_conns = config
            .max_public_connections
            .unwrap_or(public::DEFAULT_MAX_PUBLIC_CONNECTIONS);

        // Optional public listener, only spawned if configured. A host with a
        // cert file serves it; the others take the cert of their issuer.
        let (public_addr, public_handle, issuers, host_certs, client_cas) = match config
            .public_listen_addr
        {
            Some(addr) => {
                let host_certs = HostCerts::load(&config)?;
                let issuers = Arc::new(Issuers::new(&config, cancel.clone())?);
                let terminated = routes.terminated_hosts();
                issuers.plan_acme(&terminated);

                let resolver = host_certs.resolver(issuers.clone());
                let host_certs = resolver.clone();
                let client_cert = match &config.client_ca_file {
                    Some(path) => public::ClientCert::SignedBy {
                        roots: Arc::new(cert::load_roots(path)?),
                        crls: Vec::new(),
                    },
                    None => public::ClientCert::Any,
                };

                // A deployment can brand the 502 page (e.g. add a dashboard
                // link); fall back to the built-in if unset or unreadable.
                let error_502: Arc<str> = match &config.error_502_file {
                    Some(path) => match std::fs::read_to_string(path) {
                        Ok(html) => Arc::from(html),
                        Err(e) => {
                            tracing::warn!(error = %e, path = %path.display(), "error_502_file unreadable, using built-in");
                            Arc::from(public::DEFAULT_502_HTML)
                        }
                    },
                    None => Arc::from(public::DEFAULT_502_HTML),
                };
                let tls = Arc::new(ClientCas::new(resolver, client_cert, &config)?);
                let client_cas = tls.clone();
                let handle = public::start(
                    addr,
                    tls,
                    routes.clone(),
                    internal.clone(),
                    max_conns,
                    error_502,
                    cancel.clone(),
                )
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, listen_addr = %addr, "public listener bind failed");
                    e
                })?;
                tracing::info!(
                    listen_addr = %handle.local_addr,
                    terminated_hostnames = terminated.len(),
                    "public TLS listener active"
                );
                (
                    Some(handle.local_addr),
                    Some(handle.join),
                    Some(issuers),
                    Some(host_certs),
                    Some(client_cas),
                )
            }
            None => (None, None, None, None, None),
        };

        // A listener takes the cert of its server_name from the issuers
        let issuers = match issuers {
            None if !config.listeners.is_empty() => {
                Some(Arc::new(Issuers::new(&config, cancel.clone())?))
            }
            issuers => issuers,
        };
        // Config validation refuses a listener without the `smtp` feature
        #[cfg(feature = "smtp")]
        let listeners =
            start_listeners(&config, &issuers, &routes, &internal, max_conns, &cancel).await?;
        #[cfg(not(feature = "smtp"))]
        let listeners = Vec::new();

        let control = Control::new();
        let endpoint_clone = endpoint.clone();
        let routes_clone = routes.clone();
        let control_clone = control.clone();
        let cancel_clone = cancel.clone();

        let accept_handle = tokio::spawn(async move {
            accept_loop(
                endpoint_clone,
                backend,
                routes_clone,
                control_clone,
                cancel_clone,
            )
            .await;
        });

        Ok(Self {
            endpoint,
            fingerprint,
            routes,
            control,
            public_addr,
            cancel,
            accept_handle,
            public_handle,
            issuers,
            host_certs,
            client_cas,
            listeners,
            mode,
            fixed: Fixed::of(&config),
            internal,
        })
    }

    /// Serve the upstreams with `internal_upstream = "<name>"` with
    /// `upstream`, in place of the one set before. A connection to a name
    /// without an upstream gets a 502, as a stopped `local_addr` does. Behind
    /// the `dynamic` feature.
    #[cfg(feature = "dynamic")]
    pub fn set_internal_upstream(&self, name: &str, upstream: Arc<dyn InternalUpstream>) {
        self.internal.set(name, upstream);
    }

    /// Behind the `dynamic` feature.
    #[cfg(feature = "dynamic")]
    pub fn remove_internal_upstream(&self, name: &str) {
        self.internal.remove(name);
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Address the public TLS listener is bound to, or `None` if the server
    /// was configured without a `public_listen_addr`.
    /// The bound address of the `[[listeners]]` entry `name`.
    pub fn listener_addr(&self, name: &str) -> Option<SocketAddr> {
        self.listeners
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, listener)| listener.local_addr)
    }

    pub fn public_local_addr(&self) -> Option<SocketAddr> {
        self.public_addr
    }

    pub fn cert_fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// Sorted snapshot of currently active hostnames (a hostname is "active"
    /// while its owning client tunnel is connected).
    pub fn active_hostnames(&self) -> Vec<String> {
        self.routes.active_hostnames()
    }

    /// Liveness for a process watchdog: `false` if an accept loop has stopped
    /// (panicked or exited), which would silently stop serving new connections
    /// while the process stays up. A supervisor (e.g. systemd via sd_notify)
    /// should withhold its watchdog ping on `false` and let the process restart.
    /// Cheap and non-blocking (no locks) — safe to call on a tight timer.
    pub fn healthy(&self) -> bool {
        if self.accept_handle.is_finished() {
            return false;
        }
        !self
            .public_handle
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished)
    }

    /// Snapshot of currently connected tunnels (metadata only). Behind the
    /// `dynamic` feature.
    #[cfg(feature = "dynamic")]
    pub fn tunnels(&self) -> Vec<TunnelInfo> {
        self.control.tunnels()
    }

    /// Subscribe to the live tunnel-event stream (metadata only). Behind the
    /// `dynamic` feature.
    #[cfg(feature = "dynamic")]
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<crate::control::ControlEvent> {
        self.control.subscribe()
    }

    /// Revoke a client: close all of its connected tunnels now. Returns the
    /// number of connections closed. Each closed tunnel surfaces a `TunnelDown`
    /// event once its handler observes the close. This only terminates *current*
    /// tunnels — to prevent reconnection the [`RoutingBackend`] must also stop
    /// admitting the client. Behind the `dynamic` feature.
    #[cfg(feature = "dynamic")]
    pub fn kick(&self, client_name: &str) -> usize {
        let conns = self.routes.kick(client_name);
        let n = conns.len();
        for c in conns {
            c.close(0u32.into(), b"revoked");
        }
        n
    }

    /// Update the set of hostnames the server terminates TLS for — the config
    /// set ∪ the backend's provisioned terminated hostnames. The public listener
    /// decides "terminate this SNI?" from it, independently of any live tunnel,
    /// so a provisioned terminated hostname's cert / ACME challenge is served
    /// even before its agent connects. Behind the `dynamic` feature.
    ///
    /// A host that names an issuer takes its certs from it, else from the
    /// default issuer. An ACME name serves a valid cert once its order completes.
    #[cfg(feature = "dynamic")]
    pub fn set_terminated_domains(&self, hosts: Vec<TerminatedHost>) {
        let issuers = hosts
            .iter()
            .filter_map(|h| Some((h.host.clone(), h.issuer.clone()?)))
            .collect();
        if let Some(cas) = &self.client_cas {
            cas.set_dynamic_hosts(&hosts);
        }
        self.routes
            .set_terminated(hosts.into_iter().map(|h| h.host).collect());

        if let Some(cert_issuers) = &self.issuers {
            cert_issuers.set_dynamic_hosts(issuers);
            cert_issuers.plan_acme(&self.routes.terminated_hosts());
        }
    }

    /// The issuer of a terminated hostname and how it got it; `None` takes a
    /// self-signed cert. Behind the `dynamic` feature.
    #[cfg(feature = "dynamic")]
    pub fn host_issuer(&self, host: &str) -> Option<HostIssuer> {
        self.issuers.as_ref()?.host_issuer(host)
    }

    /// The names that each issuer covers by itself, as an operator reads them
    /// (e.g. `.home.lan`, `*.example.com`). Behind the `dynamic` feature.
    #[cfg(feature = "dynamic")]
    pub fn issuer_coverage(&self) -> HashMap<String, Vec<String>> {
        self.issuers
            .as_ref()
            .map(|issuers| issuers.coverage())
            .unwrap_or_default()
    }

    /// Replace the cert issuers. An issuer whose entry did not change keeps its
    /// certs and orders. On an error (a file that does not load, two defaults)
    /// nothing changes. Behind the `dynamic` feature.
    #[cfg(feature = "dynamic")]
    pub fn set_issuers(&self, entries: Vec<IssuerEntry>) -> Result<(), ServerError> {
        let Some(issuers) = &self.issuers else {
            return Ok(());
        };

        issuers.set_issuers(entries)?;
        issuers.plan_acme(&self.routes.terminated_hosts());

        Ok(())
    }

    /// Replace the client CAs that the hosts name with `client_ca`. On an
    /// error (a file that does not load) nothing changes. A host that names a
    /// CA the server does not have refuses its connections. Behind the
    /// `dynamic` feature.
    #[cfg(feature = "dynamic")]
    pub fn set_client_cas(&self, entries: Vec<ClientCaEntry>) -> Result<(), ServerError> {
        let Some(cas) = &self.client_cas else {
            return Ok(());
        };

        let prepared = cas.prepare(&entries)?;
        cas.replace(prepared);
        Ok(())
    }

    pub async fn shutdown(self) {
        self.cancel.cancel();
        self.internal.clear();
        self.endpoint.close(0u32.into(), b"server shutdown");
        let _ = self.accept_handle.await;
        if let Some(h) = self.public_handle {
            let _ = h.await;
        }
        for (_, listener) in self.listeners {
            let _ = listener.join.await;
        }
        // ACME tasks are tied to `cancel` (already cancelled above) — they self-
        // terminate; nothing to await.
        drop(self.issuers);
        self.endpoint.wait_idle().await;
    }
}

#[cfg(feature = "smtp")]
async fn start_listeners(
    config: &ServerConfig,
    issuers: &Option<Arc<Issuers>>,
    routes: &RoutingTable,
    internal: &Internal,
    max_conns: usize,
    cancel: &CancellationToken,
) -> Result<Vec<(String, public::ListenerHandle)>, ServerError> {
    let mut listeners = Vec::new();
    for entry in &config.listeners {
        let issuers = issuers.clone().expect("a listener has the issuers");
        let handle = crate::smtp::start(
            entry,
            issuers,
            routes.clone(),
            internal.clone(),
            max_conns,
            cancel.clone(),
        )
        .await
        .inspect_err(|e| {
            tracing::error!(listener = %entry.name, addr = %entry.addr, error = %e, "listener bind failed");
        })?;
        tracing::info!(listener = %entry.name, addr = %handle.local_addr, server_name = %entry.server_name, "smtp listener active");
        listeners.push((entry.name.clone(), handle));
    }
    Ok(listeners)
}

/// Load the files that `config` names, as a start would, and drop them.
fn check_files(config: &ServerConfig) -> Result<(), ServerError> {
    HostCerts::load(config)?;
    for listener in &config.listeners {
        if let (Some(cert_file), Some(key_file)) = (&listener.tls_cert_file, &listener.tls_key_file)
        {
            cert::load_chain(cert_file, key_file)?;
        }
    }
    issuers::check(&config.effective_issuers())?;

    if let Some(path) = &config.client_ca_file {
        cert::load_roots(path)?;
    }
    for ca in &config.client_cas {
        cert::load_roots(&ca.cert_file)?;
        if let Some(path) = &ca.crl_file {
            cert::load_crls(path)?;
        }
    }

    Ok(())
}

fn resolve_cert_dir(configured: &Option<PathBuf>) -> PathBuf {
    configured.clone().unwrap_or_else(|| PathBuf::from("."))
}

fn build_rustls_config(material: &CertMaterial) -> Result<RustlsServerConfig, ServerError> {
    let mut config = RustlsServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(ServerError::Tls)?
    .with_no_client_auth()
    .with_single_cert(
        vec![material.cert_der.clone()],
        material.key_der.clone_key(),
    )?;
    config.alpn_protocols = vec![ALPN.to_vec()];

    Ok(config)
}

fn build_quinn_config(rustls_config: RustlsServerConfig) -> Result<QuinnServerConfig, ServerError> {
    let quic_crypto = QuicServerConfig::try_from(rustls_config)?;
    let mut server_config = QuinnServerConfig::with_crypto(Arc::new(quic_crypto));

    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(KEEP_ALIVE));
    transport.max_idle_timeout(Some(
        MAX_IDLE.try_into().expect("MAX_IDLE fits in a QUIC VarInt"),
    ));
    server_config.transport_config(Arc::new(transport));

    Ok(server_config)
}

async fn accept_loop(
    endpoint: Endpoint,
    backend: Arc<dyn RoutingBackend>,
    routes: RoutingTable,
    control: Control,
    cancel: CancellationToken,
) {
    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                tracing::debug!("accept loop cancelled");
                break;
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    tracing::debug!("endpoint closed");
                    break;
                };
                let backend = Arc::clone(&backend);
                let routes = routes.clone();
                let control = control.clone();
                let cancel = cancel.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_incoming(incoming, backend, routes, control, cancel).await
                    {
                        tracing::warn!(error = %e, "connection handler error");
                    }
                });
            }
        }
    }
}

/// Outcome of the handshake; determines whether routes were installed and
/// therefore whether cleanup is needed after the connection ends.
enum Outcome {
    Welcome,
    Reject,
    NoResponse,
}

async fn handle_incoming(
    incoming: quinn::Incoming,
    backend: Arc<dyn RoutingBackend>,
    routes: RoutingTable,
    control: Control,
    cancel: CancellationToken,
) -> Result<(), ServerError> {
    let connection = incoming.await?;
    let peer = connection.remote_address();
    tracing::debug!(peer = %peer, "incoming connection accepted");

    let streams = tokio::time::timeout(HELLO_TIMEOUT, connection.accept_bi()).await;

    let (send, recv) = match streams {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            tracing::warn!(peer = %peer, error = %e, "accept_bi failed");
            return Ok(());
        }
        Err(_) => {
            tracing::warn!(peer = %peer, "timed out waiting for client stream");
            connection.close(1u32.into(), b"hello timeout");
            return Ok(());
        }
    };

    let mut reader = FramedRead::new(recv, FrameCodec::<Hello>::new());
    let mut writer = FramedWrite::new(send, FrameCodec::<HelloResponse>::new());

    let hello_result = tokio::time::timeout(HELLO_TIMEOUT, reader.next()).await;

    let outcome = match hello_result {
        Ok(Some(Ok(hello))) => {
            match tokio::time::timeout(ADMIT_TIMEOUT, backend.admit(&hello.token)).await {
                Ok(Some(grant)) => {
                    // The backend may have taken time (dynamic backends do I/O). If
                    // the peer went away while we waited, drop instead of installing
                    // a dead tunnel — and so a late grant can't displace a newer
                    // connection that already took the host (the install drain is
                    // order-blind).
                    if connection.close_reason().is_some() {
                        tracing::debug!(peer = %peer, "connection closed during admit; dropping");
                        return Ok(());
                    }

                    let host_list: Vec<&str> =
                        grant.hostnames.iter().map(|h| h.host.as_str()).collect();

                    for prev in routes.install(
                        grant.hostnames.clone(),
                        &grant.client_name,
                        grant.balance,
                        &connection,
                    ) {
                        tracing::info!(name = %grant.client_name, "kicking previous connection");
                        prev.close(0u32.into(), b"replaced by new connection");
                    }

                    tracing::info!(
                        peer = %peer,
                        name = %grant.client_name,
                        client_name = %hello.client_name,
                        hosts = ?host_list,
                        "client connected"
                    );

                    match writer.send(HelloResponse::Welcome).await {
                        Ok(()) => {
                            control.register(
                                connection.stable_id(),
                                TunnelInfo {
                                    client_name: grant.client_name.clone(),
                                    peer,
                                    hostnames: grant
                                        .hostnames
                                        .iter()
                                        .map(|h| h.host.clone())
                                        .collect(),
                                },
                            );
                            Outcome::Welcome
                        }
                        Err(e) => {
                            tracing::warn!(peer = %peer, error = %e, "failed to send welcome");
                            routes.remove_conn(connection.stable_id());
                            return Ok(());
                        }
                    }
                }
                Ok(None) => {
                    tracing::warn!(
                        peer = %peer,
                        client_name = %hello.client_name,
                        "client rejected: invalid token"
                    );
                    let _ = writer
                        .send(HelloResponse::Reject {
                            reason: "invalid token".into(),
                        })
                        .await;
                    Outcome::Reject
                }
                Err(_) => {
                    tracing::warn!(peer = %peer, "backend admit timed out; rejecting");
                    let _ = writer
                        .send(HelloResponse::Reject {
                            reason: "authorization timeout".into(),
                        })
                        .await;
                    Outcome::Reject
                }
            }
        }
        Ok(Some(Err(e))) => {
            tracing::warn!(peer = %peer, error = %e, "hello decode failed");
            let _ = writer
                .send(HelloResponse::Reject {
                    reason: "protocol error".into(),
                })
                .await;
            Outcome::Reject
        }
        Ok(None) => {
            tracing::warn!(peer = %peer, "stream closed before hello");
            Outcome::NoResponse
        }
        Err(_) => {
            tracing::warn!(peer = %peer, "timed out waiting for hello frame");
            let _ = writer
                .send(HelloResponse::Reject {
                    reason: "protocol error".into(),
                })
                .await;
            Outcome::Reject
        }
    };

    // Stream closed before a hello arrived — nothing was sent; just drop.
    if matches!(outcome, Outcome::NoResponse) {
        return Ok(());
    }

    // Cleanly close the send stream so the peer reads it as EOF (not a reset).
    let mut send = writer.into_inner();
    let _ = send.finish();

    // A reject was sent. Wait for the peer to read it and close, but only up to
    // REJECT_LINGER, then force-close. Parking a rejected (i.e. unauthenticated)
    // connection until the QUIC idle timeout lets a peer that never closes pin
    // server resources without a token; the linger still lets the reject frame
    // flush to a well-behaved peer.
    if matches!(outcome, Outcome::Reject) {
        let _ = tokio::time::timeout(REJECT_LINGER, connection.closed()).await;
        connection.close(1u32.into(), b"rejected");
        return Ok(());
    }

    // Authenticated tunnel (Outcome::Welcome): hold the connection open until the
    // peer closes it or we cancel. The QUIC idle timeout is the safety-net if
    // the peer abandons it.
    let stable_id = connection.stable_id();
    tokio::select! {
        _ = cancel.cancelled() => {
            connection.close(0u32.into(), b"server shutdown");
        }
        _ = connection.closed() => {
            tracing::debug!(peer = %peer, "connection closed by peer");
        }
    }

    routes.remove_conn(stable_id);
    control.unregister(stable_id);
    Ok(())
}
