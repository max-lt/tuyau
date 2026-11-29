//! Tuyau server: QUIC listener, cert handling, token validation.

mod backend;
mod capabilities;
mod cert;
mod client_ca;
mod config;
mod control;
mod coverage;
mod error;
mod h2proxy;
mod host_certs;
mod internal;
mod issuers;
mod local_pool;
mod meter;
mod on_demand;
mod proxy_protocol;
mod public;
mod routes;
mod server;
#[cfg(feature = "smtp")]
mod smtp;
mod sni;

/// The package version, then `+` and the short commit when the build ran in a git checkout.
pub const VERSION: &str = env!("TUYAU_VERSION");

pub use capabilities::Capabilities;
pub use config::{
    AcmeSection, Balance, ClientAuth, ClientCaEntry, ClientEntry, HostnameEntry, IssuerEntry,
    IssuerKind, ListenerEntry, ListenerProtocol, ProxyProtocol, ServerConfig, TerminatedHost,
    TlsMode, UpstreamEntry,
};
pub use error::{CertError, ConfigError, ServerError};
pub use issuers::{HostIssuer, IssuerChoice};
pub use server::TunnelServer;

/// Dynamic routing seam: implement [`RoutingBackend`] and inject it via
/// [`TunnelServer::start_with`] to drive identity + routing from outside the
/// core (e.g. a managed control plane). Behind the `dynamic` feature.
///
/// [`RoutingBackend`] is an `async` trait; implement it with the re-exported
/// attribute macro so embedders don't need their own `async-trait` dependency:
///
/// ```ignore
/// #[tuyau_server::async_trait]
/// impl tuyau_server::RoutingBackend for MyBackend {
///     async fn admit(&self, token: &[u8; 32]) -> Option<tuyau_server::ClientGrant> { /* ... */ }
/// }
/// ```
#[cfg(feature = "dynamic")]
pub use async_trait::async_trait;
#[cfg(feature = "dynamic")]
pub use backend::{ClientGrant, GrantedHost, RoutingBackend};

/// Live, metadata-only observability of connected tunnels, surfaced by
/// [`TunnelServer::tunnels`] (snapshot) and [`TunnelServer::subscribe`] (event
/// stream). Behind the `dynamic` feature.
#[cfg(feature = "dynamic")]
pub use control::{ControlEvent, TunnelInfo};

/// The upstreams with `internal_upstream`, served by the embedder: see
/// [`InternalUpstream`] and [`TunnelServer::set_internal_upstream`].
/// [`InternalListener::channel`] serves one in the same process. Behind the
/// `dynamic` feature.
#[cfg(feature = "dynamic")]
pub use internal::{
    InMemoryUpstream, InternalConnect, InternalConnection, InternalListener, InternalStream,
    InternalUpstream,
};
