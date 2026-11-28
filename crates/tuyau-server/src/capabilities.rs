//! What this build of the server can do, so that an embedder shows only that.

use serde::Serialize;

use crate::TunnelServer;

/// The optional parts of the server and whether this build has them. A field
/// can be added, so an embedder reads fields and never builds one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Capabilities {
    /// `client_cas` and `client_ca` (feature `mtls`).
    pub mutual_tls: bool,
    /// `proxy_protocol` (feature `proxy-protocol`).
    pub proxy_protocol: bool,
    /// `[[listeners]]` with `protocol = "smtp"` (feature `smtp`).
    pub smtp: bool,
}

impl TunnelServer {
    pub const fn capabilities() -> Capabilities {
        Capabilities {
            mutual_tls: cfg!(feature = "mtls"),
            proxy_protocol: cfg!(feature = "proxy-protocol"),
            smtp: cfg!(feature = "smtp"),
        }
    }
}
