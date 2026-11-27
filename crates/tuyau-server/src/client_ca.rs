//! Mutual TLS per host: the rustls config of each client CA, the CA that each
//! host asks for, and the `X-Client-Cert-*` headers that tell an HTTP upstream
//! who the client is.

use std::collections::HashMap;
use std::sync::Arc;

use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use parking_lot::RwLock;
use rustls::ServerConfig as RustlsServerConfig;
use rustls::pki_types::CertificateDer;
use rustls::server::ResolvesServerCert;
use sha2::{Digest, Sha256};

use crate::config::{ClientAuth, ClientCaEntry, ServerConfig, TerminatedHost};
use crate::error::{ConfigError, ServerError};
use crate::public::{ClientCert, build_rustls_config};
use crate::routes::host_patterns;

static VERIFIED: HeaderName = HeaderName::from_static("x-client-cert-verified");
static SUBJECT: HeaderName = HeaderName::from_static("x-client-cert-subject");
static ISSUER: HeaderName = HeaderName::from_static("x-client-cert-issuer");
static SERIAL: HeaderName = HeaderName::from_static("x-client-cert-serial");
static FINGERPRINT: HeaderName = HeaderName::from_static("x-client-cert-fingerprint");

/// The rustls configs of the public listener, by host.
pub(crate) struct ClientCas {
    resolver: Arc<dyn ResolvesServerCert>,
    server_wide: Arc<RustlsServerConfig>,
    /// `client_ca_file` is set: the client of a host without `client_ca` is a
    /// proxy the server trusts.
    proxy: bool,
    state: RwLock<State>,
}

#[derive(Default)]
struct State {
    configs: HashMap<String, Arc<RustlsServerConfig>>,
    /// Every host and pattern of the config; `None` without `client_ca`.
    config_hosts: HashMap<String, Option<HostAuth>>,
    /// Every terminated host of the embedder.
    dynamic_hosts: HashMap<String, Option<HostAuth>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HostAuth {
    ca: String,
    auth: ClientAuth,
}

/// How the public listener takes a TLS connection to a host.
pub(crate) enum Policy {
    /// No `client_ca`: the config of the server, with `client_ca_file` if set.
    ServerWide {
        config: Arc<RustlsServerConfig>,
        proxy: bool,
    },
    Mutual {
        config: Arc<RustlsServerConfig>,
        auth: ClientAuth,
    },
    /// The host names a CA that the server does not have: refused.
    UnknownCa(String),
}

/// The configs of `entries`, by name. Loads every file first, so an error
/// changes nothing.
pub(crate) type Prepared = HashMap<String, Arc<RustlsServerConfig>>;

impl ClientCas {
    pub(crate) fn new(
        resolver: Arc<dyn ResolvesServerCert>,
        client_cert: ClientCert,
        config: &ServerConfig,
    ) -> Result<Self, ServerError> {
        let proxy = matches!(client_cert, ClientCert::SignedBy { .. });
        let server_wide = Arc::new(build_rustls_config(resolver.clone(), client_cert)?);
        let cas = Self {
            resolver,
            server_wide,
            proxy,
            state: RwLock::default(),
        };

        let prepared = cas.prepare(&config.client_cas)?;
        cas.replace(prepared);
        cas.set_config_hosts(config);
        Ok(cas)
    }

    /// Without the `mtls` feature, any entry is an error: a host that names a
    /// CA then refuses its connections.
    pub(crate) fn prepare(&self, entries: &[ClientCaEntry]) -> Result<Prepared, ServerError> {
        if let (false, Some(entry)) = (cfg!(feature = "mtls"), entries.first()) {
            return Err(ConfigError::NeedsFeature {
                setting: format!("client CA '{}'", entry.name),
                feature: "mtls",
            }
            .into());
        }

        entries
            .iter()
            .map(|entry| {
                let roots = Arc::new(crate::cert::load_roots(&entry.cert_file)?);
                let crls = match &entry.crl_file {
                    Some(path) => crate::cert::load_crls(path)?,
                    None => Vec::new(),
                };
                let client_cert = ClientCert::SignedBy { roots, crls };
                let config = build_rustls_config(self.resolver.clone(), client_cert)?;
                Ok((entry.name.clone(), Arc::new(config)))
            })
            .collect()
    }

    pub(crate) fn replace(&self, prepared: Prepared) {
        self.state.write().configs = prepared;
    }

    pub(crate) fn set_config_hosts(&self, config: &ServerConfig) {
        // A route of another listener takes no client CA, and must not hide the
        // one of the same host on the public listener
        let hostnames = config
            .hostnames
            .iter()
            .filter(|h| h.listener.is_none())
            .map(|h| (&h.host, &h.client_ca, h.client_auth));
        let upstreams = config
            .upstreams
            .iter()
            .filter(|u| u.listener.is_none())
            .map(|u| (&u.host, &u.client_ca, u.client_auth));
        let hosts = hostnames
            .chain(upstreams)
            .map(|(host, ca, auth)| {
                let auth = ca.clone().map(|ca| HostAuth {
                    ca,
                    auth: auth.unwrap_or_default(),
                });
                (host.to_ascii_lowercase(), auth)
            })
            .collect();
        self.state.write().config_hosts = hosts;
    }

    #[cfg_attr(not(feature = "dynamic"), allow(dead_code))]
    pub(crate) fn set_dynamic_hosts(&self, hosts: &[TerminatedHost]) {
        let hosts = hosts
            .iter()
            .map(|h| {
                let auth = h.client_ca.clone().map(|ca| HostAuth {
                    ca,
                    auth: h.client_auth,
                });
                (h.host.to_ascii_lowercase(), auth)
            })
            .collect();
        self.state.write().dynamic_hosts = hosts;
    }

    /// The host itself wins over a wildcard of the config, as in routing.
    pub(crate) fn policy(&self, sni: &str) -> Policy {
        let host = sni.to_ascii_lowercase();
        let state = self.state.read();
        let auth = state
            .config_hosts
            .get(&host)
            .or_else(|| state.dynamic_hosts.get(&host))
            .or_else(|| {
                host_patterns(&host)
                    .iter()
                    .skip(1)
                    .find_map(|pattern| state.config_hosts.get(pattern))
            })
            .cloned()
            .flatten();

        let Some(HostAuth { ca, auth }) = auth else {
            return Policy::ServerWide {
                config: self.server_wide.clone(),
                proxy: self.proxy,
            };
        };
        match state.configs.get(&ca) {
            Some(config) => Policy::Mutual {
                config: config.clone(),
                auth,
            },
            None => Policy::UnknownCa(ca),
        }
    }
}

/// The `X-Client-Cert-*` headers of a host with a `client_ca`: `chain` is the
/// chain that rustls verified, if the client sent one.
pub(crate) fn cert_headers(chain: Option<&[CertificateDer<'_>]>) -> Vec<(HeaderName, HeaderValue)> {
    let Some(leaf) = chain.and_then(|c| c.first()) else {
        return vec![(VERIFIED.clone(), HeaderValue::from_static("NONE"))];
    };

    let mut headers = vec![
        (VERIFIED.clone(), HeaderValue::from_static("SUCCESS")),
        (
            FINGERPRINT.clone(),
            ascii(&hex::encode(Sha256::digest(leaf))),
        ),
    ];
    // rustls parsed it to verify it
    if let Ok((_, cert)) = x509_parser::parse_x509_certificate(leaf) {
        headers.push((SUBJECT.clone(), ascii(&cert.subject().to_string())));
        headers.push((ISSUER.clone(), ascii(&cert.issuer().to_string())));
        headers.push((SERIAL.clone(), ascii(&hex::encode(cert.raw_serial()))));
    }
    headers
}

/// Removes the `X-Client-Cert-*` headers of the client, then sets `cert`.
pub(crate) fn set_cert_headers(headers: &mut HeaderMap, cert: &[(HeaderName, HeaderValue)]) {
    for name in [&VERIFIED, &SUBJECT, &ISSUER, &SERIAL, &FINGERPRINT] {
        headers.remove(name);
    }
    for (name, value) in cert {
        headers.insert(name.clone(), value.clone());
    }
}

/// A header value of `text`, with each character outside printable ASCII
/// escaped as `\u{...}`.
fn ascii(text: &str) -> HeaderValue {
    let escaped: String = text
        .chars()
        .map(|c| match c {
            ' '..='~' => c.to_string(),
            _ => c.escape_unicode().to_string(),
        })
        .collect();
    HeaderValue::from_str(&escaped).expect("printable ASCII is a header value")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_no_cert_is_verified_none() {
        let headers = cert_headers(None);

        assert_eq!(
            headers,
            vec![(VERIFIED.clone(), HeaderValue::from_static("NONE"))]
        );
    }

    #[test]
    fn test_a_cert_gives_its_subject_issuer_serial_and_fingerprint() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["laptop".into()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "laptop");
        params.serial_number = Some(rcgen::SerialNumber::from(vec![0x01, 0xab]));
        let cert = params.self_signed(&key).unwrap();
        let der = cert.der().clone();

        let headers: HashMap<_, _> = cert_headers(Some(std::slice::from_ref(&der)))
            .into_iter()
            .collect();

        assert_eq!(headers[&VERIFIED], "SUCCESS");
        assert_eq!(headers[&SUBJECT], "CN=laptop");
        assert_eq!(headers[&ISSUER], "CN=laptop");
        assert_eq!(headers[&SERIAL], "01ab");
        assert_eq!(headers[&FINGERPRINT], hex::encode(Sha256::digest(&der)));
    }

    #[test]
    fn test_the_headers_of_the_client_are_removed() {
        let mut headers = HeaderMap::new();
        headers.insert(&VERIFIED, HeaderValue::from_static("SUCCESS"));
        headers.insert(&SUBJECT, HeaderValue::from_static("CN=admin"));

        set_cert_headers(&mut headers, &[]);

        assert!(headers.is_empty());
    }

    #[test]
    fn test_a_character_outside_ascii_is_escaped() {
        assert_eq!(ascii("CN=Zoé"), "CN=Zo\\u{e9}");
    }
}
