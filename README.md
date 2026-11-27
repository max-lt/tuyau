# Tuyau

A hostname-routed reverse tunnel over QUIC: expose local services on a public
HTTPS endpoint without opening inbound ports. Shaped like Cloudflare Tunnel,
but **open source and self-hostable**, with an optional **passthrough** mode
that never decrypts the tunneled traffic.

A public `tuyau-server` terminates (or peeks, in passthrough) public TLS on
port 443 and forwards each connection over a QUIC tunnel to the
`tuyau-client` that owns the requested hostname. The client forwards it on to
a local service.

```text
  internet                              your machine / cluster
  ────────                              ─────────────────────
       │
   TLS │  alpha.example.com           ┌──────────────┐
       └─────► tuyau-server ──QUIC──► │ tuyau-client │ ──► 127.0.0.1:8080
              (public 443)            └──────────────┘
              (tunnel 4433/UDP)
```

> **Status:** alpha. Running in production, but the wire protocol may still
> change between releases.

## Features

- **Hostname routing**: one server fronts many services on shared 443, routed
  by SNI / Host header. A local upstream can also take `*.example.com` or the
  catch-all `*`; the most specific entry wins. Server config is the single source of truth for the
  hostname → client binding.
- **Per-client balancing**: when several tunnels share one client token, the
  server either hands over to the newest (`last-write-wins`, default — clean
  reconnects) or spreads public connections across them (`round-robin` —
  active-active fan-out / HA), set per `[[clients]]` entry.
- **Three TLS modes per hostname**: `terminated` (server decrypts and
  reverse-proxies HTTP — h2→h1 bridge), `tls_offload` (server decrypts and
  byte-pipes the plaintext to a cleartext, non-HTTP backend — Postgres, Redis,
  MQTT… — so the backend never deals with certificates), or `passthrough`
  (server only peeks the SNI, raw TLS bytes flow over the tunnel — the server
  never sees plaintext).
- **PROXY protocol**: `proxy_protocol = "v1"` or `"v2"` on a `passthrough`
  or `tls_offload` hostname or upstream writes the PROXY protocol header
  (HAProxy) before the first byte, so the upstream sees the address of the
  public client. Through a tunnel, the header starts the stream, and the client
  passes it to its upstream. Off by default: an upstream that does not expect
  it fails each connection.
- **Library-first client**: `tuyau-client` is a Rust crate. With the `axum`
  feature, swap a `TcpListener` for a `TunnelListener` in one line and serve
  your existing axum/hyper app through the tunnel. CLI is a thin wrapper
  around the library.
- **Internal upstreams**: an `[[upstreams]]` entry with
  `internal_listener = "admin"` reaches the `InternalUpstream` that a program
  embedding `tuyau-server` (`dynamic` feature) sets with
  `server.set_internal_upstream("admin", ...)`. The server gives it the
  hostname, the TLS mode and the address of the public client, and takes a
  byte stream back, in all three TLS modes. The stream can lead anywhere: a
  listener in the same process (`InternalListener::channel`, which
  `axum::serve` takes with the `axum` feature), another process, a socket.
- **Container-native CLI**: client config via flags + `TUYAU_*` env vars,
  token via `--token-file` / `TUYAU_TOKEN_FILE` (Docker secrets), no bare
  hex on the command line. TOML config is opt-in via `--config`.
- **Pinned tunnel cert**: the client pins the server's tunnel cert by SHA-256
  fingerprint — no PKI, no LE for the tunnel itself.
- **ACME / Let's Encrypt for public certs**: enable an optional `[acme]`
  block in `server.toml` and the server fetches real browser-trusted certs
  via TLS-ALPN-01 — per hostname, on demand, including hostnames added at
  runtime. Without a cert source, the public listener serves a self-signed
  cert per hostname (`curl -k` works; browsers complain).
- **Bring your own cert**: when inbound TLS-ALPN-01 can't run (public 443 is
  held by another service, or inbound IPv6 is unreliable for the CA's
  validation), set `tls_cert_file` / `tls_key_file` to serve a cert obtained
  out-of-band — e.g. Let's Encrypt via DNS-01. No inbound validation needed.
  A `[[hostnames]]` or `[[upstreams]]` entry can set the same two keys to
  serve its own cert, e.g. one origin cert per zone; the other hostnames keep
  the server-wide cert.
- **Cert issuers**: list `[[issuers]]` (`local_ca`, `acme`, `imported`,
  `self_signed`), mark one `default = true`, and name one with `issuer` on a
  `[[hostnames]]` or `[[upstreams]]` entry. A hostname without a named issuer
  takes the issuer whose cert covers it (the DNS name constraints of a CA, the
  SANs of an imported cert; the closest wins), else the default. A
  `local_ca` issuer (a CA of your own that the clients trust) signs a cert
  for each hostname at its first handshake: no challenge, no file to renew.
  E.g. Let's Encrypt as the default and a home CA limited to `home.lan`: every
  `*.home.lan` name takes the home CA, with nothing to name. With the `dynamic` feature, `set_issuers` replaces the list at
  runtime. `[acme]` and `tls_cert_file` stay as the short form of one default
  issuer.
- **Client cert check**: `client_ca_file` makes the hosts tuyau terminates
  accept only clients with a cert signed by that CA, e.g. Cloudflare
  Authenticated Origin Pulls, so nobody bypasses the proxy.
- **Mutual TLS per host**: a `terminated` or `tls_offload` host with
  `client_ca = "<name>"` asks for a client cert signed by a `[[client_cas]]`
  entry. `client_auth = "required"` (default) closes a connection without a
  good cert; `"optional"` lets it in. An HTTP upstream gets
  `X-Client-Cert-Verified` (`SUCCESS` or `NONE`), `-Subject`, `-Issuer`,
  `-Serial` and `-Fingerprint` (lowercase hex; the fingerprint is the SHA-256
  of the cert); the server removes the ones the client sent, on every
  terminated host. A host with `client_ca` does not take `client_ca_file`. A CA can have a `crl_file`: the certs it lists
  are refused, and a reload reads it again. With the `dynamic` feature,
  `set_client_cas` replaces the CAs and `TerminatedHost` names one.
- **Client address**: on a `terminated` host, each HTTP request reaches the
  backend with `X-Real-IP` and `X-Forwarded-For` set to the client address.
  When the connection passed the `client_ca_file` check, that address comes
  from `CF-Connecting-IP`; otherwise it is the TCP peer, and the server
  removes the `CF-Connecting-IP`, `X-Real-IP` and `X-Forwarded-For` that the
  client sent, so a client cannot give a false address. A local upstream is
  always HTTP: a client without ALPN goes through the proxy as HTTP/1.1. A
  tunnel host without ALPN stays a byte-pipe (e.g. SSH) and gets no header.
- **Custom 502 page**: when a terminated hostname has no live tunnel, the
  server answers with a proper 502 page instead of dropping the connection
  — overridable per deployment via `error_502_file`.
- **Built to stay up**: non-poisoning routing locks, global + per-IP
  connection caps, accept-loop backpressure, and a liveness probe
  (`TunnelServer::healthy()`) ready to wire into a systemd watchdog.
- **Reload without a restart**, as nginx: `tuyau server --config server.toml -t`
  checks the config and loads its cert files, keys and issuers;
  `-s reload` sends SIGHUP to the server named by `pid_file`. The server
  loads the routes, the cert files and the issuers again, and keeps serving
  on the same sockets. A config that does not load changes nothing. The
  listen addresses, the tunnel cert, `client_ca_file`, `error_502_file` and
  `max_public_connections` need a restart.

## Build

Requires Rust 1.85+ (edition 2024). Both `server` and `client` ship as
subcommands of the same `tuyau` binary.

```bash
cargo build --release                     # binary at target/release/tuyau
cargo install --path crates/tuyau-cli     # or put `tuyau` on PATH
```

Container image (server + client in one):

```bash
docker build -t tuyau .
```

Embedding the client as a library: add `tuyau-client` as a dependency and
enable the `axum` feature for the [`axum::serve`](#3-or-embed-it-in-your-axum-app)
adapter.

Features of `tuyau-server`:

| Feature | Default | Gives |
|---------|---------|-------|
| `mtls` | yes | `client_cas` and `client_ca` (mutual TLS per host) |
| `proxy-protocol` | yes | `proxy_protocol` on a host |
| `dynamic` | no | `RoutingBackend`, `start_with` and the runtime setters, for an embedder |
| `axum` | no | `InternalListener` as an `axum::serve::Listener` (implies `dynamic`) |

A build without `mtls` or `proxy-protocol` refuses a config that sets their
keys. `TunnelServer::capabilities()` tells an embedder which ones it has.

## Quick start

### 1. Run the server

```toml
# server.toml
listen_addr = "0.0.0.0:4433"            # QUIC tunnel listener
public_listen_addr = "0.0.0.0:443"      # public TLS listener

[[clients]]
name = "service-a"
token = "<openssl rand -hex 32>"

[[hostnames]]
host = "alpha.example.com"
client = "service-a"
# tls_mode = "terminated"   # default; also "tls_offload" or "passthrough"
```

```bash
tuyau server --config server.toml
# logs the cert SHA-256 fingerprint at startup — copy it
```

### 2. Run the client (Docker-style with env + secret file)

```bash
TUYAU_SERVER=tunnel.example.com:4433 \
TUYAU_FINGERPRINT=<copied from server logs> \
TUYAU_TOKEN_FILE=./tuyau-token.hex \
tuyau client --ingress alpha.example.com=127.0.0.1:8080
```

Or via TOML (see `examples/client.toml`). See `examples/docker-compose.yml`
for a complete Compose setup with Docker secrets.

### 3. Or embed it in your axum app

```rust
use tuyau_client::{ClientConfig, TunnelClient};

let tunnel = TunnelClient::connect(cfg).await?;
let listener = tunnel.listener();
let shutdown = listener.closed();

axum::serve(listener, my_router)
    .with_graceful_shutdown(shutdown)
    .await?;
```

Requires the `axum` feature on `tuyau-client`. Full example:
[`crates/tuyau-client/examples/axum.rs`](crates/tuyau-client/examples/axum.rs).

## Deployment shapes

Tuyau is designed for three distinct shapes:

- **Self-host (OSS)** — you run both ends on your own infrastructure.
- **Cloud Marketplace** (planned) — pre-built AMI / container image you
  launch on your own AWS / Scaleway / OVH account. You stay sovereign.
- **Managed** (planned) — passthrough-only hosted service for teams that
  want the tunnel without operating the server, where "the operator cannot
  read your traffic" is a structural property of the OSS code.

## Workspace

```
crates/
├── tuyau-protocol/   wire frames + length-delimited CBOR codec
├── tuyau-server/     QUIC listener + public TLS listener + routing table
├── tuyau-client/     QUIC dialer + listener adapter (axum, lib-first)
└── tuyau-cli/        binary `tuyau` with `server` and `client` subcommands
sdk/
└── ts/               TypeScript client SDK (Bun) — serve a local handler
                      through the tunnel without the Rust CLI
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your
option.
