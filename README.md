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

- **Hostname routing**: one server serves many hosts on port 443, by SNI. A
  local upstream can also take `*.example.com` or `*`.
- **Three TLS modes per host**: `terminated` (the server proxies HTTP),
  `tls_offload` (the server decrypts and sends the bytes, e.g. Postgres), or
  `passthrough` (the server reads the SNI only and never decrypts).
- **Local upstreams**: a host can go to a TCP address, a Unix socket, or an
  internal upstream of a program that embeds the server.
- **Balance per client**: when two tunnels use one token, the newest wins
  (`last-write-wins`) or they share the connections (`round-robin`).
- **Certs per host**: Let's Encrypt (TLS-ALPN-01), a local CA, imported
  files, or self-signed, with `[[issuers]]`.
- **Client certs**: `client_ca_file` for an origin pull (e.g. Cloudflare), or
  mutual TLS per host with `[[client_cas]]`, CRLs and `X-Client-Cert-*`
  headers.
- **Client address**: `X-Real-IP` and `X-Forwarded-For` on HTTP, the PROXY
  protocol (v1, v2) on the other modes.
- **Mail exchanger**: an SMTP listener on port 25 terminates STARTTLS and
  sends each transaction to the target of the domain of its recipients.
- **Library-first client**: `tuyau-client` is a Rust crate. With the `axum`
  feature, a `TunnelListener` takes the place of a `TcpListener`. A
  TypeScript SDK is in `sdk/ts`.
- **Container-native CLI**: flags, `TUYAU_*` env vars, and the token in a
  file (Docker secrets).
- **Pinned tunnel cert**: the client checks the SHA-256 fingerprint of the
  server cert. The tunnel needs no PKI.
- **Reload without a restart**: `-t` checks a config, and `-s reload` loads
  it. A config that does not load changes nothing.
- **Built to stay up**: connection limits (global and per IP), routing locks
  that do not poison, `TunnelServer::healthy()` for a watchdog, and a 502
  page that you can replace.

[`docs/config.md`](docs/config.md) gives each key of the server and client
configs.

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
| `smtp` | yes | `[[listeners]]`, and `listener` on a host |
| `dynamic` | no | `RoutingBackend`, `start_with` and the runtime setters, for an embedder |
| `axum` | no | `InternalListener` as an `axum::serve::Listener` (implies `dynamic`) |

A build without `mtls`, `proxy-protocol` or `smtp` refuses a config that sets
their keys. `TunnelServer::capabilities()` tells an embedder which ones it has.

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
