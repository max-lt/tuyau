# Tuyau

A reverse tunnel over QUIC, routed by hostname. A local service gets a public
HTTPS hostname, and its machine opens no inbound port. It works like
Cloudflare Tunnel, and you run the server.

`tuyau-server` takes the public TLS connections on port 443 and routes each one
by its SNI. It sends the connection over a QUIC tunnel to the `tuyau-client`
of that hostname. The client sends it to a local service.

```text
  internet                              your machine / cluster
  ────────                              ─────────────────────
       │
   TLS │  alpha.example.com           ┌──────────────┐
       └─────► tuyau-server ──QUIC──► │ tuyau-client │ ──► 127.0.0.1:8080
              (public 443)            └──────────────┘
              (tunnel 4433/UDP)
```

Status: alpha. A release can change the wire protocol and its ALPN
(`tuyau/2`). A client and a server with different ALPNs do not connect.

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
- **Client crate**: `tuyau-client` is a Rust crate. With the `axum` feature,
  a `TunnelListener` takes the place of a `TcpListener`. `sdk/ts` is a
  TypeScript SDK.
- **CLI**: flags, `TUYAU_*` env vars, and the token in a file (Docker
  secrets).
- **Pinned tunnel cert**: the client checks the SHA-256 fingerprint of the
  server cert. The tunnel needs no PKI.
- **Reload without a restart**: `-t` checks a config, and `-s reload` loads
  it. A config that does not load changes nothing.
- **Limits and health**: connection limits (global and per IP), routing locks
  that do not poison, `TunnelServer::healthy()` for a watchdog, and a 502
  page that you can replace.

[`docs/config.md`](docs/config.md) gives each key of the server and client
configs.

## Build

You need Rust 1.88 or later. `server` and `client` are subcommands of the
`tuyau` binary.

```bash
cargo build --release                     # binary at target/release/tuyau
cargo install --path crates/tuyau-cli     # binary in ~/.cargo/bin
```

The container image has the server and the client:

```bash
docker build -t tuyau .
```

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
# logs the SHA-256 fingerprint of the tunnel cert
```

### 2. Run the client

```bash
TUYAU_SERVER=tunnel.example.com:4433 \
TUYAU_FINGERPRINT=<copied from server logs> \
TUYAU_TOKEN_FILE=./tuyau-token.hex \
tuyau client --ingress alpha.example.com=127.0.0.1:8080
```

`examples/client.toml` gives the same config as a file.
`examples/docker-compose.yml` runs the client with Compose and a Docker secret.

### 3. Or embed the client in an axum app

```rust
use tuyau_client::{ClientConfig, TunnelClient};

let tunnel = TunnelClient::connect(cfg).await?;
let listener = tunnel.listener();
let shutdown = listener.closed();

axum::serve(listener, my_router)
    .with_graceful_shutdown(shutdown)
    .await?;
```

This needs the `axum` feature of `tuyau-client`.
[`crates/tuyau-client/examples/axum.rs`](crates/tuyau-client/examples/axum.rs)
is the full example.

## Workspace

```
crates/
├── tuyau-protocol/   wire frames, CBOR with a length prefix
├── tuyau-server/     QUIC listener, public listeners, routing table
├── tuyau-client/     QUIC dialer, listener for axum
└── tuyau-cli/        the `tuyau` binary, with `server` and `client`
sdk/
└── ts/               TypeScript client SDK (Bun): serves a local handler
                      through the tunnel, with no Rust CLI
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your
option.
