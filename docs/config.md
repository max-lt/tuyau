# Configuration

`tuyau server --config server.toml` reads one TOML file.
`tuyau client` reads flags and `TUYAU_*` env vars, or a TOML file with
`--config`. [`examples/`](../examples) has a sample of each file.

- [Server](#server)
  - [Top-level keys](#top-level-keys)
  - [Clients](#clients)
  - [Routes](#routes)
  - [TLS modes](#tls-modes)
  - [Certs](#certs)
  - [Client certs](#client-certs)
  - [Client address](#client-address)
  - [Listeners](#listeners)
  - [Which key goes where](#which-key-goes-where)
  - [Check and reload](#check-and-reload)
  - [Embedded server](#embedded-server)
- [Client](#client)

## Server

### Top-level keys

| Key | Default | Value |
|-----|---------|-------|
| `listen_addr` | required | UDP address of the QUIC tunnel listener. |
| `public_listen_addr` | none | TCP address of the public listener, e.g. `0.0.0.0:443`. Without it, the server has no public listener. |
| `tunnel_cert_dir` | directory of the config file | Where the server keeps `tunnel-cert.pem` and `tunnel-key.pem`. |
| `pid_file` | none | Where the server writes its PID, for `-s reload`. |
| `max_public_connections` | 1024 | Public connections in progress. The server closes a connection above this limit. |
| `error_502_file` | built-in page | HTML body of the 502 of a terminated host without a live target. |
| `tls_cert_file`, `tls_key_file` | none | Short form of one default `imported` issuer. See [Certs](#certs). |
| `[acme]` | none | Short form of one default `acme` issuer. See [Certs](#certs). |
| `client_ca_file` | none | PEM CA bundle. See [Client certs](#client-certs). |

At its first start, the server makes the tunnel cert and logs its SHA-256
fingerprint. The clients pin this fingerprint.

### Clients

```toml
[[clients]]
name = "home"
token = "<openssl rand -hex 32>"
balance = "last-write-wins"
```

| Key | Default | Value |
|-----|---------|-------|
| `name` | required | Unique. A `[[hostnames]]` entry names the client with it. |
| `token` | required | 32 bytes, 64 lowercase hex characters. |
| `balance` | `last-write-wins` | What the server does when two or more tunnels use the token. |

`balance` values:

- `last-write-wins`: the newest tunnel replaces the previous one.
- `round-robin`: all tunnels stay, and the server shares the connections
  between them.

### Routes

A route sends the connections of a host to a target. There are two tables:

- `[[hostnames]]`: the target is the tunnel of a client.
  `client = "<name>"`. The client sends the stream to its local service, as
  its [ingress](#client) tells.
- `[[upstreams]]`: the target is on the server machine. Set exactly one of:
  - `local_addr`: a TCP address, e.g. `127.0.0.1:8080`;
  - `local_socket`: a Unix socket, e.g. `/run/app.sock`;
  - `internal_upstream`: the name of an internal upstream of a program that
    embeds the server. See [Embedded server](#embedded-server).

A server needs at least one client or one upstream.

```toml
[[hostnames]]
host = "app.example.com"
client = "home"

[[upstreams]]
host = "db.example.com"
local_addr = "127.0.0.1:5432"
tls_mode = "tls_offload"
```

The server finds the route of a connection by its host. On the public
listener, the host is the SNI of the TLS ClientHello.

- The match ignores case.
- A `[[hostnames]]` host is a name.
- An `[[upstreams]]` host is a name, `*.example.com` (one label under
  `example.com`) or `*` (all the other hosts).
- A name wins over `*.example.com`, and `*.example.com` wins over `*`.
- An upstream wins over a tunnel route of the same host. A client cannot take
  a host of an upstream.
- A host of `[[hostnames]]` does not go to a wildcard upstream, also when no
  tunnel of its client is connected.
- A listener has one route at most for a host. The public listener is one
  listener, and each `[[listeners]]` entry is another.

| Key | Default | Value |
|-----|---------|-------|
| `host` | required | See above. |
| `client` | required in `[[hostnames]]` | Name of a `[[clients]]` entry. |
| `tls_mode` | `terminated` | See [TLS modes](#tls-modes). |
| `tls_cert_file`, `tls_key_file` | none | The cert of this host. See [Certs](#certs). |
| `issuer` | none | Name of the issuer of the cert of this host. |
| `client_ca`, `client_auth` | none | See [Client certs](#client-certs). |
| `proxy_protocol` | none | `v1` or `v2`. See [Client address](#client-address). |
| `listener` | none | Name of a `[[listeners]]` entry. Without it, the route is on the public listener. |

### TLS modes

| `tls_mode` | The server | The target gets | Cert on the server |
|------------|------------|-----------------|--------------------|
| `terminated` | terminates TLS and proxies HTTP. HTTP/2 from the client becomes HTTP/1.1 to the target. | HTTP | yes |
| `tls_offload` | terminates TLS and sends the bytes. | the plaintext bytes, e.g. Postgres, Redis, MQTT | yes |
| `passthrough` | reads the SNI only. | the TLS bytes, ClientHello included | no |

In `passthrough` mode, the server never decrypts the connection. The target
terminates TLS.

A `terminated` tunnel host gets a 502 page when no tunnel of its client is
connected. A client without ALPN on a `terminated` host gets a byte stream
through a tunnel, e.g. SSH, and HTTP/1.1 to an upstream.

### Certs

The server needs a cert for each host in `terminated` or `tls_offload` mode,
and for the `server_name` of each listener. It finds the cert of a host in
this order:

1. the cert of the entry: `tls_cert_file` and `tls_key_file`;
2. the issuer that the entry names with `issuer`;
3. the issuer whose cert covers the host: the DNS name constraints of a CA,
   the SANs of an imported cert. The issuer that is closest to the host wins;
4. the issuer with `default = true`;
5. a self-signed cert.

An entry sets `issuer` or its own cert, not both.

```toml
[[issuers]]
name = "letsencrypt"
kind = "acme"
contact = "mailto:ops@example.com"
cache_dir = "/var/lib/tuyau/acme"
production = true
default = true

[[issuers]]
name = "home"
kind = "local_ca"
cert_file = "/etc/tuyau/home-ca.pem"
key_file = "/etc/tuyau/home-ca.key"
```

| `kind` | Keys | Cert |
|--------|------|------|
| `acme` | `contact` (`mailto:`), `cache_dir`, `production` (default `false`: Let's Encrypt staging) | Let's Encrypt, TLS-ALPN-01 challenge on the public listener. Names only, not `*.example.com`. |
| `local_ca` | `cert_file`, `key_file` | The server signs a cert for the host at its first handshake. The key is PKCS#8 (`BEGIN PRIVATE KEY`). For an intermediate CA, put the CA and its chain in `cert_file`, in that order. |
| `imported` | `cert_file`, `key_file` | A PEM chain (leaf first) and its key, e.g. from DNS-01. |
| `self_signed` | none | A self-signed cert per host. |

Issuer names are unique. One issuer at most has `default = true`.

`[acme]` and the top-level `tls_cert_file` and `tls_key_file` are the short
form of one default issuer. Do not use them with `[[issuers]]`.

Convert a SEC1 key (`BEGIN EC PRIVATE KEY`) to PKCS#8:

```bash
openssl pkcs8 -topk8 -nocrypt -in ca.key -out ca-pkcs8.key
```

### Client certs

`client_ca_file` and `client_ca` make the server ask the client for a cert.
They apply to `terminated` and `tls_offload` hosts only. In `passthrough`
mode, the target does the handshake.

**`client_ca_file`** is server-wide. Each terminated host without
`client_ca` accepts only a client with a cert that this CA signed. Use it
behind a proxy that authenticates to the origin, e.g. Cloudflare
Authenticated Origin Pulls. An ACME challenge passes without a client cert.

**`client_ca`** applies to one host. It names a `[[client_cas]]` entry, and
takes the place of `client_ca_file` for this host. Feature `mtls`.

```toml
[[client_cas]]
name = "home"
cert_file = "/etc/tuyau/home-clients.pem"
crl_file = "/etc/tuyau/home-clients.crl"

[[upstreams]]
host = "admin.example.com"
local_addr = "127.0.0.1:3110"
client_ca = "home"
client_auth = "optional"
```

| Key | Default | Value |
|-----|---------|-------|
| `name` | required | Unique. |
| `cert_file` | required | PEM bundle of one or more CA certs. |
| `crl_file` | none | PEM CRLs. The server refuses a cert that they list. A reload reads the file again. |

`client_auth` values:

- `required`: the server closes a connection without a good cert.
- `optional`: a connection without a cert passes.

An HTTP target of a host with `client_ca` gets these headers:

| Header | Value |
|--------|-------|
| `X-Client-Cert-Verified` | `SUCCESS` or `NONE` |
| `X-Client-Cert-Subject` | Subject DN of the cert |
| `X-Client-Cert-Issuer` | Issuer DN of the cert |
| `X-Client-Cert-Serial` | Serial, lowercase hex |
| `X-Client-Cert-Fingerprint` | SHA-256 of the cert, lowercase hex |

The server removes the `X-Client-Cert-*` headers that the client sends, on
all terminated hosts.

### Client address

**HTTP.** On a `terminated` host, each request gets `X-Real-IP` and
`X-Forwarded-For` with the address of the client. If the connection passed
the `client_ca_file` check, the address comes from `CF-Connecting-IP`. Else
it is the TCP peer, and the server removes the `CF-Connecting-IP`,
`X-Real-IP` and `X-Forwarded-For` that the client sent.

**PROXY protocol.** `proxy_protocol = "v1"` (text) or `"v2"` (binary) puts a
PROXY protocol header before the first byte to the target. The target, e.g.
nginx, HAProxy, Postfix or Dovecot, must expect the header, or each
connection fails. Feature `proxy-protocol`.

- `passthrough` and `tls_offload` routes take it.
- A `terminated` route on the public listener does not take it: its target
  connections carry the requests of more than one client.
- A route on a `[[listeners]]` entry takes it.
- An `internal_upstream` does not take it: the internal upstream gets the
  address of the client in `InternalConnect`.

Through a tunnel, the header starts the stream, and the client sends it to
its local service.

### Listeners

A `[[listeners]]` entry is a TCP port in addition to the public listener. Its
protocol tells it the host of each connection. Feature `smtp`.

```toml
[[listeners]]
name = "mx"
addr = "0.0.0.0:25"
protocol = "smtp"
server_name = "mx.example.com"
issuer = "letsencrypt"

[[hostnames]]
host = "example.com"
client = "home"
listener = "mx"

[[upstreams]]
host = "*"
listener = "mx"
local_addr = "127.0.0.1:2525"
proxy_protocol = "v2"
```

| Key | Default | Value |
|-----|---------|-------|
| `name` | required | Unique. A route names the listener with it. |
| `addr` | required | TCP address. Not the address of another listener or of `public_listen_addr`. |
| `protocol` | required | `smtp`. |
| `server_name` | required | A name, not a `*` pattern. The listener uses it in its greeting, and as the name of its cert. |
| `issuer` | none | The issuer of the cert of `server_name`. |
| `tls_cert_file`, `tls_key_file` | none | The cert of `server_name`. Not with `issuer`. |

The listener terminates TLS with the cert of `server_name`, also when the
client sends no SNI. It finds this cert as it finds the cert of a host. See
[Certs](#certs). An `acme` issuer validates `server_name` with a TLS-ALPN-01
challenge on the public listener: set `public_listen_addr`, and point the DNS
name `server_name` to the server.

A route on a listener does not take `tls_mode`, `tls_cert_file`,
`tls_key_file`, `issuer`, `client_ca` or `client_auth`. Its target gets the
plaintext. Through a tunnel, the stream has the mode `tls_offload` and the
name of the listener. The client sends it to the `[[ingress]]` rule with the
same `listener` and `host`.

**`smtp`**: a mail exchanger (MX) for the domains of the routes.

- The host of a route is the domain of a recipient, from `RCPT TO`, in
  lowercase. A `*.example.com` or `*` upstream matches it as it matches a
  hostname.
- The greeting is `220 <server_name> ESMTP`. `EHLO` gives `PIPELINING`,
  `8BITMIME`, `SMTPUTF8`, `ENHANCEDSTATUSCODES`, and `STARTTLS` before TLS.
- STARTTLS is optional for the client. The listener discards the bytes that
  the client sends after `STARTTLS` and before the TLS handshake.
- The first recipient with a route selects the target of the transaction.
  The listener connects to the target and writes the PROXY protocol header if
  the route sets it. Then it sends the `EHLO` (or `HELO`) and the `MAIL FROM`
  of the client.
- The listener sends each `RCPT TO` and `DATA` of the transaction to the
  target, and gives the reply of the target to the client.
- Each transaction selects its target again. The listener keeps the
  connection to the target for the next transaction to the same target.
- The timeouts are those of RFC 5321: 5 minutes for a command or a reply,
  3 minutes for a block of a message, 10 minutes for the end of a message.

The listener gives these replies itself:

| Case | Reply |
|------|-------|
| The domain has no route. | `550 5.7.1` |
| The domain has a route, but no tunnel is connected or the target does not answer. | `451 4.4.1` |
| The target of the recipient is not the target of the transaction. The client sends the recipient again in another transaction. | `452 4.5.3` |
| The connection to the target stops. | `451 4.4.2` |
| A message has a CR or an LF without the other. The listener closes the connection. | `554 5.5.2` |
| `VRFY` | `252 2.5.0` |
| `AUTH`, `BDAT` and the other commands | `502 5.5.2` |

The listener is not a submission server (port 587): it has no `AUTH`.

With the `dynamic` feature, the server knows a host of a listener that the
backend gives only while its client is connected. Without a tunnel, its
domain gets `550 5.7.1`.

### Which key goes where

| Key | `terminated` | `tls_offload` | `passthrough` | On a listener |
|-----|:---:|:---:|:---:|:---:|
| `tls_cert_file`, `tls_key_file` | yes | yes | no | no |
| `issuer` | yes | yes | no | no |
| `client_ca`, `client_auth` | yes | yes | no | no |
| `proxy_protocol` | no | yes | yes | yes |

Only `[[upstreams]]` take a `*.example.com` or `*` host. `client_auth` needs
`client_ca`. `issuer = "<acme issuer>"` needs a name, not
a pattern. `proxy_protocol` does not go with `internal_upstream`.

A build without the feature of a key refuses a config that sets it:

| Feature | Keys |
|---------|------|
| `mtls` | `[[client_cas]]`, `client_ca` |
| `proxy-protocol` | `proxy_protocol` |
| `smtp` | `[[listeners]]`, `listener` |

The three features are on by default.

### Check and reload

```bash
tuyau server --config server.toml -t          # check the config, load its files
tuyau server --config server.toml -s reload   # send SIGHUP to the pid_file PID
```

`-t` checks the config and loads its cert files, keys and issuers. A reload
loads the clients, the routes, the cert files, the issuers and the client
CAs again. The server keeps its sockets. A config that does not load changes
nothing. A connected tunnel keeps its routes until it connects again.

These keys need a restart: `listen_addr`, `public_listen_addr`,
`tunnel_cert_dir`, `client_ca_file`, `error_502_file`,
`max_public_connections` and `[[listeners]]`. A reload logs a change to them,
and does not apply it.

### Embedded server

A Rust program can embed `tuyau-server`. With the `dynamic` feature:

- `TunnelServer::start_with` takes a `RoutingBackend`. The backend gives the
  clients and their hosts. The config gives the other keys, and
  `[[clients]]` and `[[hostnames]]` stay empty.
- `set_internal_upstream(name, upstream)` serves the upstreams with
  `internal_upstream = "<name>"`. `InternalListener::channel` gives one that
  `axum::serve` takes (feature `axum`).
- `set_terminated_domains`, `set_issuers` and `set_client_cas` replace these
  settings at runtime.
- `capabilities()` tells which features the build has.

## Client

```bash
TUYAU_SERVER=tunnel.example.com:4433 \
TUYAU_FINGERPRINT=<fingerprint of the server> \
TUYAU_TOKEN_FILE=/run/secrets/tuyau-token \
tuyau client --ingress app.example.com=127.0.0.1:8080
```

| TOML key | Flag | Env | Value |
|----------|------|-----|-------|
| `server_addr` | `--server` | `TUYAU_SERVER` | `host:port` of the tunnel listener. |
| `server_cert_fingerprint_sha256` | `--fingerprint` | `TUYAU_FINGERPRINT` | SHA-256 of the tunnel cert, 64 hex characters. |
| `token` | `--token-file` | `TUYAU_TOKEN_FILE`, `TUYAU_TOKEN` | The token of a `[[clients]]` entry. A file, or hex in `TUYAU_TOKEN`. |
| `client_name` | `--name` | `TUYAU_NAME` | Name in the server logs. Default: the machine hostname. |
| `[[ingress]]` | `--ingress HOST=LOCAL_ADDR` | none | Where the client sends each host. |

An `[[ingress]]` rule has a `host`, a `local_addr` (`host:port`) and an
optional `listener`. The server decides which hosts go to the client. The
ingress only tells the client where to send them. A stream without a rule is
closed.

```toml
[[ingress]]
host = "app.example.com"
local_addr = "127.0.0.1:8080"

[[ingress]]
host = "example.com"
listener = "mx"
local_addr = "127.0.0.1:2525"
```

A rule with `listener` takes the streams of that listener only. `--ingress`
makes rules of the public listener.
