//! SMTP listeners: a mail exchanger that routes each transaction by the domain
//! of its recipients.
//!
//! The listener answers the client until the first `RCPT TO`, and terminates
//! STARTTLS with the cert of its `server_name`. The first recipient picks the
//! route: the listener connects to its target, replays the `EHLO` and the
//! `MAIL FROM` of the client, then passes each command of the transaction and
//! relays the reply of the target. A recipient of another target gets
//! `452 4.5.3`, and the client sends it again in another transaction.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig as RustlsServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::cert;
use crate::config::{ListenerEntry, ProxyProtocol, TlsMode};
use crate::error::ServerError;
use crate::internal::Internal;
use crate::issuers::Issuers;
use crate::public::{
    self, ACCEPT_ERROR_BACKOFF, Ends, ListenerHandle, PerIpLimiter, max_conns_per_ip,
};
use crate::routes::{Route, RoutingTable, UpstreamTarget};

/// The timeouts of RFC 5321, section 4.5.3.2.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const REPLY_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const DATA_BLOCK_TIMEOUT: Duration = Duration::from_secs(3 * 60);
const DATA_END_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const TLS_ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);
const QUIT_TIMEOUT: Duration = Duration::from_secs(5);

/// A command line is 512 octets; the parameters of the extensions add to it.
const MAX_LINE: usize = 4096;
const MAX_REPLY_LINES: usize = 100;

/// Bind the listener of `entry` and serve it until `cancel`.
pub(crate) async fn start(
    entry: &ListenerEntry,
    issuers: Arc<Issuers>,
    routes: RoutingTable,
    internal: Internal,
    max_conns: usize,
    cancel: CancellationToken,
) -> Result<ListenerHandle, ServerError> {
    let own = match (&entry.tls_cert_file, &entry.tls_key_file) {
        (Some(cert_file), Some(key_file)) => {
            let (chain, key) = cert::load_chain(cert_file, key_file)?;
            let signing_key =
                rustls::crypto::ring::sign::any_supported_type(&key).map_err(ServerError::Tls)?;
            Some(Arc::new(CertifiedKey::new(chain, signing_key)))
        }
        _ => None,
    };
    let resolver = Arc::new(ServerNameCert {
        server_name: entry.server_name.clone(),
        own,
        issuers,
    });
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = RustlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(ServerError::Tls)?
        .with_no_client_auth()
        .with_cert_resolver(resolver);

    let listener = TcpListener::bind(entry.addr).await?;
    let local_addr = listener.local_addr()?;
    let shared = Arc::new(Shared {
        name: entry.name.clone(),
        server_name: entry.server_name.clone(),
        tls: TlsAcceptor::from(Arc::new(tls)),
        routes,
        internal,
    });

    let join = tokio::spawn(accept_loop(listener, shared, max_conns, cancel));
    Ok(ListenerHandle { local_addr, join })
}

/// The cert of `server_name`, whatever SNI the client sends: an SMTP client
/// often sends none.
#[derive(Debug)]
struct ServerNameCert {
    server_name: String,
    own: Option<Arc<CertifiedKey>>,
    issuers: Arc<Issuers>,
}

impl ResolvesServerCert for ServerNameCert {
    fn resolve(&self, ch: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match &self.own {
            Some(certified) => Some(certified.clone()),
            None => self.issuers.resolve_name(&self.server_name, ch),
        }
    }
}

/// What the connections of one listener share.
struct Shared {
    name: String,
    server_name: String,
    tls: TlsAcceptor,
    routes: RoutingTable,
    internal: Internal,
}

/// As the accept loop of the public listener: a global and a per-IP cap, and
/// a connection past them is closed.
async fn accept_loop(
    listener: TcpListener,
    shared: Arc<Shared>,
    max_conns: usize,
    cancel: CancellationToken,
) {
    let limiter = Arc::new(Semaphore::new(max_conns));
    let per_ip = PerIpLimiter::new(max_conns_per_ip(max_conns));
    loop {
        let (stream, peer) = tokio::select! {
            _ = cancel.cancelled() => break,
            accept = listener.accept() => match accept {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::warn!(listener = %shared.name, error = %e, "accept failed; backing off");
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    continue;
                }
            },
        };
        let Ok(permit) = limiter.clone().try_acquire_owned() else {
            tracing::debug!(listener = %shared.name, peer = %peer, "connection cap reached, shedding");
            continue;
        };
        let Some(ip_permit) = per_ip.try_acquire(peer.ip()) else {
            tracing::debug!(listener = %shared.name, peer = %peer, "per-IP connection cap reached, shedding");
            continue;
        };
        let Ok(local) = stream.local_addr() else {
            continue;
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            let _permits = (permit, ip_permit);
            let ends = Ends { peer, local };
            let name = shared.name.clone();
            match serve(shared, stream, ends).await {
                Ok(()) => tracing::info!(listener = %name, peer = %peer, "smtp connection closed"),
                Err(e) => {
                    tracing::info!(listener = %name, peer = %peer, error = %e, "smtp connection ended")
                }
            }
        });
    }
}

async fn serve(shared: Arc<Shared>, stream: TcpStream, ends: Ends) -> io::Result<()> {
    let mut client = Conn::new(Box::new(stream));
    let mut session = Session {
        shared,
        ends,
        tls: false,
        helo: None,
        mail: None,
        recipients: 0,
        upstream: None,
    };

    let greeting = format!("220 {} ESMTP\r\n", session.shared.server_name);
    client.write(greeting.as_bytes()).await?;

    let end = loop {
        let line = match client.read_line(COMMAND_TIMEOUT).await {
            Ok(Some(line)) => line,
            Ok(None) => break client.write(b"500 5.5.2 Line too long\r\n").await,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                break client.write(b"421 4.4.2 Timeout\r\n").await;
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break Ok(()),
            Err(e) => break Err(e),
        };
        match session.command(&mut client, line).await {
            Ok(Next::Read) => {}
            Ok(Next::StartTls) => match session.start_tls(client).await {
                Ok(tls) => client = tls,
                Err(e) => break Err(e),
            },
            Ok(Next::Close) => break Ok(()),
            Err(e) => break Err(e),
        }
    };

    session.drop_upstream().await;
    end
}

/// What the session does after a command.
enum Next {
    Read,
    StartTls,
    Close,
}

struct Session {
    shared: Arc<Shared>,
    ends: Ends,
    tls: bool,
    /// The `EHLO` or `HELO` line of the client, for the replay.
    helo: Option<Vec<u8>>,
    /// The `MAIL FROM` line of the open transaction.
    mail: Option<Vec<u8>>,
    /// The recipients that the target of the transaction accepted.
    recipients: usize,
    upstream: Option<Upstream>,
}

/// A connection to a target, after its greeting and the `EHLO` of the client.
struct Upstream {
    target: Target,
    conn: Conn,
    /// The `MAIL FROM` of the open transaction got a positive reply.
    mail_sent: bool,
}

/// Two recipients go in one transaction if they have the same target.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    /// The client picks its local service by domain, so a tunnel takes one
    /// domain.
    Tunnel { client: String, domain: String },
    Local {
        target: UpstreamTarget,
        proxy_protocol: Option<ProxyProtocol>,
    },
}

impl Session {
    async fn command(&mut self, client: &mut Conn, line: Vec<u8>) -> io::Result<Next> {
        let text = &line[..line.len() - 2];
        if text.contains(&b'\r') || text.contains(&b'\n') {
            client.write(b"500 5.5.2 Bare CR or LF\r\n").await?;
            return Ok(Next::Read);
        }

        let verb = verb(text);
        match verb.as_str() {
            "EHLO" | "HELO" => {
                if text.len() <= 5 {
                    client.write(b"501 5.5.4 Domain required\r\n").await?;
                    return Ok(Next::Read);
                }
                self.drop_upstream().await;
                self.reset();
                self.helo = Some(line);
                let reply = match verb.as_str() {
                    "EHLO" => ehlo_reply(&self.shared.server_name, self.tls),
                    _ => format!("250 {}\r\n", self.shared.server_name),
                };
                client.write(reply.as_bytes()).await?;
            }
            "STARTTLS" if self.tls => {
                client.write(b"503 5.5.1 TLS already active\r\n").await?;
            }
            "STARTTLS" => {
                client.write(b"220 2.0.0 Ready to start TLS\r\n").await?;
                return Ok(Next::StartTls);
            }
            "MAIL" if self.helo.is_none() => {
                client.write(b"503 5.5.1 Send EHLO first\r\n").await?;
            }
            "MAIL" if self.mail.is_some() => {
                client.write(b"503 5.5.1 Nested MAIL command\r\n").await?;
            }
            "MAIL" if !starts_with_ignore_case(text, b"MAIL FROM:") => {
                client
                    .write(b"501 5.5.4 Syntax: MAIL FROM:<address>\r\n")
                    .await?;
            }
            "MAIL" => {
                self.mail = Some(line);
                client.write(b"250 2.1.0 OK\r\n").await?;
            }
            "RCPT" if self.mail.is_none() => {
                client.write(b"503 5.5.1 Send MAIL first\r\n").await?;
            }
            "RCPT" => self.recipient(client, line).await?,
            "DATA" => self.data(client, line).await?,
            "RSET" => {
                self.reset_upstream().await;
                self.reset();
                client.write(b"250 2.0.0 OK\r\n").await?;
            }
            "NOOP" => client.write(b"250 2.0.0 OK\r\n").await?,
            "VRFY" => client.write(b"252 2.5.0 Cannot VRFY user\r\n").await?,
            "QUIT" => {
                client.write(b"221 2.0.0 Bye\r\n").await?;
                return Ok(Next::Close);
            }
            _ => {
                client
                    .write(b"502 5.5.2 Command not implemented\r\n")
                    .await?
            }
        }
        Ok(Next::Read)
    }

    /// The listener discards what the client sent after `STARTTLS`, as
    /// RFC 3207 asks: a command there is not protected.
    async fn start_tls(&mut self, client: Conn) -> io::Result<Conn> {
        let accept = self.shared.tls.accept(client.io);
        let stream = tokio::time::timeout(TLS_ACCEPT_TIMEOUT, accept)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS accept timeout"))??;

        self.drop_upstream().await;
        self.reset();
        self.helo = None;
        self.tls = true;
        Ok(Conn::new(Box::new(stream)))
    }

    async fn recipient(&mut self, client: &mut Conn, line: Vec<u8>) -> io::Result<()> {
        let Some(domain) = recipient_domain(&line) else {
            return client
                .write(b"501 5.1.3 Bad recipient address syntax\r\n")
                .await;
        };

        let listener = Some(self.shared.name.as_str());
        let Some(route) = self.shared.routes.lookup(listener, &domain) else {
            if self.shared.routes.knows(listener, &domain) {
                return client
                    .write(b"451 4.4.1 No target available, try again later\r\n")
                    .await;
            }
            tracing::info!(listener = %self.shared.name, peer = %self.ends.peer, domain = %domain, "smtp recipient without a route");
            return client.write(b"550 5.7.1 Relay access denied\r\n").await;
        };
        let target = Target::of(&route, &domain);

        if self.upstream.as_ref().is_some_and(|u| u.target != target) {
            if self.recipients > 0 {
                return client
                    .write(b"452 4.5.3 Too many recipients, send this one apart\r\n")
                    .await;
            }
            self.drop_upstream().await;
        }

        if self.upstream.is_none() {
            let helo = self.helo.clone().expect("MAIL comes after EHLO");
            match connect(&self.shared, self.ends, &helo, route, target, &domain).await {
                Ok(upstream) => self.upstream = Some(upstream),
                Err(reply) => return client.write(&reply).await,
            }
        }

        let mail = self.mail.clone().expect("RCPT comes after MAIL");
        let upstream = self.upstream.as_mut().expect("connected above");
        let reply = async {
            if !upstream.mail_sent {
                let reply = upstream.conn.exchange(&mail, REPLY_TIMEOUT).await?;
                if !reply.positive() {
                    return Ok(reply);
                }
                upstream.mail_sent = true;
            }
            upstream.conn.exchange(&line, REPLY_TIMEOUT).await
        }
        .await;

        match reply {
            Ok(reply) => {
                if reply.positive() {
                    self.recipients += 1;
                }
                tracing::info!(listener = %self.shared.name, peer = %self.ends.peer, domain = %domain, code = reply.code, "smtp recipient routed");
                client.write(&reply.bytes).await
            }
            Err(e) => {
                tracing::warn!(listener = %self.shared.name, peer = %self.ends.peer, domain = %domain, error = %e, "smtp target failed");
                self.upstream = None;
                client
                    .write(b"451 4.4.2 Connection to the target lost\r\n")
                    .await
            }
        }
    }

    async fn data(&mut self, client: &mut Conn, line: Vec<u8>) -> io::Result<()> {
        if self.mail.is_none() {
            return client.write(b"503 5.5.1 Send MAIL first\r\n").await;
        }
        if self.recipients == 0 {
            return client.write(b"554 5.5.1 No valid recipients\r\n").await;
        }
        let Some(upstream) = self.upstream.as_mut() else {
            self.reset();
            return client
                .write(b"451 4.4.2 Connection to the target lost\r\n")
                .await;
        };

        let reply = match upstream.conn.exchange(&line, REPLY_TIMEOUT).await {
            Ok(reply) => reply,
            Err(_) => {
                self.upstream = None;
                self.reset();
                return client
                    .write(b"451 4.4.2 Connection to the target lost\r\n")
                    .await;
            }
        };
        client.write(&reply.bytes).await?;
        if reply.code != 354 {
            return Ok(());
        }

        match forward_message(client, &mut upstream.conn).await? {
            Message::Sent => {}
            Message::BareNewline => {
                // A target that takes a bare LF as the end of the message
                // would read the rest as commands of the client
                client
                    .write(b"554 5.5.2 Bare CR or LF in the message\r\n")
                    .await?;
                self.upstream = None;
                return Err(io::Error::other("bare CR or LF in a message"));
            }
            Message::TargetLost => {
                self.upstream = None;
                self.reset();
                return client
                    .write(b"451 4.4.2 Connection to the target lost\r\n")
                    .await;
            }
        }

        let reply = upstream.conn.read_reply(DATA_END_TIMEOUT).await;
        upstream.mail_sent = false;
        self.reset();
        match reply {
            Ok(reply) => client.write(&reply.bytes).await,
            Err(_) => {
                self.upstream = None;
                client
                    .write(b"451 4.4.2 Connection to the target lost\r\n")
                    .await
            }
        }
    }

    /// End the transaction of the listener.
    fn reset(&mut self) {
        self.mail = None;
        self.recipients = 0;
    }

    /// End the transaction of the target, if it has one.
    async fn reset_upstream(&mut self) {
        let Some(upstream) = self.upstream.as_mut() else {
            return;
        };
        if !upstream.mail_sent {
            return;
        }
        match upstream.conn.exchange(b"RSET\r\n", REPLY_TIMEOUT).await {
            Ok(_) => upstream.mail_sent = false,
            Err(_) => self.upstream = None,
        }
    }

    async fn drop_upstream(&mut self) {
        let Some(mut upstream) = self.upstream.take() else {
            return;
        };
        let quit = upstream.conn.write(b"QUIT\r\n");
        let _ = tokio::time::timeout(QUIT_TIMEOUT, quit).await;
    }
}

/// The target, after its greeting and the `EHLO` of the client; else the reply
/// for the client.
async fn connect(
    shared: &Shared,
    ends: Ends,
    helo: &[u8],
    route: Route,
    target: Target,
    domain: &str,
) -> Result<Upstream, Vec<u8>> {
    let unavailable = b"451 4.4.1 Target unavailable, try again later\r\n".to_vec();
    let peer = ends.peer;
    let listener = Some(shared.name.as_str());

    let io: Box<dyn Io> = match route {
        Route::Tunnel(entry) => {
            let header = ends.proxy_header(entry.proxy_protocol);
            let Some((mut send, recv)) =
                public::open_tunnel_stream(&entry, listener, domain, peer).await
            else {
                return Err(unavailable);
            };
            if !public::send_proxy_header(&mut send, header, domain, peer).await {
                return Err(unavailable);
            }
            Box::new(tokio::io::join(recv, send))
        }
        Route::Local {
            target: UpstreamTarget::Tcp(addr),
            proxy_protocol,
        } => {
            let Some(mut stream) = public::connect_tcp(addr, domain, peer).await else {
                return Err(unavailable);
            };
            let header = ends.proxy_header(proxy_protocol);
            if !public::send_proxy_header(&mut stream, header, domain, peer).await {
                return Err(unavailable);
            }
            Box::new(stream)
        }
        Route::Local {
            target: UpstreamTarget::Unix(path),
            proxy_protocol,
        } => {
            let Some(mut stream) = public::connect_unix(&path, domain, peer).await else {
                return Err(unavailable);
            };
            let header = ends.proxy_header(proxy_protocol);
            if !public::send_proxy_header(&mut stream, header, domain, peer).await {
                return Err(unavailable);
            }
            Box::new(stream)
        }
        Route::Local {
            target: UpstreamTarget::Internal(name),
            ..
        } => {
            let internal = shared
                .internal
                .connect(&name, domain, peer, TlsMode::TlsOffload);
            let Some(stream) = internal.await else {
                return Err(unavailable);
            };
            Box::new(stream)
        }
    };

    let mut conn = Conn::new(io);
    let greeted = async {
        let greeting = conn.read_reply(REPLY_TIMEOUT).await?;
        if greeting.code != 220 {
            return Ok(greeting);
        }
        conn.exchange(helo, REPLY_TIMEOUT).await
    }
    .await;

    match greeted {
        Ok(reply) if reply.positive() => Ok(Upstream {
            target,
            conn,
            mail_sent: false,
        }),
        Ok(reply) => Err(reply.bytes),
        Err(e) => {
            tracing::warn!(listener = %shared.name, peer = %peer, domain = %domain, error = %e, "smtp target greeting failed");
            Err(unavailable)
        }
    }
}

impl Target {
    fn of(route: &Route, domain: &str) -> Self {
        match route {
            Route::Tunnel(entry) => Self::Tunnel {
                client: entry.client_name.clone(),
                domain: domain.to_owned(),
            },
            Route::Local {
                target,
                proxy_protocol,
            } => Self::Local {
                target: target.clone(),
                proxy_protocol: *proxy_protocol,
            },
        }
    }
}

fn ehlo_reply(server_name: &str, tls: bool) -> String {
    let mut lines = vec![
        server_name,
        "PIPELINING",
        "8BITMIME",
        "SMTPUTF8",
        "ENHANCEDSTATUSCODES",
    ];
    if !tls {
        lines.push("STARTTLS");
    }

    let last = lines.len() - 1;
    lines
        .iter()
        .enumerate()
        .map(|(i, line)| match i == last {
            true => format!("250 {line}\r\n"),
            false => format!("250-{line}\r\n"),
        })
        .collect()
}

/// The command of `text`, in upper case.
fn verb(text: &[u8]) -> String {
    let end = text.iter().position(|&b| b == b' ').unwrap_or(text.len());
    String::from_utf8_lossy(&text[..end]).to_ascii_uppercase()
}

fn starts_with_ignore_case(text: &[u8], prefix: &[u8]) -> bool {
    text.len() >= prefix.len() && text[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// The lowercase domain of `RCPT TO:<local@domain> parameters`.
fn recipient_domain(line: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(line).ok()?.trim_end_matches("\r\n");
    if !starts_with_ignore_case(text.as_bytes(), b"RCPT TO:") {
        return None;
    }
    let path = text["RCPT TO:".len()..].trim_start().strip_prefix('<')?;
    let mailbox = &path[..path.find('>')?];
    // A source route (`@relay:user@domain`) is ignored, as RFC 5321 allows
    let mailbox = match mailbox.starts_with('@') {
        true => mailbox.split_once(':')?.1,
        false => mailbox,
    };
    let (_, domain) = mailbox.rsplit_once('@')?;
    let domain = domain.trim_end_matches('.');

    if domain.is_empty() || domain.contains(char::is_whitespace) {
        return None;
    }
    Some(domain.to_ascii_lowercase())
}

/// How the message of a `DATA` command ended.
enum Message {
    Sent,
    /// The target did not take the whole message.
    TargetLost,
    BareNewline,
}

/// Pass the message from the client to the target, up to and with the line
/// of a single dot. A command that the client pipelined after it stays in
/// the buffer of the client.
async fn forward_message(client: &mut Conn, target: &mut Conn) -> io::Result<Message> {
    let mut scan = Scan::LineStart;
    let mut target_ok = true;
    loop {
        if client.buf.is_empty() {
            tokio::time::timeout(DATA_BLOCK_TIMEOUT, client.fill())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "message timeout"))??;
        }

        let (chunk, end) = match scan.next(&client.buf) {
            Scanned::End(n) => (client.buf.drain(..n).collect::<Vec<u8>>(), true),
            Scanned::More => (std::mem::take(&mut client.buf), false),
            Scanned::BareNewline => return Ok(Message::BareNewline),
        };

        if target_ok && target.write(&chunk).await.is_err() {
            target_ok = false;
        }
        if end {
            return Ok(match target_ok {
                true => Message::Sent,
                false => Message::TargetLost,
            });
        }
    }
}

/// Where the scan of a message is: the end of a message is `CRLF . CRLF`, and
/// the CRLF of the `DATA` line is the first one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scan {
    LineStart,
    Text,
    Cr,
    Dot,
    DotCr,
}

#[derive(Debug, PartialEq, Eq)]
enum Scanned {
    /// The message ends after this many bytes.
    End(usize),
    More,
    /// A CR without LF, or an LF without CR.
    BareNewline,
}

impl Scan {
    fn next(&mut self, chunk: &[u8]) -> Scanned {
        for (i, &byte) in chunk.iter().enumerate() {
            *self = match (*self, byte) {
                (Self::DotCr, b'\n') => return Scanned::End(i + 1),
                (Self::Cr, b'\n') => Self::LineStart,
                (Self::Cr | Self::DotCr, _) | (_, b'\n') => return Scanned::BareNewline,
                (Self::Dot, b'\r') => Self::DotCr,
                (_, b'\r') => Self::Cr,
                (Self::LineStart, b'.') => Self::Dot,
                _ => Self::Text,
            };
        }
        Scanned::More
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// A connection that reads lines: the bytes after a line stay in `buf`.
struct Conn {
    io: Box<dyn Io>,
    buf: Vec<u8>,
}

/// A reply of a target, with its CRLFs.
struct Reply {
    code: u16,
    bytes: Vec<u8>,
}

impl Reply {
    fn positive(&self) -> bool {
        (200..400).contains(&self.code)
    }
}

impl Conn {
    fn new(io: Box<dyn Io>) -> Self {
        Self {
            io,
            buf: Vec::new(),
        }
    }

    async fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.io.write_all(bytes).await?;
        self.io.flush().await
    }

    async fn fill(&mut self) -> io::Result<()> {
        let mut chunk = [0u8; 8192];
        let n = self.io.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(())
    }

    /// A line with its CRLF; `None` past `MAX_LINE`.
    async fn read_line(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
        let read = async {
            loop {
                if let Some(end) = self.buf.windows(2).position(|w| w == b"\r\n") {
                    return Ok(Some(self.buf.drain(..end + 2).collect()));
                }
                if self.buf.len() > MAX_LINE {
                    return Ok(None);
                }
                self.fill().await?;
            }
        };
        tokio::time::timeout(timeout, read)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "read timeout"))?
    }

    async fn read_reply(&mut self, timeout: Duration) -> io::Result<Reply> {
        let invalid = |what| io::Error::new(io::ErrorKind::InvalidData, what);
        let mut bytes = Vec::new();
        for _ in 0..MAX_REPLY_LINES {
            let line = self
                .read_line(timeout)
                .await?
                .ok_or_else(|| invalid("reply line too long"))?;
            let code = std::str::from_utf8(line.get(..3).unwrap_or_default())
                .ok()
                .and_then(|code| code.parse().ok())
                .ok_or_else(|| invalid("reply without a code"))?;
            let last = line.get(3) != Some(&b'-');
            bytes.extend_from_slice(&line);
            if last {
                return Ok(Reply { code, bytes });
            }
        }
        Err(invalid("reply too long"))
    }

    async fn exchange(&mut self, command: &[u8], timeout: Duration) -> io::Result<Reply> {
        self.write(command).await?;
        self.read_reply(timeout).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(chunks: &[&[u8]]) -> Vec<Scanned> {
        let mut state = Scan::LineStart;
        chunks.iter().map(|chunk| state.next(chunk)).collect()
    }

    #[test]
    fn a_message_ends_at_a_line_of_a_single_dot() {
        assert_eq!(
            scan(&[b"Subject: a\r\n\r\nbody\r\n.\r\nQUIT\r\n"]),
            [Scanned::End(23)]
        );
        assert_eq!(scan(&[b".\r\n"]), [Scanned::End(3)]);
        assert_eq!(
            scan(&[b"a\r\n.", b"\r", b"\n"]),
            [Scanned::More, Scanned::More, Scanned::End(1)]
        );
        assert_eq!(scan(&[b"..\r\n.x\r\n"]), [Scanned::More]);
    }

    #[test]
    fn a_bare_cr_or_lf_stops_the_message() {
        assert_eq!(
            scan(&[b"a\n.\nMAIL FROM:<x@y>\r\n"]),
            [Scanned::BareNewline]
        );
        assert_eq!(scan(&[b"a\r.\r"]), [Scanned::BareNewline]);
        assert_eq!(
            scan(&[b"a\r\n.\r", b"x"]),
            [Scanned::More, Scanned::BareNewline]
        );
    }

    #[test]
    fn the_domain_of_a_recipient_is_after_the_last_at() {
        let domain = |line: &str| recipient_domain(line.as_bytes());

        assert_eq!(
            domain("RCPT TO:<a@Example.COM> NOTIFY=NEVER\r\n").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            domain("rcpt to: <\"a@b\"@example.com.>\r\n").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            domain("RCPT TO:<@relay.org:a@example.com>\r\n").as_deref(),
            Some("example.com")
        );
        assert_eq!(domain("RCPT TO:<postmaster>\r\n"), None);
        assert_eq!(domain("RCPT TO:a@example.com\r\n"), None);
    }

    #[test]
    fn ehlo_offers_starttls_until_tls_is_on() {
        assert_eq!(
            ehlo_reply("mx.example.com", false),
            "250-mx.example.com\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n\
             250-ENHANCEDSTATUSCODES\r\n250 STARTTLS\r\n"
        );
        assert!(ehlo_reply("mx.example.com", true).ends_with("250 ENHANCEDSTATUSCODES\r\n"));
    }
}
