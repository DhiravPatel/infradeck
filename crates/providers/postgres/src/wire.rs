//! The network side of a PostgreSQL session.
//!
//! `tokio-postgres` speaks the protocol, but it keeps two things to itself that Infradeck needs:
//!
//! - **The transaction status.** The server ends every answer with it, and only the server knows
//!   it for certain. Asking with a query instead would take a snapshot, which breaks a following
//!   `SET TRANSACTION ISOLATION LEVEL`. [`Watched`] reads the status as it passes by.
//! - **When a cancel request is done.** The server closes the connection that carried the request
//!   once it has signalled the session. Whoever sends the next statement before that moment may
//!   see it cancelled instead. [`Canceller::cancel`] waits for the server to close.
//!
//! Both need the stream itself, so this module opens the sockets and negotiates TLS.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use infradeck_core::{CoreError, CoreResult};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::net::{TcpSocket, TcpStream};
use tokio_postgres::config::{Config, Host, SslMode, SslNegotiation, TargetSessionAttrs};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_postgres::{CancelToken, Client, Connection, SimpleQueryMessage};
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::config::DEFAULT_PORT;
use crate::provider::map_pg_error;

/// Asks the server whether it supports TLS: a length of 8 and the code 80877103.
const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

/// How long a server may take from accepting a connection to accepting the login.
///
/// PostgreSQL itself gives up after `authentication_timeout`, one minute by default. This is for
/// everything else that accepts connections and then stays silent.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(60);

/// Whether a session has a transaction open, as last reported by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransactionState {
    /// No transaction: a statement commits by itself.
    Idle,
    /// Inside a transaction.
    Open,
    /// Inside a transaction that failed. The server refuses everything but its end.
    Failed,
}

/// The transaction state of one session, updated whenever the server reports it.
///
/// The report comes after the last message of an answer. An error arrives earlier, so wait for
/// another answer before relying on the state after one.
#[derive(Debug, Clone)]
pub(crate) struct SessionStatus(Arc<AtomicU8>);

impl SessionStatus {
    fn new() -> Self {
        Self(Arc::new(AtomicU8::new(b'I')))
    }

    pub(crate) fn get(&self) -> TransactionState {
        match self.0.load(Ordering::SeqCst) {
            b'T' => TransactionState::Open,
            b'E' => TransactionState::Failed,
            _ => TransactionState::Idle,
        }
    }
}

/// Finds the transaction status in the bytes a server sends.
///
/// Every message is one type byte, a length that counts itself but not the type, and the content.
/// The status is the single content byte of a `ReadyForQuery` message, type `Z`.
#[derive(Debug)]
struct StatusScanner {
    status: SessionStatus,
    header: [u8; 5],
    header_len: usize,
    content_left: usize,
}

impl StatusScanner {
    fn new(status: SessionStatus) -> Self {
        Self {
            status,
            header: [0; 5],
            header_len: 0,
            content_left: 0,
        }
    }

    fn scan(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.header_len < self.header.len() {
                let wanted = (self.header.len() - self.header_len).min(bytes.len());
                let (part, rest) = bytes.split_at(wanted);
                self.header[self.header_len..self.header_len + wanted].copy_from_slice(part);
                self.header_len += wanted;
                bytes = rest;
                if self.header_len < self.header.len() {
                    return;
                }
                let [_, length @ ..] = self.header;
                self.content_left = (u32::from_be_bytes(length) as usize).saturating_sub(4);
            } else {
                if self.header[0] == b'Z' {
                    self.status.0.store(bytes[0], Ordering::SeqCst);
                }
                let skipped = self.content_left.min(bytes.len());
                self.content_left -= skipped;
                bytes = &bytes[skipped..];
            }
            if self.content_left == 0 {
                self.header_len = 0;
            }
        }
    }
}

/// Any connected byte stream.
trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// A stream after TLS negotiation, encrypted or not.
trait NegotiatedIo: TlsStream + Send + Unpin {}
impl<T: TlsStream + Send + Unpin> NegotiatedIo for T {}

/// A socket connected to the server.
pub(crate) struct Socket {
    io: Box<dyn Io>,
    /// Makes the shutdown wait until the server has closed its side first.
    server_closes_first: bool,
}

impl AsyncRead for Socket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.server_closes_first {
            let mut ignored = [0; 256];
            let mut buf = ReadBuf::new(&mut ignored);
            let read = ready!(Pin::new(&mut self.io).poll_read(cx, &mut buf));
            // A reset connection is just as closed.
            if read.is_err() || buf.filled().is_empty() {
                self.server_closes_first = false;
            }
        }
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// An unencrypted stream has nothing to bind the login to.
impl TlsStream for Socket {
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

/// A stream that takes note of the transaction status in everything it reads.
pub(crate) struct Watched {
    io: Box<dyn NegotiatedIo>,
    scanner: StatusScanner,
}

impl AsyncRead for Watched {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buf.filled().len();
        ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        self.scanner.scan(&buf.filled()[start..]);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Watched {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

impl TlsStream for Watched {
    fn channel_binding(&self) -> ChannelBinding {
        self.io.channel_binding()
    }
}

/// Negotiates TLS on a new socket and starts watching it.
///
/// `tokio-postgres` only lets a connector replace the stream when TLS is on. It is therefore told
/// that TLS is required and starts without negotiation, and this connector does what the profile
/// really asks for: encrypt, fall back to plain text, or refuse.
struct Connector {
    tls: Option<<MakeRustlsConnect as MakeTlsConnect<Socket>>::TlsConnect>,
    tls_required: bool,
    status: SessionStatus,
}

impl TlsConnect<Socket> for Connector {
    type Stream = Watched;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Watched>> + Send>>;

    fn connect(self, mut socket: Socket) -> Self::Future {
        Box::pin(async move {
            let mut accepted = [0];
            if self.tls.is_some() {
                socket.write_all(&SSL_REQUEST).await?;
                socket.read_exact(&mut accepted).await?;
            }
            let io: Box<dyn NegotiatedIo> = match self.tls {
                Some(tls) if accepted == *b"S" => Box::new(tls.connect(socket).await?),
                _ if self.tls_required => {
                    return Err(io::Error::other("server does not support TLS"));
                }
                _ => Box::new(socket),
            };
            Ok(Watched {
                io,
                scanner: StatusScanner::new(self.status),
            })
        })
    }
}

/// The address a session is connected to.
///
/// A host name can stand for several servers, and a cancel request must reach the same one, so
/// this is the resolved address.
#[derive(Debug, Clone)]
enum ServerAddr {
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix(PathBuf),
}

/// Everything needed to open another connection to the same server.
#[derive(Clone)]
struct Endpoint {
    addr: ServerAddr,
    /// The name the server certificate is checked against.
    host_name: String,
    tls: Option<MakeRustlsConnect>,
    tls_required: bool,
    timeout: Option<Duration>,
    keepalives: bool,
}

impl Endpoint {
    async fn open(&self, server_closes_first: bool) -> CoreResult<Socket> {
        let opening = async {
            let io: Box<dyn Io> = match &self.addr {
                ServerAddr::Tcp(addr) => Box::new(self.open_tcp(*addr).await?),
                #[cfg(unix)]
                ServerAddr::Unix(path) => Box::new(UnixStream::connect(path).await?),
            };
            Ok(Socket {
                io,
                server_closes_first,
            })
        };
        match self.timeout {
            Some(timeout) => tokio::time::timeout(timeout, opening)
                .await
                .unwrap_or_else(|_| {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "connection timed out",
                    ))
                }),
            None => opening.await,
        }
        .map_err(connect_error)
    }

    async fn open_tcp(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        let socket = if addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        socket.set_keepalive(self.keepalives)?;
        let stream = socket.connect(addr).await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    fn connector(&self, status: SessionStatus) -> CoreResult<Connector> {
        let tls = match &self.tls {
            Some(tls) => {
                let connect =
                    MakeTlsConnect::<Socket>::make_tls_connect(&mut tls.clone(), &self.host_name)
                        .map_err(|err| {
                        CoreError::Connection(format!("error performing TLS handshake: {err}"))
                    })?;
                Some(connect)
            }
            None => None,
        };
        Ok(Connector {
            tls,
            tls_required: self.tls_required,
            status,
        })
    }
}

fn connect_error(err: io::Error) -> CoreError {
    CoreError::Connection(format!("error connecting to server: {err}"))
}

/// Stops the running statement of one session.
#[derive(Clone)]
pub(crate) struct Canceller {
    token: CancelToken,
    endpoint: Endpoint,
}

impl Canceller {
    /// Asks the server to stop what the session is doing and waits until it has passed that on.
    ///
    /// Afterwards the request can no longer hit a later statement: the session throws it away when
    /// it has nothing to stop.
    pub(crate) async fn cancel(&self) -> CoreResult<()> {
        let socket = self.endpoint.open(true).await?;
        let connector = self.endpoint.connector(SessionStatus::new())?;
        self.token
            .cancel_query_raw(socket, connector)
            .await
            .map_err(map_pg_error)
    }
}

/// A new session.
pub(crate) struct Connected {
    pub(crate) client: Client,
    /// Moves the bytes. The session only works while this is being polled.
    pub(crate) connection: Connection<Socket, Watched>,
    pub(crate) status: SessionStatus,
    pub(crate) canceller: Canceller,
}

/// Connects to the first server of `config` that accepts the login.
///
/// Without `tls` the session is not encrypted, and a configuration that requires encryption fails.
pub(crate) async fn connect(
    config: &Config,
    tls: Option<&MakeRustlsConnect>,
) -> CoreResult<Connected> {
    let mut session_config = config.clone();
    // See `Connector`.
    session_config
        .ssl_mode(SslMode::Require)
        .ssl_negotiation(SslNegotiation::Direct);

    let mut last_error = None;
    for server in servers(config)? {
        // One host that cannot be reached, or not even found, must not hide the next.
        let endpoints = match server.endpoints(config, tls).await {
            Ok(endpoints) => endpoints,
            Err(err) => {
                last_error = Some(connect_error(err));
                continue;
            }
        };
        for endpoint in endpoints {
            match login(&session_config, endpoint, LOGIN_TIMEOUT).await {
                Ok(connected) => return Ok(connected),
                Err(err) => last_error = Some(err),
            }
        }
    }
    Err(last_error
        .unwrap_or_else(|| connect_error(io::Error::other("could not resolve any addresses"))))
}

/// One server of a configuration, before its name is resolved.
struct Server<'a> {
    host: Option<&'a Host>,
    /// Used instead of resolving the name. The certificate is still checked against the name.
    addr: Option<IpAddr>,
    port: u16,
}

/// Lists the servers of `config`. Its hosts, addresses and ports are parallel lists.
fn servers(config: &Config) -> CoreResult<Vec<Server<'_>>> {
    let (hosts, addrs, ports) = (
        config.get_hosts(),
        config.get_hostaddrs(),
        config.get_ports(),
    );
    let count = hosts.len().max(addrs.len());
    if !hosts.is_empty() && !addrs.is_empty() && hosts.len() != addrs.len() {
        return Err(CoreError::InvalidProfile(
            "the number of hosts and host addresses differs".to_string(),
        ));
    }
    if ports.len() > 1 && ports.len() != count {
        return Err(CoreError::InvalidProfile(
            "the number of hosts and ports differs".to_string(),
        ));
    }
    Ok((0..count)
        .map(|index| Server {
            host: hosts.get(index),
            addr: addrs.get(index).copied(),
            port: *ports.get(index).or(ports.first()).unwrap_or(&DEFAULT_PORT),
        })
        .collect())
}

impl Server<'_> {
    async fn endpoints(
        &self,
        config: &Config,
        tls: Option<&MakeRustlsConnect>,
    ) -> io::Result<Vec<Endpoint>> {
        let mode = config.get_ssl_mode();
        let endpoint = |addr, host_name: &str| Endpoint {
            addr,
            host_name: host_name.to_string(),
            tls: tls.filter(|_| mode != SslMode::Disable).cloned(),
            tls_required: !matches!(mode, SslMode::Disable | SslMode::Prefer),
            timeout: config.get_connect_timeout().copied(),
            keepalives: config.get_keepalives(),
        };
        // PostgreSQL never encrypts Unix sockets, and like libpq Infradeck ignores the TLS mode for
        // them.
        #[cfg(unix)]
        let unix = |directory: &Path| Endpoint {
            tls: None,
            tls_required: false,
            ..endpoint(
                ServerAddr::Unix(directory.join(format!(".s.PGSQL.{}", self.port))),
                "",
            )
        };
        match (self.host, self.addr) {
            (host, Some(addr)) => {
                let name = match host {
                    Some(Host::Tcp(name)) => name,
                    _ => "",
                };
                let addr = SocketAddr::new(addr, self.port);
                Ok(vec![endpoint(ServerAddr::Tcp(addr), name)])
            }
            (Some(Host::Tcp(name)), None) => {
                Ok(tokio::net::lookup_host((name.as_str(), self.port))
                    .await?
                    .map(|addr| endpoint(ServerAddr::Tcp(addr), name))
                    .collect())
            }
            #[cfg(unix)]
            (Some(Host::Unix(directory)), None) => Ok(vec![unix(directory)]),
            (None, None) => Ok(Vec::new()),
        }
    }
}

/// Opens a session on one server, or fails after `limit`.
async fn login(config: &Config, endpoint: Endpoint, limit: Duration) -> CoreResult<Connected> {
    let status = SessionStatus::new();
    let connector = endpoint.connector(status.clone())?;
    let socket = endpoint.open(false).await?;
    let opening = async {
        let (client, mut connection) = config
            .connect_raw(socket, connector)
            .await
            .map_err(map_pg_error)?;
        check_session(config.get_target_session_attrs(), &client, &mut connection).await?;
        Ok(Connected {
            canceller: Canceller {
                token: client.cancel_token(),
                endpoint,
            },
            client,
            connection,
            status,
        })
    };
    tokio::time::timeout(limit, opening)
        .await
        .unwrap_or_else(|_| {
            Err(connect_error(io::Error::other(
                "the server accepted the connection but did not answer",
            )))
        })
}

/// Checks that the server accepts writes, or refuses them, if the configuration asks for that.
async fn check_session(
    wanted: TargetSessionAttrs,
    client: &Client,
    connection: &mut Connection<Socket, Watched>,
) -> CoreResult<()> {
    let (refused, problem) = match wanted {
        TargetSessionAttrs::ReadWrite => ("on", "database does not allow writes"),
        TargetSessionAttrs::ReadOnly => ("off", "database is not read only"),
        _ => return Ok(()),
    };
    let answer = tokio::select! {
        answer = client.simple_query("SHOW transaction_read_only") => answer.map_err(map_pg_error)?,
        ended = connection => {
            ended.map_err(map_pg_error)?;
            return Err(connect_error(io::ErrorKind::ConnectionReset.into()));
        }
    };
    let is_refused = answer.iter().any(
        |message| matches!(message, SimpleQueryMessage::Row(row) if row.get(0) == Some(refused)),
    );
    if is_refused {
        return Err(connect_error(io::Error::other(problem)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    fn message(kind: u8, content: &[u8]) -> Vec<u8> {
        let mut bytes = vec![kind];
        bytes.extend(u32::try_from(content.len() + 4).unwrap().to_be_bytes());
        bytes.extend(content);
        bytes
    }

    #[test]
    fn finds_the_status_however_the_bytes_are_split() {
        let mut bytes = Vec::new();
        // Content that looks like a status message must not count.
        bytes.extend(message(b'D', &message(b'Z', b"E")));
        bytes.extend(message(b'1', b""));
        bytes.extend(message(b'Z', b"T"));
        bytes.extend(message(b'C', b"SELECT 1\0"));

        for size in 1..=bytes.len() {
            let status = SessionStatus::new();
            let mut scanner = StatusScanner::new(status.clone());
            for part in bytes.chunks(size) {
                scanner.scan(part);
                assert_ne!(status.get(), TransactionState::Failed, "chunks of {size}");
            }
            assert_eq!(status.get(), TransactionState::Open, "chunks of {size}");
        }
    }

    #[test]
    fn follows_every_status() {
        let status = SessionStatus::new();
        assert_eq!(status.get(), TransactionState::Idle);
        let mut scanner = StatusScanner::new(status.clone());
        for (byte, state) in [
            (b"T", TransactionState::Open),
            (b"E", TransactionState::Failed),
            (b"I", TransactionState::Idle),
        ] {
            scanner.scan(&message(b'Z', byte));
            assert_eq!(status.get(), state);
        }
    }

    /// Answers a TLS request with `answer` and returns what the client sent before it.
    async fn negotiate(answer: &'static [u8], tls_required: bool) -> io::Result<Watched> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 8];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, SSL_REQUEST);
            stream.write_all(answer).await.unwrap();
            stream
        });
        let endpoint = Endpoint {
            addr: ServerAddr::Tcp(addr),
            host_name: "localhost".to_string(),
            tls: crate::tls::make_connector(infradeck_core::TlsMode::Prefer).unwrap(),
            tls_required,
            timeout: Some(Duration::from_secs(5)),
            keepalives: true,
        };
        let connector = endpoint.connector(SessionStatus::new()).unwrap();
        let outcome = connector.connect(endpoint.open(false).await.unwrap()).await;
        server.await.unwrap();
        outcome
    }

    #[tokio::test]
    async fn plain_text_is_only_accepted_when_tls_is_optional() {
        assert!(negotiate(b"N", false).await.is_ok());
        let refused = negotiate(b"N", true).await.err().expect("TLS is required");
        assert_eq!(refused.to_string(), "server does not support TLS");
    }

    #[tokio::test]
    async fn a_silent_server_does_not_block_the_login_for_ever() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::new();
        config
            .hostaddr("127.0.0.1".parse().unwrap())
            .port(listener.local_addr().unwrap().port())
            .user("infradeck");
        let server = &servers(&config).unwrap()[0];
        let endpoint = server.endpoints(&config, None).await.unwrap().remove(0);
        let outcome = login(&config, endpoint, Duration::from_millis(100)).await;
        let err = outcome.err().expect("nobody answers");
        assert!(err.to_string().contains("did not answer"), "{err}");
    }

    #[tokio::test]
    async fn an_address_replaces_the_lookup_but_not_the_name() {
        let config: Config = "host=db.invalid,other.invalid hostaddr=127.0.0.1,::1 port=1,2"
            .parse()
            .unwrap();
        let mut found = Vec::new();
        for server in servers(&config).unwrap() {
            for endpoint in server.endpoints(&config, None).await.unwrap() {
                let ServerAddr::Tcp(addr) = endpoint.addr else {
                    panic!("expected a TCP address")
                };
                found.push((endpoint.host_name, addr.to_string()));
            }
        }
        let expected = [("db.invalid", "127.0.0.1:1"), ("other.invalid", "[::1]:2")]
            .map(|(name, addr)| (name.to_string(), addr.to_string()));
        assert_eq!(found, expected);

        for lists in ["host=a,b hostaddr=127.0.0.1", "host=a,b,c port=1,2"] {
            let config: Config = lists.parse().unwrap();
            assert!(servers(&config).is_err(), "{lists}");
        }
    }

    #[tokio::test]
    async fn a_cancel_connection_waits_for_the_server_to_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4];
            stream.read_exact(&mut request).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            std::time::Instant::now()
        });
        let mut socket = Socket {
            io: Box::new(TcpStream::connect(addr).await.unwrap()),
            server_closes_first: true,
        };
        socket.write_all(b"stop").await.unwrap();
        socket.shutdown().await.unwrap();
        assert!(std::time::Instant::now() >= server.await.unwrap());
    }
}
