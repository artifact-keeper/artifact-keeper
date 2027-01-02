//! HTTP accept loop with a header-read timeout (#4665).
//!
//! `axum::serve` (0.7) builds each hyper connection without a timer, so hyper
//! applies no header-read timeout at all: a client that connects and then
//! trickles the request line and headers one byte at a time holds the socket,
//! and the task serving it, for as long as it keeps trickling. This module is
//! the same accept loop (one `hyper_util` auto connection per TCP stream,
//! HTTP/1 with upgrades and HTTP/2 prior knowledge, graceful shutdown on a
//! signal) with a [`TokioTimer`] and `header_read_timeout` set on the HTTP/1
//! side.
//!
//! hyper's timer only starts once its HTTP/1 parser runs, and the auto builder
//! first waits, with no deadline, for enough bytes to tell HTTP/1 from the
//! HTTP/2 preface. A connection that sends nothing (or only part of the
//! preface) is therefore given the same deadline here before hyper sees it.
//!
//! HTTP/1 header reads and idle keep-alive connections have separate limits
//! (#7509): `header_read_timeout` runs from the first byte of a request head
//! and `keep_alive_timeout` bounds how long an idle connection waits for the
//! next request. [`RequestHeadTracker`] enforces both; hyper's timer gets the
//! sum of the two only as an outer backstop. Every connection closed by a
//! header deadline increments `ak_http_header_read_timeouts_total`. Idle
//! keep-alive closes are normal and are not counted.
//! `ak_http_connections_open` is the number of accepted connections whose task
//! has not finished (#4676).

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::connect_info::Connected;
use axum::response::Response;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::watch;
use tower::{Service, ServiceExt};

/// The HTTP/2 connection preface (RFC 9113 §3.4). The auto builder reads up
/// to this many bytes before it picks HTTP/1 or HTTP/2.
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Pause between peeks while a client has sent only a prefix of the HTTP/2
/// preface. Peeking returns at once when bytes are buffered, so without a
/// pause that wait would spin.
const PREFACE_PEEK_INTERVAL: Duration = Duration::from_millis(5);

/// How long a stop waits for a client that has sent part of a request head
/// to send the rest (#7510). A connection with no request in flight and no
/// part of a head is closed at once
const SHUTDOWN_HEAD_GRACE: Duration = Duration::from_secs(1);

/// What the make-service is called with for each accepted connection. The
/// `Connected` impl below lets `into_make_service_with_connect_info::<SocketAddr>()`
/// inject the TCP peer as `ConnectInfo<SocketAddr>`, exactly as `axum::serve`
/// does (#2023).
#[derive(Debug, Clone, Copy)]
pub struct IncomingConnection {
    remote_addr: SocketAddr,
}

impl IncomingConnection {
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }
}

impl Connected<IncomingConnection> for SocketAddr {
    fn connect_info(target: IncomingConnection) -> Self {
        target.remote_addr
    }
}

/// Bind the API listener (#4647). `backlog` is the accept-queue length
/// (`HTTP_LISTEN_BACKLOG`); `None` binds exactly as `TcpListener::bind` does,
/// which on Linux asks for the OS maximum (`net.core.somaxconn`).
pub async fn bind_listener(addr: SocketAddr, backlog: Option<u32>) -> io::Result<TcpListener> {
    let Some(backlog) = backlog else {
        return TcpListener::bind(addr).await;
    };
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    // `TcpListener::bind` sets SO_REUSEADDR on Unix; keep that so a restart
    // can rebind while old connections sit in TIME_WAIT.
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(backlog)
}

/// A listener the process binds at startup, named for startup errors (#6213).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerAddr {
    /// What it serves, e.g. "gRPC".
    pub name: &'static str,
    /// The setting an operator changes to move it, e.g. "METRICS_PORT".
    pub setting: &'static str,
    pub addr: SocketAddr,
}

/// Whether binding both addresses would fail with "address in use": the same
/// port in the same address family, on the same IP or with either one on the
/// unspecified address (`0.0.0.0` / `::`). Port 0 asks the OS for a free port
/// and never collides.
///
/// An IPv6 wildcard (`[::]`) also collides with any IPv4 address on the same
/// port: with Linux's default dual-stack (`net.ipv6.bindv6only = 0`) a `[::]`
/// socket takes the IPv4 port too. An IPv4 wildcard does not take IPv6.
pub fn listen_addrs_collide(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() == 0 || a.port() != b.port() {
        return false;
    }
    if a.is_ipv4() != b.is_ipv4() {
        let v6 = if a.is_ipv6() { a } else { b };
        return v6.ip().is_unspecified();
    }
    a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified()
}

/// Which dedicated listeners startup binds, after resolving address clashes
/// (#6213).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerPlan {
    /// `None` when gRPC is off: its implicit default address collided.
    pub grpc: Option<ListenerAddr>,
    /// `None` when `METRICS_PORT` is not configured.
    pub metrics: Option<ListenerAddr>,
    /// The ERROR to log when the implicit gRPC listener was turned off.
    pub grpc_disabled: Option<String>,
}

/// Two explicitly configured listeners given the same address (#6213).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerConflict(pub String);

impl std::fmt::Display for ListenerConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ListenerConflict {}

fn clash_message(a: &ListenerAddr, b: &ListenerAddr) -> String {
    format!(
        "the {} listener ({} = {}) and the {} listener ({} = {}) use the same address",
        a.name, a.setting, a.addr, b.name, b.setting, b.addr
    )
}

/// Resolve which dedicated listeners to bind (#6213).
///
/// - Two explicitly configured listeners on colliding addresses (an explicit
///   `GRPC_PORT` or `METRICS_PORT` against each other or `BIND_ADDRESS`)
///   refuse startup: one of them cannot work.
/// - The implicit gRPC default (`GRPC_PORT` unset, port 9090) yields when it
///   collides with HTTP or metrics: gRPC is turned off with an ERROR and the
///   listener the operator asked for binds. `METRICS_PORT=9090` (Prometheus's
///   usual port) therefore keeps starting, now with metrics served.
pub fn plan_listeners(
    http: SocketAddr,
    grpc: SocketAddr,
    grpc_explicit: bool,
    metrics: Option<SocketAddr>,
) -> Result<ListenerPlan, ListenerConflict> {
    let http = ListenerAddr {
        name: "HTTP",
        setting: "BIND_ADDRESS",
        addr: http,
    };
    let grpc = ListenerAddr {
        name: "gRPC",
        setting: if grpc_explicit {
            "GRPC_PORT"
        } else {
            "GRPC_PORT unset, default 9090"
        },
        addr: grpc,
    };
    let metrics = metrics.map(|addr| ListenerAddr {
        name: "metrics",
        setting: "METRICS_PORT",
        addr,
    });

    if let Some(m) = &metrics {
        if listen_addrs_collide(m.addr, http.addr) {
            return Err(ListenerConflict(clash_message(&http, m)));
        }
    }
    let grpc_clash = std::iter::once(&http)
        .chain(metrics.as_ref())
        .find(|other| listen_addrs_collide(grpc.addr, other.addr));
    match grpc_clash {
        Some(other) if grpc_explicit => Err(ListenerConflict(clash_message(&grpc, other))),
        Some(other) => Ok(ListenerPlan {
            grpc_disabled: Some(format!(
                "{}; gRPC is disabled for this process. Set GRPC_PORT to a free port to \
                 serve gRPC",
                clash_message(&grpc, other)
            )),
            grpc: None,
            metrics,
        }),
        None => Ok(ListenerPlan {
            grpc: Some(grpc),
            metrics,
            grpc_disabled: None,
        }),
    }
}

/// Bind a dedicated listener (gRPC, metrics) before startup continues
/// (#6213), so a port that cannot be bound stops the process with an error
/// naming the listener and its setting instead of being logged from a
/// background task while the server keeps running without it.
pub async fn bind_dedicated_listener(listener: &ListenerAddr) -> io::Result<TcpListener> {
    TcpListener::bind(listener.addr).await.map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "cannot bind the {} listener on {} ({}): {e}",
                listener.name, listener.addr, listener.setting
            ),
        )
    })
}

/// The dedicated listeners bound for a [`ListenerPlan`] (#6213).
#[derive(Debug)]
pub struct BoundListeners {
    pub grpc: Option<TcpListener>,
    pub metrics: Option<TcpListener>,
}

/// Bind the dedicated listeners of `plan` (#6213). The metrics listener binds
/// first, so if the default gRPC port clashes in a way [`plan_listeners`] did
/// not predict, gRPC loses rather than the listener the operator asked for.
/// A metrics bind failure, and a gRPC one when `grpc_explicit`, is returned
/// for startup to fail on. With the implicit gRPC default it is logged and
/// gRPC stays off.
pub async fn bind_planned_listeners(
    plan: &ListenerPlan,
    grpc_explicit: bool,
) -> io::Result<BoundListeners> {
    let metrics = match &plan.metrics {
        Some(addr) => Some(bind_dedicated_listener(addr).await?),
        None => None,
    };
    let grpc = match &plan.grpc {
        None => None,
        Some(addr) => match bind_dedicated_listener(addr).await {
            Ok(listener) => Some(listener),
            Err(e) if grpc_explicit => return Err(e),
            Err(e) => {
                tracing::error!(
                    "{e}; gRPC is disabled for this process (set GRPC_PORT to a free port)"
                );
                None
            }
        },
    };
    Ok(BoundListeners { grpc, metrics })
}

/// The accept-queue length the kernel grants: Linux caps any request,
/// including the "OS maximum" default, at `net.core.somaxconn`.
pub fn effective_listen_backlog(requested: Option<u32>, somaxconn: Option<u32>) -> Option<u32> {
    match (requested, somaxconn) {
        (Some(requested), Some(cap)) => Some(requested.min(cap)),
        (Some(requested), None) => Some(requested),
        (None, cap) => cap,
    }
}

/// `net.core.somaxconn` for this network namespace, where it can be read.
pub fn read_somaxconn() -> Option<u32> {
    std::fs::read_to_string("/proc/sys/net/core/somaxconn")
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Serve `make_service` on `listener` until `shutdown` resolves, then stop
/// accepting, close every connection with no request in flight and wait for
/// the requests still in flight (#7510).
///
/// `header_read_timeout` bounds how long an HTTP/1 client may take to send a
/// complete request head from its first byte; `keep_alive_timeout` bounds how
/// long an idle HTTP/1 keep-alive connection waits for the next request.
/// `None` disables either (the `axum::serve` behaviour).
pub async fn serve<M, S, F>(
    listener: TcpListener,
    mut make_service: M,
    header_read_timeout: Option<Duration>,
    keep_alive_timeout: Option<Duration>,
    shutdown: F,
) -> io::Result<()>
where
    M: Service<IncomingConnection, Response = S, Error = Infallible>,
    S: Service<axum::extract::Request, Response = Response, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    // Same shape as axum's graceful shutdown: dropping `signal_rx` closes
    // `signal_tx`, which every connection task watches; each task holds a
    // `close_rx` clone, so `close_tx.closed()` resolves once all are done.
    let (signal_tx, signal_rx) = watch::channel(());
    let signal_tx = Arc::new(signal_tx);
    tokio::spawn(async move {
        shutdown.await;
        drop(signal_rx);
    });
    let (close_tx, close_rx) = watch::channel(());

    loop {
        let (stream, remote_addr) = tokio::select! {
            accepted = accept(&listener) => match accepted {
                Some(conn) => conn,
                None => continue,
            },
            _ = signal_tx.closed() => break,
        };

        std::future::poll_fn(|cx| make_service.poll_ready(cx))
            .await
            .unwrap_or_else(|err| match err {});
        let tower_service = make_service
            .call(IncomingConnection { remote_addr })
            .await
            .unwrap_or_else(|err| match err {})
            .map_request(|req: hyper::Request<Incoming>| req.map(axum::body::Body::new));

        let signal_tx = Arc::clone(&signal_tx);
        let close_rx = close_rx.clone();
        // `ak_http_connections_open` (#4676), released when the task ends.
        let open = crate::services::metrics_service::OpenConnectionGuard::open();
        tokio::spawn(async move {
            let _open = open;
            serve_connection(
                stream,
                tower_service,
                header_read_timeout,
                keep_alive_timeout,
                signal_tx,
            )
            .await;
            tracing::trace!("connection {remote_addr} closed");
            drop(close_rx);
        });
    }

    drop(close_rx);
    drop(listener);
    close_tx.closed().await;
    Ok(())
}

async fn serve_connection<S>(
    stream: TcpStream,
    service: S,
    header_read_timeout: Option<Duration>,
    keep_alive_timeout: Option<Duration>,
    signal_tx: Arc<watch::Sender<()>>,
) where
    S: Service<hyper::Request<Incoming>, Response = Response, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    // Protocol detection needs a deadline too when the header timeout is off
    // but keep-alive is on, or an HTTP/2 preface would be mistaken for an
    // HTTP/1 head.
    let protocol_timeout = header_read_timeout
        .map(|timeout| (timeout, true))
        .or_else(|| keep_alive_timeout.map(|timeout| (timeout, false)));
    let is_http2 = if let Some((timeout, counts_as_header_timeout)) = protocol_timeout {
        let protocol_bytes = tokio::time::timeout(timeout, await_protocol_bytes(&stream));
        let protocol_bytes = tokio::select! {
            biased;
            waited = protocol_bytes => waited,
            // Nothing to serve yet, so a stop closes the connection (#7510)
            _ = signal_tx.closed() => return,
        };
        match protocol_bytes {
            Ok(Ok(is_http2)) => is_http2,
            Ok(Err(_)) => return,
            Err(_) => {
                if counts_as_header_timeout {
                    record_header_read_timeout();
                }
                return;
            }
        }
    } else {
        false
    };

    let head_pending = Arc::new(AtomicBool::new(false));
    let conn_io = Arc::new(ConnIo::default());
    let in_flight = Arc::new(AtomicUsize::new(0));
    let io = TokioIo::new(RequestHeadTracker {
        inner: StopTracker {
            inner: stream,
            conn_io: Arc::clone(&conn_io),
            sniff: [0; 4],
            sniffed: 0,
        },
        head_pending: Arc::clone(&head_pending),
        in_flight: Arc::clone(&in_flight),
        http1: !is_http2,
        header_read_timeout,
        keep_alive_timeout,
        phase: Phase::WaitingHead,
        head_scan: HeadScan::default(),
        deadline: None,
        timer: None,
        closed: false,
    });

    // The tracker enforces both deadlines; hyper's single timer is only an
    // outer backstop for bytes already buffered inside hyper (a pipelined
    // partial head). When either limit is disabled, do not let it fire.
    let hyper_backstop = header_read_timeout
        .zip(keep_alive_timeout)
        .map(|(header, keep_alive)| header + keep_alive);
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(hyper_backstop);
    let service = CountInFlight {
        inner: TowerToHyperService::new(service),
        in_flight: Arc::clone(&in_flight),
    };
    let conn = builder.serve_connection_with_upgrades(io, service);
    tokio::pin!(conn);

    // On a stop hyper closes an idle keep-alive connection but keeps one that
    // waits for its first request head, or holds part of one, until the
    // header-read timeout (#7510). Such an HTTP/1 connection is closed here
    // instead: at once when nothing of a head has arrived, after
    // `SHUTDOWN_HEAD_GRACE` when part of one has. A request in flight or a
    // response hyper has not flushed yet keeps it open. HTTP/2 is left to
    // hyper's GOAWAY
    let nothing_to_finish =
        || in_flight.load(Ordering::Acquire) == 0 && !conn_io.unflushed.load(Ordering::Acquire);
    let mut signal_closed = std::pin::pin!(signal_tx.closed());
    let mut shutting_down = false;
    let mut head_deadline: Option<tokio::time::Instant> = None;
    let result = loop {
        tokio::select! {
            result = conn.as_mut() => break result,
            _ = &mut signal_closed, if !shutting_down => {
                shutting_down = true;
                conn.as_mut().graceful_shutdown();
                // One more poll lets hyper dispatch a head it already holds
                if let Poll::Ready(result) =
                    std::future::poll_fn(|cx| Poll::Ready(conn.as_mut().poll(cx))).await
                {
                    break result;
                }
                if !conn_io.http2.load(Ordering::Relaxed) && nothing_to_finish() {
                    if !head_pending.load(Ordering::Relaxed) {
                        return;
                    }
                    head_deadline = Some(tokio::time::Instant::now() + SHUTDOWN_HEAD_GRACE);
                }
            }
            _ = tokio::time::sleep_until(head_deadline.unwrap_or_else(tokio::time::Instant::now)),
                if head_deadline.is_some() =>
            {
                head_deadline = None;
                if nothing_to_finish() {
                    return;
                }
            }
        }
    };

    if let Err(err) = result {
        if is_header_read_timeout(err.as_ref()) {
            if head_pending.load(Ordering::Relaxed) {
                record_header_read_timeout();
            } else {
                tracing::trace!("idle keep-alive connection closed by the header-read timeout");
            }
        } else {
            tracing::trace!("failed to serve connection: {err:#}");
        }
    }
}

/// Wait until the client has sent enough for the auto builder to choose a
/// protocol: one byte that rules out the HTTP/2 preface, or the whole
/// preface. Returns whether the bytes are the HTTP/2 preface. Peeks, so hyper
/// still reads every byte. An EOF returns `Ok(false)` and hyper sees the
/// close.
async fn await_protocol_bytes(stream: &TcpStream) -> io::Result<bool> {
    let mut buf = [0u8; H2_PREFACE.len()];
    loop {
        let n = stream.peek(&mut buf).await?;
        if n == 0 {
            return Ok(false);
        }
        if n == H2_PREFACE.len() {
            return Ok(&buf[..n] == H2_PREFACE);
        }
        if !H2_PREFACE.starts_with(&buf[..n]) {
            return Ok(false);
        }
        tokio::time::sleep(PREFACE_PEEK_INTERVAL).await;
    }
}

/// Whether a connection error is hyper's HTTP/1 header-read timeout.
fn is_header_read_timeout(err: &(dyn std::error::Error + 'static)) -> bool {
    err.downcast_ref::<hyper::Error>()
        .is_some_and(hyper::Error::is_timeout)
}

fn record_header_read_timeout() {
    crate::services::metrics_service::record_http_header_read_timeout();
}

/// Accept one connection with `TCP_NODELAY` set. Mirrors `axum::serve`:
/// per-connection errors are skipped, anything else (e.g. `EMFILE`) is logged
/// and retried after a second so a full fd table does not spin the loop.
async fn accept(listener: &TcpListener) -> Option<(TcpStream, SocketAddr)> {
    match listener.accept().await {
        Ok((stream, remote_addr)) => {
            // Without this, the second of two small writes (a response head,
            // then a small streamed body) waits for the peer's delayed ACK of
            // the first, about 40 ms on Linux (#5139). Serving still works if
            // the option cannot be set, so the connection is kept.
            if let Err(e) = stream.set_nodelay(true) {
                tracing::debug!("failed to set TCP_NODELAY for {remote_addr}: {e}");
            }
            Some((stream, remote_addr))
        }
        Err(e) => {
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::ConnectionReset
            ) {
                return None;
            }
            tracing::error!("accept error: {e}");
            tokio::time::sleep(Duration::from_secs(1)).await;
            None
        }
    }
}

/// Where an HTTP/1 connection is in the request/response cycle.
#[derive(Clone, Copy)]
enum Phase {
    /// Before the first byte of the first request head.
    WaitingHead,
    /// Reading a request head; the header deadline is armed from its first
    /// byte.
    ReadingHead,
    /// Request head complete: request body is read and the response is
    /// written; incoming bytes are body bytes, not a new head, and the idle
    /// deadline does not run until the response is flushed.
    InRequest,
    /// No request in flight and the last response flushed: waiting for the
    /// next request head under the idle keep-alive deadline.
    Idle,
}

#[derive(Clone, Copy)]
enum DeadlineKind {
    Header,
    KeepAlive,
}

#[derive(Clone, Copy)]
struct Deadline {
    at: tokio::time::Instant,
    kind: DeadlineKind,
}

/// A `TcpStream` that enforces the HTTP/1 header-read and idle keep-alive
/// deadlines and records whether a request head is in flight since the server
/// last wrote a response. When hyper's backstop timer fires with
/// `head_pending` set, a request head was in flight (a slow or stalled
/// client); when it is clear, the connection was an idle keep-alive one.
struct RequestHeadTracker {
    inner: StopTracker<TcpStream>,
    head_pending: Arc<AtomicBool>,
    /// Requests hyper has dispatched and not finished ([`CountInFlight`]).
    in_flight: Arc<AtomicUsize>,
    /// HTTP/2 has no HTTP/1 request head and is left to hyper's HTTP/2 stack.
    http1: bool,
    header_read_timeout: Option<Duration>,
    keep_alive_timeout: Option<Duration>,
    phase: Phase,
    head_scan: HeadScan,
    deadline: Option<Deadline>,
    /// The one timer behind `deadline`. Registering a timer for every request
    /// costs throughput, so it stays registered across requests and is moved
    /// only when it fires early or a deadline before it is waited for.
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
    closed: bool,
}

impl RequestHeadTracker {
    fn arm_deadline(&mut self, timeout: Option<Duration>, kind: DeadlineKind) {
        self.deadline = timeout.map(|timeout| Deadline {
            at: tokio::time::Instant::now() + timeout,
            kind,
        });
    }

    /// The kind of the current deadline once it has passed. Otherwise makes
    /// sure the connection is woken for it.
    fn deadline_passed(&mut self, cx: &mut Context<'_>) -> Option<DeadlineKind> {
        let Deadline { at, kind } = self.deadline?;
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
        if timer.deadline() > at {
            timer.as_mut().reset(at);
        }
        while timer.as_mut().poll(cx).is_ready() {
            if timer.deadline() >= at {
                return Some(kind);
            }
            // Set for an earlier request: move it on to this deadline.
            timer.as_mut().reset(at);
        }
        None
    }

    fn start_head(&mut self) {
        self.phase = Phase::ReadingHead;
        self.head_pending.store(true, Ordering::Relaxed);
        self.head_scan.reset();
        self.arm_deadline(self.header_read_timeout, DeadlineKind::Header);
    }

    fn finish_head(&mut self) {
        self.phase = Phase::InRequest;
        self.head_pending.store(false, Ordering::Relaxed);
        self.deadline = None;
        // shortcut: a partial pipelined next request already buffered with
        // this head is not scanned again; it is bounded by the keep-alive
        // deadline. Upgrade if HTTP/1 pipelining needs the 10 s head deadline.
    }

    /// Follow what hyper did since the last call. A dispatched request, also
    /// a pipelined one hyper took from its own buffer, ends the wait for a
    /// head. The connection is idle only once no request is in flight and the
    /// last response has left hyper's write buffer, so a client that reads
    /// slowly does not lose the end of it.
    fn sync_phase(&mut self) {
        let busy = self.in_flight.load(Ordering::Acquire) > 0;
        match self.phase {
            Phase::InRequest if !busy && !self.inner.conn_io.unflushed.load(Ordering::Acquire) => {
                self.phase = Phase::Idle;
                self.arm_deadline(self.keep_alive_timeout, DeadlineKind::KeepAlive);
            }
            Phase::ReadingHead | Phase::Idle if busy => self.finish_head(),
            _ => {}
        }
    }

    fn on_bytes_read(&mut self, bytes: &[u8]) {
        match self.phase {
            Phase::WaitingHead | Phase::Idle => {
                self.start_head();
                if self.head_scan.feed(bytes) {
                    self.finish_head();
                }
            }
            Phase::ReadingHead => {
                if self.head_scan.feed(bytes) {
                    self.finish_head();
                }
            }
            Phase::InRequest => {}
        }
    }

    fn poll_deadline(&mut self, cx: &mut Context<'_>) -> Option<DeadlineKind> {
        let kind = self.deadline_passed(cx)?;
        self.deadline = None;
        Some(kind)
    }
}

/// Finds the blank line that ends an HTTP/1 request head, accepting CRLF and
/// bare LF line endings as hyper's parser does.
///
/// States: 0 = normal, 1 = after `\r`, 2 = after one line ending,
/// 3 = after one line ending and `\r`.
#[derive(Default)]
struct HeadScan {
    state: u8,
}

impl HeadScan {
    fn reset(&mut self) {
        self.state = 0;
    }

    fn feed(&mut self, bytes: &[u8]) -> bool {
        for &b in bytes {
            self.state = match (self.state, b) {
                (0 | 1, b'\n') => 2,
                (2 | 3, b'\n') => return true,
                (2, b'\r') => 3,
                (_, b'\r') => 1,
                _ => 0,
            };
        }
        false
    }
}

impl AsyncRead for RequestHeadTracker {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.closed {
            return Poll::Ready(Ok(()));
        }
        if !self.http1 {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        self.sync_phase();
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        match &poll {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() == before {
                    return poll;
                }
                self.on_bytes_read(&buf.filled()[before..]);
            }
            Poll::Ready(Err(_)) => return poll,
            Poll::Pending => {}
        }
        if let Some(kind) = self.poll_deadline(cx) {
            match kind {
                DeadlineKind::Header => {
                    self.head_pending.store(false, Ordering::Relaxed);
                    self.closed = true;
                    record_header_read_timeout();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP/1 request head read timed out",
                    )));
                }
                DeadlineKind::KeepAlive => {
                    self.closed = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
        poll
    }
}

impl AsyncWrite for RequestHeadTracker {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_flush(cx);
        if self.http1 && matches!(poll, Poll::Ready(Ok(()))) {
            self.sync_phase();
            // hyper may not read again before the deadline, so it has to be
            // polled here to wake the connection.
            if self.deadline_passed(cx).is_some() {
                cx.waker().wake_by_ref();
            }
        }
        poll
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// What a stop needs to know about a connection's IO (#7510)
#[derive(Default)]
struct ConnIo {
    /// The client opened with the HTTP/2 preface
    http2: AtomicBool,
    /// hyper has written since it last flushed with nothing left to write,
    /// so part of a response may still sit in its write buffer
    unflushed: AtomicBool,
}

/// Feeds [`ConnIo`] from the reads and writes hyper makes
struct StopTracker<T> {
    inner: T,
    conn_io: Arc<ConnIo>,
    sniff: [u8; 4],
    sniffed: usize,
}

impl<T> StopTracker<T> {
    fn note_read(&mut self, bytes: &[u8]) {
        if self.sniffed == self.sniff.len() {
            return;
        }
        let take = (self.sniff.len() - self.sniffed).min(bytes.len());
        self.sniff[self.sniffed..self.sniffed + take].copy_from_slice(&bytes[..take]);
        self.sniffed += take;
        if self.sniffed == self.sniff.len() {
            let http2 = H2_PREFACE.starts_with(&self.sniff);
            self.conn_io.http2.store(http2, Ordering::Relaxed);
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for StopTracker<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) {
            let this = &mut *self;
            this.note_read(&buf.filled()[before..]);
        }
        poll
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for StopTracker<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.conn_io.unflushed.store(true, Ordering::Release);
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.conn_io.unflushed.store(true, Ordering::Release);
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    /// hyper flushes the socket only once its own write buffer is empty
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_flush(cx);
        if matches!(poll, Poll::Ready(Ok(()))) {
            self.conn_io.unflushed.store(false, Ordering::Release);
        }
        poll
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The service hyper calls, counting the requests on a connection that are
/// still being answered, from the call until their response body is sent or
/// dropped (#7510)
struct CountInFlight<S> {
    inner: TowerToHyperService<S>,
    in_flight: Arc<AtomicUsize>,
}

impl<S> hyper::service::Service<hyper::Request<Incoming>> for CountInFlight<S>
where
    S: Service<hyper::Request<Incoming>, Response = Response, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response, Infallible>> + Send>>;

    fn call(&self, request: hyper::Request<Incoming>) -> Self::Future {
        let guard = InFlightGuard::start(&self.in_flight);
        let response = hyper::service::Service::call(&self.inner, request);
        Box::pin(async move {
            let response = response.await?;
            Ok(response.map(|body| {
                axum::body::Body::new(InFlightBody {
                    body,
                    _guard: guard,
                })
            }))
        })
    }
}

struct InFlightGuard(Arc<AtomicUsize>);

impl InFlightGuard {
    fn start(in_flight: &Arc<AtomicUsize>) -> Self {
        in_flight.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(in_flight))
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct InFlightBody {
    body: axum::body::Body,
    _guard: InFlightGuard,
}

impl http_body::Body for InFlightBody {
    type Data = axum::body::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        http_body::Body::poll_frame(Pin::new(&mut self.body), cx)
    }

    fn is_end_stream(&self) -> bool {
        http_body::Body::is_end_stream(&self.body)
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::Body::size_hint(&self.body)
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::{get, post};
    use axum::Router;
    use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_util::sync::CancellationToken;

    const TIMEOUT: Duration = Duration::from_millis(300);
    /// Generous upper bound for "closed within the timeout" on a loaded CI
    /// runner; the point is that the close happens at all, and long before
    /// the half-sent client would give up.
    const CLOSE_BOUND: Duration = Duration::from_secs(5);

    async fn start(timeout: Option<Duration>) -> (SocketAddr, CancellationToken) {
        start_with(timeout, timeout).await
    }

    async fn start_with(
        header_read_timeout: Option<Duration>,
        keep_alive_timeout: Option<Duration>,
    ) -> (SocketAddr, CancellationToken) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app =
            Router::new()
                .route("/", get(|| async { "ok" }))
                .route(
                    "/upload",
                    post(|body: axum::body::Bytes| async move { body.len().to_string() }),
                )
                .route(
                    "/stream",
                    get(|| async {
                        let stream = futures::stream::unfold(0u8, |step| async move {
                            match step {
                                0 => Some((Ok::<_, std::convert::Infallible>("first"), 1)),
                                1 => {
                                    tokio::time::sleep(TIMEOUT * 2).await;
                                    Some((Ok("second"), 2))
                                }
                                _ => None,
                            }
                        });
                        axum::body::Body::from_stream(stream)
                    }),
                )
                .route(
                    "/peer",
                    get(
                        |axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<
                            SocketAddr,
                        >| async move { peer.ip().to_string() },
                    ),
                );
        let token = CancellationToken::new();
        let shutdown = token.clone();
        tokio::spawn(serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
            header_read_timeout,
            keep_alive_timeout,
            async move { shutdown.cancelled().await },
        ));
        (addr, token)
    }

    /// Read one complete HTTP/1 response (headers plus `Content-Length` body).
    async fn read_response(stream: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = tokio::time::timeout(CLOSE_BOUND, stream.read(&mut chunk))
                .await
                .expect("response timed out")
                .expect("response read failed");
            assert!(n > 0, "connection closed before a response arrived");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..head_end + 4]).to_ascii_lowercase();
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if buf.len() >= head_end + 4 + length {
                    return String::from_utf8_lossy(&buf).into_owned();
                }
            }
        }
    }

    /// Read until EOF and report how long it took, or `None` if the server
    /// kept the connection open past `CLOSE_BOUND`.
    async fn time_until_closed(stream: &mut TcpStream) -> Option<(Duration, Vec<u8>)> {
        let started = Instant::now();
        let mut buf = Vec::new();
        match tokio::time::timeout(CLOSE_BOUND, stream.read_to_end(&mut buf)).await {
            Ok(_) => Some((started.elapsed(), buf)),
            Err(_) => None,
        }
    }

    fn header_timeouts(snapshotter: &Snapshotter) -> u64 {
        snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .find(|(key, ..)| key.key().name() == "ak_http_header_read_timeouts_total")
            .map(|(.., value)| match value {
                DebugValue::Counter(n) => n,
                other => panic!("expected a counter, got {other:?}"),
            })
            .unwrap_or(0)
    }

    #[tokio::test]
    async fn a_half_sent_request_is_closed_within_the_timeout() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        // Current-thread runtime: the spawned connection tasks run on this
        // thread and see the local recorder.
        let _guard = metrics::set_default_local_recorder(&recorder);

        let (addr, token) = start_with(Some(TIMEOUT), Some(Duration::from_secs(30))).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nX-Slow: ")
            .await
            .unwrap();

        let (elapsed, _) = time_until_closed(&mut stream)
            .await
            .expect("a half-sent request head must be closed by the server");
        assert!(elapsed >= TIMEOUT / 2, "closed too early: {elapsed:?}");
        assert_eq!(header_timeouts(&snapshotter), 1);
        token.cancel();
    }

    #[tokio::test]
    async fn a_silent_connection_is_closed_within_the_timeout() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let _guard = metrics::set_default_local_recorder(&recorder);

        let (addr, token) = start(Some(TIMEOUT)).await;
        // Nothing sent at all, and separately only part of the HTTP/2
        // preface: both stall hyper's protocol detection, before its own
        // header timer starts.
        let mut silent = TcpStream::connect(addr).await.unwrap();
        let mut partial_preface = TcpStream::connect(addr).await.unwrap();
        partial_preface.write_all(b"PRI * HT").await.unwrap();

        assert!(time_until_closed(&mut silent).await.is_some());
        assert!(time_until_closed(&mut partial_preface).await.is_some());
        assert_eq!(header_timeouts(&snapshotter), 2);
        token.cancel();
    }

    /// #7509: an idle keep-alive connection must outlast the header-read
    /// timeout so a reverse proxy can reuse it.
    #[tokio::test]
    async fn an_idle_keep_alive_connection_outlasts_the_header_timeout() {
        let (addr, token) = start_with(Some(TIMEOUT), Some(Duration::from_secs(30))).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let first = read_response(&mut stream).await;
        assert!(first.starts_with("HTTP/1.1 200"), "got {first}");

        tokio::time::sleep(TIMEOUT * 2).await;
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let second = read_response(&mut stream).await;
        assert!(second.starts_with("HTTP/1.1 200"), "got {second}");
        token.cancel();
    }

    /// The timer registered after the first request also serves the later
    /// ones: the idle time runs from the last response, not from the first.
    #[tokio::test]
    async fn the_idle_time_runs_from_the_last_response_7509() {
        let keep_alive = TIMEOUT * 4;
        let (addr, token) = start_with(Some(TIMEOUT), Some(keep_alive)).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        for request in 0..4 {
            stream
                .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                .await
                .unwrap();
            let response = read_response(&mut stream).await;
            assert!(
                response.starts_with("HTTP/1.1 200"),
                "{request}: {response}"
            );
            if request < 3 {
                tokio::time::sleep(keep_alive / 2).await;
            }
        }
        let (elapsed, _) = time_until_closed(&mut stream)
            .await
            .expect("closed once idle");
        assert!(elapsed >= keep_alive * 3 / 4, "closed early: {elapsed:?}");
        token.cancel();
    }

    /// A half-sent head on a reused connection gets the header timeout,
    /// although the timer is already registered for the longer idle time.
    #[tokio::test]
    async fn a_half_sent_second_request_is_closed_within_the_header_timeout_7509() {
        let (addr, token) = start_with(Some(TIMEOUT), Some(Duration::from_secs(300))).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let first = read_response(&mut stream).await;
        assert!(first.starts_with("HTTP/1.1 200"), "got {first}");
        tokio::time::sleep(TIMEOUT / 4).await;
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nX-Slow: ")
            .await
            .unwrap();
        let (elapsed, _) = time_until_closed(&mut stream)
            .await
            .expect("a half-sent second head must be closed by the server");
        assert!(elapsed >= TIMEOUT / 2, "closed too early: {elapsed:?}");
        token.cancel();
    }

    /// #7509: hyper writes `100 Continue` before the request body arrives.
    /// That write must not start a header deadline on the body.
    #[tokio::test]
    async fn a_slow_body_with_expect_continue_outlasts_the_header_timeout() {
        let (addr, token) = start_with(Some(TIMEOUT), Some(Duration::from_secs(30))).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\
                  Expect: 100-continue\r\n\r\n",
            )
            .await
            .unwrap();
        let interim = read_response(&mut stream).await;
        assert!(interim.starts_with("HTTP/1.1 100"), "got {interim}");

        tokio::time::sleep(TIMEOUT * 2).await;
        stream.write_all(b"hi").await.unwrap();
        let response = read_response(&mut stream).await;
        assert!(response.starts_with("HTTP/1.1 200"), "got {response}");
        assert!(response.ends_with('2'), "got {response}");
        token.cancel();
    }

    /// #7509: the idle keep-alive deadline must not run while a response body
    /// is still streaming.
    #[tokio::test]
    async fn a_streaming_response_is_not_cut_by_the_keep_alive_timeout() {
        let (addr, token) = start_with(Some(TIMEOUT), Some(TIMEOUT)).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /stream HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = tokio::time::timeout(CLOSE_BOUND, stream.read(&mut chunk))
                .await
                .expect("stream timed out")
                .unwrap();
            assert!(
                n > 0,
                "connection closed before the stream finished: {}",
                String::from_utf8_lossy(&buf)
            );
            buf.extend_from_slice(&chunk[..n]);
            if String::from_utf8_lossy(&buf).contains("second") {
                break;
            }
        }
        token.cancel();
    }

    #[tokio::test]
    async fn a_complete_request_is_served_and_idle_keep_alive_is_not_counted() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let _guard = metrics::set_default_local_recorder(&recorder);

        let (addr, token) = start(Some(TIMEOUT)).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /peer HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        // The connection stays open for keep-alive and is then closed by the
        // same timer; the response must have been delivered first.
        let (_, body) = time_until_closed(&mut stream)
            .await
            .expect("an idle keep-alive connection is closed by the timer");
        let body = String::from_utf8_lossy(&body);
        assert!(body.starts_with("HTTP/1.1 200"), "got {body}");
        // ConnectInfo<SocketAddr> is wired through `IncomingConnection`.
        assert!(body.ends_with("127.0.0.1"), "got {body}");
        assert_eq!(
            header_timeouts(&snapshotter),
            0,
            "an idle keep-alive close is not a header-read timeout"
        );
        token.cancel();
    }

    #[tokio::test]
    async fn without_a_timeout_a_half_sent_request_is_held_open() {
        let (addr, token) = start(None).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(b"GET / HTTP/1.1\r\nHost").await.unwrap();
        let mut buf = [0u8; 1];
        let held = tokio::time::timeout(TIMEOUT * 3, stream.read(&mut buf)).await;
        assert!(held.is_err(), "with the timeout off the server waits");
        token.cancel();
    }

    /// `ak_http_connections_open` as of now. A debugging snapshot drains
    /// what it reports, so the reads are summed into `seen`.
    fn open_connections(snapshotter: &Snapshotter, seen: &mut f64) -> f64 {
        *seen += snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .find(|(key, ..)| key.key().name() == "ak_http_connections_open")
            .map(|(.., value)| match value {
                DebugValue::Gauge(n) => n.into_inner(),
                other => panic!("expected a gauge, got {other:?}"),
            })
            .unwrap_or(0.0);
        *seen
    }

    /// Poll until `ak_http_connections_open` reads `want`, or give up.
    async fn await_open_connections(snapshotter: &Snapshotter, seen: &mut f64, want: f64) -> f64 {
        let deadline = Instant::now() + CLOSE_BOUND;
        loop {
            let now = open_connections(snapshotter, seen);
            if now == want || Instant::now() > deadline {
                return now;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// #4676: `ak_http_connections_open` counts accepted connections until
    /// their task ends, however the client leaves.
    #[tokio::test]
    async fn open_connections_gauge_tracks_accepted_connections_4676() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let _guard = metrics::set_default_local_recorder(&recorder);
        let mut seen = 0.0;

        let (addr, token) = start(None).await;
        // A held connection that has sent half a request head, and an idle one.
        let mut slow = TcpStream::connect(addr).await.unwrap();
        slow.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        let idle = TcpStream::connect(addr).await.unwrap();
        assert_eq!(
            await_open_connections(&snapshotter, &mut seen, 2.0).await,
            2.0
        );

        drop(idle);
        assert_eq!(
            await_open_connections(&snapshotter, &mut seen, 1.0).await,
            1.0
        );
        drop(slow);
        assert_eq!(
            await_open_connections(&snapshotter, &mut seen, 0.0).await,
            0.0
        );
        token.cancel();
    }

    #[tokio::test]
    async fn http2_prior_knowledge_still_negotiates() {
        for (header_timeout, keep_alive_timeout) in
            [(Some(TIMEOUT), Some(TIMEOUT)), (None, Some(TIMEOUT))]
        {
            let (addr, token) = start_with(header_timeout, keep_alive_timeout).await;
            let mut stream = TcpStream::connect(addr).await.unwrap();
            // Preface plus an empty SETTINGS frame; the server must answer
            // with its own SETTINGS frame (type 0x4) rather than an HTTP/1 400.
            stream.write_all(H2_PREFACE).await.unwrap();
            stream
                .write_all(&[0, 0, 0, 0x4, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut head = [0u8; 9];
            tokio::time::timeout(CLOSE_BOUND, stream.read_exact(&mut head))
                .await
                .expect("server answers the preface")
                .unwrap();
            assert_eq!(head[3], 0x4, "expected a SETTINGS frame, got {head:?}");
            token.cancel();
        }
    }

    #[tokio::test]
    async fn shutdown_stops_the_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let token = CancellationToken::new();
        let shutdown = token.clone();
        let server = tokio::spawn(serve(
            listener,
            Router::new().into_make_service(),
            Some(TIMEOUT),
            Some(TIMEOUT),
            async move { shutdown.cancelled().await },
        ));
        token.cancel();
        tokio::time::timeout(CLOSE_BOUND, server)
            .await
            .expect("serve returns after the shutdown signal")
            .unwrap()
            .unwrap();
    }

    /// #5139: every accepted socket has Nagle off. A response head and a small
    /// streamed body go out as two writes; with Nagle on, the second waits for
    /// the ACK of the first, which the peer delays by ~40 ms. The latency itself
    /// depends on the peer's delayed-ACK state and is too timing-sensitive to
    /// assert here, so this pins the socket option that removes it.
    #[tokio::test]
    async fn accepted_connections_disable_nagle_5139() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = accept(&listener).await.expect("connection accepted");
        assert!(
            stream.nodelay().unwrap(),
            "accepted connections must set TCP_NODELAY"
        );
    }

    #[test]
    fn only_hyper_header_timeouts_are_classified_as_such() {
        let io_err = io::Error::new(io::ErrorKind::TimedOut, "x");
        assert!(!is_header_read_timeout(&io_err));
    }

    #[test]
    fn head_scan_finds_the_end_of_a_request_head() {
        let mut scan = HeadScan::default();
        assert!(!scan.feed(b"GET / HTTP/1.1\r\nHost: x\r\n\r"));
        assert!(scan.feed(b"\n"));

        scan.reset();
        assert!(!scan.feed(b"GET / HTTP/1.1\nHost: x"));
        assert!(!scan.feed(b"\n"));
        assert!(scan.feed(b"\n"));
    }

    /// #4647: `HTTP_LISTEN_BACKLOG` reaches the kernel. A listener nobody
    /// accepts from completes `backlog + 1` handshakes (Linux holds one more
    /// than the configured length); the next SYN is dropped, so its connect
    /// hangs rather than being refused. Without the setting the listener keeps
    /// the OS maximum (`net.core.somaxconn`), so the same burst all connects.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn listen_backlog_is_applied_4647() {
        use std::time::Duration;
        async fn connected(addr: SocketAddr, n: usize) -> usize {
            let mut held = Vec::new();
            for _ in 0..n {
                match tokio::time::timeout(Duration::from_millis(300), TcpStream::connect(addr))
                    .await
                {
                    Ok(Ok(stream)) => held.push(stream),
                    _ => break,
                }
            }
            held.len()
        }
        let any = SocketAddr::from(([127, 0, 0, 1], 0));

        let small = bind_listener(any, Some(1)).await.expect("bind backlog 1");
        assert_eq!(
            connected(small.local_addr().unwrap(), 6).await,
            2,
            "backlog 1 queues exactly two un-accepted connections"
        );

        let default = bind_listener(any, None).await.expect("bind default");
        assert_eq!(
            connected(default.local_addr().unwrap(), 32).await,
            32,
            "the default keeps the OS maximum"
        );
    }

    #[test]
    fn effective_listen_backlog_is_capped_by_somaxconn_4647() {
        assert_eq!(effective_listen_backlog(None, Some(4096)), Some(4096));
        assert_eq!(effective_listen_backlog(Some(1024), Some(4096)), Some(1024));
        assert_eq!(effective_listen_backlog(Some(8192), Some(4096)), Some(4096));
        assert_eq!(effective_listen_backlog(Some(512), None), Some(512));
        assert_eq!(effective_listen_backlog(None, None), None);
    }

    fn listener(name: &'static str, setting: &'static str, addr: &str) -> ListenerAddr {
        ListenerAddr {
            name,
            setting,
            addr: addr.parse().unwrap(),
        }
    }

    fn sa(addr: &str) -> SocketAddr {
        addr.parse().unwrap()
    }

    /// #6213: `METRICS_PORT=9090` with `GRPC_PORT` unset keeps starting: the
    /// implicit gRPC default yields (off, with an ERROR naming both) and
    /// metrics binds.
    #[test]
    fn plan_listeners_implicit_grpc_yields_to_metrics() {
        let plan = plan_listeners(
            sa("0.0.0.0:8080"),
            sa("0.0.0.0:9090"),
            false,
            Some(sa("0.0.0.0:9090")),
        )
        .unwrap();
        assert_eq!(plan.grpc, None);
        assert_eq!(plan.metrics.as_ref().unwrap().addr, sa("0.0.0.0:9090"));
        let msg = plan.grpc_disabled.unwrap();
        assert!(
            msg.contains("gRPC") && msg.contains("METRICS_PORT"),
            "{msg}"
        );
    }

    #[test]
    fn plan_listeners_implicit_grpc_yields_to_http() {
        let plan = plan_listeners(sa("0.0.0.0:9090"), sa("0.0.0.0:9090"), false, None).unwrap();
        assert_eq!(plan.grpc, None);
        assert!(plan.grpc_disabled.unwrap().contains("BIND_ADDRESS"));
    }

    #[test]
    fn plan_listeners_refuses_explicit_grpc_vs_explicit_metrics() {
        let err = plan_listeners(
            sa("0.0.0.0:8080"),
            sa("0.0.0.0:9090"),
            true,
            Some(sa("0.0.0.0:9090")),
        )
        .unwrap_err();
        assert!(
            err.0.contains("GRPC_PORT") && err.0.contains("METRICS_PORT"),
            "{err}"
        );
    }

    #[test]
    fn plan_listeners_refuses_explicit_grpc_vs_bind_address() {
        let err = plan_listeners(sa("0.0.0.0:9090"), sa("0.0.0.0:9090"), true, None).unwrap_err();
        assert!(
            err.0.contains("BIND_ADDRESS") && err.0.contains("GRPC_PORT"),
            "{err}"
        );
    }

    #[test]
    fn plan_listeners_refuses_metrics_vs_bind_address() {
        let err = plan_listeners(
            sa("0.0.0.0:8080"),
            sa("0.0.0.0:9090"),
            false,
            Some(sa("127.0.0.1:8080")),
        )
        .unwrap_err();
        assert!(
            err.0.contains("BIND_ADDRESS") && err.0.contains("METRICS_PORT"),
            "{err}"
        );
    }

    #[test]
    fn plan_listeners_without_a_clash_keeps_everything_on() {
        for explicit in [false, true] {
            let plan = plan_listeners(
                sa("0.0.0.0:8080"),
                sa("0.0.0.0:9090"),
                explicit,
                Some(sa("0.0.0.0:9091")),
            )
            .unwrap();
            assert_eq!(plan.grpc.unwrap().addr, sa("0.0.0.0:9090"));
            assert_eq!(plan.metrics.unwrap().addr, sa("0.0.0.0:9091"));
            assert_eq!(plan.grpc_disabled, None);
        }
        let plan = plan_listeners(sa("0.0.0.0:8080"), sa("0.0.0.0:9090"), false, None).unwrap();
        assert!(plan.grpc.is_some() && plan.metrics.is_none());
    }

    #[test]
    fn listen_addrs_collide_cases() {
        let c = |a: &str, b: &str| listen_addrs_collide(a.parse().unwrap(), b.parse().unwrap());
        assert!(c("0.0.0.0:9090", "0.0.0.0:9090"));
        assert!(c("0.0.0.0:9090", "127.0.0.1:9090"));
        assert!(c("127.0.0.1:9090", "0.0.0.0:9090"));
        assert!(c("[::]:9090", "[::1]:9090"));
        assert!(!c("127.0.0.1:9090", "10.0.0.1:9090"));
        assert!(!c("0.0.0.0:9090", "0.0.0.0:9091"));
        assert!(!c("127.0.0.1:9090", "[::1]:9090"));
        // Linux dual-stack: `[::]` takes the IPv4 port too, `0.0.0.0` not IPv6.
        assert!(c("[::]:9090", "0.0.0.0:9090"));
        assert!(c("127.0.0.1:9090", "[::]:9090"));
        assert!(!c("0.0.0.0:9090", "[::1]:9090"));
        assert!(!c("0.0.0.0:0", "0.0.0.0:0"));
    }

    /// #6213: a dedicated listener whose port is taken returns an error that
    /// names the listener and its setting, for startup to fail on.
    #[tokio::test]
    async fn bind_dedicated_listener_fails_on_taken_port() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = taken.local_addr().unwrap().to_string();
        let err = bind_dedicated_listener(&listener("metrics", "METRICS_PORT", &addr))
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("metrics") && msg.contains("METRICS_PORT"),
            "{msg}"
        );
        assert!(msg.contains(&addr), "{msg}");
    }

    #[tokio::test]
    async fn bind_dedicated_listener_binds_free_port() {
        let l = bind_dedicated_listener(&listener("gRPC", "GRPC_PORT", "127.0.0.1:0"))
            .await
            .unwrap();
        assert_ne!(l.local_addr().unwrap().port(), 0);
    }

    /// A free port on 127.0.0.1 (bound once and released).
    async fn free_port() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    }

    fn plan_on(port: u16) -> ListenerPlan {
        let addr = sa(&format!("127.0.0.1:{port}"));
        ListenerPlan {
            grpc: Some(listener(
                "gRPC",
                "GRPC_PORT unset, default 9090",
                &addr.to_string(),
            )),
            metrics: Some(listener("metrics", "METRICS_PORT", &addr.to_string())),
            grpc_disabled: None,
        }
    }

    /// #6213 re-review: a clash the planner misses (e.g. `METRICS_BIND_IP=::`
    /// on a platform where that is dual-stack) must cost the implicit gRPC
    /// default, not the configured metrics listener. Metrics binds first.
    #[tokio::test]
    async fn bind_planned_listeners_binds_metrics_before_implicit_grpc() {
        let bound = bind_planned_listeners(&plan_on(free_port().await), false)
            .await
            .unwrap();
        assert!(bound.metrics.is_some());
        assert!(bound.grpc.is_none());
    }

    #[tokio::test]
    async fn bind_planned_listeners_fails_for_explicit_grpc_clash() {
        let err = bind_planned_listeners(&plan_on(free_port().await), true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("gRPC"), "{err}");
    }

    #[tokio::test]
    async fn bind_planned_listeners_implicit_grpc_on_taken_port_continues() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut plan = plan_on(taken.local_addr().unwrap().port());
        plan.metrics = None;
        let bound = bind_planned_listeners(&plan, false).await.unwrap();
        assert!(bound.grpc.is_none() && bound.metrics.is_none());
        let err = bind_planned_listeners(&plan, true).await.unwrap_err();
        assert!(err.to_string().contains("GRPC_PORT"), "{err}");
    }

    /// The header-read timeout of the #7510 tests, far above any bound they
    /// assert, so only a close on the stop itself passes them
    const LONG_TIMEOUT: Duration = Duration::from_secs(60);
    const SLOW_RESPONSE: Duration = Duration::from_millis(500);
    /// Far more than the socket buffers hold, so most of it waits in hyper's
    /// write buffer while the client does not read
    const BIG_BODY: usize = 32 * 1024 * 1024;

    async fn start_stoppable(
        timeout: Option<Duration>,
    ) -> (
        SocketAddr,
        CancellationToken,
        tokio::task::JoinHandle<io::Result<()>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/", get(|| async { "ok" }))
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(SLOW_RESPONSE).await;
                    "slow"
                }),
            )
            .route("/big", get(|| async { vec![b'x'; BIG_BODY] }))
            .route(
                "/stream",
                get(|| async {
                    let chunks = futures::stream::unfold(0u8, |step| async move {
                        match step {
                            0 => Some((Ok::<_, Infallible>("first"), 1)),
                            1 => {
                                tokio::time::sleep(SLOW_RESPONSE).await;
                                Some((Ok("second"), 2))
                            }
                            _ => None,
                        }
                    });
                    axum::body::Body::from_stream(chunks)
                }),
            );
        let token = CancellationToken::new();
        let shutdown = token.clone();
        let server = tokio::spawn(serve(
            listener,
            app.into_make_service(),
            timeout,
            timeout,
            async move { shutdown.cancelled().await },
        ));
        (addr, token, server)
    }

    /// Give the server time to accept the test's connections and read what
    /// they sent, so the stop finds them in its connection tasks
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    /// Stop the server and return how long `serve` took to return.
    async fn stop(
        token: CancellationToken,
        server: tokio::task::JoinHandle<io::Result<()>>,
    ) -> Duration {
        let started = Instant::now();
        token.cancel();
        tokio::time::timeout(CLOSE_BOUND, server)
            .await
            .expect("serve must return soon after the stop, not at the header-read timeout")
            .unwrap()
            .unwrap();
        started.elapsed()
    }

    /// Read until `needle` arrives, or panic after `CLOSE_BOUND`.
    async fn read_until(stream: &mut TcpStream, needle: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let deadline = Instant::now() + CLOSE_BOUND;
        while !String::from_utf8_lossy(&buf).contains(needle) {
            let left = deadline.saturating_duration_since(Instant::now());
            let n = tokio::time::timeout(left, stream.read(&mut chunk))
                .await
                .expect("timed out waiting for the response")
                .unwrap();
            assert!(n > 0, "closed before {needle:?}: {buf:?}");
            buf.extend_from_slice(&chunk[..n]);
        }
        buf
    }

    /// #7509: a client that stops reading for longer than the keep-alive
    /// timeout still gets the end of a response that waits in hyper's write
    /// buffer. The idle deadline starts after it, so the connection is then
    /// closed (`read_to_end` returns).
    #[tokio::test]
    async fn a_slow_reader_gets_the_whole_response_before_the_idle_close_7509() {
        let (addr, token, _server) = start_stoppable(Some(TIMEOUT)).await;
        let mut big = TcpStream::connect(addr).await.unwrap();
        big.write_all(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(TIMEOUT * 4).await;

        let mut response = Vec::new();
        tokio::time::timeout(CLOSE_BOUND * 4, big.read_to_end(&mut response))
            .await
            .expect("the idle connection is closed after the response")
            .unwrap();
        let body = response.iter().filter(|&&b| b == b'x').count();
        assert_eq!(body, BIG_BODY, "the response body was cut");
        token.cancel();
    }

    /// #7509: hyper takes a pipelined request from its own buffer, without a
    /// read. The idle deadline must not run while it is answered.
    #[tokio::test]
    async fn a_pipelined_request_is_not_cut_by_the_keep_alive_timeout_7509() {
        let (addr, token, _server) = start_stoppable(Some(TIMEOUT)).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET / HTTP/1.1\r\nHost: x\r\n\r\n\
                  GET /slow HTTP/1.1\r\nHost: x\r\n\r\n",
            )
            .await
            .unwrap();

        let (_, responses) = time_until_closed(&mut stream)
            .await
            .expect("closed once idle");
        let responses = String::from_utf8_lossy(&responses);
        assert!(responses.contains("ok"), "got {responses}");
        assert!(responses.ends_with("slow"), "got {responses}");
        token.cancel();
    }

    /// #7510: a connection that has sent nothing, or only part of the HTTP/2
    /// preface, is closed by a stop instead of holding it until the
    /// header-read timeout
    #[tokio::test]
    async fn a_stop_closes_connections_that_sent_nothing_7510() {
        let (addr, token, server) = start_stoppable(Some(LONG_TIMEOUT)).await;
        let mut silent = TcpStream::connect(addr).await.unwrap();
        let mut partial_preface = TcpStream::connect(addr).await.unwrap();
        partial_preface.write_all(b"PRI * HT").await.unwrap();
        settle().await;

        stop(token, server).await;
        assert!(time_until_closed(&mut silent).await.is_some());
        assert!(time_until_closed(&mut partial_preface).await.is_some());
    }

    /// #7510: half a request head, on a new connection and on a keep-alive
    /// connection after a served request, gets a short grace on a stop, not
    /// the header-read timeout
    #[tokio::test]
    async fn a_stop_closes_half_sent_request_heads_after_a_short_grace_7510() {
        let (addr, token, server) = start_stoppable(Some(LONG_TIMEOUT)).await;
        let mut half = TcpStream::connect(addr).await.unwrap();
        half.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        let mut reused = TcpStream::connect(addr).await.unwrap();
        reused
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        read_until(&mut reused, "ok").await;
        reused.write_all(b"GET / HTTP/1.1\r\nHo").await.unwrap();
        settle().await;

        let took = stop(token, server).await;
        assert!(
            took >= SHUTDOWN_HEAD_GRACE / 2,
            "a half-sent head gets the grace: {took:?}"
        );
        assert!(time_until_closed(&mut half).await.is_some());
        assert!(time_until_closed(&mut reused).await.is_some());
    }

    /// #7510: with the header-read timeout off, a half-sent head held the
    /// stop for good
    #[tokio::test]
    async fn without_a_timeout_a_stop_still_closes_waiting_connections_7510() {
        let (addr, token, server) = start_stoppable(None).await;
        let mut silent = TcpStream::connect(addr).await.unwrap();
        let mut half = TcpStream::connect(addr).await.unwrap();
        half.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        settle().await;

        stop(token, server).await;
        assert!(time_until_closed(&mut silent).await.is_some());
        assert!(time_until_closed(&mut half).await.is_some());
    }

    /// #7510: a head completed within the grace is still answered. Passes on
    /// the old code too, which waited for any head
    #[tokio::test]
    async fn a_head_finished_within_the_grace_is_served_7510() {
        let (addr, token, server) = start_stoppable(Some(LONG_TIMEOUT)).await;
        let mut half = TcpStream::connect(addr).await.unwrap();
        half.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        settle().await;

        token.cancel();
        tokio::time::sleep(SHUTDOWN_HEAD_GRACE / 4).await;
        half.write_all(b"\r\n").await.unwrap();
        let (_, response) = time_until_closed(&mut half)
            .await
            .expect("closed after the response");
        let response = String::from_utf8_lossy(&response);
        assert!(
            response.starts_with("HTTP/1.1 200") && response.ends_with("ok"),
            "got {response}"
        );
        tokio::time::timeout(CLOSE_BOUND, server)
            .await
            .expect("serve returns")
            .unwrap()
            .unwrap();
    }

    /// #7510: requests in flight on a stop still finish, a slow handler and
    /// a response body still streaming after its handler returned. Passes on
    /// the old code too
    #[tokio::test]
    async fn a_stop_lets_requests_in_flight_finish_7510() {
        let (addr, token, server) = start_stoppable(Some(LONG_TIMEOUT)).await;
        let mut slow = TcpStream::connect(addr).await.unwrap();
        slow.write_all(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut streaming = TcpStream::connect(addr).await.unwrap();
        streaming
            .write_all(b"GET /stream HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        read_until(&mut streaming, "first").await;

        let took = stop(token, server).await;
        assert!(
            took >= SLOW_RESPONSE / 2,
            "returned before the drain: {took:?}"
        );
        let (_, slow_response) = time_until_closed(&mut slow).await.unwrap();
        let slow_response = String::from_utf8_lossy(&slow_response);
        assert!(
            slow_response.starts_with("HTTP/1.1 200") && slow_response.ends_with("slow"),
            "got {slow_response}"
        );
        let (_, rest) = time_until_closed(&mut streaming).await.unwrap();
        assert!(
            String::from_utf8_lossy(&rest).contains("second"),
            "the streamed body was cut: {rest:?}"
        );
    }

    /// #7510: a response hyper holds in its write buffer, after the body is
    /// done but before a slow client has read it, is not cut by a stop.
    /// Passes on the old code too
    #[tokio::test]
    async fn a_stop_does_not_cut_a_response_still_being_written_7510() {
        let (addr, token, server) = start_stoppable(Some(LONG_TIMEOUT)).await;
        let mut big = TcpStream::connect(addr).await.unwrap();
        big.write_all(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut head = [0u8; 1024];
        big.read_exact(&mut head).await.unwrap();
        settle().await;

        token.cancel();
        let mut rest = Vec::new();
        tokio::time::timeout(CLOSE_BOUND * 4, big.read_to_end(&mut rest))
            .await
            .expect("the response arrives")
            .unwrap();
        let body = rest.iter().filter(|&&b| b == b'x').count()
            + head.iter().filter(|&&b| b == b'x').count();
        assert_eq!(body, BIG_BODY, "the response body was cut");
        tokio::time::timeout(CLOSE_BOUND, server)
            .await
            .expect("serve returns")
            .unwrap()
            .unwrap();
    }
}
