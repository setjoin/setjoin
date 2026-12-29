//! One mutually certificate-authenticated s2s stream: the dial and accept
//! handshakes, the bounded accept loop, and the stream handle. A stream is a
//! dumb transport; every authority decision is a reducer call elsewhere.

use crate::{
    db::{is_code, BoxFut, FedDb},
    error::FedError,
    flags::Flags,
    log::Logger,
    trust::{verify_against_anchor, Anchor, Identity},
    wire::{self, Frame, Hello, WireError, KIND_HELLO},
};
use setjoin_pg::Type;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Take},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{timeout, timeout_at, Instant},
};
use tokio_rustls::{rustls, TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

/// Accept-loop resource bounds (ops tunables; tests shrink them).
#[derive(Clone, Debug)]
pub struct Bounds {
    /// TLS handshake of an inbound connection.
    pub handshake_timeout: Duration,
    /// Post-handshake hello read, plus the outbound hello write.
    pub hello_read_timeout: Duration,
    /// Anchor lookup and `federation_peer_authorize`, by deadline: local
    /// database calls never touch the socket, so a socket deadline would not
    /// bound them.
    pub lookup_authorize_timeout: Duration,
    pub accept_retry_backoff: Duration,
    /// Connections inside the unauthenticated window; excess are closed.
    pub max_in_flight_handshakes: usize,
    /// All live inbound connections, accepted streams included.
    pub max_concurrent_streams: usize,
}

impl Default for Bounds {
    fn default() -> Self {
        Bounds {
            handshake_timeout: Duration::from_secs(10),
            hello_read_timeout: Duration::from_secs(10),
            lookup_authorize_timeout: Duration::from_secs(10),
            accept_retry_backoff: Duration::from_millis(100),
            max_in_flight_handshakes: 64,
            max_concurrent_streams: 256,
        }
    }
}

type Reader = Box<dyn AsyncRead + Send + Unpin>;
type Writer = Box<dyn AsyncWrite + Send + Unpin>;

/// A live, authenticated stream to one peer domain.
pub struct PeerStream {
    /// The peer's asserted and verified domain.
    pub domain: String,
    /// The peer's hello frame.
    pub hello: Hello,
    reader: tokio::sync::Mutex<Reader>,
    writer: tokio::sync::Mutex<Writer>,
    closed: CancellationToken,
    slot: Mutex<Option<OwnedSemaphorePermit>>,
}

// Count bytes consumed by read_exact, including when its future is cancelled.
const FRAME_BUDGET: u64 = 4 + wire::MAX_FRAME_LEN as u64;

struct FrameRead<'a> {
    stream: &'a PeerStream,
    reader: Take<&'a mut Reader>,
    complete: bool,
}

impl Drop for FrameRead<'_> {
    fn drop(&mut self) {
        if !self.complete && self.reader.limit() < FRAME_BUDGET {
            self.stream.close();
        }
    }
}

pub(super) struct FrameWriter<'a> {
    stream: &'a PeerStream,
    writer: tokio::sync::MutexGuard<'a, Writer>,
    close_on_drop: bool,
}

impl FrameWriter<'_> {
    pub(super) async fn write(mut self, f: &Frame) -> Result<(), WireError> {
        // Cancellation after a partial write must close before releasing the writer.
        self.close_on_drop = true;
        let result = tokio::select! {
            biased;
            _ = self.stream.closed.cancelled() => {
                return Err(WireError::Io(std::io::ErrorKind::ConnectionAborted.into()));
            }
            result = wire::write_frame(&mut *self.writer, f) => result,
        };
        self.close_on_drop = matches!(result, Err(WireError::Io(_)));
        result
    }
}

impl Drop for FrameWriter<'_> {
    fn drop(&mut self) {
        if self.close_on_drop {
            self.stream.close();
        }
    }
}

impl PeerStream {
    pub fn new(
        domain: &str,
        hello: Hello,
        reader: impl AsyncRead + Send + Unpin + 'static,
        writer: impl AsyncWrite + Send + Unpin + 'static,
    ) -> Self {
        PeerStream {
            domain: domain.to_string(),
            hello,
            reader: tokio::sync::Mutex::new(Box::new(reader)),
            writer: tokio::sync::Mutex::new(Box::new(writer)),
            closed: CancellationToken::new(),
            slot: Mutex::new(None),
        }
    }

    fn from_tls<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        domain: &str,
        hello: Hello,
        s: S,
    ) -> Self {
        let (r, w) = tokio::io::split(s);
        Self::new(domain, hello, r, w)
    }

    /// Serialize reads so a second concurrent caller waits.
    pub async fn read_frame(&self) -> Result<Frame, WireError> {
        let mut r = self.reader.lock().await;
        let mut frame = FrameRead {
            stream: self,
            reader: (&mut *r).take(FRAME_BUDGET),
            complete: false,
        };
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => {
                Err(WireError::Io(std::io::ErrorKind::ConnectionAborted.into()))
            }
            f = wire::read_frame(&mut frame.reader) => {
                frame.complete = f.is_ok();
                f
            }
        }
    }

    pub async fn write_frame(&self, f: &Frame) -> Result<(), WireError> {
        self.reserve_writer().await.write(f).await
    }

    pub(super) async fn reserve_writer(&self) -> FrameWriter<'_> {
        FrameWriter {
            stream: self,
            writer: self.writer.lock().await,
            close_on_drop: false,
        }
    }

    /// Fire-and-forget write: dropped (Ok(false)) when another writer holds the
    /// stream. Expiry during a write also returns Ok(false) but closes the
    /// stream because a length prefix or part of the body may already be out.
    pub async fn try_write_frame(&self, f: &Frame, deadline: Duration) -> Result<bool, WireError> {
        let Ok(writer) = self.writer.try_lock() else {
            return Ok(false);
        };
        let reserved = FrameWriter {
            stream: self,
            writer,
            close_on_drop: false,
        };
        match timeout(deadline, reserved.write(f)).await {
            Ok(r) => r.map(|_| true),
            Err(_) => Ok(false),
        }
    }

    /// Close the transport and wake blocked reads and writes with an error.
    pub fn close(&self) {
        self.closed.cancel();
        self.slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Ok(mut w) = self.writer.try_lock() {
            let w: &mut Writer = &mut w;
            // Best effort: flush a TLS close_notify if the write side is idle.
            let _ = futures_now_or_never(w.shutdown());
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.is_cancelled()
    }

    pub(super) async fn closed(&self) {
        self.closed.cancelled().await;
    }

    fn attach_slot(&self, p: OwnedSemaphorePermit) {
        *self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(p);
    }
}

/// Poll a future once, ignoring its output (used for a best-effort shutdown).
fn futures_now_or_never<F: std::future::Future>(f: F) -> Option<F::Output> {
    use std::task::{Context, Poll, Waker};
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// A resolved federation peer endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerEndpoint {
    pub domain: String,
    pub target: String,
    pub port: u16,
}

/// Resolves a peer domain's pinned anchor (a federation_allowlist read).
pub type AnchorLookup =
    Arc<dyn Fn(String) -> BoxFut<'static, Result<Option<Anchor>, FedError>> + Send + Sync>;

async fn read_hello<R: AsyncRead + Unpin>(r: &mut R) -> Result<Hello, FedError> {
    let f = wire::read_frame(r)
        .await
        .map_err(|e| FedError::other(format!("read hello: {e}")))?;
    if f.kind != KIND_HELLO {
        return Err(FedError::other(format!(
            "expected hello frame, got {:?}",
            f.kind
        )));
    }
    let hello = Hello::decode(f.payload.as_deref())
        .map_err(|e| FedError::other(format!("unmarshal hello: {e}")))?;
    if hello.from_domain.is_empty() {
        return Err(FedError::DomainMismatch("empty peer domain".into()));
    }
    Ok(hello)
}

/// `federation_peer_authorize`: the local allow-list and scope gate, run after
/// anchor validation. BZ203 is a refusal; anything else is an infra failure.
pub async fn authorize_peer(
    db: &dyn FedDb,
    peer_domain: &str,
    scope: &str,
) -> Result<(), FedError> {
    match db
        .query(
            "SELECT federation_peer_authorize($1,$2)",
            &[(&peer_domain, Type::TEXT), (&scope, Type::TEXT)],
        )
        .await
    {
        Ok(_) => Ok(()),
        Err(e) if is_code(&e, "BZ203") => Err(FedError::NotAuthorized(format!(
            "{peer_domain} (scope {scope})"
        ))),
        Err(e) => Err(FedError::other(format!(
            "federation: authorize peer {peer_domain}: {e}"
        ))),
    }
}

/// Listen-side handshake: TLS, hello, anchor validation, local authorization,
/// and only then our hello. No non-hello frame can flow before that.
#[allow(clippy::too_many_arguments)]
pub async fn accept_stream(
    conn: TcpStream,
    tls: Arc<rustls::ServerConfig>,
    lookup: &AnchorLookup,
    hello: &Hello,
    db: &dyn FedDb,
    scope: &str,
    bounds: &Bounds,
) -> Result<PeerStream, FedError> {
    accept_with_hello(conn, tls, lookup, || Some(hello), db, scope, bounds).await
}

async fn accept_with_hello<'a>(
    conn: TcpStream,
    tls: Arc<rustls::ServerConfig>,
    lookup: &AnchorLookup,
    hello: impl FnOnce() -> Option<&'a Hello>,
    db: &dyn FedDb,
    scope: &str,
    bounds: &Bounds,
) -> Result<PeerStream, FedError> {
    let mut tls_conn = timeout(
        bounds.handshake_timeout,
        TlsAcceptor::from(tls).accept(conn),
    )
    .await
    .map_err(|_| FedError::other("federation: listen: TLS handshake: i/o timeout"))?
    .map_err(|e| FedError::other(format!("federation: listen: TLS handshake: {e}")))?;

    let hello_deadline = Instant::now() + bounds.hello_read_timeout;
    let auth_deadline = Instant::now() + bounds.lookup_authorize_timeout;

    let dialer_hello = timeout_at(hello_deadline, read_hello(&mut tls_conn))
        .await
        .map_err(|_| FedError::other("federation: listen: read hello: i/o timeout"))?
        .map_err(|e| FedError::other(format!("federation: listen: {e}")))?;
    let peer = dialer_hello.from_domain.clone();

    let anchor = match timeout_at(auth_deadline, lookup(peer.clone())).await {
        Err(_) => {
            return Err(FedError::other(format!(
                "federation: listen: anchor lookup for {peer}: context deadline exceeded"
            )))
        }
        Ok(Err(e)) => {
            return Err(FedError::other(format!(
                "federation: listen: anchor lookup for {peer}: {e}"
            )))
        }
        Ok(Ok(None)) => {
            return Err(FedError::AnchorMismatch(format!(
                "federation: peer certificate does not chain to the pinned trust anchor: no allow-list row for {peer}"
            )))
        }
        Ok(Ok(Some(a))) => a,
    };

    let certs: Vec<Vec<u8>> = tls_conn
        .get_ref()
        .1
        .peer_certificates()
        .map(|c| c.iter().map(|x| x.as_ref().to_vec()).collect())
        .unwrap_or_default();
    let raw: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    verify_against_anchor(&raw, &anchor, &peer)?;

    match timeout_at(auth_deadline, authorize_peer(db, &peer, scope)).await {
        Err(_) => {
            return Err(FedError::other(
                "federation: authorize peer: context deadline exceeded",
            ))
        }
        Ok(r) => r?,
    }

    let hello = hello().ok_or(FedError::Disabled)?;
    timeout_at(
        hello_deadline,
        wire::write_frame(&mut tls_conn, &hello.frame()),
    )
    .await
    .map_err(|_| FedError::other("federation: listen: send hello: i/o timeout"))?
    .map_err(|e| FedError::other(format!("federation: listen: send hello: {e}")))?;

    Ok(PeerStream::from_tls(&peer, dialer_hello, tls_conn))
}

/// Dial-side handshake. The server leaf is verified against the peer's pinned
/// anchor inside the TLS handshake (never a shared root bundle).
pub async fn dial(
    ctx: &CancellationToken,
    flags: &dyn Flags,
    endpoint: &PeerEndpoint,
    identity: &Identity,
    anchor: Anchor,
    hello: &Hello,
    connect_timeout: Duration,
) -> Result<PeerStream, FedError> {
    if !flags.federation_enabled() {
        return Err(FedError::Disabled);
    }
    if endpoint.domain.is_empty() {
        return Err(FedError::DomainMismatch("empty peer domain".into()));
    }
    let cfg = identity
        .client_config(anchor, &endpoint.domain)
        .map_err(FedError::Other)?;
    let name = rustls_pki_types::ServerName::try_from(endpoint.target.clone())
        .map_err(|e| FedError::other(format!("federation: dial: server name: {e}")))?;
    let deadline = Instant::now() + connect_timeout;
    let connect = async {
        let tcp = TcpStream::connect((endpoint.target.as_str(), endpoint.port)).await?;
        TlsConnector::from(cfg).connect(name, tcp).await
    };
    let mut conn = tokio::select! {
        _ = ctx.cancelled() => return Err(FedError::other("federation: dial: context canceled")),
        r = timeout_at(deadline, connect) => match r {
            Err(_) => return Err(FedError::other("federation: dial: i/o timeout")),
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return Err(map_tls_error(e)),
        },
    };
    if !flags.federation_enabled() {
        return Err(FedError::Disabled);
    }
    // Bound both the hello write and the peer hello read by the same dial
    // deadline so a peer that stalls after TLS cannot hang the dialer (#257).
    let exchange = async {
        wire::write_frame(&mut conn, &hello.frame())
            .await
            .map_err(|e| FedError::other(format!("federation: dial: send hello: {e}")))?;
        read_hello(&mut conn)
            .await
            .map_err(|e| FedError::other(format!("federation: dial: {e}")))
    };
    let peer_hello = tokio::select! {
        _ = ctx.cancelled() => return Err(FedError::other("federation: dial: context canceled")),
        r = timeout_at(deadline, exchange) => match r {
            Err(_) => return Err(FedError::other("federation: dial: read hello: i/o timeout")),
            Ok(r) => r?,
        },
    };
    if !flags.federation_enabled() {
        return Err(FedError::Disabled);
    }
    if peer_hello.from_domain != endpoint.domain {
        return Err(FedError::DomainMismatch(format!(
            "federation: peer domain does not match the asserted/expected identity: expected {}, got {}",
            endpoint.domain, peer_hello.from_domain
        )));
    }
    Ok(PeerStream::from_tls(&endpoint.domain, peer_hello, conn))
}

fn map_tls_error(e: std::io::Error) -> FedError {
    if let Some(rustls::Error::General(m)) =
        e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>())
    {
        if let Some(fe) = FedError::from_wire_tag(m) {
            return fe;
        }
    }
    FedError::Other(e.to_string())
}

fn is_transient_accept_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        e.kind(),
        Interrupted | WouldBlock | TimedOut | ConnectionAborted
    ) || matches!(e.raw_os_error(), Some(4 | 11 | 103 | 24 | 23))
}

/// Accept s2s connections until `ctx` ends, handshaking each through
/// [`accept_stream`] and handing authenticated, authorized streams to
/// `on_stream`. Rejections are closed and logged; none reaches `on_stream`.
/// Excess connections are dropped at accept, never queued.
#[allow(clippy::too_many_arguments)]
pub async fn listen(
    ctx: CancellationToken,
    flags: Arc<dyn Flags>,
    ln: &TcpListener,
    tls: Arc<rustls::ServerConfig>,
    lookup: AnchorLookup,
    hello: Hello,
    db: Arc<dyn FedDb>,
    scope: String,
    bounds: Bounds,
    log: Logger,
    on_stream: Arc<dyn Fn(PeerStream) + Send + Sync>,
) -> Result<(), FedError> {
    if !flags.federation_enabled() {
        return Err(FedError::Disabled);
    }
    let handshake_slots = Arc::new(Semaphore::new(bounds.max_in_flight_handshakes));
    let conn_slots = Arc::new(Semaphore::new(bounds.max_concurrent_streams));
    loop {
        let accepted: std::io::Result<(TcpStream, SocketAddr)> = tokio::select! {
            _ = ctx.cancelled() => return Ok(()),
            r = ln.accept() => r,
        };
        let conn = match accepted {
            Ok((c, _)) => c,
            Err(e) => {
                if ctx.is_cancelled() {
                    return Ok(());
                }
                if is_transient_accept_error(&e) {
                    log.warn(format!(
                        "federation: transient accept error — retrying: {e}"
                    ));
                    tokio::select! {
                        _ = ctx.cancelled() => return Ok(()),
                        _ = tokio::time::sleep(bounds.accept_retry_backoff) => {}
                    }
                    continue;
                }
                return Err(FedError::other(format!("federation: accept: {e}")));
            }
        };
        if !flags.federation_enabled() {
            continue;
        }
        let Ok(hs) = handshake_slots.clone().try_acquire_owned() else {
            drop(conn);
            log.warn("federation: in-flight handshake bound reached — dropping connection");
            continue;
        };
        let Ok(cs) = conn_slots.clone().try_acquire_owned() else {
            drop(hs);
            drop(conn);
            log.warn("federation: concurrent connection bound reached — dropping connection");
            continue;
        };
        let (tls, lookup, hello, db, scope, bounds, log, on_stream) = (
            tls.clone(),
            lookup.clone(),
            hello.clone(),
            db.clone(),
            scope.clone(),
            bounds.clone(),
            log.clone(),
            on_stream.clone(),
        );
        let flags = flags.clone();
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _hs = hs;
            let enabled = || !ctx.is_cancelled() && flags.federation_enabled();
            let handshake = accept_with_hello(
                conn,
                tls,
                &lookup,
                || enabled().then_some(&hello),
                db.as_ref(),
                &scope,
                &bounds,
            );
            let result = tokio::select! {
                biased;
                _ = ctx.cancelled() => return,
                result = handshake => result,
            };
            match result {
                Ok(stream) if enabled() => {
                    stream.attach_slot(cs);
                    on_stream(stream);
                }
                Ok(stream) => stream.close(),
                Err(e) => log.warn(format!("federation: inbound stream rejected: {e}")),
            }
        });
    }
}
