//! Handshake and admission behaviour of the dial and accept sides, without a
//! database: identities come from the committed fixture CAs and the reducer
//! calls are stubbed. The peer scripts also verify the database effects.
use crate::common;
use common::*;
use futures_util::FutureExt;
use setjoin_federation::{
    db::{BoxFut, FedDb},
    error::FedError,
    flags::Flags,
    log::Logger,
    stream::{accept_stream, dial, listen, AnchorLookup, Bounds, PeerEndpoint, PeerStream},
    trust::Anchor,
    wire::{read_frame, write_frame, Frame, Hello, WireError, KIND_EPHEMERAL},
};
use setjoin_pg::{Param, Row};
use std::{
    sync::{atomic::AtomicBool, Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
};
use tokio_util::sync::CancellationToken;

fn bounded_stream() -> (PeerStream, tokio::io::DuplexStream) {
    // Only the length prefix fits before the peer starts reading.
    let (writer, peer) = tokio::io::duplex(4);
    let stream = PeerStream::new(
        "peer.test",
        Hello::new("peer.test"),
        tokio::io::empty(),
        writer,
    );
    (stream, peer)
}

#[tokio::test]
async fn partial_typing_timeout_prevents_followup_frames() {
    let (stream, mut peer) = bounded_stream();
    let typing = Frame::new(KIND_EPHEMERAL, "", Some(br#"{"op":"typing"}"#.to_vec()));
    assert!(!stream
        .try_write_frame(&typing, Duration::from_millis(10))
        .await
        .unwrap());
    assert!(stream.is_closed());
    assert_eq!(
        peer.read_u32().now_or_never().unwrap().unwrap(),
        typing.encode().len() as u32
    );
    assert!(matches!(
        stream.read_frame().now_or_never(),
        Some(Err(WireError::Io(e))) if e.kind() == std::io::ErrorKind::ConnectionAborted
    ));
    assert!(matches!(
        stream.write_frame(&typing).now_or_never(),
        Some(Err(WireError::Io(e))) if e.kind() == std::io::ErrorKind::ConnectionAborted
    ));
}

#[tokio::test]
async fn cancelling_a_read_closes_only_after_frame_bytes_arrive() {
    use tokio::io::AsyncWriteExt;

    let hello = Hello::new("peer.test");
    let mut bytes = Vec::new();
    write_frame(&mut bytes, &hello.frame()).await.unwrap();
    for cut in [0, 2, 4, bytes.len() - 1] {
        let (reader, mut peer) = tokio::io::duplex(bytes.len());
        let stream = PeerStream::new("peer.test", hello.clone(), reader, tokio::io::sink());
        peer.write_all(&bytes[..cut]).await.unwrap();
        assert!(stream.read_frame().now_or_never().is_none());
        if cut == 0 {
            assert!(!stream.is_closed());
            peer.write_all(&bytes).await.unwrap();
            assert_eq!(stream.read_frame().await.unwrap(), hello.frame());
            assert!(!stream.is_closed());
        } else {
            assert!(stream.is_closed());
            assert!(matches!(
                stream.read_frame().now_or_never(),
                Some(Err(WireError::Io(e))) if e.kind() == std::io::ErrorKind::ConnectionAborted
            ));
        }
    }
}

#[tokio::test]
async fn cancelling_a_partial_write_prevents_followup_frames() {
    let (stream, mut peer) = bounded_stream();
    let frame = Hello::new("local.test").frame();
    assert!(stream.write_frame(&frame).now_or_never().is_none());
    assert_eq!(
        peer.read_u32().now_or_never().unwrap().unwrap(),
        frame.encode().len() as u32
    );
    assert!(stream.is_closed());
    assert!(matches!(
        stream.write_frame(&frame).now_or_never(),
        Some(Err(WireError::Io(e))) if e.kind() == std::io::ErrorKind::ConnectionAborted
    ));
}

#[tokio::test]
async fn busy_typing_drop_preserves_stream_and_close_wakes_blocked_writer() {
    let (stream, _peer) = bounded_stream();
    let frame = Hello::new("local.test").frame();
    let mut write = std::pin::pin!(stream.write_frame(&frame));
    assert!(write.as_mut().now_or_never().is_none());
    assert!(!stream
        .try_write_frame(&frame, Duration::ZERO)
        .await
        .unwrap());
    assert!(!stream.is_closed());
    stream.close();
    assert!(matches!(
        write.now_or_never(),
        Some(Err(WireError::Io(e))) if e.kind() == std::io::ErrorKind::ConnectionAborted
    ));
}

#[tokio::test]
async fn typing_io_failure_closes_stream() {
    let (stream, peer) = bounded_stream();
    drop(peer);
    let frame = Frame::new(KIND_EPHEMERAL, "", Some(br#"{"op":"typing"}"#.to_vec()));
    assert!(matches!(
        stream.try_write_frame(&frame, Duration::from_secs(1)).await,
        Err(WireError::Io(_))
    ));
    assert!(stream.is_closed());
}

/// Authorizes every peer unless `refuse` is set (BZ203).
struct StubDb {
    refuse: bool,
}
impl FedDb for StubDb {
    fn query<'a>(
        &'a self,
        _sql: &'a str,
        _p: &'a [Param<'a>],
    ) -> BoxFut<'a, Result<Vec<Row>, String>> {
        Box::pin(async move {
            if self.refuse {
                Err("ERROR: refused (SQLSTATE BZ203)".to_string())
            } else {
                Ok(vec![])
            }
        })
    }
}

fn anchor(name: &str) -> Anchor {
    Anchor::from_pem(&ca_pem(name)).unwrap()
}

fn lookup_of(pairs: Vec<(&'static str, &'static str)>) -> AnchorLookup {
    Arc::new(move |domain: String| {
        let found = pairs
            .iter()
            .find(|(d, _)| *d == domain)
            .map(|(_, ca)| anchor(ca));
        Box::pin(async move { Ok(found) })
    })
}

struct Harness {
    addr: std::net::SocketAddr,
    ctx: CancellationToken,
    streams: Arc<Mutex<Vec<Arc<PeerStream>>>>,
    flags: Arc<AtomicBool>,
}

async fn serve(lookup: AnchorLookup, bounds: Bounds, refuse: bool) -> Harness {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let ctx = CancellationToken::new();
    let streams: Arc<Mutex<Vec<Arc<PeerStream>>>> = Default::default();
    let flags = Arc::new(AtomicBool::new(true));
    let sink = streams.clone();
    let c2 = ctx.clone();
    let f2 = flags.clone();
    tokio::spawn(async move {
        let _ = listen(
            c2,
            f2 as Arc<dyn Flags>,
            &ln,
            identity("zulu").server_config().unwrap(),
            lookup,
            Hello::new("zulu.test"),
            Arc::new(StubDb { refuse }),
            "dm".into(),
            bounds,
            Logger::discard(),
            Arc::new(move |s| sink.lock().unwrap().push(Arc::new(s))),
        )
        .await;
    });
    Harness {
        addr,
        ctx,
        streams,
        flags,
    }
}

fn endpoint(addr: std::net::SocketAddr, domain: &str) -> PeerEndpoint {
    PeerEndpoint {
        domain: domain.into(),
        target: "127.0.0.1".into(),
        port: addr.port(),
    }
}

async fn dial_as(
    h: &Harness,
    who: &str,
    domain: &str,
    anchor_ca: &str,
) -> Result<PeerStream, FedError> {
    dial(
        &CancellationToken::new(),
        h.flags.as_ref(),
        &endpoint(h.addr, domain),
        &identity(who),
        anchor(anchor_ca),
        &Hello::new(&format!("{who}.test")),
        Duration::from_secs(5),
    )
    .await
}

async fn eventually(mut f: impl FnMut() -> bool) -> bool {
    for _ in 0..100 {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

fn small_bounds() -> Bounds {
    Bounds {
        handshake_timeout: Duration::from_millis(400),
        hello_read_timeout: Duration::from_millis(400),
        lookup_authorize_timeout: Duration::from_millis(400),
        ..Bounds::default()
    }
}

#[tokio::test]
async fn handshake_happy_path_both_directions() {
    let h = serve(
        lookup_of(vec![("alpha.test", "alpha")]),
        Bounds::default(),
        false,
    )
    .await;
    let s = dial_as(&h, "alpha", "zulu.test", "zulu").await.unwrap();
    assert_eq!(s.domain, "zulu.test");
    assert_eq!(s.hello.from_domain, "zulu.test");
    assert!(eventually(|| h.streams.lock().unwrap().len() == 1).await);
    let srv = h.streams.lock().unwrap()[0].clone();
    assert_eq!(srv.domain, "alpha.test");
    assert_eq!(srv.hello.from_domain, "alpha.test");
    // The established stream carries frames both ways.
    s.write_frame(&setjoin_federation::wire::Frame::new(
        "ack",
        "",
        Some(b"{\"peerSeq\":1}".to_vec()),
    ))
    .await
    .unwrap();
    assert_eq!(srv.read_frame().await.unwrap().kind, "ack");
    h.ctx.cancel();
}

#[tokio::test]
async fn dial_rejects_wrong_trust_anchor() {
    let h = serve(
        lookup_of(vec![("alpha.test", "alpha")]),
        Bounds::default(),
        false,
    )
    .await;
    let e = dial_as(&h, "alpha", "zulu.test", "bravo")
        .await
        .err()
        .unwrap();
    assert!(matches!(e, FedError::AnchorMismatch(_)), "{e}");
    h.ctx.cancel();
}

#[tokio::test]
async fn dial_rejects_server_san_mismatch() {
    let h = serve(
        lookup_of(vec![("alpha.test", "alpha")]),
        Bounds::default(),
        false,
    )
    .await;
    let e = dial_as(&h, "alpha", "bravo.test", "zulu")
        .await
        .err()
        .unwrap();
    assert!(matches!(e, FedError::DomainMismatch(_)), "{e}");
    h.ctx.cancel();
}

#[tokio::test]
async fn listen_rejects_client_under_wrong_anchor_and_unknown_peer() {
    // alpha's row pins bravo's CA: alpha's genuine cert must not validate.
    let h = serve(
        lookup_of(vec![("alpha.test", "bravo")]),
        Bounds::default(),
        false,
    )
    .await;
    let r = dial_as(&h, "alpha", "zulu.test", "zulu").await;
    assert!(r.is_err());
    // No row at all.
    let r = dial_as(&h, "bravo", "zulu.test", "zulu").await;
    assert!(r.is_err());
    assert!(h.streams.lock().unwrap().is_empty());
    h.ctx.cancel();
}

#[tokio::test]
async fn listen_refuses_locally_unauthorized_peer() {
    let h = serve(
        lookup_of(vec![("alpha.test", "alpha")]),
        Bounds::default(),
        true,
    )
    .await;
    assert!(dial_as(&h, "alpha", "zulu.test", "zulu").await.is_err());
    assert!(h.streams.lock().unwrap().is_empty());
    h.ctx.cancel();
}

async fn dial_alpha(h: &Harness, flags: &dyn Flags, origin: &str) -> Result<PeerStream, FedError> {
    dial(
        &h.ctx,
        flags,
        &endpoint(h.addr, "zulu.test"),
        &identity("alpha"),
        anchor("zulu"),
        &Hello::new(origin),
        Duration::from_secs(5),
    )
    .await
}

#[tokio::test]
async fn empty_peer_domain_cannot_skip_the_san_check() {
    let h = serve(lookup_of(vec![("", "alpha")]), Bounds::default(), false).await;
    assert!(dial_alpha(&h, h.flags.as_ref(), "").await.is_err());
    assert!(matches!(
        dial_as(&h, "alpha", "", "zulu").await,
        Err(FedError::DomainMismatch(_))
    ));
    assert!(h.streams.lock().unwrap().is_empty());
    h.ctx.cancel();
}

#[tokio::test]
async fn listener_rechecks_disable_during_lookup_and_on_next_accept() {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    let disable = Arc::new(std::sync::OnceLock::<Arc<AtomicBool>>::new());
    let flag = disable.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let lookups = calls.clone();
    let lookup: AnchorLookup = Arc::new(move |_| {
        lookups.fetch_add(1, Relaxed);
        flag.get().unwrap().store(false, Relaxed);
        Box::pin(async { Ok(Some(anchor("alpha"))) })
    });
    let h = serve(lookup, Bounds::default(), false).await;
    disable.set(h.flags.clone()).unwrap();
    for _ in 0..2 {
        let result = dial_alpha(&h, &AtomicBool::new(true), "alpha.test").await;
        assert!(matches!(result, Err(FedError::Other(_))));
        assert!(!h.flags.federation_enabled());
        assert!(h.streams.lock().unwrap().is_empty());
    }
    assert_eq!(calls.load(Relaxed), 1);
    h.ctx.cancel();
}

#[tokio::test]
async fn dial_disabled_during_tls_sends_no_hello() {
    let ln = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = ln.local_addr().unwrap();
    let enabled = AtomicBool::new(true);
    let server = async {
        let (tcp, _) = ln.accept().await.unwrap();
        enabled.store(false, std::sync::atomic::Ordering::Relaxed);
        let mut tls = tokio_rustls::TlsAcceptor::from(identity("zulu").server_config().unwrap())
            .accept(tcp)
            .await
            .unwrap();
        let mut byte = [0];
        match tls.read(&mut byte).await {
            Ok(n) => assert_eq!(n, 0, "dialer started a hello after disable"),
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::UnexpectedEof),
        }
    };
    let client = async {
        let result = dial(
            &CancellationToken::new(),
            &enabled,
            &endpoint(addr, "zulu.test"),
            &identity("alpha"),
            anchor("zulu"),
            &Hello::new("alpha.test"),
            Duration::from_secs(5),
        )
        .await;
        assert!(matches!(result, Err(FedError::Disabled)));
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(client, server);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dial_rechecks_disable_during_hello_exchange() {
    let enabled = Arc::new(AtomicBool::new(true));
    let flag = enabled.clone();
    let lookup: AnchorLookup = Arc::new(move |_| {
        flag.store(false, std::sync::atomic::Ordering::Relaxed);
        Box::pin(async { Ok(Some(anchor("alpha"))) })
    });
    let h = serve(lookup, Bounds::default(), false).await;
    let result = dial_alpha(&h, enabled.as_ref(), "alpha.test").await;
    assert!(matches!(result, Err(FedError::Disabled)));
    h.ctx.cancel();
}

#[tokio::test]
async fn disabled_feature_is_a_noop_for_dial_and_listen() {
    let h = serve(lookup_of(vec![]), Bounds::default(), false).await;
    h.flags.store(false, std::sync::atomic::Ordering::Relaxed);
    let e = dial_as(&h, "alpha", "zulu.test", "zulu")
        .await
        .err()
        .unwrap();
    assert_eq!(e, FedError::Disabled);
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r = listen(
        CancellationToken::new(),
        h.flags.clone() as Arc<dyn Flags>,
        &ln,
        identity("zulu").server_config().unwrap(),
        lookup_of(vec![]),
        Hello::new("zulu.test"),
        Arc::new(StubDb { refuse: false }),
        "dm".into(),
        Bounds::default(),
        Logger::discard(),
        Arc::new(|_| {}),
    )
    .await;
    assert_eq!(r.err().unwrap(), FedError::Disabled);
    h.ctx.cancel();
}

/// True when the server closes the connection within `within`.
async fn closed_by_server(c: &mut TcpStream, within: Duration) -> bool {
    let mut b = [0u8; 1];
    matches!(
        tokio::time::timeout(within, c.read(&mut b)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

#[tokio::test]
async fn slowloris_is_dropped_by_the_handshake_deadline_without_starving() {
    let h = serve(
        lookup_of(vec![("alpha.test", "alpha")]),
        small_bounds(),
        false,
    )
    .await;
    let mut stalled = TcpStream::connect(h.addr).await.unwrap();
    assert!(closed_by_server(&mut stalled, Duration::from_secs(3)).await);
    assert!(dial_as(&h, "alpha", "zulu.test", "zulu").await.is_ok());
    h.ctx.cancel();
}

#[tokio::test]
async fn handshake_bound_drops_excess_and_recovers() {
    let mut b = small_bounds();
    b.max_in_flight_handshakes = 2;
    b.handshake_timeout = Duration::from_millis(1500);
    let h = serve(lookup_of(vec![("alpha.test", "alpha")]), b, false).await;
    let mut a = TcpStream::connect(h.addr).await.unwrap();
    let mut c = TcpStream::connect(h.addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut excess = TcpStream::connect(h.addr).await.unwrap();
    assert!(
        closed_by_server(&mut excess, Duration::from_millis(800)).await,
        "excess must be closed at accept"
    );
    assert!(closed_by_server(&mut a, Duration::from_secs(4)).await);
    assert!(closed_by_server(&mut c, Duration::from_secs(4)).await);
    assert!(
        dial_as(&h, "alpha", "zulu.test", "zulu").await.is_ok(),
        "admission recovers"
    );
    h.ctx.cancel();
}

#[tokio::test]
async fn concurrent_stream_bound_tracks_stream_lifetime() {
    let b = Bounds {
        max_concurrent_streams: 1,
        ..Bounds::default()
    };
    let h = serve(lookup_of(vec![("alpha.test", "alpha")]), b, false).await;
    let first = dial_as(&h, "alpha", "zulu.test", "zulu").await.unwrap();
    assert!(eventually(|| h.streams.lock().unwrap().len() == 1).await);
    // The only slot is held by the live stream: the next connection is dropped.
    assert!(dial_as(&h, "alpha", "zulu.test", "zulu").await.is_err());
    // Closing the server-side stream frees the slot.
    h.streams.lock().unwrap()[0].close();
    drop(first);
    let mut ok = false;
    for _ in 0..40 {
        if dial_as(&h, "alpha", "zulu.test", "zulu").await.is_ok() {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "slot must free when the stream closes");
    h.ctx.cancel();
}

#[tokio::test]
async fn listener_shutdown_interrupts_pending_anchor_lookup() {
    let entered = CancellationToken::new();
    let dropped = CancellationToken::new();
    let lookup: AnchorLookup = {
        let entered = entered.clone();
        let dropped = dropped.clone();
        Arc::new(move |_| {
            let guard = dropped.clone().drop_guard();
            entered.cancel();
            Box::pin(async move {
                let _guard = guard;
                std::future::pending().await
            })
        })
    };
    let h = serve(lookup, Bounds::default(), false).await;
    let mut dial = std::pin::pin!(dial_as(&h, "alpha", "zulu.test", "zulu"));
    tokio::select! {
        _ = entered.cancelled() => {}
        _ = &mut dial => panic!("dial ended before the anchor lookup"),
    }
    h.ctx.cancel();
    tokio::time::timeout(Duration::from_secs(2), dropped.cancelled())
        .await
        .unwrap();
    assert!(dial.await.is_err());
    assert!(h.streams.lock().unwrap().is_empty());
}

#[tokio::test]
async fn stalled_lookup_is_dropped_by_the_deadline_and_admission_recovers() {
    let stall = Arc::new(AtomicBool::new(true));
    let s2 = stall.clone();
    let lookup: AnchorLookup = Arc::new(move |domain: String| {
        let stall = s2.clone();
        Box::pin(async move {
            if stall.load(std::sync::atomic::Ordering::Relaxed) {
                std::future::pending::<()>().await;
            }
            Ok((domain == "alpha.test").then(|| anchor("alpha")))
        })
    });
    let mut b = small_bounds();
    b.max_in_flight_handshakes = 1;
    let h = serve(lookup, b, false).await;
    let started = std::time::Instant::now();
    assert!(dial_as(&h, "alpha", "zulu.test", "zulu").await.is_err());
    assert!(started.elapsed() < Duration::from_secs(5));
    stall.store(false, std::sync::atomic::Ordering::Relaxed);
    assert!(dial_as(&h, "alpha", "zulu.test", "zulu").await.is_ok());
    h.ctx.cancel();
}

#[tokio::test]
async fn dial_side_hello_with_wrong_domain_is_a_mismatch() {
    // A raw peer that completes TLS with zulu's identity but answers hello as someone else.
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let cfg = identity("zulu").server_config().unwrap();
    tokio::spawn(async move {
        let (s, _) = ln.accept().await.unwrap();
        let mut t = tokio_rustls::TlsAcceptor::from(cfg)
            .accept(s)
            .await
            .unwrap();
        let _ = read_frame(&mut t).await;
        let _ = write_frame(&mut t, &Hello::new("mallory.test").frame()).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let flags = AtomicBool::new(true);
    let e = dial(
        &CancellationToken::new(),
        &flags,
        &endpoint(addr, "zulu.test"),
        &identity("alpha"),
        anchor("zulu"),
        &Hello::new("alpha.test"),
        Duration::from_secs(5),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(e, FedError::DomainMismatch(_)), "{e}");
    let _ = accept_stream; // the accept half is exercised through listen above
}

#[tokio::test]
async fn dial_bounds_stalled_hello_read_by_connect_timeout() {
    // Peer completes TCP + TLS handshake and reads dialer's hello, then stalls
    // without ever sending its own hello frame (#257). `dial` must time out
    // within `connect_timeout` instead of hanging indefinitely.
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let cfg = identity("zulu").server_config().unwrap();
    let server = tokio::spawn(async move {
        let (s, _) = ln.accept().await.unwrap();
        let mut t = tokio_rustls::TlsAcceptor::from(cfg)
            .accept(s)
            .await
            .unwrap();
        let _ = read_frame(&mut t).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let flags = AtomicBool::new(true);
    let started = std::time::Instant::now();
    let e = dial(
        &CancellationToken::new(),
        &flags,
        &endpoint(addr, "zulu.test"),
        &identity("alpha"),
        anchor("zulu"),
        &Hello::new("alpha.test"),
        Duration::from_millis(300),
    )
    .await
    .err()
    .unwrap();
    let elapsed = started.elapsed();
    server.abort();
    assert!(
        elapsed < Duration::from_secs(3),
        "dial hung past connect_timeout: {elapsed:?}, err={e}"
    );
    assert!(
        e.to_string().contains("timeout"),
        "expected timeout error, got: {e}"
    );
}
