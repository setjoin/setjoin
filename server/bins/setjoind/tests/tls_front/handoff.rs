//! #759: a signal can arrive after accept but before the first request.
use super::{gateway, listener_client, ClientIo, TlsFixture};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{net::SocketAddr, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{advance, pause, resume, timeout};

const PROBE: &[u8] = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n";

struct Listener {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    stopping: oneshot::Receiver<()>,
    server: JoinHandle<()>,
}

impl Listener {
    async fn start(files: Option<&TlsFixture>) -> Self {
        Self::serve(files, gateway()).await
    }

    async fn serve(files: Option<&TlsFixture>, host: setjoind::Gateway) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let (ack, stopping) = oneshot::channel();
        let shutdown = async {
            let _ = stopped.await;
            let _ = ack.send(());
        };
        let server = match files {
            Some(f) => tokio::spawn(host.serve_tls_until(listener, f.frontend(), shutdown)),
            None => tokio::spawn(host.serve_until(listener, shutdown)),
        };
        Self {
            addr,
            stop,
            stopping,
            server,
        }
    }

    async fn drain(self, files: Option<&TlsFixture>) -> JoinHandle<()> {
        // A later connection on the same listener has reached dispatch. The
        // first connection has therefore left the OS queue, even without TLS.
        let mut control = listener_client(self.addr, files, b"http/1.1").await;
        probe(&mut *control, PROBE).await;
        drop(control);
        self.stop.send(()).unwrap();
        self.stopping.await.unwrap();
        self.server
    }
}

async fn probe(client: &mut dyn ClientIo, request: &[u8]) {
    client.write_all(request).await.unwrap();
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\nok\n") {
        let mut buf = [0; 512];
        let n = client.read(&mut buf).await.unwrap();
        assert!(n > 0 && response.len() < 8192, "incomplete health response");
        response.extend_from_slice(&buf[..n]);
    }
    assert!(response.starts_with(b"HTTP/1.1 200 "));
}

async fn finish(server: JoinHandle<()>) {
    timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn first_http1_request_after_stop_is_served_on_tls_and_plaintext() {
    let tls = TlsFixture::new("first-h1");
    for files in [Some(&tls), None] {
        timeout(Duration::from_secs(5), async {
            let listener = Listener::start(files).await;
            let mut client = listener_client(listener.addr, files, b"http/1.1").await;
            let server = listener.drain(files).await;
            probe(&mut *client, PROBE).await;
            // No client-side close or second request is needed to finish.
            finish(server).await;
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn first_http2_stream_after_stop_is_served_on_tls_and_h2c() {
    let tls = TlsFixture::new("first-h2");
    for files in [Some(&tls), None] {
        timeout(Duration::from_secs(5), async {
            let listener = Listener::start(files).await;
            let client = listener_client(listener.addr, files, b"h2").await;
            let server = listener.drain(files).await;
            let (mut sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
                    .await
                    .unwrap();
            let driver = tokio::spawn(connection);
            let response = sender
                .send_request(
                    Request::get("https://localhost/healthz")
                        .body(Empty::<Bytes>::new())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.version(), hyper::Version::HTTP_2);
            assert_eq!(response.status(), 200);
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                "ok\n"
            );
            drop(sender);
            driver.await.unwrap().unwrap();
            finish(server).await;
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn accepted_handshake_and_first_request_share_one_window() {
    use tokio_rustls::rustls::pki_types::ServerName;
    let files = TlsFixture::new("first-handshake");
    for send_request in [true, false] {
        let listener = Listener::start(Some(&files)).await;
        let client = TcpStream::connect(listener.addr).await.unwrap();
        let server = listener.drain(Some(&files)).await;
        // Keep the virtual clock from auto-advancing during real socket I/O.
        // The wall-clock bound also releases the clock on test failure.
        let (done, waiting) = std::sync::mpsc::channel();
        let hold =
            tokio::task::spawn_blocking(move || waiting.recv_timeout(Duration::from_secs(5)));
        pause();
        let limit = tokio::time::Instant::now() + Duration::from_millis(580);
        advance(Duration::from_millis(300)).await;
        let mut client = tokio_rustls::TlsConnector::from(files.client(b"http/1.1"))
            .connect(ServerName::try_from("localhost").unwrap(), client)
            .await
            .unwrap();
        if send_request {
            timeout(Duration::from_secs(2), probe(&mut client, PROBE))
                .await
                .unwrap();
        }
        done.send(()).unwrap();
        hold.await.unwrap().unwrap();
        // A fresh window at handshake completion would still be running.
        tokio::time::timeout_at(limit, server)
            .await
            .unwrap()
            .unwrap();
        assert!(tokio::time::Instant::now() <= limit);
        resume();
    }
}

#[tokio::test]
async fn silent_peers_and_h2_without_a_stream_release_the_listener() {
    let tls = TlsFixture::new("first-silent");
    for (files, alpn) in [
        (Some(&tls), b"".as_slice()), // no ClientHello
        (None, b"http/1.1"),
        (Some(&tls), b"http/1.1"),
        (Some(&tls), b"h2"),
        (None, b"h2"),
    ] {
        let listener = Listener::start(files).await;
        let mut client =
            listener_client(listener.addr, files.filter(|_| !alpn.is_empty()), alpn).await;
        if alpn == b"h2" && files.is_none() {
            client
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .unwrap();
        }
        let server = listener.drain(files).await;
        pause();
        timeout(Duration::from_millis(560), server)
            .await
            .unwrap()
            .unwrap();
        resume();
        drop(client);
    }
}

#[tokio::test]
async fn partial_http1_headers_can_finish_after_the_first_request_window() {
    let tls = TlsFixture::new("first-headers");
    for files in [Some(&tls), None] {
        let listener = Listener::start(files).await;
        let mut client = listener_client(listener.addr, files, b"http/1.1").await;
        client.write_all(&PROBE[..8]).await.unwrap();
        let server = listener.drain(files).await;
        pause();
        advance(Duration::from_millis(600)).await;
        tokio::task::yield_now().await;
        resume();
        timeout(Duration::from_secs(2), probe(&mut *client, &PROBE[8..]))
            .await
            .unwrap();
        finish(server).await;
    }
}

#[tokio::test]
async fn used_keepalive_skips_the_first_request_window() {
    let listener = Listener::start(None).await;
    let mut client = listener_client(listener.addr, None, b"http/1.1").await;
    probe(&mut *client, PROBE).await;
    let server = listener.drain(None).await;
    pause();
    timeout(Duration::from_millis(200), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn ready_stop_leaves_a_queued_peer_for_the_parent() {
    let parent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    parent.set_nonblocking(true).unwrap();
    let child = TcpListener::from_std(parent.try_clone().unwrap()).unwrap();
    let client = TcpStream::connect(parent.local_addr().unwrap())
        .await
        .unwrap();
    gateway().serve_until(child, std::future::ready(())).await;
    let (queued, _) = parent.accept().unwrap();
    assert_eq!(queued.peer_addr().unwrap(), client.local_addr().unwrap());
}

#[tokio::test]
async fn graceful_drain_keeps_the_original_partial_header_deadline() {
    let host = gateway()
        .with_http_limits(setjoind::http_limits::HttpLimits {
            read: Duration::from_secs(2),
            ..Default::default()
        })
        .unwrap();
    let listener = Listener::serve(None, host).await;
    let mut client = listener_client(listener.addr, None, b"http/1.1").await;
    client.write_all(&PROBE[..8]).await.unwrap();
    let server = listener.drain(None).await;
    pause();
    let start = tokio::time::Instant::now();
    timeout(Duration::from_millis(2200), server)
        .await
        .unwrap()
        .unwrap();
    assert!(start.elapsed() > Duration::from_secs(1));
    drop(client);
}

#[tokio::test]
async fn both_listeners_stop_together_before_shutting_down_routes_once() {
    use setjoin_http_adapters::{Body, BoxFuture, Intercept, RequestContext, TrustedProxies};
    use setjoind::{Config, Gateway, RouteTable};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    struct ObservedRoute {
        stopped: Arc<AtomicUsize>,
        handling: Arc<tokio::sync::Notify>,
        respond: Arc<tokio::sync::Notify>,
    }
    impl Intercept for ObservedRoute {
        fn matches(&self, _: &Request<Body>) -> bool {
            true
        }
        fn shutdown(&self) {
            self.stopped.fetch_add(1, Ordering::SeqCst);
        }
        fn handle(&self, _: Request<Body>, _: RequestContext) -> BoxFuture<hyper::Response<Body>> {
            let stopped = self.stopped.clone();
            let handling = self.handling.clone();
            let respond = self.respond.clone();
            Box::pin(async move {
                handling.notify_one();
                respond.notified().await;
                let status = if stopped.load(Ordering::SeqCst) != 0 {
                    503
                } else {
                    200
                };
                hyper::Response::builder()
                    .status(status)
                    .body(super::common::full("ok\n"))
                    .unwrap()
            })
        }
    }

    for http2 in [false, true] {
        let count = Arc::new(AtomicUsize::new(0));
        let handling = Arc::new(tokio::sync::Notify::new());
        let respond = Arc::new(tokio::sync::Notify::new());
        let host = Gateway::new(
            Config {
                upstream_header_timeout: Duration::from_secs(5),
                trusted_proxies: TrustedProxies::default(),
                edge_limit: None,
            },
            RouteTable::default().with_catchall(ObservedRoute {
                stopped: count.clone(),
                handling: handling.clone(),
                respond: respond.clone(),
            }),
        )
        .unwrap();
        let files = TlsFixture::new("first-both");
        let plain = Listener::serve(None, host.clone()).await;
        let secure = Listener::serve(Some(&files), host).await;
        let protocol = if http2 {
            b"h2".as_slice()
        } else {
            b"http/1.1".as_slice()
        };
        let mut first = listener_client(secure.addr, Some(&files), protocol).await;
        let http = plain.drain(None).await;
        assert_eq!(count.load(Ordering::SeqCst), 0);
        let request = tokio::spawn(async move {
            if http2 {
                let (mut sender, connection) = hyper::client::conn::http2::handshake(
                    TokioExecutor::new(),
                    TokioIo::new(first),
                )
                .await
                .unwrap();
                let driver = tokio::spawn(connection);
                let reply = sender
                    .send_request(
                        Request::get("https://localhost/first")
                            .body(Empty::<Bytes>::new())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(reply.status(), 200);
                assert_eq!(
                    reply.into_body().collect().await.unwrap().to_bytes(),
                    "ok\n"
                );
                drop(sender);
                driver.await.unwrap().unwrap();
            } else {
                probe(
                    &mut *first,
                    b"GET /first HTTP/1.1\r\nHost: localhost\r\n\r\n",
                )
                .await;
            }
        });
        timeout(Duration::from_secs(2), handling.notified())
            .await
            .unwrap();
        // Let the connection driver begin graceful shutdown while the service
        // future is still waiting to enter the application route.
        pause();
        advance(Duration::from_millis(50)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "shutdown overtook dispatch"
        );
        resume();
        respond.notify_one();
        finish(request).await;
        finish(http).await;
        finish(secure.server).await;
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn short_read_limit_preempts_the_first_request_window() {
    let host = gateway()
        .with_http_limits(setjoind::http_limits::HttpLimits {
            read: Duration::from_millis(175),
            ..Default::default()
        })
        .unwrap();
    let listener = Listener::serve(None, host).await;
    let mut client = listener_client(listener.addr, None, b"http/1.1").await;
    client.write_all(&PROBE[..8]).await.unwrap();
    let server = listener.drain(None).await;
    pause();
    timeout(Duration::from_millis(300), server)
        .await
        .unwrap()
        .unwrap();
    drop(client);
}
