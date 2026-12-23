//! Independent loopback listeners for the auth mount and public gateway.
use setjoin_auth::AuthServer;
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Gateway, RouteTable};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
pub struct Server {
    pub(crate) stop: Option<oneshot::Sender<()>>,
    pub(crate) task: tokio::task::JoinHandle<()>,
    pub addr: std::net::SocketAddr,
}
impl Server {
    pub async fn close(mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        let _ = (&mut self.task).await;
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
pub async fn auth_server(server: Arc<AuthServer>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(setjoin_auth::serve_until(server, listener, None, async {
        let _ = rx.await;
    }));
    Server {
        stop: Some(tx),
        task,
        addr,
    }
}
/// Select one registration set at a time. On a combined listener, exact
/// auth paths shadow the gateway aliases in the compiled route table.
pub async fn gateway(auth: std::net::SocketAddr, outer: bool) -> Server {
    serve_gateway(auth, outer, outer, RouteTable::default()).await
}
pub async fn routed_gateway(auth: std::net::SocketAddr, public: bool, table: RouteTable) -> Server {
    serve_gateway(auth, public, false, table).await
}

async fn serve_gateway(
    auth: std::net::SocketAddr,
    public: bool,
    outer: bool,
    table: RouteTable,
) -> Server {
    let gw = configured_gateway(public, outer, table);
    let gw = gw
        .with_rust_auth_upstream(format!("http://{auth}").parse().unwrap())
        .unwrap();
    run_gateway(gw).await
}

pub async fn authority_gateway(
    authority: Arc<dyn setjoin_authz::auth_authority::AuthAuthority>,
) -> Server {
    let gw = configured_gateway(true, false, RouteTable::default()).with_auth_authority(authority);
    run_gateway(gw).await
}

fn configured_gateway(public: bool, outer: bool, table: RouteTable) -> Gateway {
    let gw = Gateway::new(
        setjoind::Config {
            upstream_header_timeout: std::time::Duration::from_secs(30),
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            edge_limit: Some(
                setjoin_http_adapters::jmap::limit::EdgeLimit::for_front_door(
                    setjoin_http_adapters::jmap::limit::Limiter::new(60000, 60),
                ),
            ),
        },
        table,
    )
    .unwrap();
    if outer {
        gw.with_edge_routes(|route| route.scope.gateway())
    } else if public {
        gw
    } else {
        gw.with_auth_routes()
    }
}

async fn run_gateway(gw: Gateway) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(gw.serve_until(listener, async {
        let _ = rx.await;
    }));
    Server {
        stop: Some(tx),
        task,
        addr,
    }
}
