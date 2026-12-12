//! #417: HTTP discovery against controlled DNS and a certificate-verified peer.
use crate::common;
use common::BoxError;
use hickory_resolver::proto::{
    op::Message,
    rr::{
        rdata::{A, MX, SRV},
        Name, RData, Record, RecordType,
    },
};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};
use tokio::{
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
};
use tokio_rustls::{
    rustls::{self, pki_types::PrivatePkcs8KeyDer},
    TlsAcceptor,
};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const DNS: &str = "127.0.0.82:0";
const PEER: &str = "127.0.0.83:0";

struct Zone {
    address: SocketAddr,
    task: JoinHandle<()>,
    seen: Arc<Mutex<Vec<String>>>,
}
impl Drop for Zone {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Zone {
    async fn start(case: &str) -> Result<Self, BoxError> {
        let socket = UdpSocket::bind(DNS).await?;
        let address = socket.local_addr()?;
        let seen = Arc::new(Mutex::new(vec![]));
        let log = seen.clone();
        let case = case.to_owned();
        let task = tokio::spawn(async move {
            let mut buffer = [0; 65535];
            while let Ok((len, addr)) = socket.recv_from(&mut buffer).await {
                let Ok(request) = Message::from_vec(&buffer[..len]) else {
                    continue;
                };
                let mut response = Message::response(request.metadata.id, request.metadata.op_code);
                response.metadata.authoritative = true;
                response.metadata.recursion_available = true;
                response.metadata.recursion_desired = request.metadata.recursion_desired;
                response.edns = request.edns.clone();
                for query in &request.queries {
                    let name = query.name().to_utf8().to_ascii_lowercase();
                    let ty = query.query_type();
                    if matches!(ty, RecordType::SRV | RecordType::MX) {
                        log.lock().unwrap().push(format!("{ty}:{name}"));
                    }
                    let data = match (name.as_str(), ty) {
                        (name, RecordType::SRV)
                            if name == format!("_jmap._tcp.{case}.static2.test.")
                                && case != "mx" =>
                        {
                            Some(RData::SRV(SRV::new(
                                0,
                                0,
                                443,
                                Name::from_ascii(if case == "numeric" {
                                    "0x7f000053."
                                } else {
                                    "peer.static2.test."
                                })
                                .unwrap(),
                            )))
                        }
                        ("mx.static2.test.", RecordType::MX) => Some(RData::MX(MX::new(
                            10,
                            Name::from_ascii("peer.static2.test.").unwrap(),
                        ))),
                        ("peer.static2.test.", RecordType::A) => {
                            Some(RData::A(A(if case == "private" {
                                Ipv4Addr::new(127, 0, 0, 83)
                            } else {
                                Ipv4Addr::new(93, 184, 216, 34)
                            })))
                        }
                        _ => None,
                    };
                    response.queries.push(query.clone());
                    if let Some(data) = data {
                        response
                            .answers
                            .push(Record::from_rdata(query.name().clone(), 0, data));
                    }
                }
                if let Ok(bytes) = response.to_vec() {
                    let _ = socket.send_to(&bytes, addr).await;
                }
            }
        });
        Ok(Self {
            address,
            task,
            seen,
        })
    }
}
struct Peer {
    address: SocketAddr,
    task: JoinHandle<()>,
    seen: Arc<Mutex<Vec<Value>>>,
    ca: Vec<u8>,
    accepts: Arc<std::sync::atomic::AtomicUsize>,
}
impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Peer {
    async fn start(case: &str) -> Result<Self, BoxError> {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["peer.static2.test".into()])?;
        let ca = cert.pem().into_bytes();
        let config =
            rustls::ServerConfig::builder_with_provider(setjoin_tls::standard_server_provider())
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
                )?;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind(PEER).await?;
        let address = listener.local_addr()?;
        let seen = Arc::new(Mutex::new(vec![]));
        let log = seen.clone();
        let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted = accepts.clone();
        let case = case.to_owned();
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let (acceptor, seen, case) = (acceptor.clone(), log.clone(), case.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(socket).await else {
                        return;
                    };
                    let service = hyper::service::service_fn(
                        move |r: Request<hyper::body::Incoming>| {
                            let (seen, case) = (seen.clone(), case.clone());
                            async move {
                                seen.lock().unwrap().push(json!({"method":r.method().as_str(),"path":r.uri().path(),"host":r.headers().get("host").and_then(|h|h.to_str().ok()).unwrap_or("")}));
                                let body = match case.as_str() {
                                "no-jmap" => r#"{"features":["mail"]}"#.to_owned(),
                                "oversize" => format!(r#"{{"padding":"{}","features":["jmap"]}}"#, "a".repeat(65536)),
                                _ => r#"{"login_field":"email","login_domain_hint":"corp<&>.test","features":["jmap","calendar"]}"#.to_owned(),
                            };
                                let body = if case == "compressed" {
                                    use std::io::Write;
                                    let mut encoder = flate2::write::GzEncoder::new(
                                        Vec::new(),
                                        flate2::Compression::default(),
                                    );
                                    encoder.write_all(body.as_bytes()).unwrap();
                                    encoder.finish().unwrap()
                                } else {
                                    body.into_bytes()
                                };
                                let mut response = Response::builder();
                                if case == "compressed" {
                                    response = response.header("content-encoding", "gzip");
                                }
                                Ok::<_, std::convert::Infallible>(
                                    response
                                        .status(if case == "redirect" { 302 } else { 200 })
                                        .header("location", "/redirected")
                                        .header("content-type", "application/json")
                                        .body(common::full(body))
                                        .unwrap(),
                                )
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        Ok(Self {
            address,
            task,
            seen,
            ca,
            accepts,
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_srv_through_local_dns_and_tls() -> Result<(), BoxError> {
    run("srv").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_mx_through_local_dns_and_tls() -> Result<(), BoxError> {
    run("mx").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_private_through_local_dns_and_tls() -> Result<(), BoxError> {
    run("private").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_numeric_through_local_dns_and_tls() -> Result<(), BoxError> {
    run("numeric").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_no_jmap_through_local_dns_and_tls() -> Result<(), BoxError> {
    run("no-jmap").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_oversize_through_local_dns_and_tls() -> Result<(), BoxError> {
    run("oversize").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_redirect_through_local_dns_and_tls() -> Result<(), BoxError> {
    run("redirect").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_cache_through_local_dns_and_tls() -> Result<(), BoxError> {
    run("cache").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_compressed_through_local_dns_and_tls() -> Result<(), BoxError> {
    run("compressed").await
}

async fn run(name: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("static2-discovery").ok_or("missing disposable test database")?;
    let owner = db.connect().await?;
    let actor = fixture::account(&owner, "static2-discover").await?;
    let result = async {
        let before = fixture::snapshot(&owner, actor.mailbox).await?;
        let floor: i64 = owner.query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[]).await?.get(0);
        let mut alerts = db.listen("admin:alert").await?;
        observe(&db, name).await?;
        let audits: i64 = owner.query_one("SELECT count(*) FROM admin_audit_log WHERE id>$1 AND (user_id IS NULL OR user_id=$2)", &[&floor, &actor.user]).await?.get(0);
        if audits != 0 || !alerts.drain(&owner).await?.is_empty() || fixture::snapshot(&owner, actor.mailbox).await? != before {
            return Err("discovery changed the account, audit or alerts".into());
        }
        Ok::<_, BoxError>(())
    }
    .await;
    fixture::remove(&owner, &actor).await?;
    result
}

async fn observe(db: &Db, name: &str) -> Result<(), BoxError> {
    let zone = Zone::start(name).await?;
    let peer = Peer::start(name).await?;
    let table = {
        let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 2)?;
        use hickory_resolver::{
            config::{LookupIpStrategy, NameServerConfig, ResolverConfig},
            net::runtime::TokioRuntimeProvider,
        };
        let mut server = NameServerConfig::udp(zone.address.ip());
        for connection in &mut server.connections {
            connection.port = zone.address.port();
        }
        let mut resolver = hickory_resolver::Resolver::builder_with_config(
            ResolverConfig::from_name_servers(vec![server]),
            TokioRuntimeProvider::default(),
        );
        resolver.options_mut().cache_size = 0;
        resolver.options_mut().ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        let discovery = setjoin_http_adapters::discovery::Discovery::for_tests(
            resolver.build()?,
            "peer.static2.test",
            peer.address,
            &peer.ca,
        )?;
        RouteTable::default().with(setjoin_http_adapters::surface::SurfaceRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &None::<setjoin_pg::WorkerPool>),
            discovery: Some(Arc::new(discovery)),
            exec,
            worker: None,
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
            config: Arc::new(setjoin_http_adapters::surface::SurfaceConfig::from_env()),
            health: Arc::new(setjoin_static::health::HealthGate::new(false)),
            fallback: None,
        })
    };
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        table,
    )?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(gateway.serve(listener));
    let outcome = async {
        let found = match name {
            "srv" | "cache" | "compressed" => Some("srv"),
            "mx" => Some("mx"),
            "private" | "numeric" | "oversize" | "no-jmap" | "redirect" => None,
            _ => return Err("unrecognized discovery case".into()),
        };
        let domain = format!("{name}.static2.test");
        let expected = match found {
            Some(via) => json!({"url":"https://peer.static2.test:443","login_field":"email","login_domain_hint":"corp<&>.test","discovered_via":via}),
            None => check::problem(404, "", &format!("no server found for domain {domain}")),
        };
        for index in 0..if name == "cache" { 2 } else { 1 } {
            let id = format!("static2-{name}-{index}");
            let response = common::send(address, Request::get(format!("/api/discover?domain={domain}")).header("host", "mail.test").header("x-request-id", &id).body(common::full(""))?).await;
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let bytes = common::body_bytes_unchecked(response).await;
            let (expected_status, media) = if found.is_some() { (200, "application/json") } else { (404, "application/problem+json") };
            check::reply(status, &headers, &bytes, expected_status, Some(media))?;
            check::api_headers(&headers, &id, &[])?;
            if found.is_none() {
                common::problem_bytes::check(status, &bytes)?;
            }
            check::same("discovery response", &expected, &setjoin_http_wire::input::parse_json(&bytes)?)?;
        }
        let mut dns = zone.seen.lock().unwrap().clone();
        dns.sort();
        let mut queries = vec![format!("SRV:_jmap._tcp.{domain}.")];
        if found != Some("srv") {
            queries.insert(0, format!("MX:{domain}."));
        }
        if dns != queries {
            return Err(format!("unexpected DNS queries for {name}: {dns:?}").into());
        }
        let requests = if matches!(name, "private" | "numeric") {
            json!([])
        } else {
            json!([{"method":"GET","path":"/.well-known/setjoin","host":"peer.static2.test:443"}])
        };
        if peer.accepts.load(std::sync::atomic::Ordering::SeqCst) != requests.as_array().unwrap().len() {
            return Err("wrong number of peer connections".into());
        }
        check::same("peer calls", &requests, &Value::Array(peer.seen.lock().unwrap().clone()))?;
        let response = common::send(address, Request::get("/_gateway/metrics").body(common::full(""))?).await;
        let metrics = String::from_utf8(common::body_bytes(response).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&metrics) {
            return Err("gateway metrics missing".into());
        }
        Ok::<_, BoxError>(())
    }
    .await;
    task.abort();
    let _ = task.await;
    outcome
}
