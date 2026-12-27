//! Real TCP gateway checks. All credentials and listeners are local to each test.
#![forbid(unsafe_code)]

use hyper::header::{ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, WWW_AUTHENTICATE};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use reqwest::{Client, RequestBuilder};
use serde_json::{json, Value};
use setjoin_authz::auth_authority::AuthFuture;
use setjoin_authz::principals::{MailboxPrincipal, TxFactory};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId, SpaceId};
use setjoin_http_adapters::drive_git_handler::{RepositoryAccess, LFS_MEDIA_TYPE};
use setjoin_http_adapters::eas_handler::MailboxCommand;
use setjoin_http_adapters::exchange_protocol_router::{
    EasSession, Endpoint, GitRepository, ProtocolHost, ProtocolSurfaceFlags,
};
use setjoin_http_adapters::jmap::limit::{EdgeLimit, Limiter};
use setjoin_http_adapters::mapi_http_handler::ValidatedRequest;
use setjoin_http_adapters::oab_handler::OabHandler;
use setjoin_http_adapters::{Body, BoxFuture, Intercept, RequestContext};
use setjoin_http_wire::autodiscover::{build_get_user_settings_request, Endpoints, Settings};
use setjoin_http_wire::eas_sync::DeviceState;
use setjoin_http_wire::{ews_soap, mapi_http, response, wbxml};
use setjoin_mailboxes::oab_v4::{AddressList, Download};
use setjoind::{
    parse_exchange_protocols, Config, ExchangeDenial, ExchangeHostProvider, ExchangeSession,
    Gateway, RouteTable,
};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::net::TcpListener;

const POX: &str = "/Autodiscover/Autodiscover.xml";
const SOAP: &str = "/Autodiscover/Autodiscover.svc";
const EWS: &str = "/EWS/Exchange.asmx";
const EAS: &str = "/Microsoft-Server-ActiveSync?Cmd=Provision&User=a%40example.org";
const MAPI: &str = "/mapi/emsmdb/?MailboxId=a%40example.org";
const OAB: &str = "/OAB/oab.xml";
const REFS: &str = "/git/team/App.git/info/refs?service=git-upload-pack";
const LFS: &str = "/git/team/App.git/info/lfs/objects/batch";
const PATHS: [&str; 8] = [POX, SOAP, EWS, EAS, MAPI, OAB, REFS, LFS];

#[test]
fn configuration_is_explicit_and_unambiguous() {
    let all = ProtocolSurfaceFlags::ALL;
    assert_eq!(
        parse_exchange_protocols(None).unwrap(),
        ProtocolSurfaceFlags::default()
    );
    assert_eq!(parse_exchange_protocols(Some(" all ")).unwrap(), all);
    assert_eq!(
        parse_exchange_protocols(Some("autodiscover, ews,eas, mapi_http,oab,drive_git")).unwrap(),
        all
    );
    assert_eq!(
        parse_exchange_protocols(Some(" ews , drive_git ")).unwrap(),
        ProtocolSurfaceFlags {
            ews: true,
            drive_git: true,
            ..Default::default()
        }
    );
    for invalid in [
        "",
        " ",
        ",",
        "ews,",
        ",ews",
        "ews, ,oab",
        "ews,ews",
        "all,all",
        "all,oab",
        "smtp",
        "ews,unknown",
    ] {
        assert!(
            parse_exchange_protocols(Some(invalid)).is_err(),
            "{invalid:?}"
        );
    }
}

struct Spa;
impl Intercept for Spa {
    fn matches(&self, _: &Request<Body>) -> bool {
        true
    }
    fn handle(&self, _: Request<Body>, _: RequestContext) -> BoxFuture<Response<Body>> {
        Box::pin(async { response::plain_response("spa".into(), StatusCode::OK, "http", "spa") })
    }
}

fn gateway(budget: u64) -> Gateway {
    Gateway::new(
        Config {
            trusted_proxies: Default::default(),
            upstream_header_timeout: Duration::from_secs(5),
            edge_limit: Some(EdgeLimit::new(Limiter::new(budget, u64::MAX))),
        },
        RouteTable::default().with_catchall(Spa),
    )
    .unwrap()
}

struct Server {
    addr: SocketAddr,
    client: Client,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    async fn start(gateway: Gateway) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, done) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(gateway.serve_until(listener, async {
            let _ = done.await;
        }));
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        Self {
            addr,
            client,
            stop,
            task,
        }
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.client
            .request(method, format!("http://{}{path}", self.addr))
            .header("origin", "https://other.example.org")
    }

    async fn shutdown(self) {
        drop(self.client);
        self.stop.send(()).unwrap();
        self.task.await.unwrap();
    }
}

fn token() -> String {
    let mut bytes = [0; 16];
    getrandom::getrandom(&mut bytes).unwrap();
    format!("{:032x}", u128::from_le_bytes(bytes))
}

#[tokio::test]
async fn off_hides_methods_even_with_spa_and_cross_site_origin() {
    let server = Server::start(gateway(100)).await;
    for path in PATHS {
        for method in [Method::GET, Method::POST, Method::DELETE, Method::OPTIONS] {
            let expected = if matches!(method, Method::POST | Method::DELETE) {
                403
            } else {
                404
            };
            let reply = server.request(method, path).send().await.unwrap();
            assert_eq!(reply.status(), expected, "{path}");
            assert!(!reply.headers().contains_key(ALLOW));
            assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
        }
    }
    assert_eq!(
        server
            .request(Method::GET, "/other")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "spa"
    );
    server.shutdown().await;
}

fn challenge(path: &str) -> &'static str {
    match path {
        REFS | LFS => "Basic realm=\"setjoin-drive-git\"",
        EAS => "Basic realm=\"mailserver\"",
        _ => "Negotiate, Bearer realm=\"mailserver\"",
    }
}

#[tokio::test]
async fn no_credentials_invalid_credentials_and_cookies_always_challenge() {
    let server =
        Server::start(gateway(100).with_exchange_protocols(ProtocolSurfaceFlags::ALL)).await;
    for path in PATHS {
        let request = || {
            server.request(
                if matches!(path, REFS | OAB) {
                    Method::GET
                } else {
                    Method::POST
                },
                path,
            )
        };
        for req in [
            request(),
            request().header(COOKIE, format!("access_token={}", token())),
            request().bearer_auth(token()),
            request().basic_auth("a@example.org", Some(token())),
            request().header(AUTHORIZATION, format!("Negotiate {}", token())),
            server.request(Method::DELETE, path),
        ] {
            let reply = req.send().await.unwrap();
            assert_eq!(reply.status(), 401, "{path}");
            assert_eq!(reply.headers()[WWW_AUTHENTICATE], challenge(path));
            assert!(!reply.headers().contains_key(ALLOW));
            assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
            if path == MAPI {
                assert_eq!(reply.headers()["x-responsecode"], "1");
            }
        }
    }
    server.shutdown().await;
}

#[tokio::test]
async fn url_checks_and_edge_budget_survive_only_the_protocol_csrf_exception() {
    let server = Server::start(
        gateway(1).with_exchange_protocols(parse_exchange_protocols(Some("ews")).unwrap()),
    )
    .await;
    for path in ["/EWS/Exchange.asmx?bad=%zz", "/EWS/%zz"] {
        assert_eq!(
            server
                .request(Method::POST, path)
                .send()
                .await
                .unwrap()
                .status(),
            400
        );
    }
    assert_eq!(
        server
            .request(Method::POST, "/EWS/other")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    // Disabled protocol paths match unknown paths: cross-site POST hits CSRF (403)
    // and disabled GET returns 404 with security headers while consuming edge_limit.
    assert_eq!(
        server
            .request(Method::POST, EAS)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    for status in [401, 429] {
        assert_eq!(
            server
                .request(Method::POST, EWS)
                .send()
                .await
                .unwrap()
                .status(),
            status
        );
    }
    // Once over budget, disabled paths also return 429 (no path oracle).
    assert_eq!(
        server
            .request(Method::GET, EAS)
            .send()
            .await
            .unwrap()
            .status(),
        429
    );
    server.shutdown().await;
}

// Script the two read-only transactions used by TxFactory. The only row is a
// live owner mailbox. The membership queries return no groups. This keeps the
// principal sealed without requiring a database or adding a test mint API.
async fn mailbox_principal() -> MailboxPrincipal {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let pool = setjoin_pg::AppPool::from_dsn(
        &format!(
            "host={} port={} user=fixture sslmode=disable",
            addr.ip(),
            addr.port()
        ),
        1,
    )
    .unwrap();
    let peer = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut startup = vec![0; stream.read_u32().await.unwrap() as usize - 4];
        stream.read_exact(&mut startup).await.unwrap();
        fn frame(out: &mut Vec<u8>, tag: u8, payload: &[u8]) {
            out.push(tag);
            out.extend_from_slice(&(payload.len() as u32 + 4).to_be_bytes());
            out.extend_from_slice(payload);
        }
        let mut out = Vec::new();
        frame(&mut out, b'R', &[0; 4]);
        frame(&mut out, b'Z', b"I");
        stream.write_all(&out).await.unwrap();
        let mut commits = 0;
        let mut mailbox = false;
        while commits < 2 {
            let tag = stream.read_u8().await.unwrap();
            let len = stream.read_u32().await.unwrap() as usize;
            let mut payload = vec![0; len - 4];
            stream.read_exact(&mut payload).await.unwrap();
            out.clear();
            match tag {
                b'Q' => {
                    let commit = payload == b"COMMIT\0";
                    if commit {
                        commits += 1;
                    }
                    frame(
                        &mut out,
                        b'C',
                        if commit { b"COMMIT\0" } else { b"BEGIN\0" },
                    );
                    frame(&mut out, b'Z', if commit { b"I" } else { b"T" });
                }
                b'P' => {
                    mailbox = String::from_utf8_lossy(&payload)
                        .contains("mailbox_lifecycle_access_allowed");
                    continue;
                }
                b'B' | b'D' | b'E' => continue,
                b'S' => {
                    frame(&mut out, b'1', b"");
                    frame(&mut out, b'2', b"");
                    if mailbox {
                        let mut columns = vec![0, 2];
                        for (name, oid, len) in [("user_id", 20u32, 8u16), ("enabled", 16, 1)] {
                            columns.extend_from_slice(name.as_bytes());
                            columns.extend_from_slice(&[0; 7]);
                            columns.extend_from_slice(&oid.to_be_bytes());
                            columns.extend_from_slice(&len.to_be_bytes());
                            columns.extend_from_slice(&[255, 255, 255, 255, 0, 1]);
                        }
                        frame(&mut out, b'T', &columns);
                        frame(
                            &mut out,
                            b'D',
                            &[0, 2, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 1],
                        );
                    } else {
                        frame(&mut out, b'n', b"");
                    }
                    frame(
                        &mut out,
                        b'C',
                        if mailbox {
                            b"SELECT 1\0"
                        } else {
                            b"SELECT 0\0"
                        },
                    );
                    frame(&mut out, b'Z', b"T");
                }
                _ => panic!("unexpected PostgreSQL message {tag}"),
            }
            stream.write_all(&out).await.unwrap();
        }
    };
    let factory = TxFactory::new(pool);
    let mint = factory.mint_capability_mailbox(
        ActorId::new(1).unwrap(),
        MailboxId::new(2).unwrap(),
        "a@example.org",
        "localhost",
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        let (principal, ()) = tokio::join!(mint, peer);
        principal.unwrap()
    })
    .await
    .unwrap()
}

struct Provider {
    token: String,
    principal: MailboxPrincipal,
    generation: AtomicU64,
}

impl ExchangeHostProvider for Provider {
    fn authenticate<'a>(
        &'a self,
        endpoint: Endpoint<'a>,
        headers: &'a HeaderMap,
        _: &'a RequestContext,
    ) -> AuthFuture<'a, Result<ExchangeSession, ExchangeDenial>> {
        Box::pin(async move {
            assert!(!headers.contains_key(COOKIE));
            let generation = self.generation.load(Ordering::SeqCst);
            if generation == 0 || headers[AUTHORIZATION] != format!("Bearer {}", self.token) {
                return Err(ExchangeDenial::Unauthorized);
            }
            let scope = match endpoint {
                Endpoint::InfoRefs(_) | Endpoint::LfsBatch(_) => {
                    ResourceScope::Drive(SpaceId::new(3).unwrap())
                }
                _ => ResourceScope::Mailbox(self.principal.mailbox()),
            };
            let authenticated = AuthorityKey {
                actor: self.principal.actor(),
                scope,
                generation: self.principal.generation(),
            };
            Ok(ExchangeSession {
                authenticated,
                current: AuthorityKey {
                    generation: Generation(generation),
                    ..authenticated
                },
                host: Box::new(Host {
                    principal: self.principal.clone(),
                    key: authenticated,
                    device: DeviceState::default(),
                    book: OabHandler::new(true, book()),
                }),
            })
        })
    }
}

fn book() -> &'static AddressList<'static> {
    static BYTES: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
        [3_u32, 1, 32, 16, 0, 16, 16, 0, 32, 7, 1, 4]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect()
    });
    static LIST: std::sync::LazyLock<AddressList<'static>> =
        std::sync::LazyLock::new(|| AddressList {
            abp_id: 7,
            id: "team",
            dn: "/o=Team",
            name: "Team",
            full: Download {
                abp_id: 7,
                seq: 3,
                filename: "Full.lzx",
                bytes: &BYTES,
            },
            diffs: &[],
        });
    &LIST
}

struct Host {
    principal: MailboxPrincipal,
    key: AuthorityKey,
    device: DeviceState,
    book: OabHandler<'static>,
}

impl ProtocolHost for Host {
    fn mailbox(&self) -> Option<&MailboxPrincipal> {
        Some(&self.principal)
    }

    fn autodiscover(&self) -> Option<Settings<'_>> {
        let endpoints = Endpoints {
            server: "mail.example.org",
            ews_url: "https://mail.example.org/EWS/Exchange.asmx",
            oab_url: "https://mail.example.org/OAB/",
            mapi_mail_store_url: "https://mail.example.org/mapi/emsmdb/",
            mapi_address_book_url: "https://mail.example.org/mapi/nspi/",
        };
        Some(Settings {
            email: "a@example.org",
            display_name: "A",
            internal: endpoints,
            external: endpoints,
        })
    }

    fn ews<'a>(
        &'a self,
        principal: &'a MailboxPrincipal,
        operation: ews_soap::Operation,
        _: Vec<u8>,
    ) -> AuthFuture<'a, Option<Response<Body>>> {
        assert_eq!(principal, &self.principal);
        assert_eq!(operation, ews_soap::Operation::FindFolder);
        Box::pin(async move {
            let xml = ews_soap::response_envelope(operation, "NoError", None).unwrap();
            let mut reply = response::plain_response(xml, StatusCode::OK, "http", "ews");
            reply.headers_mut().insert(
                CONTENT_TYPE,
                hyper::header::HeaderValue::from_static("text/xml"),
            );
            Some(reply)
        })
    }

    fn mapi<'a>(
        &'a self,
        principal: &'a MailboxPrincipal,
        request: ValidatedRequest<'a>,
    ) -> AuthFuture<'a, Result<Vec<u8>, mapi_http::Error>> {
        assert_eq!(principal, &self.principal);
        assert_eq!(request.frame.body, mapi_http::Request::Disconnect);
        Box::pin(async {
            mapi_http::encode_response(&mapi_http::Frame {
                body: mapi_http::Response::Disconnect { error_code: 0 },
                auxiliary: vec![],
            })
        })
    }

    fn eas(&mut self) -> Option<EasSession<'_>> {
        Some(EasSession {
            device: &mut self.device,
            collections: &[],
            execute: Box::new(|cmd| matches!(cmd, MailboxCommand::Policy).then(Vec::new)),
        })
    }

    fn oab(&self) -> Option<(&OabHandler<'_>, i64)> {
        Some((&self.book, 7))
    }

    fn repository(&self, mount: &str) -> Option<GitRepository<'_>> {
        assert_eq!(mount, "/git/team/App.git");
        Some(GitRepository {
            authenticated: Some(self.key),
            access: RepositoryAccess {
                current: self.key,
                can_write: false,
            },
            refs: &[],
            resolve: Box::new(|batch| {
                Ok(batch
                    .objects
                    .iter()
                    .map(|obj| json!({"oid":obj.0.oid,"size":obj.0.size}))
                    .collect())
            }),
        })
    }
}

async fn success(req: RequestBuilder, media: &str) -> bytes::Bytes {
    let reply = req.send().await.unwrap();
    assert_eq!(reply.status(), 200, "{}", reply.url());
    assert!(reply.headers()[CACHE_CONTROL]
        .to_str()
        .unwrap()
        .contains("no-store"));
    assert!(reply.headers()[CONTENT_TYPE]
        .to_str()
        .unwrap()
        .starts_with(media));
    if media == mapi_http::CONTENT_TYPE {
        assert_eq!(reply.headers()["x-responsecode"], "0");
    }
    reply.bytes().await.unwrap()
}

#[tokio::test]
async fn authenticated_tcp_round_trips_and_live_revocation() {
    let principal = mailbox_principal().await;
    let generation = principal.generation().0;
    let provider = Arc::new(Provider {
        token: token(),
        principal,
        generation: AtomicU64::new(generation),
    });
    let server = Server::start(
        gateway(100)
            .with_exchange_protocols(ProtocolSurfaceFlags::ALL)
            .with_exchange_host_provider(provider.clone()),
    )
    .await;
    let cookie = format!("access_token={}", provider.token);
    let request = |path| {
        server
            .request(
                if matches!(path, OAB | REFS) {
                    Method::GET
                } else {
                    Method::POST
                },
                path,
            )
            .header(COOKIE, &cookie)
            .bearer_auth(&provider.token)
    };
    for path in PATHS {
        let reply = server
            .request(Method::POST, path)
            .header(COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 401);
        assert_eq!(reply.headers()[WWW_AUTHENTICATE], challenge(path));
    }
    for invalid in [
        request(EWS).bearer_auth(token()),
        server
            .request(Method::POST, EWS)
            .bearer_auth(token())
            .header(COOKIE, &cookie),
    ] {
        assert_eq!(invalid.send().await.unwrap().status(), 401);
    }
    let pox = r#"<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">
        <Request><EMailAddress>a@example.org</EMailAddress>
        <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>
        </Request></Autodiscover>"#;
    let soap = build_get_user_settings_request(
        "a@example.org",
        "https://mail.example.org/Autodiscover/Autodiscover.svc",
    )
    .unwrap();
    let ews = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"><s:Body><m:FindFolder/></s:Body></s:Envelope>"#;
    for (path, xml, expected) in [
        (POX, pox, "<DisplayName>A</DisplayName>"),
        (SOAP, soap.as_str(), "<GetUserSettingsResponseMessage>"),
        (EWS, ews, "<m:ResponseCode>NoError</m:ResponseCode>"),
    ] {
        let body = success(
            request(path)
                .header(CONTENT_TYPE, "text/xml")
                .body(xml.to_owned()),
            "text/xml",
        )
        .await;
        assert!(std::str::from_utf8(&body).unwrap().contains(expected));
    }
    let provision = b"\x03\x01\x6a\x00\x00\x0e\x45\x46\x47\x48\x03MS-EAS-Provisioning-WBXML\x00\x01\x01\x01\x01";
    let media = "application/vnd.ms-sync.wbxml";
    let body = success(
        request(EAS)
            .header(CONTENT_TYPE, media)
            .header("ms-asprotocolversion", "16.1")
            .body(provision.as_slice()),
        media,
    )
    .await;
    let root = wbxml::decode(&body).unwrap().root;
    assert_eq!((root.page, root.tag), (14, 5));
    let body = success(
        request(MAPI)
            .header(CONTENT_TYPE, mapi_http::CONTENT_TYPE)
            .header("x-requesttype", "Disconnect")
            .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
            .header("x-requestid", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
            .header("x-clientapplication", "Outlook/16.0.1234.5678")
            .body(vec![0; 4]),
        mapi_http::CONTENT_TYPE,
    )
    .await;
    assert_eq!(body.strip_prefix(b"DONE\r\n\r\n").unwrap(), &[0; 12]);
    let body = success(request(OAB), "application/xml").await;
    assert!(std::str::from_utf8(&body).unwrap().contains("Full.lzx"));
    let body = success(request(REFS), "application/x-git-upload-pack-advertisement").await;
    assert!(body.starts_with(b"001e# service=git-upload-pack\n0000"));
    let batch = json!({"operation":"download","objects":[{"oid":"a".repeat(64),"size":7}]});
    let body = success(
        request(LFS)
            .header(CONTENT_TYPE, LFS_MEDIA_TYPE)
            .body(batch.to_string()),
        LFS_MEDIA_TYPE,
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["objects"],
        batch["objects"]
    );

    for (current, status) in [(generation + 1, 403), (0, 401)] {
        provider.generation.store(current, Ordering::SeqCst);
        for path in PATHS {
            let reply = request(path).send().await.unwrap();
            assert_eq!(reply.status(), status, "{path}");
            if status == 401 {
                assert_eq!(reply.headers()[WWW_AUTHENTICATE], challenge(path));
            }
        }
    }
    server.shutdown().await;
}

#[tokio::test]
async fn authority_rechecks_bearer_and_never_mints_grants_from_active_status() {
    use http_body_util::{BodyExt, Full};
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use setjoin_authz::auth_authority::RemoteAuthAuthority;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let authority = RemoteAuthAuthority::new(&base, None, token(), None).unwrap();
    let bearer = token();
    let expected = format!("token={bearer}");
    let peer = tokio::spawn(async move {
        for active in [true, false] {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(|req: Request<hyper::body::Incoming>| async {
                assert_eq!(req.uri().path(), "/auth/introspect");
                assert_eq!(req.method(), Method::POST);
                assert_eq!(
                    req.into_body().collect().await.unwrap().to_bytes(),
                    expected.as_bytes()
                );
                let body = json!({"active":active, "sub":"1", "aud":"mailserver-gateway","token_type":"Bearer"});
                Ok::<_, std::convert::Infallible>(Response::new(Full::new(bytes::Bytes::from(
                    body.to_string(),
                ))))
            });
            http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        }
    });
    let server = Server::start(
        gateway(10)
            .with_exchange_protocols(ProtocolSurfaceFlags::ALL)
            .with_auth_authority(Arc::new(authority)),
    )
    .await;
    for req in [
        server
            .request(Method::POST, EWS)
            .header(COOKIE, format!("access_token={bearer}")),
        server
            .request(Method::POST, EAS)
            .basic_auth("a@example.org", Some(token())),
        server
            .request(Method::POST, EWS)
            .header(AUTHORIZATION, format!("Negotiate {}", token())),
    ] {
        assert_eq!(req.send().await.unwrap().status(), 401);
    }
    for status in [403, 401] {
        let reply = server
            .request(Method::POST, EWS)
            .bearer_auth(&bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), status);
        if status == 401 {
            assert_eq!(reply.headers()[WWW_AUTHENTICATE], challenge(EWS));
        }
    }
    tokio::time::timeout(Duration::from_secs(5), peer)
        .await
        .unwrap()
        .unwrap();
    server.shutdown().await;
}
