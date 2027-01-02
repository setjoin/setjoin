//! Real TCP gateway checks. All credentials and listeners are local to each test.
#![forbid(unsafe_code)]

#[path = "../../../crates/http-adapters/tests/support/exchange_auth.rs"]
mod exchange_auth;
mod exchange_nspi;
mod exchange_tls;

use base64::{engine::general_purpose::STANDARD, Engine};
use exchange_nspi::PATH as NSPI;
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
    EasSession, Endpoint, ExchangeAuth, ExchangeProtocolRouter, GitRepository, ProtocolHost,
    ProtocolSurfaceFlags,
};
use setjoin_http_adapters::jmap::limit::{EdgeLimit, Limiter};
use setjoin_http_adapters::mapi_dispatch as mapi;
use setjoin_http_adapters::mapi_http_handler::ValidatedRequest;
use setjoin_http_adapters::oab_handler::OabHandler;
use setjoin_http_adapters::{Body, BoxFuture, Intercept, RequestContext};
use setjoin_http_wire::autodiscover::{build_get_user_settings_request, Endpoints, Settings};
use setjoin_http_wire::eas_sync::DeviceState;
use setjoin_http_wire::mapi_http::RequestType::{Connect, Disconnect, Execute};
use setjoin_http_wire::oab_binpatch::Scope;
use setjoin_http_wire::oab_manifest_verifier::CachedBook;
use setjoin_http_wire::{ews_soap, mapi_http, mapi_nspi, mapi_rop, response, wbxml};
use setjoin_identity::exchange_auth_profile::{AuthMechanism, ExchangeProtocol};
use setjoin_mailboxes::oab_v4::{generate_revision, AddressList, Download, GeneratedRevision};
use setjoind::{
    parse_exchange_protocols, Config, ExchangeDenial, ExchangeHostProvider, ExchangeSession,
    Gateway, RouteTable,
};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const POX: &str = "/Autodiscover/Autodiscover.xml";
const SOAP: &str = "/Autodiscover/Autodiscover.svc";
const JSON: &str = "/Autodiscover/Autodiscover.json?Email=a%40example.org&Protocol=EWS";
const JSON_PATH: &str = "/autodiscover/autodiscover.json/v1.0/a%40EXAMPLE.ORG?Protocol=MapiHttp";
const EWS: &str = "/EWS/Exchange.asmx";
const EAS: &str = "/Microsoft-Server-ActiveSync?Cmd=Provision&User=a%40example.org";
const MAPI: &str = "/mapi/emsmdb/?MailboxId=a%40example.org";
const OAB: &str = "/OAB/oab.xml";
const PATCH: &str = "/OAB/Team-3.binpatch";
const REFS: &str = "/git/team/App.git/info/refs?service=git-upload-pack";
const LFS: &str = "/git/team/App.git/info/lfs/objects/batch";
const PATHS: [&str; 12] = [
    POX, SOAP, JSON, JSON_PATH, EWS, EAS, MAPI, NSPI, OAB, PATCH, REFS, LFS,
];

fn method(path: &str) -> Method {
    match path {
        JSON | JSON_PATH | OAB | PATCH | REFS => Method::GET,
        _ => Method::POST,
    }
}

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
            trusted_proxies: setjoin_http_adapters::TrustedProxies::parse("127.0.0.1").unwrap(),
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
        let (frontend, root) = exchange_tls::frontend();
        let task = tokio::spawn(gateway.serve_tls_until(listener, frontend, async {
            let _ = done.await;
        }));
        let client = Client::builder()
            .no_proxy()
            .resolve("localhost", addr)
            .add_root_certificate(root)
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
            .request(
                method,
                format!("https://localhost:{}{path}", self.addr.port()),
            )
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
            assert!(!reply.headers().contains_key("x-responsecode"));
        }
    }
    // A same-origin POST reaches the disabled mount without a CSRF refusal.
    for path in [MAPI, NSPI] {
        let origin = format!("https://localhost:{}", server.addr.port());
        let url = format!("{origin}{path}");
        let reply = server
            .client
            .post(url)
            .header("origin", origin)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 404, "{path}");
        assert!(!reply.headers().contains_key(ALLOW));
        assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
        assert!(!reply.headers().contains_key("x-responsecode"));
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

#[tokio::test]
async fn plaintext_cannot_enable_exchange_even_with_a_forwarded_scheme() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, done) = tokio::sync::oneshot::channel();
    let gateway = gateway(100).with_exchange_protocols(ProtocolSurfaceFlags::ALL);
    let task = tokio::spawn(gateway.serve_until(listener, async {
        let _ = done.await;
    }));
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    for path in PATHS {
        let reply = client
            .get(format!("http://{addr}{path}"))
            .header("x-forwarded-proto", "https")
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 404, "{path}");
        assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
    }
    drop(client);
    stop.send(()).unwrap();
    task.await.unwrap();
}

fn challenge(path: &str) -> &'static str {
    match path {
        REFS | LFS => "Basic realm=\"setjoin-drive-git\"",
        _ => "Bearer realm=\"mailserver\"",
    }
}

#[tokio::test]
async fn no_credentials_invalid_credentials_and_cookies_always_challenge() {
    let server =
        Server::start(gateway(100).with_exchange_protocols(ProtocolSurfaceFlags::ALL)).await;
    for path in PATHS {
        let request = || server.request(method(path), path);
        for req in [
            request(),
            request().header(COOKIE, format!("access_token={}", token())),
            request().bearer_auth(token()),
            request().basic_auth("a@example.org", Some(token())),
            request().header(AUTHORIZATION, format!("Negotiate {}", token())),
            request().header(AUTHORIZATION, format!("NTLM {}", token())),
            server.request(Method::DELETE, path),
        ] {
            denied(path, req, 401).await;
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

#[tokio::test]
async fn exchange_service_wiring_gates_store_sync_and_offline_directory_plans() {
    use setjoin_boot::gated_services_boot::{Bindings, Flags};
    use setjoin_http_adapters::mapi_nspi_oab_admission::{
        Admission, Binding, DirectoryPlan, Error, Nspi, OabFallback, StoreAccess, StoreScope,
        Stream, Watermark,
    };
    use setjoin_http_adapters::oab_manifest_adapter::Publication;
    use setjoin_http_wire::mapi_ics_sync_state::{SyncScope, SyncState};
    use setjoin_http_wire::mapi_nspi::DirectoryPrincipal;
    use setjoind::exchange_service_wiring::{ExchangeServiceWiring, HostBindings};
    use sha2::{Digest, Sha256};

    let prepare = |selection| {
        ExchangeServiceWiring::prepare(
            Flags {
                exchange_protocols: Some(selection),
                allow_qualification_oab: Some("1"),
                ..Default::default()
            },
            Bindings {
                http_enabled: true,
                request_pool_configured: true,
                tls_key_bound: true,
                ..Default::default()
            },
            HostBindings {
                https_ready: true,
                auth_authority: true,
                production_backend: true,
                policy_gate: true,
            },
        )
        .unwrap()
    };
    let online = prepare("mapi_http");
    let offline = prepare("oab");
    let both = prepare("mapi_http,oab");
    let principal = mailbox_principal().await;
    let store = StoreScope {
        tenant_id: 7,
        company_id: 8,
        mailbox: principal.mailbox(),
    };
    let scope = Scope {
        tenant_id: store.tenant_id,
        abp_id: 9,
    };
    let bound = Binding::new(&principal, store, [1; 16], scope.abp_id).unwrap();
    let live = Binding::new(&principal, store, [1; 16], scope.abp_id).unwrap();
    let current = Admission {
        bound: &bound,
        live: Some(&live),
    };
    let revoked = Admission {
        bound: &bound,
        live: None,
    };
    let state = SyncState::new(
        SyncScope {
            tenant_id: store.tenant_id,
            mailbox_id: store.mailbox.get(),
            folder_id: 10,
        },
        &[],
        &[],
        &[],
    )
    .unwrap();
    let floor = Watermark {
        stream: Stream {
            store,
            actor: principal.actor(),
            folder_id: 10,
            configuration_id: 11,
        },
        state: &state,
    };
    let saved = state.checkpoint().unwrap();
    let grant = DirectoryPrincipal::Active(scope);
    for (wiring, admission) in [(&offline, &current), (&both, &revoked)] {
        assert_eq!(
            wiring.admit_store(admission, store, StoreAccess::Read),
            Err(Error::Denied)
        );
        assert_eq!(
            wiring.admit_ics(admission, floor, &saved, floor, false),
            Err(Error::Denied)
        );
        assert_eq!(
            wiring.admit_directory(admission, store, grant, Nspi::Available),
            Err(Error::Denied)
        );
    }
    assert_eq!(
        online.admit_store(&current, store, StoreAccess::Read),
        Ok(())
    );
    assert_eq!(
        online.admit_ics(&current, floor, &saved, floor, false),
        Ok(None)
    );
    assert_eq!(
        online.admit_ics(&current, floor, &[], floor, false),
        Err(Error::ResetRequired)
    );
    assert_eq!(
        online.admit_directory(&current, store, grant, Nspi::Available),
        Ok(DirectoryPlan::Nspi)
    );
    assert_eq!(
        both.admit_directory(&current, store, grant, Nspi::Denied),
        Err(Error::Denied)
    );

    let xml = br#"<OAB><OAL id="team" dn="/o=Team" name="Team">
        <Full seq="1" ver="32" size="64" uncompressedsize="16"
        SHA="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">Team.lzx</Full>
        </OAL></OAB>"#;
    let publication = Publication {
        scope,
        sha256: Sha256::digest(xml).into(),
    };
    let fallback = OabFallback {
        owner: store,
        grant,
        publication: &publication,
        xml,
        cache: None,
        now: std::time::UNIX_EPOCH,
        diffs_until: None,
    };
    for wiring in [&online, &offline] {
        assert_eq!(
            wiring.admit_directory(&current, store, grant, Nspi::Unavailable(&fallback)),
            Err(Error::Denied)
        );
    }
    assert_eq!(
        both.admit_directory(&current, store, grant, Nspi::Unavailable(&fallback)),
        Ok(DirectoryPlan::Full)
    );
    assert_eq!(
        both.admit_directory(
            &current,
            store,
            DirectoryPrincipal::Revoked,
            Nspi::Unavailable(&fallback)
        ),
        Err(Error::Denied)
    );
}

struct Provider {
    token: String,
    principal: MailboxPrincipal,
    session: Arc<Mutex<mapi::Session<'static>>>,
    generation: AtomicU64,
    legacy: Option<(&'static str, AuthMechanism)>,
    revoked: AtomicBool,
    evictions: Arc<AtomicU64>,
    override_keys: Option<(AuthorityKey, AuthorityKey)>,
}

impl Provider {
    fn new(principal: MailboxPrincipal) -> Self {
        let session = mapi::Session::new(&principal, exchange_nspi::scope()).unwrap();
        Self {
            token: token(),
            generation: AtomicU64::new(principal.generation().0),
            legacy: None,
            revoked: AtomicBool::new(false),
            evictions: Arc::default(),
            session: Arc::new(Mutex::new(session)),
            principal,
            override_keys: None,
        }
    }

    async fn mount(self) -> (Arc<Self>, Server) {
        let provider = Arc::new(self);
        let server = Server::start(
            gateway(100)
                .with_exchange_protocols(ProtocolSurfaceFlags::ALL)
                .with_exchange_host_provider(provider.clone()),
        )
        .await;
        (provider, server)
    }
}

impl ExchangeHostProvider for Provider {
    fn legacy_auth(&self, path: &str, ctx: &RequestContext) -> Option<AuthMechanism> {
        assert_eq!(ctx.identity.proto, "https");
        let (route, mechanism) = self.legacy?;
        (path == route).then_some(mechanism)
    }

    fn authenticate<'a>(
        &'a self,
        endpoint: Endpoint<'a>,
        headers: &'a HeaderMap,
        _: &'a RequestContext,
    ) -> AuthFuture<'a, Result<ExchangeSession, ExchangeDenial>> {
        Box::pin(async move {
            assert!(!headers.contains_key(COOKIE));
            let generation = self.generation.load(Ordering::SeqCst);
            if generation == 0 {
                return Err(ExchangeDenial::Unauthorized);
            }
            let mechanism = if headers[AUTHORIZATION] == format!("Bearer {}", self.token) {
                AuthMechanism::OAuth2Bearer
            } else if let Some((route, mechanism)) = self.legacy {
                let expected = match mechanism {
                    AuthMechanism::BasicOverTls => {
                        format!(
                            "Basic {}",
                            STANDARD.encode(format!("a@example.org:{}", self.token))
                        )
                    }
                    // The fixture recognizes one opaque ticket, without a live domain.
                    AuthMechanism::NegotiateNtlm => format!("NTLM {}", self.token),
                    AuthMechanism::OAuth2Bearer => unreachable!(),
                };
                if ExchangeProtocolRouter::recognize(route) != Some(endpoint)
                    || headers[AUTHORIZATION] != expected
                {
                    // A backend-wide hint cannot override the raw path checked
                    // by legacy_auth, even for the two MAPI endpoints.
                    return Err(ExchangeDenial::UnauthorizedWithLegacyAuth(mechanism));
                }
                mechanism
            } else {
                return Err(ExchangeDenial::Unauthorized);
            };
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
            let current = AuthorityKey {
                generation: Generation(generation),
                ..authenticated
            };
            let (authenticated, current) = self.override_keys.unwrap_or((authenticated, current));
            Ok(ExchangeSession {
                authenticated,
                current,
                host: Box::new(Host {
                    principal: self.principal.clone(),
                    session: self.session.clone(),
                    key: authenticated,
                    current,
                    mechanism,
                    revoked: self.revoked.load(Ordering::SeqCst),
                    evictions: self.evictions.clone(),
                    device: DeviceState::default(),
                    book: OabHandler::new(true, book()),
                }),
            })
        })
    }
}

fn book() -> &'static AddressList<'static> {
    static REVISION: std::sync::LazyLock<GeneratedRevision> = std::sync::LazyLock::new(|| {
        let scope = Scope {
            tenant_id: 2,
            abp_id: 7,
        };
        let active = mapi_nspi::DirectoryPrincipal::Active(scope);
        let source = [32_u32, 6, 0].map(u32::to_le_bytes);
        let target = [32_u32, 7, 1, 4].map(u32::to_le_bytes);
        let parent = generate_revision(active, "team", 2, source.as_flattened(), None).unwrap();
        let base = CachedBook {
            scope,
            oal_id: "team",
            revision: parent.revision,
            bytes: source.as_flattened(),
        };
        generate_revision(active, "team", 3, target.as_flattened(), Some(base)).unwrap()
    });
    static DIFFS: std::sync::LazyLock<[Download<'static>; 1]> = std::sync::LazyLock::new(|| {
        [Download {
            abp_id: 7,
            seq: 3,
            filename: "Team-3.binpatch",
            bytes: REVISION.diff.as_deref().unwrap(),
        }]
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
                bytes: &REVISION.full,
            },
            diffs: DIFFS.as_slice(),
        });
    &LIST
}

struct Host {
    principal: MailboxPrincipal,
    session: Arc<Mutex<mapi::Session<'static>>>,
    key: AuthorityKey,
    current: AuthorityKey,
    mechanism: AuthMechanism,
    revoked: bool,
    evictions: Arc<AtomicU64>,
    device: DeviceState,
    book: OabHandler<'static>,
}

impl ProtocolHost for Host {
    fn exchange_auth(&mut self, protocol: ExchangeProtocol) -> Option<ExchangeAuth<'_>> {
        let mut auth = exchange_auth::bearer(protocol, 1, self.current, "tcp-session");
        auth.session.as_mut()?.mechanism = self.mechanism;
        match self.mechanism {
            AuthMechanism::OAuth2Bearer => {}
            AuthMechanism::BasicOverTls => {
                auth.profile.allow_legacy_basic = true;
                auth.profile.basic_over_tls = Some(Default::default());
            }
            AuthMechanism::NegotiateNtlm => {
                auth.profile.negotiate_ntlm = Some(Default::default());
            }
        }
        if self.revoked {
            auth.live.as_mut()?.0.session_revoked_at = Some(101);
            let evictions = self.evictions.clone();
            auth.evict = Box::new(move || {
                evictions.fetch_add(1, Ordering::SeqCst);
            });
        }
        Some(auth)
    }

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
            internal: Endpoints {
                ews_url: "https://inside.example.org/EWS/Exchange.asmx",
                ..endpoints
            },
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
        Box::pin(async move {
            use mapi_http::{Request, Response};
            let output;
            let body = match request.frame.body {
                Request::Connect { user_dn, .. } => {
                    assert_eq!(user_dn, "/o=Team/cn=A");
                    assert!(request.rops.is_none());
                    Response::Connect {
                        error_code: 0,
                        polls_max: 10,
                        retry_count: 3,
                        retry_delay: 5,
                        dn_prefix: "/o=Team",
                        display_name: "A".into(),
                    }
                }
                Request::Execute { .. } => {
                    let input = request.rops.unwrap();
                    assert_eq!(input.handles, [42]);
                    assert_eq!(input.rops.len(), 1);
                    let rop = &input.rops[0];
                    assert_eq!(rop.opcode, mapi_rop::RopCode::Release);
                    assert_eq!((rop.logon_id, rop.input_handle_index), (7, Some(0)));
                    output = mapi_rop::encode_rgb_out(&[], &[mapi_rop::EMPTY_HANDLE]).unwrap();
                    Response::Execute {
                        error_code: 0,
                        flags: 0,
                        rop_buffer: &output,
                    }
                }
                Request::Disconnect => Response::Disconnect { error_code: 0 },
            };
            mapi_http::encode_response(&mapi_http::Frame {
                body,
                auxiliary: vec![],
            })
        })
    }

    fn nspi(&self) -> Option<(AuthorityKey, mapi::MapiBinding<'_>)> {
        let binding = mapi::MapiBinding {
            mailbox_dn: "/o=Team/cn=A",
            scope: exchange_nspi::scope(),
            session: &self.session,
        };
        Some((self.key, binding))
    }

    fn execute_nspi<'a>(
        &'a self,
        principal: &'a MailboxPrincipal,
        scope: mapi::Scope<'a>,
        request: mapi_nspi::Request,
    ) -> AuthFuture<'a, Result<mapi::Reply<'static>, mapi::DispatchError>> {
        assert_eq!(principal, &self.principal);
        assert!(scope == exchange_nspi::scope());
        Box::pin(async move { exchange_nspi::reply(request) })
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
    let reply = req
        .header("x-request-id", "exchange-mount")
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 200, "{}", reply.url());
    assert_eq!(reply.headers()["x-request-id"], "exchange-mount");
    assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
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

// [MS-OXCMAPIHTTP] independent little-endian requests, without the wire encoder.
fn mapi_request(req: RequestBuilder, kind: mapi_http::RequestType) -> RequestBuilder {
    let (name, sequence, bytes) = match kind {
        Connect => {
            let mut bytes = b"/o=Team/cn=A\0".to_vec();
            for field in [0_u32, 1252, 1033, 1033, 0] {
                bytes.extend(field.to_le_bytes());
            }
            ("Connect", 1, bytes)
        }
        Execute => {
            // [MS-OXCROPS] RopRelease, logon 7, slot 0, handle 42.
            let bytes = vec![
                0, 0, 0, 0, 17, 0, 0, 0, // flags, RopBufferSize
                0, 0, 4, 0, 9, 0, 9, 0, // final plain RPC_HEADER_EXT
                5, 0, 1, 7, 0, 42, 0, 0, 0, // RopSize, ROP, handle table
                64, 0, 0, 0, 0, 0, 0, 0, // MaxRopOut, no auxiliary data
            ];
            ("Execute", 2, bytes)
        }
        Disconnect => ("Disconnect", 3, vec![0; 4]),
    };
    req.header(CONTENT_TYPE, mapi_http::CONTENT_TYPE)
        .header("x-requesttype", name)
        .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
        .header(
            "x-requestid",
            format!("{{12345678-9ABC-DEF0-1234-56789ABCDEF0}}:{sequence}"),
        )
        .header("x-clientapplication", "Outlook/16.0.1234.5678")
        .body(bytes)
}

async fn denied(path: &str, req: RequestBuilder, status: u16) {
    check_denial(path, req, status, (status == 401).then(|| challenge(path))).await;
}

async fn check_denial(path: &str, req: RequestBuilder, status: u16, expected: Option<&str>) {
    let reply = req
        .header("x-request-id", "exchange-denied")
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), status, "{path}");
    assert_eq!(reply.headers()["x-request-id"], "exchange-denied");
    assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
    assert!(!reply.headers().contains_key(ALLOW));
    assert!(!reply.headers().contains_key(CONTENT_TYPE));
    assert!(!reply.headers().contains_key(hyper::header::ETAG));
    let challenges = reply
        .headers()
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(challenges, expected.as_slice(), "{path}");
    for name in ["x-soap-enabled", "x-oauth-enabled"] {
        assert_eq!(
            reply.headers().get(name).map(|value| value.as_bytes()),
            (status == 401 && matches!(path, POX | SOAP | JSON | JSON_PATH))
                .then_some(b"True".as_slice()),
            "{path}"
        );
    }
    if matches!(path, MAPI | NSPI) {
        assert_eq!(reply.headers()["x-responsecode"], "1");
    }
    assert!(reply.bytes().await.unwrap().is_empty());
}

#[tokio::test]
async fn legacy_challenges_follow_the_exact_verified_route_through_session_revocation() {
    use AuthMechanism::{BasicOverTls, NegotiateNtlm};
    const BOTH: &str = r#"Basic realm="mailserver", Bearer realm="mailserver""#;
    let principal = mailbox_principal().await;
    for (path, mechanism, expected) in [
        (POX, BasicOverTls, BOTH),
        (SOAP, BasicOverTls, BOTH),
        (JSON, BasicOverTls, BOTH),
        (JSON_PATH, BasicOverTls, BOTH),
        (EWS, BasicOverTls, BOTH),
        (EAS, BasicOverTls, r#"Basic realm="mailserver""#),
        (MAPI, NegotiateNtlm, "NTLM"),
        (NSPI, NegotiateNtlm, "NTLM"),
        (OAB, NegotiateNtlm, "NTLM"),
    ] {
        let mut fixture = Provider::new(principal.clone());
        fixture.legacy = Some((path.split('?').next().unwrap(), mechanism));
        let (provider, server) = fixture.mount().await;
        let credential = |req: RequestBuilder, token: &str| match mechanism {
            BasicOverTls => req.basic_auth("a@example.org", Some(token)),
            NegotiateNtlm => req.header(AUTHORIZATION, format!("NTLM {token}")),
            AuthMechanism::OAuth2Bearer => unreachable!(),
        };
        let request = || server.request(method(path), path);
        for req in [request(), credential(request(), &token())] {
            check_denial(path, req, 401, Some(expected)).await;
        }
        // A verifier for one raw path cannot advertise support on a sibling,
        // even when the router groups both endpoints under the same protocol.
        for sibling in PATHS {
            if sibling != path {
                let request = || server.request(method(sibling), sibling);
                denied(sibling, request(), 401).await;
                denied(sibling, request().bearer_auth(token()), 401).await;
                if matches!(path, POX | SOAP | JSON | JSON_PATH)
                    && matches!(sibling, POX | SOAP | JSON | JSON_PATH)
                {
                    // The fixture accepts this exact password for the shared
                    // Autodiscover endpoint. Only the raw route may release it.
                    denied(sibling, credential(request(), &provider.token), 401).await;
                    denied(
                        sibling,
                        credential(server.request(Method::DELETE, sibling), &provider.token),
                        401,
                    )
                    .await;
                    let bearer = server
                        .request(Method::DELETE, sibling)
                        .bearer_auth(&provider.token)
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(bearer.status(), 405, "{sibling}");
                    assert_eq!(bearer.headers()[ALLOW], method(sibling).as_str());
                }
            }
        }
        // The router discloses methods only after verifying the credential and
        // authorizing the live session. Revoke it and replay that same request.
        let replay = credential(server.request(Method::DELETE, path), &provider.token);
        let live = replay.try_clone().unwrap().send().await.unwrap();
        assert_eq!(live.status(), 405, "{path}");
        assert_eq!(live.headers()[ALLOW], method(path).as_str());
        assert!(!live.headers().contains_key(WWW_AUTHENTICATE));
        let generation = provider.principal.generation().0;
        provider.generation.store(generation + 1, Ordering::SeqCst);
        denied(path, replay.try_clone().unwrap(), 403).await;
        provider.generation.store(generation, Ordering::SeqCst);
        assert_eq!(provider.evictions.load(Ordering::SeqCst), 0);
        provider.revoked.store(true, Ordering::SeqCst);
        check_denial(path, replay, 401, Some(expected)).await;
        assert_eq!(provider.evictions.load(Ordering::SeqCst), 1, "{path}");
        server.shutdown().await;
    }
}

#[tokio::test]
async fn mapi_rejects_mismatched_live_grants_and_sealed_principals() {
    let principal = mailbox_principal().await;
    let key = AuthorityKey {
        actor: principal.actor(),
        scope: ResourceScope::Mailbox(principal.mailbox()),
        generation: principal.generation(),
    };
    let actor = AuthorityKey {
        actor: ActorId::new(9).unwrap(),
        ..key
    };
    let mailbox = AuthorityKey {
        scope: ResourceScope::Mailbox(MailboxId::new(9).unwrap()),
        ..key
    };
    let newer = AuthorityKey {
        generation: Generation(key.generation.0 + 1),
        ..key
    };
    let user = AuthorityKey {
        scope: ResourceScope::User(key.actor),
        ..key
    };
    for keys in [
        (key, actor),
        (key, mailbox),
        (key, newer),
        // Even matching authority keys cannot substitute a different principal.
        (actor, actor),
        (mailbox, mailbox),
        (newer, newer),
        (user, user),
    ] {
        let mut fixture = Provider::new(principal.clone());
        fixture.override_keys = Some(keys);
        let (provider, server) = fixture.mount().await;
        for kind in [Connect, Execute, Disconnect] {
            let req = server
                .request(Method::POST, MAPI)
                .bearer_auth(&provider.token);
            denied(MAPI, mapi_request(req, kind), 403).await;
        }
        for (req, _) in exchange_nspi::handshake(|| {
            server
                .request(Method::POST, NSPI)
                .bearer_auth(&provider.token)
        }) {
            denied(NSPI, req, 403).await;
        }
        server.shutdown().await;
    }
}

#[tokio::test]
async fn nspi_requires_directory_verbs_and_a_live_binding() {
    let (provider, server) = Provider::new(mailbox_principal().await).mount().await;
    let post = |path| {
        server
            .request(Method::POST, path)
            .bearer_auth(&provider.token)
    };
    let path = "/MaPi/NsPi?MailboxId=other%40example.org";
    let reply = server
        .request(Method::GET, path)
        .bearer_auth(&provider.token)
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 405);
    assert_eq!(reply.headers()[ALLOW], "POST");
    assert_eq!(reply.headers()["x-responsecode"], "1");
    assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));

    let [(bind, _), _, _] = exchange_nspi::handshake(|| post(MAPI));
    let [_, (query, _), _] = exchange_nspi::handshake(|| post(path));
    for (req, status) in [
        (bind, 400),
        (mapi_request(post(path), Connect), 400),
        (query.try_clone().unwrap(), 403),
    ] {
        let reply = req.send().await.unwrap();
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()["x-responsecode"], "1");
        assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
        assert!(reply.bytes().await.unwrap().is_empty());
    }
    for (req, expected) in exchange_nspi::handshake(|| post(path)) {
        let body = success(req, mapi_http::CONTENT_TYPE).await;
        assert_eq!(body.strip_prefix(b"DONE\r\n\r\n"), Some(expected));
    }
    let reply = query.send().await.unwrap();
    assert_eq!(reply.status(), 403);
    assert_eq!(reply.headers()["x-responsecode"], "1");
    assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
    assert!(reply.bytes().await.unwrap().is_empty());
    server.shutdown().await;
}

#[tokio::test]
async fn autodiscover_json_binds_one_mailbox_and_protocol_before_returning_settings() {
    let (provider, server) = Provider::new(mailbox_principal().await).mount().await;
    let request = |method, path: &str| server.request(method, path).bearer_auth(&provider.token);
    let oab = JSON.replace("EWS", "OAB");
    let body = success(request(Method::GET, &oab), "application/json").await;
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"Protocol":"OAB", "Url":"https://mail.example.org/OAB/"})
    );
    for (path, status) in [
        (JSON.replace("a%40", "b%40"), 404),
        (JSON_PATH.replace("a%40", "A%40"), 404),
        (format!("{JSON}&Protocol=OAB"), 400),
        (format!("{JSON_PATH}&Email=a%40example.org"), 400),
        (JSON.replace("EWS", "ActiveSync"), 404),
    ] {
        let reply = request(Method::GET, &path).send().await.unwrap();
        assert_eq!(reply.status(), status, "{path}");
        assert!(reply.bytes().await.unwrap().is_empty());
    }
    let reply = request(Method::POST, JSON).send().await.unwrap();
    assert_eq!(reply.status(), 405);
    assert_eq!(reply.headers()[ALLOW], "GET");
    server.shutdown().await;
}

#[tokio::test]
async fn authenticated_tcp_round_trips_and_live_revocation() {
    let (provider, server) = Provider::new(mailbox_principal().await).mount().await;
    let generation = provider.principal.generation().0;
    let cookie = format!("access_token={}", provider.token);
    let request = |path| {
        server
            .request(method(path), path)
            .header(COOKIE, &cookie)
            .bearer_auth(&provider.token)
    };
    for path in PATHS {
        let req = server.request(method(path), path).header(COOKIE, &cookie);
        denied(path, req, 401).await;
    }
    for invalid in [
        request(EWS).bearer_auth(token()),
        server
            .request(Method::POST, EWS)
            .bearer_auth(token())
            .header(COOKIE, &cookie),
    ] {
        denied(EWS, invalid, 401).await;
    }
    // Replay the same valid entities, headers and credential after each change.
    let mut replay = Vec::new();
    let mut round_trip = |path: &'static str, req: RequestBuilder, media: &'static str| {
        replay.push((path, req.try_clone().unwrap()));
        success(req, media)
    };
    // [MS-OXDSCLI] POX advertises both the mailbox and [MS-OXNSPI] address book.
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
        let body = round_trip(
            path,
            request(path)
                .header(CONTENT_TYPE, "text/xml")
                .body(xml.to_owned()),
            "text/xml",
        )
        .await;
        let xml = std::str::from_utf8(&body).unwrap();
        assert!(xml.contains(expected));
        if path == POX {
            assert!(
                xml.contains("<ExternalUrl>https://mail.example.org/mapi/emsmdb/</ExternalUrl>")
            );
            assert!(xml.contains("<ExternalUrl>https://mail.example.org/mapi/nspi/</ExternalUrl>"));
            assert!(xml.contains("<OABUrl>https://mail.example.org/OAB/</OABUrl>"));
        }
    }
    for (path, protocol, url) in [
        (JSON, "EWS", "https://mail.example.org/EWS/Exchange.asmx"),
        (
            JSON_PATH,
            "MapiHttp",
            "https://mail.example.org/mapi/emsmdb/",
        ),
    ] {
        let body = round_trip(path, request(path), "application/json").await;
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"Protocol": protocol, "Url": url})
        );
    }
    let provision = b"\x03\x01\x6a\x00\x00\x0e\x45\x46\x47\x48\x03MS-EAS-Provisioning-WBXML\x00\x01\x01\x01\x01";
    let media = "application/vnd.ms-sync.wbxml";
    let body = round_trip(
        EAS,
        request(EAS)
            .header(CONTENT_TYPE, media)
            .header("ms-asprotocolversion", "16.1")
            .body(provision.as_slice()),
        media,
    )
    .await;
    let root = wbxml::decode(&body).unwrap().root;
    assert_eq!((root.page, root.tag), (14, 5));
    for kind in [Connect, Execute, Disconnect] {
        let req = mapi_request(request(MAPI), kind);
        let body = round_trip(MAPI, req, mapi_http::CONTENT_TYPE).await;
        let bytes = body.strip_prefix(b"DONE\r\n\r\n").unwrap();
        let frame = mapi_http::parse_response(kind, bytes).unwrap();
        assert!(frame.auxiliary.is_empty());
        match kind {
            Connect => assert!(matches!(frame.body, mapi_http::Response::Connect {
                error_code: 0, dn_prefix: "/o=Team", display_name, ..
            } if display_name == "A")),
            Execute => {
                // Release has no response ROP and clears the object handle.
                assert_eq!(
                    frame.body,
                    mapi_http::Response::Execute {
                        error_code: 0,
                        flags: 0,
                        rop_buffer: &[0, 0, 4, 0, 6, 0, 6, 0, 2, 0, 255, 255, 255, 255],
                    }
                );
            }
            Disconnect => assert_eq!(bytes, &[0; 12]),
        }
    }
    for (req, expected) in exchange_nspi::handshake(|| request(NSPI)) {
        let body = round_trip(NSPI, req, mapi_http::CONTENT_TYPE).await;
        assert_eq!(body.strip_prefix(b"DONE\r\n\r\n"), Some(expected));
    }
    let body = round_trip(OAB, request(OAB), "application/xml").await;
    let manifest = std::str::from_utf8(&body).unwrap();
    assert!(manifest.contains(">Full.lzx</Full>"));
    assert!(manifest.contains(r#"<Diff seq="3" ver="32" size="78" uncompressedsize="16""#));
    assert!(manifest.contains(">Team-3.binpatch</Diff>"));
    let patch = round_trip(PATCH, request(PATCH), "application/octet-stream").await;
    assert_eq!(patch.as_ref(), book().diffs[0].bytes);
    let unlisted = server
        .request(Method::GET, "/OAB/team-3.binpatch")
        .bearer_auth(&provider.token)
        .send()
        .await
        .unwrap();
    assert_eq!(unlisted.status(), 404);
    assert!(unlisted.bytes().await.unwrap().is_empty());
    let body = round_trip(
        REFS,
        request(REFS),
        "application/x-git-upload-pack-advertisement",
    )
    .await;
    assert!(body.starts_with(b"001e# service=git-upload-pack\n0000"));
    let batch = json!({"operation":"download","objects":[{"oid":"a".repeat(64),"size":7}]});
    let body = round_trip(
        LFS,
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

    for path in PATHS {
        assert!(replay.iter().any(|(sent, _)| *sent == path), "{path}");
    }
    for (current, status) in [(generation + 1, 403), (0, 401)] {
        provider.generation.store(current, Ordering::SeqCst);
        for (path, req) in &replay {
            denied(path, req.try_clone().unwrap(), status).await;
        }
    }
    // Keep the original authority current so only the router's independent
    // session check can deny each authenticated Exchange operation.
    provider.generation.store(generation, Ordering::SeqCst);
    provider.revoked.store(true, Ordering::SeqCst);
    for (path, req) in &replay {
        if !matches!(*path, REFS | LFS) {
            denied(path, req.try_clone().unwrap(), 401).await;
            assert_eq!(provider.evictions.swap(0, Ordering::SeqCst), 1, "{path}");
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
    for (path, req) in [
        (
            EWS,
            server
                .request(Method::POST, EWS)
                .header(COOKIE, format!("access_token={bearer}")),
        ),
        (
            EAS,
            server
                .request(Method::POST, EAS)
                .basic_auth("a@example.org", Some(token())),
        ),
        (
            EWS,
            server
                .request(Method::POST, EWS)
                .header(AUTHORIZATION, format!("Negotiate {}", token())),
        ),
    ] {
        denied(path, req, 401).await;
    }
    for status in [403, 401] {
        denied(
            EWS,
            server.request(Method::POST, EWS).bearer_auth(&bearer),
            status,
        )
        .await;
    }
    tokio::time::timeout(Duration::from_secs(5), peer)
        .await
        .unwrap()
        .unwrap();
    server.shutdown().await;
}
