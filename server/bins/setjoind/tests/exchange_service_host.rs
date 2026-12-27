//! TCP checks for ServiceExchangeHostProvider. Loaded by the library test
//! target because this package disables automatic test discovery.
#![forbid(unsafe_code)]

use super::*;
use crate::{Config, Gateway, RouteTable};
use hyper::{
    header::{CONTENT_TYPE, WWW_AUTHENTICATE},
    Method,
};
use reqwest::{Client, RequestBuilder};
use serde_json::json;
use setjoin_authz::{
    auth_authority::RemoteAuthAuthority,
    principals::{MutateCapability, TxFactory},
};
use setjoin_contracts::ids::{MailboxId, SpaceId};
use setjoin_drive::{git_pack_index::ObjectId, git_smart_http::ObjectFormat};
use setjoin_http_adapters::{
    autodiscover_oab_dispatch::PublishedBook,
    autodiscover_scp_adapter,
    drive_git_handler::{RepositoryAccess, LFS_MEDIA_TYPE},
    drive_git_repo_adapter::Grant,
    eas_air_filter_adapter as filter, eas_command_adapter as command,
    eas_dispatch::{Binding, Device, Reader, VersionFloor},
    eas_handler::MailboxCommand,
    eas_oof_settings_adapter as settings, ews_batch_item_ops_adapter as batch,
    ews_delegate_ops_adapter as delegate, ews_folder_perms_adapter as folder,
    ews_oof_adapter::{DispatchError, EwsRequest},
    ews_streaming_notify_adapter as streaming,
    exchange_protocol_router::ProtocolSurfaceFlags,
};
use setjoin_http_wire::{
    autodiscover::{build_get_user_settings_request, Endpoints},
    eas_activesync_air_filter as air,
    eas_attachment_fetch::Attachment,
    eas_meeting_response::Source,
    eas_oof_and_settings::Operation,
    eas_policy::{
        DevicePolicy, DeviceState as Evidence, PinEvidence, ProvisionDoc, Software, Version,
        VersionRule,
    },
    eas_smart_reply_mime::{ComposedMail, Owner, SourceMessage},
    eas_sync::{DeviceState, SyncKey},
    eas_wbxml_vectors::ProtocolVersion,
    ews_batch_item_ops as items,
    ews_conversation::FolderId,
    ews_delegate_ops as delegates,
    mapi_nspi::SessionContext,
    wbxml::{self, Node},
};
use setjoin_mailboxes::oab_v4::{AddressList, Download};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};
use tokio::net::TcpListener;

const SOAP: &str = "/Autodiscover/Autodiscover.svc";
const EWS: &str = "/EWS/Exchange.asmx";
const EAS: &str = "/Microsoft-Server-ActiveSync?Cmd=Provision&DeviceId=Phone7";
const MAPI: &str = "/mapi/emsmdb/";
const OAB: &str = "/OAB/oab.xml";
const MOUNT: &str = "/git/team/App.git";
const REFS: &str = "/git/team/App.git/info/refs?service=git-upload-pack";
const LFS: &str = "/git/team/App.git/info/lfs/objects/batch";
const PATHS: [&str; 7] = [SOAP, EWS, EAS, MAPI, OAB, REFS, LFS];
const DN: &str = "/o=Team/cn=A";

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

const GRANT: Binding<'static> = Binding {
    owner: Owner {
        tenant_id: 1,
        user_id: 1,
        mailbox_id: 2,
    },
    device_id: "Phone7",
    enrollment_generation: Generation(4),
    revocation_generation: Generation(9),
};
const RULE: VersionRule<'static> = VersionRule {
    id: "mobile",
    minimum: Version([1, 0, 0, 0]),
    allowed_versions: None,
};
const POLICY: DevicePolicy<'static> = DevicePolicy {
    provision: ProvisionDoc {
        min_pin_length: 6,
        allow_simple_pin: false,
        alphanumeric_min_groups: None,
        pin_expiration_days: 90,
        max_failed_attempts: 5,
        require_device_encryption: true,
        max_inactivity_seconds: 300,
    },
    operating_systems: &[RULE],
    applications: &[RULE],
};
const SOFTWARE: Software<'static> = Software {
    id: "mobile",
    version: "1",
};
const EVIDENCE: Evidence<'static> = Evidence {
    pin: Some(PinEvidence {
        length: 6,
        simple: false,
        alphanumeric: false,
        character_groups: 1,
        age_days: 1,
    }),
    failed_attempts: Some(0),
    encrypted: Some(true),
    inactivity_lock_seconds: Some(60),
    os: SOFTWARE,
    app: SOFTWARE,
};

fn scope() -> mapi::Scope<'static> {
    mapi::Scope {
        context: SessionContext::new(1, "team", [1; 16]).unwrap(),
        abp_id: 7,
    }
}

struct Store {
    principal: MailboxPrincipal,
    grant_actor: ActorId,
    issued: Generation,
    device_revoked: bool,
    current: Arc<AtomicU64>,
    session: Arc<Mutex<mapi::Session<'static>>>,
}

impl Store {
    async fn new() -> Self {
        let principal = mailbox_principal().await;
        Self {
            grant_actor: principal.actor(),
            issued: principal.generation(),
            device_revoked: false,
            current: Arc::new(AtomicU64::new(principal.generation().0)),
            session: Arc::new(Mutex::new(mapi::Session::new(&principal, scope()).unwrap())),
            principal,
        }
    }
}

struct Host {
    principal: MailboxPrincipal,
    key: AuthorityKey,
    current: Arc<AtomicU64>,
    session: Arc<Mutex<mapi::Session<'static>>>,
    book: PublishedBook<'static>,
    oab: OabHandler<'static>,
    state: DeviceState,
    device: Device<'static>,
    device_revoked: bool,
    heads: BTreeMap<String, ObjectId>,
}
impl Host {
    fn live(&self) -> AuthorityKey {
        AuthorityKey {
            generation: Generation(self.current.load(Ordering::SeqCst)),
            ..self.key
        }
    }
}

impl ExchangeBackend for Store {
    type Host = Host;
    fn resolve<'a>(
        &'a self,
        endpoint: Endpoint<'a>,
        actor: ActorId,
        claims: &'a Value,
        _: &'a RequestContext,
    ) -> AuthFuture<'a, Option<ServiceGrant<Host>>> {
        Box::pin(async move {
            if actor != self.principal.actor() || claims["scope"] != "fixture" {
                return None;
            }
            let scope = match endpoint {
                Endpoint::InfoRefs(_) | Endpoint::LfsBatch(_) => {
                    ResourceScope::Drive(SpaceId::new(3).unwrap())
                }
                _ => ResourceScope::Mailbox(self.principal.mailbox()),
            };
            let key = AuthorityKey {
                actor: self.grant_actor,
                scope,
                generation: self.issued,
            };
            let host = Host {
                principal: self.principal.clone(),
                key,
                current: self.current.clone(),
                session: self.session.clone(),
                book: PublishedBook::new(1, book()),
                oab: OabHandler::new(true, book()),
                state: DeviceState::default(),
                device: Device::new(GRANT, POLICY).unwrap(),
                device_revoked: self.device_revoked,
                heads: BTreeMap::new(),
            };
            Some(ServiceGrant {
                authenticated: key,
                current: host.live(),
                host,
            })
        })
    }
}

impl ProtocolHost for Host {
    fn mailbox(&self) -> Option<&MailboxPrincipal> {
        Some(&self.principal)
    }
    fn oab(&self) -> Option<(&OabHandler<'_>, i64)> {
        Some((&self.oab, 7))
    }
    fn eas(&mut self) -> Option<EasSession<'_>> {
        Some(EasSession {
            device: &mut self.state,
            collections: &[],
            execute: Box::new(|op| matches!(op, MailboxCommand::Policy).then(Vec::new)),
        })
    }
    fn repository(&self, mount: &str) -> Option<GitRepository<'_>> {
        if mount != MOUNT {
            return None;
        }
        Some(GitRepository {
            authenticated: Some(self.key),
            access: self.live_grant()?.access,
            refs: &[],
            resolve: Box::new(|_| Err(StatusCode::FORBIDDEN)),
        })
    }
}

impl ServiceHost for Host {
    type Ews = Self;
    type Git = Self;
    fn ews_backend(&self) -> Option<&Self> {
        Some(self)
    }
    fn repository_backend(&self) -> Option<&Self> {
        Some(self)
    }
    fn transport(&self) -> Option<MapiBinding<'_>> {
        Some(MapiBinding {
            mailbox_dn: DN,
            scope: scope(),
            session: &self.session,
        })
    }
    fn directory(&self) -> Option<MailboxSettings<'_>> {
        let endpoints = Endpoints {
            server: "mail.example.org",
            ews_url: "https://mail.example.org/EWS/Exchange.asmx",
            oab_url: "https://mail.example.org/OAB/",
            mapi_mail_store_url: "https://mail.example.org/mapi/emsmdb/",
            mapi_address_book_url: "https://mail.example.org/mapi/nspi/",
        };
        Some(MailboxSettings {
            scope: autodiscover_scp_adapter::Scope {
                tenant_id: 1,
                mailbox: self.principal.mailbox(),
                email: "a@example.org",
                site: None,
            },
            discovery: Settings {
                email: "a@example.org",
                display_name: "A",
                internal: endpoints,
                external: endpoints,
            },
            scp: None,
            srv: None,
            mobile: None,
            abp_id: Some(7),
            book: Some(&self.book),
            manifest: None,
        })
    }
    fn device(&mut self) -> Option<DeviceBinding<'_>> {
        Some((
            GRANT,
            eas_dispatch::Session {
                device: &mut self.device,
                live_binding: (!self.device_revoked).then_some(GRANT),
                evidence: EVIDENCE,
                minimum_version: VersionFloor::Modern(ProtocolVersion::V16_1),
                sender: "a@example.org",
                folder_key: SyncKey(1),
                folders: &[],
                gal_scope: None,
                collections: &[],
                sync_collection: "in",
                sync_key: SyncKey(1),
                max_transfer_bytes: 100,
                mailbox: &Mailbox,
            },
        ))
    }
    fn execute<'a>(
        &'a self,
        p: &'a MailboxPrincipal,
        _: mapi::Scope<'a>,
        op: mapi::Operation<'a>,
    ) -> AuthFuture<'a, Result<mapi::Reply<'static>, mapi::DispatchError>> {
        Box::pin(async move {
            assert_eq!(p, &self.principal);
            assert_eq!(self.key, self.live());
            let reply = match op {
                mapi::Operation::Connect(_) => mapi_http::Response::Connect {
                    error_code: 0,
                    polls_max: 1,
                    retry_count: 1,
                    retry_delay: 1,
                    dn_prefix: "/o=Team",
                    display_name: "A".into(),
                },
                mapi::Operation::Disconnect => mapi_http::Response::Disconnect { error_code: 0 },
                _ => return Err(mapi::DispatchError::Forbidden),
            };
            Ok(mapi::Reply::Mailbox(reply))
        })
    }
}

impl Repository for Host {
    fn mount(&self) -> &str {
        MOUNT
    }
    fn format(&self) -> ObjectFormat {
        ObjectFormat::Sha256
    }
    fn heads(&self) -> &BTreeMap<String, ObjectId> {
        &self.heads
    }
    fn live_grant(&self) -> Option<Grant> {
        Some(Grant {
            access: RepositoryAccess {
                current: self.live(),
                can_write: false,
            },
            can_export_gc: false,
        })
    }
}

impl EwsHost for Host {
    async fn current_authority(&self, p: &MailboxPrincipal) -> Option<AuthorityKey> {
        (p == &self.principal).then(|| self.live())
    }
    async fn read(
        &self,
        p: &MailboxPrincipal,
        op: ews_soap::Operation,
        _: Vec<u8>,
    ) -> Response<Body> {
        assert_eq!(p, &self.principal);
        assert_eq!(op, ews_soap::Operation::FindFolder);
        let xml = ews_soap::response_envelope(op, "NoError", None).unwrap();
        response::plain_response(xml, StatusCode::OK, "http", "ews")
    }
    async fn lookup_batch(
        &self,
        _: &MutateCapability,
        _: &items::Request,
    ) -> Result<batch::Snapshot, DispatchError> {
        Err(DispatchError::Forbidden)
    }
    async fn execute_batch(
        &self,
        _: &MutateCapability,
        _: &[items::Mutation<'_>],
    ) -> Result<batch::Outcomes, DispatchError> {
        Err(DispatchError::Forbidden)
    }
    fn delegate_scope(
        &self,
        _: &MailboxPrincipal,
    ) -> Option<(delegates::Principal, delegates::Mailbox<'_>)> {
        None
    }
    async fn delegate(
        &self,
        _: &MailboxPrincipal,
        _: &delegates::AuthorizedRequest<'_>,
    ) -> Result<delegate::Outcome, DispatchError> {
        Err(DispatchError::Forbidden)
    }
    async fn resolve_folder<'a>(
        &'a self,
        _: &MailboxPrincipal,
        _: &FolderId,
    ) -> Result<folder::Snapshot<'a>, DispatchError> {
        Err(DispatchError::Forbidden)
    }
    async fn folder(
        &self,
        _: &MailboxPrincipal,
        _: &FolderId,
        _: folder::Operation<'_>,
    ) -> Result<String, DispatchError> {
        Err(DispatchError::Forbidden)
    }
    async fn oof(&self, _: &MailboxPrincipal, _: EwsRequest<'_>) -> Result<String, DispatchError> {
        Err(DispatchError::Forbidden)
    }
    async fn subscription(
        &self,
        _: &MailboxPrincipal,
        _: &str,
    ) -> Result<Arc<streaming::Subscription>, streaming::LookupError> {
        Err(streaming::LookupError::NotFound)
    }
}

struct Mailbox;
impl eas_dispatch::Mailbox for Mailbox {
    fn command(&self, _: command::Command<'_>) -> Option<command::Reply<'_>> {
        None
    }
    fn read(&self, _: MailboxCommand<'_>) -> Option<Vec<Node<'_>>> {
        None
    }
    fn snapshot(&self, _: air::SyncOptions) -> Option<filter::Snapshot<'_>> {
        None
    }
    fn publish(&self, _: SyncKey, _: Option<air::Cursor<'_>>) -> bool {
        false
    }
    fn attachment(&self, _: i64, _: &str) -> Option<(Attachment<'_>, Reader<'_>)> {
        None
    }
    fn settings(
        &self,
        _: Operation<'_>,
        _: &mut settings::Session<'_, '_>,
    ) -> Option<settings::Reply<'_>> {
        None
    }
    fn source(&self, _: Owner, _: Source<'_>) -> Option<SourceMessage<'_>> {
        None
    }
    fn submit(&self, _: Owner, _: ComposedMail<'_>) -> bool {
        false
    }
}

struct Authority {
    remote: Arc<RemoteAuthAuthority>,
    bearer: String,
    active: Arc<AtomicBool>,
    calls: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}
impl Authority {
    async fn start() -> Self {
        use hyper::{server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let remote = Arc::new(RemoteAuthAuthority::new(&base, None, token(), None).unwrap());
        let bearer = token();
        let expected = format!("token={bearer}");
        let active = Arc::new(AtomicBool::new(true));
        let calls = Arc::new(AtomicU64::new(0));
        let live = active.clone();
        let count = calls.clone();
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let service = service_fn(|req: Request<hyper::body::Incoming>| async {
                    assert_eq!(req.uri().path(), "/auth/introspect");
                    assert!(!req.headers().contains_key(COOKIE));
                    count.fetch_add(1, Ordering::SeqCst);
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let valid = body == expected.as_bytes() && live.load(Ordering::SeqCst);
                    let claims = json!({"active":valid,"aud":"mailserver-gateway","token_type":"Bearer","scope":"fixture","sub":"1"});
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                        claims.to_string(),
                    ))))
                });
                http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), service)
                    .await
                    .unwrap();
            }
        });
        Self {
            remote,
            bearer,
            active,
            calls,
            task,
        }
    }
    async fn shutdown(self) {
        self.task.abort();
        assert!(self.task.await.unwrap_err().is_cancelled());
    }
}

async fn start(provider: Arc<ServiceExchangeHostProvider<Store>>) -> Server {
    Server::start(
        Gateway::new(
            Config {
                trusted_proxies: Default::default(),
                upstream_header_timeout: Duration::from_secs(5),
                edge_limit: None,
            },
            RouteTable::default(),
        )
        .unwrap()
        .with_exchange_protocols(ProtocolSurfaceFlags::ALL)
        .with_exchange_host_provider(provider),
    )
    .await
}

async fn success(req: RequestBuilder) -> Bytes {
    let reply = req.send().await.unwrap();
    assert_eq!(reply.status(), 200, "{}", reply.url());
    reply.bytes().await.unwrap()
}

fn upload() -> String {
    json!({"operation":"upload","hash_algo":"sha256","objects":[{"oid":"ab".repeat(32),"size":3}]})
        .to_string()
}

#[tokio::test]
async fn tcp_requires_one_explicit_credential_and_both_backends() {
    let authority = Authority::start().await;
    for (auth, status) in [
        (None, 401),
        (
            Some(authority.remote.clone() as Arc<dyn AuthAuthority>),
            403,
        ),
    ] {
        let server = start(Arc::new(ServiceExchangeHostProvider::new(auth, None))).await;
        for path in PATHS {
            let request = || server.request(Method::POST, path);
            for denied in [
                request().header(COOKIE, format!("access_token={}", authority.bearer)),
                request()
                    .bearer_auth(&authority.bearer)
                    .bearer_auth(&authority.bearer),
                request().header(AUTHORIZATION, format!("Negotiate {}", token())),
                request().header(AUTHORIZATION, format!("Basic {}", token())),
            ] {
                let reply = denied.send().await.unwrap();
                assert_eq!(reply.status(), 401, "{path}");
                assert!(reply.headers().contains_key(WWW_AUTHENTICATE));
            }
            assert_eq!(
                request()
                    .bearer_auth(&authority.bearer)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                status,
                "{path}"
            );
        }
        server.shutdown().await;
    }
    assert_eq!(authority.calls.load(Ordering::SeqCst), PATHS.len() as u64);
    authority.shutdown().await;
}

#[tokio::test]
async fn tcp_rejects_wrong_actor_zero_generation_and_revoked_device() {
    let authority = Authority::start().await;
    let mut wrong_actor = Store::new().await;
    wrong_actor.grant_actor = ActorId::new(9).unwrap();
    let mut zero = Store::new().await;
    zero.issued = Generation(0);
    zero.current.store(0, Ordering::SeqCst);
    let mut revoked = Store::new().await;
    revoked.device_revoked = true;
    for (store, path) in [(wrong_actor, REFS), (zero, REFS), (revoked, EAS)] {
        let server = start(Arc::new(ServiceExchangeHostProvider::new(
            Some(authority.remote.clone()),
            Some(Arc::new(store)),
        )))
        .await;
        let method = if path == REFS {
            Method::GET
        } else {
            Method::POST
        };
        let reply = server
            .request(method, path)
            .bearer_auth(&authority.bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 403, "{path}");
        server.shutdown().await;
    }
    authority.shutdown().await;
}

#[tokio::test]
async fn tcp_services_and_revocation() {
    let authority = Authority::start().await;
    let store = Arc::new(Store::new().await);
    let provider = Arc::new(ServiceExchangeHostProvider::new(
        Some(authority.remote.clone()),
        Some(store.clone()),
    ));
    let server = start(provider).await;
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
            .bearer_auth(&authority.bearer)
    };
    let soap = build_get_user_settings_request(
        "a@example.org",
        "https://mail.example.org/Autodiscover/Autodiscover.svc",
    )
    .unwrap();
    let ews = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"><s:Body><m:FindFolder/></s:Body></s:Envelope>"#;
    for (path, xml, expected) in [
        (SOAP, soap.as_str(), "<GetUserSettingsResponseMessage>"),
        (EWS, ews, "<m:ResponseCode>NoError</m:ResponseCode>"),
    ] {
        let body = success(
            request(path)
                .header(CONTENT_TYPE, "text/xml")
                .body(xml.to_owned()),
        )
        .await;
        assert!(std::str::from_utf8(&body).unwrap().contains(expected));
    }
    let provision = b"\x03\x01\x6a\x00\x00\x0e\x45\x46\x47\x48\x03MS-EAS-Provisioning-WBXML\x00\x01\x01\x01\x01";
    let body = success(
        request(EAS)
            .header(CONTENT_TYPE, "application/vnd.ms-sync.wbxml")
            .header("ms-asprotocolversion", "16.1")
            .body(provision.as_slice()),
    )
    .await;
    let root = wbxml::decode(&body).unwrap().root;
    assert_eq!((root.page, root.tag), (14, 5));

    for (kind, op) in [
        (
            "Connect",
            mapi_http::Request::Connect {
                user_dn: DN,
                flags: 0,
                default_code_page: 1252,
                lcid_string: 1033,
                lcid_sort: 1033,
            },
        ),
        ("Disconnect", mapi_http::Request::Disconnect),
    ] {
        let frame = mapi_http::encode_request(&mapi_http::Frame {
            body: op,
            auxiliary: vec![],
        })
        .unwrap();
        let body = success(
            request(MAPI)
                .header(CONTENT_TYPE, mapi_http::CONTENT_TYPE)
                .header("x-requesttype", kind)
                .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
                .header("x-requestid", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
                .header("x-clientapplication", "Outlook/16.0.1234.5678")
                .body(frame),
        )
        .await;
        let payload = body.strip_prefix(b"DONE\r\n\r\n").unwrap();
        if kind == "Connect" {
            let parsed =
                mapi_http::parse_response(mapi_http::RequestType::Connect, payload).unwrap();
            assert!(matches!(
                parsed.body,
                mapi_http::Response::Connect { error_code: 0, .. }
            ));
        } else {
            assert_eq!(payload, &[0; 12]);
        }
    }
    let manifest = success(request(OAB)).await;
    assert!(std::str::from_utf8(&manifest).unwrap().contains("Full.lzx"));
    assert!(success(request(REFS))
        .await
        .starts_with(b"001e# service=git-upload-pack\n0000"));
    let denied = request(LFS)
        .header(CONTENT_TYPE, LFS_MEDIA_TYPE)
        .body(upload())
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 403);
    let other = "/git/team/Other.git/info/refs?service=git-upload-pack";
    assert_eq!(
        server
            .request(Method::GET, other)
            .bearer_auth(&authority.bearer)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    let generation = store.principal.generation().0;
    store.current.store(generation + 1, Ordering::SeqCst);
    for path in PATHS {
        assert_eq!(request(path).send().await.unwrap().status(), 403, "{path}");
    }
    store.current.store(generation, Ordering::SeqCst);
    authority.active.store(false, Ordering::SeqCst);
    for path in PATHS {
        assert_eq!(
            request(path)
                .header(COOKIE, format!("access_token={}", authority.bearer))
                .send()
                .await
                .unwrap()
                .status(),
            401,
            "{path}"
        );
    }
    // One extra MAPI call for disconnect and one for the unknown Git mount.
    assert_eq!(
        authority.calls.load(Ordering::SeqCst),
        3 * PATHS.len() as u64 + 2
    );
    server.shutdown().await;
    authority.shutdown().await;
}

#[tokio::test]
async fn full_request_services_preserve_policy_and_git_version() {
    let authority = Authority::start().await;
    let store = Arc::new(Store::new().await);
    let provider = ServiceExchangeHostProvider::new(Some(authority.remote.clone()), Some(store));
    let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL);
    let ctx = RequestContext {
        identity: setjoin_authz::clientip::ClientIdentity {
            client_ip: Ipv4Addr::LOCALHOST.into(),
            proto: "http",
        },
    };
    let soap = build_get_user_settings_request(
        "a@example.org",
        "https://mail.example.org/Autodiscover/Autodiscover.svc",
    )
    .unwrap();
    for (path, media, body, status) in [
        (SOAP, "text/xml", soap, 200),
        (LFS, LFS_MEDIA_TYPE, upload(), 403),
    ] {
        let request = Request::post(path)
            .header(AUTHORIZATION, format!("Bearer {}", authority.bearer))
            .header(CONTENT_TYPE, media)
            .body(full(body.into_bytes()))
            .unwrap();
        let reply = provider
            .dispatch(&router, request, &ctx, "fixture")
            .await
            .ok()
            .unwrap();
        assert_eq!(reply.status(), status, "{path}");
    }
    for (method, path) in [
        (Method::OPTIONS, "/Microsoft-Server-ActiveSync"),
        (Method::GET, OAB),
        (Method::GET, REFS),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(AUTHORIZATION, format!("Bearer {}", authority.bearer))
            .body(full(vec![]))
            .unwrap();
        let reply = provider
            .dispatch(&router, request, &ctx, "fixture")
            .await
            .ok()
            .unwrap();
        assert_eq!(reply.status(), 200, "{path}");
        if path == REFS {
            let bytes = reply.into_body().collect().await.unwrap().to_bytes();
            assert!(std::str::from_utf8(&bytes)
                .unwrap()
                .contains("object-format=sha256"));
        } else if path == OAB {
            let bytes = reply.into_body().collect().await.unwrap().to_bytes();
            assert!(std::str::from_utf8(&bytes).unwrap().contains("Full.lzx"));
        } else {
            assert_eq!(reply.headers()["ms-asprotocolversions"], "16.1");
        }
    }
    authority.shutdown().await;
}
