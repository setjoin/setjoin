//! TCP checks for ServiceExchangeHostProvider. Loaded by the library test
//! target because this package disables automatic test discovery.
#![forbid(unsafe_code)]

#[path = "../../../crates/http-adapters/tests/support/exchange_auth.rs"]
mod exchange_auth;
#[path = "exchange_nspi.rs"]
mod exchange_nspi;
#[path = "exchange_tls.rs"]
mod exchange_tls;
#[path = "mapi_gateway.rs"]
mod mapi_gateway;

use super::*;
use crate::{Config, Gateway, RouteTable};
use exchange_nspi::{scope, PATH as NSPI};
use hyper::{
    header::{CONTENT_TYPE, WWW_AUTHENTICATE},
    Method,
};
use reqwest::{Client, RequestBuilder};
use serde_json::json;
use setjoin_authz::{
    auth_authority::RemoteAuthAuthority,
    policy_gate::{DenylistView, GateCredential, GateRequest, PolicyGate, ProtocolSurface},
    principals::{MutateCapability, TxFactory},
};
use setjoin_contracts::ids::{MailboxId, SpaceId};
use setjoin_drive::{git_pack_index::ObjectId, git_smart_http::ObjectFormat};
use setjoin_http_adapters::ews_dispatch::MailboxScope;
use setjoin_http_adapters::{
    autodiscover_oab_dispatch::PublishedBook,
    autodiscover_scp_adapter,
    drive_git_handler::{RepositoryAccess, LFS_MEDIA_TYPE},
    drive_git_repo_adapter::Grant,
    eas_air_filter_adapter as filter, eas_command_adapter as command,
    eas_dispatch::{Binding, Device, Reader, VersionFloor},
    eas_handler::MailboxCommand,
    eas_oof_settings_adapter as settings,
    eas_smart_reply_adapter::SendGrant,
    ews_batch_item_ops_adapter as batch, ews_delegate_ops_adapter as delegate,
    ews_folder_perms_adapter as folder,
    ews_oof_adapter::{DispatchError, EwsRequest},
    ews_streaming_notify_adapter as streaming,
    exchange_protocol_router::{EasSession, GitRepository, ProtocolSurfaceFlags},
    oab_handler::OabHandler,
};
use setjoin_http_wire::{
    autodiscover::{build_get_user_settings_request, Endpoints, PublishedProtocols},
    eas_activesync_air_filter as air,
    eas_attachment_fetch::Attachment,
    eas_meeting_response::Source,
    eas_oof_and_settings::Operation,
    eas_policy::{
        DevicePolicy, DeviceState as Evidence, PinEvidence, ProvisionDoc, Software, Version,
        VersionRule,
    },
    eas_provision as provision,
    eas_search::GalScope,
    eas_smart_reply_mime::{AuthenticatedMailbox, ComposedMail, Owner, SourceMessage},
    eas_sync::{DeviceState, SyncKey},
    eas_wbxml_vectors::ProtocolVersion,
    ews_batch_item_ops as items,
    ews_conversation::FolderId,
    ews_delegate_ops as delegates,
    wbxml::{self, Node},
};
use setjoin_mailboxes::oab_v4::{AddressList, Download};
use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const SOAP: &str = "/Autodiscover/Autodiscover.svc";
const JSON: &str = "/Autodiscover/Autodiscover.json?Email=a%40example.org&Protocol=EWS";
const JSON_PATH: &str = "/autodiscover/autodiscover.json/v1.0/a%40EXAMPLE.ORG?Protocol=MapiHttp";
const EWS: &str = "/EWS/Exchange.asmx";
const EAS: &str = "/Microsoft-Server-ActiveSync?Cmd=Provision&DeviceId=Phone7";
const MAPI: &str = "/mapi/emsmdb/";
const OAB: &str = "/OAB/oab.xml";
const MOUNT: &str = "/git/team/App.git";
const REFS: &str = "/git/team/App.git/info/refs?service=git-upload-pack";
const LFS: &str = "/git/team/App.git/info/lfs/objects/batch";
const PATHS: [&str; 10] = [SOAP, JSON, JSON_PATH, EWS, EAS, MAPI, NSPI, OAB, REFS, LFS];
const DN: &str = "/o=Team/cn=A";

struct Server {
    base: String,
    client: Client,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    async fn start(provider: crate::exchange_protocols::BoundProvider) -> Self {
        let gateway = Gateway::new(
            Config {
                trusted_proxies: Default::default(),
                upstream_header_timeout: Duration::from_secs(5),
                edge_limit: None,
            },
            RouteTable::default(),
        )
        .unwrap()
        .with_exchange_protocols(ProtocolSurfaceFlags::ALL)
        .with_bound_exchange(provider);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, done) = tokio::sync::oneshot::channel();
        let (frontend, root) = exchange_tls::frontend();
        let task = tokio::spawn(gateway.serve_tls_until(listener, frontend, async {
            let _ = done.await;
        }));
        let client = Client::builder()
            .no_proxy()
            .http1_only()
            .resolve("localhost", addr)
            .add_root_certificate(root)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        Self {
            base: format!("https://localhost:{}", addr.port()),
            client,
            stop,
            task,
        }
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.client
            .request(method, format!("{}{path}", self.base))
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

#[derive(Clone, Copy, Debug)]
enum Principal {
    Owner,
    Delegate(&'static str),
    Impersonated,
    Agent,
}

// Use the real HTTP admission and mint paths for the two forms of owner
// attribution that a capability-only principal cannot carry.
async fn attributed_owner(factory: &TxFactory, kind: Principal) -> MailboxPrincipal {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    use setjoin_authz::{es256::VerifyingKey, token::KeySource};

    struct Keys(VerifyingKey);
    impl KeySource for Keys {
        async fn key(&self, kid: &str) -> Option<VerifyingKey> {
            (kid == "fixture").then_some(self.0)
        }
    }
    struct NoRevocations;
    impl DenylistView for NoRevocations {
        fn loaded(&self) -> bool {
            true
        }
        fn is_revoked(&self, _: i64, _: &str, _: &str, _: i64) -> bool {
            false
        }
    }

    let rng = ring::rand::SystemRandom::new();
    let alg = &ECDSA_P256_SHA256_FIXED_SIGNING;
    let der = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(alg, der.as_ref(), &rng).unwrap();
    let keys = Keys(VerifyingKey::from_sec1(key.public_key().as_ref()).unwrap());
    let issuer = "https://auth.example.org";
    let mut claims = json!({
        "iss": issuer, "aud": "mailserver-gateway", "typ": "access",
        "uid": 1, "sub": "1", "email": "a@example.org", "iat": 100, "exp": 400,
    });
    if matches!(kind, Principal::Impersonated) {
        claims["act"] = json!(9);
    }
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT","kid":"fixture"}"#);
    let message = format!("{header}.{}", URL_SAFE_NO_PAD.encode(claims.to_string()));
    let signature = key.sign(&rng, message.as_bytes()).unwrap();
    let jwt = format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()));
    let gate = PolicyGate::from_tx_factory(factory.clone(), Arc::new(keys), issuer)
        .with_denylist(Arc::new(NoRevocations));
    let admission = gate
        .admit(&GateRequest {
            surface: ProtocolSurface::Http,
            credential: GateCredential::Jwt {
                token: &jwt,
                from_cookie: false,
            },
            client_ip: Ipv4Addr::LOCALHOST.into(),
            user_agent: "fixture",
            scheme: "https",
            method: "GET",
            path: "/",
            headers: None,
            body: None,
            tls_active: true,
            require_tls: true,
            production: false,
            allowed_origin_host: "mail.example.org",
            required_app: None,
            drive_path: false,
            now_secs: Some(200.0),
        })
        .await
        .unwrap();
    let target = MailboxId::new(2).unwrap();
    if matches!(kind, Principal::Agent) {
        let p = admission
            .mint_mailbox_for_agent_action(factory, target, "fixture")
            .await
            .unwrap();
        assert_eq!(p.agent_grant_id(), Some("fixture"));
        p
    } else {
        let p = admission.mint_mailbox(factory, target).await.unwrap();
        assert_eq!(p.impersonator(), Some(ActorId::new(9).unwrap()));
        p
    }
}

// Script read-only PolicyGate and TxFactory queries on an isolated wire peer.
async fn mailbox_principal(kind: Principal) -> MailboxPrincipal {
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
        let mut query = String::new();
        loop {
            let tag = stream.read_u8().await.unwrap();
            let len = stream.read_u32().await.unwrap() as usize;
            let mut payload = vec![0; len - 4];
            stream.read_exact(&mut payload).await.unwrap();
            out.clear();
            match tag {
                b'Q' => {
                    let commit = payload == b"COMMIT\0";
                    frame(
                        &mut out,
                        b'C',
                        if commit { b"COMMIT\0" } else { b"BEGIN\0" },
                    );
                    frame(&mut out, b'Z', if commit { b"I" } else { b"T" });
                }
                b'P' => {
                    query = String::from_utf8_lossy(&payload).into_owned();
                    continue;
                }
                b'B' | b'D' | b'E' => continue,
                b'S' => {
                    frame(&mut out, b'1', b"");
                    frame(&mut out, b'2', b"");
                    let owner = if matches!(kind, Principal::Delegate(_)) {
                        9i64
                    } else {
                        1
                    };
                    let owner = owner.to_be_bytes();
                    let fields: &[(&str, u32, u16, &[u8])] = if query
                        .contains("SELECT user_id, enabled AND mailbox_lifecycle_access_allowed")
                    {
                        &[("user_id", 20, 8, &owner), ("enabled", 16, 1, &[1])]
                    } else if query.contains("FROM mailbox_delegates") {
                        let Principal::Delegate(permission) = kind else {
                            panic!("unexpected delegate lookup")
                        };
                        &[("permission", 25, u16::MAX, permission.as_bytes())]
                    } else if query.contains("FROM session_revocations") {
                        &[("exists", 16, 1, &[0])]
                    } else {
                        &[]
                    };
                    if !fields.is_empty() {
                        let mut columns = (fields.len() as u16).to_be_bytes().to_vec();
                        let mut row = columns.clone();
                        for &(name, oid, len, data) in fields {
                            columns.extend_from_slice(name.as_bytes());
                            columns.extend_from_slice(&[0; 7]);
                            columns.extend_from_slice(&oid.to_be_bytes());
                            columns.extend_from_slice(&len.to_be_bytes());
                            columns.extend_from_slice(&[255, 255, 255, 255, 0, 1]);
                            row.extend_from_slice(&(data.len() as u32).to_be_bytes());
                            row.extend_from_slice(data);
                        }
                        frame(&mut out, b'T', &columns);
                        frame(&mut out, b'D', &row);
                    } else {
                        frame(&mut out, b'n', b"");
                    }
                    frame(
                        &mut out,
                        b'C',
                        if !fields.is_empty() {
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
    let mint = async {
        match kind {
            Principal::Owner | Principal::Delegate(_) => factory
                .mint_capability_mailbox(
                    ActorId::new(1).unwrap(),
                    MailboxId::new(2).unwrap(),
                    "a@example.org",
                    "localhost",
                )
                .await
                .unwrap(),
            Principal::Impersonated | Principal::Agent => attributed_owner(&factory, kind).await,
        }
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            principal = mint => principal,
            _ = peer => panic!("wire peer stopped before principal issuance"),
        }
    })
    .await
    .unwrap()
}

fn book() -> &'static AddressList<'static> {
    static BYTES: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
        [3_u32, 1, 32, 16, 0, 16, 16, 0x332b_b191, 32, 7, 1, 4]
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

#[derive(Clone, Copy, Debug)]
enum DeviceCase {
    Valid,
    Revoked,
    WipePending,
    Mismatched,
    InvalidId(&'static str),
    OtherTenant,
}

impl DeviceCase {
    fn binding(self) -> Binding<'static> {
        match self {
            Self::InvalidId(device_id) => Binding { device_id, ..GRANT },
            _ => GRANT,
        }
    }
}

struct Store {
    principal: MailboxPrincipal,
    grant_actor: ActorId,
    issued: Generation,
    device_case: DeviceCase,
    current: Arc<AtomicU64>,
    session: Arc<Mutex<mapi::Session<'static>>>,
}

impl Store {
    async fn new() -> Self {
        let principal = mailbox_principal(Principal::Owner).await;
        Self {
            grant_actor: principal.actor(),
            issued: principal.generation(),
            device_case: DeviceCase::Valid,
            current: Arc::new(AtomicU64::new(principal.generation().0)),
            session: Arc::new(Mutex::new(mapi::Session::new(&principal, scope()).unwrap())),
            principal,
        }
    }
}

struct Host {
    principal: MailboxPrincipal,
    key: AuthorityKey,
    credential_id: String,
    issued_at: u64,
    expires_at: u64,
    evicted: bool,
    current: Arc<AtomicU64>,
    session: Arc<Mutex<mapi::Session<'static>>>,
    book: PublishedBook<'static>,
    oab: OabHandler<'static>,
    state: DeviceState,
    device: Device<'static>,
    device_case: DeviceCase,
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
            let mut device = Device::new(
                if matches!(self.device_case, DeviceCase::Mismatched) {
                    Binding {
                        enrollment_generation: Generation(3),
                        ..GRANT
                    }
                } else {
                    self.device_case.binding()
                },
                POLICY,
            )
            .unwrap();
            if matches!(self.device_case, DeviceCase::WipePending) {
                device.provisioner.request_wipe();
            }
            let host = Host {
                principal: self.principal.clone(),
                key,
                credential_id: claims["jti"].as_str()?.to_owned(),
                issued_at: claims["iat"].as_u64()?,
                expires_at: claims["exp"].as_u64()?,
                evicted: false,
                current: self.current.clone(),
                session: self.session.clone(),
                book: PublishedBook::new(1, book()),
                oab: OabHandler::new(true, book()),
                state: DeviceState::default(),
                device,
                device_case: self.device_case,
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
    fn exchange_auth(&mut self, protocol: ExchangeProtocol) -> Option<ExchangeAuth<'_>> {
        let mut auth = exchange_auth::bearer(protocol, 1, self.live(), "live-session");
        let session = auth.session.as_mut()?;
        session.session_id = &self.credential_id;
        session.token_issued_at = self.issued_at;
        session.expires_at = self.expires_at;
        let evicted = &mut self.evicted;
        auth.evict = Box::new(move || *evicted = true);
        Some(auth)
    }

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
                internal: Endpoints {
                    server: "inside.example.org",
                    ews_url: "https://inside.example.org/EWS/Exchange.asmx",
                    oab_url: "https://inside.example.org/OAB/",
                    mapi_mail_store_url: "https://inside.example.org/mapi/emsmdb/",
                    mapi_address_book_url: "https://inside.example.org/mapi/nspi/",
                },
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
        let binding = self.device_case.binding();
        let mailbox = AuthenticatedMailbox {
            owner: binding.owner,
            sender: "a@example.org",
        };
        Some((
            binding,
            eas_dispatch::Session {
                device: &mut self.device,
                live_binding: (!matches!(self.device_case, DeviceCase::Revoked)).then_some(binding),
                evidence: EVIDENCE,
                minimum_version: VersionFloor::Modern(ProtocolVersion::V16_1),
                sender: mailbox.sender,
                send_grant: SendGrant::authorize(mailbox, &self.principal),
                folder_key: SyncKey(1),
                folders: &[],
                gal_scope: matches!(self.device_case, DeviceCase::OtherTenant).then_some(
                    GalScope {
                        tenant_id: 2,
                        abp_id: 7,
                    },
                ),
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
        live_scope: mapi::Scope<'a>,
        op: mapi::Operation<'a>,
    ) -> AuthFuture<'a, Result<mapi::Reply<'static>, mapi::DispatchError>> {
        Box::pin(async move {
            assert_eq!(p, &self.principal);
            assert_eq!(self.key, self.live());
            assert!(live_scope == scope());
            let reply = match op {
                mapi::Operation::Directory(input) => return exchange_nspi::reply(input),
                mapi::Operation::Connect(mapi_http::Request::Connect {
                    default_code_page: 65001,
                    ..
                }) => return Ok(mapi_gateway::connect()),
                mapi::Operation::Execute {
                    requests, handles, ..
                } => return mapi_gateway::logon(requests, handles),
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
    fn mailbox_scope(&self, _: &MailboxPrincipal) -> Option<MailboxScope> {
        let scope = self.directory()?.scope;
        Some(MailboxScope {
            tenant_id: scope.tenant_id,
            mailbox: scope.mailbox,
        })
    }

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
    ) -> Result<batch::BatchResults, DispatchError> {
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
                    let claims = json!({
                        "active": valid, "aud": "mailserver-gateway", "token_type": "Bearer",
                        "scope": "fixture", "sub": "1", "jti": "live-session",
                        "iat": 100, "exp": u64::MAX,
                    });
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

fn context() -> RequestContext {
    RequestContext {
        identity: setjoin_authz::clientip::ClientIdentity {
            client_ip: Ipv4Addr::LOCALHOST.into(),
            proto: "http",
        },
    }
}

async fn start_gateway(provider: Arc<ServiceExchangeHostProvider<Store>>) -> Server {
    Server::start(crate::exchange_protocols::BoundProvider::Explicit(provider)).await
}

async fn start_dispatch(provider: Arc<ServiceExchangeHostProvider<Store>>) -> Server {
    Server::start(crate::exchange_protocols::BoundProvider::Service(provider)).await
}

async fn success(req: RequestBuilder) -> Bytes {
    let reply = req
        .header("x-request-id", "service-request")
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 200, "{}", reply.url());
    assert_eq!(reply.headers()["x-request-id"], "service-request");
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
        let server = start_gateway(Arc::new(ServiceExchangeHostProvider::new(auth, None))).await;
        for path in PATHS {
            let request = || server.request(Method::POST, path);
            for denied in [
                request().header(COOKIE, format!("access_token={}", authority.bearer)),
                // Standalone NTLM must stop before even a dispatch-only provider.
                request().header(AUTHORIZATION, "NTLM opaque"),
                request()
                    .bearer_auth(&authority.bearer)
                    .bearer_auth(&authority.bearer),
            ] {
                let reply = denied.send().await.unwrap();
                assert_eq!(reply.status(), 401, "{path}");
                assert!(reply.headers().contains_key(WWW_AUTHENTICATE));
            }
            let dispatch_only = matches!(path, EAS | OAB | REFS | LFS);
            for scheme in ["Negotiate", "Basic"] {
                let reply = request()
                    .header(AUTHORIZATION, format!("{scheme} {}", token()))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    reply.status(),
                    if dispatch_only { 403 } else { 401 },
                    "{path}"
                );
                assert_eq!(
                    reply.headers().contains_key(WWW_AUTHENTICATE),
                    !dispatch_only
                );
            }
            assert_eq!(
                request()
                    .bearer_auth(&authority.bearer)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                if dispatch_only { 403 } else { status },
                "{path}"
            );
        }
        server.shutdown().await;
    }
    // One Bearer introspection for each gateway path with an authority.
    assert_eq!(authority.calls.load(Ordering::SeqCst), 6);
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
    revoked.device_case = DeviceCase::Revoked;
    for (store, path) in [(wrong_actor, REFS), (zero, REFS), (revoked, EAS)] {
        let server = start_dispatch(Arc::new(ServiceExchangeHostProvider::new(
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
async fn eas_send_grant_requires_owner_or_send_as() {
    let mailbox = AuthenticatedMailbox {
        owner: GRANT.owner,
        sender: "a@example.org",
    };
    for (kind, allowed) in [
        (Principal::Owner, true),
        (Principal::Delegate("send_as"), true),
        (Principal::Delegate("full_access"), false),
        (Principal::Delegate("send_on_behalf"), false),
        (Principal::Delegate("read"), false),
    ] {
        let principal = mailbox_principal(kind).await;
        assert_eq!(
            SendGrant::authorize(mailbox, &principal).is_some(),
            allowed,
            "{kind:?}"
        );
    }
}

#[tokio::test]
async fn eas_send_grant_rejects_invalid_tenant_and_mismatched_principal() {
    let principal = mailbox_principal(Principal::Owner).await;
    for owner in [
        Owner {
            tenant_id: 0,
            ..GRANT.owner
        },
        Owner {
            tenant_id: -1,
            ..GRANT.owner
        },
        Owner {
            user_id: 9,
            ..GRANT.owner
        },
        Owner {
            mailbox_id: 9,
            ..GRANT.owner
        },
    ] {
        let mailbox = AuthenticatedMailbox {
            owner,
            sender: "a@example.org",
        };
        assert!(SendGrant::authorize(mailbox, &principal).is_none());
    }
}

#[tokio::test]
async fn eas_dispatch_requires_direct_owner_and_matching_device() {
    let authority = Authority::start().await;
    let server_for = |store| {
        start_dispatch(Arc::new(ServiceExchangeHostProvider::new(
            Some(authority.remote.clone()),
            Some(Arc::new(store)),
        )))
    };
    // A valid OPTIONS request succeeds without reading a body, so a 403
    // cannot be explained by an invalid command, version or policy key.
    let path = "/Microsoft-Server-ActiveSync";
    for kind in [
        Principal::Owner,
        Principal::Delegate("manage_calendar"),
        Principal::Delegate("full_access"),
        Principal::Impersonated,
        Principal::Agent,
    ] {
        let mut store = Store::new().await;
        let principal = mailbox_principal(kind).await;
        assert_eq!(principal.actor(), store.grant_actor);
        assert_eq!(principal.generation(), store.issued);
        assert_eq!(principal.mailbox().get(), GRANT.owner.mailbox_id);
        assert_eq!(
            principal.require_read().is_ok(),
            !matches!(kind, Principal::Delegate("manage_calendar"))
        );
        assert_eq!(
            principal.require_owner().is_ok(),
            !matches!(kind, Principal::Delegate(_))
        );
        store.principal = principal;
        let server = server_for(store).await;
        let reply = server
            .request(Method::OPTIONS, path)
            .bearer_auth(&authority.bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(
            reply.status(),
            if matches!(kind, Principal::Owner) {
                200
            } else {
                403
            },
            "{kind:?}"
        );
        server.shutdown().await;
    }
    for case in [
        DeviceCase::Mismatched,
        DeviceCase::InvalidId(""),
        DeviceCase::InvalidId("phone-7"),
        DeviceCase::InvalidId("123456789012345678901234567890123"),
        DeviceCase::OtherTenant,
    ] {
        let mut store = Store::new().await;
        store.device_case = case;
        let server = server_for(store).await;
        let reply = server
            .request(Method::OPTIONS, path)
            .bearer_auth(&authority.bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 403, "{case:?}");
        server.shutdown().await;
    }
    // State::WipePending must pass checked_device so EasDispatchService can
    // deny data commands (Ping) while still delivering MS-ASPROV RemoteWipe.
    {
        let mut store = Store::new().await;
        store.device_case = DeviceCase::WipePending;
        let server = server_for(store).await;
        let ping_body: Vec<u8> = b"\x03\x01\x6a\0\0\x0d\x45\x48\x0360\0\x01\x01".to_vec();
        let ping = server
            .request(Method::POST, &format!("{path}?Cmd=Ping&DeviceId=Phone7"))
            .bearer_auth(&authority.bearer)
            .header(CONTENT_TYPE, "application/vnd.ms-sync.wbxml")
            .header("MS-ASProtocolVersion", "16.1")
            .header("X-MS-PolicyKey", "5")
            .body(ping_body)
            .send()
            .await
            .unwrap();
        assert_eq!(ping.status(), 403, "WipePending Ping must be denied");
        let prov_body = provision::Request::RequestPolicy.encode().unwrap();
        let prov = server
            .request(
                Method::POST,
                &format!("{path}?Cmd=Provision&DeviceId=Phone7"),
            )
            .bearer_auth(&authority.bearer)
            .header(CONTENT_TYPE, "application/vnd.ms-sync.wbxml")
            .header("MS-ASProtocolVersion", "16.1")
            .body(prov_body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            prov.status(),
            200,
            "WipePending Provision must deliver RemoteWipe"
        );
        let bytes = prov.bytes().await.unwrap();
        assert_eq!(
            provision::Response::decode(&bytes),
            Ok(provision::Response::RemoteWipe)
        );
        server.shutdown().await;
    }
    authority.shutdown().await;
}

fn check_discovery_xml(pox: &str, soap: &str, published: PublishedProtocols) {
    assert!(pox.contains("<AutoDiscoverSMTPAddress>a@example.org</AutoDiscoverSMTPAddress>"));
    assert!(soap.contains("<Name>AutoDiscoverSMTPAddress</Name><Value>a@example.org</Value>"));
    for (network, kind, server) in [
        ("Internal", "EXCH", "inside.example.org"),
        ("External", "EXPR", "mail.example.org"),
    ] {
        assert_eq!(
            pox.contains(&format!("<Type>{kind}</Type><Server>{server}</Server>")),
            published.ews || published.oab
        );
        let ews = format!("https://{server}/EWS/Exchange.asmx");
        let oab = format!("https://{server}/OAB/");
        assert_eq!(
            pox.contains(&format!("<ASUrl>{ews}</ASUrl>")),
            published.ews
        );
        for (setting, url, enabled) in [
            ("EwsUrl", ews, published.ews),
            ("OABUrl", oab, published.oab),
        ] {
            assert_eq!(
                pox.contains(&format!("<{setting}>{url}</{setting}>")),
                enabled
            );
            assert_eq!(pox.contains(&url), enabled);
            assert_eq!(soap.contains(&url), enabled);
            let name = format!("{network}{setting}");
            assert_eq!(
                soap.contains(&format!("<Name>{name}</Name><Value>{url}</Value>")),
                enabled
            );
            assert_eq!(
                soap.contains(&format!("<ErrorCode>InvalidSetting</ErrorCode><ErrorMessage>Unsupported setting.</ErrorMessage><SettingName>{name}</SettingName>")),
                !enabled
            );
        }
        for path in ["emsmdb", "nspi"] {
            let url = format!("https://{server}/mapi/{path}/");
            assert_eq!(pox.contains(&url), published.mapi_http);
            assert_eq!(
                pox.contains(&format!("<{network}Url>{url}</{network}Url>")),
                published.mapi_http
            );
        }
    }
    assert_eq!(
        pox.contains(r#"<Protocol Type="mapiHttp""#),
        published.mapi_http
    );
    assert!(!soap.contains("/mapi/"));
}

#[tokio::test]
async fn autodiscover_intersects_routes_and_mailbox_policy_across_dispatch_paths() {
    use crate::exchange_protocols::{dispatch, BoundProvider};
    use setjoin_http_adapters::autodiscover_handler::{AliasDirectory, DiscoveryPolicy};

    struct Aliases(AtomicU64);
    impl AliasDirectory for Aliases {
        fn lookup<'a>(&'a self, targets: &'a [String]) -> AuthFuture<'a, Option<Vec<String>>> {
            assert_eq!(targets, ["sales+uk@EXAMPLE.ORG"]);
            self.0.fetch_add(1, Ordering::Relaxed);
            Box::pin(async { Some(vec!["sales+uk@example.org".to_owned()]) })
        }
    }

    let authority = Authority::start().await;
    let store = Arc::new(Store::new().await);
    let key = AuthorityKey {
        actor: store.principal.actor(),
        scope: ResourceScope::Mailbox(store.principal.mailbox()),
        generation: store.principal.generation(),
    };
    let provider = Arc::new(ServiceExchangeHostProvider::new(
        Some(authority.remote.clone()),
        Some(store),
    ));
    let mut ctx = context();
    ctx.identity.proto = "https";
    let none = PublishedProtocols::default();
    let all = PublishedProtocols::ALL;
    let ews = PublishedProtocols { ews: true, ..none };
    let oab = PublishedProtocols { oab: true, ..none };
    let mapi = PublishedProtocols {
        mapi_http: true,
        ..none
    };
    let ews_oab = PublishedProtocols {
        mapi_http: false,
        ..all
    };
    let ews_mapi = PublishedProtocols { oab: false, ..all };
    let oab_mapi = PublishedProtocols { ews: false, ..all };

    for (entry, binding) in [
        ("provider", Some(BoundProvider::Explicit(provider.clone()))),
        ("service", Some(BoundProvider::Service(provider.clone()))),
        ("direct", None),
    ] {
        let run = async |router: &ExchangeProtocolRouter, mut request: Request<Body>| {
            request.headers_mut().insert(
                AUTHORIZATION,
                format!("Bearer {}", authority.bearer).parse().unwrap(),
            );
            request
                .headers_mut()
                .insert("host", "untrusted.example.net".parse().unwrap());
            request
                .headers_mut()
                .insert("x-request-id", "discovery".parse().unwrap());
            let reply = match &binding {
                Some(binding) => dispatch(router, binding, None, request, &ctx).await,
                None => provider
                    .dispatch(router, request, &ctx, "discovery")
                    .await
                    .ok()
                    .unwrap(),
            };
            assert_eq!(reply.headers()["x-request-id"], "discovery");
            assert!(!reply.headers().contains_key(hyper::header::ALLOW));
            reply
        };
        let disabled = ExchangeProtocolRouter::new(ProtocolSurfaceFlags {
            autodiscover: false,
            ..ProtocolSurfaceFlags::ALL
        });
        let before = authority.calls.load(Ordering::SeqCst);
        for path in ["/Autodiscover/Autodiscover.xml", SOAP, JSON, JSON_PATH] {
            let reply = run(
                &disabled,
                Request::delete(path).body(Body::default()).unwrap(),
            )
            .await;
            assert_eq!(reply.status(), 404, "{entry} {path}");
            assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
            assert!(!reply.headers().contains_key("x-soap-enabled"));
            assert!(!reply.headers().contains_key("x-oauth-enabled"));
            assert!(reply
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty());
        }
        assert_eq!(authority.calls.load(Ordering::SeqCst), before);

        let stale = Request::get(JSON)
            .extension(DiscoveryPolicy {
                authority: AuthorityKey {
                    generation: Generation(key.generation.0 + 1),
                    ..key
                },
                published: all,
                aliases: Arc::new(Aliases(AtomicU64::new(0))),
            })
            .body(Body::default())
            .unwrap();
        let reply = run(
            &ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL),
            stale,
        )
        .await;
        assert_eq!(reply.status(), 401, "{entry}");
        assert!(reply
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());

        for (routes, backend, expected) in [
            (none, None, none),
            (ews, None, ews),
            (oab, None, oab),
            (mapi, None, mapi),
            (all, None, all),
            (none, Some(all), none),
            (all, Some(none), none),
            (ews_oab, Some(ews_mapi), ews),
            (oab_mapi, Some(ews_oab), oab),
            (ews_mapi, Some(oab_mapi), mapi),
        ] {
            let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags {
                autodiscover: true,
                ews: routes.ews,
                oab: routes.oab,
                mapi_http: routes.mapi_http,
                eas: true,
                ..Default::default()
            });
            let aliases = Arc::new(Aliases(AtomicU64::new(0)));
            let email = if backend.is_some() {
                "sales+uk@EXAMPLE.ORG"
            } else {
                "a@example.org"
            };
            let send = async |path: &str, xml: Option<&str>, enabled: bool| {
                let mut request = match xml {
                    Some(xml) => Request::post(path)
                        .header(CONTENT_TYPE, "text/xml")
                        .body(full(xml.as_bytes().to_vec())),
                    None => Request::get(path).body(Body::default()),
                }
                .unwrap();
                if let Some(published) = backend {
                    request.extensions_mut().insert(DiscoveryPolicy {
                        authority: key,
                        published,
                        aliases: aliases.clone(),
                    });
                }
                let reply = run(&router, request).await;
                assert_eq!(
                    reply.status(),
                    if enabled { 200 } else { 404 },
                    "{entry} {path} {routes:?} {backend:?}"
                );
                assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
                let bytes = reply.into_body().collect().await.unwrap().to_bytes();
                let body = String::from_utf8(bytes.to_vec()).unwrap();
                assert_eq!(body.is_empty(), !enabled);
                assert!(!body.contains("untrusted.example.net"));
                assert_eq!(
                    aliases.0.swap(0, Ordering::Relaxed),
                    if enabled && backend.is_some() { 2 } else { 0 }
                );
                body
            };
            let pox = format!("<Autodiscover><Request><EMailAddress>{email}</EMailAddress>\
                <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a\
                </AcceptableResponseSchema></Request></Autodiscover>");
            let soap = build_get_user_settings_request(
                email,
                "https://mail.example.org/Autodiscover/Autodiscover.svc",
            )
            .unwrap();
            let pox = send("/Autodiscover/Autodiscover.xml", Some(&pox), true).await;
            let soap = send(SOAP, Some(&soap), true).await;
            check_discovery_xml(&pox, &soap, expected);
            let address = email.replace('+', "%2B").replace('@', "%40");
            for (protocol, enabled, path) in [
                ("EWS", expected.ews, "EWS/Exchange.asmx"),
                ("OAB", expected.oab, "OAB/"),
                ("MapiHttp", expected.mapi_http, "mapi/emsmdb/"),
                ("ActiveSync", false, ""),
                ("Autodiscoverv1", true, "autodiscover/autodiscover.xml"),
            ] {
                for uri in [
                    format!("/Autodiscover/Autodiscover.json?Email={address}&Protocol={protocol}"),
                    format!("/autodiscover/autodiscover.json/v1.0/{address}?Protocol={protocol}"),
                ] {
                    let body = send(&uri, None, enabled).await;
                    if enabled {
                        assert_eq!(
                            serde_json::from_str::<Value>(&body).unwrap(),
                            json!({
                                "Protocol": protocol, "Url": format!("https://mail.example.org/{path}")
                            })
                        );
                    }
                }
            }
        }
    }
    authority.shutdown().await;
}

async fn check_discovery_and_ews(server: &Server, bearer: &str) {
    for (path, protocol, url) in [
        (JSON, "EWS", "https://mail.example.org/EWS/Exchange.asmx"),
        (
            JSON_PATH,
            "MapiHttp",
            "https://mail.example.org/mapi/emsmdb/",
        ),
    ] {
        let reply = server
            .request(Method::GET, path)
            .bearer_auth(bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 200, "{path}");
        assert_eq!(reply.headers()[CONTENT_TYPE], "application/json");
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.bytes().await.unwrap()).unwrap(),
            json!({"Protocol": protocol, "Url": url})
        );
    }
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
            server
                .request(Method::POST, path)
                .bearer_auth(bearer)
                .header(CONTENT_TYPE, "text/xml")
                .body(xml.to_owned()),
        )
        .await;
        assert!(std::str::from_utf8(&body).unwrap().contains(expected));
    }
}

async fn check_mapi(server: &Server, bearer: &str, chunked: bool) {
    let post = || server.request(Method::POST, NSPI).bearer_auth(bearer);
    for (req, expected) in exchange_nspi::handshake(post) {
        let reply = req.send().await.unwrap();
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.headers()[CONTENT_TYPE], mapi_http::CONTENT_TYPE);
        assert_eq!(reply.headers()["x-responsecode"], "0");
        let body = reply.bytes().await.unwrap();
        assert_eq!(body.strip_prefix(b"DONE\r\n\r\n"), Some(expected));
    }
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
        let request = server
            .request(Method::POST, MAPI)
            .bearer_auth(bearer)
            .header(CONTENT_TYPE, mapi_http::CONTENT_TYPE)
            .header("x-requesttype", kind)
            .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
            .header("x-requestid", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
            .header("x-clientapplication", "Outlook/16.0.1234.5678");
        let request = if chunked {
            // Unknown length forces HTTP/1.1 chunk framing. The inner
            // EMSMDB adapter rejects any forwarded Transfer-Encoding.
            let (mut sender, body) = http_body_util::channel::Channel::<Bytes>::new(1);
            sender.send_data(Bytes::from(frame)).await.unwrap();
            drop(sender);
            request
                .version(hyper::Version::HTTP_11)
                .header(TRANSFER_ENCODING, "chunked")
                .body(reqwest::Body::wrap(body))
        } else {
            request.body(frame)
        };
        let body = success(request).await;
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
}

#[test]
fn mapi_denials_are_distinct_from_unsupported_requests_and_limits() {
    use mapi_http::Error;
    for status in [
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        assert_eq!(mapi_error(status), Error::InvalidStatus);
    }
    assert_eq!(
        mapi_error(StatusCode::METHOD_NOT_ALLOWED),
        Error::UnsupportedRequestType
    );
    assert_eq!(
        mapi_error(StatusCode::UNSUPPORTED_MEDIA_TYPE),
        Error::InvalidHeader
    );
    assert_eq!(
        mapi_error(StatusCode::PAYLOAD_TOO_LARGE),
        Error::LimitExceeded
    );
    assert_eq!(
        mapi_error(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE),
        Error::LimitExceeded
    );
}

#[tokio::test]
async fn gateway_rechecks_the_admitted_session_and_grant_before_dispatch() {
    let authority = Authority::start().await;
    let provider = ServiceExchangeHostProvider::new(
        Some(authority.remote.clone()),
        Some(Arc::new(Store::new().await)),
    );
    let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL);
    let mut ctx = context();
    ctx.identity.proto = "https";
    let changes: &[fn(&mut Host)] = &[
        |host| host.expires_at = 101,
        |host| host.credential_id = "another-session".into(),
        |host| {
            host.current.fetch_add(1, Ordering::SeqCst);
        },
    ];
    for change in changes {
        let mut request = Request::post(EWS)
            .header(AUTHORIZATION, format!("Bearer {}", authority.bearer))
            .body(full(Vec::new()))
            .unwrap();
        let grant = provider
            .admit(Endpoint::Ews, request.headers(), &ctx)
            .await
            .ok()
            .unwrap();
        request.extensions_mut().insert(grant.authenticated);
        let mut host = GatewayHost {
            grant,
            endpoint: Endpoint::Ews,
            headers: request.headers().clone(),
            ctx: ctx.clone(),
        };
        assert!(host.exchange_auth(ExchangeProtocol::Autodiscover).is_none());
        change(&mut host.grant.host);
        let reply = router.dispatch(request, &ctx, "fixture", &mut host).await;
        assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
        assert!(reply.headers().contains_key(WWW_AUTHENTICATE));
        assert!(host.grant.host.evicted);
    }
    authority.shutdown().await;
}

#[tokio::test]
async fn gateway_rejects_dispatch_only_endpoints_and_accepts_chunked_mapi() {
    let authority = Authority::start().await;
    let provider = Arc::new(ServiceExchangeHostProvider::new(
        Some(authority.remote.clone()),
        Some(Arc::new(Store::new().await)),
    ));
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        format!("Bearer {}", authority.bearer).parse().unwrap(),
    );
    let ctx = context();
    for endpoint in [
        Endpoint::Eas,
        Endpoint::Oab("oab.xml"),
        Endpoint::InfoRefs(MOUNT),
        Endpoint::LfsBatch(MOUNT),
    ] {
        assert!(
            matches!(
                provider.authenticate(endpoint, &headers, &ctx).await,
                Err(Forbidden)
            ),
            "{endpoint:?}"
        );
    }
    assert_eq!(authority.calls.load(Ordering::SeqCst), 0);

    let grant = provider
        .admit(Endpoint::Mapi, &headers, &ctx)
        .await
        .ok()
        .unwrap();
    headers.insert(TRANSFER_ENCODING, "chunked".parse().unwrap());
    headers.insert(CONTENT_LENGTH, "99".parse().unwrap());
    let post = GatewayHost {
        grant,
        endpoint: Endpoint::Mapi,
        headers,
        ctx,
    }
    .post(MAPI, vec![1]);
    assert!(!post.headers().contains_key(TRANSFER_ENCODING));
    assert!(!post.headers().contains_key(CONTENT_LENGTH));
    assert!(post.headers().contains_key(AUTHORIZATION));

    let server = start_gateway(provider).await;
    check_discovery_and_ews(&server, &authority.bearer).await;
    check_mapi(&server, &authority.bearer, true).await;
    server.shutdown().await;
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
    let server = start_dispatch(provider).await;
    let request = |path| {
        server
            .request(
                if matches!(path, JSON | JSON_PATH | OAB | REFS) {
                    Method::GET
                } else {
                    Method::POST
                },
                path,
            )
            .bearer_auth(&authority.bearer)
    };
    check_discovery_and_ews(&server, &authority.bearer).await;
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

    check_mapi(&server, &authority.bearer, false).await;
    let manifest = success(request(OAB)).await;
    assert!(std::str::from_utf8(&manifest).unwrap().contains("Full.lzx"));
    assert_eq!(
        success(request(REFS)).await.as_ref(),
        b"000eversion 2\n000cls-refs\n000afetch\n0019object-format=sha256\n0000"
    );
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
    // Extra calls for QueryRows, Unbind, Disconnect and the unknown Git mount.
    assert_eq!(
        authority.calls.load(Ordering::SeqCst),
        3 * PATHS.len() as u64 + 4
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
    let ctx = context();
    for path in [JSON, JSON_PATH] {
        let request = Request::post(path)
            .header(AUTHORIZATION, format!("Bearer {}", authority.bearer))
            .body(full(vec![]))
            .unwrap();
        let reply = provider
            .dispatch(&router, request, &ctx, "fixture")
            .await
            .ok()
            .unwrap();
        assert_eq!(reply.status(), 405, "{path}");
        assert_eq!(reply.headers()[hyper::header::ALLOW], "GET");
    }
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
        assert_eq!(reply.headers()["x-request-id"], "fixture");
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
