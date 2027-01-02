//! #1530 / #1526. Clean-room ARCH-048 1–6, using hand-authored Open Spec
//! requests in process. Outlook2024Ltsc names the target profile only.
//! Ex2019Lab covers the setjoind gateway, Rust HTTP services and disposable
//! PG17. The fixture supplies session lookup, directory and mailbox callbacks,
//! inline MIME storage and the transport handoff to the iTIP reducers.
//! There is no client binary, external AD, SMTP transport or network listener.
//! ExSeCu1 and CustomerAcceptance still need independent Windows Outlook 2024
//! LTSC, Android Outlook, iOS Outlook and separate iOS Mail probe wire runs.
#![forbid(unsafe_code)]

#[path = "support/exchange_auth.rs"]
mod exchange_auth;
// Same mount as exchange_se_conformance, without a server binary dependency.
#[path = "../../../bins/setjoind/src/exchange_gateway.rs"]
mod gateway;

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::panic::{resume_unwind, AssertUnwindSafe};
use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use futures_util::FutureExt;
use http_body_util::{BodyExt, Full};
use hyper::{header, HeaderMap, Request, Response, StatusCode};
use serde_json::{json, Value};
use setjoin_authz::{
    auth_authority::AuthFuture,
    principals::{MailboxPrincipal, MutateCapability, PrincipalError, TxFactory},
};
use setjoin_conformance::{fixture, harness};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{ActorId, Generation, MailboxId},
};
use setjoin_http_adapters::{
    eas_attachment_fetch_adapter as attachment,
    eas_handler::MailboxCommand,
    ews_batch_item_ops_adapter as batch, ews_delegate_ops_adapter as delegate,
    ews_dispatch::{EwsDispatchService, EwsHost, MailboxScope},
    ews_folder_perms_adapter as folder,
    ews_oof_adapter::{DispatchError, EwsRequest},
    ews_streaming_notify_adapter as streaming,
    exchange_evidence_bundle::{
        verify_artifact_and_build_cell, verify_bundle, EvidenceError, EvidenceProvenance,
        EvidenceRecord, EvidenceTopology, ExpectedRelease, RevocationObservation,
    },
    exchange_ga_scorecard::{
        CellOutcome, ExchangeClient, ExchangeProtocol, Journey, Scorecard, ScorecardCell,
    },
    exchange_protocol_router::{
        EasSession, Endpoint, ExchangeAuth, ExchangeProtocolRouter, ProtocolHost,
    },
    mapi_dispatch as transport,
    mapi_http_handler::ValidatedRequest,
    oab_handler::OabHandler,
    Body, ClientIdentity, RequestContext,
};
use setjoin_http_wire::{
    autodiscover::{Endpoints, Settings},
    eas_attachment_fetch::{Attachment, FetchPlan},
    eas_sync::{DeviceState, PolicyKey, Provision, ProvisionResponse, SyncKey},
    ews_batch_item_ops as items,
    ews_conversation::FolderId,
    ews_create_item as item, ews_delegate_ops as delegates,
    ews_soap::Operation,
    mapi_http as mapi, mapi_nspi as nspi, response,
    wbxml::{self, Element, Node},
    xml_escape,
};
use setjoin_identity::exchange_auth_profile::ExchangeProtocol as AuthProtocol;
use setjoin_mailboxes::oab_v4::{AddressList, Download};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, OwnedMutexGuard};
use tokio_postgres::Client;

const POX: &str = "/Autodiscover/Autodiscover.xml";
const EWS: &str = "/EWS/Exchange.asmx";
const BEARER: &str = r#"Bearer realm="mailserver""#;
const DN: &str = "/o=Lab/cn=Recipients/cn=Owner";
const SERVICES: Endpoints<'static> = Endpoints {
    server: "mail.example.org",
    ews_url: "https://mail.example.org/EWS/Exchange.asmx",
    oab_url: "https://mail.example.org/OAB/",
    mapi_mail_store_url: "https://mail.example.org/mapi/emsmdb/",
    mapi_address_book_url: "https://mail.example.org/mapi/nspi/",
};

// [MS-OXOAB] uncompressed full revision, as in oab_handler.
static BOOK: AddressList<'static> = AddressList {
    abp_id: 7,
    id: "team",
    dn: "/o=Lab",
    name: "Team",
    full: Download {
        abp_id: 7,
        seq: 3,
        filename: "full.lzx",
        bytes: &[
            3, 0, 0, 0, 1, 0, 0, 0, 32, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 16, 0, 0, 0,
            // Stored block CRC 0x332b_b191 over little-endian words [32, 7, 1, 4].
            0x91, 0xb1, 0x2b, 0x33, 32, 0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0,
        ],
    },
    diffs: &[],
};

fn context() -> RequestContext {
    RequestContext {
        identity: ClientIdentity {
            client_ip: Ipv4Addr::LOCALHOST.into(),
            proto: "https",
        },
    }
}

fn body(data: impl Into<Bytes>) -> Body {
    Full::new(data.into())
        .map_err(|never| match never {})
        .boxed()
}

fn post(path: &str, xml: String) -> Request<Body> {
    Request::post(path)
        .header(header::CONTENT_TYPE, "text/xml; charset=utf-8")
        .header(header::CONTENT_LENGTH, xml.len())
        .body(body(xml))
        .unwrap()
}

fn envelope(operation: &str) -> String {
    format!(
        "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
        xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
        xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
        <s:Body>{operation}</s:Body></s:Envelope>"
    )
}

async fn success(reply: Response<Body>) -> Bytes {
    assert_eq!(reply.status(), StatusCode::OK);
    assert!(!reply.headers().contains_key(header::WWW_AUTHENTICATE));
    let bytes = reply.into_body().collect().await.unwrap().to_bytes();
    assert!(!bytes.is_empty());
    bytes
}

async fn denial(reply: Response<Body>, expected: StatusCode) -> u16 {
    assert_eq!(reply.status(), expected);
    let status = reply.status().as_u16();
    for name in [
        header::ALLOW,
        header::SET_COOKIE,
        header::LOCATION,
        header::ETAG,
        header::CONTENT_TYPE,
    ] {
        assert!(!reply.headers().contains_key(name));
    }
    assert!(reply
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .is_empty());
    status
}

fn authority(p: &MailboxPrincipal) -> AuthorityKey {
    AuthorityKey {
        actor: p.actor(),
        scope: ResourceScope::Mailbox(p.mailbox()),
        generation: p.generation(),
    }
}

struct Partnership {
    device: DeviceState,
    // Host data cursor, indexed by the last key issued by the EAS handler.
    checkpoint: (SyncKey, i64),
}

struct Lab {
    db: Arc<Client>,
    tx: TxFactory,
    account: fixture::Account,
    principal: MailboxPrincipal,
    email: String,
    credential: header::HeaderValue,
    router: ExchangeProtocolRouter,
    partnership: Arc<Mutex<Partnership>>,
    policy: PolicyKey,
    scope: transport::Scope<'static>,
    session: Arc<Mutex<transport::Session<'static>>>,
}

async fn address(db: &Client, a: &fixture::Account) -> String {
    db.query_one(
        "SELECT email::text FROM mailboxes WHERE id=$1 AND user_id=$2",
        &[&a.mailbox, &a.user],
    )
    .await
    .unwrap()
    .get(0)
}

impl Lab {
    async fn new(db: Arc<Client>, tx: TxFactory, account: fixture::Account) -> Self {
        let email = address(&db, &account).await;
        let principal = tx
            .mint_capability_mailbox(
                ActorId::new(account.user).unwrap(),
                MailboxId::new(account.mailbox).unwrap(),
                &email,
                &context().identity.client_ip.to_string(),
            )
            .await
            .unwrap();
        let id: String = db.query_one(
            "INSERT INTO sessions(user_id,expires_at) VALUES($1,now()+interval '1 hour') RETURNING id",
            &[&account.user]).await.unwrap().get(0);
        let mut credential = header::HeaderValue::from_str(&format!("Bearer {id}")).unwrap();
        credential.set_sensitive(true);
        Self::bound(db, tx, account, principal, email, credential)
    }

    fn transport_scope(tenant: i64, mailbox: MailboxId) -> transport::Scope<'static> {
        transport::Scope {
            context: nspi::SessionContext::new(
                tenant,
                "team",
                i128::from(mailbox.get()).to_le_bytes(),
            )
            .unwrap(),
            abp_id: BOOK.abp_id,
        }
    }

    // Separate device and bound NSPI session per mailbox, even when the
    // authenticated actor and the database session are the same.
    fn bound(
        db: Arc<Client>,
        tx: TxFactory,
        account: fixture::Account,
        principal: MailboxPrincipal,
        email: String,
        credential: header::HeaderValue,
    ) -> Self {
        let mut device = DeviceState::default();
        let ProvisionResponse::PolicyOffer(offer) =
            device.provision(Provision::RequestPolicy).unwrap()
        else {
            panic!("expected a policy offer")
        };
        let ProvisionResponse::Provisioned(policy) =
            device.provision(Provision::AckPolicy(offer)).unwrap()
        else {
            panic!("expected an active partnership")
        };
        let scope = Self::transport_scope(account.domain, principal.mailbox());
        let session = transport::Session::new(&principal, scope).unwrap();
        Self {
            db,
            tx,
            account,
            principal,
            email,
            credential,
            router: ExchangeProtocolRouter::new(
                gateway::parse_exchange_protocols(Some("autodiscover,ews,eas,mapi_http,oab"))
                    .unwrap(),
            ),
            partnership: Arc::new(Mutex::new(Partnership {
                device,
                checkpoint: (SyncKey(0), 0),
            })),
            policy,
            scope,
            session: Arc::new(Mutex::new(session)),
        }
    }

    async fn live(&self, mailbox: MailboxId) -> Option<MailboxPrincipal> {
        match self
            .tx
            .mint_capability_mailbox(
                self.principal.actor(),
                mailbox,
                &self.email,
                &context().identity.client_ip.to_string(),
            )
            .await
        {
            Ok(p) => Some(p),
            Err(PrincipalError::Forbidden(_) | PrincipalError::MailboxBlocked) => None,
            Err(_) => panic!("mailbox grant lookup failed"),
        }
    }

    async fn request(&self, mut req: Request<Body>) -> Response<Body> {
        req.headers_mut()
            .insert(header::AUTHORIZATION, self.credential.clone());
        gateway::dispatch(&self.router, self, req, &context()).await
    }

    async fn active(&self, credential: &header::HeaderValue) -> bool {
        let Some(id) = credential
            .to_str()
            .ok()
            .and_then(|v| v.strip_prefix("Bearer "))
        else {
            return false;
        };
        self.db
            .query_opt(
                "SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id
                 WHERE s.id=$1 AND s.user_id=$2 AND s.expires_at>now() AND u.enabled",
                &[&id, &self.account.user],
            )
            .await
            .unwrap()
            .is_some()
    }

    fn eas(&self, command: &str, bytes: Vec<u8>) -> Request<Body> {
        Request::post(format!("/Microsoft-Server-ActiveSync?Cmd={command}"))
            .header("MS-ASProtocolVersion", "16.1")
            .header("X-MS-PolicyKey", self.policy.0)
            .header(header::CONTENT_TYPE, "application/vnd.ms-sync.wbxml")
            .body(body(bytes))
            .unwrap()
    }
}

// The gateway owns routing and the HTTP refusals. Re-resolve the very same
// DB-generated session on every request, even for the already bound directory.
impl gateway::ExchangeHostProvider for Lab {
    fn authenticate<'a>(
        &'a self,
        endpoint: Endpoint<'a>,
        headers: &'a HeaderMap,
        _: &'a RequestContext,
    ) -> AuthFuture<'a, Result<gateway::ExchangeSession, gateway::ExchangeDenial>> {
        Box::pin(async move {
            use gateway::ExchangeDenial::{Forbidden, Unauthorized};
            if !self.active(&headers[header::AUTHORIZATION]).await {
                return Err(Unauthorized);
            }
            let p = self.live(self.principal.mailbox()).await.ok_or(Forbidden)?;
            let eas = if matches!(endpoint, Endpoint::Eas) {
                let guard = self.partnership.clone().lock_owned().await;
                let rows = self
                    .db
                    .query(
                        "SELECT m.id FROM messages m JOIN message_tags mt
                     ON (mt.message_id,mt.received_at)=(m.id,m.received_at)
                     WHERE m.mailbox_id=$1 AND mt.tag_id=$2 AND NOT m.is_deleted ORDER BY m.id",
                        &[&p.mailbox().get(), &self.account.label],
                    )
                    .await
                    .unwrap();
                let ids = rows
                    .iter()
                    .map(|r| r.get::<_, i64>(0).to_string())
                    .collect();
                Some((guard, ids))
            } else {
                None
            };
            Ok(gateway::ExchangeSession {
                authenticated: authority(&self.principal),
                current: authority(&p),
                host: Box::new(Host {
                    p,
                    db: self.db.clone(),
                    email: self.email.clone(),
                    eas,
                    scope: self.scope,
                    session: self.session.clone(),
                    book: OabHandler::new(true, &BOOK),
                }),
            })
        })
    }
}

struct Host {
    p: MailboxPrincipal,
    db: Arc<Client>,
    email: String,
    eas: Option<(OwnedMutexGuard<Partnership>, Vec<String>)>,
    scope: transport::Scope<'static>,
    session: Arc<Mutex<transport::Session<'static>>>,
    book: OabHandler<'static>,
}

impl ProtocolHost for Host {
    fn exchange_auth(
        &mut self,
        protocol: setjoin_identity::exchange_auth_profile::ExchangeProtocol,
    ) -> Option<ExchangeAuth<'_>> {
        Some(exchange_auth::bearer(
            protocol,
            self.scope.context.tenant_id(),
            authority(&self.p),
            "lab-session",
        ))
    }

    fn mailbox(&self) -> Option<&MailboxPrincipal> {
        Some(&self.p)
    }

    fn autodiscover(&self) -> Option<Settings<'_>> {
        Some(Settings {
            email: &self.email,
            display_name: "Lab",
            internal: SERVICES,
            external: SERVICES,
        })
    }

    fn oab(&self) -> Option<(&OabHandler<'_>, i64)> {
        Some((&self.book, self.scope.abp_id))
    }

    fn ews<'a>(
        &'a self,
        p: &'a MailboxPrincipal,
        op: Operation,
        bytes: Vec<u8>,
    ) -> AuthFuture<'a, Option<Response<Body>>> {
        Box::pin(async move {
            p.require_read().unwrap();
            Some(mail_read(&self.db, p, op, bytes).await)
        })
    }

    fn eas(&mut self) -> Option<EasSession<'_>> {
        let (guard, ids) = self.eas.as_mut()?;
        let ids = ids.as_slice();
        let Partnership { device, checkpoint } = &mut **guard;
        Some(EasSession {
            device,
            collections: &["lab"],
            execute: Box::new(move |op| match op {
                MailboxCommand::Ping {
                    heartbeat_seconds: 60,
                    ..
                } => Some(vec![field(13, 7, "1")]),
                MailboxCommand::Sync {
                    collection_id: "lab",
                    previous,
                    window,
                } => {
                    assert_eq!(previous, checkpoint.0);
                    let mut adds = Vec::new();
                    for id in ids {
                        let number = id.parse::<i64>().unwrap();
                        if number > checkpoint.1 {
                            adds.push(node(0, 7, vec![field(0, 13, id)]));
                            checkpoint.1 = number;
                        }
                    }
                    assert!(adds.len() <= window.window_size as usize);
                    checkpoint.0 = window.sync_key;
                    Some(vec![node(0, 22, adds)])
                }
                _ => panic!("unexpected EAS operation"),
            }),
        })
    }

    fn mapi<'a>(
        &'a self,
        p: &'a MailboxPrincipal,
        req: ValidatedRequest<'a>,
    ) -> AuthFuture<'a, Result<Vec<u8>, mapi::Error>> {
        Box::pin(async move {
            p.require_read().unwrap();
            assert!(matches!(
                req.frame.body,
                mapi::Request::Connect { user_dn: DN, .. }
            ));
            mapi::encode_response(&mapi::Frame {
                body: mapi::Response::Connect {
                    error_code: 0,
                    polls_max: 10,
                    retry_count: 3,
                    retry_delay: 5,
                    dn_prefix: "/o=Lab",
                    display_name: self.email.clone(),
                },
                auxiliary: vec![],
            })
        })
    }

    fn nspi(&self) -> Option<(AuthorityKey, transport::MapiBinding<'_>)> {
        Some((
            authority(&self.p),
            transport::MapiBinding {
                mailbox_dn: DN,
                scope: self.scope,
                session: &self.session,
            },
        ))
    }

    fn execute_nspi<'a>(
        &'a self,
        p: &'a MailboxPrincipal,
        scope: transport::Scope<'a>,
        request: nspi::Request,
    ) -> AuthFuture<'a, Result<transport::Reply<'static>, transport::DispatchError>> {
        Box::pin(async move {
            assert_eq!(p, &self.p);
            assert!(scope == self.scope);
            let reply = match request {
                nspi::Request::Bind {
                    flags: 0,
                    state: None,
                } => nspi::Response::Bind {
                    error_code: 0,
                    server_guid: i128::from(p.mailbox().get()).to_le_bytes(),
                },
                nspi::Request::QueryRows {
                    flags: 0,
                    state: None,
                    explicit_table: None,
                    row_count: 1,
                    columns: Some(columns),
                } if columns == [0x3001_001f] => nspi::Response::QueryRows {
                    error_code: 0,
                    state: None,
                    rows: Some(nspi::RowSet {
                        columns,
                        rows: vec![nspi::Row {
                            tenant_id: self.scope.context.tenant_id(),
                            abp_segment: "team",
                            values: vec![nspi::Value::Unicode("A".into())],
                        }],
                    }),
                },
                _ => panic!("unexpected directory request"),
            };
            Ok(transport::Reply::Directory(reply))
        })
    }
}

// EwsHandler classifies these reads but has no FindItem/GetItem field
// decoder. The fixture accepts only these two exact Sent Items shapes.
fn find(term: &str) -> String {
    envelope(&format!(
        "<m:FindItem Traversal='Shallow'>\
        <m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>\
        <m:ParentFolderIds><t:DistinguishedFolderId Id='sentitems'/></m:ParentFolderIds>\
        <m:QueryString>{term}</m:QueryString></m:FindItem>"
    ))
}

fn get(id: i64) -> String {
    envelope(&format!(
        "<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape>\
        <t:IncludeMimeContent>true</t:IncludeMimeContent></m:ItemShape>\
        <m:ItemIds><t:ItemId Id='{id}'/></m:ItemIds></m:GetItem>"
    ))
}

fn between<'a>(xml: &'a str, start: &str, end: &str) -> &'a str {
    xml.split_once(start).unwrap().1.split_once(end).unwrap().0
}

async fn mail_read(
    db: &Client,
    p: &MailboxPrincipal,
    op: Operation,
    bytes: Vec<u8>,
) -> Response<Body> {
    let xml = std::str::from_utf8(&bytes).unwrap();
    let mailbox = p.mailbox().get();
    let items = match op {
        Operation::FindItem => {
            let term = between(xml, "<m:QueryString>", "</m:QueryString>");
            assert_eq!(xml, find(term));
            let rows = db.query(
                "SELECT id FROM messages WHERE mailbox_id=$1 AND folder_id=get_tag_id('Sent',$1)
                 AND NOT is_deleted AND strpos(subject,$2)>0 ORDER BY id",
                &[&mailbox, &term]).await.unwrap();
            let mut items = String::new();
            for row in &rows {
                let id: i64 = row.get(0);
                items.push_str(&format!("<t:Message><t:ItemId Id='{id}'/></t:Message>"));
            }
            format!(
                "<m:RootFolder TotalItemsInView='{}' IncludesLastItemInRange='true'>\
                <t:Items>{items}</t:Items></m:RootFolder>",
                rows.len()
            )
        }
        Operation::GetItem => {
            let id: i64 = between(xml, "<t:ItemId Id='", "'").parse().unwrap();
            assert_eq!(xml, get(id));
            let raw: String = db
                .query_one(
                    "SELECT raw_ref FROM messages WHERE mailbox_id=$1 AND id=$2
                 AND folder_id=get_tag_id('Sent',$1) AND NOT is_deleted",
                    &[&mailbox, &id],
                )
                .await
                .unwrap()
                .get(0);
            format!(
                "<m:Items><t:Message><t:MimeContent>{}</t:MimeContent>\
                <t:ItemId Id='{id}'/></t:Message></m:Items>",
                STANDARD.encode(raw)
            )
        }
        _ => panic!("unexpected EWS read"),
    };
    let name = op.name();
    let xml = envelope(&format!(
        "<m:{name}Response><m:ResponseMessages>\
        <m:{name}ResponseMessage ResponseClass='Success'><m:ResponseCode>NoError</m:ResponseCode>\
        {items}</m:{name}ResponseMessage></m:ResponseMessages></m:{name}Response>"
    ));
    let mut reply = response::plain_response(xml, StatusCode::OK, "https", "lab");
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/xml; charset=utf-8"),
    );
    reply
}

// Exercise CreateItem through the full EWS dispatcher.
// Keep the original sealed principal through revocation, and let the service
// check it against a fresh app-pool grant on both sides of the body read.
impl EwsHost for Lab {
    fn mailbox_scope(&self, principal: &MailboxPrincipal) -> Option<MailboxScope> {
        // Both the primary and delegated fixtures live in this tenant.
        Some(MailboxScope {
            tenant_id: self.account.domain,
            mailbox: principal.mailbox(),
        })
    }

    async fn current_authority(&self, p: &MailboxPrincipal) -> Option<AuthorityKey> {
        if !self.active(&self.credential).await {
            return None;
        }
        self.live(p.mailbox()).await.as_ref().map(authority)
    }

    async fn read(&self, p: &MailboxPrincipal, op: Operation, bytes: Vec<u8>) -> Response<Body> {
        mail_read(&self.db, p, op, bytes).await
    }

    async fn oof(
        &self,
        p: &MailboxPrincipal,
        req: EwsRequest<'_>,
    ) -> Result<String, DispatchError> {
        let EwsRequest::CreateItem(op) = req else {
            panic!("expected CreateItem")
        };
        let item::Request::CreateItem {
            disposition: item::MessageDisposition::SendOnly,
            saved_item_folder_id: None,
            messages,
        } = &op
        else {
            panic!("expected SendOnly")
        };
        let [message] = messages.as_slice() else {
            panic!("expected one message")
        };
        let [to] = message.to.as_slice() else {
            panic!("expected one recipient")
        };
        p.require_send_as().map_err(|_| DispatchError::Forbidden)?;
        let from = &message.from.as_ref().unwrap().email_address;
        let to = &to.email_address;
        let subject = message.subject.as_deref().unwrap();
        let mut raw =
            format!("From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\n");
        match message.attachments.as_slice() {
            [] => raw.push_str("\r\nLab\r\n"),
            [file] => raw.push_str(&format!(
                "Content-Type: {}\r\n\
                Content-Disposition: attachment; filename=\"{}\"\r\n\
                Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
                file.content_type.as_deref().unwrap(),
                file.name,
                STANDARD.encode(&file.content)
            )),
            _ => panic!("unexpected attachment count"),
        }
        // The disposable owner connection invokes the real submit reducer,
        // including send-as checks. Roll back the whole delivery after reads.
        let sent: i64 = self
            .db
            .query_one(
                "SELECT public.send($1,$2,$3,'<'||gen_random_uuid()::text||'@lab.test>',$4,
                jsonb_build_array(jsonb_build_object('email',$5::text)), '[]','[]',
                $6,NULL,NULL,'Lab',NULL,$7,$8)",
                &[
                    &p.actor().get(),
                    &p.mailbox().get(),
                    &raw,
                    from,
                    to,
                    &subject,
                    &(raw.len() as i64),
                    &!message.attachments.is_empty(),
                ],
            )
            .await
            .unwrap()
            .get(0);
        assert!(sent > 0);
        item::encode_response(&op, &[item::ItemResult::Sent]).map_err(|_| DispatchError::Internal)
    }

    async fn lookup_batch(
        &self,
        _: &MutateCapability,
        _: &items::Request,
    ) -> Result<batch::Snapshot, DispatchError> {
        panic!("unexpected batch")
    }
    async fn execute_batch(
        &self,
        _: &MutateCapability,
        _: &[items::Mutation<'_>],
    ) -> Result<batch::BatchResults, DispatchError> {
        panic!("unexpected mutation")
    }
    fn delegate_scope(
        &self,
        _: &MailboxPrincipal,
    ) -> Option<(delegates::Principal, delegates::Mailbox<'_>)> {
        panic!("unexpected delegate lookup")
    }
    async fn delegate(
        &self,
        _: &MailboxPrincipal,
        _: &delegates::AuthorizedRequest<'_>,
    ) -> Result<delegate::Outcome, DispatchError> {
        panic!("unexpected delegate operation")
    }
    async fn resolve_folder<'a>(
        &'a self,
        _: &MailboxPrincipal,
        _: &FolderId,
    ) -> Result<folder::Snapshot<'a>, DispatchError> {
        panic!("unexpected folder lookup")
    }
    async fn folder(
        &self,
        _: &MailboxPrincipal,
        _: &FolderId,
        _: folder::Operation<'_>,
    ) -> Result<String, DispatchError> {
        panic!("unexpected folder operation")
    }
    async fn subscription(
        &self,
        _: &MailboxPrincipal,
        _: &str,
    ) -> Result<Arc<streaming::Subscription>, streaming::LookupError> {
        panic!("unexpected subscription")
    }
}

fn send(from: &str, to: &str, subject: &str, file: Option<(&str, &str, &[u8])>) -> String {
    let files = file.map(|(name, kind, bytes)| format!(
        "<t:Attachments><t:FileAttachment><t:Name>{name}</t:Name><t:ContentType>{kind}</t:ContentType>\
         <t:Content>{}</t:Content></t:FileAttachment></t:Attachments>", STANDARD.encode(bytes)
    )).unwrap_or_default();
    envelope(&format!(
        "<m:CreateItem MessageDisposition='SendOnly'><m:Items><t:Message>\
        <t:Subject>{}</t:Subject><t:From><t:Mailbox><t:EmailAddress>{from}</t:EmailAddress>\
        </t:Mailbox></t:From><t:ToRecipients><t:Mailbox><t:EmailAddress>{to}</t:EmailAddress>\
        </t:Mailbox></t:ToRecipients>{files}</t:Message></m:Items></m:CreateItem>",
        xml_escape(subject)
    ))
}

impl Lab {
    async fn ews(&self, principal: &MailboxPrincipal, xml: &str) -> Response<Body> {
        EwsDispatchService { enabled: true }
            .handle(
                post(EWS, xml.to_owned()),
                Some(principal),
                &context(),
                "lab",
                self,
            )
            .await
    }

    async fn submit(&self, principal: &MailboxPrincipal, xml: &str) {
        let reply = success(self.ews(principal, xml).await).await;
        let text = std::str::from_utf8(&reply).unwrap();
        assert!(text.contains(r#"<m:CreateItemResponseMessage ResponseClass="Success">"#));
        assert!(text.contains("<m:ResponseCode>NoError</m:ResponseCode>"));
    }

    async fn search(&self, term: &str) -> String {
        let bytes = success(self.request(post(EWS, find(term))).await).await;
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    async fn fetch(&self, term: &str) -> (i64, Vec<u8>) {
        let found = self.search(term).await;
        assert_eq!(found.matches("<t:ItemId ").count(), 1);
        let id = between(&found, "<t:ItemId Id='", "'").parse().unwrap();
        let bytes = success(self.request(post(EWS, get(id))).await).await;
        let xml = std::str::from_utf8(&bytes).unwrap();
        assert!(xml.contains(&format!("<t:ItemId Id='{id}'/>")));
        let mime = STANDARD
            .decode(between(xml, "<t:MimeContent>", "</t:MimeContent>"))
            .unwrap();
        let part = mailparse::parse_mail(&mime).unwrap();
        (id, part.get_body_raw().unwrap())
    }
}

fn pox(email: &str) -> Request<Body> {
    post(POX, format!(
        "<Autodiscover xmlns='http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006'>\
         <Request><EMailAddress>{email}</EMailAddress><AcceptableResponseSchema>\
         http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a\
         </AcceptableResponseSchema></Request></Autodiscover>"))
}

async fn discovery(lab: &Lab) {
    let anonymous = gateway::AuthAuthorityProtocolHost::new(None);
    let reply = gateway::dispatch(&lab.router, &anonymous, pox(&lab.email), &context()).await;
    assert_eq!(
        reply
            .headers()
            .get_all(header::WWW_AUTHENTICATE)
            .iter()
            .count(),
        1
    );
    assert_eq!(reply.headers()[header::WWW_AUTHENTICATE], BEARER);
    denial(reply, StatusCode::UNAUTHORIZED).await;
    let bytes = success(lab.request(pox(&lab.email)).await).await;
    let xml = std::str::from_utf8(&bytes).unwrap();
    assert!(xml.contains(&format!(
        "<AutoDiscoverSMTPAddress>{}</AutoDiscoverSMTPAddress>",
        lab.email
    )));
    assert!(xml.contains("<Action>settings</Action>"));
    assert!(xml.contains(r#"<Protocol Type="mapiHttp" Version="1">"#));
    assert!(xml.contains(SERVICES.mapi_address_book_url));
    for (protocol, url) in [
        ("EWS", SERVICES.ews_url),
        ("OAB", SERVICES.oab_url),
        ("MapiHttp", SERVICES.mapi_mail_store_url),
    ] {
        assert!(xml.contains(url));
        let path = format!(
            "/autodiscover/autodiscover.json/v1.0/{}?Protocol={protocol}",
            lab.email
        );
        let reply = lab
            .request(Request::get(path).body(body(Bytes::new())).unwrap())
            .await;
        assert_eq!(reply.headers()[header::CONTENT_TYPE], "application/json");
        let json: Value = serde_json::from_slice(&success(reply).await).unwrap();
        assert_eq!(json, json!({"Protocol": protocol, "Url": url}));
    }
    let foreign = lab.request(pox("other@example.org")).await;
    assert_eq!(
        foreign.headers()[header::CONTENT_TYPE],
        "text/xml; charset=utf-8"
    );
    assert_eq!(foreign.headers()[header::CACHE_CONTROL], "no-store");
    let bytes = success(foreign).await;
    let xml = std::str::from_utf8(&bytes).unwrap();
    assert!(xml.contains("<ErrorCode>500</ErrorCode>"));
    assert!(!xml.contains(['@', '&']));
    assert!(!xml.contains(SERVICES.server));
    assert!(!xml.contains("<DisplayName>"));
    assert!(!xml.contains("<Account>"));
    assert!(!xml.contains("<Protocol"));
}

fn node(page: u8, tag: u8, children: Vec<Node<'_>>) -> Node<'_> {
    Node::Element(Element {
        page,
        tag,
        children,
    })
}
fn field(page: u8, tag: u8, value: &str) -> Node<'_> {
    node(page, tag, vec![Node::Text(value)])
}
fn wbxml(page: u8, tag: u8, children: Vec<Node<'_>>) -> Vec<u8> {
    wbxml::encode(&wbxml::Document {
        string_table: "",
        root: Element {
            page,
            tag,
            children,
        },
    })
    .unwrap()
}
fn child<'a>(parent: &'a Element<'_>, page: u8, tag: u8) -> &'a Element<'a> {
    let mut found = parent.children.iter().filter_map(|n| match n {
        Node::Element(e) if (e.page, e.tag) == (page, tag) => Some(e),
        _ => None,
    });
    let only = found.next().unwrap();
    assert!(found.next().is_none());
    only
}
fn value<'a>(parent: &'a Element<'_>, page: u8, tag: u8) -> &'a str {
    let [Node::Text(s)] = child(parent, page, tag).children.as_slice() else {
        panic!("expected inline text")
    };
    s
}

async fn attachments(lab: &Lab, to: &str) {
    let content = b"Quarterly figures";
    let mail = send(
        &lab.email,
        to,
        "Lab report",
        Some(("report.txt", "text/plain", content)),
    );
    lab.submit(&lab.principal, &mail).await;
    assert!(!lab.search("absent").await.contains("<t:ItemId "));
    let (id, data) = lab.fetch("report").await;
    assert_eq!(data.as_slice(), content);
    let reference = format!("{id}-1");
    let fetch = wbxml(
        20,
        5,
        vec![node(
            20,
            6,
            vec![field(20, 7, "Mailbox"), field(17, 17, &reference)],
        )],
    );
    let guard = lab.partnership.lock().await;
    let mailbox_id = lab.principal.mailbox().get();
    let reply = attachment::EasAttachmentFetchAdapter { enabled: true }
        .handle(
            lab.eas("ItemOperations", fetch),
            Some(attachment::Session {
                device: &guard.device,
                mailbox_id,
                max_transfer_bytes: 1024,
            }),
            |mailbox, file| {
                assert_eq!(mailbox, mailbox_id);
                assert_eq!(file, reference);
                Some((
                    Attachment {
                        mailbox_id,
                        file_reference: &reference,
                        size_bytes: data.len() as u64,
                        mime_type: "text/plain",
                        prefix: &data,
                        zip: None,
                    },
                    |plan: &FetchPlan| {
                        assert_eq!((plan.offset, plan.length), (0, data.len() as u64));
                        Some(Bytes::copy_from_slice(&data))
                    },
                ))
            },
        )
        .await;
    let bytes = success(reply).await;
    let doc = wbxml::decode(&bytes).unwrap();
    assert_eq!(value(&doc.root, 20, 13), "1");
    let result = child(child(&doc.root, 20, 14), 20, 6);
    assert_eq!(value(result, 20, 13), "1");
    assert_eq!(value(result, 17, 17), reference);
    let encoded = value(child(result, 20, 11), 20, 12);
    assert_eq!(STANDARD.decode(encoded).unwrap().as_slice(), content);
}

async fn shared_mailbox(lab: &Lab, shared: i64, email: &str) {
    let db = &lab.db;
    let user = lab.account.user;
    let mailbox = MailboxId::new(shared).unwrap();
    let read = find("Delegated");
    assert_eq!(
        db.execute(
            "INSERT INTO mailbox_delegates(mailbox_id,user_id,granted_by,permission)
         VALUES($1,$2,$2,'send_as')",
            &[&shared, &user]
        )
        .await
        .unwrap(),
        1
    );
    let send_only = lab.live(mailbox).await.unwrap();
    assert!(send_only.require_send_as().is_ok());
    assert!(matches!(
        send_only.require_read(),
        Err(PrincipalError::Forbidden(_))
    ));
    let scope = Lab::transport_scope(lab.account.domain, mailbox);
    assert!(matches!(
        transport::Session::new(&send_only, scope),
        Err(StatusCode::FORBIDDEN)
    ));
    let refused = lab.ews(&send_only, &read).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(!refused.headers().contains_key(header::WWW_AUTHENTICATE));
    let bytes = refused.into_body().collect().await.unwrap().to_bytes();
    let fault = std::str::from_utf8(&bytes).unwrap();
    assert!(fault.contains("<e:ResponseCode>ErrorAccessDenied</e:ResponseCode>"));
    assert!(!fault.contains("<t:ItemId"));

    // Re-mint the principal only after a distinct read grant is visible to
    // the app pool. The earlier send-only principal remains restricted.
    assert_eq!(
        db.execute(
            "INSERT INTO mailbox_delegates(mailbox_id,user_id,granted_by,permission)
             VALUES($1,$2,$2,'read')",
            &[&shared, &user]
        )
        .await
        .unwrap(),
        1
    );
    let delegate = lab.live(mailbox).await.unwrap();
    assert_eq!(delegate.actor(), lab.principal.actor());
    assert!(send_only.require_read().is_err());
    assert!(delegate.require_send_as().is_ok());
    assert!(delegate.require_read().is_ok());
    assert!(delegate.require_mutate().is_err());
    assert!(delegate.require_owner().is_err());
    let delegated = Lab::bound(
        db.clone(),
        lab.tx.clone(),
        lab.account.clone(),
        delegate.clone(),
        email.into(),
        lab.credential.clone(),
    );
    bind_and_check_routes(&delegated).await;
    let xml = send(email, &lab.email, "Delegated", None);
    db.batch_execute("BEGIN").await.unwrap();
    lab.submit(&delegate, &xml).await;
    let receipt = db
        .query_one(
            "SELECT m.id, (a.details->>'delegate_message_id')::bigint, m.message_id
             FROM messages m JOIN mailbox_audit_log a
               ON a.mailbox_id=m.mailbox_id AND a.message_id=m.id AND a.occurred_at=m.received_at
             JOIN mailbox_delegates d ON d.mailbox_id=a.mailbox_id AND d.user_id=a.actor_user_id
               AND d.permission='send_as' AND d.grant_instance::text=a.details->>'grant_instance'
             WHERE m.mailbox_id=$1 AND a.actor_user_id=$2 AND a.action='delegated_send'
               AND m.from_addr=$3 AND m.subject='Delegated'
               AND a.details->>'mode'='send_as' AND a.details->>'policy'='both'
               AND a.details->>'wire_message_id'=m.message_id
               AND (a.details->>'shared_message_id')::bigint=m.id
               AND (a.details->>'canonical_message_id')::bigint=m.id
               AND (a.details->>'canonical_mailbox_id')::bigint=m.mailbox_id",
            &[&shared, &user, &email],
        )
        .await
        .unwrap();
    let shared_id: i64 = receipt.get(0);
    let personal_id: i64 = receipt.get(1);
    let wire_id: String = receipt.get(2);
    assert_ne!(shared_id, personal_id);
    for (principal, id) in [(&delegate, shared_id), (&lab.principal, personal_id)] {
        let result = success(lab.ews(principal, &read).await).await;
        let items = std::str::from_utf8(&result).unwrap();
        assert_eq!(items.matches("<t:ItemId ").count(), 1);
        assert!(items.contains(&format!("<t:ItemId Id='{id}'/>")));
    }
    db.batch_execute("ROLLBACK").await.unwrap();
    assert!(db
        .query(
            "SELECT id FROM messages WHERE mailbox_id IN ($1,$2) AND message_id=$3
             UNION ALL
             SELECT id FROM mailbox_audit_log WHERE mailbox_id=$1 AND actor_user_id=$4
               AND action='delegated_send' AND details->>'wire_message_id'=$3",
            &[&shared, &lab.account.mailbox, &wire_id, &user],
        )
        .await
        .unwrap()
        .is_empty());

    assert_eq!(
        db.execute(
            "DELETE FROM mailbox_delegates WHERE mailbox_id=$1 AND user_id=$2
         AND granted_by=$2 AND permission IN ('send_as','read')",
            &[&shared, &user]
        )
        .await
        .unwrap(),
        2
    );
    replay_denied(&delegated, StatusCode::FORBIDDEN).await;
    for operation in [&read, &xml] {
        denial(
            lab.ews(&delegate, operation).await,
            StatusCode::UNAUTHORIZED,
        )
        .await;
    }
    assert!(lab.live(delegate.mailbox()).await.is_none());
    // The same credential must still work against its own mailbox.
    bind_and_check_routes(lab).await;
    replay_denied(&delegated, StatusCode::FORBIDDEN).await;
}

#[test]
fn shared_calendar_occurrence_names_survive_ews_request_and_cancel() {
    use setjoin_calendar::imip::Imip;

    // A writer moved a shared all-day occurrence from April 11 to April 12.
    // Render the cancellation with the names read back from the invitation.
    let mut payload = json!({
        "uid": "review@example.test", "title": "Review & QA", "allDay": true,
        "recurrenceId": "2026-04-11T00:00:00+09:00",
        "start": "2026-04-12T00:00:00+09:00", "end": "2026-04-13T00:00:00+09:00",
        "organizerEmail": "team@example.test", "organizerName": "Team: 東京; QA",
        "sentBy": "writer@example.test",
        "attendees": [{"email": "guest@example.test", "name": "Lee, Alex", "role": "optional"}]
    });
    for (method, sequence, status) in [("REQUEST", 3, "confirmed"), ("CANCEL", 4, "cancelled")] {
        payload["method"] = json!(method);
        payload["sequence"] = json!(sequence);
        payload["status"] = json!(status);
        let mail = Imip::invite(&payload.to_string()).unwrap();
        assert_eq!(mail.from, "writer@example.test");
        assert_eq!(mail.recipients, ["guest@example.test"]);
        // The SOAP fixture uses the envelope. Check the RFC 5322 headers
        // independently on both the original and the regenerated message.
        let imported = setjoin_mime::ImportFields::parse(mail.mime.as_bytes());
        assert_eq!(imported.from_addr, b"writer@example.test");
        assert_eq!(imported.from_name, b"writer@example.test");
        assert_eq!(
            serde_json::from_str::<Value>(&imported.to_json).unwrap(),
            json!([{"email": "guest@example.test", "name": "Lee, Alex"}])
        );
        let mime = mailparse::parse_mail(mail.mime.as_bytes()).unwrap();
        let calendar = mime
            .subparts
            .iter()
            .find(|part| part.ctype.mimetype == "text/calendar")
            .unwrap();
        let bytes = calendar.get_body_raw().unwrap();
        let xml = send(
            &mail.from,
            &mail.recipients[0],
            "Review & QA",
            Some(("meeting.ics", "text/calendar", &bytes)),
        );
        let item::Request::CreateItem {
            disposition: item::MessageDisposition::SendOnly,
            messages,
            ..
        } = item::decode_request(xml.as_bytes()).unwrap()
        else {
            panic!("expected a SendOnly message")
        };
        let [message] = messages.as_slice() else {
            panic!("expected one message")
        };
        assert_eq!(message.from.as_ref().unwrap().email_address, mail.from);
        assert_eq!(message.to.len(), 1);
        assert_eq!(message.to[0].email_address, mail.recipients[0]);
        let [file] = message.attachments.as_slice() else {
            panic!("expected one calendar attachment")
        };
        assert_eq!(file.content_type.as_deref(), Some("text/calendar"));
        assert_eq!(file.content, bytes);
        let ics = std::str::from_utf8(&file.content).unwrap();
        assert!(ics.contains("ORGANIZER;CN=\"Team: 東京; QA\";"));
        assert!(ics.contains("ATTENDEE;CN=\"Lee, Alex\";"));
        assert!(ics.contains("RECURRENCE-ID;VALUE=DATE:20260411\r\n"));
        assert!(ics.contains("DTSTART;VALUE=DATE:20260412\r\n"));
        let (action, event) = setjoin_calendar_format::parse_itip(ics).unwrap();
        assert_eq!(action, method);
        assert_eq!(event.uid, "review@example.test");
        assert!(event.all_day);
        let original = jiff::Timestamp::from_second(event.recurrence_id.unwrap()).unwrap();
        assert_eq!(original.to_string(), "2026-04-11T00:00:00Z");
        assert_eq!(event.sequence, sequence);
        assert_eq!(event.status, status);
        assert_eq!(event.migration["organizer_email"], "team@example.test");
        assert_eq!(event.migration["sent_by"], "writer@example.test");
        assert_eq!(event.migration["organizer_name"], "Team: 東京; QA");
        assert_eq!(event.attendees.len(), 1);
        assert_eq!(event.attendees[0]["email"], "guest@example.test");
        assert_eq!(event.attendees[0]["name"], "Lee, Alex");
        assert_eq!(event.attendees[0]["role"], "optional");
        payload["organizerName"] = event.migration["organizer_name"].clone();
        payload["attendees"] = json!(event.attendees);
    }
}

// EWS supports structured messages, not native CalendarItem writes here.
// Pass the sent iTIP bytes to the attendee's local calendar, with the sender
// checked separately. This simulates the delivery worker and skips SMTP.
async fn calendar(lab: &Lab, attendee: &fixture::Account, email: &str) {
    let db = &lab.db;
    db.execute(
        "INSERT INTO calendars(mailbox_id,name,is_default)
         SELECT $1,'Lab',true WHERE NOT EXISTS
         (SELECT 1 FROM calendars WHERE mailbox_id=$1 AND is_default)",
        &[&attendee.mailbox],
    )
    .await
    .unwrap();
    let recipient = json!({"user": attendee.user, "mailbox": attendee.mailbox,
        "email": email, "domain": email.split_once('@').unwrap().1,
        "authenticatedSender": lab.email})
    .to_string();
    let mut created = None;
    // Both iTIP messages describe the same Monday, 10:00–10:30 UTC.
    for (method, sequence, status) in [("REQUEST", 0, "confirmed"), ("CANCEL", 1, "cancelled")] {
        let ics = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:{method}\r\n\
            BEGIN:VEVENT\r\nUID:lab-meeting\r\nSEQUENCE:{sequence}\r\n\
            SUMMARY:Review\r\nDTSTART:20190107T100000Z\r\nDTEND:20190107T103000Z\r\n\
            ORGANIZER:mailto:{}\r\nATTENDEE:mailto:{email}\r\nSTATUS:{}\r\n\
            END:VEVENT\r\nEND:VCALENDAR\r\n",
            lab.email,
            status.to_ascii_uppercase()
        );
        let message = send(
            &lab.email,
            email,
            method,
            Some(("meeting.ics", "text/calendar", ics.as_bytes())),
        );
        lab.submit(&lab.principal, &message).await;
        let (_, data) = lab.fetch(method).await;
        let (action, event) =
            setjoin_calendar_format::parse_itip(std::str::from_utf8(&data).unwrap()).unwrap();
        assert_eq!(action, method);
        assert_eq!(event.uid, "lab-meeting");
        assert_eq!(event.sequence, sequence);
        assert_eq!(event.status, status);
        let start = jiff::Timestamp::from_second(event.start.unwrap())
            .unwrap()
            .to_string();
        let end = jiff::Timestamp::from_second(event.end.unwrap())
            .unwrap()
            .to_string();
        assert_eq!(start, "2019-01-07T10:00:00Z");
        assert_eq!(end, "2019-01-07T10:30:00Z");
        assert_eq!(event.migration["organizer_email"], lab.email);
        assert_eq!(event.attendees[0]["email"], email);
        if action == "REQUEST" {
            let payload = json!({
                "uid": event.uid, "sequence": event.sequence, "title": event.title,
                "start": start, "end": end,
                "timeZone":"UTC", "status":event.status,
                "organizerEmail": lab.email, "attendees":event.attendees,
            })
            .to_string();
            let id: String = db
                .query_one(
                    "SELECT rust_smtp_imip_request_apply($1::text::jsonb,$2::text::jsonb,NULL)
                 #>> '{created,k1}'",
                    &[&recipient, &payload],
                )
                .await
                .unwrap()
                .get(0);
            created = Some(id.parse::<i64>().unwrap());
        } else {
            // Scope the cancel to this attendee copy only.
            let cancelled: bool = db.query_one(
                "SELECT (calendar_process_itip_cancel($1,$2,$3,NULL,$4)->>'cancelled')::boolean",
                &[&event.uid, &attendee.mailbox, &lab.email, &event.sequence]).await.unwrap().get(0);
            assert!(cancelled);
        }
        let row = db
            .query_one(
                "SELECT e.id,e.status FROM calendar_events e JOIN calendars c ON c.id=e.calendar_id
             JOIN event_attendees a ON a.event_id=e.id
             WHERE c.mailbox_id=$1 AND e.uid=$2 AND e.organizer_email=$3 AND a.email=$4
             AND e.is_meeting AND e.end_at-e.start_at=interval '30 minutes'",
                &[&attendee.mailbox, &event.uid, &lab.email, &email],
            )
            .await
            .unwrap();
        assert_eq!(Some(row.get::<_, i64>(0)), created);
        assert_eq!(row.get::<_, String>(1), status);
    }
}

// The client persists only what it decoded from WBXML. The live server keeps
// its own device key and high-water mark across the simulated client restart.
async fn sync(lab: &Lab, key: u64, expected_status: &str) -> (u64, Vec<i64>) {
    let request = wbxml(
        0,
        5,
        vec![node(
            0,
            28,
            vec![node(
                0,
                15,
                vec![field(0, 11, &key.to_string()), field(0, 18, "lab")],
            )],
        )],
    );
    let bytes = success(lab.request(lab.eas("Sync", request)).await).await;
    let doc = wbxml::decode(&bytes).unwrap();
    let collection = child(child(&doc.root, 0, 28), 0, 15);
    assert_eq!(value(collection, 0, 18), "lab");
    assert_eq!(value(collection, 0, 14), expected_status);
    let next: u64 = value(collection, 0, 11).parse().unwrap();
    if expected_status != "1" {
        assert_eq!(collection.children.len(), 3);
        assert_eq!(next, 0);
        return (next, vec![]);
    }
    assert_ne!(next, 0);
    assert_ne!(next, key);
    let changes = child(collection, 0, 22)
        .children
        .iter()
        .map(|n| {
            let Node::Element(add) = n else {
                panic!("expected Add")
            };
            assert_eq!((add.page, add.tag), (0, 7));
            value(add, 0, 13).parse::<i64>().unwrap()
        })
        .collect();
    (next, changes)
}

async fn restart(lab: &Lab) {
    let a = &lab.account;
    let saved = {
        let initial = sync(lab, 0, "1").await;
        assert_eq!(initial.1, [a.two_labels]);
        serde_json::to_vec(&initial).unwrap()
    };
    let mut expected = vec![a.two_labels];
    for _ in 0..2 {
        expected.push(
            fixture::message(&lab.db, a.mailbox, a.inbox, &[a.inbox, a.label], false)
                .await
                .unwrap(),
        );
    }
    let (checkpoint, mut cache): (u64, Vec<i64>) = serde_json::from_slice(&saved).unwrap();
    let (next, delta) = sync(lab, checkpoint, "1").await;
    assert_eq!(delta, expected[1..]);
    cache.extend(delta);
    assert_eq!(cache, expected);
    // A retry with the old key cannot consume or reset the current key.
    sync(lab, checkpoint, "3").await;
    assert!(sync(lab, next, "1").await.1.is_empty());
}

fn mapi_request(path: &str, verb: &str, bytes: Vec<u8>) -> Request<Body> {
    Request::post(path)
        .header(header::CONTENT_TYPE, mapi::CONTENT_TYPE)
        .header("x-requesttype", verb)
        .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
        .header("x-requestid", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
        .header("x-clientapplication", "Outlook/16.0.1234.5678")
        .body(body(bytes))
        .unwrap()
}

fn probe(lab: &Lab, protocol: ExchangeProtocol) -> Request<Body> {
    match protocol {
        ExchangeProtocol::Autodiscover => pox(&lab.email),
        ExchangeProtocol::Ews => post(EWS, find("oracle")),
        ExchangeProtocol::Eas => lab.eas("Ping", wbxml(13, 5, vec![field(13, 8, "60")])),
        ExchangeProtocol::MapiHttp => {
            let mut bytes = DN.as_bytes().to_vec();
            bytes.extend([0; 21]);
            mapi_request("/mapi/emsmdb/", "Connect", bytes)
        }
        // Query the bound session. A repeated Bind would fail even if it leaked.
        ExchangeProtocol::Nspi => mapi_request(
            "/mapi/nspi/",
            "QueryRows",
            vec![
                0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0xff, 1, 0, 0, 0, 0x1f, 0, 1, 0x30, 0, 0, 0, 0,
            ],
        ),
        ExchangeProtocol::Oab => Request::get("/OAB/oab.xml")
            .body(body(Bytes::new()))
            .unwrap(),
    }
}

struct Probe {
    protocol: ExchangeProtocol,
    status: u16,
    probe_ref: String,
}

// No database needed for the router's independent live check. Warm a real
// publication on the same verified session before each protocol's first replay.
struct RetainedHost {
    key: AuthorityKey,
    expected: AuthProtocol,
    revoked: bool,
    book: Option<OabHandler<'static>>,
}

impl ProtocolHost for RetainedHost {
    fn exchange_auth(&mut self, protocol: AuthProtocol) -> Option<ExchangeAuth<'_>> {
        assert_eq!(protocol, self.expected);
        let mut auth = exchange_auth::bearer(protocol, 1, self.key, "lab-session");
        auth.live.as_mut()?.0.session_revoked_at = self.revoked.then_some(101);
        Some(ExchangeAuth {
            evict: Box::new(move || self.book = None),
            ..auth
        })
    }

    fn mailbox(&self) -> Option<&MailboxPrincipal> {
        panic!("revoked request reached mailbox lookup")
    }

    fn eas(&mut self) -> Option<EasSession<'_>> {
        panic!("revoked request reached device lookup")
    }

    fn oab(&self) -> Option<(&OabHandler<'_>, i64)> {
        assert!(!self.revoked);
        assert_eq!(self.key.generation, Generation(1));
        Some((self.book.as_ref()?, BOOK.abp_id))
    }
}

#[tokio::test]
async fn offline_revocation_evicts_retained_state_on_each_first_replay() {
    let router =
        ExchangeProtocolRouter::new(gateway::parse_exchange_protocols(Some("all")).unwrap());
    let original = AuthorityKey {
        actor: ActorId::new(1).unwrap(),
        scope: ResourceScope::Mailbox(MailboxId::new(2).unwrap()),
        generation: Generation(1),
    };
    let request = |path: &str| {
        let builder = if path.starts_with("/OAB/") {
            Request::get(path)
        } else {
            Request::post(path)
        };
        let mut req = builder
            .header(
                header::AUTHORIZATION,
                format!("Bearer {:x}", Sha256::digest(b"lab-session")),
            )
            .body(body(Bytes::new()))
            .unwrap();
        req.extensions_mut().insert(original);
        req
    };
    for (protocol, path) in [
        (AuthProtocol::Autodiscover, POX),
        (AuthProtocol::Ews, EWS),
        (AuthProtocol::Eas, "/Microsoft-Server-ActiveSync?Cmd=Ping"),
        (AuthProtocol::MapiHttp, "/mapi/emsmdb/"),
        (AuthProtocol::Nspi, "/mapi/nspi/"),
        (AuthProtocol::Oab, "/OAB/full.lzx"),
    ] {
        for revoke_session in [true, false] {
            let mut host = RetainedHost {
                key: original,
                expected: AuthProtocol::Oab,
                revoked: false,
                book: Some(OabHandler::new(true, &BOOK)),
            };
            let warm = router
                .dispatch(request("/OAB/full.lzx"), &context(), "warm", &mut host)
                .await;
            assert_eq!(success(warm).await.as_ref(), BOOK.full.bytes);
            assert!(host.book.is_some());
            host.expected = protocol;
            if revoke_session {
                host.revoked = true;
            } else {
                // The live grant advanced, the credential still carries generation 1.
                host.key.generation = Generation(2);
            }
            let replay = request(path).map(|_| {
                type Frame = Result<hyper::body::Frame<Bytes>, setjoin_http_adapters::BoxError>;
                let frames = futures_util::stream::poll_fn::<Frame, _>(|_| {
                    panic!("revoked request body read")
                });
                http_body_util::StreamBody::new(frames).boxed()
            });
            let reply = router
                .dispatch(replay, &context(), "replay", &mut host)
                .await;
            assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(
                reply.headers()[header::WWW_AUTHENTICATE],
                r#"Negotiate, Bearer realm="mailserver""#
            );
            let mapi = matches!(protocol, AuthProtocol::MapiHttp | AuthProtocol::Nspi);
            assert_eq!(
                reply.headers().get("x-responsecode").map(|v| v.as_bytes()),
                mapi.then_some(b"1".as_slice())
            );
            denial(reply, StatusCode::UNAUTHORIZED).await;
            assert!(host.book.is_none(), "{protocol:?} retained stale access");
        }
    }
}

async fn bind_and_check_routes(lab: &Lab) {
    let bind = mapi_request("/mapi/nspi/", "Bind", vec![0; 9]);
    let bytes = success(lab.request(bind).await).await;
    let mut bound = vec![0; 8];
    bound.extend(i128::from(lab.principal.mailbox().get()).to_le_bytes());
    bound.extend([0; 4]);
    assert_eq!(
        bytes.strip_prefix(b"DONE\r\n\r\n").unwrap(),
        bound.as_slice()
    );
    check_routes(lab).await;
}

async fn check_routes(lab: &Lab) {
    // Positive controls exclude disabled mounts and malformed probes.
    for protocol in ExchangeProtocol::ALL {
        let reply = lab.request(probe(lab, protocol)).await;
        let bytes = success(reply).await;
        match protocol {
            ExchangeProtocol::Autodiscover => {
                let xml = std::str::from_utf8(&bytes).unwrap();
                assert!(xml.contains("<Action>settings</Action>"));
                assert!(xml.contains(&format!(
                    "<AutoDiscoverSMTPAddress>{}</AutoDiscoverSMTPAddress>",
                    lab.email
                )));
            }
            ExchangeProtocol::Ews => assert!(std::str::from_utf8(&bytes)
                .unwrap()
                .contains("<m:ResponseCode>NoError</m:ResponseCode>")),
            ExchangeProtocol::Eas => {
                assert_eq!(value(&wbxml::decode(&bytes).unwrap().root, 13, 7), "1")
            }
            ExchangeProtocol::MapiHttp => {
                let frame = mapi::parse_response(
                    mapi::RequestType::Connect,
                    bytes.strip_prefix(b"DONE\r\n\r\n").unwrap(),
                )
                .unwrap();
                assert!(matches!(
                    frame.body,
                    mapi::Response::Connect { error_code: 0, display_name, .. }
                        if display_name == lab.email
                ));
            }
            ExchangeProtocol::Nspi => {
                // [MS-OXCMAPIHTTP] NSPI QueryRows with PidTagDisplayName.
                assert_eq!(
                    bytes.strip_prefix(b"DONE\r\n\r\n").unwrap(),
                    &[
                        0, 0, 0, 0, 0, 0, 0, 0, 0, // success, no STAT
                        0xff, 1, 0, 0, 0, 0x1f, 0, 1, 0x30, // row set, one Unicode column
                        1, 0, 0, 0, 0, // one standard row
                        1, b'A', 0, 0, 0, // HasValue, UTF-16LE display name and terminator
                        0, 0, 0, 0, // no auxiliary data
                    ]
                );
            }
            ExchangeProtocol::Oab => assert_eq!(
                bytes.as_ref(),
                setjoin_mailboxes::oab_v4::build_manifest(BOOK.abp_id, &BOOK)
                    .unwrap()
                    .as_bytes()
            ),
        }
    }
}

async fn replay_denied(lab: &Lab, expected: StatusCode) -> Vec<Probe> {
    let mut probes = Vec::new();
    for protocol in ExchangeProtocol::ALL {
        let probe_ref = format!("lab-replay-{protocol:?}");
        let mut request = probe(lab, protocol);
        request
            .headers_mut()
            .insert("x-request-id", probe_ref.parse().unwrap());
        let reply = lab.request(request).await;
        assert_eq!(reply.status(), expected, "{protocol:?}");
        let mut headers = response::empty_response::<setjoin_http_adapters::BoxError>(
            expected, "https", &probe_ref,
        )
        .into_parts()
        .0
        .headers;
        if expected == StatusCode::UNAUTHORIZED {
            headers.insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static(BEARER),
            );
            if protocol == ExchangeProtocol::Autodiscover {
                for name in ["x-soap-enabled", "x-oauth-enabled"] {
                    headers.insert(name, header::HeaderValue::from_static("True"));
                }
            }
        }
        if matches!(
            protocol,
            ExchangeProtocol::MapiHttp | ExchangeProtocol::Nspi
        ) {
            headers.insert("x-responsecode", header::HeaderValue::from_static("1"));
        }
        assert_eq!(reply.headers(), &headers, "{protocol:?}");
        probes.push(Probe {
            protocol,
            status: denial(reply, expected).await,
            probe_ref,
        });
    }
    assert_eq!(
        probes.iter().map(|p| p.protocol).collect::<Vec<_>>(),
        [
            ExchangeProtocol::Autodiscover,
            ExchangeProtocol::Ews,
            ExchangeProtocol::Eas,
            ExchangeProtocol::MapiHttp,
            ExchangeProtocol::Nspi,
            ExchangeProtocol::Oab,
        ]
    );
    probes
}

async fn revoke_one_session(lab: &Lab) {
    let other = Lab::new(lab.db.clone(), lab.tx.clone(), lab.account.clone()).await;
    assert_ne!(other.credential, lab.credential);
    bind_and_check_routes(&other).await;
    let id = other
        .credential
        .to_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap();
    let revocation: i64 = lab
        .db
        .query_one(
            "SELECT revoke_user_sessions($1,'jti','exchange lab revoke',NULL,$2,NULL)",
            &[&lab.account.user, &id],
        )
        .await
        .unwrap()
        .get(0);
    replay_denied(&other, StatusCode::UNAUTHORIZED).await;
    lab.db
        .query_one(
            "SELECT 1 FROM session_revocations
         WHERE id=$1 AND user_id=$2 AND scope='jti' AND jti=$3
         AND NOT EXISTS (SELECT 1 FROM sessions WHERE user_id=$2 AND id=$3)",
            &[&revocation, &lab.account.user, &id],
        )
        .await
        .unwrap();
    // An account-wide denial or a broken route would fail this control.
    check_routes(lab).await;
    replay_denied(&other, StatusCode::UNAUTHORIZED).await;
}

async fn revoke(lab: &Lab) -> Vec<Probe> {
    check_routes(lab).await;
    revoke_one_session(lab).await;
    let read = find("oracle");
    success(lab.ews(&lab.principal, &read).await).await;
    let a = &lab.account;
    let disabled: bool = lab
        .db
        .query_one(
            "SELECT (ldap_sync_disable_user($1,'exchange lab disable')->>'disabled')::boolean",
            &[&a.user],
        )
        .await
        .unwrap()
        .get(0);
    assert!(disabled);
    // Separate client observation with the pre-disable EWS principal.
    denial(
        lab.ews(&lab.principal, &read).await,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    let probes = replay_denied(lab, StatusCode::UNAUTHORIZED).await;
    let closed: bool = lab
        .db
        .query_one(
            "SELECT NOT enabled AND NOT EXISTS (SELECT 1 FROM sessions WHERE user_id=$1)
         AND EXISTS (SELECT 1 FROM session_revocations WHERE user_id=$1 AND scope='all')
         FROM users WHERE id=$1 AND domain_id=$2",
            &[&a.user, &a.domain],
        )
        .await
        .unwrap()
        .get(0);
    assert!(closed);
    probes
}

// Serialize a strict allowlist. Session handles, mailbox identifiers, MIME,
// request headers and response bodies must never enter the evidence bundle.
fn artifact(
    pins: &ExpectedRelease<'_>,
    executed: &str,
    journey: Journey,
    probes: &[Probe],
) -> (EvidenceRecord, Vec<u8>) {
    let client = ExchangeClient::Outlook2024Ltsc;
    let mut provenance = EvidenceProvenance {
        client_build: "setjoin-in-process-ltsc-profile".into(),
        server_build: pins.server_build.into(),
        candidate_sha: pins.candidate_sha.into(),
        topology: EvidenceTopology::Ex2019Lab,
        fixture_id: pins.fixture_id.into(),
        operator: "automated-lab".into(),
        executed_at_utc: executed.into(),
        artifact_sha256: String::new(),
    };
    let mut payload = json!({
        "client":format!("{client:?}"), "journey":format!("{journey:?}"), "outcome":"pass",
        "candidate_sha":provenance.candidate_sha, "server_build":provenance.server_build,
        "client_build":provenance.client_build, "topology":"Ex2019Lab",
        "fixture_id":provenance.fixture_id, "operator":provenance.operator,
        "executed_at_utc":provenance.executed_at_utc,
    });
    let revocation = (journey == Journey::AdDisableCrossProtocolRevocation).then(|| {
        payload["client_observed"] = json!(true);
        payload["protocol_probes"] = Value::Array(
            probes
                .iter()
                .map(|probe| {
                    json!({
                        "protocol": format!("{:?}", probe.protocol),
                        "status": probe.status,
                        "probe_ref": probe.probe_ref,
                    })
                })
                .collect(),
        );
        RevocationObservation {
            client_observed: true,
            protocol_observed: probes.iter().map(|probe| probe.protocol).collect(),
        }
    });
    let bytes = serde_json::to_vec(&payload).unwrap();
    provenance.artifact_sha256 = format!("{:x}", Sha256::digest(&bytes));
    (
        EvidenceRecord {
            client,
            journey,
            provenance,
            revocation,
            migration: None,
        },
        bytes,
    )
}

fn verify_lab(probes: &[Probe]) {
    // The local sentinel explicitly represents an unpinned test checkout.
    // These in-memory artifacts cannot establish release origin.
    let pins = ExpectedRelease {
        candidate_sha: option_env!("GITHUB_SHA")
            .unwrap_or("0000000000000000000000000000000000000000"),
        server_build: concat!("setjoin-http-adapters-", env!("CARGO_PKG_VERSION")),
        topology: EvidenceTopology::Ex2019Lab,
        fixture_id: "arch-048-pg17-journeys-1-6",
    };
    let executed = jiff::Timestamp::now().to_string();
    let journeys = [
        Journey::AutodiscoverSignIn,
        Journey::AttachmentsAndSearch,
        Journey::SharedMailboxSendAndRevoke,
        Journey::CalendarScheduleAndCancel,
        Journey::OfflineRestartAndSync,
        Journey::AdDisableCrossProtocolRevocation,
    ];
    let artifacts = journeys.map(|j| artifact(&pins, &executed, j, probes));
    let records: Vec<_> = artifacts
        .iter()
        .map(|(record, bytes)| (record, bytes.as_slice()))
        .collect();
    let mut cells = Vec::new();
    for (index, &(record, bytes)) in records.iter().enumerate() {
        let cell = ScorecardCell {
            client: ExchangeClient::Outlook2024Ltsc,
            journey: journeys[index],
            outcome: CellOutcome::Pass {
                evidence_ref: format!(
                    "ex2019-lab:{}:{}",
                    pins.candidate_sha, record.provenance.artifact_sha256
                ),
            },
            revoked_protocols: if journeys[index] == Journey::AdDisableCrossProtocolRevocation {
                BTreeSet::from(ExchangeProtocol::ALL)
            } else {
                BTreeSet::new()
            },
            migration: None,
        };
        assert_eq!(
            verify_artifact_and_build_cell(record, bytes),
            Ok(cell.clone())
        );
        cells.push(cell);
    }
    assert_eq!(
        verify_bundle(&records, &pins),
        Ok(Scorecard {
            cells,
            claimed_exclusions: vec![]
        })
    );
    let se = ExpectedRelease {
        topology: EvidenceTopology::ExSeCu1,
        ..pins
    };
    assert_eq!(
        verify_bundle(&records, &se),
        Err((0..records.len())
            .map(|index| EvidenceError::AtRecord {
                index,
                errors: vec![EvidenceError::TopologyMismatch]
            })
            .collect())
    );

    // Rehash every mutation so a digest mismatch cannot mask a probe failure.
    let index = records.len() - 1;
    let (ad, bytes) = records[index];
    for (i, protocol) in ExchangeProtocol::ALL.into_iter().enumerate() {
        for missing in [true, false] {
            let mut bad: Value = serde_json::from_slice(bytes).unwrap();
            let list = bad["protocol_probes"].as_array_mut().unwrap();
            let error = if missing {
                list.remove(i);
                EvidenceError::MissingProtocol(protocol)
            } else {
                list[i]["status"] = json!(200);
                EvidenceError::InvalidProtocolProbe
            };
            let altered = serde_json::to_vec(&bad).unwrap();
            let mut declaration = ad.clone();
            declaration.provenance.artifact_sha256 = format!("{:x}", Sha256::digest(&altered));
            assert_eq!(
                verify_artifact_and_build_cell(&declaration, &altered),
                Err(vec![error.clone()])
            );
            let mut invalid = records.clone();
            invalid[index] = (&declaration, altered.as_slice());
            assert_eq!(
                verify_bundle(&invalid, &pins),
                Err(vec![EvidenceError::AtRecord {
                    index,
                    errors: vec![error]
                }])
            );
        }
    }
}

#[tokio::test]
async fn mounted_exchange_journeys_1_to_6() {
    // Db::for_case emits the standard skip marker or fails with REQUIRE_DB=1.
    let Some(db) = harness::Db::for_case("exchange-ga-1-6") else {
        return;
    };
    let tx = harness::request_tx(db.app_dsn(), 2).unwrap();
    let owner = Arc::new(db.connect().await.unwrap());
    let account = fixture::account(&owner, "gaowner").await.unwrap();
    let mut attendee = None;
    let mut shared = None;
    let result = AssertUnwindSafe(async {
        attendee = Some(fixture::account(&owner, "gaguest").await.unwrap());
        let guest = attendee.as_ref().unwrap();
        let to = address(&owner, guest).await;
        let lab = Lab::new(owner.clone(), tx, account.clone()).await;
        discovery(&lab).await;

        owner.batch_execute("BEGIN").await.unwrap();
        attachments(&lab, &to).await;
        owner.batch_execute("ROLLBACK").await.unwrap();

        let email = format!("shared@{}", lab.email.split_once('@').unwrap().1);
        // V035 defaults to sender-only. Opt this fixture into both Sent
        // copies using the paired flags accepted at mailbox creation.
        let id: i64 = owner
            .query_one(
                "INSERT INTO mailboxes(domain_id,email,display_name,type,is_primary,
                   delegated_sent_policy,message_copy_for_sent_as_enabled,
                   message_copy_for_send_on_behalf_enabled)
                 VALUES($1,$2,'Shared','personal',false,'both',true,true) RETURNING id",
                &[&account.domain, &email],
            )
            .await
            .unwrap()
            .get(0);
        shared = Some(id);
        shared_mailbox(&lab, id, &email).await;

        owner.batch_execute("BEGIN").await.unwrap();
        calendar(&lab, guest, &to).await;
        owner.batch_execute("ROLLBACK").await.unwrap();
        restart(&lab).await;
        let updated = owner
            .execute(
                "UPDATE users SET sync_source='ldap' WHERE id=$1 AND domain_id=$2 AND enabled",
                &[&account.user, &account.domain],
            )
            .await
            .unwrap();
        assert_eq!(updated, 1);
        let probes = revoke(&lab).await;
        verify_lab(&probes);
    })
    .catch_unwind()
    .await;
    if result.is_err() {
        owner.batch_execute("ROLLBACK").await.unwrap();
        owner
            .execute("DELETE FROM sessions WHERE user_id=$1", &[&account.user])
            .await
            .unwrap();
    }
    if let Some(id) = shared {
        owner
            .execute("DELETE FROM messages WHERE mailbox_id=$1", &[&id])
            .await
            .unwrap();
        assert_eq!(
            owner
                .execute(
                    "DELETE FROM mailboxes WHERE id=$1 AND domain_id=$2 AND user_id IS NULL",
                    &[&id, &account.domain]
                )
                .await
                .unwrap(),
            1
        );
    }
    if let Some(guest) = attendee {
        fixture::remove(&owner, &guest).await.unwrap();
    }
    fixture::remove(&owner, &account).await.unwrap();
    if let Err(error) = result {
        resume_unwind(error)
    }
}
