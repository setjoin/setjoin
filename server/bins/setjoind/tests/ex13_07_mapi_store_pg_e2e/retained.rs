//! The unmounted service path uses the production JWT gate and request pool.
//! Neither the retained transports nor these cases acquire a worker.
use super::{message_rop, open_folder, DENIED, LOGON, SUBMIT};
use crate::common;
use bytes::Bytes;
use futures_util::FutureExt;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode};
use serde_json::json;
use setjoin_authz::{
    policy_gate::{DenylistView, PolicyGate},
    principals::TxFactory,
};
use setjoin_conformance::{
    fixture::{self, Account},
    harness::{request_tx, BoxError, Db},
};
use setjoin_contracts::ids::{ActorId, MailboxId};
use setjoin_http_adapters::{
    http_gate::{HttpPolicyGate, PolicyGateHttpAdapter},
    Body, ClientIdentity, RequestContext,
};
use setjoin_http_wire::{
    mapi_http as http,
    mapi_rop::{self, RopCode, EMPTY_HANDLE},
    mapi_rop_codec as rop,
};
use setjoind::{RetainedMapiStore, RetainedMapiTransport};
use std::{future::ready, panic::AssertUnwindSafe, sync::Arc};
use tokio_postgres::Client;

#[path = "retained/contents.rs"]
mod contents;
#[path = "retained/directory.rs"]
mod directory;
#[path = "retained/properties.rs"]
mod properties;

const RELEASE: &[u8] = &[RopCode::Release as u8, LOGON, 0];
const MAX_OUT: u32 = 1024;

// Independent client encoding. The non-retained PgStore oracle still uses
// raw fixture keys, so keep its request constructors unchanged.
fn private_id(key: i64) -> u64 {
    assert!((1..=0xffff_ffff_ffff).contains(&key));
    ((key as u64).swap_bytes() & !0xffff) | 1
}

fn private_message(folder: u64, mid: u64, writable: bool) -> Vec<u8> {
    message_rop(
        folder,
        Some((i64::from_le_bytes(mid.to_le_bytes()), writable)),
    )
}

struct Ticket {
    actor: i64,
    email: String,
    family: String,
    jti: String,
    bearer: String,
}

impl Ticket {
    async fn issue(pg: &Client, account: &Account) -> Result<Self, BoxError> {
        let row = pg.query_one(
            "WITH mailbox AS (
                SELECT user_id, email FROM public.mailboxes
                 WHERE id = $1 AND user_id = $2 AND domain_id = $3 AND is_primary
             ), issued AS (
                INSERT INTO public.oauth_tokens (user_id, token_type, token_hash, family_id, expires_at)
                SELECT user_id, 'refresh', sha256(uuid_send(gen_random_uuid())),
                       gen_random_uuid(), now() + interval '1 hour' FROM mailbox
                RETURNING family_id::text AS family, left(encode(sha256(token_hash), 'hex'), 32) AS jti
             )
             SELECT email, family, jti FROM mailbox CROSS JOIN issued",
            &[&account.mailbox, &account.user, &account.domain],
        ).await?;
        let email: String = row.try_get(0)?;
        let family: String = row.try_get(1)?;
        let jti: String = row.try_get(2)?;
        let bearer = common::recovery_token_with(
            account.user,
            json!({"email":email, "fam":family, "jti":jti}),
        );
        Ok(Self {
            actor: account.user,
            email,
            family,
            jti,
            bearer,
        })
    }
}

// The fixture's in-memory view admits only the three newly issued sessions.
// PolicyGate still checks the durable revocations for each request.
struct Issued([Ticket; 3]);

impl DenylistView for Issued {
    fn loaded(&self) -> bool {
        true
    }

    fn is_revoked(&self, user_id: i64, jti: &str, family: &str, _: i64) -> bool {
        !self
            .0
            .iter()
            .any(|t| t.actor == user_id && t.jti == jti && t.family == family)
    }
}

struct Fixture<'a> {
    pg: &'a Client,
    own: &'a Account,
    other: &'a Account,
    factory: TxFactory,
    gate: Arc<dyn HttpPolicyGate>,
    tickets: Arc<Issued>,
    replica: [u8; 16],
    ctx: RequestContext,
}

async fn run(
    name: &str,
    exercise: impl AsyncFnOnce(&Fixture<'_>) -> Result<(), BoxError>,
) -> Result<(), BoxError> {
    with_fixture(name, async |fx| {
        let before = fx.snapshots().await?;
        exercise(fx).await?;
        assert_eq!(
            fx.snapshots().await?,
            before,
            "read-only transport changed mail state"
        );
        Ok(())
    })
    .await
}

async fn with_fixture(
    name: &str,
    exercise: impl AsyncFnOnce(&Fixture<'_>) -> Result<(), BoxError>,
) -> Result<(), BoxError> {
    let Some(db) = Db::for_case(name) else {
        return Ok(());
    };
    let factory = request_tx(db.app_dsn(), 4)?;
    let roles = factory
        .app_pool()
        .run_public_read_pipelined(
            "SELECT current_user = 'setjoin_app' AND session_user = current_user
            AND NOT rolsuper AND NOT rolbypassrls
            AND row_security_active('public.users')
            AND row_security_active('public.mailboxes')
            AND row_security_active('public.tags')
            AND row_security_active('public.messages')
            AND row_security_active('public.message_tags')
            AND row_security_active('public.oauth_tokens')
            AND row_security_active('public.session_revocations')
         FROM pg_catalog.pg_roles WHERE rolname = current_user",
            &[],
        )
        .await
        .map_err(|e| e.message)?;
    assert_eq!(roles.len(), 1);
    assert!(roles[0].try_get::<_, bool>(0)?);
    let pg = db.connect().await?;
    let own = fixture::account(&pg, "private").await?;
    let other = match fixture::account(&pg, "private").await {
        Ok(account) => account,
        Err(error) => {
            fixture::remove(&pg, &own).await?;
            return Err(error);
        }
    };
    let outcome = AssertUnwindSafe(async {
        assert_ne!(own.domain, other.domain);
        assert_ne!(own.mailbox, own.user);
        assert_ne!(own.inbox, other.inbox);
        let tickets = Arc::new(Issued([
            Ticket::issue(&pg, &own).await?,
            Ticket::issue(&pg, &own).await?,
            Ticket::issue(&pg, &other).await?,
        ]));
        let gate = Arc::new(
            PolicyGate::from_tx_factory(
                factory.clone(),
                Arc::new(common::recovery_keys()),
                "mailserver",
            )
            .with_denylist(tickets.clone()),
        );
        gate.engine().initialize().await;
        // Provision the single private test replica once, independently of
        // the host lifetime. Reopening a host cannot reassign its UUID.
        let replica = pg
            .query_one(
                "SELECT uuid_send(gen_random_uuid()) FROM public.mailboxes
              WHERE id = $1 AND user_id = $2 AND domain_id = $3 AND enabled AND is_primary",
                &[&own.mailbox, &own.user, &own.domain],
            )
            .await?
            .try_get::<_, &[u8]>(0)?
            .try_into()?;
        let fx = Fixture {
            pg: &pg,
            own: &own,
            other: &other,
            factory,
            gate: Arc::new(PolicyGateHttpAdapter::new(gate)),
            tickets,
            replica,
            ctx: RequestContext {
                identity: ClientIdentity {
                    proto: "https",
                    client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
                },
            },
        };
        exercise(&fx).await
    })
    .catch_unwind()
    .await;
    let first = fixture::remove(&pg, &own).await;
    let second = fixture::remove(&pg, &other).await;
    first?;
    second?;
    outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

fn dn(account: &Account) -> String {
    format!(
        "/o=Setjoin/ou={}/cn=Recipients/cn={}",
        account.domain, account.mailbox
    )
}

fn request(ticket: &Ticket, body: http::Request<'_>) -> Request<Body> {
    let verb = match body {
        http::Request::Connect { .. } => "Connect",
        http::Request::Execute { .. } => "Execute",
        http::Request::Disconnect => "Disconnect",
    };
    let frame = http::encode_request(&http::Frame {
        body,
        auxiliary: vec![],
    })
    .unwrap();
    Request::post("/mapi/emsmdb/")
        .header("authorization", format!("Bearer {}", ticket.bearer))
        .header("content-type", http::CONTENT_TYPE)
        .header("x-requesttype", verb)
        // Deliberately identical even on different transports.
        .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
        .header("x-requestid", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
        .header("x-clientapplication", "Outlook/16.0.1234.5678")
        .body(
            Full::new(Bytes::from(frame))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

fn connect(ticket: &Ticket, account: &Account) -> Request<Body> {
    request(
        ticket,
        http::Request::Connect {
            user_dn: &dn(account),
            flags: 0,
            default_code_page: 1252,
            lcid_string: 1033,
            lcid_sort: 1033,
        },
    )
}

fn rgb_in(list: &[u8], handles: &[u32]) -> Vec<u8> {
    let rop_size = u16::try_from(list.len() + 2).unwrap();
    let size = rop_size + u16::try_from(4 * handles.len()).unwrap();
    let mut rgb = vec![0, 0, 4, 0];
    for word in [size, size, rop_size] {
        rgb.extend(word.to_le_bytes());
    }
    rgb.extend_from_slice(list);
    rgb.extend(handles.iter().copied().flat_map(u32::to_le_bytes));
    rgb
}

fn execute(ticket: &Ticket, list: &[u8], handles: &[u32], max_rop_out: u32) -> Request<Body> {
    request(
        ticket,
        http::Request::Execute {
            flags: 0,
            rop_buffer: &rgb_in(list, handles),
            max_rop_out,
        },
    )
}

fn logon(account: &Account) -> Vec<u8> {
    rop::encode_requests(&[rop::Request::Logon {
        logon_id: LOGON,
        output_handle_index: 0,
        logon_flags: 1,
        open_flags: 0,
        store_state: 0,
        essdn: Some(&dn(account)),
    }])
    .unwrap()
}

async fn payload(reply: Response<Body>) -> Bytes {
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(reply.headers()["x-responsecode"], "0");
    let bytes = reply.into_body().collect().await.unwrap().to_bytes();
    assert!(bytes.starts_with(b"DONE\r\n\r\n"));
    bytes.slice(8..)
}

async fn refused(reply: Response<Body>, status: StatusCode) {
    assert_eq!(reply.status(), status);
    assert_eq!(reply.headers()["x-responsecode"], "1");
    assert_eq!(
        reply.headers().contains_key("www-authenticate"),
        status == StatusCode::UNAUTHORIZED
    );
    assert!(reply
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .is_empty());
}

impl Fixture<'_> {
    fn store(&self) -> RetainedMapiStore {
        RetainedMapiStore::new(
            &self.factory,
            self.gate.clone(),
            self.own.domain,
            ActorId::new(self.own.user).unwrap(),
            MailboxId::new(self.own.mailbox).unwrap(),
            self.replica,
        )
        .unwrap()
    }

    async fn snapshots(&self) -> Result<[fixture::Snapshot; 2], BoxError> {
        Ok([
            fixture::snapshot(self.pg, self.own.mailbox).await?,
            fixture::snapshot(self.pg, self.other.mailbox).await?,
        ])
    }

    fn ticket(&self) -> &Ticket {
        &self.tickets.0[0]
    }

    fn read(&self, folder: u32) -> Request<Body> {
        execute(
            self.ticket(),
            &private_message(
                private_id(self.own.inbox),
                private_id(self.own.inbox_only),
                false,
            ),
            &[folder, EMPTY_HANDLE],
            MAX_OUT,
        )
    }

    async fn post(
        &self,
        transport: &mut RetainedMapiTransport<'_>,
        request: Request<Body>,
    ) -> Response<Body> {
        transport.dispatch(request, &self.ctx, ready(())).await
    }

    async fn rop(
        &self,
        transport: &mut RetainedMapiTransport<'_>,
        list: &[u8],
        handles: &[u32],
        max: u32,
        expected: u32,
    ) -> Vec<u8> {
        let request = execute(self.ticket(), list, handles, max);
        let bytes = payload(self.post(transport, request).await).await;
        let frame = http::parse_response(http::RequestType::Execute, &bytes).unwrap();
        assert!(frame.auxiliary.is_empty());
        let http::Response::Execute {
            flags: 0,
            rop_buffer,
            error_code,
        } = frame.body
        else {
            panic!("expected Execute")
        };
        assert_eq!(error_code, expected);
        rop_buffer.to_vec()
    }

    async fn connect(&self, transport: &mut RetainedMapiTransport<'_>) {
        let bytes = payload(self.post(transport, connect(self.ticket(), self.own)).await).await;
        assert!(
            matches!(http::parse_response(http::RequestType::Connect, &bytes).unwrap().body,
            http::Response::Connect { error_code: 0, display_name, .. } if display_name == "private")
        );
    }

    async fn logon(&self, transport: &mut RetainedMapiTransport<'_>) -> (u32, [u8; 16], u64) {
        let list = logon(self.own);
        let rgb = self
            .rop(transport, &list, &[EMPTY_HANDLE], MAX_OUT, 0)
            .await;
        let reply = mapi_rop::decode_rgb_out(&rgb).unwrap();
        let [root] = reply.handles.as_slice() else {
            panic!("one root")
        };
        assert!(![0, EMPTY_HANDLE].contains(root));
        let end = rgb.len() - 4;
        let requests = rop::decode_requests(&list).unwrap();
        let responses = rop::decode_responses(&rgb[10..end], &requests).unwrap();
        let [rop::Response::Logon {
            logon_flags: 1,
            folder_ids,
            store:
                rop::LogonStore::Private {
                    mailbox_guid,
                    repl_id: 1,
                    repl_guid,
                    ..
                },
        }] = responses.as_slice()
        else {
            panic!("expected a private logon")
        };
        let mut slots = [0; 13];
        slots[4] = private_id(self.own.inbox);
        assert_eq!(*folder_ids, slots);
        let mut guid = self.replica;
        guid[..4].reverse();
        guid[4..6].reverse();
        guid[6..8].reverse();
        assert_eq!(*repl_guid, guid);
        assert_ne!(*mailbox_guid, guid);
        assert_ne!(*mailbox_guid, [0; 16]);
        (*root, *mailbox_guid, folder_ids[4])
    }

    async fn open(&self, transport: &mut RetainedMapiTransport<'_>, root: u32) -> u32 {
        self.open_fid(transport, root, private_id(self.own.inbox))
            .await
    }

    async fn open_fid(
        &self,
        transport: &mut RetainedMapiTransport<'_>,
        root: u32,
        fid: u64,
    ) -> u32 {
        let rgb = self
            .rop(
                transport,
                &open_folder(fid),
                &[root, EMPTY_HANDLE],
                MAX_OUT,
                0,
            )
            .await;
        let opened = mapi_rop::decode_rgb_out(&rgb).unwrap();
        assert_eq!(opened.rops.len(), 1);
        assert_eq!(opened.rops[0].opcode, RopCode::OpenFolder);
        assert_eq!(opened.rops[0].return_value, 0);
        assert_eq!(opened.rops[0].payload, [0, 0]);
        assert_eq!(opened.handles[0], root);
        assert!(![0, root, EMPTY_HANDLE].contains(&opened.handles[1]));
        opened.handles[1]
    }

    async fn inbox(&self, transport: &mut RetainedMapiTransport<'_>) -> (u32, u32) {
        self.connect(transport).await;
        let (root, _, fid) = self.logon(transport).await;
        (root, self.open_fid(transport, root, fid).await)
    }
}

async fn message(reply: Response<Body>, folder: u32) -> u32 {
    message_with_subject(reply, folder, "oracle").await
}

async fn message_with_subject(reply: Response<Body>, folder: u32, subject: &str) -> u32 {
    let bytes = payload(reply).await;
    let http::Response::Execute {
        flags: 0,
        rop_buffer,
        error_code: 0,
    } = http::parse_response(http::RequestType::Execute, &bytes)
        .unwrap()
        .body
    else {
        panic!("expected successful OpenMessage")
    };
    let opened = mapi_rop::decode_rgb_out(rop_buffer).unwrap();
    let [record] = opened.rops.as_slice() else {
        panic!("expected one message")
    };
    assert_eq!(record.opcode, RopCode::OpenMessage);
    assert_eq!((record.handle_index, record.return_value), (1, 0));
    let mut expected = vec![0, 0];
    if subject.is_empty() {
        expected.push(1);
    } else {
        expected.push(4);
        expected.extend(subject.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    }
    expected.extend([0; 5]);
    assert_eq!(record.payload, expected);
    assert_eq!(opened.handles[0], folder);
    assert!(![0, folder, EMPTY_HANDLE].contains(&opened.handles[1]));
    opened.handles[1]
}

#[tokio::test]
async fn private_inbox_handles_are_transport_local_and_retryable() -> Result<(), BoxError> {
    run("ex13_07_retained", async |fx| {
        let store = fx.store();
        let (mut a, mut b) = (store.transport(), store.transport());
        tokio::join!(fx.connect(&mut a), fx.connect(&mut b));
        // The minimum record fits, but the complete Logon does not. The
        // original LogonId and output slot must still be reusable.
        let short = fx
            .rop(&mut a, &logon(fx.own), &[EMPTY_HANDLE], 32, 0x47d)
            .await;
        assert!(short.is_empty());
        let ((root, guid, fid), (peer, other_guid, peer_fid)) =
            tokio::join!(fx.logon(&mut a), fx.logon(&mut b));
        assert_eq!(guid, other_guid);
        assert_ne!(root, peer);
        let (folder, other_folder) = tokio::join!(
            fx.open_fid(&mut a, root, fid),
            fx.open_fid(&mut b, peer, peer_fid)
        );
        assert_ne!(folder, other_folder);
        let list = private_message(private_id(fx.own.inbox), private_id(fx.own.inbox_only), false);
        let short = fx
            .rop(&mut a, &list, &[folder, EMPTY_HANDLE], 32, 0x47d)
            .await;
        assert!(short.is_empty());
        let (first, second) = tokio::join!(
            fx.post(&mut a, fx.read(folder)),
            fx.post(&mut b, fx.read(other_folder))
        );
        let first = message(first, folder).await;
        let second = message(second, other_folder).await;
        assert_ne!(first, second);
        // Same owner, bearer and correlation fields, distinct transport.
        refused(fx.post(&mut b, fx.read(folder)).await, DENIED).await;
        let released = fx
            .rop(&mut a, RELEASE, &[first, folder, root], MAX_OUT, 0)
            .await;
        let reply = mapi_rop::decode_rgb_out(&released).unwrap();
        assert!(reply.rops.is_empty());
        assert_eq!(reply.handles, [EMPTY_HANDLE, folder, root]);
        let released = fx.rop(&mut a, RELEASE, &[root, folder], MAX_OUT, 0).await;
        let reply = mapi_rop::decode_rgb_out(&released).unwrap();
        assert!(reply.rops.is_empty());
        assert_eq!(reply.handles, [EMPTY_HANDLE; 2]);
        let bytes = payload(
            fx.post(&mut a, request(fx.ticket(), http::Request::Disconnect))
                .await,
        )
        .await;
        assert_eq!(
            http::parse_response(http::RequestType::Disconnect, &bytes)
                .unwrap()
                .body,
            http::Response::Disconnect { error_code: 0 }
        );
        refused(fx.post(&mut a, fx.read(folder)).await, DENIED).await;
        drop((a, b));
        drop(store);
        let restarted = fx.store();
        let mut fresh = restarted.transport();
        fx.connect(&mut fresh).await;
        let (new_root, new_guid, new_fid) = fx.logon(&mut fresh).await;
        assert_eq!(guid, new_guid);
        assert_ne!(root, new_root);
        let new_folder = fx.open_fid(&mut fresh, new_root, new_fid).await;
        // The GUID in Logon must also identify this mailbox to the native
        // HTTPS query selector, including the wire GUID byte order.
        let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = new_guid;
        let selector = format!("{d:02x}{c:02x}{b:02x}{a:02x}-{f:02x}{e:02x}-{h:02x}{g:02x}-{i:02x}{j:02x}-{k:02x}{l:02x}{m:02x}{n:02x}{o:02x}{p:02x}");
        let (_, domain) = fx.ticket().email.split_once('@').unwrap();
        let mut read = fx.read(new_folder);
        *read.uri_mut() = format!("/mapi/emsmdb/?MailboxId={selector}%40{domain}").parse()?;
        message(fx.post(&mut fresh, read).await, new_folder).await;
        refused(fx.post(&mut fresh, fx.read(folder)).await, DENIED).await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn private_inbox_rejects_foreign_identity_object_and_write_requests() -> Result<(), BoxError>
{
    run("ex13_07_retained_isolation", async |fx| {
        let store = fx.store();
        for req in [
            connect(fx.ticket(), fx.other),
            connect(&fx.tickets.0[2], fx.other),
        ] {
            refused(fx.post(&mut store.transport(), req).await, DENIED).await;
        }
        let mut wrong = connect(fx.ticket(), fx.own);
        *wrong.uri_mut() = "/mapi/emsmdb/?MailboxId=foreign%40example.test".parse()?;
        refused(fx.post(&mut store.transport(), wrong).await, DENIED).await;
        let mut invalid = connect(fx.ticket(), fx.own);
        invalid.headers_mut().remove("authorization");
        refused(
            fx.post(&mut store.transport(), invalid).await,
            StatusCode::UNAUTHORIZED,
        )
        .await;
        let mut public = logon(fx.own);
        public[3] = 0;
        for request in [
            execute(fx.ticket(), &logon(fx.other), &[EMPTY_HANDLE], MAX_OUT),
            execute(fx.ticket(), &public, &[EMPTY_HANDLE], MAX_OUT),
            execute(&fx.tickets.0[1], &logon(fx.own), &[EMPTY_HANDLE], MAX_OUT),
        ] {
            let mut transport = store.transport();
            fx.connect(&mut transport).await;
            refused(fx.post(&mut transport, request).await, DENIED).await;
        }
        let inbox = private_id(fx.own.inbox);
        let mid = private_id(fx.own.inbox_only);
        for folder in [
            private_id(fx.other.inbox),
            private_id(fx.own.label),
            fx.own.inbox as u64,
            inbox ^ 3,
            1,
            u64::MAX,
        ] {
            let mut transport = store.transport();
            fx.connect(&mut transport).await;
            let (root, _, _) = fx.logon(&mut transport).await;
            let req = execute(
                fx.ticket(),
                &open_folder(folder),
                &[root, EMPTY_HANDLE],
                MAX_OUT,
            );
            refused(fx.post(&mut transport, req).await, DENIED).await;
        }
        for list in [
            private_message(inbox, private_id(fx.other.inbox_only), false),
            private_message(inbox, fx.own.inbox_only as u64, false),
            private_message(inbox, mid ^ 3, false),
            private_message(inbox, 1, false),
            private_message(inbox, mid, true),
            message_rop(inbox, None),
            vec![0x05, LOGON, 0, 1, 0x10],
            rop::encode_requests(&[rop::Request::GetPropertiesSpecific {
                logon_id: LOGON,
                input_handle_index: 0,
                property_size_limit: 0,
                want_unicode: true,
                property_tags: vec![rop::PropertyTag {
                    property_id: 0x0037,
                    property_type: rop::PTYP_STRING,
                }],
            }])
            .unwrap(),
        ] {
            let mut transport = store.transport();
            let (_, folder) = fx.inbox(&mut transport).await;
            let req = execute(fx.ticket(), &list, &[folder, EMPTY_HANDLE], MAX_OUT);
            refused(fx.post(&mut transport, req).await, DENIED).await;
        }
        let mut transport = store.transport();
        let (root, folder) = fx.inbox(&mut transport).await;
        let handle = message(fx.post(&mut transport, fx.read(folder)).await, folder).await;
        let submit = execute(fx.ticket(), SUBMIT, &[handle], MAX_OUT);
        refused(fx.post(&mut transport, submit).await, DENIED).await;
        let mut transport = store.transport();
        let (next_root, _) = fx.inbox(&mut transport).await;
        assert_ne!(root, next_root);
        refused(fx.post(&mut transport, fx.read(next_root)).await, DENIED).await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn private_inbox_drops_cancelled_stale_and_revoked_results() -> Result<(), BoxError> {
    run("ex13_07_retained_delivery", async |fx| {
        let store = fx.store();
        let mut transport = store.transport();
        let (_, folder) = fx.inbox(&mut transport).await;
        let (sent, encoded) = tokio::sync::oneshot::channel();
        tokio::select! {
            ready = encoded => ready.unwrap(),
            _ = transport.dispatch(fx.read(folder), &fx.ctx, async move {
                sent.send(()).unwrap();
                std::future::pending::<()>().await;
            }) => panic!("delivered a suspended message"),
        }
        refused(fx.post(&mut transport, fx.read(folder)).await, DENIED).await;

        let mut transport = store.transport();
        let (_, folder) = fx.inbox(&mut transport).await;
        let released = fx.rop(&mut transport, RELEASE, &[folder], MAX_OUT, 0).await;
        assert_eq!(
            mapi_rop::decode_rgb_out(&released).unwrap().handles,
            [EMPTY_HANDLE]
        );
        refused(fx.post(&mut transport, fx.read(folder)).await, DENIED).await;

        let mut transport = store.transport();
        let (_, folder) = fx.inbox(&mut transport).await;
        let stale = transport
            .dispatch(fx.read(folder), &fx.ctx, async {
                assert_eq!(
                    fx.pg
                        .execute(
                            "UPDATE public.messages SET subject = 'changed before delivery'
                  WHERE mailbox_id = $1 AND folder_id = $2 AND id = $3",
                            &[&fx.own.mailbox, &fx.own.inbox, &fx.own.inbox_only],
                        )
                        .await
                        .unwrap(),
                    1
                );
            })
            .await;
        refused(stale, DENIED).await;
        refused(fx.post(&mut transport, fx.read(folder)).await, DENIED).await;

        let mut transport = store.transport();
        let (_, folder) = fx.inbox(&mut transport).await;
        let revoked = transport
            .dispatch(fx.read(folder), &fx.ctx, async {
                assert_eq!(
                    fx.pg
                        .execute(
                            "UPDATE public.oauth_tokens SET revoked_at = now()
                  WHERE user_id = $1 AND family_id = $2::text::uuid AND token_type = 'refresh'
                    AND revoked_at IS NULL AND rotated_at IS NULL",
                            &[&fx.own.user, &fx.ticket().family],
                        )
                        .await
                        .unwrap(),
                    1
                );
            })
            .await;
        refused(revoked, StatusCode::UNAUTHORIZED).await;
        refused(
            fx.post(&mut transport, fx.read(folder)).await,
            StatusCode::UNAUTHORIZED,
        )
        .await;
        refused(
            fx.post(&mut store.transport(), connect(fx.ticket(), fx.own))
                .await,
            StatusCode::UNAUTHORIZED,
        )
        .await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn private_inbox_bounds_frames_and_single_operation_batches() -> Result<(), BoxError> {
    run("ex13_07_retained_limits", async |fx| {
        let store = fx.store();
        for (bytes, expected) in [
            (
                vec![0; http::MAX_FRAME_BYTES + 1],
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (vec![0; 3], StatusCode::BAD_REQUEST),
        ] {
            let mut req = connect(fx.ticket(), fx.own);
            *req.body_mut() = Full::new(Bytes::from(bytes))
                .map_err(|never| match never {})
                .boxed();
            refused(fx.post(&mut store.transport(), req).await, expected).await;
        }
        let mut t = store.transport();
        let (_, folder) = fx.inbox(&mut t).await;
        let chain = RELEASE.repeat(mapi_rop::MAX_ROPS + 1);
        // Each distinct request is a valid OpenFolder input until the bound.
        let roots = open_folder(private_id(fx.own.inbox)).repeat(mapi_rop::MAX_ROPS + 1);
        let req = execute(fx.ticket(), &roots, &[folder, EMPTY_HANDLE], MAX_OUT);
        refused(fx.post(&mut t, req).await, StatusCode::PAYLOAD_TOO_LARGE).await;
        let mut t = store.transport();
        let (_, folder) = fx.inbox(&mut t).await;
        let replay = execute(fx.ticket(), &chain, &[folder], MAX_OUT);
        refused(fx.post(&mut t, replay).await, DENIED).await;

        // A legal OpenFolder -> OpenMessage chain must fail solely because
        // this retained reader admits exactly one operation per request.
        let mut t = store.transport();
        fx.connect(&mut t).await;
        let (root, _, _) = fx.logon(&mut t).await;
        let inbox = private_id(fx.own.inbox);
        let mut open = private_message(inbox, private_id(fx.own.inbox_only), false);
        open[2..4].copy_from_slice(&[1, 2]);
        let linked = [open_folder(inbox), open].concat();
        let slots = [root, EMPTY_HANDLE, EMPTY_HANDLE];
        let req = execute(fx.ticket(), &linked, &slots, MAX_OUT);
        refused(fx.post(&mut t, req).await, DENIED).await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn private_inbox_release_does_not_replenish_lifetime_issuance() -> Result<(), BoxError> {
    run("ex13_07_retained_issuance", async |fx| {
        let store = fx.store();
        let mut transport = store.transport();
        fx.connect(&mut transport).await;
        let (root, _, _) = fx.logon(&mut transport).await;
        let mut last = root;
        for _ in 1..mapi_rop::MAX_HANDLES {
            let folder = fx.open(&mut transport, root).await;
            assert_eq!(folder, last + 1);
            last = folder;
        }
        // At the lifetime ceiling a short Release is still retryable, and
        // its successful retry creates space in the active table only.
        assert!(fx
            .rop(&mut transport, RELEASE, &[last, root], 17, 0x047d)
            .await
            .is_empty());
        let released = fx.rop(&mut transport, RELEASE, &[last, root], 18, 0).await;
        let output = mapi_rop::decode_rgb_out(&released).unwrap();
        assert!(output.rops.is_empty());
        assert_eq!(output.handles, [EMPTY_HANDLE, root]);
        let req = execute(
            fx.ticket(),
            &open_folder(private_id(fx.own.inbox)),
            &[root, EMPTY_HANDLE],
            MAX_OUT,
        );
        refused(
            fx.post(&mut transport, req).await,
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;
        Ok(())
    })
    .await
}
