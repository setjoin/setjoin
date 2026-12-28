// EX13-07 (#1555). Exercise the opt-in EMSMDB host contract in process.
// The test host supplies Connect/Logon, a one-file stage and PostgreSQL
// bindings. The adapters own ROP execution, handles and submission receipts.

#[path = "ex13_07_mapi_store_pg_e2e/retained.rs"]
mod retained;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use bytes::Bytes;
use futures_util::{future::BoxFuture, FutureExt};
use http_body_util::{BodyExt, Full};
use hyper::{Request, StatusCode};
use serde_json::{json, Value};
use setjoin_authz::principals::{MailboxPrincipal, PrincipalError, TxFactory};
use setjoin_conformance::{
    fixture::{self, Account},
    harness::{request_tx, BoxError, Db},
};
use setjoin_contracts::ids::{ActorId, MailboxId};
use setjoin_http_adapters::{
    mapi_emsmdb_adapter::{self as ems, Scope, StoreData, StoreOperation, StoreReply},
    mapi_rop_table_adapter::TableSession,
    mapi_submit_message_adapter as submit,
};
use setjoin_http_wire::{
    mapi_emsmdb_rop_table::Row,
    mapi_http as mapi, mapi_notification,
    mapi_nspi::SessionContext,
    mapi_rop::{self, RopCode, EMPTY_HANDLE},
    mapi_rop_codec as rop,
    mapi_session_engine::SessionScope,
    mapi_submit_message::{self as wire, ROP_SUBMIT_MESSAGE},
};
use sha2::{Digest, Sha256};
use std::{panic::AssertUnwindSafe, sync::Arc};
use tokio::sync::Mutex;
use tokio_postgres::{Client, NoTls};

const DENIED: StatusCode = StatusCode::FORBIDDEN;
const DN: &str = "/o=Store";
const SUBJECT: &str = "Store draft";
const FILE: &str = "note.txt";
const LOGON: u8 = 4;
const ROOT: u32 = 42;
const CREATE: u8 = 0x06;
const SUBMIT: &[u8] = &[ROP_SUBMIT_MESSAGE, LOGON, 0, 0];
const CONTENTS: &[u8] = &[RopCode::GetContentsTable as u8, LOGON, 0, 1, 0];

struct PgStore {
    app: Mutex<Client>,
    worker: Arc<Mutex<Client>>,
    submission: submit::MapiSubmitMessageAdapter,
    address: String,
    recipient: String,
    digest: String,
    bytes: Mutex<Vec<u8>>,
}

impl ems::MailboxStore for PgStore {
    fn execute<'a>(
        &'a self,
        principal: &'a MailboxPrincipal,
        scope: Scope<'a>,
        folder_id: u64,
        operation: StoreOperation<'a>,
    ) -> BoxFuture<'a, Result<StoreReply, StatusCode>> {
        let tenant = scope.context.tenant_id();
        if let StoreOperation::SubmitMessage(target) = operation {
            return Box::pin(async move {
                if target.folder_id() != folder_id {
                    return Err(DENIED);
                }
                self.submit(principal, tenant, target, &self.address).await
            });
        }
        Box::pin(async move {
            let mailbox = principal.mailbox().get();
            let actor = principal.actor().get();
            let folder = i64::try_from(folder_id).map_err(|_| DENIED)?;
            let mut conn = self.app.lock().await;
            let tx = conn.transaction().await.expect("begin store operation");
            tx.query_one(
                "SELECT set_config('app.current_user_id',$1::bigint::text,true),
                        set_config('app.current_mailbox_id',$2::bigint::text,true)",
                &[&actor, &mailbox],
            )
            .await
            .expect("bind app scope");
            let owner = tx
                .query_opt(
                    "SELECT mb.domain_id, mb.id, t.id, t.name
                   FROM mailboxes mb JOIN tags t ON t.mailbox_id=mb.id
                   JOIN users u ON u.id=mb.user_id AND u.enabled
                  WHERE mb.id=$1 AND mb.user_id=$2 AND mb.domain_id=$3 AND t.id=$4
                    AND mb.enabled AND mailbox_lifecycle_access_allowed(mb.id)
                  FOR SHARE OF mb",
                    &[&mailbox, &actor, &tenant, &folder],
                )
                .await
                .expect("resolve live folder")
                .ok_or(DENIED)?;
            let reply = |data| StoreReply {
                tenant_id: owner.get(0),
                mailbox: MailboxId::new(owner.get(1)).expect("mailbox"),
                folder_id: owner.get::<_, i64>(2) as u64,
                data,
            };
            let data = match operation {
                StoreOperation::SubmitMessage(_) => unreachable!("handled before app transaction"),
                StoreOperation::OpenFolder => StoreData::Folder { has_rules: false },
                StoreOperation::GetContentsTable { binding, .. } => {
                    let values: Vec<_> = tx
                        .query(
                            "SELECT coalesce(subject,'') FROM messages
                          WHERE mailbox_id=$1 AND folder_id=$2 AND NOT is_deleted ORDER BY id",
                            &[&mailbox, &folder],
                        )
                        .await
                        .expect("folder contents")
                        .iter()
                        .map(|r| [rop::PropertyValue::PtypString(r.get(0))])
                        .collect();
                    let rows: Vec<_> = values
                        .iter()
                        .map(|values| Row {
                            tenant_id: tenant,
                            mailbox_id: mailbox,
                            values,
                        })
                        .collect();
                    let session = SessionScope::new(
                        scope.context,
                        mapi_notification::Session {
                            mailbox_id: mailbox,
                            session_id: 1,
                        },
                        DN,
                        [1; 16],
                    )
                    .expect("table scope");
                    let schema = [rop::PropertyTag {
                        property_id: 0x0037,
                        property_type: rop::PTYP_STRING,
                    }];
                    let (_, contents) =
                        TableSession::open_contents(binding, session, &schema, &rows)?;
                    StoreData::Contents(contents)
                }
                StoreOperation::OpenMessage { message_id, .. } => {
                    let mid = i64::try_from(message_id).map_err(|_| DENIED)?;
                    let row = tx
                        .query_opt(
                            "SELECT id, coalesce(subject,''), jsonb_array_length(to_addrs)
                           FROM messages WHERE mailbox_id=$1 AND folder_id=$2 AND id=$3
                            AND NOT is_deleted",
                            &[&mailbox, &folder, &mid],
                        )
                        .await
                        .expect("resolve MID")
                        .ok_or(DENIED)?;
                    StoreData::Message {
                        message_id: row.get::<_, i64>(0) as u64,
                        has_named_properties: false,
                        subject: row.get(1),
                        recipient_count: u16::try_from(row.get::<_, i32>(2)).expect("count"),
                    }
                }
                StoreOperation::CreateMessage { .. } if owner.get::<_, String>(3) == "Drafts" => {
                    let size = self.bytes.lock().await.len();
                    let create = json!({"draft": {
                        "mailboxIds": { (folder.to_string()): true },
                        "to": [{"email": self.recipient}], "subject": SUBJECT,
                        "bodyValues": {"text": {"value": "Cover note"}},
                        "attachments": [{"name": FILE, "type": "text/plain",
                            "blobId": self.digest, "size": size}]
                    }})
                    .to_string();
                    let row = tx
                        .query_one(
                            "SELECT jmap_email_set_create($1,$2::text::jsonb)::text",
                            &[&mailbox, &create],
                        )
                        .await
                        .expect("create draft");
                    let result: Value = serde_json::from_str(row.get(0)).expect("creation result");
                    assert_eq!(result["notCreated"], json!({}));
                    StoreData::Created {
                        message_id: result["created"]["draft"]["id"]
                            .as_str()
                            .expect("draft ID")
                            .parse()
                            .expect("MID"),
                    }
                }
                StoreOperation::CreateMessage { .. } => return Err(DENIED),
            };
            tx.commit().await.expect("commit store operation");
            Ok(reply(data))
        })
    }
}

impl PgStore {
    async fn submit<'a>(
        &'a self,
        principal: &'a MailboxPrincipal,
        tenant: i64,
        target: submit::SubmitTarget,
        address: &'a str,
    ) -> Result<StoreReply, StatusCode> {
        let mailbox = principal.mailbox().get();
        let actor = principal.actor().get();
        let folder = i64::try_from(target.folder_id()).map_err(|_| DENIED)?;
        let mid = i64::try_from(target.message_id()).map_err(|_| DENIED)?;
        // Resolve the live owner and draft in one statement, then release the worker.
        let row = {
            let conn = self.worker.lock().await;
            conn.query_opt(
                "SELECT m.folder_id, m.id, m.from_addr, m.to_addrs #>> '{0,email}', m.raw_ref,
                        a.filename, decode(a.blob_sha256,'hex'),
                        substr(sha256(convert_to(m.message_id,'UTF8')),1,16),
                        mail_submit_identity($4,m.mailbox_id,m.from_addr,'owner',false)::text,
                        mail_source_fingerprint(m.mailbox_id,m.id,m.received_at),
                        mb.domain_id, mb.id
                   FROM messages m JOIN message_attachments a
                     ON (a.message_id,a.received_at)=(m.id,m.received_at)
                   JOIN mailboxes mb ON mb.id=m.mailbox_id
                   JOIN tags t ON t.mailbox_id=mb.id AND t.id=m.folder_id
                   JOIN users u ON u.id=mb.user_id AND u.enabled
                  WHERE m.mailbox_id=$1 AND m.folder_id=$2 AND m.id=$3
                    AND m.is_draft AND NOT m.is_deleted
                    AND mb.user_id=$4 AND mb.domain_id=$5 AND mb.email=$6
                    AND mb.enabled AND mailbox_lifecycle_access_allowed(mb.id)",
                &[&mailbox, &folder, &mid, &actor, &tenant, &address],
            )
            .await
            .expect("resolve submission")
            .ok_or(DENIED)?
        };
        let folder_id = row.get::<_, i64>(0) as u64;
        let mid: i64 = row.get(1);
        let from_addr: String = row.get(2);
        let to_addr: String = row.get(3);
        let raw: String = row.get(4);
        let filename: String = row.get(5);
        let sha256 = row.get::<_, &[u8]>(6).try_into().expect("SHA-256");
        let stage_key = row.get::<_, &[u8]>(7).try_into().expect("stage key");
        let authority: Value = serde_json::from_str(row.get(8)).expect("sender authority");
        let source: String = row.get(9);
        let tenant_id = row.get(10);
        let owner = MailboxId::new(row.get(11)).expect("mailbox");
        let bytes = self.bytes.lock().await.clone();
        let files = [wire::StagedAttachment {
            filename: &filename,
            content: &bytes,
            sha256,
        }];
        let to = [to_addr.as_str()];
        let snapshot: submit::StoreMessage<'_> = submit::StoreMessage {
            folder_id,
            message_id: mid as u64,
            resolved: submit::ResolvedMessage {
                key: submit::IdempotencyKey {
                    id: stage_key,
                    scope: submit::SubmissionScope {
                        tenant_id: tenant,
                        actor_id: actor,
                        mailbox_id: mailbox,
                    },
                },
                message: wire::Message {
                    represented_mailbox_id: mailbox,
                    mode: wire::SendMode::Owner,
                    from: &from_addr,
                    sender: None,
                    to: &to,
                    cc: &[],
                    bcc: &[],
                    non_attachment_content: raw.as_bytes(),
                    attachments: &files,
                    deferred_send_time: None,
                    sensitivity: None,
                },
                context: wire::SubmitContext {
                    logon_id: target.logon(),
                    input_handle_index: target.index(),
                    sender_mailbox_id: mailbox,
                    actor_address: address,
                    represented_address: address,
                    rights: wire::MailboxRights {
                        mailbox_id: mailbox,
                        full_access: true,
                        send_as: false,
                        send_on_behalf: false,
                    },
                    policy: wire::SubmitPolicy {
                        max_recipients: 1,
                        max_delay_seconds: 0,
                        minimum_sensitivity: wire::Sensitivity::Normal,
                        encrypt_from: None,
                        sent_copy: wire::SentCopyPolicy::SenderOnly,
                    },
                    now_utc_filetime: 133_000_000_000_000_000,
                    encryption_verified: false,
                },
            },
        };
        let worker = Arc::clone(&self.worker);
        let raw_owned = raw.clone();
        let source_owned = source.clone();
        let authority_owned = authority.clone();
        let address_owned = address.to_owned();
        let confirmed = self
            .submission
            .submit_store(
                principal,
                target,
                snapshot,
                move |caps: submit::SendCapabilities,
                      resolved: submit::ResolvedMessage<'_>,
                      plan: wire::SubmitPlan| -> BoxFuture<'static, Result<(), submit::DispatchError>> {
                    assert_eq!(plan.mode, wire::SendMode::Owner);
                    assert_eq!(plan.sent_mailbox_ids, [mailbox]);
                    assert_eq!(plan.recipient_count, 1);
                    assert_eq!(plan.deferred_send_time_utc, None);
                    assert!(caps.send_as.is_none());
                    let file = resolved.message.attachments[0];
                    // The fixture contains one ASCII text file. Supply the assembled
                    // wire in the reducer's processed-raw map, keyed by creation ID.
                    let (headers, body) = raw_owned
                        .split_once("Content-Type: ")
                        .expect("draft MIME");
                    let content = STANDARD.encode(file.content);
                    let wire = format!(
                        "{headers}MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=store\r\n\r\n\
                         --store\r\nContent-Type: {body}\r\n--store\r\nContent-Type: text/plain\r\n\
                         Content-Transfer-Encoding: base64\r\n\
                         Content-Disposition: attachment; filename=\"{}\"\r\n\r\n{content}\r\n--store--\r\n",
                        file.filename
                    );
                    // Only owned data enters the commit future, including the verified MIME.
                    Box::pin(async move {
                        let mailbox = caps.submit.mailbox().get();
                        let actor = caps.submit.actor().get();
                        let mut conn = worker.lock().await;
                        let tx = conn.transaction().await.expect("begin submission");
                        tx.query_opt(
                            "SELECT m.id FROM messages m
                               JOIN mailboxes mb ON mb.id=m.mailbox_id
                               JOIN tags t ON t.mailbox_id=mb.id AND t.id=m.folder_id
                               JOIN users u ON u.id=mb.user_id AND u.enabled
                               JOIN message_attachments a
                                 ON (a.message_id,a.received_at)=(m.id,m.received_at)
                              WHERE m.mailbox_id=$1 AND m.folder_id=$2 AND m.id=$3
                                AND m.is_draft AND NOT m.is_deleted
                                AND mb.user_id=$4 AND mb.domain_id=$5 AND mb.email=$6
                                AND mb.enabled AND mailbox_lifecycle_access_allowed(mb.id)
                                AND mail_source_fingerprint(m.mailbox_id,m.id,m.received_at)=$7
                              FOR UPDATE OF m FOR SHARE OF mb, a",
                            &[&mailbox, &folder, &mid, &actor, &tenant, &address_owned, &source_owned],
                        )
                        .await
                        .expect("re-lock submission")
                        .ok_or(submit::DispatchError::Forbidden)?;
                        let create = json!({"send": {"emailId": mid.to_string()}}).to_string();
                        let processed = json!({"send": {
                            "authority": authority_owned, "source": source_owned,
                            "raw_ref": wire, "size": wire.len()
                        }})
                        .to_string();
                        let reply = tx
                            .query_one(
                                "SELECT jmap_email_submission_set($1,$2,$3::text::jsonb,$4::text::jsonb,NULL)::text",
                                &[&mailbox, &actor, &create, &processed],
                            )
                            .await
                            .expect("submission reducer");
                        let result: Value =
                            serde_json::from_str(reply.get(0)).expect("submission result");
                        assert_eq!(result["notCreated"], json!({}));
                        assert_eq!(result["created"]["send"]["emailId"], mid.to_string());
                        assert_eq!(result["created"]["send"]["heldForApproval"], false);
                        tx.commit()
                            .await
                            .map_err(|_| submit::DispatchError::Unavailable)
                    })
                },
            )
            .await?;
        Ok(StoreReply {
            tenant_id,
            mailbox: owner,
            folder_id,
            data: StoreData::Submitted(confirmed),
        })
    }
}

fn scope(tenant: i64) -> Scope<'static> {
    Scope {
        context: SessionContext::new(tenant, "staff", [1; 16]).expect("directory scope"),
        abp_id: 1,
    }
}

struct Transport<'a> {
    principal: &'a MailboxPrincipal,
    current: Scope<'static>,
    session: ems::Session<'static>,
    store: Arc<PgStore>,
    drafts: u64,
}

impl<'a> Transport<'a> {
    async fn connect(fx: &'a Fixture<'_>) -> Self {
        let current = scope(fx.sender.domain);
        let mut client = Self {
            principal: &fx.principal,
            current,
            session: ems::Session::new(&fx.principal, current).expect("authenticated session"),
            store: fx.store.clone(),
            drafts: fx.drafts,
        };
        client
            .post(
                mapi::Request::Connect {
                    user_dn: DN,
                    flags: 0,
                    default_code_page: 1252,
                    lcid_string: 1033,
                    lcid_sort: 1033,
                },
                StatusCode::OK,
            )
            .await;
        let logon = rop::encode_requests(&[rop::Request::Logon {
            logon_id: LOGON,
            output_handle_index: 0,
            logon_flags: 1,
            open_flags: 0,
            store_state: 0,
            essdn: None,
        }])
        .expect("Logon");
        let rgb = client
            .execute(&logon, &[EMPTY_HANDLE], StatusCode::OK)
            .await;
        let reply = mapi_rop::decode_rgb_out(&rgb).expect("Logon reply");
        assert_eq!(reply.handles, [ROOT]);
        assert_eq!(reply.rops[0].opcode, RopCode::Logon);
        assert_eq!(reply.rops[0].return_value, 0);
        client
    }

    async fn post(&mut self, body: mapi::Request<'_>, status: StatusCode) -> Vec<u8> {
        let connect = matches!(body, mapi::Request::Connect { .. });
        let bytes = mapi::encode_request(&mapi::Frame {
            body,
            auxiliary: vec![],
        })
        .expect("frame");
        let request = Request::post("/mapi/emsmdb/")
            .header("content-type", mapi::CONTENT_TYPE)
            .header("x-requesttype", if connect { "Connect" } else { "Execute" })
            .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
            .header("x-requestid", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
            .header("x-clientapplication", "Outlook/16.0.1234.5678")
            .body(
                Full::new(Bytes::from(bytes))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .expect("request");
        let store = self.store.clone();
        let drafts = self.drafts;
        let response = ems::MapiEmsmdbAdapter { enabled: true }
            .handle(
                request,
                Some(ems::Admission {
                    principal: self.principal,
                    current: self.current,
                    session: &mut self.session,
                }),
                async move |_, op| match op {
                    ems::Operation::Connect(_) => Ok(ems::Reply::StoreConnect {
                        store,
                        response: mapi::Response::Connect {
                            error_code: 0,
                            polls_max: 10,
                            retry_count: 3,
                            retry_delay: 5,
                            dn_prefix: "",
                            display_name: "Store".into(),
                        },
                    }),
                    ems::Operation::Execute {
                        requests: [rop::Request::Logon { .. }],
                        ..
                    } => Ok(ems::Reply::Execute {
                        handles: vec![ROOT],
                        responses: vec![rop::Response::Logon {
                            logon_flags: 1,
                            folder_ids: [drafts; 13],
                            store: rop::LogonStore::Private {
                                response_flags: 0,
                                mailbox_guid: [1; 16],
                                repl_id: 1,
                                repl_guid: [2; 16],
                                logon_time: [0; 8],
                                gwart_time: 0,
                                store_state: 0,
                            },
                        }],
                    }),
                    _ => panic!("store request escaped to legacy dispatch"),
                },
            )
            .await;
        assert_eq!(response.status(), status);
        assert_eq!(
            response.headers()["x-responsecode"],
            if status.is_success() { "0" } else { "1" }
        );
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("reply")
            .to_bytes();
        if !status.is_success() {
            assert!(bytes.is_empty());
            return vec![];
        }
        let kind = if connect {
            mapi::RequestType::Connect
        } else {
            mapi::RequestType::Execute
        };
        let frame = mapi::parse_response(kind, bytes.strip_prefix(b"DONE\r\n\r\n").expect("DONE"))
            .expect("response frame");
        match frame.body {
            mapi::Response::Connect { error_code: 0, .. } if connect => vec![],
            mapi::Response::Execute {
                error_code: 0,
                flags: 0,
                rop_buffer,
            } => rop_buffer.to_vec(),
            _ => panic!("unexpected MAPI response"),
        }
    }

    async fn execute(&mut self, list: &[u8], handles: &[u32], status: StatusCode) -> Vec<u8> {
        let rop_size = u16::try_from(list.len() + 2).expect("RopSize");
        let size = rop_size + u16::try_from(4 * handles.len()).expect("handle bytes");
        let mut rgb = vec![0, 0, 4, 0];
        for word in [size, size, rop_size] {
            rgb.extend(word.to_le_bytes());
        }
        rgb.extend_from_slice(list);
        rgb.extend(handles.iter().copied().flat_map(u32::to_le_bytes));
        self.post(
            mapi::Request::Execute {
                flags: 0,
                rop_buffer: &rgb,
                max_rop_out: 1024,
            },
            status,
        )
        .await
    }

    async fn open(&mut self, list: &[u8], input: u32, expected: &[u8]) -> u32 {
        let rgb = self
            .execute(list, &[input, EMPTY_HANDLE], StatusCode::OK)
            .await;
        let result = mapi_rop::decode_rgb_out(&rgb).expect("store reply");
        assert_eq!(result.rops.len(), 1);
        let record = &result.rops[0];
        assert_eq!(record.opcode as u8, list[0]);
        assert_eq!((record.handle_index, record.return_value), (1, 0));
        assert_eq!(record.payload, expected);
        assert_eq!(result.handles.len(), 2);
        assert_eq!(result.handles[0], input);
        assert!(![0, EMPTY_HANDLE, input].contains(&result.handles[1]));
        result.handles[1]
    }

    async fn create(&mut self, folder: u32) -> (i64, u32) {
        let rgb = self
            .execute(
                &message_rop(self.drafts, None),
                &[folder, EMPTY_HANDLE],
                StatusCode::OK,
            )
            .await;
        // Create and Submit are outside the generic RopCode decoder.
        assert_eq!(&rgb[..10], &[0, 0, 4, 0, 25, 0, 25, 0, 17, 0]);
        assert_eq!(&rgb[10..17], &[CREATE, 1, 0, 0, 0, 0, 1]);
        let mid = i64::from_le_bytes(rgb[17..25].try_into().expect("created MID"));
        assert!(mid > 0);
        assert_eq!(&rgb[25..29], &folder.to_le_bytes());
        let handle = u32::from_le_bytes(rgb[29..].try_into().expect("draft handle"));
        assert!(![0, EMPTY_HANDLE, folder].contains(&handle));
        (mid, handle)
    }
}

fn open_folder(id: u64) -> Vec<u8> {
    rop::encode_requests(&[rop::Request::OpenFolder {
        logon_id: LOGON,
        input_handle_index: 0,
        output_handle_index: 1,
        folder_id: id,
        open_mode_flags: 0,
    }])
    .expect("OpenFolder")
}

fn message_rop(folder: u64, open: Option<(i64, bool)>) -> Vec<u8> {
    let opcode = if open.is_some() {
        RopCode::OpenMessage as u8
    } else {
        CREATE
    };
    let mut list = vec![opcode, LOGON, 0, 1];
    list.extend(1252u16.to_le_bytes());
    list.extend(folder.to_le_bytes());
    if let Some((mid, writable)) = open {
        list.push(u8::from(writable));
        list.extend(mid.to_le_bytes());
    } else {
        list.push(0);
    }
    list
}

struct Fixture<'a> {
    factory: &'a TxFactory,
    owner: &'a Client,
    sender: &'a Account,
    other: &'a Account,
    principal: MailboxPrincipal,
    drafts: u64,
    store: Arc<PgStore>,
}

impl Fixture<'_> {
    async fn snapshots(&self) -> Result<[fixture::Snapshot; 2], BoxError> {
        Ok([
            fixture::snapshot(self.owner, self.sender.mailbox).await?,
            fixture::snapshot(self.owner, self.other.mailbox).await?,
        ])
    }

    async fn draft(&self) -> (Transport<'_>, u32, i64, u32) {
        let mut client = Transport::connect(self).await;
        let folder = client.open(&open_folder(self.drafts), ROOT, &[0, 0]).await;
        let (mid, handle) = client.create(folder).await;
        (client, folder, mid, handle)
    }
}

async fn run(
    case: &str,
    exercise: impl AsyncFnOnce(&Fixture<'_>) -> Result<(), BoxError>,
) -> Result<(), BoxError> {
    let Some(db) = Db::for_case(case) else {
        return Ok(());
    };
    let factory = request_tx(db.app_dsn(), 2)?;
    let app = db.connect_command().await?;
    let (worker, connection) = tokio_postgres::connect(
        db.worker
            .as_deref()
            .ok_or("submission requires the worker pool")?,
        NoTls,
    )
    .await?;
    let driver = tokio::spawn(connection);
    let owner = db.connect().await?;
    let sender = fixture::account(&owner, "store").await?;
    let other = match fixture::account(&owner, "recipient").await {
        Ok(account) => account,
        Err(error) => {
            fixture::remove(&owner, &sender).await?;
            return Err(error);
        }
    };
    let bytes = format!("Store attachment for {}\n", sender.mailbox).into_bytes();
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let mut blob_created = false;
    let outcome = AssertUnwindSafe(async {
        assert_ne!(sender.domain, other.domain);
        let principal = factory
            .mint_capability_primary_mailbox(
                ActorId::new(sender.user).map_err(|_| "actor")?,
                "",
                "",
            )
            .await?;
        assert_eq!(principal.mailbox().get(), sender.mailbox);
        let drafts = owner
            .query_one(
                "SELECT t.id, mb.email FROM tags t JOIN mailboxes mb ON mb.id=t.mailbox_id
                  WHERE mb.id=$1 AND mb.user_id=$2 AND mb.domain_id=$3 AND t.name='Drafts'",
                &[&sender.mailbox, &sender.user, &sender.domain],
            )
            .await?;
        let recipient = owner
            .query_one(
                "SELECT email FROM mailboxes WHERE id=$1 AND user_id=$2 AND domain_id=$3",
                &[&other.mailbox, &other.user, &other.domain],
            )
            .await?
            .get(0);
        owner
            .execute(
                "INSERT INTO blobs(sha256,minio_ref,size_bytes,content_type)
             VALUES($1,$2,$3,'text/plain')",
                &[
                    &digest,
                    &format!("mailblobs/{digest}"),
                    &(bytes.len() as i64),
                ],
            )
            .await?;
        blob_created = true;
        // The receipt ledger is private and shared across all transports.
        let mut submission = submit::MapiSubmitMessageAdapter::default();
        submission.enabled = true;
        let store = Arc::new(PgStore {
            app: Mutex::new(app),
            worker: Arc::new(Mutex::new(worker)),
            submission,
            address: drafts.get(1),
            recipient,
            digest: digest.clone(),
            bytes: Mutex::new(bytes),
        });
        exercise(&Fixture {
            factory: &factory,
            owner: &owner,
            sender: &sender,
            other: &other,
            principal,
            drafts: drafts.get::<_, i64>(0).try_into()?,
            store,
        })
        .await
    })
    .catch_unwind()
    .await;
    let worker_result = driver.await;
    for account in [&sender, &other] {
        owner.execute(
            "DELETE FROM webhook_publications WHERE subject_user_id=$1 AND subject_mailbox_id=$2",
            &[&account.user, &account.mailbox],
        ).await?;
        owner
            .execute(
                "DELETE FROM push_intents WHERE mailbox_id=$1",
                &[&account.mailbox],
            )
            .await?;
        owner
            .execute(
                "DELETE FROM message_retention_tags t USING messages m                  WHERE t.message_id = m.id AND t.received_at = m.received_at AND m.mailbox_id = $1",
                &[&account.mailbox],
            )
            .await?;
    }
    owner
        .execute(
            "DELETE FROM orphaned_message_blobs o USING mailboxes mb
          WHERE mb.id=$1 AND mb.user_id=$2 AND strpos(o.raw_ref,'From: ' || mb.email || chr(13))>0",
            &[&sender.mailbox, &sender.user],
        )
        .await?;
    let first = fixture::remove(&owner, &sender).await;
    let second = fixture::remove(&owner, &other).await;
    if blob_created {
        owner
            .execute(
                "DELETE FROM blobs WHERE sha256=$1 AND NOT public.blob_has_live_reference(sha256)",
                &[&digest],
            )
            .await?;
    }
    first?;
    second?;
    worker_result??;
    outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[tokio::test]
async fn store_draft_contents_open_release_and_read_only_handles() -> Result<(), BoxError> {
    run("ex13_07_store", async |fx| {
        let (mut client, folder, mid, handle) = fx.draft().await;
        let row = fx
            .owner
            .query_one(
                "SELECT folder_id, subject, is_draft, has_attachments FROM messages
              WHERE mailbox_id=$1 AND id=$2",
                &[&fx.sender.mailbox, &mid],
            )
            .await?;
        assert_eq!(row.get::<_, i64>(0) as u64, fx.drafts);
        assert_eq!(row.get::<_, &str>(1), SUBJECT);
        assert!(row.get::<_, bool>(2) && row.get::<_, bool>(3));
        let table = client.open(CONTENTS, folder, &1u32.to_le_bytes()).await;
        let release = [RopCode::Release as u8, LOGON, 0];
        let rgb = client
            .execute(&release, &[handle, table], StatusCode::OK)
            .await;
        let released = mapi_rop::decode_rgb_out(&rgb).expect("Release");
        assert!(released.rops.is_empty());
        assert_eq!(released.handles, [EMPTY_HANDLE, table]);
        let before = fx.snapshots().await?;
        client.execute(SUBMIT, &[handle], DENIED).await;
        let readonly = client
            .open(
                &message_rop(fx.drafts, Some((mid, false))),
                folder,
                &subject_payload(),
            )
            .await;
        assert_ne!(readonly, handle);
        client.execute(SUBMIT, &[readonly], DENIED).await;
        assert_eq!(fx.snapshots().await?, before);
        Ok(())
    })
    .await
}

fn subject_payload() -> Vec<u8> {
    let mut payload = vec![0, 0, 4];
    payload.extend(SUBJECT.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    payload.extend([1, 0, 0, 0, 0]);
    payload
}

#[tokio::test]
async fn submit_checks_staged_bytes_and_commits_one_sent_and_local_copy() -> Result<(), BoxError> {
    run("ex13_07_submit", async |fx| {
        let (mut client, folder, mid, handle) = fx.draft().await;
        let alias = client.open(&message_rop(fx.drafts, Some((mid, true))), folder, &subject_payload()).await;
        let before = fx.snapshots().await?;
        fx.store.bytes.lock().await[0] ^= 1;
        client.execute(SUBMIT, &[handle], StatusCode::BAD_REQUEST).await;
        assert_eq!(fx.snapshots().await?, before);
        fx.store.bytes.lock().await[0] ^= 1;
        let rgb = client.execute(SUBMIT, &[handle, alias], StatusCode::OK).await;
        assert_eq!(&rgb[..16], &[0, 0, 4, 0, 16, 0, 16, 0, 8, 0, ROP_SUBMIT_MESSAGE, 0, 0, 0, 0, 0]);
        assert_eq!(&rgb[16..], &[0xff; 8]);
        let after = fx.snapshots().await?;
        assert!(!after[0].is_read.contains_key(&mid));
        assert!(after[0].journal.iter().any(|entry|
            entry.entity_id == mid && entry.op == "destroyed" && entry.state_seq > before[0].email_state
        ));
        assert!(after[0].email_state > before[0].email_state);
        assert!(after[1].email_state > before[1].email_state);
        for stale in [alias, handle] {
            client.execute(SUBMIT, &[stale], DENIED).await;
        }
        assert_eq!(fx.snapshots().await?, after);

        let expected = fx.store.bytes.lock().await.clone();
        let mut copies = Vec::new();
        for (account, folder_name) in [(fx.sender, "Sent"), (fx.other, "Inbox")] {
            let row = fx.owner.query_one(
                "SELECT m.raw_ref, m.message_id, a.filename, a.blob_sha256, a.size_bytes,
                        m.from_addr=sender.email, m.to_addrs #>> '{0,email}', m.submission_handed_off
                   FROM messages m JOIN tags t ON t.mailbox_id=m.mailbox_id AND t.id=m.folder_id
                   JOIN mailboxes sender ON sender.id=$3 AND sender.user_id=$4
                   JOIN message_attachments a ON (a.message_id,a.received_at)=(m.id,m.received_at)
                  WHERE m.mailbox_id=$1 AND t.name=$2 AND m.subject=$5 AND m.has_attachments
                    AND NOT m.is_draft AND NOT m.is_deleted",
                &[&account.mailbox, &folder_name, &fx.sender.mailbox, &fx.sender.user, &SUBJECT],
            ).await?;
            assert_eq!(row.get::<_, &str>(2), FILE);
            assert_eq!(row.get::<_, &str>(3), fx.store.digest);
            assert_eq!(row.get::<_, i64>(4), expected.len() as i64);
            assert!(row.get::<_, bool>(5));
            assert_eq!(row.get::<_, &str>(6), fx.store.recipient);
            if account.mailbox == fx.sender.mailbox {
                assert!(row.get::<_, bool>(7));
            }
            copies.push((row.get::<_, String>(0), row.get::<_, String>(1)));
        }
        assert_eq!(copies[0], copies[1]);
        let parsed = mailparse::parse_mail(copies[0].0.as_bytes())?;
        assert_eq!(parsed.subparts.len(), 2);
        assert_eq!(parsed.subparts[0].get_body()?.trim_end(), "Cover note");
        assert_eq!(parsed.subparts[1].get_body_raw()?, expected);
        Ok(())
    }).await
}

#[tokio::test]
async fn mailbox_revocation_survives_restore_on_old_transport() -> Result<(), BoxError> {
    run("ex13_07_revoke", async |fx| {
        let (mut client, folder, _, handle) = fx.draft().await;
        let before = fx.snapshots().await?;
        for enabled in [false, true] {
            assert_eq!(
                fx.owner
                    .execute(
                        "UPDATE mailboxes SET enabled=$3 WHERE id=$1 AND user_id=$2",
                        &[&fx.sender.mailbox, &fx.sender.user, &enabled],
                    )
                    .await?,
                1
            );
            let current = fx
                .factory
                .mint_capability_mailbox(fx.principal.actor(), fx.principal.mailbox(), "", "")
                .await;
            if enabled {
                assert!(current?.require_submit().is_ok());
            } else {
                assert!(matches!(current, Err(PrincipalError::MailboxBlocked)));
            }
            // Even if the host still supplies the original sealed principal,
            // the first refusal must permanently evict this transport.
            client.execute(SUBMIT, &[handle], DENIED).await;
        }
        client
            .execute(CONTENTS, &[folder, EMPTY_HANDLE], DENIED)
            .await;
        let mut fresh = Transport::connect(fx).await;
        let folder = fresh.open(&open_folder(fx.drafts), ROOT, &[0, 0]).await;
        fresh.open(CONTENTS, folder, &1u32.to_le_bytes()).await;
        assert_eq!(fx.snapshots().await?, before);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn foreign_folder_mid_and_tenant_change_are_denied() -> Result<(), BoxError> {
    run("ex13_07_tenant", async |fx| {
        let foreign = MailboxId::new(fx.other.mailbox).map_err(|_| "foreign mailbox")?;
        assert!(matches!(
            fx.factory
                .mint_capability_mailbox(fx.principal.actor(), foreign, "", "")
                .await,
            Err(PrincipalError::Forbidden(_))
        ));
        let before = fx.snapshots().await?;
        let mut client = Transport::connect(fx).await;
        client
            .execute(
                &open_folder(fx.other.inbox as u64),
                &[ROOT, EMPTY_HANDLE],
                DENIED,
            )
            .await;
        let mut client = Transport::connect(fx).await;
        let inbox = fx.sender.inbox as u64;
        let folder = client.open(&open_folder(inbox), ROOT, &[0, 0]).await;
        client
            .execute(
                &message_rop(inbox, Some((fx.other.inbox_only, false))),
                &[folder, EMPTY_HANDLE],
                DENIED,
            )
            .await;

        let mut client = Transport::connect(fx).await;
        let folder = client.open(&open_folder(fx.drafts), ROOT, &[0, 0]).await;
        let create = message_rop(fx.drafts, None);
        for tenant in [fx.other.domain, fx.sender.domain] {
            client.current = scope(tenant);
            client
                .execute(&create, &[folder, EMPTY_HANDLE], DENIED)
                .await;
        }
        assert_eq!(fx.snapshots().await?, before);
        Ok(())
    })
    .await
}
