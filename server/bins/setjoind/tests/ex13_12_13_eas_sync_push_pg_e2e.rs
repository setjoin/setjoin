// EX13-12/13 (#1560, #1561). Drive the unmounted adapters at their HTTP
// boundary. PostgreSQL owns the partnership and message flags. The test host
// supplies the serialized device checkpoint, watches and MIME callbacks.

use std::{
    panic::AssertUnwindSafe,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use futures_util::FutureExt;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use setjoin_conformance::{
    fixture::{self, Account},
    harness::{request_tx, Db},
    mark_read::{SeenOutcome, SetSeen},
    reducer::ReducerPath,
};
use setjoin_contracts::{
    command::SetMessageSeen,
    ids::{ActorId, MailboxId, MessageId},
};
use setjoin_http_adapters::{
    eas_air_filter_adapter as filter,
    eas_command_adapter::{self as command, SyncContext, SyncState, SyncStore},
    eas_smart_reply_adapter as smart,
};
use setjoin_http_wire::{
    eas_activesync_air_filter::{SyncOptions, UtcDateTime},
    eas_folder_sync as folder,
    eas_meeting_response::Source,
    eas_policy::{
        DevicePolicy, DeviceState, PinEvidence, ProvisionDoc, Software, Version, VersionRule,
    },
    eas_provision::{self as provision, Provisioner},
    eas_smart_reply_mime::{AuthenticatedMailbox, Owner, SourceMessage},
    eas_sync::{self as sync, ApplicationData, DeviceBinding, PolicyKey, SyncCommand, SyncKey},
    eas_wbxml_vectors::ProtocolVersion,
    response::Body,
    wbxml::{self, Document, Element, Node},
};
use tokio::sync::watch;
use tokio_postgres::{error::SqlState, Client, Row, Transaction};

const WBXML: &str = "application/vnd.ms-sync.wbxml";
const ACTIVE: PolicyKey = PolicyKey(2);
const RULE: VersionRule<'static> = VersionRule {
    id: "mobile",
    minimum: Version([1, 0, 0, 0]),
    allowed_versions: None,
};
const SOFTWARE: Software<'static> = Software {
    id: "mobile",
    version: "1",
};
const EVIDENCE: DeviceState<'static> = DeviceState {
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

fn provisioned() -> Provisioner<'static> {
    let mut device = Provisioner::new(DevicePolicy {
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
    })
    .unwrap();
    let offer = device
        .handle(provision::Request::RequestPolicy, &EVIDENCE)
        .unwrap();
    let provision::Response::PolicyOffer(key, _) = offer else {
        panic!("missing offer")
    };
    let ack = provision::Request::AckPolicy(key, provision::PolicyStatus::Applied);
    assert_eq!(
        device.handle(ack, &EVIDENCE),
        Ok(provision::Response::Provisioned(ACTIVE))
    );
    device
}

#[derive(Clone)]
struct Partnership {
    account: Account,
    binding: DeviceBinding,
    sender: String,
    generation: i64,
}

impl Partnership {
    fn mailbox(&self) -> AuthenticatedMailbox<'_> {
        AuthenticatedMailbox {
            owner: Owner {
                tenant_id: self.account.domain,
                user_id: self.account.user,
                mailbox_id: self.account.mailbox,
            },
            sender: &self.sender,
        }
    }

    fn session<'a>(&'a self, device: &'a mut Provisioner<'static>) -> smart::Session<'a, 'static> {
        smart::Session {
            provisioner: device,
            evidence: EVIDENCE,
            minimum_version: ProtocolVersion::V16_0,
            mailbox: self.mailbox(),
        }
    }

    async fn scoped<'a>(&self, app: &'a mut Client) -> Transaction<'a> {
        let tx = app.transaction().await.unwrap();
        let a = &self.account;
        let device = self.binding.device_id;
        let scope = tx
            .query_one(
                "SELECT current_user::text, set_config('app.current_user_id', $1, true),
                    set_config('app.current_mailbox_id', $2, true),
                    set_config('app.current_tenant_id', $3, true),
                    set_config('app.current_device_id', $4, true)",
                &[
                    &a.user.to_string(),
                    &a.mailbox.to_string(),
                    &a.domain.to_string(),
                    &device.to_string(),
                ],
            )
            .await
            .unwrap();
        assert_eq!(scope.get::<_, &str>(0), "setjoin_app");
        tx
    }

    async fn transition(
        &self,
        tx: &Transaction<'_>,
        operation: &str,
        key: Option<i64>,
    ) -> Result<Row, tokio_postgres::Error> {
        tx.query_one(
            "SELECT policy_key, grant_generation, policy_status, revoked_at IS NOT NULL AS revoked,
                    last_sync_at IS NOT NULL AS synced
               FROM public.eas_partnership_apply($1, $2, $3, $4, $5)",
            &[
                &self.account.mailbox,
                &self.binding.device_id,
                &operation,
                &self.generation,
                &key,
            ],
        )
        .await
    }

    async fn apply(&self, app: &mut Client, operation: &str, key: Option<i64>) -> Row {
        let tx = self.scoped(app).await;
        let row = self.transition(&tx, operation, key).await.unwrap();
        tx.commit().await.unwrap();
        row
    }

    async fn grant_wipe(&self, owner: &Client) {
        let a = &self.account;
        owner
            .execute(
                "WITH g AS (
                INSERT INTO admin_role_groups (name, permissions)
                VALUES ($1, ARRAY['mam.write']) RETURNING id
             )
             INSERT INTO admin_role_assignments (user_id, role_group_id, granted_by)
             SELECT $2, id, $2 FROM g",
                &[&format!("eas-wipe-{}", a.mailbox), &a.user],
            )
            .await
            .unwrap();
    }

    async fn revoke(&self, app: &mut Client) {
        let row = self.apply(app, "request_wipe", None).await;
        assert_eq!(row.get::<_, &str>("policy_status"), "revoked");
        assert_eq!(row.get::<_, i64>("grant_generation"), self.generation + 1);
        assert!(row.get::<_, bool>("revoked"));
    }

    async fn live(&self, app: &mut Client) -> bool {
        let tx = self.scoped(app).await;
        let a = &self.account;
        let row = tx
            .query_opt(
                "SELECT 1 FROM public.eas_device_partnerships e
                   JOIN public.devices d ON d.id=e.device_id AND d.user_id=e.user_id
                  WHERE e.mailbox_id=$1 AND e.user_id=$2 AND e.tenant_id=$3 AND e.device_id=$4
                    AND e.grant_generation=$5 AND e.policy_key=$6 AND e.policy_status='active'
                    AND e.revoked_at IS NULL AND e.wipe_state='none'
                    AND d.revoked_at IS NULL AND NOT d.wipe_requested
                    AND d.enroll_state IN ('approved','enrolled')",
                &[
                    &a.mailbox,
                    &a.user,
                    &a.domain,
                    &self.binding.device_id,
                    &self.generation,
                    &i64::from(ACTIVE.0),
                ],
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        row.is_some()
    }

    async fn commit_sync(&self, app: &mut Client, change: Option<(&str, bool)>) -> bool {
        let tx = self.scoped(app).await;
        // Keep the reducer's partnership and mailbox locks through the flag write.
        let admission = match self
            .transition(&tx, "sync", Some(i64::from(ACTIVE.0)))
            .await
        {
            Ok(row) => row,
            Err(error) if error.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE) => {
                tx.rollback().await.unwrap();
                return false;
            }
            Err(error) => panic!("Sync admission failed: {error}"),
        };
        assert!(admission.get::<_, bool>("synced"));
        if let Some((id, read)) = change {
            let result = tx
                .query_one(
                    "SELECT (result->'updated') ? $2 AND result->'notUpdated' = '{}'::jsonb
                       FROM public.jmap_email_set_update($1, jsonb_build_object(
                           $2::text, jsonb_build_object('keywords/$seen', $3::boolean))) AS result",
                    &[&self.account.mailbox, &id, &read],
                )
                .await
                .unwrap();
            assert!(result.get::<_, bool>(0));
        }
        tx.commit().await.unwrap();
        true
    }
}

async fn with_partnership(case: &str, exercise: impl AsyncFnOnce(&Db, &Client, &Partnership)) {
    with_enrollment(case, async |db, owner, new| {
        let mut p = new.clone();
        let mut app = db.connect_command().await.unwrap();
        let offer = p.apply(&mut app, "offer", Some(0)).await;
        p.generation = offer.get("grant_generation");
        let key = offer.get::<_, i64>("policy_key");
        let active = p.apply(&mut app, "ack_policy", Some(key)).await;
        p.generation = active.get("grant_generation");
        assert_eq!(active.get::<_, i64>("policy_key"), i64::from(ACTIVE.0));
        assert_eq!(active.get::<_, &str>("policy_status"), "active");
        drop(app);
        exercise(db, owner, &p).await;
    })
    .await;
}

async fn with_enrollment(case: &str, exercise: impl AsyncFnOnce(&Db, &Client, &Partnership)) {
    let Some(db) = Db::for_case(case) else { return };
    db.app_dsn();
    let owner = db.connect().await.unwrap();
    let a = fixture::account(&owner, "eas").await.unwrap();
    let result = AssertUnwindSafe(async {
        assert_ne!(a.user, a.mailbox);
        let device_id = owner
            .query_one(
                "INSERT INTO devices (user_id, fingerprint, enroll_state)
             VALUES ($1, 'eas-test', 'approved') RETURNING id",
                &[&a.user],
            )
            .await
            .unwrap()
            .get(0);
        let sender = owner
            .query_one(
                "SELECT email FROM mailboxes WHERE id=$1 AND user_id=$2 AND domain_id=$3",
                &[&a.mailbox, &a.user, &a.domain],
            )
            .await
            .unwrap()
            .get(0);
        let p = Partnership {
            account: a.clone(),
            binding: DeviceBinding {
                tenant_id: a.domain,
                mailbox_id: a.mailbox,
                device_id,
            },
            sender,
            generation: 0,
        };
        exercise(&db, &owner, &p).await;
    })
    .catch_unwind()
    .await;

    // The mailbox cascade removes the partnership before the user's device.
    owner
        .execute(
            "DELETE FROM admin_role_groups g USING admin_role_assignments r
          WHERE g.id=r.role_group_id AND r.user_id=$1 AND g.name=$2",
            &[&a.user, &format!("eas-wipe-{}", a.mailbox)],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM notify_intents
              WHERE channel IN ('eas:' || $1, 'tag:' || $1)
                 OR (channel='sync' AND payload='mailbox:' || $1 || ':0:Email')",
            &[&a.mailbox.to_string()],
        )
        .await
        .unwrap();
    fixture::remove(&owner, &a).await.unwrap();
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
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

fn encode(page: u8, tag: u8, children: Vec<Node<'_>>) -> Bytes {
    wbxml::encode(&Document {
        string_table: "",
        root: Element {
            page,
            tag,
            children,
        },
    })
    .unwrap()
    .into()
}

fn post(command: &str, body: Bytes) -> Request<Full<Bytes>> {
    Request::post(format!("/Microsoft-Server-ActiveSync?Cmd={command}"))
        .header("content-type", WBXML)
        .header("ms-asprotocolversion", "16.1")
        .header("x-ms-policykey", ACTIVE.0.to_string())
        .body(Full::new(body))
        .unwrap()
}

async fn response(reply: Response<Body>, status: u16) -> Bytes {
    assert_eq!(reply.status(), status);
    assert_eq!(reply.headers()["cache-control"], "no-store");
    let (parts, body) = reply.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    if status != 200 || bytes.is_empty() {
        assert!(bytes.is_empty());
        assert!(!parts.headers.contains_key("content-type"));
    } else {
        assert_eq!(parts.headers["content-type"], WBXML);
    }
    bytes
}

// One collection with two live targets and a single window. Diff the persisted
// flags against what this device last received, including its own accepted edit.
struct Inbox {
    partnership: Partnership,
    ids: [String; 2],
    flags: [Node<'static>; 2],
    replica: Mutex<Replica>,
}

struct Replica {
    state: SyncState,
    current: [bool; 2],
    delivered: [bool; 2],
    app: Client,
    writes: usize,
    wipe_before_commit: bool,
}

async fn set_seen(app: &mut Client, mailbox: i64, message: i64, seen: bool) {
    let change = SetMessageSeen {
        mailbox: MailboxId::new(mailbox).unwrap(),
        message: MessageId::new(message).unwrap(),
        seen,
    };
    assert_eq!(
        ReducerPath.set_seen(app, change).await.unwrap(),
        SeenOutcome::Updated
    );
}

impl SyncStore for Inbox {
    fn checkpoint(&self) -> Option<SyncState> {
        // An exact retry can return from the checkpoint without calling commit.
        let mut r = self.replica.lock().unwrap();
        let live = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(self.partnership.live(&mut r.app))
        });
        live.then(|| r.state.clone())
    }

    fn collection(
        &self,
        request: sync::SyncRequest<'_>,
        _: SyncOptions,
    ) -> Option<filter::ItemSnapshot<'_>> {
        let r = self.replica.lock().unwrap();
        assert_eq!(request.collection_id, "inbox");
        assert_eq!(request.sync_key, r.state.item_key("inbox"));
        let now = UtcDateTime::new(2026, 1, 1, 0).unwrap();
        let mut changes = Vec::new();
        for (i, id) in self.ids.iter().enumerate() {
            if request.sync_key != SyncKey(0) && r.current[i] != r.delivered[i] {
                changes.push(filter::ServerChange {
                    server_id: id,
                    command: filter::ServerCommand::Change(std::slice::from_ref(
                        &self.flags[usize::from(r.current[i])],
                    )),
                    filter_time: Some(now),
                });
            }
        }
        Some(filter::ItemSnapshot {
            collection: sync::Collection {
                binding: self.partnership.binding,
                collection_id: "inbox",
                class: sync::CollectionClass::Mail,
                server_ids: self.ids.iter().map(String::as_str).collect(),
                receipts: Default::default(),
            },
            changes,
            now,
        })
    }

    fn reserve_id(&self, _: &str, _: &str) -> Option<String> {
        panic!("unexpected Add")
    }

    fn commit(
        &self,
        expected: SyncKey,
        next: SyncState,
        items: Option<filter::ItemCommit<'_>>,
    ) -> bool {
        let mut r = self.replica.lock().unwrap();
        assert_eq!(r.state.high_water(), expected);
        assert_eq!(next.high_water().0, expected.0 + 1);
        let mut change = None;
        if let Some(items) = &items {
            assert_eq!(items.collection_id, "inbox");
            assert!(items.pending.is_empty());
            assert!(items.mutations.len() <= 1);
            for (id, edit) in &items.mutations {
                let SyncCommand::Change {
                    server_id,
                    data:
                        ApplicationData::Mail {
                            read: Some(read),
                            subject: None,
                        },
                } = edit
                else {
                    panic!("unexpected mutation {edit:?}")
                };
                assert_eq!(id.as_str(), *server_id);
                let index = self.ids.iter().position(|s| s == id).unwrap();
                change = Some((index, *read));
            }
        }
        let committed = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                if std::mem::take(&mut r.wipe_before_commit) {
                    assert!(change.is_some());
                    self.partnership.revoke(&mut r.app).await;
                }
                let edit = change.map(|(i, read)| (self.ids[i].as_str(), read));
                self.partnership.commit_sync(&mut r.app, edit).await
            })
        });
        if !committed {
            return false;
        }
        if let Some((index, read)) = change {
            r.writes += 1;
            r.current[index] = read;
        }
        if items.is_some() {
            r.delivered = r.current;
        }
        r.state = next;
        true
    }
}

fn collection(key: SyncKey, extra: Vec<Node<'_>>) -> Bytes {
    let key = key.0.to_string();
    let mut fields = vec![field(0, 0x0b, &key), field(0, 0x12, "inbox")];
    fields.extend(extra);
    encode(0, 5, vec![node(0, 0x1c, vec![node(0, 0x0f, fields)])])
}

fn read_change<'a>(id: &'a str, value: &'a str) -> Node<'a> {
    node(
        0,
        8,
        vec![
            field(0, 0x0d, id),
            node(0, 0x1d, vec![field(2, 0x15, value)]),
        ],
    )
}

async fn sync_mail(
    ctx: &SyncContext,
    device: &mut Provisioner<'static>,
    sync_key: SyncKey,
    bytes: Bytes,
    status: u16,
) -> Bytes {
    let mut request = post("Sync", bytes);
    request.extensions_mut().insert(ctx.clone());
    let session = filter::Session {
        provisioner: device,
        evidence: EVIDENCE,
        minimum_version: ProtocolVersion::V16_0,
        collection_id: "inbox",
        sync_key,
    };
    let reply = filter::EasAirFilterAdapter { enabled: true }
        .handle(
            request,
            Some(session),
            |_| panic!("legacy load"),
            |_, _| panic!("legacy publish"),
        )
        .await;
    response(reply, status).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bidirectional_sync_keys_converge_and_only_exact_retries_replay() {
    with_partnership("ex13_bidirectional_sync", async |db, owner, p| {
        let a = &p.account;
        let mut enrollment = 0;
        let state = SyncState::enroll(p.binding, &mut enrollment).unwrap();
        let ids = [a.two_labels, a.inbox_only];
        let before = fixture::snapshot(owner, a.mailbox).await.unwrap();
        assert_eq!(ids.map(|id| before.is_read[&id]), [false, false]);
        let store = Arc::new(Inbox {
            partnership: p.clone(),
            ids: ids.map(|id| id.to_string()),
            flags: [field(2, 0x15, "0"), field(2, 0x15, "1")],
            replica: Mutex::new(Replica {
                state,
                current: [false; 2],
                delivered: [false; 2],
                app: db.connect_command().await.unwrap(),
                writes: 0,
                wipe_before_commit: false,
            }),
        });
        let ctx = SyncContext {
            binding: p.binding,
            enrollment,
            grant_generation: p.generation.try_into().unwrap(),
            store: store.clone(),
        };
        let mut device = provisioned();
        let mut request = post("FolderSync", encode(7, 0x16, vec![field(7, 0x12, "0")]));
        request.extensions_mut().insert(ctx.clone());
        let folders = [folder::Folder {
            server_id: "inbox",
            parent_id: "0",
            display_name: "Inbox",
            folder_type: 2,
        }];
        let session = command::Session {
            provisioner: &mut device,
            evidence: EVIDENCE,
            folder_key: SyncKey(0),
            folders: &folders,
            gal_scope: None,
        };
        let reply = command::EasCommandAdapter { enabled: true }
            .handle(request, Some(session), |_| panic!("legacy FolderSync"))
            .await;
        let hierarchy = response(reply, 200).await;
        let folder_key = store.checkpoint().unwrap().folder_key();
        assert_eq!(folder_key.0, (u64::from(enrollment) << 32) + 1);
        let doc = wbxml::decode(&hierarchy).unwrap();
        assert_eq!((doc.root.page, doc.root.tag), (7, 0x16));
        assert_eq!(doc.root.children[0], field(7, 0x0c, "1"));
        assert_eq!(
            doc.root.children[1],
            field(7, 0x12, &folder_key.0.to_string())
        );

        let ok = || field(0, 0x0e, "1");
        let first = SyncKey(folder_key.0 + 1);
        let bootstrap = collection(SyncKey(0), vec![]);
        assert_eq!(
            sync_mail(&ctx, &mut device, SyncKey(0), bootstrap.clone(), 200).await,
            collection(first, vec![ok()])
        );

        // The server marks one message read. The device tries to undo it and
        // independently marks the other message read in the same Sync.
        let mut peer = db.connect_command().await.unwrap();
        set_seen(&mut peer, a.mailbox, a.two_labels, true).await;
        let changed = fixture::snapshot(owner, a.mailbox).await.unwrap();
        store.replica.lock().unwrap().current = ids.map(|id| changed.is_read[&id]);
        let [server, client] = &store.ids;
        let batch = collection(
            first,
            vec![node(
                0,
                0x16,
                vec![read_change(server, "0"), read_change(client, "1")],
            )],
        );
        let second = SyncKey(first.0 + 1);
        let reply = sync_mail(&ctx, &mut device, first, batch.clone(), 200).await;
        let conflict = node(0, 8, vec![field(0, 0x0d, server), field(0, 0x0e, "7")]);
        assert_eq!(
            reply,
            collection(
                second,
                vec![
                    ok(),
                    node(0, 6, vec![conflict]),
                    node(0, 0x16, vec![read_change(server, "1")]),
                ]
            )
        );
        let committed = fixture::snapshot(owner, a.mailbox).await.unwrap();
        assert_eq!(ids.map(|id| committed.is_read[&id]), [true, true]);
        assert_eq!(committed.unread(a.inbox), 0);
        assert_eq!(committed.email_state, before.email_state + 2);

        assert_eq!(
            sync_mail(&ctx, &mut device, second, batch.clone(), 200).await,
            reply
        );
        let reset = collection(SyncKey(0), vec![field(0, 0x0e, "3")]);
        // Check the receipt's generation match independently of the live wipe below.
        let mut rotated = ctx.clone();
        rotated.grant_generation += 1;
        assert_eq!(
            sync_mail(&rotated, &mut device, second, batch, 200).await,
            reset
        );
        for stale in [
            bootstrap,
            collection(first, vec![]),
            collection(folder_key, vec![]),
        ] {
            assert_eq!(
                sync_mail(&ctx, &mut device, second, stale, 200).await,
                reset
            );
        }
        assert_eq!(store.checkpoint().unwrap().item_key("inbox"), second);
        assert_eq!(store.replica.lock().unwrap().writes, 1);
        assert_eq!(
            fixture::snapshot(owner, a.mailbox).await.unwrap(),
            committed
        );

        store.replica.lock().unwrap().current = ids.map(|id| committed.is_read[&id]);
        let third = SyncKey(second.0 + 1);
        let poll = collection(second, vec![]);
        assert_eq!(
            sync_mail(&ctx, &mut device, second, poll.clone(), 200).await,
            collection(third, vec![ok()])
        );
        let saved = store.checkpoint().unwrap();
        assert_eq!(
            (
                saved.folder_key(),
                saved.item_key("inbox"),
                saved.high_water()
            ),
            (folder_key, third, third)
        );

        // Revoke after the adapter loads the checkpoint, before it commits
        // a real edit. A failed commit and a missing checkpoint both yield 503.
        p.grant_wipe(owner).await;
        store.replica.lock().unwrap().wipe_before_commit = true;
        let edit = collection(third, vec![node(0, 0x16, vec![read_change(client, "0")])]);
        sync_mail(&ctx, &mut device, third, edit.clone(), 503).await;

        // Keep the original session and generation. Neither the exact last
        // request nor a current-key write may pass the revoked checkpoint.
        assert!(store.checkpoint().is_none());
        sync_mail(&ctx, &mut device, third, poll, 503).await;
        sync_mail(&ctx, &mut device, third, edit, 503).await;
        {
            let r = store.replica.lock().unwrap();
            assert!(!r.wipe_before_commit);
            assert_eq!(r.writes, 1);
            assert_eq!(r.state.item_key("inbox"), third);
            assert_eq!(r.state.high_water(), third);
        }
        assert_eq!(
            fixture::snapshot(owner, a.mailbox).await.unwrap(),
            committed
        );
    })
    .await;
}

fn ping(
    owner: Owner,
    revoked: watch::Receiver<bool>,
    changes: watch::Receiver<()>,
) -> Request<Full<Bytes>> {
    let folder = node(13, 10, vec![field(13, 11, "inbox"), field(13, 12, "Email")]);
    let body = encode(13, 5, vec![field(13, 8, "60"), node(13, 9, vec![folder])]);
    let mut request = post("Ping", body);
    request.extensions_mut().insert(smart::PingSubscription {
        owner,
        revoked,
        folders: [("inbox".to_owned(), changes)].into(),
    });
    request
}

#[tokio::test]
async fn direct_push_wakes_on_folder_change_and_on_revocation_alone() {
    with_partnership("ex13_direct_push", async |db, owner, p| {
        let a = &p.account;
        p.grant_wipe(owner).await;
        let mut events = db.listen(&format!("eas:{}", a.mailbox)).await.unwrap();
        let mut mail = db.listen(&format!("tag:{}", a.mailbox)).await.unwrap();
        let mut device = provisioned();
        let adapter = smart::EasSmartReplyAdapter { enabled: true };
        let (revoke, revoked) = watch::channel(false);
        let (change, _) = watch::channel(());
        for wipe in [false, true] {
            let request = ping(p.mailbox().owner, revoked.clone(), change.subscribe());
            let wait = adapter.handle(
                request,
                Some(p.session(&mut device)),
                |_, _| panic!("Ping loaded mail"),
                |_, _| panic!("Ping submitted mail"),
            );
            tokio::pin!(wait);
            assert!(futures_util::poll!(&mut wait).is_pending());
            revoke.send(false).unwrap();
            assert!(futures_util::poll!(&mut wait).is_pending());
            if wipe {
                p.revoke(&mut db.connect_command().await.unwrap()).await;
                assert_eq!(
                    events.drain(owner).await.unwrap(),
                    [r#"{"event":"partnership_changed"}"#]
                );
                // Keep the folder open and idle. A change or sender drop here
                // would also end the wait and mask a broken revocation watch.
                revoke.send(true).unwrap();
            } else {
                let mut peer = db.connect_command().await.unwrap();
                set_seen(&mut peer, a.mailbox, a.inbox_only, true).await;
                let notifications = mail.drain(owner).await.unwrap();
                assert_eq!(notifications.len(), 1);
                let event: serde_json::Value = serde_json::from_str(&notifications[0]).unwrap();
                assert_eq!(event["event"], "state_change");
                change.send(()).unwrap();
            }
            let reply = tokio::time::timeout(Duration::from_secs(2), wait)
                .await
                .expect("Ping waited for the heartbeat");
            if wipe {
                response(reply, 403).await;
            } else {
                let changed = node(13, 9, vec![field(13, 10, "inbox")]);
                assert_eq!(
                    response(reply, 200).await,
                    encode(13, 5, vec![field(13, 7, "2"), changed])
                );
            }
        }
    })
    .await;
}

const INLINE: &str = "Content-Type: image/png\r\nContent-ID: <logo@example.test>\r\n\
    Content-Disposition: inline\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=";

#[tokio::test]
async fn smart_reply_quotes_cid_and_smart_forward_preserves_the_inline_entity_once() {
    with_partnership("ex13_smart_mail", async |db, _, p| {
        let factory = request_tx(db.app_dsn(), 2).unwrap();
        let mailbox = p.mailbox();
        let actor = ActorId::new(mailbox.owner.user_id).unwrap();
        let mut device = provisioned();
        let item = p.account.inbox_only.to_string();
        let source = Source {
            folder_id: "inbox",
            item_id: &item,
        };
        let original = SourceMessage {
            owner: mailbox.owner,
            source,
            text: Some("See cid:logo@example.test"),
            attachments: Some(&[INLINE]),
        };
        let wrong_item = p.account.two_labels.to_string();
        let mismatched = SourceMessage {
            source: Source {
                item_id: &wrong_item,
                ..source
            },
            ..original
        };
        let incomplete = SourceMessage {
            attachments: None,
            ..original
        };
        for (name, tag, snapshot, status) in [
            ("SmartReply", 7, original, 200),
            ("SmartForward", 6, original, 200),
            ("SmartReply", 7, mismatched, 403),
            ("SmartForward", 6, mismatched, 403),
            ("SmartForward", 6, incomplete, 403),
        ] {
            let principal = factory
                .mint_capability_primary_mailbox(actor, mailbox.sender, "")
                .await
                .unwrap();
            let grant = smart::SendGrant::authorize(mailbox, &principal).unwrap();
            let mime = b"To: peer@example.test\r\nBcc: copy@example.test\r\n\r\nReview";
            let body = encode(
                21,
                tag,
                vec![
                    field(21, 0x11, name),
                    node(
                        21,
                        0x0b,
                        vec![field(21, 0x0c, "inbox"), field(21, 0x0d, &item)],
                    ),
                    node(21, 0x10, vec![Node::Opaque(mime)]),
                ],
            );
            let mut request = post(name, body);
            request.extensions_mut().insert(grant);
            let mut submitted = None;
            let reply = smart::EasSmartReplyAdapter { enabled: true }
                .handle(
                    request,
                    Some(p.session(&mut device)),
                    |owner, requested| {
                        assert_eq!((owner, requested), (mailbox.owner, source));
                        Some(snapshot)
                    },
                    |owner, mail| {
                        assert_eq!(owner, mailbox.owner);
                        assert_eq!(mail.sender, mailbox.sender);
                        assert_eq!(mail.client_id.as_str(), name);
                        assert_eq!(mail.recipients, ["peer@example.test", "copy@example.test"]);
                        submitted = Some(mail.mime);
                        true
                    },
                )
                .await;
            assert!(response(reply, status).await.is_empty());
            assert_eq!(submitted.is_some(), status == 200);
            if let Some(mime) = submitted {
                assert!(mime.starts_with(&format!("From: {}\r\n", mailbox.sender)));
                assert!(!mime.contains("copy@example.test"));
                assert_eq!(mime.matches("cid:logo@example.test").count(), 1);
                if name == "SmartReply" {
                    assert!(mime.ends_with("Review\r\n\r\n> See cid:logo@example.test\r\n"));
                    assert!(!mime.contains("Content-ID:"));
                    assert!(!mime.contains("iVBORw0KGgo="));
                } else {
                    assert!(mime.contains("Content-Type: multipart/mixed;"));
                    assert!(mime.contains(
                        "---------- Forwarded message ---------\r\nSee cid:logo@example.test\r\n"
                    ));
                    assert_eq!(mime.matches(INLINE).count(), 1);
                    assert_eq!(mime.matches("Content-ID:").count(), 1);
                }
            }
        }
    })
    .await;
}

mod owner_provision {
    use super::*;
    use crate::common::{
        self,
        commit::{commit_cut_proxy, CommitCut},
    };
    use hyper::StatusCode;
    use serde_json::json;
    use setjoin_authz::{
        policy_gate::{PolicyGate, ProtocolSurface},
        principals::TxFactory,
    };
    use setjoin_contracts::{
        authority::{AuthorityKey, ResourceScope},
        command::CommandEnvelope,
        ids::{Digest, Generation, OperationId},
    };
    use setjoin_devices::eas_partnership_wipe_engine::Binding;
    use setjoin_http_adapters::{
        http_gate::{HttpPolicyGate, PolicyGateHttpAdapter},
        ClientIdentity, RequestContext,
    };
    use setjoin_http_wire::eas_policy::Disposition;
    use setjoin_http_wire::eas_provision::{
        PolicyStatus, Request as Action, Response as ActionReply,
    };
    use setjoin_pg::{CommandOutcome, StatementFailure};
    use setjoind::eas_provision::{self as command, Enrollment, Enrollments, Reply};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const OFFER: Action = Action::RequestPolicy;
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

    fn enrollment(p: &Partnership, generation: i64) -> Enrollment<'static> {
        Enrollment {
            binding: Binding {
                owner: p.mailbox().owner,
                company_id: 7,
                device_id: "Phone9",
                enrollment_generation: Generation(14),
                revocation_generation: Generation(25),
            },
            device_row: p.binding.device_id,
            grant_generation: generation,
            minimum_version: ProtocolVersion::V16_0,
            policy: POLICY,
            evidence: EVIDENCE,
            policy_version: 42,
            offered_version: Some(42),
            delivered_generation: None,
        }
    }

    struct Source {
        grant: Enrollment<'static>,
        lookups: AtomicUsize,
        admitted: tokio::sync::Notify,
        revoke_on: usize,
        invalidate_policy_on: usize,
    }

    impl Source {
        fn new(grant: Enrollment<'static>) -> Self {
            Self {
                grant,
                admitted: tokio::sync::Notify::new(),
                lookups: AtomicUsize::new(0),
                revoke_on: usize::MAX,
                invalidate_policy_on: usize::MAX,
            }
        }
    }

    impl Enrollments for Source {
        fn current(&self, _: Owner, _: &str) -> Option<Enrollment<'_>> {
            self.admitted.notify_one();
            let mut grant = self.grant;
            let lookup = self.lookups.fetch_add(1, Ordering::SeqCst) + 1;
            if lookup >= self.revoke_on {
                grant.binding.revocation_generation.0 += 1;
            }
            if lookup >= self.invalidate_policy_on {
                grant.policy.applications = &[];
            }
            Some(grant)
        }
    }

    struct Session {
        factory: TxFactory,
        gate: Arc<dyn HttpPolicyGate>,
        family: String,
        jti: String,
        token: String,
    }

    fn factory(dsn: &str, size: usize) -> TxFactory {
        common::tx_factory(&common::patient_exec(dsn, size).unwrap(), None)
    }

    fn context() -> RequestContext {
        RequestContext {
            identity: ClientIdentity {
                proto: "https",
                client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
            },
        }
    }

    fn ack(key: u32) -> Action {
        Action::AckPolicy(PolicyKey(key), PolicyStatus::Applied)
    }

    impl Session {
        async fn issue(db: &Db, owner: &Client, p: &Partnership) -> Self {
            let row = owner.query_one(
                "INSERT INTO public.oauth_tokens (user_id, token_type, token_hash, family_id, expires_at)
                 VALUES ($1, 'refresh', sha256(uuid_send(gen_random_uuid())), gen_random_uuid(), now()+interval '1 hour')
                 RETURNING family_id::text, left(encode(sha256(token_hash), 'hex'), 32)",
                &[&p.account.user],
            ).await.unwrap();
            let family: String = row.get(0);
            let jti: String = row.get(1);
            let token = common::recovery_token_with(
                p.account.user,
                json!({
                    "email":p.sender,"fam":family,"jti":jti,"device":{"id":"eas-test"}
                }),
            );
            let factory = factory(db.app_dsn(), 1);
            let gate = PolicyGate::from_tx_factory(
                factory.clone(),
                Arc::new(common::recovery_keys()),
                "mailserver",
            )
            .with_denylist(common::loaded_denylist(db).await.unwrap());
            gate.engine().initialize().await;
            let gate = Arc::new(PolicyGateHttpAdapter::new(Arc::new(gate)));
            Self {
                factory,
                gate,
                family,
                jti,
                token,
            }
        }

        fn request(&self, action: Action) -> Request<Body> {
            Request::post("/Microsoft-Server-ActiveSync?Cmd=Provision&DeviceId=Phone9")
                .header("authorization", format!("Bearer {}", self.token))
                .header("content-type", WBXML)
                .header("ms-asprotocolversion", "16.1")
                .body(
                    Full::new(Bytes::from(action.encode().unwrap()))
                        .map_err(|never| match never {})
                        .boxed(),
                )
                .unwrap()
        }

        async fn execute(
            &self,
            source: &Source,
            request: Request<Body>,
        ) -> Result<Reply, StatusCode> {
            command::provision(
                &self.factory,
                self.gate.as_ref(),
                &context(),
                source,
                request,
            )
            .await
        }

        async fn send(
            &self,
            grant: Enrollment<'static>,
            action: Action,
        ) -> Result<Reply, StatusCode> {
            self.execute(&Source::new(grant), self.request(action))
                .await
        }

        async fn no_scope_leak(&self) {
            let rows = self
                .factory
                .app_pool()
                .run_public_read_pipelined(
                    "SELECT current_user = 'setjoin_app' AND session_user = current_user
                    AND row_security_active('public.devices')
                    AND row_security_active('public.eas_device_partnerships')
                    AND NULLIF(current_setting('app.current_device_id',true),'') IS NULL",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(rows.len(), 1);
            assert!(rows[0].get::<_, bool>(0));
        }
    }

    fn check(reply: &Reply, generation: i64, expected: ActionReply) {
        assert_eq!(reply.grant_generation, generation);
        assert_eq!(ActionReply::decode(&reply.wbxml).unwrap(), expected);
    }

    async fn audit(owner: &Client, p: &Partnership, actions: &[&str]) {
        audit_after(owner, p, 0, actions).await;
    }

    async fn audit_after(owner: &Client, p: &Partnership, prior: i64, actions: &[&str]) {
        let rows = owner
            .query(
                "SELECT action, (details->>'generation')::bigint, (details->>'device')::bigint
               FROM public.mailbox_audit_log
              WHERE mailbox_id=$1 AND actor_user_id=$2 AND left(action,4)='eas_'
              ORDER BY (details->>'generation')::bigint",
                &[&p.account.mailbox, &p.account.user],
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), actions.len());
        for (index, (row, action)) in rows.iter().zip(actions).enumerate() {
            assert_eq!(row.get::<_, &str>(0), *action);
            assert_eq!(row.get::<_, i64>(1), prior + (index + 1) as i64);
            assert_eq!(row.get::<_, i64>(2), p.binding.device_id);
        }
    }

    async fn saved(
        owner: &Client,
        p: &Partnership,
    ) -> Option<(i64, i64, String, String, Option<i64>)> {
        owner.query_opt(
            "SELECT grant_generation,policy_key,policy_status,wipe_state,wipe_delivery_generation
               FROM public.eas_device_partnerships
              WHERE tenant_id=$1 AND user_id=$2 AND mailbox_id=$3 AND device_id=$4",
            &[&p.account.domain, &p.account.user, &p.account.mailbox, &p.binding.device_id],
        ).await.unwrap().map(|r| (r.get(0),r.get(1),r.get(2),r.get(3),r.get(4)))
    }

    const EVENT: &str = r#"{"event":"partnership_changed"}"#;

    #[tokio::test]
    async fn scoped_device_uses_signed_fingerprint_and_cannot_switch_or_survive_commit() {
        with_enrollment("ex13_provision_scope", async |db, owner, p| {
            let s = Session::issue(db, owner, p).await;
            s.no_scope_leak().await;
            let auth = s
                .gate
                .admit_http(
                    &mut s.request(OFFER),
                    &context(),
                    ProtocolSurface::Http,
                    true,
                )
                .await
                .unwrap()
                .unwrap();
            let mailbox = auth.mint_primary_mailbox(&s.factory).await.unwrap();
            let cap = mailbox.require_mutate().unwrap();
            let enrollment = enrollment(p, 0);
            let envelope = CommandEnvelope {
                operation: OperationId([11; 16]),
                authority: AuthorityKey {
                    actor: mailbox.actor(),
                    scope: ResourceScope::Mailbox(mailbox.mailbox()),
                    generation: mailbox.generation(),
                },
                binding: setjoin_pg::accepted_contract(),
                payload_digest: Digest([12; 32]),
                command: (),
            };
            let now = std::time::Instant::now();
            let outcome = s
                .factory
                .run_mailbox_write(&cap, &envelope, now + Duration::from_secs(30), async |tx| {
                    let tenant = enrollment.binding.owner.tenant_id;
                    let device = enrollment.device_row;
                    assert!(!auth.bind_eas_device(tx, tenant + 1, device).await?);
                    assert!(!auth.bind_eas_device(tx, tenant, device + 1).await?);
                    assert!(auth.bind_eas_device(tx, tenant, device).await?);
                    assert!(!auth.bind_eas_device(tx, tenant, device).await?);
                    let rows = tx
                        .query(
                            "SELECT current_setting('app.current_device_id')::bigint,
                                current_setting('app.current_user_id')::bigint,
                                current_setting('app.current_mailbox_id')::bigint,
                                current_setting('app.current_tenant_id')::bigint",
                            &[],
                        )
                        .await?;
                    assert_eq!(rows.len(), 1);
                    for (column, value) in [device, p.account.user, p.account.mailbox, tenant]
                        .into_iter()
                        .enumerate()
                    {
                        assert_eq!(rows[0].get::<_, i64>(column), value);
                    }
                    Ok::<_, StatementFailure>(())
                })
                .await;
            assert!(matches!(outcome, CommandOutcome::Committed(())));
            s.no_scope_leak().await;
            assert!(saved(owner, p).await.is_none());
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn offer_restart_concurrent_ack_and_renewal_use_observed_generation() {
        with_enrollment("ex13_provision_renew", async |db, owner, p| {
            let mut events = db
                .listen(&format!("eas:{}", p.account.mailbox))
                .await
                .unwrap();
            let mut session = Session::issue(db, owner, p).await;
            let first = session.send(enrollment(p, 0), OFFER).await.unwrap();
            check(
                &first,
                1,
                ActionReply::PolicyOffer(PolicyKey(1), POLICY.provision),
            );
            session.no_scope_leak().await;
            session.factory = factory(db.app_dsn(), 2);
            assert_eq!(
                session.send(enrollment(p, 0), OFFER).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            let pending = enrollment(p, 1);
            let retry = session.send(pending, OFFER).await.unwrap();
            assert_eq!(retry.wbxml, first.wbxml);
            assert_eq!(retry.grant_generation, 1);
            assert_eq!(
                session.send(pending, ack(2)).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            let changed = Enrollment {
                policy_version: 43,
                ..pending
            };
            assert_eq!(
                session.send(changed, ack(1)).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            assert_eq!(events.drain(owner).await.unwrap(), [EVENT]);
            let (left, right) =
                tokio::join!(session.send(pending, ack(1)), session.send(pending, ack(1)));
            let winner = match (left, right) {
                (Ok(reply), Err(StatusCode::FORBIDDEN))
                | (Err(StatusCode::FORBIDDEN), Ok(reply)) => reply,
                _ => panic!("exactly one ACK must commit"),
            };
            check(&winner, 2, ActionReply::Provisioned(ACTIVE));
            assert_eq!(
                session.send(pending, ack(1)).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            let active = Source::new(enrollment(p, 2));
            let mut invalid = session.request(OFFER);
            invalid
                .headers_mut()
                .insert("x-ms-policykey", "1".parse().unwrap());
            assert_eq!(
                session.execute(&active, invalid).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            let mut renewal = session.request(OFFER);
            renewal
                .headers_mut()
                .insert("x-ms-policykey", "2".parse().unwrap());
            let offer = session.execute(&active, renewal).await.unwrap();
            check(
                &offer,
                3,
                ActionReply::PolicyOffer(PolicyKey(3), POLICY.provision),
            );
            assert_eq!(
                session.send(enrollment(p, 3), ack(2)).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            let mut confirm = session.request(ack(3));
            confirm
                .headers_mut()
                .insert("x-ms-policykey", "2".parse().unwrap());
            let final_key = session
                .execute(&Source::new(enrollment(p, 3)), confirm)
                .await
                .unwrap();
            check(&final_key, 4, ActionReply::Provisioned(PolicyKey(4)));
            assert_eq!(
                saved(owner, p).await,
                Some((4, 4, "active".into(), "none".into(), None))
            );
            audit(
                owner,
                p,
                &["eas_offer", "eas_ack_policy", "eas_offer", "eas_ack_policy"],
            )
            .await;
            assert_eq!(events.drain(owner).await.unwrap(), [EVENT; 3]);
        })
        .await;
    }

    const REFUSED: Action = Action::AckPolicy(PolicyKey(1), PolicyStatus::NotApplied);

    async fn replace_policy(
        app: &mut Client,
        p: &Partnership,
        generation: i64,
        key: i64,
        version: i64,
    ) -> Result<Row, tokio_postgres::Error> {
        let tx = app.transaction().await.unwrap();
        tx.query_one(
            "SELECT set_config('app.current_user_id',$1,true),
                    set_config('app.current_mailbox_id',$2,true),
                    set_config('app.current_tenant_id',$3,true)
              WHERE current_user='setjoin_app' AND nullif(current_setting('app.current_device_id',true),'') IS NULL",
            &[&p.account.user.to_string(),&p.account.mailbox.to_string(),&p.account.domain.to_string()],
        ).await.unwrap();
        let result = tx.query_one(
            "SELECT policy_status,grant_generation,policy_key,has_been_active,policy_version::bigint
               FROM public.eas_partnership_apply_bound($1,$2,'replace_policy',$3,$4,7,'Phone9',14,25,$5::bigint::numeric)",
            &[&p.account.mailbox,&p.binding.device_id,&generation,&key,&version],
        ).await;
        if result.is_ok() {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        result
    }

    async fn check_block(owner: &Client, p: &Partnership) {
        let valid = owner.query_one(
            "SELECT policy_status='blocked' AND wipe_state='none' AND revoked_at IS NULL
                AND policy_key=1 AND policy_key_generation=1 AND grant_generation=2
                AND NOT has_been_active AND policy_version=42 AND company_id=7
                AND wire_device_id='Phone9' AND enrollment_generation=14 AND revocation_generation=25
               FROM public.eas_device_partnerships
              WHERE tenant_id=$1 AND user_id=$2 AND mailbox_id=$3 AND device_id=$4",
            &[&p.account.domain,&p.account.user,&p.account.mailbox,&p.binding.device_id],
        ).await.unwrap();
        assert!(valid.get::<_, bool>(0));
        audit(owner, p, &["eas_offer", "eas_block_policy"]).await;
    }

    #[tokio::test]
    async fn negative_ack_commits_once_and_only_newer_admin_policy_can_restart() {
        for (case, status) in [
            ("ex13_partial", PolicyStatus::PartiallyApplied),
            ("ex13_not_applied", PolicyStatus::NotApplied),
            ("ex13_external", PolicyStatus::ExternallyManaged),
        ] {
            with_enrollment(case, async |db, owner, p| {
                let mut s = Session::issue(db, owner, p).await;
                let mut events = db
                    .listen(&format!("eas:{}", p.account.mailbox))
                    .await
                    .unwrap();
                let rejected = Action::AckPolicy(PolicyKey(1), status);
                s.send(enrollment(p, 0), OFFER).await.unwrap();
                let pending = enrollment(p, 1);
                let source = Source::new(pending);
                assert_eq!(
                    s.execute(&source, s.request(rejected)).await.err(),
                    Some(StatusCode::FORBIDDEN)
                );
                assert_eq!(source.lookups.load(Ordering::SeqCst), 3);
                assert_eq!(events.drain(owner).await.unwrap(), [EVENT; 2]);
                s.factory = factory(db.app_dsn(), 1);
                for generation in [0, 1, 2] {
                    for action in [OFFER, rejected, ack(1)] {
                        assert_eq!(
                            s.send(enrollment(p, generation), action).await.err(),
                            Some(StatusCode::FORBIDDEN)
                        );
                    }
                }
                check_block(owner, p).await;
                let mut app = db.connect_command().await.unwrap();
                assert_eq!(
                    replace_policy(&mut app, p, 2, 1, 43)
                        .await
                        .unwrap_err()
                        .code(),
                    Some(&SqlState::INSUFFICIENT_PRIVILEGE)
                );
                p.grant_wipe(owner).await;
                for (generation, floor, version) in [(2, 1, 42), (2, 1, 41), (1, 1, 43), (2, 0, 43)]
                {
                    assert_eq!(
                        replace_policy(&mut app, p, generation, floor, version)
                            .await
                            .unwrap_err()
                            .code(),
                        Some(&SqlState::INSUFFICIENT_PRIVILEGE)
                    );
                }
                check_block(owner, p).await;
                assert!(events.drain(owner).await.unwrap().is_empty());
                let reset = replace_policy(&mut app, p, 2, 1, 43).await.unwrap();
                assert_eq!(reset.get::<_, &str>(0), "unprovisioned");
                assert_eq!(reset.get::<_, i64>(1), 3);
                assert_eq!(reset.get::<_, i64>(2), 1);
                assert!(!reset.get::<_, bool>(3));
                assert_eq!(reset.get::<_, i64>(4), 43);
                let current = |generation| Enrollment {
                    policy_version: 43,
                    offered_version: Some(43),
                    ..enrollment(p, generation)
                };
                s.factory = factory(db.app_dsn(), 1);
                assert_eq!(
                    s.send(enrollment(p, 3), OFFER).await.err(),
                    Some(StatusCode::FORBIDDEN)
                );
                check(
                    &s.send(current(3), OFFER).await.unwrap(),
                    4,
                    ActionReply::PolicyOffer(PolicyKey(3), POLICY.provision),
                );
                assert_eq!(
                    s.send(current(4), ack(1)).await.err(),
                    Some(StatusCode::FORBIDDEN)
                );
                check(
                    &s.send(current(4), ack(3)).await.unwrap(),
                    5,
                    ActionReply::Provisioned(PolicyKey(4)),
                );
                assert_eq!(
                    saved(owner, p).await,
                    Some((5, 4, "active".into(), "none".into(), None))
                );
                audit(
                    owner,
                    p,
                    &[
                        "eas_offer",
                        "eas_block_policy",
                        "eas_replace_policy",
                        "eas_offer",
                        "eas_ack_policy",
                    ],
                )
                .await;
                assert_eq!(events.drain(owner).await.unwrap(), [EVENT; 3]);
                s.no_scope_leak().await;
            })
            .await;
        }
    }

    const BLOCKED_EVIDENCE: DeviceState<'static> = DeviceState {
        encrypted: Some(false),
        ..EVIDENCE
    };
    const QUARANTINED_EVIDENCE: DeviceState<'static> = DeviceState {
        pin: None,
        ..EVIDENCE
    };

    #[tokio::test]
    async fn restricted_negative_ack_consumes_only_the_matching_offer_once() {
        for (case, evidence, expected) in [
            ("ex13_nack_block", BLOCKED_EVIDENCE, Disposition::Block),
            (
                "ex13_nack_quarantine",
                QUARANTINED_EVIDENCE,
                Disposition::Quarantine,
            ),
        ] {
            assert_eq!(POLICY.evaluate(&evidence).disposition, expected);
            for status in [
                PolicyStatus::NotApplied,
                PolicyStatus::PartiallyApplied,
                PolicyStatus::ExternallyManaged,
            ] {
                with_enrollment(case, async |db, owner, p| {
                    let mut s = Session::issue(db, owner, p).await;
                    check(
                        &s.send(enrollment(p, 0), OFFER).await.unwrap(),
                        1,
                        ActionReply::PolicyOffer(PolicyKey(1), POLICY.provision),
                    );
                    let mut events = db
                        .listen(&format!("eas:{}", p.account.mailbox))
                        .await
                        .unwrap();
                    let pending = Enrollment {
                        evidence,
                        ..enrollment(p, 1)
                    };
                    let refused = Action::AckPolicy(PolicyKey(1), status);
                    // A matching header cannot redeem the wrong key in WBXML.
                    for action in [OFFER, ack(1), Action::AckPolicy(PolicyKey(2), status)] {
                        let mut request = s.request(action);
                        request
                            .headers_mut()
                            .insert("x-ms-policykey", "1".parse().unwrap());
                        assert!(matches!(
                            s.execute(&Source::new(pending), request).await,
                            Err(StatusCode::FORBIDDEN)
                        ));
                    }
                    assert_eq!(
                        saved(owner, p).await,
                        Some((1, 1, "offered".into(), "none".into(), None))
                    );
                    audit(owner, p, &["eas_offer"]).await;
                    assert!(events.drain(owner).await.unwrap().is_empty());

                    let source = Source::new(pending);
                    assert!(matches!(
                        s.execute(&source, s.request(refused)).await,
                        Err(StatusCode::FORBIDDEN)
                    ));
                    assert_eq!(source.lookups.load(Ordering::SeqCst), 3);
                    check_block(owner, p).await;
                    assert_eq!(events.drain(owner).await.unwrap(), [EVENT]);

                    // A fresh connection and restored compliance cannot reopen the offer.
                    s.factory = factory(db.app_dsn(), 1);
                    assert_eq!(POLICY.evaluate(&EVIDENCE).disposition, Disposition::Allow);
                    for generation in [1, 2] {
                        for replay in [refused, ack(1), OFFER] {
                            assert!(matches!(
                                s.send(enrollment(p, generation), replay).await,
                                Err(StatusCode::FORBIDDEN)
                            ));
                        }
                    }
                    check_block(owner, p).await;
                    assert!(events.drain(owner).await.unwrap().is_empty());
                })
                .await;
            }
        }
    }

    #[tokio::test]
    async fn restricted_negative_ack_requires_live_grant_and_valid_policy() {
        with_enrollment("ex13_nack_authority", async |db, owner, p| {
            let s = Session::issue(db, owner, p).await;
            s.send(enrollment(p, 0), OFFER).await.unwrap();
            let mut events = db
                .listen(&format!("eas:{}", p.account.mailbox))
                .await
                .unwrap();
            let pending = Enrollment {
                evidence: BLOCKED_EVIDENCE,
                ..enrollment(p, 1)
            };
            for index in 0..9 {
                let mut invalid = pending;
                match index {
                    0 => invalid.policy.provision.min_pin_length = 0,
                    1 => invalid.policy.applications = &[],
                    2 => invalid.grant_generation = 0,
                    3 => invalid.offered_version = None,
                    4 => {
                        invalid.policy_version += 1;
                        invalid.offered_version = Some(invalid.policy_version);
                    }
                    5 => invalid.binding.owner.user_id += 1,
                    6 => invalid.binding.enrollment_generation.0 += 1,
                    7 => invalid.binding.revocation_generation.0 += 1,
                    _ => {
                        invalid.evidence.failed_attempts =
                            Some(POLICY.provision.max_failed_attempts)
                    }
                }
                assert!(matches!(
                    s.send(invalid, REFUSED).await,
                    Err(StatusCode::FORBIDDEN)
                ));
            }
            // An invalid policy and valid noncompliance both evaluate to Block.
            // A change between admission and the locked recheck must roll back.
            let mut drift = Source::new(pending);
            drift.invalidate_policy_on = 2;
            assert!(matches!(
                s.execute(&drift, s.request(REFUSED)).await,
                Err(StatusCode::FORBIDDEN)
            ));
            assert_eq!(drift.lookups.load(Ordering::SeqCst), 2);
            assert_eq!(
                saved(owner, p).await,
                Some((1, 1, "offered".into(), "none".into(), None))
            );
            audit(owner, p, &["eas_offer"]).await;
            assert!(events.drain(owner).await.unwrap().is_empty());
            check(
                &s.send(enrollment(p, 1), ack(1)).await.unwrap(),
                2,
                ActionReply::Provisioned(ACTIVE),
            );
        })
        .await;
    }

    #[tokio::test]
    async fn restricted_negative_ack_preserves_activation_and_pending_wipe() {
        with_enrollment("ex13_nack_renewal", async |db, owner, p| {
            let s = Session::issue(db, owner, p).await;
            s.send(enrollment(p, 0), OFFER).await.unwrap();
            s.send(enrollment(p, 1), ack(1)).await.unwrap();
            s.send(enrollment(p, 2), OFFER).await.unwrap();
            let pending = Enrollment {
                evidence: QUARANTINED_EVIDENCE,
                ..enrollment(p, 3)
            };
            let refused = Action::AckPolicy(PolicyKey(3), PolicyStatus::NotApplied);
            assert!(matches!(
                s.send(pending, refused).await,
                Err(StatusCode::FORBIDDEN)
            ));
            assert_eq!(
                saved(owner, p).await,
                Some((4, 3, "blocked".into(), "none".into(), None))
            );
            p.grant_wipe(owner).await;
            let mut app = db.connect_command().await.unwrap();
            let reset = replace_policy(&mut app, p, 4, 3, 43).await.unwrap();
            assert!(reset.get::<_, bool>("has_been_active"));
            assert_eq!(reset.get::<_, i64>("policy_key"), 3);
            Partnership {
                generation: 5,
                ..p.clone()
            }
            .revoke(&mut app)
            .await;
            let wiping = Enrollment {
                grant_generation: 6,
                policy_version: 43,
                offered_version: None,
                ..pending
            };
            check(
                &s.send(wiping, refused).await.unwrap(),
                7,
                ActionReply::RemoteWipe,
            );
            assert_eq!(
                saved(owner, p).await,
                Some((7, 3, "revoked".into(), "pending".into(), Some(7)))
            );
            audit(
                owner,
                p,
                &[
                    "eas_offer",
                    "eas_ack_policy",
                    "eas_offer",
                    "eas_block_policy",
                    "eas_replace_policy",
                    "eas_request_wipe",
                    "eas_deliver_wipe",
                ],
            )
            .await;
        })
        .await;
    }

    #[tokio::test]
    async fn malformed_or_rebound_ack_never_claims_the_offered_key() {
        with_enrollment("ex13_provision_rebind", async |db, owner, p| {
            let mut s = Session::issue(db, owner, p).await;
            s.send(enrollment(p, 0), OFFER).await.unwrap();
            s.factory = factory(db.app_dsn(), 1);
            let grant = enrollment(p, 1);
            let mut invalid = REFUSED.encode().unwrap();
            invalid.push(0);
            let request = s.request(REFUSED).map(|_| {
                Full::new(Bytes::from(invalid))
                    .map_err(|never| match never {})
                    .boxed()
            });
            assert_eq!(
                s.execute(&Source::new(grant), request).await.err(),
                Some(StatusCode::BAD_REQUEST)
            );
            for index in 0..5 {
                let mut stale = grant;
                match index {
                    0 => stale.binding.company_id += 1,
                    1 => stale.binding.device_id = "phone9",
                    2 => stale.binding.enrollment_generation.0 += 1,
                    3 => stale.binding.revocation_generation.0 += 1,
                    _ => {
                        stale.policy_version += 1;
                        stale.offered_version = Some(stale.policy_version);
                    }
                }
                for action in [ack(1), REFUSED, OFFER] {
                    let mut request = s.request(action);
                    if index == 1 {
                        *request.uri_mut() =
                            "/Microsoft-Server-ActiveSync?Cmd=Provision&DeviceId=phone9"
                                .parse()
                                .unwrap();
                    }
                    assert_eq!(
                        s.execute(&Source::new(stale), request).await.err(),
                        Some(StatusCode::FORBIDDEN)
                    );
                }
            }
            assert_eq!(
                saved(owner, p).await,
                Some((1, 1, "offered".into(), "none".into(), None))
            );
            audit(owner, p, &["eas_offer"]).await;
            check(
                &s.send(grant, ack(1)).await.unwrap(),
                2,
                ActionReply::Provisioned(ACTIVE),
            );
        })
        .await;
    }

    #[tokio::test]
    async fn unbound_legacy_partnership_is_never_claimed_by_provision() {
        with_partnership("ex13_provision_legacy", async |db, owner, p| {
            let s = Session::issue(db, owner, p).await;
            for generation in [0, 2] {
                assert_eq!(
                    s.send(enrollment(p, generation), OFFER).await.err(),
                    Some(StatusCode::FORBIDDEN)
                );
            }
            audit(owner, p, &["eas_offer", "eas_ack_policy"]).await;
            let mut app = db.connect_command().await.unwrap();
            assert!(p.commit_sync(&mut app, None).await);
        })
        .await;
    }

    #[tokio::test]
    async fn negative_ack_never_reports_a_known_denial_on_lost_commit() {
        with_enrollment("ex13_block_cut", async |db, owner, p| {
            let mut s = Session::issue(db, owner, p).await;
            s.send(enrollment(p, 0), OFFER).await.unwrap();
            let mut events = db
                .listen(&format!("eas:{}", p.account.mailbox))
                .await
                .unwrap();
            for cut in [CommitCut::BeforeCommit, CommitCut::AfterCommit] {
                let (dsn, task) = commit_cut_proxy(db.app_dsn(), cut).await;
                s.factory = factory(&dsn, 1);
                assert_eq!(
                    s.send(enrollment(p, 1), REFUSED).await.err(),
                    Some(StatusCode::SERVICE_UNAVAILABLE)
                );
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(10), task)
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap(),
                    cut
                );
                if cut == CommitCut::BeforeCommit {
                    assert_eq!(
                        saved(owner, p).await,
                        Some((1, 1, "offered".into(), "none".into(), None))
                    );
                    audit(owner, p, &["eas_offer"]).await;
                    assert!(events.drain(owner).await.unwrap().is_empty());
                } else {
                    check_block(owner, p).await;
                    assert_eq!(events.drain(owner).await.unwrap(), [EVENT]);
                }
            }
            s.factory = factory(db.app_dsn(), 1);
            assert_eq!(
                s.send(enrollment(p, 2), ack(1)).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            check_block(owner, p).await;
            assert!(events.drain(owner).await.unwrap().is_empty());
        })
        .await;
    }

    #[tokio::test]
    async fn negative_ack_rechecks_enrollment_before_and_after_commit() {
        with_enrollment("ex13_block_recheck", async |db, owner, p| {
            let s = Session::issue(db, owner, p).await;
            s.send(enrollment(p, 0), OFFER).await.unwrap();
            let mut events = db
                .listen(&format!("eas:{}", p.account.mailbox))
                .await
                .unwrap();
            for cut in [2, 3] {
                let mut source = Source::new(enrollment(p, 1));
                source.revoke_on = cut;
                assert_eq!(
                    s.execute(&source, s.request(REFUSED)).await.err(),
                    Some(StatusCode::FORBIDDEN)
                );
                assert_eq!(source.lookups.load(Ordering::SeqCst), cut);
                if cut == 2 {
                    assert_eq!(
                        saved(owner, p).await,
                        Some((1, 1, "offered".into(), "none".into(), None))
                    );
                    audit(owner, p, &["eas_offer"]).await;
                    assert!(events.drain(owner).await.unwrap().is_empty());
                } else {
                    check_block(owner, p).await;
                    assert_eq!(events.drain(owner).await.unwrap(), [EVENT]);
                }
            }
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn positive_and_negative_ack_have_one_committed_winner() {
        with_enrollment("ex13_ack_race", async |db, owner, p| {
            let mut s = Session::issue(db, owner, p).await;
            s.send(enrollment(p, 0), OFFER).await.unwrap();
            s.factory = factory(db.app_dsn(), 2);
            let mut events = db
                .listen(&format!("eas:{}", p.account.mailbox))
                .await
                .unwrap();
            let pending = enrollment(p, 1);
            let (positive, negative) =
                tokio::join!(s.send(pending, ack(1)), s.send(pending, REFUSED));
            assert_eq!(negative.err(), Some(StatusCode::FORBIDDEN));
            match positive {
                Ok(reply) => {
                    check(&reply, 2, ActionReply::Provisioned(ACTIVE));
                    assert_eq!(
                        saved(owner, p).await,
                        Some((2, 2, "active".into(), "none".into(), None))
                    );
                    audit(owner, p, &["eas_offer", "eas_ack_policy"]).await;
                }
                Err(status) => {
                    assert_eq!(status, StatusCode::FORBIDDEN);
                    check_block(owner, p).await;
                }
            }
            assert_eq!(events.drain(owner).await.unwrap(), [EVENT]);
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn replacement_and_wipe_compare_the_same_blocked_generation() {
        with_enrollment("ex13_reset_wipe", async |db, owner, p| {
            let s = Session::issue(db, owner, p).await;
            s.send(enrollment(p, 0), OFFER).await.unwrap();
            assert_eq!(
                s.send(enrollment(p, 1), REFUSED).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            check_block(owner, p).await;
            p.grant_wipe(owner).await;
            let mut reset = db.connect_command().await.unwrap();
            let mut wipe = db.connect_command().await.unwrap();
            let blocked = Partnership {
                generation: 2,
                ..p.clone()
            };
            let request_wipe = async {
                let tx = blocked.scoped(&mut wipe).await;
                let result = blocked.transition(&tx, "request_wipe", None).await;
                if result.is_ok() {
                    tx.commit().await.unwrap();
                } else {
                    tx.rollback().await.unwrap();
                }
                result
            };
            let (policy, request) =
                tokio::join!(replace_policy(&mut reset, p, 2, 1, 43), request_wipe);
            let mut actions = vec!["eas_offer", "eas_block_policy"];
            let generation = match request {
                Ok(row) => {
                    assert_eq!(row.get::<_, i64>("grant_generation"), 3);
                    assert_eq!(
                        policy.unwrap_err().code(),
                        Some(&SqlState::INSUFFICIENT_PRIVILEGE)
                    );
                    3
                }
                Err(error) => {
                    assert_eq!(error.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
                    assert_eq!(policy.unwrap().get::<_, i64>("grant_generation"), 3);
                    actions.push("eas_replace_policy");
                    Partnership {
                        generation: 3,
                        ..p.clone()
                    }
                    .revoke(&mut wipe)
                    .await;
                    4
                }
            };
            actions.push("eas_request_wipe");
            assert_eq!(
                replace_policy(&mut reset, p, generation, 1, 44)
                    .await
                    .unwrap_err()
                    .code(),
                Some(&SqlState::INSUFFICIENT_PRIVILEGE)
            );
            assert_eq!(
                saved(owner, p).await,
                Some((generation, 1, "revoked".into(), "pending".into(), None))
            );
            audit(owner, p, &actions).await;
        })
        .await;
    }

    #[tokio::test]
    async fn replacement_rechecks_admin_expiry_after_waiting_for_partnership() {
        with_enrollment("ex13_reset_expiry", async |db, owner, p| {
            let s = Session::issue(db, owner, p).await;
            s.send(enrollment(p, 0), OFFER).await.unwrap();
            assert_eq!(
                s.send(enrollment(p, 1), REFUSED).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            p.grant_wipe(owner).await;
            let mut app = db.connect_command().await.unwrap();
            let waiting: i32 = app
                .query_one("SELECT pg_backend_pid()", &[])
                .await
                .unwrap()
                .get(0);
            let mut blocker = db.connect().await.unwrap();
            let tx = blocker.transaction().await.unwrap();
            let blocking: i32 = tx
                .query_one(
                    "SELECT pg_backend_pid() FROM public.eas_device_partnerships
                      WHERE tenant_id=$1 AND user_id=$2 AND mailbox_id=$3 AND device_id=$4
                        FOR UPDATE",
                    &[
                        &p.account.domain,
                        &p.account.user,
                        &p.account.mailbox,
                        &p.binding.device_id,
                    ],
                )
                .await
                .unwrap()
                .get(0);
            let assignment: i64 = owner
                .query_one(
                    "UPDATE public.admin_role_assignments a
                        SET expires_at=clock_timestamp()+interval '2 seconds'
                       FROM public.admin_role_groups g
                      WHERE a.user_id=$1 AND g.id=a.role_group_id AND g.name=$2
                      RETURNING a.id",
                    &[&p.account.user, &format!("eas-wipe-{}", p.account.mailbox)],
                )
                .await
                .unwrap()
                .get(0);
            let replace = replace_policy(&mut app, p, 2, 1, 43);
            tokio::pin!(replace);
            let blocked_until_expiry = async {
                let mut seen = false;
                loop {
                    let row = owner
                        .query_one(
                            "SELECT $2=ANY(pg_blocking_pids($1)),expires_at <= clock_timestamp()
                               FROM public.admin_role_assignments WHERE id=$3 AND user_id=$4",
                            &[&waiting, &blocking, &assignment, &p.account.user],
                        )
                        .await
                        .unwrap();
                    seen |= row.get::<_, bool>(0);
                    if row.get::<_, bool>(1) {
                        assert!(
                            seen,
                            "the replacement must have reached the held partnership"
                        );
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::select! {
                _ = &mut replace => panic!("replacement finished before the lock was released"),
                result = tokio::time::timeout(Duration::from_secs(10), blocked_until_expiry) => {
                    result.unwrap()
                },
            }
            tx.commit().await.unwrap();
            let error = replace.await.unwrap_err();
            assert_eq!(error.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
            assert_eq!(
                error.as_db_error().unwrap().message(),
                "Wipe authority required"
            );
            check_block(owner, p).await;
        })
        .await;
    }

    #[tokio::test]
    async fn policy_key_exhaustion_leaves_the_last_grant_intact() {
        with_enrollment("ex13_provision_capacity", async |db, owner, p| {
            let session = Session::issue(db, owner, p).await;
            let mut events = db
                .listen(&format!("eas:{}", p.account.mailbox))
                .await
                .unwrap();
            let floor = i64::from(u32::MAX) - 1;
            // Import the penultimate active key and issue the last pair.
            // An UPDATE cannot jump the issuer or rewrite activation history.
            assert_eq!(
                owner
                    .execute(
                        "INSERT INTO public.eas_device_partnerships
                     (tenant_id,user_id,mailbox_id,device_id,policy_key,policy_key_generation,
                      grant_generation,policy_status,has_been_active,company_id,wire_device_id,
                      enrollment_generation,revocation_generation,policy_version)
                     VALUES ($1,$2,$3,$4,$5,$5,$5,'active',true,7,'Phone9',14,25,42)",
                        &[
                            &p.account.domain,
                            &p.account.user,
                            &p.account.mailbox,
                            &p.binding.device_id,
                            &(floor - 2)
                        ],
                    )
                    .await
                    .unwrap(),
                1
            );
            check(
                &session.send(enrollment(p, floor - 2), OFFER).await.unwrap(),
                floor - 1,
                ActionReply::PolicyOffer(PolicyKey(u32::MAX - 2), POLICY.provision),
            );
            check(
                &session
                    .send(enrollment(p, floor - 1), ack(u32::MAX - 2))
                    .await
                    .unwrap(),
                floor,
                ActionReply::Provisioned(PolicyKey(u32::MAX - 1)),
            );
            assert_eq!(events.drain(owner).await.unwrap(), [EVENT; 2]);
            assert_eq!(
                session.send(enrollment(p, floor), OFFER).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            assert_eq!(
                saved(owner, p).await,
                Some((floor, floor, "active".into(), "none".into(), None))
            );
            audit_after(owner, p, floor - 2, &["eas_offer", "eas_ack_policy"]).await;
            assert!(events.drain(owner).await.unwrap().is_empty());
        })
        .await;
    }

    #[tokio::test]
    async fn pending_wipe_requires_committed_delivery_and_matching_host_receipt() {
        with_enrollment("ex13_provision_wipe", async |db, owner, p| {
            let mut s = Session::issue(db, owner, p).await;
            s.send(enrollment(p, 0), OFFER).await.unwrap();
            s.send(enrollment(p, 1), ack(1)).await.unwrap();
            let mut app = db.connect_command().await.unwrap();
            p.grant_wipe(owner).await;
            Partnership {
                generation: 2,
                ..p.clone()
            }
            .revoke(&mut app)
            .await;
            owner
                .execute(
                    "UPDATE public.devices SET revoked_at=now(), wipe_requested=true
                  WHERE id=$1 AND user_id=$2",
                    &[&p.binding.device_id, &p.account.user],
                )
                .await
                .unwrap();
            let mut events = db
                .listen(&format!("eas:{}", p.account.mailbox))
                .await
                .unwrap();
            let positive = Action::AckRemoteWipe { success: true };
            let pending = enrollment(p, 3);
            let fabricated = Enrollment {
                delivered_generation: Some(3),
                ..pending
            };
            assert_eq!(
                s.send(fabricated, positive).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            let early = s.send(pending, positive).await.unwrap();
            check(&early, 4, ActionReply::RemoteWipe);
            assert_eq!(
                saved(owner, p).await,
                Some((4, 2, "revoked".into(), "pending".into(), Some(4)))
            );

            // A restarted host cannot infer publication from a DB row alone.
            s.factory = factory(db.app_dsn(), 1);
            let missing = s.send(enrollment(p, 4), positive).await.unwrap();
            check(&missing, 5, ActionReply::RemoteWipe);
            let receipt = Enrollment {
                delivered_generation: Some(5),
                ..enrollment(p, 5)
            };
            let retry = s
                .send(receipt, Action::AckRemoteWipe { success: false })
                .await
                .unwrap();
            check(&retry, 6, ActionReply::RemoteWipe);
            assert_eq!(
                s.send(receipt, positive).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            let stale = Enrollment {
                grant_generation: 6,
                ..receipt
            };
            assert_eq!(
                s.send(stale, positive).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            let released = Enrollment {
                delivered_generation: Some(6),
                ..enrollment(p, 6)
            };
            check(
                &s.send(released, positive).await.unwrap(),
                7,
                ActionReply::WipeAcked,
            );
            assert_eq!(
                s.send(enrollment(p, 7), OFFER).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            assert_eq!(
                saved(owner, p).await,
                Some((7, 2, "revoked".into(), "acknowledged".into(), Some(6)))
            );
            audit(
                owner,
                p,
                &[
                    "eas_offer",
                    "eas_ack_policy",
                    "eas_request_wipe",
                    "eas_deliver_wipe",
                    "eas_deliver_wipe",
                    "eas_deliver_wipe",
                    "eas_ack_wipe",
                ],
            )
            .await;
            assert_eq!(events.drain(owner).await.unwrap(), [EVENT; 4]);
        })
        .await;
    }

    #[tokio::test]
    async fn lost_commit_never_releases_a_key_or_replays_an_effect() {
        with_enrollment("ex13_provision_cut", async |db, owner, p| {
            let mut session = Session::issue(db, owner, p).await;
            let mut events = db
                .listen(&format!("eas:{}", p.account.mailbox))
                .await
                .unwrap();
            for cut in [CommitCut::BeforeCommit, CommitCut::AfterCommit] {
                let (dsn, task) = commit_cut_proxy(db.app_dsn(), cut).await;
                session.factory = factory(&dsn, 1);
                let result = session.send(enrollment(p, 0), OFFER).await;
                assert_eq!(result.err(), Some(StatusCode::SERVICE_UNAVAILABLE));
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(10), task)
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap(),
                    cut
                );
                if cut == CommitCut::BeforeCommit {
                    assert!(saved(owner, p).await.is_none());
                    audit(owner, p, &[]).await;
                    assert!(events.drain(owner).await.unwrap().is_empty());
                } else {
                    assert_eq!(
                        saved(owner, p).await,
                        Some((1, 1, "offered".into(), "none".into(), None))
                    );
                    audit(owner, p, &["eas_offer"]).await;
                    assert_eq!(events.drain(owner).await.unwrap(), [EVENT]);
                }
            }
            session.factory = factory(db.app_dsn(), 1);
            let next = session.send(enrollment(p, 1), OFFER).await.unwrap();
            check(
                &next,
                1,
                ActionReply::PolicyOffer(PolicyKey(1), POLICY.provision),
            );
            audit(owner, p, &["eas_offer"]).await;
            assert!(events.drain(owner).await.unwrap().is_empty());
        })
        .await;
    }

    #[tokio::test]
    async fn enrollment_change_rolls_back_or_withholds_the_committed_reply() {
        with_enrollment("ex13_provision_recheck", async |db, owner, p| {
            let s = Session::issue(db, owner, p).await;
            let mut events = db
                .listen(&format!("eas:{}", p.account.mailbox))
                .await
                .unwrap();
            let mut source = Source::new(enrollment(p, 0));
            source.revoke_on = 2;
            assert_eq!(
                s.execute(&source, s.request(OFFER)).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            assert_eq!(source.lookups.load(Ordering::SeqCst), 2);
            s.no_scope_leak().await;
            assert!(saved(owner, p).await.is_none());
            audit(owner, p, &[]).await;
            assert!(events.drain(owner).await.unwrap().is_empty());
            let mut source = Source::new(enrollment(p, 0));
            source.revoke_on = 3;
            assert_eq!(
                s.execute(&source, s.request(OFFER)).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            assert_eq!(source.lookups.load(Ordering::SeqCst), 3);
            assert_eq!(
                saved(owner, p).await,
                Some((1, 1, "offered".into(), "none".into(), None))
            );
            audit(owner, p, &["eas_offer"]).await;
            assert_eq!(events.drain(owner).await.unwrap(), [EVENT]);
        })
        .await;
    }

    #[tokio::test]
    async fn untrusted_wire_identity_or_revoked_enrollment_cannot_provision() {
        with_enrollment("ex13_provision_denial", async |db, owner, p| {
            let s = Session::issue(db, owner, p).await;
            let current = enrollment(p, 0);
            let source = Source::new(current);
            for (query, status) in [
                ("Cmd=Provision&DeviceId=phone9", 403),
                (
                    "Cmd=Provision&DeviceId=Phone9&User=other%40example.org",
                    403,
                ),
                ("Cmd=Provision&DeviceId=Phone9&DeviceId=Phone9", 400),
                ("Cmd=Provision&DeviceId=Phone9&generation=1", 400),
                ("Cmd=Sync&DeviceId=Phone9", 501),
                ("Cmd=request_wipe&DeviceId=Phone9", 501),
                ("Cmd=execute_wipe&DeviceId=Phone9", 501),
            ] {
                let mut r = s.request(OFFER);
                *r.uri_mut() = format!("/Microsoft-Server-ActiveSync?{query}")
                    .parse()
                    .unwrap();
                assert_eq!(s.execute(&source, r).await.err().unwrap().as_u16(), status);
            }
            for (body, expected) in [(vec![0; 513], 413), (vec![3, 1, 106, 0], 400)] {
                let r = s.request(OFFER).map(|_| {
                    Full::new(Bytes::from(body))
                        .map_err(|never| match never {})
                        .boxed()
                });
                assert_eq!(
                    s.execute(&source, r).await.err().unwrap().as_u16(),
                    expected
                );
            }
            for values in [&["00"][..], &["1", "1"], &["4294967296"]] {
                let mut r = s.request(OFFER);
                for value in values {
                    r.headers_mut()
                        .append("x-ms-policykey", value.parse().unwrap());
                }
                assert_eq!(
                    s.execute(&source, r).await.err(),
                    Some(StatusCode::BAD_REQUEST)
                );
            }
            for (fingerprint, guest) in [
                ("".into(), false),
                (p.binding.device_id.to_string(), false),
                ("eas-test".into(), true),
            ] {
                let token = common::recovery_token_with(
                    p.account.user,
                    json!({
                        "email":p.sender,"fam":s.family,"jti":s.jti,"device":{"id":fingerprint},
                        "acct": if guest { "guest" } else { "member" }
                    }),
                );
                let mut r = s.request(OFFER);
                r.headers_mut()
                    .insert("authorization", format!("Bearer {token}").parse().unwrap());
                assert!(matches!(
                    s.execute(&source, r).await,
                    Err(StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
                ));
            }
            let foreign = owner
                .query_one(
                    "INSERT INTO public.devices (user_id,fingerprint,enroll_state)
                 VALUES ($1,'different-fingerprint','approved') RETURNING id",
                    &[&p.account.user],
                )
                .await
                .unwrap()
                .get(0);
            for n in 0..7 {
                let mut invalid = current;
                match n {
                    0 => invalid.binding.owner.tenant_id += 1,
                    1 => invalid.binding.owner.user_id += 1,
                    2 => invalid.binding.owner.mailbox_id += 1,
                    3 => invalid.binding.enrollment_generation = Generation(0),
                    4 => invalid.binding.revocation_generation = Generation(0),
                    5 => invalid.device_row = foreign,
                    _ => invalid.evidence.failed_attempts = Some(10),
                }
                assert_eq!(
                    s.send(invalid, OFFER).await.err(),
                    Some(StatusCode::FORBIDDEN)
                );
            }
            owner
                .execute(
                    "UPDATE public.devices SET revoked_at=now() WHERE id=$1 AND user_id=$2",
                    &[&p.binding.device_id, &p.account.user],
                )
                .await
                .unwrap();
            assert_eq!(
                s.send(current, OFFER).await.err(),
                Some(StatusCode::FORBIDDEN)
            );
            assert!(saved(owner, p).await.is_none());
            audit(owner, p, &[]).await;
        })
        .await;
    }

    #[tokio::test]
    async fn cancellation_and_refresh_revocation_during_upload_cannot_commit() {
        with_enrollment("ex13_provision_cancel", async |db, owner, p| {
            let s = Session::issue(db, owner, p).await;
            let source = Source::new(enrollment(p, 0));
            let (sender, body) =
                http_body_util::channel::Channel::<Bytes, setjoin_http_adapters::BoxError>::new(1);
            let r = s.request(OFFER).map(|_| body.boxed());
            tokio::select! {
                _ = s.execute(&source,r) => panic!("request completed while body was unavailable"),
                _ = tokio::time::timeout(Duration::from_secs(10),source.admitted.notified()) => {
                    assert_eq!(source.lookups.load(Ordering::SeqCst),1);
                }
            }
            drop(sender);
            assert!(saved(owner, p).await.is_none());
            let source = Source::new(enrollment(p, 0));
            let (mut sender, body) =
                http_body_util::channel::Channel::<Bytes, setjoin_http_adapters::BoxError>::new(1);
            let r = s.request(OFFER).map(|_| body.boxed());
            let revoke = async {
                tokio::time::timeout(Duration::from_secs(10), source.admitted.notified())
                    .await
                    .unwrap();
                assert_eq!(
                    owner
                        .execute(
                            "UPDATE public.oauth_tokens SET revoked_at=now()
                       WHERE user_id=$1 AND family_id=$2::text::uuid AND rotated_at IS NULL",
                            &[&p.account.user, &s.family],
                        )
                        .await
                        .unwrap(),
                    1
                );
                sender
                    .send_data(Bytes::from(OFFER.encode().unwrap()))
                    .await
                    .unwrap();
                drop(sender);
            };
            let (result, ()) = tokio::join!(s.execute(&source, r), revoke);
            assert_eq!(result.err(), Some(StatusCode::FORBIDDEN));
            assert!(saved(owner, p).await.is_none());
            audit(owner, p, &[]).await;
        })
        .await;
    }
}
