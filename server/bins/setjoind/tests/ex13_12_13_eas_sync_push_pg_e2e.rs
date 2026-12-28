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
        let mut p = Partnership {
            account: a.clone(),
            binding: DeviceBinding {
                tenant_id: a.domain,
                mailbox_id: a.mailbox,
                device_id,
            },
            sender,
            generation: 0,
        };
        let mut app = db.connect_command().await.unwrap();
        let offer = p.apply(&mut app, "offer", Some(0)).await;
        p.generation = offer.get("grant_generation");
        let key = offer.get::<_, i64>("policy_key");
        let active = p.apply(&mut app, "ack_policy", Some(key)).await;
        p.generation = active.get("grant_generation");
        assert_eq!(active.get::<_, i64>("policy_key"), i64::from(ACTIVE.0));
        assert_eq!(active.get::<_, &str>("policy_status"), "active");
        drop(app);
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
