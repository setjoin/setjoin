//! Exchange and JMAP mailbox sync across independent hierarchy and item cursors.
//! Fixtures supply the ID mapping between the wire plans and JMAP patches.

use futures_util::FutureExt;
use serde_json::{json, Value};
use setjoin_conformance::{
    fixture,
    harness::{BoxError, Db},
};
use setjoin_http_wire::{
    eas_folder_sync::{Change, Command, Folder, Request, Success},
    eas_sync::{
        ApplicationData, Collection, CollectionClass, DeviceBinding, DeviceState, Error, PolicyKey,
        Provision, ProvisionResponse, SyncAction, SyncCommand, SyncKey, SyncRequest,
    },
    ews_batch_item_ops as ews,
    wbxml::{self, Element, Node},
};
use setjoin_jmap::{
    eas_foldersync_cursor_guard::{
        folder_sync, to_jmap, Access, Binding, Checkpoint, Delta, Denial, Live, Mailbox,
        MailboxChange, Scope, Snapshot,
    },
    http::{seen, set},
    sql,
};
use tokio_postgres::types::Type;

const SCOPE: Scope = Scope {
    tenant_id: 11,
    company_id: 21,
    mailbox_id: 31,
};
const DEVICE: DeviceBinding = DeviceBinding {
    tenant_id: SCOPE.tenant_id,
    mailbox_id: SCOPE.mailbox_id,
    device_id: 41,
};

fn enrolled() -> (DeviceState, PolicyKey, Live) {
    let mut enrollment = 0;
    let mut device = DeviceState::enroll(DEVICE, &mut enrollment).expect("enroll");
    let ProvisionResponse::PolicyOffer(offer) = device.provision(Provision::RequestPolicy).unwrap()
    else {
        panic!("expected a policy offer");
    };
    let ProvisionResponse::Provisioned(policy) =
        device.provision(Provision::AckPolicy(offer)).unwrap()
    else {
        panic!("expected an active policy");
    };
    let live = Live {
        binding: Binding {
            scope: SCOPE,
            actor_id: 51,
            device_id: DEVICE.device_id,
            enrollment,
            grant_generation: 1,
        },
        access: Access::ReadWrite,
        folder_key: SyncKey(0),
        high_water: SyncKey(u64::from(enrollment) << 32),
        jmap_state: 8,
    };
    (device, policy, live)
}

fn hierarchy() -> [Mailbox<'static>; 3] {
    // Deliberately child-first. Wire IDs and JMAP tag IDs are independent.
    [
        (301, "leaf", "work", "Orders", 12),
        (201, "work", "in", "Work", 12),
        (101, "in", "0", "Inbox", 2),
    ]
    .map(
        |(id, server_id, parent_id, display_name, folder_type)| Mailbox {
            scope: SCOPE,
            id,
            folder: Folder {
                server_id,
                parent_id,
                display_name,
                folder_type,
            },
        },
    )
}

fn sync<'a>(
    live: Live,
    previous: Option<&'a Checkpoint>,
    rows: &'a [Mailbox<'a>],
) -> Result<Delta<'a>, Denial> {
    let snapshot = Snapshot {
        binding: live.binding,
        jmap_state: live.jmap_state,
        complete: true,
        mailboxes: rows,
    };
    folder_sync(live, previous, live.folder_key, snapshot)
}

fn publish(
    device: &mut DeviceState,
    policy: PolicyKey,
    live: &mut Live,
    delta: &Delta<'_>,
) -> Vec<u8> {
    let request = Request {
        sync_key: live.folder_key,
        command: Command::FolderSync,
    };
    let folders: Vec<_> = delta.next.folders().collect();
    let mut staged = device.clone();
    let issued = staged.folder_sync(policy, live.folder_key).unwrap();
    assert_eq!(delta.next.sync_key(), issued);
    assert_eq!(delta.next.jmap_state(), live.jmap_state);
    let bytes = request
        .validate(live.folder_key, &folders)
        .unwrap()
        .encode_success(issued, Success::Changes(&delta.changes))
        .unwrap();
    *device = staged;
    live.folder_key = issued;
    live.high_water = issued;
    bytes
}

fn element(tag: u8, children: Vec<Node<'_>>) -> Node<'_> {
    Node::Element(Element {
        page: 7,
        tag,
        children,
    })
}

fn field(tag: u8, text: &str) -> Node<'_> {
    element(tag, vec![Node::Text(text)])
}

#[test]
fn moving_a_subtree_emits_one_update_after_an_intervening_item_sync() -> Result<(), Denial> {
    let (mut device, policy, mut live) = enrolled();
    let rows = hierarchy();
    let first = sync(live, None, &rows)?;
    assert_eq!(
        first.changes,
        [Change::Add("in"), Change::Add("leaf"), Change::Add("work")]
    );
    publish(&mut device, policy, &mut live, &first);
    let items = device.sync(policy, "leaf", SyncKey(0), 10).unwrap();
    live.high_water = items.sync_key;

    let update = |parent_id| Request {
        sync_key: live.folder_key,
        command: Command::FolderUpdate {
            server_id: "work",
            parent_id,
            display_name: "Projects",
        },
    };
    assert_eq!(
        to_jmap(live, &first.next, update("leaf")),
        Err(Denial::InvalidCommand)
    );
    let bytes = update("0").encode().unwrap();
    let request = Request::decode(&bytes).unwrap();
    assert_eq!(
        to_jmap(live, &first.next, request)?,
        MailboxChange::Update {
            id: 201,
            parent_id: None,
            name: "Projects",
        }
    );

    let mut moved = rows;
    moved[1].folder.parent_id = "0";
    moved[1].folder.display_name = "Projects";
    live.jmap_state += 1;
    let delta = sync(live, Some(&first.next), &moved)?;
    assert_eq!(delta.changes, [Change::Update("work")]);
    assert_eq!(delta.next.sync_key(), SyncKey(items.sync_key.0 + 1));
    let response = publish(&mut device, policy, &mut live, &delta);
    let root = wbxml::decode(&response).unwrap().root;
    assert_eq!((root.page, root.tag), (7, 0x16));
    let key = live.folder_key.0.to_string();
    // MS-ASWBXML page 7: Status, SyncKey, Changes with Count and Update.
    let moved_folder = element(
        0x11,
        vec![
            field(0x08, "work"),
            field(0x09, "0"),
            field(0x07, "Projects"),
            field(0x0a, "12"),
        ],
    );
    assert_eq!(
        root.children,
        [
            field(0x0c, "1"),
            field(0x12, &key),
            element(0x0e, vec![field(0x17, "1"), moved_folder]),
        ]
    );
    assert_eq!(
        to_jmap(live, &delta.next, request),
        Err(Denial::InvalidCursor)
    );
    assert!(sync(live, Some(&delta.next), &moved)?.changes.is_empty());
    // The descendant keeps its collection cursor across its ancestor's move.
    assert_eq!(
        device
            .sync(policy, "leaf", items.sync_key, 10)
            .unwrap()
            .sync_key,
        SyncKey(live.folder_key.0 + 1)
    );
    Ok(())
}

#[test]
fn matching_ids_in_another_tenant_cannot_consume_folder_or_item_keys() -> Result<(), Denial> {
    let (mut device, policy, mut live) = enrolled();
    let rows = hierarchy();
    let first = sync(live, None, &rows)?;
    publish(&mut device, policy, &mut live, &first);
    let mut foreign = live;
    foreign.binding.scope.tenant_id += 1;
    let mut other_rows = rows;
    for row in &mut other_rows {
        row.scope = foreign.binding.scope;
    }
    assert_eq!(
        sync(foreign, Some(&first.next), &other_rows).err(),
        Some(Denial::InvalidCursor)
    );
    assert_eq!(
        sync(live, Some(&first.next), &other_rows).err(),
        Some(Denial::InvalidSnapshot)
    );
    let delete = Request {
        sync_key: live.folder_key,
        command: Command::FolderDelete { server_id: "leaf" },
    };
    assert_eq!(
        to_jmap(foreign, &first.next, delete),
        Err(Denial::InvalidCursor)
    );
    assert_eq!(
        to_jmap(live, &first.next, delete)?,
        MailboxChange::Destroy { id: 301 }
    );

    let mut collection = Collection {
        binding: DEVICE,
        collection_id: "leaf",
        class: CollectionClass::Mail,
        server_ids: ["901"].into(),
        receipts: Default::default(),
    };
    let init = SyncRequest {
        collection_id: "leaf",
        sync_key: SyncKey(0),
        window_size: 10,
        commands: &[],
    };
    let mut key = device
        .sync_commands(policy, &collection, init)
        .unwrap()
        .window
        .sync_key;
    for read in [true, false] {
        let commands = [SyncCommand::Change {
            server_id: "901",
            data: ApplicationData::Mail {
                subject: None,
                read: Some(read),
            },
        }];
        let request = SyncRequest {
            sync_key: key,
            commands: &commands,
            ..init
        };
        collection.binding.tenant_id = foreign.binding.scope.tenant_id;
        assert_eq!(
            device.sync_commands(policy, &collection, request),
            Err(Error::InvalidSyncKey)
        );
        collection.binding = DEVICE;
        let plan = device.sync_commands(policy, &collection, request).unwrap();
        assert_eq!(plan.actions, [SyncAction::Apply(commands[0])]);
        let [SyncAction::Apply(SyncCommand::Change {
            server_id,
            data: ApplicationData::Mail {
                read: Some(value), ..
            },
        })] = plan.actions.as_slice()
        else {
            panic!("expected one mail read change");
        };
        let args = json!({
            "accountId": collection.binding.mailbox_id.to_string(),
            "update": { (*server_id): {"keywords": {"$seen": value}} }
        });
        let seen = seen::classify_call("Email/set", &args.to_string(), "read").unwrap();
        assert_eq!((seen.account_id, seen.message_id), (SCOPE.mailbox_id, 901));
        assert_eq!(seen.seen, seen::SeenValue::Flag(read));
        assert_eq!(plan.window.sync_key, SyncKey(key.0 + 1));
        key = plan.window.sync_key;
        assert_eq!(
            device.sync_commands(policy, &collection, request),
            Err(Error::InvalidSyncKey)
        );
    }
    live.high_water = key;
    let idle = sync(live, Some(&first.next), &rows)?;
    assert!(idle.changes.is_empty());
    publish(&mut device, policy, &mut live, &idle);
    assert_eq!(live.folder_key, SyncKey(key.0 + 1));
    Ok(())
}

// This fixture uses decimal tag and message IDs on both sides of the item bridge.
// The authenticated mailbox supplies the scope even when the IDs are identical.
fn move_patch(mailbox: i64, message: i64, inbox: i64, label: i64) -> Value {
    let xml = format!(
        r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"
            xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"
            xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types">
          <s:Body><m:MoveItem>
            <m:ToFolderId><t:FolderId Id="{label}"/></m:ToFolderId>
            <m:ItemIds><t:ItemId Id="{message}" ChangeKey="v1"/></m:ItemIds>
          </m:MoveItem></s:Body></s:Envelope>"#
    );
    let request = ews::decode_request(xml.as_bytes(), mailbox).unwrap();
    let id = message.to_string();
    let items = [ews::ItemState {
        mailbox_id: mailbox,
        id: &id,
        change_key: "v1",
        legal_hold: false,
    }];
    let folder = ews::FolderId::Folder(ews::ItemId {
        id: label.to_string(),
        change_key: None,
    });
    let mut state = ews::MailboxState {
        mailbox_id: mailbox,
        legal_hold: false,
        items: &items,
        destination: Some(ews::FolderState {
            mailbox_id: mailbox + 1,
            folder: &folder,
        }),
    };
    assert_eq!(
        request.plan(&state).unwrap().receipts(),
        &[ews::Receipt::Error(ews::ItemError::FolderNotFound)]
    );
    state.destination = Some(ews::FolderState {
        mailbox_id: mailbox,
        folder: &folder,
    });
    let plan = request.plan(&state).unwrap();
    let [ews::Receipt::Success(action)] = plan.receipts() else {
        panic!("expected one move");
    };
    assert_eq!(
        (action.mailbox_id, action.id, action.expected_change_key),
        (mailbox, id.as_str(), "v1")
    );
    let ews::Operation::MoveItem(ews::FolderId::Folder(target)) = action.operation else {
        panic!("expected a user folder destination");
    };
    json!({ (format!("mailboxIds/{inbox}")): null, (format!("mailboxIds/{}", target.id)): true })
}

fn ordinary_update(mailbox: i64, message: i64, patch: Value) -> String {
    let args = json!({"accountId": mailbox.to_string(), "update": {(message.to_string()): patch}})
        .to_string();
    let seen_only = (patch == json!({"keywords/$seen": null})).then(|| seen::SeenRequest {
        account_id: mailbox,
        message_id: message,
        seen: seen::SeenValue::Flag(false),
        client_id: "sync".to_owned(),
    });
    assert_eq!(seen::classify_call("Email/set", &args, "sync"), seen_only);
    let set::SetArgs::Valid {
        raw_account_id,
        ordinary_update: Some(update),
        create: None,
        destroy: None,
        snooze_updates,
    } = set::classify_call(&args, "sync").unwrap().args
    else {
        panic!("expected an ordinary Email/set update");
    };
    assert_eq!(raw_account_id, mailbox.to_string());
    assert!(snooze_updates.is_empty());
    update
}

#[test]
fn move_and_follow_up_fields_survive_general_email_set_dispatch() {
    let mut patch = move_patch(SCOPE.mailbox_id, 901, 101, 301);
    for (read, flagged) in [(true, false), (false, true)] {
        patch["keywords"] = json!({"$seen": read, "$flagged": flagged});
        let update = ordinary_update(SCOPE.mailbox_id, 901, patch.clone());
        assert_eq!(
            serde_json::from_str::<Value>(&update).unwrap(),
            json!({
                "901": {"mailboxIds/101": null, "mailboxIds/301": true,
                        "keywords": {"$seen": read, "$flagged": flagged}}
            })
        );
    }
}

async fn scoped_transaction<'a>(
    app: &'a mut tokio_postgres::Client,
    account: &fixture::Account,
) -> Result<tokio_postgres::Transaction<'a>, BoxError> {
    let tx = app.transaction().await?;
    tx.query_typed_one(
        "SELECT set_config('app.current_mailbox_id', $1, true), \
                set_config('app.current_user_id', $2, true)",
        &[
            (&account.mailbox.to_string(), Type::TEXT),
            (&account.user.to_string(), Type::TEXT),
        ],
    )
    .await?;
    Ok(tx)
}

async fn check_persisted_changes(
    app: &mut tokio_postgres::Client,
    owner: &tokio_postgres::Client,
    account: &fixture::Account,
) -> Result<(), BoxError> {
    let mailbox = account.mailbox;
    let message = account.inbox_only;
    let before = fixture::snapshot(owner, mailbox).await?;
    let mut state = before.email_state;
    let moved = move_patch(mailbox, message, account.inbox, account.label);
    let mark = json!({"keywords": {"$seen": true, "$flagged": true}});
    // A retried mark is a no-op. Clearing either keyword must preserve the other.
    for (patch, bump, read, flagged) in [
        (moved, 1_i64, false, false),
        (mark.clone(), 1, true, true),
        (mark.clone(), 0, true, true),
        (json!({"keywords/$seen": null}), 1, false, true),
        (mark, 1, true, true),
        (json!({"keywords/$flagged": null}), 1, true, false),
    ] {
        let update = ordinary_update(mailbox, message, patch);
        let operation = format!("{:032x}", rand::random::<u128>());
        let tx = scoped_transaction(app, account).await?;
        let row = tx
            .query_typed_one(
                sql::EMAIL_SET_UPDATE.sql,
                &[
                    (&mailbox, Type::INT8),
                    (&account.user, Type::INT8),
                    (&operation, Type::TEXT),
                    (&update, Type::TEXT),
                ],
            )
            .await?;
        let reply: Value = serde_json::from_str(row.try_get(0)?)?;
        assert_eq!(
            reply,
            json!({
                "accountId": mailbox.to_string(), "oldState": state.to_string(),
                "newState": (state + bump).to_string(),
                "updated": {(message.to_string()): null}, "notUpdated": {}
            })
        );
        tx.commit().await?;
        state += bump;

        // Poll from the original cursor in a fresh transaction after each commit.
        let tx = scoped_transaction(app, account).await?;
        let row = tx
            .query_typed_one(
                sql::EMAIL_CHANGES.sql,
                &[
                    (&mailbox, Type::INT8),
                    (&before.email_state.to_string(), Type::TEXT),
                    (&1_i32, Type::INT4),
                ],
            )
            .await?;
        let changes: Value = serde_json::from_str(row.try_get(0)?)?;
        assert_eq!(
            changes,
            json!({
                "accountId": mailbox.to_string(), "oldState": before.email_state.to_string(),
                "newState": state.to_string(), "hasMoreChanges": false,
                "created": [], "updated": [message.to_string()], "destroyed": []
            })
        );
        let [updated]: [String; 1] = serde_json::from_value(changes["updated"].clone())?;
        let ids = vec![updated.parse::<i64>()?];
        let row = tx
            .query_typed_one(
                sql::EMAIL_GET.sql,
                &[
                    (&mailbox, Type::INT8),
                    (&account.user, Type::INT8),
                    (&ids, Type::INT8_ARRAY),
                    (&vec!["keywords", "mailboxIds"], Type::TEXT_ARRAY),
                ],
            )
            .await?;
        let get: Value = serde_json::from_str(row.try_get(0)?)?;
        assert_eq!(row.try_get::<_, i32>(1)?, 1);
        assert_eq!(
            get,
            json!({
                "accountId": mailbox.to_string(), "state": state.to_string(), "notFound": null,
                "list": [{
                    "id": message.to_string(), "mailboxIds": {(account.label.to_string()): true},
                    "keywords": {"$seen": read, "$flagged": flagged, "$answered": false, "$draft": false}
                }]
            })
        );
        tx.commit().await?;

        let committed = fixture::snapshot(owner, mailbox).await?;
        assert_eq!(committed.email_state, state);
        assert_eq!(committed.is_read[&message], read);
        assert_eq!(
            committed.unread(account.inbox),
            before.unread(account.inbox) - 1
        );
        assert_eq!(
            committed.unread(account.label),
            before.unread(account.label) + i32::from(!read)
        );
    }
    Ok(())
}

#[tokio::test]
async fn move_and_keyword_changes_collapse_to_one_persisted_email_update() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("exchange_mailbox_sync") else {
        return Ok(());
    };
    // Require the constrained command role before creating any committed fixtures.
    db.app_dsn();
    let mut app = db.connect_command().await?;
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "exchange-sync").await?;
    let result = std::panic::AssertUnwindSafe(check_persisted_changes(&mut app, &owner, &account))
        .catch_unwind()
        .await;
    fixture::remove(&owner, &account).await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}
