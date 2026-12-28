//! H10 (#1169) on the Drive side of cutover. Only principal issuance needs
//! PostgreSQL. The listing, change journal and live grant observations are fixtures.

use setjoin_authz::{
    es256::VerifyingKey,
    policy_runtime::{PolicyRuntime, PolicyRuntimeConfig},
    principals::UserPrincipal,
    token::KeySource,
};
use setjoin_contracts::ids::{ActorId, Digest, NodeId, OperationId, SpaceId, VersionId};
use setjoin_drive::{
    controlled_file_api::{
        Authority, Binding, Change, ChangeKind, Continuation, DeltaPage, DeltaQuery, Error,
        FileApi, FileVersion, Grant, Listing, Notification, Operation, Rate, Scopes, Space,
        Subscription, MAX_PAGE_SIZE,
    },
    sync_fault_diagnosis::RootBinding,
    sync_resume::{
        Attempt, Outcome, Pending, Readback, Recovery, ResumeError, ResumeQueue, Status, Write,
    },
    sync_revocation::{
        Action, CopyPlan, Grant as SyncGrant, LocalCopy, Receipt, Refusal, Request, Source,
        SyncGuard,
    },
    sync_root_relocation::Access,
    transfer_bandwidth_policy::TransferId,
};
use std::{cell::Cell, net::Ipv4Addr, sync::Arc};
use tokio::sync::{watch, OnceCell};

struct NoKeys;

impl KeySource for NoKeys {
    async fn key(&self, _: &str) -> Option<VerifyingKey> {
        None
    }
}

async fn owner() -> &'static UserPrincipal {
    static OWNER: OnceCell<UserPrincipal> = OnceCell::const_new();
    OWNER.get_or_init(issue_owner).await
}

async fn issue_owner() -> UserPrincipal {
    let config = PolicyRuntimeConfig::new(
        std::env::var("DB_APP_DSN").expect("test app connection"),
        std::env::var("DB_WORKER_DSN").expect("test worker connection"),
        "h10.test",
    )
    .with_pool_sizes(1, 1);
    let (_stop, rx) = watch::channel(false);
    let runtime = PolicyRuntime::build(config, Arc::new(NoKeys), None, rx)
        .await
        .expect("start test authorization runtime");
    let dsn = std::env::var("TEST_DB_DSN").expect("disposable test database");
    let (client, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .unwrap();
    let driver = tokio::spawn(connection);
    let row = client
        .query_one(
            "WITH tenant AS (
                 INSERT INTO domains(name, is_local)
                 VALUES ('h10-' || gen_random_uuid()::text || '.test', true)
                 RETURNING id, name
             )
             INSERT INTO users(username, domain_id, email, display_name)
             SELECT 'owner@' || name, id, 'owner@' || name, 'Drive owner' FROM tenant
             RETURNING id, domain_id, email",
            &[],
        )
        .await
        .unwrap();
    let actor: i64 = row.get(0);
    let tenant: i64 = row.get(1);
    let issued = runtime
        .tx_factory()
        .mint_capability_user(
            ActorId::new(actor).unwrap(),
            row.get(2),
            &Ipv4Addr::LOCALHOST.to_string(),
        )
        .await;

    // Release the committed fixture even if principal issuance failed.
    let removed = client
        .execute(
            "WITH removed AS (
                 DELETE FROM users WHERE id = $1 AND domain_id = $2 RETURNING domain_id
             )
             DELETE FROM domains WHERE id = $2 AND id IN (SELECT domain_id FROM removed)",
            &[&actor, &tenant],
        )
        .await;
    drop(client);
    runtime.shutdown().await;
    driver.await.unwrap().unwrap();
    assert_eq!(removed.unwrap(), 1);
    let user = issued.unwrap();
    assert_eq!(user.domain_id(), Some(tenant));
    user
}

struct Reader<'a> {
    binding: Binding,
    revision: u64,
    revoked: &'a Cell<bool>,
}

impl Authority for Reader<'_> {
    fn check_and_charge(&mut self, binding: Binding, operation: Operation) -> Option<Grant> {
        assert_eq!(binding, self.binding);
        match operation {
            Operation::List { revision } => assert_eq!(revision, self.revision),
            Operation::Changes => {}
            _ => panic!("unexpected operation on the change feed"),
        }
        Some(Grant {
            binding: self.binding,
            operation,
            scopes: Scopes {
                list: true,
                ..Scopes::default()
            },
            now_secs: 10,
            expires_at_secs: 100,
            revoked: self.revoked.get(),
            rate: Rate::Charged,
        })
    }
}

fn subscribe(
    api: &mut FileApi<Reader<'_>>,
    binding: Binding,
    revision: u64,
    head: i64,
    file: FileVersion,
) -> Subscription {
    let listing = Listing {
        binding,
        revision,
        head,
        files: &[file],
    };
    let page = api.list(listing, None, 1).unwrap();
    assert_eq!(page.files, [file]);
    let Continuation::Complete(feed) = page.continuation else {
        panic!("single-file snapshot must yield a checkpoint");
    };
    assert_eq!(feed.watermark(), head);
    feed
}

#[tokio::test]
async fn post_cutover_delta_retries_from_commit_and_reissue_requires_a_new_listing() {
    let user = owner().await;
    let space = Space {
        tenant_id: user.domain_id().unwrap(),
        space_id: SpaceId::new(11).unwrap(),
    };
    let binding = Binding {
        space,
        actor: user.user(),
        generation: user.generation(),
        credential_id: 21,
    };
    let revoked = Cell::new(false);
    let connect = |binding: Binding, revision| {
        let reader = Reader {
            binding,
            revision,
            revoked: &revoked,
        };
        FileApi::new(user, space, binding.credential_id, reader).unwrap()
    };
    let original = FileVersion {
        space,
        node: NodeId::new(31).unwrap(),
        version: VersionId::new(41).unwrap(),
    };
    let added = FileVersion {
        space,
        node: NodeId::new(32).unwrap(),
        version: VersionId::new(42).unwrap(),
    };
    let mut api = connect(binding, 1);
    let mut feed = subscribe(&mut api, binding, 1, 100, original);
    let through = 100 + MAX_PAGE_SIZE as i64;
    let wakeup = Notification {
        token: feed.token(),
        sequence: through + 1,
    };
    let changes = [
        Change {
            space,
            sequence: 101,
            kind: ChangeKind::Upsert(added.node),
        },
        Change {
            space,
            sequence: 103,
            kind: ChangeKind::Removed(original.node),
        },
    ];
    // Visibility filtering hides the tail. Commit through the scanned
    // sequence even though the wakeup points into the following page.
    let read = |query: DeltaQuery| {
        assert_eq!(
            query,
            DeltaQuery {
                binding,
                after: 100,
                limit: MAX_PAGE_SIZE
            }
        );
        Ok(DeltaPage {
            query,
            scanned_through: through,
            has_more: true,
            changes: changes.to_vec(),
        })
    };
    assert_eq!(
        api.reconcile(&mut feed, Some(wakeup), read, |_| Err(Error::Unavailable)),
        Err(Error::Unavailable)
    );
    assert_eq!(feed.watermark(), 100);
    let mut committed = Vec::new();
    assert_eq!(
        api.reconcile(&mut feed, None, read, |page| {
            committed.extend_from_slice(&page.changes);
            Ok(())
        }),
        Ok(true)
    );
    assert_eq!(committed, changes);
    assert_eq!(feed.watermark(), through);

    // Withdrawal between pages retires this reader even after access returns.
    let blocked = |api: &mut FileApi<Reader<'_>>, feed: &mut Subscription| {
        api.reconcile(
            feed,
            None,
            |_| panic!("read after denial"),
            |_| panic!("applied after denial"),
        )
    };
    revoked.set(true);
    assert_eq!(blocked(&mut api, &mut feed), Err(Error::Revoked));
    revoked.set(false);
    assert_eq!(blocked(&mut api, &mut feed), Err(Error::Revoked));
    let reissued = Binding {
        credential_id: 22,
        ..binding
    };
    let mut fresh = connect(reissued, 2);
    assert_eq!(blocked(&mut fresh, &mut feed), Err(Error::Denied));
    assert_eq!(feed.watermark(), through);

    let mut current = subscribe(&mut fresh, reissued, 2, through + 1, added);
    assert_eq!(
        fresh.reconcile(
            &mut current,
            Some(wakeup),
            |_| unreachable!(),
            |_| unreachable!()
        ),
        Err(Error::Denied)
    );
    let update = Change {
        space,
        sequence: through + 2,
        kind: ChangeKind::Upsert(added.node),
    };
    assert_eq!(
        fresh.reconcile(
            &mut current,
            None,
            |query| {
                assert_eq!(query.binding, reissued);
                assert_eq!(query.after, through + 1);
                Ok(DeltaPage {
                    query,
                    scanned_through: update.sequence,
                    has_more: false,
                    changes: vec![update],
                })
            },
            |page| {
                committed.extend_from_slice(&page.changes);
                Ok(())
            }
        ),
        Ok(false)
    );
    assert_eq!(committed, [changes[0], changes[1], update]);
    assert_eq!(current.watermark(), update.sequence);
}

#[tokio::test]
async fn revoked_write_requires_fresh_access_and_readback_before_settlement() {
    let user = owner().await;
    let root = RootBinding {
        tenant_id: 1,
        domain_id: user.domain_id().unwrap(),
        owner: user.user(),
        space: SpaceId::new(11).unwrap(),
        device_id: 12,
        root_id: 13,
    };
    let source = Source {
        origin_id: 14,
        root,
        generation: user.generation(),
        acl_epoch: 7,
    };
    let grant =
        |source, file| SyncGrant::for_user(user, root.tenant_id, source, file, Access::ReadWrite);
    let mut guard = SyncGuard::default();
    let session = guard.start_reconnect(source).unwrap();
    guard.admit(&session, grant(source, None)).unwrap();
    let write = Write {
        root,
        node: NodeId::new(31).unwrap(),
        id: OperationId([51; 16]),
        payload: Digest([52; 32]),
        base: Some(VersionId::new(41).unwrap()),
    };
    let request = Request {
        source,
        transfer: TransferId {
            account: root.owner,
            space: root.space,
            file: write.node,
            operation: write.id,
        },
        action: Action::WriteBack,
    };
    let mut queue = ResumeQueue::new(root, 100).unwrap();
    let handle = queue.enqueue(write).unwrap();
    let pending = guard
        .begin(&session, request, grant(source, Some(write.node)))
        .unwrap();
    let sent = queue.begin(handle, 0).unwrap();
    assert_eq!(
        queue.record(sent, Outcome::LostReceipt, 1),
        Ok(Status::PendingVerification(Pending::LostReceipt))
    );

    assert_eq!(guard.recheck(&pending, None), Err(Refusal::Denied));
    assert_eq!(
        session.plan_copy(source, LocalCopy::ManagedCache),
        Ok(CopyPlan::Quarantine)
    );
    assert_eq!(
        queue.reconcile(sent, Readback::AuthRequired, 2),
        Ok(Status::AuthRequired {
            verification: Some(Pending::LostReceipt)
        })
    );
    let renewed = Source {
        acl_epoch: 8,
        ..source
    };
    let stale = guard.start_reconnect(source).unwrap();
    assert_eq!(
        guard.admit(&stale, grant(renewed, None)),
        Err(Refusal::Denied)
    );
    let current = guard.start_reconnect(renewed).unwrap();
    guard.admit(&current, grant(renewed, None)).unwrap();
    let late = Receipt {
        origin: &session,
        confirmed: request,
    };
    assert_eq!(
        guard.accept(pending, late, grant(renewed, Some(write.node))),
        Err(Refusal::StaleSession)
    );

    let restored = queue.recover(sent, Recovery::AccessRestored, 3).unwrap();
    assert!(restored == sent);
    assert_eq!(
        queue.begin(restored, 4).err(),
        Some(ResumeError::InvalidTransition)
    );
    let lookup = Request {
        source: renewed,
        action: Action::Read,
        ..request
    };
    let rights = || grant(renewed, Some(write.node));
    let check = guard.begin(&current, lookup, rights()).unwrap();
    guard
        .accept(
            check,
            Receipt {
                origin: &current,
                confirmed: lookup,
            },
            rights(),
        )
        .unwrap();
    // The server must confirm the original payload as well as the operation ID.
    let observed = Attempt { write, sequence: 1 };
    let different = Attempt {
        write: Write {
            payload: Digest([53; 32]),
            ..write
        },
        ..observed
    };
    assert_eq!(
        queue.reconcile(restored, Readback::Present(different), 5),
        Err(ResumeError::EvidenceMismatch)
    );
    assert_eq!(
        queue.resume_entries().next().unwrap().status,
        Status::PendingVerification(Pending::LostReceipt)
    );
    assert_eq!(
        queue.reconcile(restored, Readback::Present(observed), 6),
        Ok(Status::Synced)
    );
    assert_eq!(queue.resume_entries().count(), 0);
    assert_eq!(queue.entries()[0].attempt.sequence, 1);
}
