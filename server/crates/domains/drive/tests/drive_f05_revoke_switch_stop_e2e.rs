//! F05 (#1041). Only principal issuance needs PostgreSQL. The mirror and
//! permission observations are fixtures for the public in-memory sync guard.

use setjoin_authz::{
    policy_runtime::{PolicyRuntime, PolicyRuntimeConfig},
    principals::UserPrincipal,
    token::{KeySource, VerifyingKey},
};
use setjoin_contracts::ids::{ActorId, NodeId, OperationId, SpaceId};
use setjoin_drive::{
    sync_fault_diagnosis::RootBinding,
    sync_revocation::{
        Action::{self, OpenManagedCache, Read, WriteBack},
        CopyPlan, Grant, LocalCopy, Receipt, Refusal, Request, Session, Source, SyncGuard,
    },
    sync_root_relocation::Access::{self, ReadOnly, ReadWrite},
    transfer_bandwidth_policy::TransferId,
};
use std::sync::Arc;
use tokio::sync::{watch, OnceCell};

struct NoKeys;

impl KeySource for NoKeys {
    async fn key(&self, _: &str) -> Option<VerifyingKey> {
        None
    }
}

async fn accounts() -> &'static [UserPrincipal; 2] {
    static USERS: OnceCell<[UserPrincipal; 2]> = OnceCell::const_new();
    USERS.get_or_init(issue_accounts).await
}

async fn issue_accounts() -> [UserPrincipal; 2] {
    let config = PolicyRuntimeConfig::new(
        std::env::var("DB_APP_DSN").expect("test app connection"),
        std::env::var("DB_WORKER_DSN").expect("test worker connection"),
        "drive-f05.test",
    )
    .with_pool_sizes(1, 1);
    let (_stop, rx) = watch::channel(false);
    let runtime = PolicyRuntime::build(config, Arc::new(NoKeys), None, rx)
        .await
        .expect("start authorization runtime");
    let dsn = std::env::var("TEST_DB_DSN").expect("disposable test database");
    let (client, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("connect fixture owner");
    let driver = tokio::spawn(connection);
    let rows = client
        .query(
            "WITH fixture AS (
                 INSERT INTO domains(name, is_local)
                 VALUES ('drive-f05-' || gen_random_uuid()::text || '.test', true)
                 RETURNING id, name
             )
             INSERT INTO users(username, domain_id, email, display_name)
             SELECT label || '@' || name, id, label || '@' || name, label
             FROM fixture CROSS JOIN (VALUES ('first'), ('second')) AS accounts(label)
             RETURNING id, domain_id, email",
            &[],
        )
        .await
        .expect("create both sync accounts");
    let domain: i64 = rows[0].get(1);
    let first: i64 = rows[0].get(0);
    let second: i64 = rows[1].get(0);
    let factory = runtime.tx_factory();
    let a = factory
        .mint_capability_user(ActorId::new(first).unwrap(), rows[0].get(2), "")
        .await;
    let b = factory
        .mint_capability_user(ActorId::new(second).unwrap(), rows[1].get(2), "")
        .await;

    // Remove the committed fixture before checking either issuance result.
    let removed = client
        .execute(
            "WITH removed AS (
                 DELETE FROM users WHERE domain_id = $1 AND id IN ($2, $3) RETURNING id
             )
             DELETE FROM domains WHERE id = $1 AND (SELECT count(*) FROM removed) = 2",
            &[&domain, &first, &second],
        )
        .await;
    drop(client);
    runtime.shutdown().await;
    driver.await.unwrap().unwrap();
    assert_eq!(removed.unwrap(), 1);
    let users = [a.unwrap(), b.unwrap()];
    assert_ne!(users[0].user(), users[1].user());
    for user in &users {
        assert_eq!(user.domain_id(), Some(domain));
    }
    users
}

const DEPLOYMENT: i64 = 17;

fn file() -> NodeId {
    NodeId::new(5).unwrap()
}

// Both accounts use the same mirror slot, space, file and operation IDs.
fn source(user: &UserPrincipal) -> Source {
    Source {
        origin_id: 1,
        root: RootBinding {
            tenant_id: DEPLOYMENT,
            domain_id: user.domain_id().unwrap(),
            owner: user.user(),
            space: SpaceId::new(2).unwrap(),
            device_id: 3,
            root_id: 4,
        },
        generation: user.generation(),
        acl_epoch: 0,
    }
}

fn request(user: &UserPrincipal, action: Action) -> Request {
    let source = source(user);
    let operation = match action {
        Read => 1,
        WriteBack => 2,
        OpenManagedCache => 3,
    };
    Request {
        source,
        transfer: TransferId {
            account: source.root.owner,
            space: source.root.space,
            file: file(),
            operation: OperationId([operation; 16]),
        },
        action,
    }
}

fn rights(user: &UserPrincipal, access: Access) -> Option<Grant> {
    Grant::for_user(user, DEPLOYMENT, source(user), Some(file()), access)
}

fn connect(guard: &mut SyncGuard, user: &UserPrincipal) -> Result<Session, Refusal> {
    let root = source(user);
    let session = guard.start_reconnect(root)?;
    guard.admit(
        &session,
        Grant::for_user(user, DEPLOYMENT, root, None, ReadWrite),
    )?;
    Ok(session)
}

fn receipt(origin: &Session, confirmed: Request) -> Receipt<'_> {
    Receipt { origin, confirmed }
}

#[tokio::test]
async fn stop_immediately_retires_transfers_and_only_the_old_inventory() -> Result<(), Refusal> {
    let [a, b] = accounts().await;
    let mut guard = SyncGuard::default();
    let session = connect(&mut guard, a)?;
    let read = request(a, Read);
    let write = request(a, WriteBack);
    let download = guard.begin(&session, read, rights(a, ReadOnly))?;
    let upload = guard.begin(&session, write, rights(a, ReadWrite))?;
    guard.recheck(&download, rights(a, ReadOnly))?;
    assert_eq!(
        session.plan_copy(source(a), LocalCopy::ManagedCache),
        Err(Refusal::Denied)
    );

    guard.stop();
    assert_eq!(
        guard.recheck(&download, rights(a, ReadOnly)),
        Err(Refusal::StaleSession)
    );
    assert_eq!(
        guard.accept(upload, receipt(&session, write), rights(a, ReadWrite)),
        Err(Refusal::StaleSession)
    );
    for action in [Read, WriteBack, OpenManagedCache] {
        assert_eq!(
            guard
                .begin(&session, request(a, action), rights(a, ReadWrite))
                .err(),
            Some(Refusal::StaleSession),
            "{action:?}"
        );
    }
    assert_eq!(
        session.plan_copy(source(a), LocalCopy::ManagedCache),
        Ok(CopyPlan::Quarantine)
    );
    assert_eq!(
        session.plan_copy(source(a), LocalCopy::PlaintextExport),
        Ok(CopyPlan::ReportNotRecallable)
    );
    assert_eq!(
        session.plan_copy(source(b), LocalCopy::ManagedCache),
        Err(Refusal::Denied)
    );
    Ok(())
}

#[tokio::test]
async fn revocation_while_awaiting_admission_discards_the_delayed_grant() -> Result<(), Refusal> {
    let [a, _] = accounts().await;
    let mut guard = SyncGuard::default();
    let saved = source(a);
    let waiting = guard.start_reconnect(saved)?;
    let delayed = Grant::for_user(a, DEPLOYMENT, saved, None, ReadWrite).unwrap();
    guard.stop();
    assert_eq!(
        waiting.plan_copy(saved, LocalCopy::ManagedCache),
        Ok(CopyPlan::Quarantine)
    );

    let retry = guard.start_reconnect(saved)?;
    assert_eq!(
        guard.admit(&waiting, Some(delayed)),
        Err(Refusal::StaleSession)
    );
    let renewed = Source {
        acl_epoch: 1,
        ..saved
    };
    let grant = Grant::for_user(a, DEPLOYMENT, renewed, None, ReadOnly).unwrap();
    assert_eq!(guard.admit(&retry, Some(grant)), Err(Refusal::Denied));
    assert_eq!(
        retry.plan_copy(saved, LocalCopy::ManagedCache),
        Ok(CopyPlan::Quarantine)
    );
    Ok(())
}

#[tokio::test]
async fn losing_live_access_stops_siblings_before_the_next_effect() -> Result<(), Refusal> {
    let [a, _] = accounts().await;
    let mut guard = SyncGuard::default();
    let write = request(a, WriteBack);
    let cache = request(a, OpenManagedCache);
    for at_completion in [false, true] {
        let session = connect(&mut guard, a)?;
        let upload = guard.begin(&session, write, rights(a, ReadWrite))?;
        let local = guard.begin(&session, cache, rights(a, ReadOnly))?;
        guard.recheck(&upload, rights(a, ReadWrite))?;
        let result = if at_completion {
            guard.accept(upload, receipt(&session, write), rights(a, ReadOnly))
        } else {
            guard.recheck(&upload, None)
        };
        assert_eq!(result, Err(Refusal::Denied));
        assert_eq!(
            guard.accept(local, receipt(&session, cache), rights(a, ReadOnly)),
            Err(Refusal::StaleSession)
        );
        assert_eq!(
            session.plan_copy(source(a), LocalCopy::ManagedCache),
            Ok(CopyPlan::Quarantine)
        );
    }
    Ok(())
}

#[tokio::test]
async fn switching_stops_old_work_before_admission_and_fences_reused_ids() -> Result<(), Refusal> {
    let [a, b] = accounts().await;
    let mut guard = SyncGuard::default();
    let first = connect(&mut guard, a)?;
    let write = request(a, WriteBack);
    let upload = guard.begin(&first, write, rights(a, ReadWrite))?;
    let cache = request(a, OpenManagedCache);
    let local = guard.begin(&first, cache, rights(a, ReadOnly))?;
    let late = receipt(&first, write);

    // No authorization response for the new account has arrived yet.
    let second = guard.start_reconnect(source(b))?;
    assert_eq!(
        guard.recheck(&upload, rights(a, ReadWrite)),
        Err(Refusal::StaleSession)
    );
    assert_eq!(
        guard.begin(&first, cache, rights(a, ReadOnly)).err(),
        Some(Refusal::StaleSession)
    );
    assert!(Grant::for_user(a, DEPLOYMENT, source(b), None, ReadWrite).is_none());
    guard.admit(
        &second,
        Grant::for_user(b, DEPLOYMENT, source(b), None, ReadOnly),
    )?;
    let own = request(b, OpenManagedCache);
    let current = guard.begin(&second, own, rights(b, ReadOnly))?;
    assert_eq!(
        guard.accept(local, receipt(&first, cache), rights(a, ReadOnly)),
        Err(Refusal::StaleSession)
    );
    guard.accept(current, receipt(&second, own), rights(b, ReadOnly))?;

    // After switching back the request matches exactly. Only the session differs.
    let back = connect(&mut guard, a)?;
    assert_eq!(
        guard.recheck(&upload, rights(a, ReadWrite)),
        Err(Refusal::StaleSession)
    );
    let retry = guard.begin(&back, write, rights(a, ReadWrite))?;
    assert_eq!(
        guard.accept(retry, late, rights(a, ReadWrite)),
        Err(Refusal::StaleSession)
    );
    let fresh = guard.begin(&back, write, rights(a, ReadWrite))?;
    guard.accept(fresh, receipt(&back, write), rights(a, ReadWrite))
}
