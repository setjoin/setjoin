use setjoin_authz::{
    policy_runtime::{PolicyRuntime, PolicyRuntimeConfig},
    token::KeySource,
};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_pg::{ColumnSpec, RlsCheck, SqlAuditPosture, SqlContract, SqlScope, Type};
use std::sync::Arc;
use tokio::sync::watch;

struct EmptyKeys;

impl KeySource for EmptyKeys {
    async fn key(&self, _kid: &str) -> Option<setjoin_authz::es256::VerifyingKey> {
        None
    }
}

static PRE_AUTH_CHECK: SqlContract = SqlContract {
    id: "auth_composition.pre_auth_check",
    domain: "auth",
    sql: "SELECT u.id, (r.rolbypassrls OR r.rolsuper), current_user::text \
            FROM users u JOIN pg_roles r ON r.rolname = current_user WHERE u.id = $1",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::named("id", Type::INT8),
        ColumnSpec::unnamed(Type::BOOL),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::AuthPreScope,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

#[tokio::test]
async fn auth_policy_runtime_without_listener_resolves_current_membership() {
    let Some(db) = Db::for_case("auth_policy_runtime_without_listener") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let app = db.app_dsn();
    let worker = db.worker.as_deref().expect("DB_WORKER_DSN");
    let (_stop_tx, stop_rx) = watch::channel(false);
    let runtime = PolicyRuntime::build(
        PolicyRuntimeConfig::new(app, worker, "https://auth.546a.test"),
        Arc::new(EmptyKeys),
        None,
        stop_rx,
    )
    .await
    .unwrap();
    assert!(runtime.listen_hub().is_none());

    let account = fixture::account(&owner, "auth675-no-listener")
        .await
        .unwrap();
    let group_id = 954602_i64;
    let resolver = runtime.tx_factory().group_resolver();
    let is_member = || async {
        resolver
            .resolve(account.user)
            .await
            .unwrap()
            .ca_group_ids()
            .contains(&group_id)
    };
    assert!(!is_member().await);
    owner
        .execute(
            "INSERT INTO user_group_members (group_id, user_id) VALUES ($1, $2)",
            &[&group_id, &account.user],
        )
        .await
        .unwrap();
    assert!(
        is_member().await,
        "auth must observe an addition without LISTEN"
    );
    owner
        .execute(
            "DELETE FROM user_group_members WHERE group_id=$1 AND user_id=$2",
            &[&group_id, &account.user],
        )
        .await
        .unwrap();
    assert!(
        !is_member().await,
        "auth must observe a removal without LISTEN"
    );
    fixture::remove(&owner, &account).await.unwrap();
}

#[tokio::test]
async fn auth_policy_runtime_boots_and_runs_private_pre_auth_read() {
    let Some(db) = Db::for_case("auth_policy_runtime_546a") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let app_dsn = db.app_dsn();
    let worker_dsn = db.worker.as_deref().expect("DB_WORKER_DSN");

    let (stop_tx, stop_rx) = watch::channel(false);
    let runtime = PolicyRuntime::build(
        PolicyRuntimeConfig::new(app_dsn, worker_dsn, "https://auth.546a.test")
            .with_direct_dsn(&db.direct)
            .with_pool_sizes(4, 2),
        Arc::new(EmptyKeys),
        None,
        stop_rx,
    )
    .await
    .expect("auth PolicyRuntime::build");

    runtime
        .listen_hub()
        .expect("ListenHub active")
        .wait_connected()
        .await
        .expect("ListenHub connected");

    let user = fixture::account(&owner, "auth546a-user").await.unwrap();
    let rows = runtime
        .policy_gate()
        .run_pre_auth_read_contract(&PRE_AUTH_CHECK, &[&user.user])
        .await
        .expect("private pre-auth read on AdminWorkerPool");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<_, i64>(0), user.user);
    assert!(rows[0].get::<_, bool>(1));
    assert_eq!(rows[0].get::<_, String>(2), "setjoin_worker");

    let _ = stop_tx.send(true);
    runtime.shutdown().await;
    let _ = fixture::remove(&owner, &user).await;
}
