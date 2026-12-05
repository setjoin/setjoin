//! Wave 1.8 (`#546a`) composition-root builder for `setjoin-gateway`.
//!
//! Self-contained module wiring:
//! - `AppPool` (`DB_DSN` / `setjoin_app`, `NOBYPASSRLS`)
//! - `WorkerPool` (`DB_WORKER_DSN` / `setjoin_worker`, `BYPASSRLS`) ->
//!   encapsulated `AdminWorkerPool`
//! - shared `GroupResolver` subscribed to `group_membership_changed` via
//!   `#543a`'s single-backend `ListenHub`
//! - capability-gated `TxFactory`
//! - unified `PolicyGate<K>` alongside legacy `ScopedExecutor` during the
//!   expand–contract cutover.

use setjoin_authz::{
    groups::GroupResolver,
    policy_gate::{DenylistView, PolicyGate},
    principals::TxFactory,
    token::KeySource,
};
use setjoin_pg::{workers::WorkerDatabase, AppPool, ListenHub, ScopedExecutor, WorkerPool};
use setjoin_threat::AuthDenylist;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tokio::{sync::watch, task::JoinHandle};

struct PolicyDenylist {
    rows: Arc<AuthDenylist>,
    loaded: Arc<AtomicBool>,
}

impl DenylistView for PolicyDenylist {
    fn loaded(&self) -> bool {
        self.loaded.load(Ordering::Acquire)
    }

    fn is_revoked(&self, user_id: i64, jti: &str, family: &str, issued_at: i64) -> bool {
        let iat = i128::from(issued_at) * 1_000_000_000;
        self.rows.contains(user_id, iat, jti, family)
    }
}

/// Configuration inputs for [`PolicyRuntime::build`].
#[derive(Clone, Debug)]
pub struct PolicyRuntimeConfig {
    pub app_dsn: String,
    pub app_pool_size: usize,
    pub worker_dsn: String,
    pub worker_pool_size: usize,
    pub direct_dsn: Option<String>,
    pub encryption_key: Option<String>,
    pub audit_hmac_key: Option<String>,
    pub effect_concurrency: Option<usize>,
    pub issuer: String,
}

impl PolicyRuntimeConfig {
    pub fn new(
        app_dsn: impl Into<String>,
        worker_dsn: impl Into<String>,
        issuer: impl Into<String>,
    ) -> Self {
        Self {
            app_dsn: app_dsn.into(),
            app_pool_size: 8,
            worker_dsn: worker_dsn.into(),
            worker_pool_size: 4,
            direct_dsn: None,
            encryption_key: None,
            audit_hmac_key: None,
            effect_concurrency: None,
            issuer: issuer.into(),
        }
    }

    pub fn with_direct_dsn(mut self, direct_dsn: impl Into<String>) -> Self {
        let dsn = direct_dsn.into();
        self.direct_dsn = (!dsn.trim().is_empty()).then_some(dsn);
        self
    }

    pub fn with_audit_keys(
        mut self,
        encryption_key: impl Into<String>,
        audit_hmac_key: impl Into<String>,
    ) -> Self {
        self.encryption_key = Some(encryption_key.into());
        self.audit_hmac_key = Some(audit_hmac_key.into());
        self
    }

    pub fn with_pool_sizes(mut self, app_size: usize, worker_size: usize) -> Self {
        self.app_pool_size = app_size.max(1);
        self.worker_pool_size = worker_size.max(1);
        self
    }

    pub fn with_effect_concurrency(mut self, max_concurrent: usize) -> Self {
        self.effect_concurrency = Some(max_concurrent.max(1));
        self
    }
}

/// Composed Wave 1.8 policy and capability-transaction runtime for
/// `setjoin-gateway` (keeping `ScopedExecutor` alongside during the expand
/// phase).
pub struct PolicyRuntime<K: KeySource + 'static> {
    app_pool: AppPool,
    worker_pool: WorkerPool,
    groups: Arc<GroupResolver>,
    tx_factory: TxFactory,
    policy_gate: Arc<PolicyGate<K>>,
    legacy_executor: ScopedExecutor,
    listen_hub: Option<ListenHub>,
    group_listener: Option<JoinHandle<()>>,
    denylist_task: Option<JoinHandle<()>>,
}

impl<K: KeySource + 'static> PolicyRuntime<K> {
    /// Build and wire `AppPool`, `WorkerPool` (`AdminWorkerPool`), shared
    /// `GroupResolver` (subscribed via `ListenHub` when available), `TxFactory`,
    /// `PolicyGate<K>`, and expand-phase `ScopedExecutor`.
    pub async fn build(
        config: PolicyRuntimeConfig,
        keys: Arc<K>,
        existing_hub: Option<ListenHub>,
        stop: watch::Receiver<bool>,
    ) -> Result<Self, String> {
        let mut app_pool = AppPool::from_dsn(&config.app_dsn, config.app_pool_size.max(1))
            .map_err(|e| format!("open gateway AppPool: {e}"))?;
        let mut worker_pool =
            WorkerPool::from_dsn(&config.worker_dsn, config.worker_pool_size.max(1))
                .map_err(|e| format!("open gateway WorkerPool: {e}"))?;
        let mut legacy_executor =
            ScopedExecutor::from_dsn(&config.app_dsn, config.app_pool_size.max(1))
                .map_err(|e| format!("open gateway ScopedExecutor: {e}"))?;

        if let (Some(enc), Some(hmac)) = (&config.encryption_key, &config.audit_hmac_key) {
            app_pool = app_pool.with_audit_keys(enc.clone(), hmac.clone());
            worker_pool = worker_pool.with_audit_keys(enc.clone(), hmac.clone());
            legacy_executor = legacy_executor.with_audit_keys(enc.clone(), hmac.clone());
        }
        if let Some(limit) = config.effect_concurrency {
            app_pool = app_pool.with_effect_concurrency(limit);
        }

        let admin_pool = worker_pool.admin_pool();
        let groups = Arc::new(GroupResolver::new(app_pool.clone()));

        let listen_hub = match existing_hub {
            Some(hub) => Some(hub),
            None => match config.direct_dsn.as_deref() {
                Some(dsn) => Some(
                    ListenHub::spawn_with_watch(dsn, stop.clone())
                        .map_err(|e| format!("spawn gateway ListenHub: {e}"))?,
                ),
                None => None,
            },
        };

        let group_listener = if let Some(hub) = &listen_hub {
            Some(
                groups
                    .clone()
                    .subscribe_listen_hub(hub, stop.clone())
                    .await
                    .map_err(|e| format!("subscribe GroupResolver to ListenHub: {e}"))?,
            )
        } else {
            None
        };

        let denylist_db = WorkerDatabase::from_dsns(&config.app_dsn, Some(&config.worker_dsn))
            .map_err(|e| format!("open gateway SessionDenylist db: {e}"))?;
        let denylist_rows = Arc::new(AuthDenylist::default());
        let denylist_loaded = Arc::new(AtomicBool::new(
            denylist_rows.refresh(&denylist_db).await.is_ok(),
        ));
        let denylist = Arc::new(PolicyDenylist {
            rows: denylist_rows.clone(),
            loaded: denylist_loaded.clone(),
        });
        let mut denylist_stop = stop.clone();
        let denylist_task = tokio::spawn(async move {
            let period = std::time::Duration::from_secs(30);
            let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = denylist_stop.changed() => {
                        if *denylist_stop.borrow() {
                            break;
                        }
                    }
                    _ = ticks.tick() => {
                        if denylist_rows.refresh(&denylist_db).await.is_ok() {
                            denylist_loaded.store(true, Ordering::Release);
                        }
                    }
                }
            }
        });

        let tx_factory = TxFactory::with_admin_pool(app_pool.clone(), admin_pool, groups.clone());
        let policy_gate = Arc::new(
            PolicyGate::new(legacy_executor.clone(), keys, config.issuer)
                .with_tx_factory(tx_factory.clone())
                .with_denylist(denylist),
        );

        Ok(Self {
            app_pool,
            worker_pool,
            groups,
            tx_factory,
            policy_gate,
            legacy_executor,
            listen_hub,
            group_listener,
            denylist_task: Some(denylist_task),
        })
    }

    pub fn app_pool(&self) -> &AppPool {
        &self.app_pool
    }

    pub fn worker_pool(&self) -> &WorkerPool {
        &self.worker_pool
    }

    pub fn group_resolver(&self) -> &Arc<GroupResolver> {
        &self.groups
    }

    pub fn tx_factory(&self) -> &TxFactory {
        &self.tx_factory
    }

    pub fn policy_gate(&self) -> &Arc<PolicyGate<K>> {
        &self.policy_gate
    }

    pub fn legacy_executor(&self) -> &ScopedExecutor {
        &self.legacy_executor
    }

    pub fn listen_hub(&self) -> Option<&ListenHub> {
        self.listen_hub.as_ref()
    }

    /// Tear down background listener and denylist refresh tasks cleanly.
    pub async fn shutdown(mut self) {
        if let Some(handle) = self.group_listener.take() {
            handle.abort();
            let _ = handle.await;
        }
        if let Some(handle) = self.denylist_task.take() {
            handle.abort();
            let _ = handle.await;
        }
    }
}

/// Derive a capability-gated [`TxFactory`] sharing the underlying `SetjoinPool`
/// of an expand-phase `ScopedExecutor` pair (zero extra connections).
///
/// When `worker` is supplied, its pool backs `AdminWorkerPool` for RBAC-proved
/// cross-tenant `AdminReadTx` / `AdminWriteTx` transactions; when omitted,
/// `app`'s pool is used as the admin pool only if the caller constructed a
/// single-DSN test executor.
pub fn tx_factory_from_executors(
    app: &ScopedExecutor,
    worker: Option<&ScopedExecutor>,
) -> Option<TxFactory> {
    let app_pool = app.try_app_pool()?;
    let groups = Arc::new(GroupResolver::new(app_pool.clone()));
    match worker.and_then(ScopedExecutor::try_worker_pool) {
        Some(worker_pool) => Some(TxFactory::with_admin_pool(
            app_pool,
            worker_pool.admin_pool(),
            groups,
        )),
        None => {
            if let Some(wp) = app.try_worker_pool() {
                Some(TxFactory::with_admin_pool(
                    app_pool,
                    wp.admin_pool(),
                    groups,
                ))
            } else {
                Some(TxFactory::with_group_resolver(app_pool, groups))
            }
        }
    }
}

/// Run a 1-RTT `BEGIN READ ONLY` user-scoped query on `AppPool` (`setjoin_app`,
/// `NOBYPASSRLS`) via a minted [`setjoin_pg::VerifiedUser`].
pub(crate) async fn user_read(
    exec: &ScopedExecutor,
    actor: setjoin_contracts::ids::ActorId,
    sql: &'static str,
    params: &[setjoin_pg::Param<'_>],
) -> Result<Vec<setjoin_pg::Row>, setjoin_pg::StatementFailure> {
    let app_pool = exec
        .try_app_pool()
        .ok_or_else(|| setjoin_pg::StatementFailure {
            sqlstate: None,
            message: "AppPool unavailable".into(),
            hint: None,
        })?;
    let principal = setjoin_pg::mint::user(actor, setjoin_contracts::ids::Generation(1));
    app_pool
        .run_user_read_pipelined(&principal, sql, params)
        .await
}

/// Run a 1-RTT `BEGIN READ ONLY` mailbox-scoped query on `AppPool`
/// (`setjoin_app`, `NOBYPASSRLS`) via a minted [`setjoin_pg::VerifiedMailbox`].
pub(crate) async fn mailbox_read(
    exec: &ScopedExecutor,
    auth: &setjoin_pg::MailboxAuthContext,
    sql: &'static str,
    params: &[setjoin_pg::Param<'_>],
) -> Result<Vec<setjoin_pg::Row>, setjoin_pg::StatementFailure> {
    let app_pool = exec
        .try_app_pool()
        .ok_or_else(|| setjoin_pg::StatementFailure {
            sqlstate: None,
            message: "AppPool unavailable".into(),
            hint: None,
        })?;
    let principal =
        setjoin_pg::mint::mailbox(auth.actor(), auth.mailbox(), auth.authority().generation);
    app_pool
        .run_mailbox_read_pipelined(&principal, sql, params)
        .await
}

/// Run a 1-RTT `BEGIN READ ONLY` query on `WorkerPool` (`DB_WORKER_DSN` /
/// `setjoin_worker`, `BYPASSRLS`) carrying the authenticated mailbox/actor
/// GUCs and deployment encryption/audit keys (for cross-user S/MIME directory
/// and key lookups).
pub(crate) async fn worker_mailbox_read(
    worker: &ScopedExecutor,
    auth: &setjoin_pg::MailboxAuthContext,
    sql: &'static str,
    params: &[setjoin_pg::Param<'_>],
) -> Result<Vec<setjoin_pg::Row>, setjoin_pg::StatementFailure> {
    let worker_pool = worker
        .try_worker_pool()
        .ok_or_else(|| setjoin_pg::StatementFailure {
            sqlstate: None,
            message: "WorkerPool unavailable".into(),
            hint: None,
        })?;
    worker_pool
        .run_read_only_pipelined(Some(auth.actor()), Some(auth.mailbox()), sql, params)
        .await
}

/// Run a 1-RTT `BEGIN READ ONLY` user-attributed query on `WorkerPool`
/// (`DB_WORKER_DSN` / `setjoin_worker`, `BYPASSRLS`) for cross-user worker
/// reducers (`TaskList/*`, `TaskAssigned/*`, `Calendar/delegateList`).
pub(crate) async fn worker_user_read(
    worker: &ScopedExecutor,
    actor: setjoin_contracts::ids::ActorId,
    sql: &'static str,
    params: &[setjoin_pg::Param<'_>],
) -> Result<Vec<setjoin_pg::Row>, setjoin_pg::StatementFailure> {
    let worker_pool = worker
        .try_worker_pool()
        .ok_or_else(|| setjoin_pg::StatementFailure {
            sqlstate: None,
            message: "WorkerPool unavailable".into(),
            hint: None,
        })?;
    worker_pool
        .run_read_only_pipelined(Some(actor), None, sql, params)
        .await
}

/// Run a `BEGIN READ WRITE` user-attributed reducer command on `WorkerPool`
/// (`DB_WORKER_DSN` / `setjoin_worker`, `BYPASSRLS`), decoding `decode(&rows)`
/// before `COMMIT` so decode failures roll back cleanly.
pub(crate) async fn worker_user_write<T, D>(
    worker: &ScopedExecutor,
    actor: setjoin_contracts::ids::ActorId,
    operation: setjoin_contracts::ids::OperationId,
    sql: &'static str,
    params: &[setjoin_pg::Param<'_>],
    decode: D,
) -> setjoin_pg::CommandOutcome<T, setjoin_pg::StatementFailure>
where
    D: FnOnce(&[setjoin_pg::Row]) -> Result<T, setjoin_pg::StatementFailure>,
{
    let Some(worker_pool) = worker.try_worker_pool() else {
        return setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Unavailable);
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    worker_pool
        .run_user_write(actor, operation, deadline, sql, params, decode)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    use serde_json::json;
    use setjoin_authz::{
        groups::CaGroupId,
        policy_gate::{GateCredential, GateRequest, ProtocolSurface},
    };
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_contracts::{
        authority::{AuthorityKey, ResourceScope},
        command::CommandEnvelope,
        ids::{ActorId, Digest, Generation, MailboxId, OperationId},
    };
    use setjoin_pg::{AuditEvent, CommandOutcome};
    use std::{
        net::{IpAddr, Ipv4Addr},
        sync::OnceLock,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    const TEST_ISSUER: &str = "https://auth.gateway-546a.test";
    const TEST_KID: &str = "es256-546a";

    fn test_keypair() -> &'static EcdsaKeyPair {
        static KP: OnceLock<EcdsaKeyPair> = OnceLock::new();
        KP.get_or_init(|| {
            let rng = ring::rand::SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .expect("pkcs8");
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                .expect("keypair")
        })
    }

    struct TestKeys(setjoin_authz::es256::VerifyingKey);

    impl TestKeys {
        fn new() -> Self {
            Self(
                setjoin_authz::es256::VerifyingKey::from_sec1(test_keypair().public_key().as_ref())
                    .expect("verifying key"),
            )
        }
    }

    impl KeySource for TestKeys {
        async fn key(&self, kid: &str) -> Option<setjoin_authz::es256::VerifyingKey> {
            (kid == TEST_KID).then_some(self.0)
        }
    }

    fn sign_jwt(uid: i64) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT","kid":"es256-546a"}"#);
        let payload = URL_SAFE_NO_PAD.encode(
            json!({
                "iss": TEST_ISSUER,
                "aud": "mailserver-gateway",
                "typ": "access",
                "uid": uid,
                "email": format!("u{uid}@546a.test"),
                "iat": now - 5,
                "exp": now + 300,
            })
            .to_string(),
        );
        let signing_input = format!("{header}.{payload}");
        let rng = ring::rand::SystemRandom::new();
        let sig = test_keypair()
            .sign(&rng, signing_input.as_bytes())
            .expect("sign");
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }

    #[tokio::test]
    async fn gateway_policy_runtime_boots_listens_and_mints_all_capability_txs() {
        let Some(db) = Db::for_case("gateway_policy_runtime_546a") else {
            return;
        };
        let owner = db.connect().await.unwrap();
        let has_explicit_app = db.app.is_some();
        let app_dsn = db.app.clone().unwrap_or_else(|| db.dsn.clone());
        let explicit_worker_dsn = std::env::var("DB_WORKER_DSN")
            .ok()
            .filter(|v| !v.is_empty());
        let has_explicit_worker = explicit_worker_dsn.is_some();
        let worker_dsn = explicit_worker_dsn.unwrap_or_else(|| db.dsn.clone());

        let (stop_tx, stop_rx) = watch::channel(false);
        let runtime = PolicyRuntime::build(
            PolicyRuntimeConfig::new(&app_dsn, &worker_dsn, TEST_ISSUER)
                .with_direct_dsn(&db.direct)
                .with_pool_sizes(4, 2),
            Arc::new(TestKeys::new()),
            None,
            stop_rx,
        )
        .await
        .expect("PolicyRuntime::build");

        runtime
            .listen_hub()
            .expect("ListenHub active")
            .wait_connected()
            .await
            .expect("ListenHub connected");

        let alice = fixture::account(&owner, "gw546a-alice").await.unwrap();
        let admin = fixture::account(&owner, "gw546a-admin").await.unwrap();

        // Grant admin role so AdminPrincipal minting + RBAC proof succeeds.
        let role_id: i64 = owner
            .query_one(
                "INSERT INTO admin_role_groups (name, permissions, sod_class) \
                 VALUES ($1, ARRAY['users.read','audit.read'], 'audit') RETURNING id",
                &[&format!("gw546a-role-{}", admin.user)],
            )
            .await
            .unwrap()
            .get(0);
        owner
            .execute(
                "INSERT INTO admin_role_assignments (user_id, role_group_id) VALUES ($1, $2)",
                &[&admin.user, &role_id],
            )
            .await
            .unwrap();

        // 1. Verify GroupResolver invalidation over ListenHub (`group_membership_changed`).
        let group_id: i64 = 954601;
        let initial = runtime
            .group_resolver()
            .resolve(alice.user)
            .await
            .expect("initial resolve");
        assert!(!initial.has_ca_group(CaGroupId::new(group_id).unwrap()));
        assert!(runtime.group_resolver().cached_len() >= 1);

        let since_intent_id: i64 = owner
            .query_one(
                "SELECT COALESCE(MAX(id), 0)::bigint FROM public.notify_intents \
                  WHERE channel = 'group_membership_changed'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        owner
            .execute(
                "INSERT INTO user_group_members (group_id, user_id) VALUES ($1, $2)",
                &[&group_id, &alice.user],
            )
            .await
            .unwrap();
        // Wave 2.1 (#548): app_notify writes notify_intents; flush the queued
        // group_membership_changed intent since this unit test does not spawn NotifyIntentDrain.
        let flushed = owner
            .query(
                "WITH batch AS ( \
                   DELETE FROM public.notify_intents \
                    WHERE id IN ( \
                        SELECT id FROM public.notify_intents \
                         WHERE channel = 'group_membership_changed' AND id > $1 \
                         ORDER BY id \
                         FOR UPDATE SKIP LOCKED \
                    ) \
                    RETURNING id, payload \
                 ) \
                 SELECT payload FROM batch ORDER BY id",
                &[&since_intent_id],
            )
            .await
            .unwrap();
        for row in flushed {
            let payload: String = row.get(0);
            owner
                .execute(
                    "SELECT pg_notify('group_membership_changed', $1)",
                    &[&payload],
                )
                .await
                .unwrap();
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut invalidated = false;
        while Instant::now() < deadline {
            if runtime.group_resolver().cached_len() == 0 {
                invalidated = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            invalidated,
            "GroupResolver must observe group_membership_changed via ListenHub"
        );
        let refreshed = runtime
            .group_resolver()
            .resolve(alice.user)
            .await
            .expect("refreshed resolve");
        assert!(refreshed.has_ca_group(CaGroupId::new(group_id).unwrap()));

        // 2. Admit via PolicyGate and mint MailboxTx + UserTx (running on setjoin_app).
        let alice_tok = sign_jwt(alice.user);
        let req = GateRequest {
            surface: ProtocolSurface::Http,
            credential: GateCredential::Jwt {
                token: &alice_tok,
                from_cookie: false,
            },
            client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            user_agent: "gw546a-test",
            scheme: "https",
            method: "GET",
            path: "/api/v1/profile",
            headers: None,
            body: &[],
            tls_active: true,
            require_tls: false,
            production: true,
            allowed_origin_host: "",
            required_app: None,
            drive_path: false,
            now_secs: None,
        };
        let alice_adm = runtime
            .policy_gate()
            .admit(&req)
            .await
            .expect("admit alice");
        let mb_p = alice_adm
            .mint_mailbox(runtime.tx_factory(), MailboxId::new(alice.mailbox).unwrap())
            .await
            .expect("mint mailbox");
        let mut mb_tx = runtime
            .tx_factory()
            .begin_mailbox_read(&mb_p.require_read().unwrap())
            .await
            .expect("MailboxTx<ReadOnly>");
        let mb_rows = mb_tx
            .query(
                "SELECT (NOT r.rolsuper AND NOT r.rolbypassrls), current_user::text \
                   FROM pg_roles r WHERE r.rolname = current_user",
                &[],
            )
            .await
            .unwrap();
        if has_explicit_app {
            assert!(mb_rows[0].get::<_, bool>(0));
            assert_eq!(mb_rows[0].get::<_, String>(1), "setjoin_app");
        }
        mb_tx.finish().await.unwrap();

        let user_p = alice_adm
            .mint_user(runtime.tx_factory())
            .await
            .expect("mint user");
        let mut user_tx = runtime
            .tx_factory()
            .begin_user_read(&user_p)
            .await
            .expect("UserTx<ReadOnly>");
        let user_rows = user_tx
            .query(
                "SELECT (NOT r.rolsuper AND NOT r.rolbypassrls), current_user::text \
                   FROM pg_roles r WHERE r.rolname = current_user",
                &[],
            )
            .await
            .unwrap();
        if has_explicit_app {
            assert!(user_rows[0].get::<_, bool>(0));
            assert_eq!(user_rows[0].get::<_, String>(1), "setjoin_app");
        }
        user_tx.finish().await.unwrap();

        // 3. Mint AdminReadTx, AdminSensitiveRead, and AdminWriteTx (running on worker/owner).
        let admin_tok = sign_jwt(admin.user);
        let admin_req = GateRequest {
            credential: GateCredential::Jwt {
                token: &admin_tok,
                from_cookie: false,
            },
            ..req
        };
        let admin_adm = runtime
            .policy_gate()
            .admit(&admin_req)
            .await
            .expect("admit admin");
        let admin_p = admin_adm
            .mint_admin(runtime.tx_factory())
            .await
            .expect("mint admin");
        let read_proof = admin_p.require_permission("users.read").unwrap();
        let mut admin_ro = runtime
            .tx_factory()
            .begin_admin_read(&read_proof)
            .await
            .expect("AdminReadTx");
        let admin_rows = admin_ro
            .query(
                "SELECT (r.rolbypassrls OR r.rolsuper), current_user::text \
                   FROM pg_roles r WHERE r.rolname = current_user",
                &[],
            )
            .await
            .unwrap();
        assert!(admin_rows[0].get::<_, bool>(0));
        if has_explicit_worker {
            assert_eq!(admin_rows[0].get::<_, String>(1), "setjoin_worker");
        }
        admin_ro.finish().await.unwrap();

        let audit_proof = admin_p.require_permission("audit.read").unwrap();
        let sens_ev = AuditEvent::new("gw546a.sensitive_read", "user").unwrap();
        let sens_rows = runtime
            .tx_factory()
            .run_admin_sensitive_read(
                &audit_proof,
                &sens_ev,
                "SELECT (r.rolbypassrls OR r.rolsuper), current_user::text \
                   FROM pg_roles r WHERE r.rolname = current_user",
                &[],
            )
            .await
            .expect("AdminSensitiveRead");
        assert!(sens_rows[0].get::<_, bool>(0));
        if has_explicit_worker {
            assert_eq!(sens_rows[0].get::<_, String>(1), "setjoin_worker");
        }

        let op_id = OperationId([0x46; 16]);
        let env = CommandEnvelope {
            operation: op_id,
            authority: AuthorityKey {
                actor: ActorId::new(admin.user).unwrap(),
                scope: ResourceScope::User(ActorId::new(admin.user).unwrap()),
                generation: Generation(1),
            },
            binding: setjoin_db::lifecycle::accepted_contract(),
            payload_digest: Digest([0x11; 32]),
            command: (),
        };
        let admin_tx = runtime
            .tx_factory()
            .begin_admin_write(&read_proof, &env, Instant::now() + Duration::from_secs(5))
            .await
            .expect("AdminWriteTx<Unaudited>");
        let write_ev = AuditEvent::new("gw546a.admin_write", "user").unwrap();
        let audited = admin_tx
            .record_audit(&write_ev)
            .await
            .expect("record_audit");
        assert!(matches!(
            audited.commit().await,
            CommandOutcome::Committed(())
        ));

        let _ = stop_tx.send(true);
        runtime.shutdown().await;

        // Clean up fixture rows.
        let _ = owner
            .execute(
                "DELETE FROM admin_role_assignments WHERE role_group_id = $1",
                &[&role_id],
            )
            .await;
        let _ = owner
            .execute("DELETE FROM admin_role_groups WHERE id = $1", &[&role_id])
            .await;
        let _ = owner
            .execute(
                "DELETE FROM user_group_members WHERE group_id = $1 AND user_id = $2",
                &[&group_id, &alice.user],
            )
            .await;
        for acc in [&alice, &admin] {
            let _ = fixture::remove(&owner, acc).await;
        }
    }
}
