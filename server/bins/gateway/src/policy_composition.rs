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
    groups::GroupResolver, policy_gate::PolicyGate, principals::TxFactory, token::KeySource,
};
use setjoin_pg::{AppPool, ListenHub, ScopedExecutor, WorkerPool};
use std::sync::Arc;
use tokio::{sync::watch, task::JoinHandle};

/// Build the transaction factory shared by HTTP and protocol requests. A runtime
/// without a LISTEN connection resolves membership from PostgreSQL on each request.
pub async fn runtime_tx_factory(
    app: AppPool,
    worker: Option<&WorkerPool>,
    hub: Option<&ListenHub>,
    stop: watch::Receiver<bool>,
) -> Result<(TxFactory, Option<JoinHandle<()>>), String> {
    let Some(hub) = hub else {
        let factory = TxFactory::without_listener(app, worker.map(WorkerPool::admin_pool));
        return Ok((factory, None));
    };
    let groups = Arc::new(GroupResolver::new(app.clone()));
    let listener = groups
        .clone()
        .subscribe_listen_hub(hub, stop)
        .await
        .map_err(|e| format!("subscribe GroupResolver to ListenHub: {e}"))?;
    let factory = match worker {
        Some(pool) => TxFactory::with_admin_pool(app, pool.admin_pool(), groups),
        None => TxFactory::with_group_resolver(app, groups),
    };
    Ok((factory, Some(listener)))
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

        let (tx_factory, group_listener) = runtime_tx_factory(
            app_pool.clone(),
            Some(&worker_pool),
            listen_hub.as_ref(),
            stop,
        )
        .await?;
        let groups = tx_factory.group_resolver().clone();
        let policy_gate = Arc::new(PolicyGate::from_tx_factory(
            tx_factory.clone(),
            keys,
            config.issuer,
        ));

        Ok(Self {
            app_pool,
            worker_pool,
            groups,
            tx_factory,
            policy_gate,
            legacy_executor,
            listen_hub,
            group_listener,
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

    /// Tear down the background `GroupResolver` listener task cleanly.
    pub async fn shutdown(mut self) {
        if let Some(handle) = self.group_listener.take() {
            handle.abort();
            let _ = handle.await;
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
        policy_gate::GateDenial,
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

        let listener_name = format!("gw675-groups-{}", std::process::id());
        let separator = if db.direct.contains('?') { '&' } else { '?' };
        let direct = format!("{}{separator}application_name={listener_name}", db.direct);
        let (stop_tx, stop_rx) = watch::channel(false);
        let runtime = PolicyRuntime::build(
            PolicyRuntimeConfig::new(&app_dsn, &worker_dsn, TEST_ISSUER)
                .with_direct_dsn(&direct)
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
        let previous_ca_flag = owner
            .query_opt(
                "SELECT enabled FROM feature_toggles WHERE key='feature.conditional_access'",
                &[],
            )
            .await
            .unwrap()
            .map(|row| row.get::<_, bool>(0));
        owner.execute(
            "INSERT INTO feature_toggles(key,enabled) VALUES('feature.conditional_access',true) ON CONFLICT(key) DO UPDATE SET enabled=true", &[],
        ).await.unwrap();
        let policy_id: i64 = owner.query_one(
            r#"INSERT INTO conditional_access_policies(name, priority, enabled, state, scope_type, scope_target, conditions, actions) VALUES('gateway675-restricted-group', -675, true, 'on', 'group', $1, '{}', '{"action":"block"}') RETURNING id"#,
            &[&group_id.to_string()],
        ).await.unwrap().get(0);
        let standalone_factory = TxFactory::without_listener(
            runtime.tx_factory().app_pool().clone(),
            Some(runtime.worker_pool().admin_pool()),
        );
        let request_blocked = |factory: TxFactory| {
            let req = &req;
            async move {
                let gate =
                    PolicyGate::from_tx_factory(factory, Arc::new(TestKeys::new()), TEST_ISSUER);
                match gate.admit(req).await {
                    Ok(_) => false,
                    Err(GateDenial::PolicyBlocked { .. }) => true,
                    Err(other) => panic!("unexpected gateway admission decision: {other:?}"),
                }
            }
        };
        assert!(!request_blocked(standalone_factory.clone()).await);
        assert!(!request_blocked(runtime.tx_factory().clone()).await);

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
        assert!(
            !request_blocked(runtime.tx_factory().clone()).await,
            "the warmed resolver is shared before the outbox drains"
        );
        assert!(
            request_blocked(standalone_factory.clone()).await,
            "standalone admission must observe the group addition before notification"
        );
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

        tokio::time::timeout(Duration::from_secs(5), async {
            while !request_blocked(runtime.tx_factory().clone()).await {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("membership addition reaches subsequent requests");

        // Leave the removal in the outbox. A new LISTEN epoch must refresh the
        // cached member even when the connection missed its notification.
        owner
            .execute(
                "DELETE FROM user_group_members WHERE group_id=$1 AND user_id=$2",
                &[&group_id, &alice.user],
            )
            .await
            .unwrap();
        assert!(
            request_blocked(runtime.tx_factory().clone()).await,
            "removal waits for cache invalidation"
        );
        assert!(
            !request_blocked(standalone_factory).await,
            "standalone admission must observe the group removal before notification"
        );
        let disconnected: bool = owner.query_one(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=current_database() AND application_name=$1",
            &[&listener_name],
        ).await.unwrap().get(0);
        assert!(disconnected);
        tokio::time::timeout(Duration::from_secs(5), async {
            while request_blocked(runtime.tx_factory().clone()).await {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("reconnect refreshes the removed group across requests");

        owner
            .execute(
                "DELETE FROM conditional_access_policies WHERE id=$1",
                &[&policy_id],
            )
            .await
            .unwrap();
        match previous_ca_flag {
            Some(enabled) => owner
                .execute(
                    "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.conditional_access'",
                    &[&enabled],
                )
                .await
                .unwrap(),
            None => owner
                .execute(
                    "DELETE FROM feature_toggles WHERE key='feature.conditional_access'",
                    &[],
                )
                .await
                .unwrap(),
        };

        // 2. Admit via PolicyGate and mint MailboxTx + UserTx (running on setjoin_app).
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
