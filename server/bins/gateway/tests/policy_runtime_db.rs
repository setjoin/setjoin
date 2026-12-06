use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::json;
use setjoin_authz::{
    policy_gate::{GateCredential, GateRequest, ProtocolSurface},
    policy_gate::{GateDenial, PolicyGate},
    principals::TxFactory,
};
use setjoin_authz::{
    policy_runtime::{PolicyRuntime, PolicyRuntimeConfig},
    token::KeySource,
};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, MailboxId, OperationId},
};
use setjoin_pg::{AuditEvent, CommandOutcome};
use std::sync::Arc;
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::OnceLock,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;

const TEST_ISSUER: &str = "https://auth.gateway-546a.test";
const TEST_KID: &str = "es256-546a";

fn test_keypair() -> &'static EcdsaKeyPair {
    static KP: OnceLock<EcdsaKeyPair> = OnceLock::new();
    KP.get_or_init(|| {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("pkcs8");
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
    let app_dsn = db.app_dsn();
    let worker_dsn = db.worker.as_deref().expect("DB_WORKER_DSN");

    let listener_name = format!("gw675-groups-{}", std::process::id());
    let separator = if db.direct.contains('?') { '&' } else { '?' };
    let direct = format!("{}{separator}application_name={listener_name}", db.direct);
    let (stop_tx, stop_rx) = watch::channel(false);
    let runtime = PolicyRuntime::build(
        PolicyRuntimeConfig::new(app_dsn, worker_dsn, TEST_ISSUER)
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
        body: Some(&[]),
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
        Some(runtime.admin_pool().clone()),
    );
    let request_blocked = |factory: TxFactory| {
        let denylist = runtime.denylist().clone();
        let req = &req;
        async move {
            let gate = PolicyGate::from_tx_factory(factory, Arc::new(TestKeys::new()), TEST_ISSUER)
                .with_denylist(denylist);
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
    assert!(mb_rows[0].get::<_, bool>(0));
    assert_eq!(mb_rows[0].get::<_, String>(1), "setjoin_app");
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
    assert!(user_rows[0].get::<_, bool>(0));
    assert_eq!(user_rows[0].get::<_, String>(1), "setjoin_app");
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
    assert_eq!(admin_rows[0].get::<_, String>(1), "setjoin_worker");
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
    assert_eq!(sens_rows[0].get::<_, String>(1), "setjoin_worker");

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
