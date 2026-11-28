//! #380 LDAP runtime routes and `ldap-sync` worker: frozen-Go oracle replayed without a Go upstream.
mod common;
mod ldap_oracle;
macro_rules! case {
    ($name:ident, $route:literal, $case:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            ldap_oracle::run($route, $case, None).await
        }
    };
}
macro_rules! mutant {
    ($name:ident, $route:literal, $case:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            ldap_oracle::run($route, $case, Some("changed-status")).await
        }
    };
}
macro_rules! fault {
    ($name:ident, $route:literal, $case:literal, $fault:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            ldap_oracle::run($route, $case, Some($fault)).await
        }
    };
}
macro_rules! worker {
    ($name:ident, $route:literal, $case:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            ldap_oracle::run_worker($route, $case).await
        }
    };
}
case!(test_success, "test", "success");
case!(test_foreign, "test", "foreign");
case!(test_invalid, "test", "invalid");
case!(test_bad_password, "test", "bad-password");
case!(test_unreachable, "test", "unreachable");
case!(test_search_failure, "test", "search-failure");
case!(test_starttls, "test", "starttls");
case!(preview_success, "preview", "success");
case!(preview_limit, "preview", "limit");
case!(preview_foreign, "preview", "foreign");
case!(preview_invalid, "preview", "invalid");
case!(preview_empty, "preview", "empty");
case!(preview_bad_password, "preview", "bad-password");
case!(sync_success, "sync", "success");
case!(sync_foreign, "sync", "foreign");
case!(sync_invalid, "sync", "invalid");
case!(sync_unconfigured, "sync", "unconfigured");
case!(sync_search_failure, "sync", "search-failure");
case!(sync_bad_password, "sync", "bad-password");
case!(sync_no_dept, "sync", "no-dept");
case!(sync_incremental, "sync", "incremental");
case!(sync_sweep_due, "sync", "sweep-due");
case!(sync_sweep_fresh, "sync", "sweep-fresh");
case!(sync_filtered, "sync", "filtered");
case!(sync_paged, "sync", "paged");
case!(sync_normalized, "sync", "normalized");
case!(sync_normalized_duplicate, "sync", "normalized-duplicate");
case!(sync_normalized_blocked, "sync", "normalized-blocked");
case!(health_success, "health", "success");
case!(health_foreign, "health", "foreign");
case!(health_invalid, "health", "invalid");
case!(health_error, "health", "error");
case!(config_put_success, "config", "put-success");
case!(config_put_foreign, "config", "put-foreign");
case!(config_put_invalid, "config", "put-invalid");
case!(config_put_bad_json, "config", "put-bad-json");
case!(config_put_foreign_key, "config", "put-foreign-key");
case!(config_put_bad_filter, "config", "put-bad-filter");
case!(config_put_bad_bool, "config", "put-bad-bool");
case!(config_put_preserve, "config", "put-preserve");
case!(config_put_absent_secret, "config", "put-absent-secret");
case!(config_put_null, "config", "put-null");
case!(config_put_trailing, "config", "put-trailing");
case!(preview_unconfigured, "preview", "unconfigured");
case!(sync_repeat, "sync", "repeat");
case!(config_put_repeat, "config", "put-repeat");
mutant!(test_success_status_mutant, "test", "success");
mutant!(preview_success_status_mutant, "preview", "success");
mutant!(sync_success_status_mutant, "sync", "success");
mutant!(health_success_status_mutant, "health", "success");
mutant!(config_put_success_status_mutant, "config", "put-success");
worker!(worker_replays_sync_success, "sync", "success");
worker!(worker_replays_sync_normalized, "sync", "normalized");
worker!(worker_replays_sync_sweep_due, "sync", "sweep-due");
fault!(
    sync_drop_conflicts_mutant,
    "sync",
    "success",
    "drop-conflicts"
);
fault!(sync_touch_users_mutant, "sync", "success", "touch-users");
fault!(sync_skip_disable_mutant, "sync", "success", "skip-disable");

/// Regression for #179: verifies that `LdapRuntime` constructed via `WorkerDatabase::from_dsns`
/// uses `DB_WORKER_DSN` (`setjoin_worker`, BYPASSRLS) under FORCE RLS, applies multi-field
/// updates and conflict rows in deterministic sorted column order (`ATTR_ORDER`), and coalesces
/// multi-key / burst config wakeups without firing redundant sync cycles.
#[tokio::test]
async fn worker_uses_worker_dsn_coalesces_wakeups_and_orders_updates_deterministically(
) -> Result<(), common::BoxError> {
    use setjoin_conformance::ldap_fake::{Entry, FakeLdap, Transport, CA_PEM};
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_directory_sync::ldap::client::LdapUser;
    use setjoin_directory_sync::ldap::SyncResult;
    use setjoin_gateway::directory_sync_workers::ldap_engine::{apply_user_update, sync_attrs};
    use setjoin_gateway::directory_sync_workers::ldap_runtime::LdapRuntime;
    use setjoin_pg::workers::WorkerDatabase;
    use std::collections::{BTreeMap, HashSet};
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::Duration;

    std::env::set_var(
        "SSL_CERT_FILE",
        std::env::temp_dir().join("setjoin-ldap-oracle-ca.pem"),
    );
    std::fs::write(
        std::env::temp_dir().join("setjoin-ldap-oracle-ca.pem"),
        CA_PEM,
    )?;
    let Some(db) = Db::for_case("ldap-worker-rls-coalesce-order") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "ldap179-w").await?;
    let domain: String = owner
        .query_one("SELECT name FROM domains WHERE id=$1", &[&a.domain])
        .await?
        .get(0);
    let saved_config = owner
        .query(
            "SELECT key, value::text, encrypted FROM system_config WHERE key LIKE 'ldap\\_sync\\_%' ESCAPE '\\'",
            &[],
        )
        .await?;
    let log_after: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM identity_sync_log", &[])
        .await?
        .get(0);
    let fake = FakeLdap::start(Transport::Ldaps).await?;
    fake.set_credentials("cn=svc,dc=test", "pw");
    let alice_email = format!("alice@{domain}");
    fake.set_entries(vec![Entry::new(
        "cn=alice,dc=test",
        &[
            ("objectClass", "person"),
            ("mail", &alice_email),
            ("displayName", "Alice Dir"),
            ("givenName", "Alice"),
            ("sn", "Dir"),
            ("title", "Staff"),
            ("telephoneNumber", "555-0100"),
            ("modifyTimestamp", "20261128000000Z"),
        ],
    )]);

    let worker_db = WorkerDatabase::from_dsns(db.app_dsn(), Some(db.worker_dsn()))?;
    let result = async {
        // 1. Deterministic conflict-row and SET-column ordering via apply_user_update on worker DSN.
        let bob_email = format!("bob@{domain}");
        let bob_id: i64 = owner
            .query_one(
                "INSERT INTO users(username,email,domain_id,display_name,password_hash,sync_source,enabled,local_overrides) \
                 VALUES($1,$1,$2,'Bob Local','x','ldap',true,'{\"phone\":\"local-phone\",\"display_name\":\"local-dn\",\"first_name\":\"local-fn\"}'::jsonb) RETURNING id",
                &[&bob_email, &a.domain],
            )
            .await?
            .get(0);
        let worker_conn = worker_db.connect().await?;
        let u = LdapUser {
            email: bob_email.clone(),
            display_name: "Bob Dir".into(),
            first_name: "Bob".into(),
            last_name: "Smith".into(),
            title: "Engineer".into(),
            phone: "555-9999".into(),
            ..Default::default()
        };
        let attrs = sync_attrs(&u);
        let overrides: BTreeMap<String, serde_json::Value> = serde_json::from_str(
            r#"{"phone":"local-phone","display_name":"local-dn","first_name":"local-fn"}"#,
        )?;
        let mut sync_res = SyncResult::default();
        apply_user_update(
            &worker_conn,
            bob_id,
            &attrs,
            &HashSet::new(),
            &overrides,
            None,
            "ldap",
            &mut sync_res,
        )
        .await?;
        assert_eq!(sync_res.updated, 1);
        assert_eq!(sync_res.skipped, 3);
        let conflict_fields: Vec<String> = owner
            .query(
                "SELECT field FROM sync_conflicts WHERE user_id=$1 ORDER BY id ASC",
                &[&bob_id],
            )
            .await?
            .iter()
            .map(|r| r.get(0))
            .collect();
        // Must follow sorted ATTR_ORDER: display_name, first_name, phone.
        assert_eq!(conflict_fields, vec!["display_name", "first_name", "phone"]);

        // 2. Worker loop runs on DB_WORKER_DSN under FORCE RLS and coalesces burst wakeups.
        owner
            .execute(
                "DELETE FROM system_config WHERE key LIKE 'ldap\\_sync\\_%' ESCAPE '\\'",
                &[],
            )
            .await?;
        let deployment: String = owner
            .query_one(
                "SELECT value #>> '{}' FROM system_config WHERE key='identity.deployment_id'",
                &[],
            )
            .await?
            .get(0);
        let keyring = setjoin_config_secret::keyring_from_lookup(&deployment, |name| match name {
            "DB_ENCRYPTION_KEY" => Some("22".repeat(32)),
            _ => None,
        })?;
        let codec = Arc::new(setjoin_config_secret::ConfigSecretCodec::new(keyring)?);
        let sealed_pw = String::from_utf8(codec.encrypt("ldap_sync_password_enc", b"\"pw\"")?)?;
        for (k, v, enc) in [
            ("ldap_sync_enabled", "\"true\"".to_owned(), false),
            ("ldap_sync_host", "\"127.0.0.1\"".to_owned(), false),
            ("ldap_sync_port", format!("\"{}\"", fake.addr.port()), false),
            ("ldap_sync_tls", "\"true\"".to_owned(), false),
            ("ldap_sync_bind_dn", "\"cn=svc,dc=test\"".to_owned(), false),
            ("ldap_sync_password_enc", sealed_pw, true),
            ("ldap_sync_base_dn", "\"dc=test\"".to_owned(), false),
            ("ldap_sync_interval_min", "\"60\"".to_owned(), false),
        ] {
            owner
                .execute(
                    "INSERT INTO system_config(key,value,encrypted) VALUES($1,$2::text::jsonb,$3)",
                    &[&k, &v, &enc],
                )
                .await?;
        }
        let rt = Arc::new(LdapRuntime::with_codec(worker_db.clone(), Some(codec)));
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let rt_loop = rt.clone();
        let handle = tokio::spawn(async move {
            rt_loop
                .run_until(async {
                    let _ = stop_rx.await;
                })
                .await;
        });
        // Wait for initial cycle to finish.
        tokio::time::timeout(Duration::from_secs(10), async {
            while rt.cycles.load(Ordering::SeqCst) < 1 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        assert_eq!(rt.cycles.load(Ordering::SeqCst), 1);
        // Verify Alice was provisioned AND Bob (absent from fake dir) was disabled under FORCE RLS.
        let alice_exists: bool = owner
            .query_one("SELECT EXISTS(SELECT 1 FROM users WHERE email=$1)", &[&alice_email])
            .await?
            .get(0);
        assert!(alice_exists, "worker on DB_WORKER_DSN must provision Alice");
        let bob_enabled: bool = owner
            .query_one("SELECT enabled FROM users WHERE id=$1", &[&bob_id])
            .await?
            .get(0);
        assert!(!bob_enabled, "worker absence sweep must disable absent Bob under FORCE RLS");

        // Fire a burst of 5 wakeups rapidly; Notify coalesces permits so at most 1-2 cycles run (never 5).
        let before = rt.cycles.load(Ordering::SeqCst);
        for _ in 0..5 {
            rt.wake.notify_one();
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            while rt.cycles.load(Ordering::SeqCst) <= before {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let delta = rt.cycles.load(Ordering::SeqCst) - before;
        assert!(
            delta <= 2,
            "burst of 5 config wakeups should coalesce, ran {delta} cycles"
        );
        let _ = stop_tx.send(());
        let _ = handle.await;
        Ok::<_, common::BoxError>(())
    }
    .await;

    // Clean up test rows and restore system_config.
    let ids: Vec<i64> = owner
        .query("SELECT id FROM users WHERE domain_id=$1", &[&a.domain])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let mailboxes: Vec<i64> = owner
        .query("SELECT id FROM mailboxes WHERE domain_id=$1", &[&a.domain])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    owner
        .execute("DELETE FROM sync_conflicts WHERE user_id=ANY($1)", &[&ids])
        .await?;
    owner
        .execute("DELETE FROM field_policy WHERE user_id=ANY($1)", &[&ids])
        .await?;
    owner
        .execute(
            "DELETE FROM identity_sync_log WHERE id>$1 AND source='ldap'",
            &[&log_after],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM system_config WHERE key LIKE 'ldap\\_sync\\_%' ESCAPE '\\'",
            &[],
        )
        .await?;
    for row in &saved_config {
        owner
            .execute(
                "INSERT INTO system_config(key,value,encrypted) VALUES($1,$2::text::jsonb,$3) ON CONFLICT (key) DO NOTHING",
                &[
                    &row.get::<_, String>(0),
                    &row.get::<_, String>(1),
                    &row.get::<_, bool>(2),
                ],
            )
            .await?;
    }
    owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica; \
             DELETE FROM mailbox_audit_log WHERE mailbox_id=ANY('{{{0}}}'); \
             DELETE FROM messages WHERE mailbox_id=ANY('{{{0}}}'); \
             DELETE FROM mailboxes WHERE domain_id={1}; \
             DELETE FROM users WHERE domain_id={1}; COMMIT;",
            mailboxes
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(","),
            a.domain
        ))
        .await?;
    owner
        .execute("DELETE FROM domains WHERE id=$1", &[&a.domain])
        .await?;
    result
}
