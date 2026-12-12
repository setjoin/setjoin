//! F02 slice 1 (AD administration) frozen-Go oracle, replayed without a Go upstream.
use crate::common;
use crate::dirsync_oracle;
macro_rules! case {
    ($name:ident, $action:literal, $kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            dirsync_oracle::run($action, $kind, None).await
        }
    };
}
macro_rules! mutant {
    ($name:ident, $action:literal, $kind:literal, $fault:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            dirsync_oracle::run($action, $kind, Some($fault)).await
        }
    };
}
case!(config_success, "config", "success");
case!(config_cross_tenant, "config", "foreign");
case!(config_invalid_input, "config", "invalid");
case!(sync_log_success, "sync-log", "success");
case!(sync_log_cross_tenant, "sync-log", "foreign");
case!(sync_log_invalid_input, "sync-log", "invalid");
case!(sync_log_limit, "sync-log", "limit");
case!(ldap_config_success, "ldap-config", "success");
case!(ldap_config_cross_tenant, "ldap-config", "foreign");
case!(ldap_config_invalid_input, "ldap-config", "invalid");
case!(ldap_sync_log_success, "ldap-sync-log", "success");
case!(ldap_sync_log_cross_tenant, "ldap-sync-log", "foreign");
case!(ldap_sync_log_invalid_input, "ldap-sync-log", "invalid");
case!(ldap_sync_log_limit, "ldap-sync-log", "limit");
case!(conflicts_success, "conflicts", "success");
case!(conflicts_cross_tenant, "conflicts", "foreign");
case!(conflicts_invalid_input, "conflicts", "invalid");
case!(resolve_success, "resolve", "success");
case!(resolve_cross_tenant, "resolve", "foreign");
case!(resolve_invalid_input, "resolve", "invalid");
case!(resolve_repeat, "resolve", "repeat");
case!(resolve_bad_resolution, "resolve", "bad-resolution");
case!(resolve_all_success, "resolve-all", "success");
case!(resolve_all_cross_tenant, "resolve-all", "foreign");
case!(resolve_all_invalid_input, "resolve-all", "invalid");
case!(resolve_all_repeat, "resolve-all", "repeat");
case!(resolve_all_accept_remote, "resolve-all", "accept");
case!(policy_get_success, "policy-get", "success");
case!(policy_get_cross_tenant, "policy-get", "foreign");
case!(policy_get_invalid_input, "policy-get", "invalid");
case!(policy_get_scoped_foreign, "policy-get", "scoped-foreign");
case!(policy_set_success, "policy-set", "success");
case!(policy_set_cross_tenant, "policy-set", "foreign");
case!(policy_set_invalid_input, "policy-set", "invalid");
case!(policy_set_repeat, "policy-set", "repeat");
case!(policy_set_managed, "policy-set", "managed");
case!(policy_set_krb5_managed, "policy-set", "krb5-managed");
case!(policy_set_bad_policy, "policy-set", "bad-policy");
case!(policy_set_folded_keys, "policy-set", "folded");
case!(principal_success, "principal", "success");
case!(principal_cross_tenant, "principal", "foreign");
case!(principal_invalid_input, "principal", "invalid");
case!(principal_repeat, "principal", "repeat");
case!(principal_blank, "principal", "blank");
case!(principal_missing_user, "principal", "missing-user");

case!(
    ldap_config_status_mutant,
    "ldap-config",
    "success-status-mutant"
);
case!(
    ldap_sync_log_status_mutant,
    "ldap-sync-log",
    "success-status-mutant"
);
case!(config_status_mutant, "config", "success-status-mutant");
case!(sync_log_status_mutant, "sync-log", "success-status-mutant");
case!(
    conflicts_status_mutant,
    "conflicts",
    "success-status-mutant"
);
case!(resolve_status_mutant, "resolve", "success-status-mutant");
case!(
    resolve_all_status_mutant,
    "resolve-all",
    "success-status-mutant"
);
case!(
    policy_get_status_mutant,
    "policy-get",
    "success-status-mutant"
);
case!(
    policy_set_status_mutant,
    "policy-set",
    "success-status-mutant"
);
case!(
    principal_status_mutant,
    "principal",
    "success-status-mutant"
);
mutant!(
    principal_no_audit_mutant,
    "principal",
    "success",
    "no-audit"
);
mutant!(
    principal_no_notify_mutant,
    "principal",
    "success",
    "no-notify"
);
mutant!(
    resolve_double_bump_mutant,
    "resolve",
    "success",
    "double-bump"
);
mutant!(
    resolve_all_no_tenant_filter_mutant,
    "resolve-all",
    "foreign",
    "no-tenant-filter"
);

/// Wave 3C (#157, #159): dedicated regression checks for SetFieldPolicy 500 on DB write
/// error, `set_by`/`resolved_by` + audit attribution, escaped AD config `LIKE`, conflict
/// `id DESC` tiebreaker, and strict 400 validation on `limit` / `user_id`.
#[tokio::test]
async fn wave3c_dirsync_regressions() -> Result<(), common::BoxError> {
    use hyper::Request;
    use serde_json::{json, Value};
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_admin_adapters::directory_sync::DirectorySyncRoute;
    use setjoind::{Config, Gateway, RouteTable};
    use setjoin_http_adapters::TrustedProxies;
    use std::sync::Arc;

    let Some(db) = Db::for_case("dirsync-wave3c-regressions") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let admin = fixture::account(&owner, "dirsync-w3c-admin").await?;
    let target = fixture::account(&owner, "dirsync-w3c-target").await?;
    let role_name = format!("dirsync-w3c-role-{}", admin.user);
    let role_id: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name, permissions) VALUES($1, ARRAY['users.read','identity.write']) RETURNING id",
            &[&role_name],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id, role_group_id, granted_by) VALUES($1, $2, $1)",
            &[&admin.user, &role_id],
        )
        .await?;

    let token = common::recovery_token_with(admin.user, json!({"admin": true}));
    let exec = setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4)
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
    let worker = setjoin_pg::WorkerPool::from_dsn(db.worker.as_deref().unwrap_or(&db.dsn), 4)
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
    let adapter = DirectorySyncRoute {
        tx_factory: crate::common::tx_factory_with(&exec, &Some(&worker)),
        exec,
        worker: Some(worker),
        keys: Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
        ldap: None,
        ad: None,
    };
    let mut inventory: Value = serde_json::from_str(include_str!("../route-inventory.json"))?;
    for r in inventory["routes"].as_array_mut().ok_or("routes")? {
        let ldap_read = r["method"] == "GET"
            && matches!(
                r["path"].as_str(),
                Some("/admin/ldap/config" | "/admin/ldap/sync-log")
            );
        if r["family"] == "F02" && (r["slice"] == "ad-admin" || ldap_read) {
            r["state"] = json!("ON");
            r["upstream"] = json!("local-rust");
            r["oracle_commands"] = json!([""]);
        }
    }
    let gateway = Gateway::new(
        Config {
            upstream: None,
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::proxy_all().with(adapter),
    )?
    .with_inventory(&inventory.to_string())?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(gateway.serve(listener));

    let send = |method: &'static str, uri: String, body: String| {
        let token = token.clone();
        async move {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(common::full(body))?;
            let resp = common::send(address, req).await;
            let status = resp.status().as_u16();
            let bytes = common::body_bytes(resp).await;
            Ok::<_, common::BoxError>((status, String::from_utf8_lossy(&bytes).into_owned()))
        }
    };

    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id), 0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let trig_fn = format!("dirsync_w3c_fail_fp_{}", target.user);
    let trig_name = format!("trg_dirsync_w3c_fail_fp_{}", target.user);

    let result = async {
        // 1. (#159) AD config LIKE escaping: exclude enable_%_reset and wildcard-matched adXsyncX...
        let config_keys = [
            "ad_sync_w3c_ok",
            "adXsyncXw3c_leak",
            "enable_w3c_reset",
        ];
        for (k, v) in [
            ("ad_sync_w3c_ok", "\"ok\""),
            ("adXsyncXw3c_leak", "\"leak\""),
            ("enable_w3c_reset", "\"true\""),
        ] {
            owner
                .execute(
                    "INSERT INTO system_config(key, value) VALUES($1, $2::text::jsonb) \
                     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                    &[&k, &v],
                )
                .await?;
        }
        let (st, body) = send("GET", "/api/admin/ad/config".into(), String::new()).await?;
        assert_eq!(st, 200, "ad config failed: {body}");
        let cfg: Value = serde_json::from_str(&body)?;
        assert_eq!(cfg["ad_sync_w3c_ok"], json!("ok"));
        assert!(
            cfg.get("adXsyncXw3c_leak").is_none(),
            "unescaped LIKE matched adXsyncXw3c_leak: {cfg}"
        );
        assert!(
            cfg.get("enable_w3c_reset").is_none(),
            "AD config leaked enable_w3c_reset: {cfg}"
        );
        owner
            .execute(
                "DELETE FROM system_config WHERE key = ANY($1)",
                &[&&config_keys[..]],
            )
            .await?;

        // 2. (#159) Conflict ordering tiebreaker: equal detected_at orders by id DESC.
        let c_lo: i64 = owner
            .query_one(
                "INSERT INTO sync_conflicts(user_id, field, local_value, remote_value, source, detected_at) \
                 VALUES($1, 'title', 'l1', 'r1', 'ad', '2026-10-02T00:00:00Z') RETURNING id",
                &[&target.user],
            )
            .await?
            .get(0);
        let c_hi: i64 = owner
            .query_one(
                "INSERT INTO sync_conflicts(user_id, field, local_value, remote_value, source, detected_at) \
                 VALUES($1, 'department', 'l2', 'r2', 'ad', '2026-10-02T00:00:00Z') RETURNING id",
                &[&target.user],
            )
            .await?
            .get(0);
        assert!(c_hi > c_lo);
        let (st, body) = send("GET", "/api/admin/ad/conflicts".into(), String::new()).await?;
        assert_eq!(st, 200, "conflicts list failed: {body}");
        let list: Vec<Value> = serde_json::from_str(&body)?;
        let pos_hi = list.iter().position(|v| v["id"] == json!(c_hi)).ok_or("missing c_hi")?;
        let pos_lo = list.iter().position(|v| v["id"] == json!(c_lo)).ok_or("missing c_lo")?;
        assert!(
            pos_hi < pos_lo,
            "conflicts with equal detected_at must order by id DESC: hi={pos_hi}, lo={pos_lo}"
        );

        // 3. (#159) Strict limit and user_id query validation (overflow, zero, negative, non-numeric -> 400).
        for bad_uri in [
            "/api/admin/ad/sync-log?limit=0",
            "/api/admin/ad/sync-log?limit=-5",
            "/api/admin/ad/sync-log?limit=201",
            "/api/admin/ad/sync-log?limit=99999999999999999999999",
            "/api/admin/ad/sync-log?limit=abc",
            "/api/admin/ldap/sync-log?limit=0",
            "/api/admin/ldap/sync-log?limit=99999999999999999999999",
            "/api/admin/ad/field-policy?user_id=0",
            "/api/admin/ad/field-policy?user_id=-1",
            "/api/admin/ad/field-policy?user_id=99999999999999999999999",
            "/api/admin/ad/field-policy?user_id=abc",
        ] {
            let (st, body) = send("GET", bad_uri.into(), String::new()).await?;
            assert_eq!(st, 400, "expected 400 for {bad_uri}, got {st}: {body}");
        }

        // 4. (#157) SetFieldPolicy returns 500 (not silent 204) on DB write failure.
        owner
            .batch_execute(&format!(
                "CREATE OR REPLACE FUNCTION {trig_fn}() RETURNS trigger LANGUAGE plpgsql AS $$ \
                 BEGIN IF NEW.user_id = {uid} THEN RAISE EXCEPTION 'simulated field_policy write fault'; END IF; \
                 RETURN NEW; END $$; \
                 CREATE TRIGGER {trig_name} BEFORE INSERT OR UPDATE ON field_policy \
                 FOR EACH ROW EXECUTE FUNCTION {trig_fn}();",
                uid = target.user,
            ))
            .await?;
        let (st, body) = send(
            "PUT",
            "/api/admin/ad/field-policy".into(),
            json!({"userId": target.user, "field": "title", "policy": "local_only"}).to_string(),
        )
        .await?;
        assert_eq!(
            st, 500,
            "SetFieldPolicy write failure must return 500, not silent 204: {body}"
        );
        owner
            .batch_execute(&format!(
                "DROP TRIGGER IF EXISTS {trig_name} ON field_policy; \
                 DROP FUNCTION IF EXISTS {trig_fn}();"
            ))
            .await?;

        // 5. (#157) SetFieldPolicy success stamps set_by + writes core audit row; resolve stamps resolved_by + audit.
        let audit_before: i64 = owner
            .query_one("SELECT COALESCE(max(id), 0) FROM admin_audit_log", &[])
            .await?
            .get(0);
        let (st, body) = send(
            "PUT",
            "/api/admin/ad/field-policy".into(),
            json!({"userId": target.user, "field": "title", "policy": "local_only"}).to_string(),
        )
        .await?;
        assert_eq!(st, 204, "SetFieldPolicy set failed: {body}");
        let set_by: Option<i64> = owner
            .query_one(
                "SELECT set_by FROM field_policy WHERE user_id = $1 AND field = 'title'",
                &[&target.user],
            )
            .await?
            .get(0);
        assert_eq!(set_by, Some(admin.user), "field_policy.set_by must record actor");

        let (st, body) = send(
            "POST",
            format!("/api/admin/ad/conflicts/{c_lo}/resolve"),
            r#"{"resolution":"keep_local"}"#.into(),
        )
        .await?;
        assert_eq!(st, 204, "conflict resolve failed: {body}");
        let resolved_by: Option<i64> = owner
            .query_one(
                "SELECT resolved_by FROM sync_conflicts WHERE id = $1",
                &[&c_lo],
            )
            .await?
            .get(0);
        assert_eq!(
            resolved_by,
            Some(admin.user),
            "sync_conflicts.resolved_by must record actor"
        );
        let actions: Vec<String> = owner
            .query(
                "SELECT action FROM admin_audit_log WHERE id > $1 AND user_id = $2 ORDER BY id",
                &[&audit_before, &admin.user],
            )
            .await?
            .into_iter()
            .map(|r| r.get(0))
            .collect();
        assert_eq!(actions, vec!["ad_field_policy_set", "ad_conflict_resolve"]);

        Ok::<_, common::BoxError>(())
    }
    .await;

    server.abort();
    let _ = owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica; \
             DELETE FROM admin_audit_log WHERE id > {audit_start}; COMMIT;"
        ))
        .await;
    let _ = owner
        .batch_execute(&format!(
            "DROP TRIGGER IF EXISTS {trig_name} ON field_policy; \
             DROP FUNCTION IF EXISTS {trig_fn}();"
        ))
        .await;
    let _ = owner
        .execute(
            "DELETE FROM sync_conflicts WHERE user_id = $1",
            &[&target.user],
        )
        .await;
    let _ = owner
        .execute(
            "DELETE FROM field_policy WHERE user_id = $1",
            &[&target.user],
        )
        .await;
    let _ = owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id = $1",
            &[&role_id],
        )
        .await;
    let _ = owner
        .execute("DELETE FROM admin_role_groups WHERE id = $1", &[&role_id])
        .await;
    let _ = fixture::remove(&owner, &target).await;
    let _ = fixture::remove(&owner, &admin).await;
    result
}
