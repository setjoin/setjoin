//! F08 slice `system-features`, group `features` (health, registry, sod-mode): frozen-Go oracle replayed without a Go upstream.
use crate::common;
use crate::platform_oracle;
macro_rules! case {
    ($name:ident, $action:literal, $kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            platform_oracle::run($action, $kind, None).await
        }
    };
}

case!(health_success, "admin-health", "success");
case!(health_error, "admin-health", "error");
case!(health_null_details, "admin-health", "null-details");
case!(health_empty, "admin-health", "empty");
case!(health_denied, "admin-health", "denied");
case!(health_scoped, "admin-health", "scoped");
case!(health_ignored_query, "admin-health", "ignored-query");
case!(
    health_status_mutant,
    "admin-health",
    "success-status-mutant"
);

case!(flist_success, "features-list", "success");
case!(flist_enforce, "features-list", "enforce");
case!(flist_denied, "features-list", "denied");
case!(flist_scoped, "features-list", "scoped");
case!(flist_ignored_query, "features-list", "ignored-query");
case!(
    flist_status_mutant,
    "features-list",
    "success-status-mutant"
);

case!(fset_success, "features-set", "success");
case!(fset_repeat, "features-set", "repeat");
case!(fset_new_key, "features-set", "new-key");
case!(fset_off, "features-set", "off");
case!(fset_enforce_unknown, "features-set", "enforce-unknown");
case!(fset_sod_key, "features-set", "sod-key");
case!(fset_invalid_key, "features-set", "invalid-key");
case!(fset_no_reason, "features-set", "no-reason");
case!(fset_reason_area, "features-set", "reason-area");
case!(fset_long_reason, "features-set", "long-reason");
case!(fset_bad_json, "features-set", "bad-json");
case!(fset_unknown_field, "features-set", "unknown-field");
case!(fset_no_enabled, "features-set", "no-enabled");
case!(fset_null_enabled, "features-set", "null-enabled");
case!(fset_trailing, "features-set", "trailing");
case!(fset_trailing_garbage, "features-set", "trailing-garbage");
case!(fset_typed, "features-set", "typed");
case!(fset_folded, "features-set", "folded");
case!(fset_array, "features-set", "array");
case!(fset_oversize, "features-set", "oversize");
case!(fset_denied, "features-set", "denied");
case!(fset_scoped, "features-set", "scoped");
case!(fset_status_mutant, "features-set", "success-status-mutant");

case!(fdel_success, "features-delete", "success");
case!(fdel_repeat, "features-delete", "repeat");
case!(fdel_absent, "features-delete", "absent");
case!(fdel_known, "features-delete", "known");
case!(fdel_invalid_key, "features-delete", "invalid-key");
case!(fdel_no_reason, "features-delete", "no-reason");
case!(fdel_denied, "features-delete", "denied");
case!(fdel_scoped, "features-delete", "scoped");
case!(
    fdel_status_mutant,
    "features-delete",
    "success-status-mutant"
);

case!(fmode_success, "features-mode", "success");
case!(fmode_repeat, "features-mode", "repeat");
case!(fmode_enforce, "features-mode", "enforce");
case!(fmode_enforce_unknown, "features-mode", "enforce-unknown");
case!(fmode_enforce_skew, "features-mode", "enforce-skew");
case!(fmode_invalid_mode, "features-mode", "invalid-mode");
case!(fmode_empty_mode, "features-mode", "empty-mode");
case!(fmode_bad_json, "features-mode", "bad-json");
case!(fmode_unknown_field, "features-mode", "unknown-field");
case!(fmode_no_reason, "features-mode", "no-reason");
case!(fmode_denied, "features-mode", "denied");
case!(fmode_scoped, "features-mode", "scoped");
case!(
    fmode_status_mutant,
    "features-mode",
    "success-status-mutant"
);

case!(sodget_success, "sod-get", "success");
case!(sodget_clean, "sod-get", "clean");
case!(sodget_on, "sod-get", "on");
case!(sodget_denied, "sod-get", "denied");
case!(sodget_scoped, "sod-get", "scoped");
case!(sodget_ignored_query, "sod-get", "ignored-query");
case!(sodget_status_mutant, "sod-get", "success-status-mutant");

case!(sodset_success, "sod-set", "success");
case!(sodset_repeat, "sod-set", "repeat");
case!(sodset_enable_violations, "sod-set", "enable-violations");
case!(sodset_enable_clean, "sod-set", "enable-clean");
case!(sodset_reason_area, "sod-set", "reason-area");
case!(sodset_bad_json, "sod-set", "bad-json");
case!(sodset_typed, "sod-set", "typed");
case!(sodset_empty_object, "sod-set", "empty-object");
case!(sodset_folded, "sod-set", "folded");
case!(sodset_denied, "sod-set", "denied");
case!(sodset_scoped, "sod-set", "scoped");
case!(sodset_status_mutant, "sod-set", "success-status-mutant");

#[test]
fn typed_feature_registry_covers_all_metadata_and_variants() {
    use setjoin_schema::feature_registry::{
        lookup, metadata, registry_digest_payload, Sidecar, SwitchCategory,
        COMPILED_REGISTRY_DIGEST, DEFINITIONS, SWITCHES,
    };
    assert_eq!(SWITCHES.len(), 99);
    assert_eq!(DEFINITIONS.len(), 99);
    assert_eq!(SwitchCategory::Protocol.as_str(), "protocol");
    assert_eq!(SwitchCategory::Workload.as_str(), "workload");
    assert_eq!(SwitchCategory::SecurityPolicy.as_str(), "security_policy");
    assert_eq!(Sidecar::LiveKit.as_str(), "LiveKit");
    assert_eq!(Sidecar::Egress.as_str(), "Egress");
    assert_eq!(Sidecar::Valkey.as_str(), "Valkey");
    assert_eq!(Sidecar::FunAsr.as_str(), "FunASR");
    assert_eq!(Sidecar::Collabora.as_str(), "Collabora");
    assert_eq!(lookup("feature.agent_access"), Some(true));
    assert_eq!(lookup("feature.nonexistent_retired_key"), None);
    let rec = metadata("feature.meet_recording").expect("meet_recording metadata");
    assert_eq!(rec.category.as_str(), "workload");
    assert!(rec.sidecars.iter().any(|s| s.as_str() == "Egress"));
    assert!(metadata("feature.nonexistent_retired_key").is_none());
    assert!(!registry_digest_payload().is_empty());
    assert_eq!(COMPILED_REGISTRY_DIGEST.len(), 64);
}

#[tokio::test]
async fn admin_switches_list_and_update_cover_registry() -> Result<(), common::BoxError> {
    use http_body_util::BodyExt;
    use hyper::Request;
    use serde_json::Value;
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_gateway::{platform::PlatformRoute, Config, Gateway, RouteTable, TrustedProxies};
    use setjoin_pg::ScopedExecutor;
    use std::sync::Arc;

    let _serial = platform_oracle::SERIAL.lock().await;
    let Some(db) = Db::for_case("plat1-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "plat-switches-admin").await?;
    let role = format!("plat-switches-role-{}", a.user);
    let perms = vec!["system.config", "backup.read"];
    owner
        .execute(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,NULL)",
            &[&role, &perms],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) \
             SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2",
            &[&a.user, &role],
        )
        .await?;
    let prev_tok: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.token_binding'",
            &[],
        )
        .await?
        .map(|r| r.get(0));
    owner
        .execute(
            "INSERT INTO feature_toggles(key,enabled) VALUES('feature.token_binding',false) \
             ON CONFLICT(key) DO UPDATE SET enabled=false",
            &[],
        )
        .await?;

    let res = async {
        let exec = ScopedExecutor::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4)
            .expect("app pool")
            .with_audit_keys("22".repeat(32), String::new());
        let worker = ScopedExecutor::from_dsn(&db.dsn, 4)
            .expect("worker pool")
            .with_audit_keys("22".repeat(32), String::new());
        let route =
            PlatformRoute::new(exec, Arc::new(common::recovery_keys()), "mailserver".into())
                .with_worker(worker)
                .with_overrides(setjoin_platform::features::Overrides {
                    dnssec: false,
                    ..Default::default()
                });
        let s3 = common::fake_upstream(|_| async { hyper::Response::new(common::full("")) }).await;
        let gateway = Gateway::new(
            Config {
                upstream: Some(format!("http://{s3}").parse()?),
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_gateway::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::proxy_all().with(route),
        )?
        .with_inventory(setjoin_gateway::inventory::BUNDLED)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(gateway.serve(listener));
        let token = platform_oracle::admin_token(a.user);

        // GET /api/admin/switches covers switch_descriptions (all 99 keys), features::switches, and platform::SwitchesList.
        let req = Request::builder()
            .method("GET")
            .uri("/api/admin/switches")
            .header("host", "mail.test")
            .header("authorization", format!("Bearer {token}"))
            .body(common::full(""))?;
        let resp = common::send(addr, req).await;
        assert_eq!(resp.status().as_u16(), 200);
        let body = resp.into_body().collect().await?.to_bytes();
        let list: Vec<Value> = serde_json::from_slice(&body)?;
        assert_eq!(list.len(), setjoin_schema::feature_registry::SWITCHES.len());
        assert!(list.iter().all(|s| {
            !s["description"].as_str().unwrap_or("").is_empty()
                && !s["impact"].as_str().unwrap_or("").is_empty()
        }));
        let dnssec = list
            .iter()
            .find(|s| s["key"] == "feature.dnssec")
            .expect("feature.dnssec row");
        assert_eq!(dnssec["gatewaySource"], "environment");
        assert_eq!(dnssec["gatewayEffective"], false);
        let tok = list
            .iter()
            .find(|s| s["key"] == "feature.token_binding")
            .expect("feature.token_binding row");
        assert_eq!(tok["gatewaySource"], "database");
        assert_eq!(tok["gatewayEffective"], false);
        assert_eq!(tok["storedEnabled"], false);
        assert_eq!(
            tok["defaultEnabled"],
            setjoin_schema::feature_registry::lookup("feature.token_binding")
                .expect("feature.token_binding default")
        );

        // PUT /api/admin/switches/{key} negative + positive paths.
        for (uri, reason, payload, expect_status, expect_code) in [
            (
                "/api/admin/switches/does.not.exist",
                Some("cov test"),
                r#"{"enabled":true}"#,
                404u16,
                Some("unknown_switch"),
            ),
            (
                "/api/admin/switches/dengbao.sod_mode",
                Some("cov test"),
                r#"{"enabled":true}"#,
                403,
                Some("protected_feature_key"),
            ),
            (
                "/api/admin/switches/feature.token_binding",
                None,
                r#"{"enabled":true}"#,
                400,
                None,
            ),
            (
                "/api/admin/switches/feature.token_binding",
                Some("cov test"),
                r#"{"enabled":true,"extra":1}"#,
                400,
                Some("invalid_request"),
            ),
            (
                "/api/admin/switches/feature.token_binding",
                Some("cov test"),
                r#"{"enabled":true}"#,
                204,
                None,
            ),
        ] {
            let mut b = Request::builder()
                .method("PUT")
                .uri(uri)
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"));
            if let Some(r) = reason {
                b = b.header("x-audit-reason", r);
            }
            let resp = common::send(addr, b.body(common::full(payload))?).await;
            let st = resp.status().as_u16();
            let raw = resp.into_body().collect().await?.to_bytes();
            assert_eq!(
                st,
                expect_status,
                "PUT {uri} body={}",
                String::from_utf8_lossy(&raw)
            );
            if let Some(code) = expect_code {
                let v: Value = serde_json::from_slice(&raw)?;
                assert_eq!(v["code"], code);
            }
        }
        let updated: bool = owner
            .query_one(
                "SELECT enabled FROM feature_toggles WHERE key='feature.token_binding'",
                &[],
            )
            .await?
            .get(0);
        assert!(updated);
        srv.abort();
        let _ = srv.await;
        Ok::<_, common::BoxError>(())
    }
    .await;

    // Restore touched fixture rows regardless of outcome.
    if let Some(v) = prev_tok {
        let _ = owner
            .execute(
                "INSERT INTO feature_toggles(key,enabled) VALUES('feature.token_binding',$1) \
                 ON CONFLICT(key) DO UPDATE SET enabled=$1",
                &[&v],
            )
            .await;
    } else {
        let _ = owner
            .execute(
                "DELETE FROM feature_toggles WHERE key='feature.token_binding'",
                &[],
            )
            .await;
    }
    let _ = owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=$1",
            &[&a.user],
        )
        .await;
    let _ = owner
        .execute("DELETE FROM admin_role_groups WHERE name=$1", &[&role])
        .await;
    let _ = fixture::remove(&owner, &a).await;
    res
}
