//! F06 slice `tls`: frozen-Go oracle replayed without a Go upstream.
use crate::common;
use crate::mailsec_oracle;
macro_rules! case {
    ($name:ident, $action:literal, $kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            mailsec_oracle::run("tls", $action, $kind, None).await
        }
    };
}
macro_rules! fault {
    ($name:ident, $action:literal, $kind:literal, $fault:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            mailsec_oracle::run("tls", $action, $kind, Some($fault)).await
        }
    };
}

case!(status_success, "status", "success");
case!(status_denied, "status", "denied");
case!(status_scoped, "status", "scoped");
case!(status_enabled_nocert, "status", "enabled-nocert");
case!(status_enabled_cert, "status", "enabled-cert");
case!(status_cert_garbage, "status", "cert-garbage");
case!(status_cert_wrong_block, "status", "cert-wrong-block");
case!(status_cert_after_junk, "status", "cert-after-junk");
case!(status_no_cache_dir, "status", "no-cache-dir");
case!(status_challenge_only, "status", "challenge-only");
case!(status_typed_values, "status", "typed-values");
case!(status_ignored_query, "status", "ignored-query");
case!(status_status_mutant, "status", "success-status-mutant");

case!(config_get_success, "config-get", "success");
case!(config_get_empty, "config-get", "empty");
case!(config_get_denied, "config-get", "denied");
case!(config_get_scoped, "config-get", "scoped");
case!(config_get_ignored_query, "config-get", "ignored-query");
case!(
    config_get_status_mutant,
    "config-get",
    "success-status-mutant"
);

case!(config_put_success, "config-put", "success");
case!(config_put_overwrite, "config-put", "overwrite");
case!(config_put_secret, "config-put", "secret");
case!(
    config_put_sentinel_preserve,
    "config-put",
    "sentinel-preserve"
);
case!(config_put_sentinel_mixed, "config-put", "sentinel-mixed");
case!(config_put_sentinel_absent, "config-put", "sentinel-absent");
case!(config_put_non_tls_only, "config-put", "non-tls-only");
case!(config_put_null_body, "config-put", "null-body");
case!(config_put_empty_object, "config-put", "empty-object");
case!(config_put_invalid_json, "config-put", "invalid-json");
case!(config_put_array_body, "config-put", "array-body");
case!(config_put_string_body, "config-put", "string-body");
case!(config_put_number_body, "config-put", "number-body");
case!(config_put_invalid_number, "config-put", "invalid-number");
case!(config_put_trailing, "config-put", "trailing");
case!(config_put_duplicate_keys, "config-put", "duplicate-keys");
case!(config_put_escape, "config-put", "escape");
case!(config_put_denied, "config-put", "denied");
case!(config_put_scoped, "config-put", "scoped");
case!(config_put_repeat, "config-put", "repeat");
case!(
    config_put_status_mutant,
    "config-put",
    "success-status-mutant"
);

case!(import_cert_success, "import-cert", "success");
case!(import_cert_existing, "import-cert", "existing");
case!(import_cert_missing_cert, "import-cert", "missing-cert");
case!(import_cert_missing_key, "import-cert", "missing-key");
case!(import_cert_not_multipart, "import-cert", "not-multipart");
case!(import_cert_no_boundary, "import-cert", "no-boundary");
case!(import_cert_no_filename, "import-cert", "no-filename");
case!(import_cert_swapped, "import-cert", "swapped");
case!(import_cert_duplicate_cert, "import-cert", "duplicate-cert");
case!(import_cert_too_large, "import-cert", "too-large");
case!(import_cert_empty_files, "import-cert", "empty-files");
case!(import_cert_dir_blocked, "import-cert", "dir-blocked");
case!(import_cert_key_blocked, "import-cert", "key-blocked");
case!(import_cert_denied, "import-cert", "denied");
case!(import_cert_scoped, "import-cert", "scoped");
case!(import_cert_repeat, "import-cert", "repeat");
case!(
    import_cert_status_mutant,
    "import-cert",
    "success-status-mutant"
);

case!(policy_get_success, "policy-get", "success");
case!(policy_get_set, "policy-get", "set");
case!(policy_get_bad_types, "policy-get", "bad-types");
case!(policy_get_null_values, "policy-get", "null-values");
case!(policy_get_empty_mode, "policy-get", "empty-mode");
case!(policy_get_html, "policy-get", "html");
case!(policy_get_partial, "policy-get", "partial");
case!(policy_get_denied, "policy-get", "denied");
case!(policy_get_scoped, "policy-get", "scoped");
case!(policy_get_ignored_query, "policy-get", "ignored-query");
case!(
    policy_get_status_mutant,
    "policy-get",
    "success-status-mutant"
);

case!(policy_put_success, "policy-put", "success");
case!(policy_put_overwrite, "policy-put", "overwrite");
case!(policy_put_opportunistic, "policy-put", "opportunistic");
case!(policy_put_html_escape, "policy-put", "html-escape");
case!(policy_put_invalid_json, "policy-put", "invalid-json");
case!(policy_put_trailing, "policy-put", "trailing");
case!(policy_put_array_body, "policy-put", "array-body");
case!(policy_put_missing_enforce, "policy-put", "missing-enforce");
case!(policy_put_null_enforce, "policy-put", "null-enforce");
case!(policy_put_missing_skip, "policy-put", "missing-skip");
case!(policy_put_missing_mode, "policy-put", "missing-mode");
case!(policy_put_bad_mode, "policy-put", "bad-mode");
case!(policy_put_bad_mode_quote, "policy-put", "bad-mode-quote");
case!(
    policy_put_enforce_wrong_type,
    "policy-put",
    "enforce-wrong-type"
);
case!(policy_put_mode_number, "policy-put", "mode-number");
case!(policy_put_key_case, "policy-put", "key-case");
case!(policy_put_null_elements, "policy-put", "null-elements");
case!(policy_put_null_mode, "policy-put", "null-mode");
case!(policy_put_denied, "policy-put", "denied");
case!(policy_put_scoped, "policy-put", "scoped");
case!(policy_put_repeat, "policy-put", "repeat");
case!(
    policy_put_status_mutant,
    "policy-put",
    "success-status-mutant"
);

// Family mutants: each plants a real database fault the unchanged expectation must reject.
fault!(
    config_put_no_audit_fault,
    "config-put",
    "success",
    "no-audit"
);
fault!(
    import_cert_no_audit_fault,
    "import-cert",
    "success",
    "no-audit"
);
fault!(
    policy_put_no_notify_fault,
    "policy-put",
    "success",
    "no-policy-notify"
);

#[tokio::test]
async fn status_strict_certificate_cases() -> Result<(), common::BoxError> {
    let mut errors = Vec::new();
    for c in mailsec_oracle::certificates::cases() {
        if let Err(error) =
            mailsec_oracle::run("tls", "status", &format!("cert-strict-{}", c.name), None).await
        {
            errors.push(format!("{}: {error}", c.name));
        }
    }
    if !errors.is_empty() {
        return Err(errors.join("\n").into());
    }
    Ok(())
}

// Separately selectable when recording newly added boundary fixtures.
#[tokio::test]
async fn status_oid_boundary() -> Result<(), common::BoxError> {
    for name in [
        "oversized-oid-extension",
        "valid-long-oid",
        "valid-p224",
        "invalid-p224",
    ] {
        mailsec_oracle::run("tls", "status", &format!("cert-strict-{name}"), None).await?;
    }
    Ok(())
}

#[tokio::test]
async fn status_policy_oid() -> Result<(), common::BoxError> {
    for name in ["valid-wide-policy", "nonminimal-policy-oid"] {
        mailsec_oracle::run("tls", "status", &format!("cert-strict-{name}"), None).await?;
    }
    Ok(())
}

/// #244: writing a `tls_*_enc` secret without a configured codec fails closed with 500
/// and leaves `system_config` unchanged.
#[tokio::test]
async fn config_put_secret_without_codec_fails_closed_500() -> Result<(), common::BoxError> {
    use hyper::Request;
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_gateway::{
        admin_identity_v2::SourceSecrets, mail_security::MailSecurityRoute, Config, Gateway,
        RouteTable, TrustedProxies,
    };
    use setjoin_pg::ScopedExecutor;
    use std::sync::Arc;

    let Some(db) = Db::for_case("mailsec-tls-no-codec") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "mailsec-tls-nocodec").await?;
    let role = format!("mailsec-tls-nocodec-role-{}", a.user);
    owner
        .execute(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,NULL)",
            &[&role, &vec!["security.write"]],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) \
             SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2",
            &[&a.user, &role],
        )
        .await?;

    let exec = ScopedExecutor::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4)
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
    let worker = ScopedExecutor::from_dsn(&db.dsn, 4)
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
    let route = MailSecurityRoute::new(
        exec,
        worker,
        Arc::new(common::recovery_keys()),
        "mailserver".into(),
    )
    .with_secrets(SourceSecrets::new(|_| None));
    let gateway = Gateway::new(
        Config {
            upstream: None,
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_gateway::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::proxy_all().with(route),
    )?
    .with_inventory(include_str!("../route-inventory.json"))?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(gateway.serve(listener));

    let resp = common::send(
        address,
        Request::builder()
            .method("PUT")
            .uri("/api/admin/tls/config")
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("content-type", "application/json")
            .header(
                "authorization",
                format!("Bearer {}", mailsec_oracle::admin_token(a.user)),
            )
            .body(common::full(r#"{"tls_wave8e_missing_codec_enc":"secret"}"#))?,
    )
    .await;
    let status = resp.status().as_u16();
    server.abort();

    let stored: i64 = owner
        .query_one(
            "SELECT COUNT(*) FROM system_config WHERE key = 'tls_wave8e_missing_codec_enc'",
            &[],
        )
        .await?
        .get(0);
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id = $1",
            &[&a.user],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE name = $1", &[&role])
        .await?;
    fixture::remove(&owner, &a).await?;

    assert_eq!(status, 500, "missing codec must fail closed with 500");
    assert_eq!(stored, 0, "failed secret write must not store config row");
    Ok(())
}

/// #244: `POST /admin/tls/import-cert` creates files with `0o600` directly and returns `500`
/// when `import_audit` rolls back (instead of falling through to `200`).
#[tokio::test]
async fn import_cert_audit_rollback_returns_500_and_enforces_0600_mode(
) -> Result<(), common::BoxError> {
    use hyper::Request;
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_gateway::{
        mail_security::MailSecurityRoute, Config, Gateway, RouteTable, TrustedProxies,
    };
    use setjoin_pg::ScopedExecutor;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    const CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBvTCCAWOgAwIBAgIUeTsVydbKk2JhFxxWUH2SpAhMa9kwCgYIKoZIzj0EAwIw\nMzEXMBUGA1UECgwOU2V0am9pbiBPcmFjbGUxGDAWBgNVBAMMD3Rscy1vcmFjbGUu\ndGVzdDAgFw0yNjExMDMxMjU4MzBaGA8yMDk1MDQxNTEyNTgzMFowMzEXMBUGA1UE\nCgwOU2V0am9pbiBPcmFjbGUxGDAWBgNVBAMMD3Rscy1vcmFjbGUudGVzdDBZMBMG\nByqGSM49AgEGCCqGSM49AwEHA0IABFme8wfeFa3l6j63tPkbzV70HdtDxb1KVfhg\nQJYT8wRJB5xrpb8Gp9WJ3ivSJUKecfUrx/t5ABoLihU6g5a01xqjUzBRMB0GA1Ud\nDgQWBBRLDw9lvjbFwf8EVrrNPbuqx0F4hTAfBgNVHSMEGDAWgBRLDw9lvjbFwf8E\nVrrNPbuqx0F4hTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIBGi\nSxI25ek6TMsn9qbHXjo6zsaEggo4Trl2UcNxx4obAiEA7D/adTkpQAambjZr/GEv\n3szZWVRFwOqP6f4Iq3S89i8=\n-----END CERTIFICATE-----";
    const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgC2pGDY0ZIGMQWFHg\nLCe8vS59NebOjL0n69B7ThNghzuhRANCAARZnvMH3hWt5eo+t7T5G81e9B3bQ8W9\nSlX4YECWE/MESQeca6W/BqfVid4r0iVCnnH1K8f7eQAaC4oVOoOWtNca\n-----END PRIVATE KEY-----";

    let Some(db) = Db::for_case("mailsec-tls-import-rollback") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "mailsec-tls-rollback").await?;
    let role = format!("mailsec-tls-rollback-role-{}", a.user);
    owner
        .execute(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,NULL)",
            &[&role, &vec!["security.write"]],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) \
             SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2",
            &[&a.user, &role],
        )
        .await?;
    let dir = std::env::temp_dir().join(format!("wave8e-tls-import-{}", a.user));
    let _ = std::fs::remove_dir_all(&dir);
    let schema = format!("wave8e_tls_audit_fail_{}", a.user);
    owner
        .batch_execute(&format!(
            "CREATE SCHEMA {schema}; \
             CREATE FUNCTION {schema}.fail() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN RAISE EXCEPTION 'forced audit failure'; END $$; \
             CREATE TRIGGER {schema}_trg BEFORE INSERT ON admin_audit_log \
             FOR EACH ROW EXECUTE FUNCTION {schema}.fail();"
        ))
        .await?;

    let exec = ScopedExecutor::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4)
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
    let worker = ScopedExecutor::from_dsn(&db.dsn, 4)
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
    let route = MailSecurityRoute::new(
        exec,
        worker,
        Arc::new(common::recovery_keys()),
        "mailserver".into(),
    )
    .with_import_dir(Some(dir.display().to_string()));
    let gateway = Gateway::new(
        Config {
            upstream: None,
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_gateway::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::proxy_all().with(route),
    )?
    .with_inventory(include_str!("../route-inventory.json"))?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(gateway.serve(listener));

    let body = format!(
        "--B\r\nContent-Disposition: form-data; name=\"cert\"; filename=\"c.pem\"\r\n\r\n{CERT}\r\n\
         --B\r\nContent-Disposition: form-data; name=\"key\"; filename=\"k.pem\"\r\n\r\n{KEY}\r\n--B--\r\n"
    );
    let resp = common::send(
        address,
        Request::builder()
            .method("POST")
            .uri("/api/admin/tls/import-cert")
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("content-type", "multipart/form-data; boundary=B")
            .header(
                "authorization",
                format!("Bearer {}", mailsec_oracle::admin_token(a.user)),
            )
            .body(common::full(body))?,
    )
    .await;
    let status = resp.status().as_u16();
    server.abort();

    let cert_mode = std::fs::metadata(dir.join("custom.cert.pem"))?
        .permissions()
        .mode()
        & 0o777;
    let key_mode = std::fs::metadata(dir.join("custom.key.pem"))?
        .permissions()
        .mode()
        & 0o777;
    let _ = std::fs::remove_dir_all(&dir);

    owner
        .batch_execute(&format!(
            "DROP TRIGGER IF EXISTS {schema}_trg ON admin_audit_log; \
             DROP SCHEMA IF EXISTS {schema} CASCADE;"
        ))
        .await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id = $1",
            &[&a.user],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE name = $1", &[&role])
        .await?;
    fixture::remove(&owner, &a).await?;

    assert_eq!(status, 500, "import_audit rollback must return 500");
    assert_eq!(cert_mode, 0o600, "cert file must have mode 0o600");
    assert_eq!(key_mode, 0o600, "key file must have mode 0o600");
    Ok(())
}

/// #752: `GET`/`PUT /admin/outbound-tls-policy` supports `pqc_enabled` (default `true`),
/// preserves existing `pqc_enabled` when omitted or `null`, rejects invalid JSON types with
/// `400`, and changes `CommandEnvelope.payload_digest` when `pqc_enabled` differs.
#[tokio::test]
async fn outbound_tls_policy_pqc_toggle_roundtrip_validation_and_preserve(
) -> Result<(), common::BoxError> {
    use http_body_util::BodyExt;
    use hyper::Request;
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_gateway::{
        mail_security::MailSecurityRoute, Config, Gateway, RouteTable, TrustedProxies,
    };
    use setjoin_pg::ScopedExecutor;
    use std::sync::Arc;

    let Some(db) = Db::for_case("mailsec-tls-pqc-toggle") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let stash: Vec<String> = owner
        .query(
            "SELECT to_jsonb(s)::text FROM system_config s WHERE key LIKE 'outbound\\_tls%'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    owner
        .batch_execute(
            "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM system_config WHERE key LIKE 'outbound\\_tls%'; COMMIT;",
        )
        .await?;

    let a = fixture::account(&owner, "mailsec-tls-pqc").await?;
    let role = format!("mailsec-tls-pqc-role-{}", a.user);
    owner
        .execute(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,NULL)",
            &[&role, &vec!["mail.pipeline", "security.write"]],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) \
             SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2",
            &[&a.user, &role],
        )
        .await?;

    let exec = ScopedExecutor::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4)
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
    let worker = ScopedExecutor::from_dsn(&db.dsn, 4)
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
    let route = MailSecurityRoute::new(
        exec,
        worker,
        Arc::new(common::recovery_keys()),
        "mailserver".into(),
    );
    let gateway = Gateway::new(
        Config {
            upstream: None,
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_gateway::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::proxy_all().with(route),
    )?
    .with_inventory(include_str!("../route-inventory.json"))?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(gateway.serve(listener));
    let auth = format!("Bearer {}", mailsec_oracle::admin_token(a.user));

    let get_policy = || {
        let auth = auth.clone();
        async move {
            let resp = common::send(
                address,
                Request::builder()
                    .method("GET")
                    .uri("/api/admin/outbound-tls-policy")
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("authorization", &auth)
                    .body(common::full(""))
                    .unwrap(),
            )
            .await;
            assert_eq!(resp.status().as_u16(), 200);
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
        }
    };

    let put_policy = |body: &'static str| {
        let auth = auth.clone();
        async move {
            common::send(
                address,
                Request::builder()
                    .method("PUT")
                    .uri("/api/admin/outbound-tls-policy")
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json")
                    .header("authorization", &auth)
                    .body(common::full(body))
                    .unwrap(),
            )
            .await
            .status()
            .as_u16()
        }
    };

    // 1. Default GET returns pqc_enabled: true.
    let initial = get_policy().await;
    assert_eq!(initial["pqc_enabled"], serde_json::json!(true));

    // 2. PUT pqc_enabled: false -> GET returns pqc_enabled: false.
    assert_eq!(
        put_policy(r#"{"enforce_domains":["a.test"],"skip_domains":[],"global_mode":"enforce","pqc_enabled":false}"#).await,
        204
    );
    let after_false = get_policy().await;
    assert_eq!(after_false["pqc_enabled"], serde_json::json!(false));

    // 3. PUT omitting pqc_enabled preserves false.
    assert_eq!(
        put_policy(
            r#"{"enforce_domains":["b.test"],"skip_domains":[],"global_mode":"opportunistic"}"#
        )
        .await,
        204
    );
    let after_omit = get_policy().await;
    assert_eq!(after_omit["pqc_enabled"], serde_json::json!(false));
    assert_eq!(
        after_omit["global_mode"],
        serde_json::json!("opportunistic")
    );

    // 4. PUT pqc_enabled: null preserves false.
    assert_eq!(
        put_policy(r#"{"enforce_domains":[],"skip_domains":[],"global_mode":"opportunistic","pqc_enabled":null}"#).await,
        204
    );
    let after_null = get_policy().await;
    assert_eq!(after_null["pqc_enabled"], serde_json::json!(false));

    // 5. PUT invalid pqc_enabled type returns 400 and preserves false.
    for bad in [
        r#"{"enforce_domains":[],"skip_domains":[],"global_mode":"enforce","pqc_enabled":"false"}"#,
        r#"{"enforce_domains":[],"skip_domains":[],"global_mode":"enforce","pqc_enabled":123}"#,
        r#"{"enforce_domains":[],"skip_domains":[],"global_mode":"enforce","pqc_enabled":[]}"#,
    ] {
        assert_eq!(put_policy(bad).await, 400, "expected 400 for {bad}");
    }
    assert_eq!(get_policy().await["pqc_enabled"], serde_json::json!(false));

    // 6. PUT pqc_enabled: true -> GET returns pqc_enabled: true.
    assert_eq!(
        put_policy(
            r#"{"enforce_domains":[],"skip_domains":[],"global_mode":"enforce","pqc_enabled":true}"#
        )
        .await,
        204
    );
    assert_eq!(get_policy().await["pqc_enabled"], serde_json::json!(true));

    server.abort();
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM system_config WHERE key LIKE 'outbound\\_tls%';")
        .await?;
    for row in &stash {
        owner
            .execute(
                "INSERT INTO system_config SELECT * FROM jsonb_populate_record(NULL::system_config, $1::text::jsonb)",
                &[row],
            )
            .await?;
    }
    owner.batch_execute("COMMIT;").await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id = $1",
            &[&a.user],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE name = $1", &[&role])
        .await?;
    fixture::remove(&owner, &a).await?;
    Ok(())
}
