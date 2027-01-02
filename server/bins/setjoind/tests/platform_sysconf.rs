//! Platform administration through the HTTP host and PostgreSQL.
use crate::common;
use crate::platform_oracle;
macro_rules! case {
    ($name:ident, $action:literal, $kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            platform_oracle::run($action, $kind).await
        }
    };
}

case!(wget_success, "welcome-get", "success");
case!(wget_shell, "welcome-get", "shell");
case!(wget_denied, "welcome-get", "denied");
case!(wget_scoped, "welcome-get", "scoped");
case!(wget_ignored_query, "welcome-get", "ignored-query");

case!(wput_success, "welcome-put", "success");
case!(wput_repeat, "welcome-put", "repeat");
case!(wput_full, "welcome-put", "full");
case!(wput_folded, "welcome-put", "folded");
case!(wput_bad_default, "welcome-put", "bad-default");
case!(wput_no_en, "welcome-put", "no-en");
case!(wput_empty_subject, "welcome-put", "empty-subject");
case!(wput_empty_text, "welcome-put", "empty-text");
case!(wput_unknown_locale, "welcome-put", "unknown-locale");
case!(wput_null_locales, "welcome-put", "null-locales");
case!(wput_bad_json, "welcome-put", "bad-json");
case!(wput_array, "welcome-put", "array");
case!(wput_typed, "welcome-put", "typed");
case!(wput_oversize, "welcome-put", "oversize");
case!(wput_denied, "welcome-put", "denied");
case!(wput_scoped, "welcome-put", "scoped");

case!(wtest_success, "welcome-test", "success");
case!(wtest_repeat, "welcome-test", "repeat");
case!(wtest_placeholders, "welcome-test", "placeholders");
case!(wtest_folded, "welcome-test", "folded");
case!(wtest_no_subject, "welcome-test", "no-subject");
case!(wtest_no_text, "welcome-test", "no-text");
case!(wtest_bad_json, "welcome-test", "bad-json");
case!(wtest_typed, "welcome-test", "typed");
case!(wtest_oversize, "welcome-test", "oversize");
case!(wtest_denied, "welcome-test", "denied");

// The welcome test requires an organization-wide grant. A domain grant with the
// right permission must be denied before delivery, even with a valid template.
#[tokio::test]
async fn wtest_scoped() -> Result<(), common::BoxError> {
    use common::admin_cases as admin;
    use hyper::Request;
    use setjoin_admin_adapters::platform::PlatformRoute;
    use setjoin_conformance::{check, fixture, harness::Db};
    use setjoin_http_adapters::TrustedProxies;
    use setjoind::{Config, Gateway, RouteTable};
    use std::sync::Arc;

    const PATH: &str = "/admin/system/welcome-email/test";
    const STATE: &str = "SELECT jsonb_build_array( \
        (SELECT jsonb_agg(m ORDER BY id, received_at) FROM messages m \
         WHERE mailbox_id IN ($1,$2)), \
        (SELECT jsonb_agg(c ORDER BY key) FROM system_config c), \
        (SELECT jsonb_agg(b ORDER BY id) FROM backup_runs b))::text";
    let _serial = platform_oracle::SERIAL.lock().await;
    let db = Db::for_case("welcome-test-scoped").ok_or("dedicated test DB required")?;
    let owner = db.connect().await?;
    let app =
        common::patient_exec(db.app_dsn(), 4)?.with_audit_keys("22".repeat(32), String::new());
    let worker =
        common::patient_worker(db.worker_dsn(), 4)?.with_audit_keys("22".repeat(32), String::new());
    let route = PlatformRoute::new(app, Arc::new(common::recovery_keys()), "mailserver".into())
        .with_worker(worker);
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::default().with(route),
    )?;
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let a = fixture::account(&owner, "plat1-admin").await?;
    let b = fixture::account(&owner, "plat1-other").await?;
    let role = format!("welcome-scoped-{}", a.user);
    let server = tokio::spawn(gateway.serve(listener));
    let mut audit_ids = Vec::<i64>::new();
    let result = async {
        owner
            .execute(
                "WITH grant_group AS (INSERT INTO admin_role_groups(name,permissions,domain_scope) \
                 VALUES ($1,ARRAY['system.config'],$2) RETURNING id) \
                 INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) \
                 SELECT $3,id,$3,false FROM grant_group",
                &[&role, &b.domain, &a.user],
            )
            .await?;
        let mut listeners = Vec::new();
        for channel in [
            "backup_run",
            "config_changed",
            "mailbox_state",
            "mail_deliver",
            "jmap_state",
        ] {
            listeners.push(db.listen(channel).await?);
        }
        let snapshot = async || -> Result<String, common::BoxError> {
            Ok(owner
                .query_one(STATE, &[&a.mailbox, &b.mailbox])
                .await?
                .try_get(0)?)
        };
        let before = snapshot().await?;
        let receipts = common::operation_receipts(&owner).await?;
        let started = admin::Window::open(&db, &owner).await?;
        let request = Request::post(format!("/api{PATH}"))
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("content-type", "application/json")
            .header("x-request-id", admin::REQUEST)
            .header("x-audit-reason", "operator request")
            .header(
                "authorization",
                format!("Bearer {}", platform_oracle::admin_token(a.user)),
            )
            .body(common::full(
                r#"{"subject":"Test {{DisplayName}}","body_text":"Body {{Email}}"}"#,
            ))?;
        let reply = admin::Reply::read(common::send(address, request).await).await?;
        let window = started.collect().await?;
        audit_ids.extend(window.audits.iter().filter_map(|row| row["id"].as_i64()));
        reply.problem(&check::problem(403, "", "Forbidden"))?;
        let permission = format!(
            "system.config (domain-scoped principal; org-wide-only surface, domain={})",
            b.domain
        );
        window.verify(&[admin::denied(PATH, &permission)], &[])?;
        for listener in &mut listeners {
            if !listener.drain(&owner).await?.is_empty() {
                return Err("denied welcome request sent a notification".into());
            }
        }
        if snapshot().await? != before || common::operation_receipts(&owner).await? != receipts {
            return Err("denied welcome request changed persisted state".into());
        }
        let metrics = Request::get("/_gateway/metrics").body(common::full(""))?;
        let body = common::body_bytes(common::send(address, metrics).await).await;
        if !setjoin_conformance::active_metrics(std::str::from_utf8(&body)?) {
            return Err("invalid host metrics".into());
        }
        Ok(())
    }
    .await;
    server.abort();
    let _ = server.await;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=$1",
            &[&a.user],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE name=$1", &[&role])
        .await?;
    for account in [&a, &b] {
        common::remove_blob_account(&owner, account).await?;
    }
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
        .await?;
    owner
        .execute(
            "DELETE FROM admin_audit_log WHERE id=ANY($1) AND action='console.denied' AND notes=$2",
            &[&audit_ids, &PATH],
        )
        .await?;
    owner.batch_execute("COMMIT").await?;
    result
}

case!(jget_success, "jit-get", "success");
case!(jget_defaults, "jit-get", "defaults");
case!(jget_denied, "jit-get", "denied");
case!(jget_scoped, "jit-get", "scoped");
case!(jget_ignored_query, "jit-get", "ignored-query");

case!(jput_success, "jit-put", "success");
case!(jput_repeat, "jit-put", "repeat");
case!(jput_no_justification, "jit-put", "no-justification");
case!(jput_folded, "jit-put", "folded");
case!(jput_zero, "jit-put", "zero");
case!(jput_negative, "jit-put", "negative");
case!(jput_bad_json, "jit-put", "bad-json");
case!(jput_overflow, "jit-put", "overflow");
case!(jput_typed, "jit-put", "typed");
case!(jput_float, "jit-put", "float");
case!(jput_oversize, "jit-put", "oversize");
case!(jput_denied, "jit-put", "denied");
case!(jput_scoped, "jit-put", "scoped");

case!(alist_success, "auth-list", "success");
case!(alist_denied, "auth-list", "denied");
case!(alist_scoped, "auth-list", "scoped");
case!(alist_ignored_query, "auth-list", "ignored-query");

case!(aupd_success, "auth-update", "success");
case!(aupd_repeat, "auth-update", "repeat");
case!(aupd_priority, "auth-update", "priority");
case!(aupd_config, "auth-update", "config");
case!(aupd_config_null, "auth-update", "config-null");
case!(aupd_all, "auth-update", "all");
case!(aupd_folded, "auth-update", "folded");
case!(aupd_empty, "auth-update", "empty");
case!(aupd_null_fields, "auth-update", "null-fields");
case!(aupd_bad_json, "auth-update", "bad-json");
case!(aupd_typed, "auth-update", "typed");
case!(aupd_overflow, "auth-update", "overflow");
case!(aupd_float, "auth-update", "float");
case!(aupd_missing_slug, "auth-update", "missing-slug");
case!(aupd_denied, "auth-update", "denied");
case!(aupd_scoped, "auth-update", "scoped");
case!(wput_localized, "welcome-put", "localized");
case!(aupd_nested_duplicate, "auth-update", "duplicate-config");
