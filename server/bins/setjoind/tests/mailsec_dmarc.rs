//! F06 slice `dmarc`: live HTTP and database behavior.
use crate::common;
use crate::mailsec_oracle;
macro_rules! case {
    ($name:ident, $action:literal, $kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            mailsec_oracle::run("dmarc", $action, $kind, None).await
        }
    };
}

case!(live_success, "live", "success");
case!(live_empty, "live", "empty");
case!(live_denied, "live", "denied");
case!(live_scoped, "live", "scoped");
case!(live_ignored_query, "live", "ignored-query");

case!(failures_success, "failures", "success");
case!(failures_empty, "failures", "empty");
case!(failures_denied, "failures", "denied");
case!(failures_scoped, "failures", "scoped");
case!(failures_limit, "failures", "limit");
case!(failures_bad_limit, "failures", "bad-limit");
case!(failures_big_limit, "failures", "big-limit");
case!(failures_zero_limit, "failures", "zero-limit");
case!(failures_negative_limit, "failures", "negative-limit");

case!(trend_success, "trend", "success");
case!(trend_empty, "trend", "empty");
case!(trend_denied, "trend", "denied");
case!(trend_scoped, "trend", "scoped");
case!(trend_ignored_query, "trend", "ignored-query");

case!(auth_log_success, "auth-log", "success");
case!(auth_log_empty, "auth-log", "empty");
case!(auth_log_denied, "auth-log", "denied");
case!(auth_log_scoped, "auth-log", "scoped");
case!(auth_log_provider, "auth-log", "provider");
case!(auth_log_event, "auth-log", "event");
case!(auth_log_provider_all, "auth-log", "provider-all");
case!(auth_log_since, "auth-log", "since");
case!(auth_log_bad_since, "auth-log", "bad-since");
case!(auth_log_email, "auth-log", "email");
case!(auth_log_email_like, "auth-log", "email-like");
case!(auth_log_limit, "auth-log", "limit");
case!(auth_log_zero_limit, "auth-log", "zero-limit");
case!(auth_log_bad_limit, "auth-log", "bad-limit");
case!(auth_log_negative_limit, "auth-log", "negative-limit");
case!(auth_log_combined, "auth-log", "combined");
case!(auth_log_no_match, "auth-log", "no-match");

/// Regression for #245: rows written by `RecordDMARCResult` have `begin_time = today 00:00Z`
/// and `end_time = tomorrow 00:00Z`, and MUST be counted by `GET /admin/dmarc/live`
/// while yesterday's closed rows (`end_time = today 00:00Z`) are excluded.
#[tokio::test]
async fn live_counts_todays_active_record_dmarc_result_window() -> Result<(), common::BoxError> {
    use hyper::Request;
    use serde_json::{json, Value};
    use setjoin_admin_adapters::mail_security::MailSecurityRoute;
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_http_adapters::TrustedProxies;
    use setjoind::{Config, Gateway, RouteTable};
    use std::sync::Arc;
    use std::time::Duration;

    let Some(db) = Db::for_case("dmarc-live-today-window") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "dmarc245-live").await?;
    let domain: String = owner
        .query_one("SELECT name FROM domains WHERE id=$1", &[&a.domain])
        .await?
        .get(0);
    let role = format!("dmarc245-role-{}", a.user);
    owner
        .execute(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,NULL)",
            &[&role, &vec!["mail.pipeline"]],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) \
             SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2",
            &[&a.user, &role],
        )
        .await?;
    let stash: Vec<String> = owner
        .query("SELECT to_jsonb(r)::text FROM dmarc_reports r", &[])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    owner
        .batch_execute(
            "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM dmarc_reports; COMMIT;",
        )
        .await?;
    let result = async {
        // Seed today's active window (as written by RecordDMARCResult: begin=today, end=tomorrow)
        // AND yesterday's closed window (begin=yesterday, end=today).
        owner
            .execute(
                "INSERT INTO dmarc_reports \
                 (domain, report_uri, begin_time, end_time, total_count, count_none, count_pass, count_fail, count_temperror, count_permperror, policy_domain, policy_pct) \
                 VALUES \
                 ($1, 'mailto:rua@today.test', \
                  (date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'), \
                  ((date_trunc('day', now() AT TIME ZONE 'UTC') + interval '1 day') AT TIME ZONE 'UTC'), \
                  9, 1, 5, 2, 1, 0, $1, 100), \
                 ($1, 'mailto:rua@yesterday.test', \
                  ((date_trunc('day', now() AT TIME ZONE 'UTC') - interval '1 day') AT TIME ZONE 'UTC'), \
                  (date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'), \
                  99, 9, 40, 40, 10, 0, $1, 100)",
                &[&domain],
            )
            .await?;
        let route = MailSecurityRoute::new(
            common::patient_exec(db.app_dsn(), 2)?,
            common::patient_worker(db.worker_dsn(), 2)?,
            Arc::new(common::recovery_keys()),
            "mailserver".into(),
        );
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: Duration::from_secs(30),
                edge_limit: None,
            },
            RouteTable::default().with(route),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let token = common::recovery_token_with(a.user, json!({"admin": true}));
        let req = Request::builder()
            .method("GET")
            .uri(format!("http://{addr}/api/admin/dmarc/live"))
            .header("authorization", format!("Bearer {token}"))
            .body(common::full(""))?;
        let resp = common::send(addr, req).await;
        let status = resp.status().as_u16();
        let body = String::from_utf8(common::body_bytes(resp).await.to_vec())?;
        server.abort();
        let _ = server.await;
        assert_eq!(status, 200, "unexpected status: {body}");
        let doc: Value = serde_json::from_str(&body)?;
        assert_eq!(doc["pass"], 5, "expected today's pass=5, got {doc}");
        assert_eq!(doc["fail"], 2, "expected today's fail=2, got {doc}");
        assert_eq!(doc["none"], 1, "expected today's none=1, got {doc}");
        assert_eq!(doc["temperror"], 1, "expected today's temperror=1, got {doc}");
        let by_domain = doc["byDomain"].as_array().ok_or("expected non-null byDomain")?;
        assert_eq!(by_domain.len(), 1);
        assert_eq!(by_domain[0]["domain"], domain);
        assert_eq!(by_domain[0]["pass"], 5);
        assert_eq!(by_domain[0]["fail"], 2);
        Ok::<_, common::BoxError>(())
    }
    .await;
    owner
        .batch_execute(
            "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM dmarc_reports; COMMIT;",
        )
        .await?;
    for row in &stash {
        owner
            .execute(
                "INSERT INTO dmarc_reports SELECT * FROM jsonb_populate_record(NULL::dmarc_reports, $1::text::jsonb)",
                &[row],
            )
            .await?;
    }
    owner
        .execute(
            "UPDATE admin_role_assignments SET expires_at=now()-interval '1 hour' WHERE role_group_id=(SELECT id FROM admin_role_groups WHERE name=$1)",
            &[&role],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=(SELECT id FROM admin_role_groups WHERE name=$1)",
            &[&role],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE name=$1", &[&role])
        .await?;
    fixture::remove(&owner, &a).await?;
    result
}

#[tokio::test]
async fn live_requires_complete_read() -> Result<(), common::BoxError> {
    mailsec_oracle::run("dmarc", "live", "success", Some("read-lock")).await
}

#[tokio::test]
async fn trend_requires_complete_read() -> Result<(), common::BoxError> {
    mailsec_oracle::run("dmarc", "trend", "success", Some("read-lock")).await
}
