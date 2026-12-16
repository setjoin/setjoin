//! Live platform monitor contracts through the HTTP host and PostgreSQL.
use crate::common;
use crate::platform_oracle;
macro_rules! case {
    ($name:ident, $action:literal, $kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            platform_oracle::terms::run($action, $kind).await
        }
    };
}

case!(live_success, "monitor-live", "success");
case!(live_denied, "monitor-live", "denied");
case!(live_scoped, "monitor-live", "scoped");
case!(live_empty_db, "monitor-live", "empty-db");
case!(live_sections_dmarc, "monitor-live", "sections-dmarc");
case!(live_sections_queue, "monitor-live", "sections-queue");
case!(
    live_sections_quarantine,
    "monitor-live",
    "sections-quarantine"
);
case!(live_sections_volume, "monitor-live", "sections-volume");
case!(live_sections_threats, "monitor-live", "sections-threats");
case!(live_sections_system, "monitor-live", "sections-system");
case!(live_sections_two, "monitor-live", "sections-two");
case!(
    live_sections_substring,
    "monitor-live",
    "sections-substring"
);
case!(live_sections_unknown, "monitor-live", "sections-unknown");
case!(live_sections_case, "monitor-live", "sections-case");
case!(live_sections_empty, "monitor-live", "sections-empty");
case!(live_sections_repeated, "monitor-live", "sections-repeated");
case!(live_ignored_query, "monitor-live", "ignored-query");

case!(summary_success, "reports-summary", "success");
case!(summary_denied, "reports-summary", "denied");
case!(summary_scoped, "reports-summary", "scoped");
case!(summary_empty, "reports-summary", "empty");
case!(summary_days_1, "reports-summary", "days-1");
case!(summary_days_2, "reports-summary", "days-2");
case!(summary_days_3, "reports-summary", "days-3");
case!(summary_days_90, "reports-summary", "days-90");
case!(summary_days_91, "reports-summary", "days-91");
case!(summary_days_0, "reports-summary", "days-0");
case!(summary_days_negative, "reports-summary", "days-negative");
case!(summary_days_bad, "reports-summary", "days-bad");
case!(summary_days_float, "reports-summary", "days-float");
case!(summary_days_plus, "reports-summary", "days-plus");
case!(summary_days_padded, "reports-summary", "days-padded");
case!(summary_days_huge, "reports-summary", "days-huge");
case!(summary_days_empty, "reports-summary", "days-empty");
case!(summary_days_space, "reports-summary", "days-space");
case!(summary_days_repeated, "reports-summary", "days-repeated");
case!(summary_ignored_query, "reports-summary", "ignored-query");

/// #243: `GET /admin/monitor/live?sections=threats` must report real 24h `authFailures`
/// (from `auth_event_log` `login_failed`) and `rblBlocks` (from `message_trace` `spam_filtered`
/// and `messages.spam_headers` `RBL_*` entries) instead of always returning 0.
#[tokio::test]
async fn threats_live_reports_nonzero_auth_failures_and_rbl_blocks() -> Result<(), common::BoxError>
{
    use hyper::Request;
    use setjoin_admin_adapters::platform_terms::PlatformTermsRoute;
    use setjoin_conformance::{fixture, harness::Db};
    use setjoind::RouteTable;
    use std::sync::Arc;

    let _serial = platform_oracle::SERIAL.lock().await;
    let Some(db) = Db::for_case("monitor-threats-nonzero-243") else {
        return Err("dedicated monitor database required".into());
    };
    let owner = db.connect().await?;
    let admin = fixture::account(&owner, "mon243-admin").await?;
    let role = format!("mon243-role-{}", admin.user);
    let perms = vec!["domains.read"];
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
            &[&admin.user, &role],
        )
        .await?;

    let result: Result<(), common::BoxError> = async {
        // Clear prior test rows and seed recent (<24h) + stale (>24h) threat events.
        owner
            .batch_execute(
                "DELETE FROM auth_event_log WHERE email LIKE 'mon243-%'; \
                 DELETE FROM message_trace WHERE message_id LIKE 'mon243-%'",
            )
            .await?;
        owner
            .batch_execute(
                "INSERT INTO auth_event_log(event,provider,email,occurred_at) VALUES \
                 ('login_failed','bcrypt','mon243-a@x.test',now() - interval '1 hour'), \
                 ('login_failed','basic','mon243-b@x.test',now() - interval '2 hours'), \
                 ('login','bcrypt','mon243-ok@x.test',now() - interval '1 hour'), \
                 ('login_failed','bcrypt','mon243-old@x.test',now() - interval '48 hours'); \
                 INSERT INTO message_trace(message_id,event,from_addr,rcpt_addr,occurred_at) VALUES \
                 ('mon243-s1','spam_filtered','s@bad.test','u@ok.test',now() - interval '1 hour'), \
                 ('mon243-s2','spam_filtered','s@bad.test','u@ok.test',now() - interval '3 hours'), \
                 ('mon243-r1','received','a@ok.test','u@ok.test',now() - interval '1 hour'), \
                 ('mon243-old','spam_filtered','s@bad.test','u@ok.test',now() - interval '48 hours')",
            )
            .await?;
        owner
            .execute(
                "UPDATE messages SET spam_headers = '[\"RBL_zen.spamhaus.org\",\"HTML_ONLY\"]'::jsonb \
                 WHERE id = $1",
                &[&admin.inbox_only],
            )
            .await?;

        let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 4)?;
        let worker = common::patient_worker(db.worker_dsn(), 4)?;
        let route =
            PlatformTermsRoute::new(exec, Arc::new(common::recovery_keys()), "mailserver".into())
                .with_worker(worker);
        let upstream = common::fake_upstream(|_| async {
            hyper::Response::builder()
                .status(502)
                .body(common::full("unexpected proxy"))
                .unwrap()
        })
        .await;
        let gw = common::gateway(upstream, "", RouteTable::default().with(route)).await;
        let token = platform_oracle::admin_token(admin.user);

        let req = Request::builder()
            .method("GET")
            .uri("/api/admin/monitor/live?sections=threats")
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("authorization", format!("Bearer {token}"))
            .body(common::full(""))?;
        let resp = common::send(gw, req).await;
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = serde_json::from_slice(&common::body_bytes(resp).await)?;
        assert_eq!(body["threats"]["authFailures"], serde_json::json!(2));
        assert_eq!(body["threats"]["rblBlocks"], serde_json::json!(3));
        Ok(())
    }
    .await;

    owner
        .batch_execute(
            "DELETE FROM auth_event_log WHERE email LIKE 'mon243-%'; \
             DELETE FROM message_trace WHERE message_id LIKE 'mon243-%'",
        )
        .await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=$1",
            &[&admin.user],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE name=$1", &[&role])
        .await?;
    common::remove_blob_account(&owner, &admin).await?;
    result
}

case!(
    live_failed_domain_policy,
    "monitor-live",
    "failed-domain-policy"
);
case!(live_failed_queue, "monitor-live", "failed-queue");
case!(
    reports_failed_rule_names,
    "reports-summary",
    "failed-rule-names"
);
