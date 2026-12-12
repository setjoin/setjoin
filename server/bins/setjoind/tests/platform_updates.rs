//! F08 slice `updates-deploy`, group `updates`: upgrade history and client update
//! management, replayed without a Go upstream.
use crate::common;
use crate::platform_oracle;
macro_rules! case {
    ($name:ident, $action:literal, $kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            platform_oracle::updates::run($action, $kind, None).await
        }
    };
}

case!(history_success, "updates-history", "success");
case!(history_empty, "updates-history", "empty");
case!(history_denied, "updates-history", "denied");
case!(history_scoped, "updates-history", "scoped");
case!(history_ignored_query, "updates-history", "ignored-query");
case!(history_null_downtime, "updates-history", "null-downtime");
case!(
    history_status_mutant,
    "updates-history",
    "success-status-mutant"
);

case!(summary_success, "updates-summary", "success");
case!(summary_empty, "updates-summary", "empty");
case!(summary_denied, "updates-summary", "denied");
case!(summary_scoped, "updates-summary", "scoped");
case!(summary_ignored_query, "updates-summary", "ignored-query");
case!(summary_null_platform, "updates-summary", "null-platform");
case!(
    summary_status_mutant,
    "updates-summary",
    "success-status-mutant"
);

case!(devices_success, "updates-devices", "success");
case!(devices_empty, "updates-devices", "empty");
case!(devices_denied, "updates-devices", "denied");
case!(devices_scoped, "updates-devices", "scoped");
case!(devices_null_seen, "updates-devices", "null-seen");
case!(devices_null_name, "updates-devices", "null-name");
case!(devices_null_os, "updates-devices", "null-os");
case!(devices_paging, "updates-devices", "paging");
case!(devices_bad_paging, "updates-devices", "bad-paging");
case!(devices_big_limit, "updates-devices", "big-limit");
case!(devices_huge_offset, "updates-devices", "huge-offset");
case!(devices_ignored_query, "updates-devices", "ignored-query");
case!(
    devices_status_mutant,
    "updates-devices",
    "success-status-mutant"
);

case!(push_success, "updates-push", "success");
case!(push_repeat, "updates-push", "repeat");
case!(push_denied, "updates-push", "denied");
case!(push_scoped, "updates-push", "scoped");
case!(push_bad_json, "updates-push", "bad-json");
case!(push_bad_type, "updates-push", "bad-type");
case!(push_bad_float, "updates-push", "bad-float");
case!(push_empty_ids, "updates-push", "empty-ids");
case!(push_missing, "updates-push", "missing");
case!(push_null_body, "updates-push", "null-body");
case!(push_array_body, "updates-push", "array-body");
case!(push_empty_body, "updates-push", "empty-body");
case!(push_folded, "updates-push", "folded");
case!(push_unknown_key, "updates-push", "unknown-key");
case!(push_status_mutant, "updates-push", "success-status-mutant");

/// #238: `POST /admin/updates/push` must enqueue a durable `updates.push_notify` job in
/// `work_items` alongside `pg_notify('update_available', ...)`.
#[tokio::test]
async fn push_enqueues_durable_work_item() -> Result<(), common::BoxError> {
    use hyper::Request;
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_admin_adapters::platform_updates::PlatformUpdatesRoute;
    use setjoind::RouteTable;
    use std::sync::Arc;

    let Some(db) = Db::for_case("updates-push-durable-work-item") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let admin = fixture::account(&owner, "updpush-admin").await?;
    let role = format!("updpush-role-{}", admin.user);
    let perms = vec!["system.upgrade"];
    owner
        .execute(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,NULL)",
            &[&role, &perms],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2",
            &[&admin.user, &role],
        )
        .await?;
    let exec = common::patient_exec(&db.dsn, 4)?;
    let worker = common::patient_worker(&db.dsn, 4)?;
    let route =
        PlatformUpdatesRoute::new(exec, Arc::new(common::recovery_keys()), "mailserver".into())
            .with_worker(worker);
    let upstream = common::fake_upstream(|_| async {
        hyper::Response::builder()
            .status(502)
            .body(common::full("unexpected proxy"))
            .unwrap()
    })
    .await;
    let gw = common::gateway(upstream, "", RouteTable::proxy_all().with(route)).await;
    owner
        .batch_execute(
            "DELETE FROM work_items WHERE kind='updates.push_notify'; \
             DELETE FROM notify_intents WHERE channel='work' AND payload='updates.push_notify'",
        )
        .await?;
    let mut notify = db.listen("update_available").await?;
    let token = platform_oracle::admin_token(admin.user);
    let req = Request::builder()
        .method("POST")
        .uri("/api/admin/updates/push")
        .header("host", "mail.test")
        .header("origin", "http://mail.test")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(common::full(
            r#"{"device_ids":[101,202],"version":"2.4.0","message":"Security update"}"#,
        ))?;
    let resp = common::send(gw, req).await;
    assert_eq!(resp.status().as_u16(), 204);
    let row = owner
        .query_one(
            "SELECT payload::text FROM work_items WHERE kind='updates.push_notify' ORDER BY id DESC LIMIT 1",
            &[],
        )
        .await?;
    let payload: serde_json::Value = serde_json::from_str(&row.get::<_, String>(0))?;
    assert_eq!(payload["actor_id"], serde_json::json!(admin.user));
    assert_eq!(payload["device_ids"], serde_json::json!([101, 202]));
    assert_eq!(payload["version"], serde_json::json!("2.4.0"));
    assert_eq!(payload["message"], serde_json::json!("Security update"));
    assert_eq!(payload["count"], serde_json::json!(2));
    let events = notify.drain(&owner).await?;
    assert_eq!(events, vec!["2".to_owned()]);
    owner
        .batch_execute(
            "DELETE FROM work_items WHERE kind='updates.push_notify'; \
             DELETE FROM notify_intents WHERE channel='work' AND payload='updates.push_notify'",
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
    Ok(())
}
