//! Offline device administration, policy changes and self-service through the host.
use crate::common;
use crate::offline_oracle;
#[tokio::test]
async fn policies_success() -> Result<(), common::BoxError> {
    offline_oracle::run("policies", "success").await
}

#[tokio::test]
async fn governance_reads_success() -> Result<(), common::BoxError> {
    for action in ["policy", "enabled", "pending"] {
        offline_oracle::run(action, "success").await?;
    }
    Ok(())
}

#[tokio::test]
async fn policy_writes_success() -> Result<(), common::BoxError> {
    for action in ["create", "update", "delete"] {
        offline_oracle::run(action, "success").await?;
    }
    Ok(())
}

#[tokio::test]
async fn preview_success() -> Result<(), common::BoxError> {
    offline_oracle::run("preview", "success").await
}

#[tokio::test]
async fn device_admin_actions_success() -> Result<(), common::BoxError> {
    for action in ["approve", "deny", "revoke", "wipe"] {
        offline_oracle::run(action, "success").await?;
    }
    Ok(())
}

#[tokio::test]
async fn user_offline_success() -> Result<(), common::BoxError> {
    for action in ["size", "ack"] {
        offline_oracle::run(action, "success").await?;
    }
    Ok(())
}

macro_rules! case {
    ($name:ident,$action:literal,$kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            offline_oracle::run($action, $kind).await
        }
    };
}
case!(q_policies_success, "policies", "success");
case!(q_policies_foreign, "policies", "foreign");
case!(q_policies_invalid, "policies", "invalid");
case!(q_policies_denied, "policies", "denied");
case!(q_policies_empty, "policies", "empty");
case!(q_policies_head, "policies", "head");
case!(q_policy_success, "policy", "success");
case!(q_policy_foreign, "policy", "foreign");
case!(q_policy_invalid, "policy", "invalid");
case!(q_policy_denied, "policy", "denied");
case!(q_policy_missing, "policy", "missing");
case!(q_policy_head, "policy", "head");
case!(q_policy_plus_id, "policy", "plus-id");
case!(q_enabled_success, "enabled", "success");
case!(q_enabled_foreign, "enabled", "foreign");
case!(q_enabled_invalid, "enabled", "invalid");
case!(q_enabled_denied, "enabled", "denied");
case!(q_pending_success, "pending", "success");
case!(q_pending_foreign, "pending", "foreign");
case!(q_pending_invalid, "pending", "invalid");
case!(q_pending_denied, "pending", "denied");
case!(q_pending_populated, "pending", "populated");
case!(q_pending_head, "pending", "head");
case!(q_create_success, "create", "success");
case!(q_create_foreign, "create", "foreign");
case!(q_create_invalid, "create", "invalid");
case!(q_create_denied, "create", "denied");
case!(q_create_repeat, "create", "repeat");
case!(q_create_qos, "create", "qos");
case!(q_create_partial_qos, "create", "partial-qos");
case!(q_create_null, "create", "null");
case!(q_create_trailing, "create", "trailing");
case!(q_create_unknown_field, "create", "unknown-field");
case!(q_create_typed, "create", "typed");
case!(q_create_no_name, "create", "no-name");
case!(q_create_bad_scope, "create", "bad-scope");
case!(q_create_int32_overflow, "create", "int32-overflow");
case!(q_create_fraction, "create", "fraction");
case!(q_create_negative_days, "create", "negative-days");
case!(q_create_duplicate_null, "create", "duplicate-null");
case!(q_create_too_large, "create", "too-large");
case!(q_update_success, "update", "success");
case!(q_update_foreign, "update", "foreign");
case!(q_update_invalid, "update", "invalid");
case!(q_update_denied, "update", "denied");
case!(q_update_repeat, "update", "repeat");
case!(q_update_qos, "update", "qos");
case!(q_update_missing, "update", "missing");
case!(q_update_trailing, "update", "trailing");
case!(q_delete_success, "delete", "success");
case!(q_delete_foreign, "delete", "foreign");
case!(q_delete_invalid, "delete", "invalid");
case!(q_delete_denied, "delete", "denied");
case!(q_delete_repeat, "delete", "repeat");
case!(q_delete_last_global, "delete", "last-global");
case!(q_delete_missing, "delete", "missing");
// toggle cases removed (#762): feature.offline_mail retired.
case!(q_preview_success, "preview", "success");
case!(q_preview_foreign, "preview", "foreign");
case!(q_preview_invalid, "preview", "invalid");
case!(q_preview_denied, "preview", "denied");
case!(q_preview_repeat, "preview", "repeat");
case!(q_preview_missing, "preview", "missing");
case!(q_preview_bad_target, "preview", "bad-target");
case!(q_preview_bad_device, "preview", "bad-device");
case!(q_preview_trailing, "preview", "trailing");
case!(q_preview_unknown_field, "preview", "unknown-field");
case!(q_preview_typed, "preview", "typed");
case!(q_approve_success, "approve", "success");
case!(q_approve_foreign, "approve", "foreign");
case!(q_approve_invalid, "approve", "invalid");
case!(q_approve_denied, "approve", "denied");
case!(q_approve_repeat, "approve", "repeat");
case!(q_approve_rls, "approve", "rls");
case!(q_approve_approved, "approve", "approved");
case!(q_approve_missing, "approve", "missing");
case!(q_deny_success, "deny", "success");
case!(q_deny_foreign, "deny", "foreign");
case!(q_deny_invalid, "deny", "invalid");
case!(q_deny_denied, "deny", "denied");
case!(q_deny_repeat, "deny", "repeat");
case!(q_deny_rls, "deny", "rls");
case!(q_deny_approved, "deny", "approved");
case!(q_revoke_success, "revoke", "success");
case!(q_revoke_foreign, "revoke", "foreign");
case!(q_revoke_invalid, "revoke", "invalid");
case!(q_revoke_denied, "revoke", "denied");
case!(q_revoke_repeat, "revoke", "repeat");
case!(q_revoke_rls, "revoke", "rls");
case!(q_revoke_pending, "revoke", "pending");
case!(q_wipe_success, "wipe", "success");
case!(q_wipe_foreign, "wipe", "foreign");
case!(q_wipe_invalid, "wipe", "invalid");
case!(q_wipe_denied, "wipe", "denied");
case!(q_wipe_repeat, "wipe", "repeat");
case!(q_wipe_rls, "wipe", "rls");
case!(q_wipe_pending, "wipe", "pending");
case!(q_size_success, "size", "success");
case!(q_size_foreign, "size", "foreign");
case!(q_size_invalid, "size", "invalid");
case!(q_size_windows, "size", "windows");
case!(q_size_deleted, "size", "deleted");
case!(q_size_empty, "size", "empty");
case!(q_size_head, "size", "head");
case!(q_ack_success, "ack", "success");
case!(ack_body_at_limit, "ack", "at-limit");
case!(ack_body_over_limit, "ack", "over-limit");
case!(q_ack_foreign, "ack", "foreign");
case!(q_ack_invalid, "ack", "invalid");
case!(q_ack_repeat, "ack", "repeat");
case!(q_ack_rls, "ack", "rls");
case!(q_ack_missing, "ack", "missing");
case!(q_ack_negative_id, "ack", "negative-id");
case!(q_ack_zero_id, "ack", "zero-id");
case!(q_ack_typed, "ack", "typed");
case!(q_ack_trailing, "ack", "trailing");
case!(q_ack_spoofed_owner, "ack", "spoofed-owner");
case!(fault_policies_read_error, "policies", "read-error");
case!(fault_policy_read_error, "policy", "read-error");
case!(fault_pending_read_error, "pending", "read-error");
case!(fault_preview_read_error, "preview", "read-error");
case!(fault_create_write_error, "create", "write-error");
case!(fault_create_audit_error, "create", "audit-error");
case!(fault_create_notify_error, "create", "notify-error");
case!(fault_approve_audit_error, "approve", "audit-error");
case!(fault_approve_notify_error, "approve", "notify-error");
case!(fault_ack_audit_error, "ack", "audit-error");
case!(fault_ack_notify_error, "ack", "notify-error");
case!(no_audit_mutant, "create", "no-audit");
case!(no_notify_mutant, "create", "no-notify");
case!(no_tenant_filter_mutant, "ack", "both-actors");
case!(double_bump_mutant, "create", "double-bump");
case!(commit_create_before, "create", "commit-before");
case!(commit_create_after, "create", "commit-after");
case!(commit_wipe_before, "wipe", "commit-before");
case!(commit_wipe_after, "wipe", "commit-after");
case!(commit_ack_before, "ack", "commit-before");
case!(commit_ack_after, "ack", "commit-after");

case!(q_policies_large, "policies", "large");
case!(q_policies_large_head, "policies", "large-head");

// fault_enabled_read_error & q_toggle_unbounded removed (#762): feature.offline_mail retired.
case!(fault_size_read_error, "size", "read-error");

#[tokio::test]
async fn put_admin_offline_enabled_returns_410_retired() -> Result<(), common::BoxError> {
    let Some(db) = setjoin_conformance::harness::Db::for_case("offline-toggle-retired-762") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = setjoin_conformance::fixture::account(&owner, "off410-admin").await?;
    let rg_id: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name, permissions, domain_scope) \
             VALUES($1, ARRAY['mail.offline_policy'], NULL) RETURNING id",
            &[&format!("off410-rg-{}", a.user)],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id, role_group_id, granted_by) VALUES($1, $2, $1)",
            &[&a.user, &rg_id],
        )
        .await?;

    let app_dsn = db.app.as_deref().unwrap_or(&db.dsn);
    let exec = setjoin_pg::AppPool::from_dsn(app_dsn, 2)?;
    let worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 2)?;
    let route = setjoin_admin_adapters::offline::OfflineRoute {
        tx_factory: common::tx_factory_with(&exec, &worker),
        exec,
        worker,
        keys: std::sync::Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
    };

    let gateway = setjoind::Gateway::new(
        setjoind::Config {
            trusted_proxies: setjoin_http_adapters::TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        setjoind::RouteTable::default().with(route),
    )?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(gateway.serve(listener));
    let response = common::send(
        address,
        hyper::Request::put("/api/admin/offline/enabled")
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("x-request-id", "offline-retired")
            .header("content-type", "application/json")
            .header(
                "authorization",
                format!("Bearer {}", offline_oracle::admin_token(a.user)),
            )
            .body(common::full(r#"{"enabled":true}"#))?,
    )
    .await;
    server.abort();
    let result = crate::calendar_mail_checks::Reply::read(response)
        .await
        .json(
            "offline-retired",
            410,
            &setjoin_conformance::check::problem(410, "", "offline master switch retired"),
            &[],
        );
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id = $1",
            &[&a.user],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id = $1", &[&rg_id])
        .await?;
    setjoin_conformance::fixture::remove(&owner, &a).await?;

    result
}
