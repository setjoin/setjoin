//! Retired maintenance and upgrade endpoints.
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

case!(
    auto_update_get_success,
    "retired-auto-update-get",
    "success"
);
case!(auto_update_get_denied, "retired-auto-update-get", "denied");
case!(auto_update_get_scoped, "retired-auto-update-get", "scoped");
case!(
    auto_update_get_ignored_query,
    "retired-auto-update-get",
    "ignored-query"
);
case!(
    auto_update_get_language,
    "retired-auto-update-get",
    "accept-language"
);
case!(
    auto_update_get_rejects_invalid_url,
    "retired-auto-update-get",
    "invalid-encoding"
);

case!(
    auto_update_put_success,
    "retired-auto-update-put",
    "success"
);
case!(auto_update_put_denied, "retired-auto-update-put", "denied");
case!(auto_update_put_body, "retired-auto-update-put", "body");
case!(
    auto_update_put_rejects_invalid_url,
    "retired-auto-update-put",
    "invalid-encoding"
);

case!(
    maintenance_get_success,
    "retired-maintenance-get",
    "success"
);
case!(maintenance_get_denied, "retired-maintenance-get", "denied");
case!(
    maintenance_get_ignored_query,
    "retired-maintenance-get",
    "ignored-query"
);
case!(
    maintenance_get_rejects_invalid_url,
    "retired-maintenance-get",
    "invalid-encoding"
);

case!(
    maintenance_put_success,
    "retired-maintenance-put",
    "success"
);
case!(maintenance_put_denied, "retired-maintenance-put", "denied");
case!(maintenance_put_body, "retired-maintenance-put", "body");
case!(
    maintenance_put_rejects_invalid_url,
    "retired-maintenance-put",
    "invalid-encoding"
);

case!(upgrade_check_success, "retired-upgrade-check", "success");
case!(upgrade_check_denied, "retired-upgrade-check", "denied");
case!(upgrade_check_body, "retired-upgrade-check", "body");
case!(
    upgrade_check_rejects_invalid_url,
    "retired-upgrade-check",
    "invalid-encoding"
);

case!(upgrade_apply_success, "retired-upgrade-apply", "success");
case!(upgrade_apply_denied, "retired-upgrade-apply", "denied");
case!(upgrade_apply_body, "retired-upgrade-apply", "body");
case!(
    upgrade_apply_rejects_invalid_url,
    "retired-upgrade-apply",
    "invalid-encoding"
);

case!(
    upgrade_rollback_success,
    "retired-upgrade-rollback",
    "success"
);
case!(
    upgrade_rollback_denied,
    "retired-upgrade-rollback",
    "denied"
);
case!(upgrade_rollback_body, "retired-upgrade-rollback", "body");
case!(
    upgrade_rollback_rejects_invalid_url,
    "retired-upgrade-rollback",
    "invalid-encoding"
);

#[tokio::test]
async fn host_does_not_mount_upgrade_or_operator_routes() -> Result<(), common::BoxError> {
    use setjoin_admin_adapters::platform_updates::PlatformUpdatesRoute;
    use setjoin_http_adapters::{catchall::CatchallRoute, TrustedProxies};
    use setjoind::{Config, Gateway, RouteTable};
    let app = setjoin_pg::AppPool::from_dsn("postgres://nobody@127.0.0.1:1/none", 1)?;
    let adapter = PlatformUpdatesRoute::new(
        app,
        std::sync::Arc::new(common::recovery_keys()),
        "mailserver".into(),
    );
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::default()
            .with(adapter)
            .with_catchall(CatchallRoute::new()),
    )?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(gateway.serve(listener));
    for path in [
        "/admin/system/upgrades",
        "/admin/system/upgrades/preview",
        "/admin/system/upgrades/challenges",
        "/admin/system/upgrades/challenges/complete",
        "/admin/system/upgrades/intents",
        "/admin/system/upgrades/intents/1",
        "/admin/system/upgrades/intents/1/diagnostics",
        "/admin/system/upgrades/intents/1/cancel",
        "/admin/system/upgrades/recovery-context",
        "/admin/system/upgrades/recovery-sets",
        "/admin/system/upgrades/restore-proofs",
        "/operator/backup/context",
        "/operator/backup/recovery-sets",
        "/operator/backup/recovery-sets/aaaaaaaa-0000-4000-8000-000000000001",
        "/operator/backup/restore-proofs",
    ] {
        for prefix in ["/api", ""] {
            let uri = format!("{prefix}{path}");
            for method in ["GET", "POST", "HEAD"] {
                let request = hyper::Request::builder()
                    .method(method)
                    .uri(uri.as_str())
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .body(common::full(""))?;
                let response = common::send(address, request).await;
                assert_eq!(response.status(), 404, "{method} {uri}");
                assert!(!response.headers().contains_key("allow"));
                let bytes = common::body_bytes_unchecked(response).await;
                if method == "HEAD" {
                    assert!(bytes.is_empty());
                }
            }
        }
    }
    server.abort();
    let _ = server.await;
    Ok(())
}
