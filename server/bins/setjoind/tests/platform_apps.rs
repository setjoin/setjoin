//! Live platform apps contracts through the HTTP host and PostgreSQL:
//! read-only history inspection remains active while managed install and
//! recovery endpoints are retired with 410 Gone.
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

case!(list_success, "apps-list", "success");
case!(list_empty, "apps-list", "empty");
case!(list_denied, "apps-list", "denied");
case!(list_scoped, "apps-list", "scoped");
case!(list_provider_only, "apps-list", "provider-only");
case!(list_manage_only, "apps-list", "manage-only");
case!(list_not_ready, "apps-list", "not-ready");
case!(list_delivery_off, "apps-list", "delivery-off");
case!(list_active_operation, "apps-list", "active-operation");
case!(list_installed, "apps-list", "installed");
case!(list_ignored_query, "apps-list", "ignored-query");

case!(request_retired, "apps-request", "success");
case!(request_denied, "apps-request", "denied");
case!(request_scoped, "apps-request", "scoped");
case!(request_repeat, "apps-request", "repeat");
case!(request_delivery_off, "apps-request", "delivery-off");

case!(recover_retired, "apps-recover", "success");
case!(recover_denied, "apps-recover", "denied");
case!(recover_scoped, "apps-recover", "scoped");
case!(recover_repeat, "apps-recover", "repeat");
case!(recover_failed_rollback, "apps-recover", "failed-rollback");
