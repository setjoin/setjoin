use crate::common;
use crate::rules_oracle;
#[tokio::test]
async fn personal_list_success() -> Result<(), common::BoxError> {
    rules_oracle::run("personal-list", "success", None).await
}

#[tokio::test]
async fn personal_create_success() -> Result<(), common::BoxError> {
    rules_oracle::run("personal-create", "success", None).await
}

#[tokio::test]
async fn personal_update_success() -> Result<(), common::BoxError> {
    rules_oracle::run("personal-update", "success", None).await
}

#[tokio::test]
async fn personal_delete_success() -> Result<(), common::BoxError> {
    rules_oracle::run("personal-delete", "success", None).await
}

#[tokio::test]
async fn retro_apply_success() -> Result<(), common::BoxError> {
    rules_oracle::run("retro-apply", "success", None).await
}

#[tokio::test]
async fn retro_status_success() -> Result<(), common::BoxError> {
    rules_oracle::run("retro-status", "success", None).await
}

#[tokio::test]
async fn admin_list_success() -> Result<(), common::BoxError> {
    rules_oracle::run("admin-list", "success", None).await
}

#[tokio::test]
async fn admin_get_success() -> Result<(), common::BoxError> {
    rules_oracle::run("admin-get", "success", None).await
}

#[tokio::test]
async fn admin_create_success() -> Result<(), common::BoxError> {
    rules_oracle::run("admin-create", "success", None).await
}

#[tokio::test]
async fn admin_update_success() -> Result<(), common::BoxError> {
    rules_oracle::run("admin-update", "success", None).await
}

#[tokio::test]
async fn admin_delete_success() -> Result<(), common::BoxError> {
    rules_oracle::run("admin-delete", "success", None).await
}

#[tokio::test]
async fn admin_test_success() -> Result<(), common::BoxError> {
    rules_oracle::run("admin-test", "success", None).await
}

#[tokio::test]
async fn template_list_success() -> Result<(), common::BoxError> {
    rules_oracle::run("template-list", "success", None).await
}

#[tokio::test]
async fn template_get_success() -> Result<(), common::BoxError> {
    rules_oracle::run("template-get", "success", None).await
}

#[tokio::test]
async fn template_resolve_success() -> Result<(), common::BoxError> {
    rules_oracle::run("template-resolve", "success", None).await
}

#[tokio::test]
async fn personal_list_other_account() -> Result<(), common::BoxError> {
    rules_oracle::run("personal-list", "other-account", None).await
}

#[tokio::test]
async fn template_create_success() -> Result<(), common::BoxError> {
    rules_oracle::run("template-create", "success", None).await
}

#[tokio::test]
async fn template_update_success() -> Result<(), common::BoxError> {
    rules_oracle::run("template-update", "success", None).await
}

#[tokio::test]
async fn template_delete_success() -> Result<(), common::BoxError> {
    rules_oracle::run("template-delete", "success", None).await
}

#[tokio::test]
async fn template_visibility_get_success() -> Result<(), common::BoxError> {
    rules_oracle::run("template-visibility-get", "success", None).await
}

#[tokio::test]
async fn template_visibility_set_success() -> Result<(), common::BoxError> {
    rules_oracle::run("template-visibility-set", "success", None).await
}

#[tokio::test]
async fn template_personal_list_success() -> Result<(), common::BoxError> {
    rules_oracle::run("template-personal-list", "success", None).await
}

#[tokio::test]
async fn admin_create_from_template() -> Result<(), common::BoxError> {
    rules_oracle::run("admin-create", "from-template", None).await
}

macro_rules! case {
    ($name:ident,$action:literal,$label:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            rules_oracle::run($action, $label, None).await
        }
    };
}
macro_rules! fault {
    ($name:ident,$action:literal,$fault:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            rules_oracle::run($action, "success", Some($fault)).await
        }
    };
}
include!("rules_oracle/cases.rs");

#[test]
fn admin_denied_registration_coverage() {
    let mut actual = setjoin_edge_contract::routes::rule_registrations()
        .filter(|(_, path)| path.starts_with("/admin/"))
        .collect::<Vec<_>>();
    let mut expected = common::rule_audit::ADMIN
        .iter()
        .map(|&(method, path, _, _)| (method, path))
        .collect::<Vec<_>>();
    expected.sort_unstable();
    actual.sort_unstable();
    assert_eq!(actual, expected);
    assert_eq!(actual.len(), 16);
    assert_eq!(actual.iter().filter(|(m, _)| *m == "GET").count(), 6);
}

#[tokio::test]
async fn admin_denied_insert_failure_then_recovery() -> Result<(), common::BoxError> {
    rules_oracle::run("admin-update", "denied-repeat", Some("denial-insert")).await
}

fault!(family_no_audit, "admin-create", "no-audit");
fault!(family_double_bump, "admin-create", "double-bump");
fault!(family_no_tenant_filter, "personal-list", "no-tenant-filter");

fault!(
    commit_personal_create_before,
    "personal-create",
    "commit-before"
);
fault!(
    commit_personal_create_after,
    "personal-create",
    "commit-after"
);
fault!(commit_admin_create_before, "admin-create", "commit-before");
fault!(commit_admin_create_after, "admin-create", "commit-after");
fault!(commit_retro_apply_before, "retro-apply", "commit-before");
fault!(commit_retro_apply_after, "retro-apply", "commit-after");
fault!(
    commit_template_create_before,
    "template-create",
    "commit-before"
);
fault!(
    commit_template_create_after,
    "template-create",
    "commit-after"
);
fault!(
    commit_template_visibility_set_before,
    "template-visibility-set",
    "commit-before"
);
fault!(
    commit_template_visibility_set_after,
    "template-visibility-set",
    "commit-after"
);

#[tokio::test]
async fn edge_contract_rule_writes() -> Result<(), common::BoxError> {
    rules_oracle::cutover::run().await
}
