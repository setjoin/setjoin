//! Wizard state and loopback deployment peers.
use crate::common;
use crate::platform_oracle;
#[tokio::test]
async fn status_http_contract() -> Result<(), common::BoxError> {
    for case in ["success", "scoped", "invalid", "empty", "denied"] {
        platform_oracle::updates::run("deploy-status", case, None).await?;
    }
    Ok(())
}
#[tokio::test]
async fn status_rejects_invalid_url() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("deploy-status", "invalid-encoding", None).await
}

#[tokio::test]
async fn start_http_contract() -> Result<(), common::BoxError> {
    for case in ["success", "scoped", "invalid", "bad-key", "denied"] {
        platform_oracle::updates::run("deploy-start", case, None).await?;
    }
    Ok(())
}
#[tokio::test]
async fn start_rejects_invalid_url() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("deploy-start", "invalid-encoding", None).await
}

#[tokio::test]
async fn cancel_http_contract() -> Result<(), common::BoxError> {
    for case in ["success", "scoped", "invalid", "empty", "fence", "denied"] {
        platform_oracle::updates::run("deploy-cancel", case, None).await?;
    }
    Ok(())
}
#[tokio::test]
async fn cancel_rejects_invalid_url() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("deploy-cancel", "invalid-encoding", None).await
}

#[tokio::test]
async fn duplicate_nodes_are_rejected() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("deploy-start", "duplicate-nodes", None).await
}

#[tokio::test]
async fn remote_signal_fails_the_step() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("deploy-start", "signal", None).await
}

#[tokio::test]
async fn pinned_host_certificate() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("deploy-start", "host-cert", None).await
}

#[tokio::test]
async fn invalid_utf8_output_is_withheld() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("deploy-start", "invalid-utf8", None).await
}

#[tokio::test]
async fn truncation_preserves_utf8_boundaries() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("deploy-start", "truncated-utf8", None).await
}

#[tokio::test]
async fn rsa_authenticated_deployment() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("deploy-start", "rsa", None).await
}

#[tokio::test]
async fn echoed_credentials_are_redacted() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("deploy-start", "redact", None).await
}

#[tokio::test]
async fn start_scoped() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("deploy-start", "scoped", None).await
}
#[tokio::test]
async fn cancel_scoped() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("deploy-cancel", "scoped", None).await
}
#[tokio::test]
async fn status_scoped() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("deploy-status", "scoped", None).await
}

#[tokio::test]
async fn start_requires_one_complete_object_of_named_nodes() -> Result<(), common::BoxError> {
    for label in [
        "unknown",
        "array",
        "node-extra",
        "trailing",
        "node-array",
        "escaped-duplicate",
        "bad-surrogate",
    ] {
        platform_oracle::updates::run("deploy-start", label, None).await?;
    }
    Ok(())
}
