//! Public offline files, appcast and authenticated uploads.
use crate::common;
use crate::platform_oracle;
#[tokio::test]
async fn appcast_http_contract() -> Result<(), common::BoxError> {
    for case in ["success", "scoped", "invalid"] {
        platform_oracle::updates::run("airgap-feed", case, None).await?;
    }
    Ok(())
}
#[tokio::test]
async fn appcast_rejects_invalid_url() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("airgap-feed", "invalid-encoding", None).await
}

#[tokio::test]
async fn appcast_head_has_method_error_length() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("airgap-feed", "head", None).await
}
#[tokio::test]
async fn file_http_contract() -> Result<(), common::BoxError> {
    for case in [
        "success",
        "scoped",
        "invalid",
        "range",
        "bad-range",
        "not-modified",
        "head",
        "expired",
        "tampered",
    ] {
        platform_oracle::updates::run("airgap-file", case, None).await?;
    }
    Ok(())
}
#[tokio::test]
async fn file_ranges_preserve_wire_order_and_reject_malformed_offsets(
) -> Result<(), common::BoxError> {
    for case in ["multipart", "oversized-ranges", "malformed-range"] {
        platform_oracle::updates::run("airgap-file", case, None).await?;
    }
    Ok(())
}

#[tokio::test]
async fn file_rejects_invalid_url() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("airgap-file", "invalid-encoding", None).await
}

#[tokio::test]
async fn upload_http_contract() -> Result<(), common::BoxError> {
    for case in [
        "success",
        "scoped",
        "invalid",
        "repeat",
        "rollback",
        "missing-slug",
        "traversal",
        "bad-metadata",
        "bad-signature",
        "hash-mismatch",
        "no-roots",
        "denied",
    ] {
        platform_oracle::updates::run("airgap-upload", case, None).await?;
    }
    Ok(())
}
#[tokio::test]
async fn upload_rejects_invalid_url() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("airgap-upload", "invalid-encoding", None).await
}

#[tokio::test]
async fn upload_scoped() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("airgap-upload", "scoped", None).await
}
