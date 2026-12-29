//! The `WORM_MODE` PUT retention adapter (#301, upgraded to durable `WorkQueue`
//! in Wave 2.2 #549).
//!
//! Arms S3 Object Lock retention (`PutObjectRetention`, mode from `WORM_MODE`,
//! retain-until `now + WORM_RETENTION_DAYS` calendar days) on the canonical key.
//! All process-local in-memory retry ledgers are retired: durable-first enqueue
//! on `"blob.worm_arm"` happens BEFORE `store.promote`, and retries/DLQ live
//! exclusively in PostgreSQL `work_items` / `work_dead_letters`.

use crate::store::{ObjectStore, RetentionError};
use serde::{Deserialize, Serialize};

/// Go's `DefaultWORMRetentionDays` (7 years).
pub const DEFAULT_DAYS: i64 = 2557;
/// Durable WorkQueue kind for S3 Object Lock retention arming.
pub const WORK_KIND_WORM_ARM: &str = "blob.worm_arm";
/// Durable WorkQueue kind for post-row-delete S3 object reap retries (legacy drain-only).
pub const WORK_KIND_REAP_RETRY: &str = "blob.s3_reap_retry";
/// Durable WorkQueue kind for staging -> canonical promote crash recovery (#551).
pub const WORK_KIND_PROMOTE_RECOVER: &str = "blob.promote_recover";
/// Durable WorkQueue kind for delayed post-purging canonical verification (#551).
pub const WORK_KIND_PROMOTE_VERIFY: &str = "blob.promote_verify";
/// Dedicated S3 staging prefix for blob uploads (disjoint from Drive/Office/Meet `tmp/upload/*`).
pub const BLOB_STAGING_PREFIX: &str = "tmp/blob-upload/";

/// Durable JSON payload stored on `work_items` for `blob.promote_recover` and `blob.promote_verify`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobPromotePayload {
    pub sha256: String,
    pub staging_key: String,
}
/// Per-kind concurrency cap for `blob.worm_arm`.
pub const WORM_MAX_CONCURRENCY: i32 = 8;
/// Max retry attempts before moving a failing `blob.worm_arm` job to DLQ.
pub const WORM_MAX_ATTEMPTS: i32 = 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Worm {
    pub mode: String,
    pub days: i64,
}

pub(crate) fn canonical_mode(mode: &str) -> Option<&'static str> {
    match mode {
        "governance" | "GOVERNANCE" => Some("governance"),
        "compliance" | "COMPLIANCE" => Some("compliance"),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Config {
    /// `WORM_MODE` empty: retention disabled (Go's nil registry).
    Off,
    On(Worm),
    /// Go's `ValidateWORMConfig` would refuse to start.
    Invalid,
}

/// Durable JSON payload stored on `work_items` for `kind = "blob.worm_arm"`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormArmPayload {
    pub sha256: String,
    pub object_key: String,
    pub mode: String,
    pub retain_days: i64,
    pub retain_until: String,
    pub version_id: Option<String>,
}

/// Canonical idempotency key for `blob.worm_arm`.
pub fn worm_idempotency_key(sha256: &str, retain_until: &str) -> String {
    format!("{WORK_KIND_WORM_ARM}:{sha256}:{retain_until}")
}

/// Canonical idempotency key for `blob.s3_reap_retry`.
pub fn reap_idempotency_key(sha256: &str) -> String {
    format!("blob_reap:{sha256}")
}

/// Go's `WORM_MODE` / `WORM_RETENTION_DAYS` as `ValidateWORMConfig` reads them.
pub fn parse(mode: Option<&str>, days: Option<&str>) -> Config {
    let mode = mode.unwrap_or("");
    let days = match days {
        None => Some(DEFAULT_DAYS),
        Some(text) => text.trim().parse::<i64>().ok(),
    };
    // Go's `InitWORM` returns before validating when `WORM_MODE` is empty.
    if mode.is_empty() {
        return Config::Off;
    }
    match (mode, days) {
        ("compliance" | "governance", Some(n)) if n >= 1 => Config::On(Worm {
            mode: mode.to_owned(),
            days: n,
        }),
        _ => Config::Invalid,
    }
}

pub fn config() -> Config {
    config_from_env(
        std::env::var("WORM_MODE"),
        std::env::var("WORM_RETENTION_DAYS"),
    )
}

fn config_from_env(
    mode: Result<String, std::env::VarError>,
    days: Result<String, std::env::VarError>,
) -> Config {
    use std::env::VarError;

    match (mode.as_deref(), days.as_deref()) {
        (Ok("") | Err(VarError::NotPresent), _) => Config::Off,
        (Err(VarError::NotUnicode(_)), _) | (_, Err(VarError::NotUnicode(_))) => Config::Invalid,
        (mode, days) => parse(mode.ok(), days.ok()),
    }
}

/// Add `days` to `now`, saturating cleanly at `Timestamp::MIN` / `Timestamp::MAX` without panicking.
pub fn add_days_clamped(now: jiff::Timestamp, days: i64) -> jiff::Timestamp {
    days.checked_mul(86_400)
        .and_then(|secs| now.checked_add(jiff::SignedDuration::from_secs(secs)).ok())
        .unwrap_or(if days < 0 {
            jiff::Timestamp::MIN
        } else {
            jiff::Timestamp::MAX
        })
}

/// `time.Now().AddDate(0, 0, days)` rendered as `encoding/xml` renders a `time.Time`.
pub fn retain_until(now: jiff::Timestamp, days: i64) -> String {
    add_days_clamped(now, days).to_string()
}

/// Apply WORM retention using an explicit pre-computed `retain_until` timestamp.
pub async fn apply_until<S: ObjectStore + ?Sized>(
    store: &S,
    mode: &str,
    key: &str,
    until: &str,
) -> Result<(), RetentionError> {
    store.retain_object(key, mode, until).await
}

/// Apply WORM retention for `now + worm.days`.
pub async fn apply<S: ObjectStore>(
    store: &S,
    worm: &Worm,
    key: &str,
) -> Result<(), RetentionError> {
    let until = retain_until(jiff::Timestamp::now(), worm.days);
    apply_until(store, &worm.mode, key, &until).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_follows_go_validation() {
        assert_eq!(parse(None, None), Config::Off);
        assert_eq!(parse(Some(""), Some("2557")), Config::Off);
        assert_eq!(parse(Some(""), Some("30")), Config::Off);
        assert_eq!(
            parse(Some("governance"), None),
            Config::On(Worm {
                mode: "governance".into(),
                days: 2557
            })
        );
        assert_eq!(parse(Some("compliance"), Some("0")), Config::Invalid);
        assert_eq!(parse(Some("legal"), Some("30")), Config::Invalid);
        assert_eq!(parse(Some("compliance"), Some("x")), Config::Invalid);
    }

    #[test]
    fn unreadable_worm_settings_cannot_disable_or_default_retention() {
        use std::env::VarError::{NotPresent, NotUnicode};

        let invalid = || Err(NotUnicode("invalid".into()));
        assert_eq!(config_from_env(invalid(), Err(NotPresent)), Config::Invalid);
        assert_eq!(
            config_from_env(Ok("compliance".into()), invalid()),
            Config::Invalid
        );
        assert_eq!(
            config_from_env(Ok("compliance".into()), Err(NotPresent)),
            parse(Some("compliance"), None)
        );
        assert_eq!(config_from_env(Err(NotPresent), invalid()), Config::Off);
        assert_eq!(config_from_env(Ok(String::new()), invalid()), Config::Off);
    }

    #[test]
    fn retain_until_clamps_extreme_days_without_panicking() {
        let now = jiff::Timestamp::UNIX_EPOCH;
        assert!(!retain_until(now, i64::MAX).is_empty());
        assert!(!retain_until(now, i64::MIN).is_empty());
        assert_eq!(add_days_clamped(now, i64::MAX), jiff::Timestamp::MAX);
        assert_eq!(add_days_clamped(now, i64::MIN), jiff::Timestamp::MIN);
    }
}
