//! Business feature toggles for native JMAP Email extensions.

/// Feature toggle lookup for a key whose registry default is OFF:
/// `Some(true)` when the row is enabled, `Some(false)` when it is absent or
/// off, `None` on a read error or an unusable registry state so callers fail
/// closed.
pub async fn toggle_state(pool: &setjoin_pg::AppPool, key: &str) -> Option<bool> {
    let rows = tokio::time::timeout(
        super::PRECHECK_TIMEOUT,
        pool.run_autocommit_query(
            "SELECT s.mode::text, ft.enabled FROM feature_toggle_registry_state s \
             LEFT JOIN feature_toggles ft ON ft.key = $1 WHERE s.singleton",
            &[(&key, setjoin_pg::Type::TEXT)],
        ),
    )
    .await
    .ok()?
    .ok()?;
    let row = rows.first()?;
    matches!(
        row.get::<_, Option<String>>(0).as_deref(),
        Some("observe" | "enforce")
    )
    .then(|| row.get::<_, Option<bool>>(1) == Some(true))
}

/// `feature.stale_nudges`, the gate of `Email/nudges` and `Email/nudgeDismiss`.
pub const NUDGES_FLAG: &str = "feature.stale_nudges";
