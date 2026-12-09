//! Consolidated integration test suite `suite_misc` (preserves exact submodule test coverage).

#[path = "extraction_indexing_db.rs"]
mod extraction_indexing_db;
#[path = "reauth_ediscovery_ha_db.rs"]
mod reauth_ediscovery_ha_db;
#[path = "two_tier_db.rs"]
mod two_tier_db;

/// Snapshot loaded from the worker connection before this gate admits a session.
struct LoadedDenylist(setjoin_threat::AuthDenylist);

impl setjoin_authz::policy_gate::DenylistView for LoadedDenylist {
    fn loaded(&self) -> bool {
        true
    }

    fn is_revoked(&self, user_id: i64, jti: &str, family: &str, issued_at: i64) -> bool {
        self.0
            .contains(user_id, i128::from(issued_at) * 1_000_000_000, jti, family)
    }
}

async fn loaded_denylist(worker_dsn: &str) -> std::sync::Arc<LoadedDenylist> {
    let worker = setjoin_pg::workers::WorkerDatabase::new(worker_dsn).expect("worker database");
    let rows = setjoin_threat::AuthDenylist::default();
    rows.refresh(&worker)
        .await
        .expect("load session revocations");
    std::sync::Arc::new(LoadedDenylist(rows))
}
