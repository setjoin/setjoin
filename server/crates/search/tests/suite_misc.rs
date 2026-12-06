//! Consolidated integration test suite `suite_misc` (preserves exact submodule test coverage).

#[path = "extraction_indexing_db.rs"]
mod extraction_indexing_db;
#[path = "reauth_ediscovery_ha_db.rs"]
mod reauth_ediscovery_ha_db;
#[path = "two_tier_db.rs"]
mod two_tier_db;

async fn loaded_denylist(
    worker_dsn: &str,
) -> std::sync::Arc<setjoin_authz::session_denylist::SessionDenylist> {
    let worker = setjoin_pg::AdminWorkerPool::from_dsn(worker_dsn, 2).expect("worker pool");
    let rows = std::sync::Arc::new(setjoin_authz::session_denylist::SessionDenylist::new(
        worker,
    ));
    rows.refresh_once().await.expect("load session revocations");
    rows
}
