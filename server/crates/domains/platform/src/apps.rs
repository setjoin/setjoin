//! Platform slice `terms-remaining`, group `apps`: read-only historical
//! projection (`GET /admin/apps`). Managed install and recovery mutations are retired.
use super::{invalid, sql};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_pg::StatementFailure;

fn text(rows: &[setjoin_pg::Row]) -> Result<String, StatementFailure> {
    rows.first()
        .filter(|_| rows.len() == 1)
        .and_then(|r| r.try_get::<_, String>(0).ok())
        .ok_or_else(invalid)
}

/// `GET /admin/apps`.
pub async fn list(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
) -> Result<String, StatementFailure> {
    let user = admin.actor().get();
    let rows = factory
        .run_admin_read_contract(admin, &sql::APPS_LIST, &[&user])
        .await?;
    text(&rows)
}
