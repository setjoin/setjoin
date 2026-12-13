//! Case-bound organization-wide export: read-only rows via `AdminReadTx` after
//! `sql::EXPORT_AUTHORIZE` commits the mandatory `ediscovery_export` core audit row.
use super::{invalid, sql};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_pg::StatementFailure;

pub async fn messages(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    ids: &Vec<i64>,
) -> Result<Vec<(i64, String, String, String, String)>, StatementFailure> {
    let actor = admin.actor().get();
    let rows = factory
        .run_admin_read_contract(admin, &sql::EXPORT_MESSAGES, &[ids, &actor])
        .await?;
    if rows.len() != ids.len() {
        return Err(invalid());
    }
    rows.iter()
        .map(|r| {
            Ok((
                r.try_get(0).map_err(|_| invalid())?,
                r.try_get(1).map_err(|_| invalid())?,
                r.try_get(2).map_err(|_| invalid())?,
                r.try_get(3).map_err(|_| invalid())?,
                r.try_get(4).map_err(|_| invalid())?,
            ))
        })
        .collect()
}
