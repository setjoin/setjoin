//! Data behind the authenticated JMAP discovery session. Public branding reads
//! only the same named system_config keys Go exposes to ordinary members.
use setjoin_authz::principals::{OwnerCapability, ReadCapability, TxFactory, UserPrincipal};
use setjoin_contracts::command::CommandEnvelope;
use setjoin_pg::{CommandOutcome, StatementFailure};
use std::collections::BTreeMap;

use crate::sql;

pub struct Delegated {
    pub id: i64,
    pub email: String,
    pub grants: Vec<String>,
    pub aliases: Vec<String>,
}

fn invalid_row() -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid session row".into(),
    }
}

pub async fn delegated(
    tx_factory: &TxFactory,
    read: &ReadCapability,
) -> Result<Vec<Delegated>, StatementFailure> {
    let user = read.actor().get();
    let mailbox = read.mailbox().get();
    let mut tx = tx_factory.begin_mailbox_read(read).await?;
    let rows = tx
        .query_contract(&sql::SESSION_DELEGATED, &[&user, &mailbox])
        .await?;
    tx.finish().await?;
    rows.into_iter()
        .map(|r| {
            Ok(Delegated {
                id: r.try_get(0).map_err(|_| invalid_row())?,
                email: r.try_get(1).map_err(|_| invalid_row())?,
                grants: r.try_get(2).map_err(|_| invalid_row())?,
                aliases: r.try_get(3).map_err(|_| invalid_row())?,
            })
        })
        .collect()
}

pub async fn effective_caps(
    tx_factory: &TxFactory,
    read: &ReadCapability,
) -> Result<String, StatementFailure> {
    let mailbox = read.mailbox().get();
    let rows = tx_factory
        .run_mailbox_read_contract(read, &sql::SESSION_EFFECTIVE_CAPS, &[&mailbox])
        .await?;
    rows.first()
        .and_then(|r| r.try_get(0).ok())
        .ok_or_else(|| StatementFailure {
            hint: None,
            sqlstate: None,
            message: "missing capabilities".into(),
        })
}

// Only a single confirmed row can supply an interval. A missing or ambiguous
// result must leave each setting on its own fallback.
fn single_row<T, E>(rows: Result<Vec<T>, E>) -> Option<T> {
    let mut rows = rows.ok()?.into_iter();
    let row = rows.next()?;
    if rows.next().is_some() {
        None
    } else {
        Some(row)
    }
}

#[derive(Default)]
pub struct Settings {
    /// None means unavailable. An explicit zero disables scheduled purging.
    pub deleted_days: Option<i32>,
    pub spam_days: i32,
    pub brand_name: String,
    pub brand_logo: String,
    pub help_email: String,
    pub flags: BTreeMap<String, bool>,
}

pub async fn settings(tx_factory: &TxFactory, read: &ReadCapability) -> Settings {
    let mailbox = read.mailbox().get();
    let deleted_days = single_row(
        tx_factory
            .run_mailbox_read_contract(read, &sql::SESSION_PURGE_DAYS, &[&mailbox])
            .await,
    )
    .and_then(|row| row.try_get::<_, Option<i32>>(0).ok().flatten());
    // A malformed spam setting must not hide a known deleted-items interval.
    let spam_days = single_row(
        tx_factory
            .run_mailbox_read_contract(read, &sql::SESSION_SPAM_PURGE_DAYS, &[&mailbox])
            .await,
    )
    .and_then(|row| row.try_get(0).ok())
    .unwrap_or(30);
    let mut s = Settings {
        deleted_days,
        spam_days,
        ..Default::default()
    };
    if let Ok(rows) = tx_factory
        .run_mailbox_read_contract(read, &sql::SESSION_BRANDING, &[])
        .await
    {
        if let Some(row) = rows.first() {
            if let Ok(v) = row.try_get(0) {
                s.brand_name = v;
            }
            if let Ok(v) = row.try_get(1) {
                s.brand_logo = v;
            }
        }
    }
    if let Ok(rows) = tx_factory
        .run_mailbox_read_contract(read, &sql::SESSION_HELP_EMAIL, &[])
        .await
    {
        if let Some(row) = rows.first() {
            if let Ok(v) = row.try_get(0) {
                s.help_email = v;
            }
        }
    }
    let keys = vec![
        "feature.biometric_unlock",
        "feature.windows_sso_unlock",
        "feature.agent_access",
        "dengbao.sod_mode",
    ];
    if let Ok(rows) = tx_factory
        .run_mailbox_read_contract(read, &sql::SESSION_FEATURE_TOGGLES, &[&keys])
        .await
    {
        for row in rows {
            if let (Ok(k), Ok(v)) = (row.try_get(0), row.try_get(1)) {
                s.flags.insert(k, v);
            }
        }
    }
    s
}

pub async fn sod_class(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<String, StatementFailure> {
    let uid = user.user().get();
    let mut tx = tx_factory.begin_user_read(user).await?;
    let rows = tx.query_contract(&sql::SESSION_SOD_CLASS, &[&uid]).await?;
    tx.finish().await?;
    let classes: std::collections::BTreeSet<String> = rows
        .iter()
        .map(|r| r.try_get::<_, String>(0).map_err(|_| invalid_row()))
        .filter(|s| !matches!(s, Ok(value) if value.is_empty()))
        .collect::<Result<_, _>>()?;
    Ok(if classes.len() == 1 {
        classes.into_iter().next().unwrap()
    } else {
        String::new()
    })
}

/// Registers the native JMAP discovery device under the caller's owner scope (#260).
pub async fn register_device(
    tx_factory: &TxFactory,
    owner: &OwnerCapability,
    envelope: &CommandEnvelope<()>,
    fingerprint: &str,
    platform: &str,
) -> CommandOutcome<i64, StatementFailure> {
    let mailbox = owner.mailbox().get();
    tx_factory
        .run_owner_write_contract_pipelined(
            owner,
            envelope,
            std::time::Instant::now() + std::time::Duration::from_secs(10),
            &sql::SESSION_REGISTER_DEVICE,
            &[&mailbox, &fingerprint, &platform],
            |rows| {
                rows.first()
                    .and_then(|r| r.try_get(0).ok())
                    .ok_or_else(|| StatementFailure {
                        hint: None,
                        sqlstate: None,
                        message: "missing native device".into(),
                    })
            },
        )
        .await
}

pub async fn device_caps(
    tx_factory: &TxFactory,
    read: &ReadCapability,
    device: i64,
) -> Result<String, StatementFailure> {
    let mailbox = read.mailbox().get();
    let rows = tx_factory
        .run_mailbox_read_contract(read, &sql::SESSION_DEVICE_CAPS, &[&mailbox, &device])
        .await?;
    rows.first()
        .and_then(|r| r.try_get(0).ok())
        .ok_or_else(|| StatementFailure {
            hint: None,
            sqlstate: None,
            message: "missing device capabilities".into(),
        })
}

/// Same live union order as Go's permissions.ResolveAuthority; self-knowledge only.
pub async fn permissions(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<Vec<String>, StatementFailure> {
    let uid = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(user, &sql::SESSION_PERMISSIONS, &[&uid])
        .await?;
    let mut result = Vec::new();
    for row in rows {
        for p in row.get::<_, Vec<String>>(0) {
            if !result.contains(&p) {
                result.push(p);
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::{single_row, StatementFailure};

    type IntervalRows = Result<Vec<Option<i32>>, StatementFailure>;

    #[test]
    fn single_row_requires_exactly_one_successful_row() {
        assert_eq!(
            single_row::<Option<i32>, StatementFailure>(Ok(Vec::new())),
            None
        );
        assert_eq!(
            single_row::<Option<i32>, StatementFailure>(Ok(vec![Some(0), Some(0)])),
            None
        );
        assert_eq!(
            single_row::<Option<i32>, StatementFailure>(Ok(vec![Some(14), Some(14)])),
            None
        );
        let failed: IntervalRows = Err(StatementFailure {
            sqlstate: None,
            hint: None,
            message: "failed session interval read".into(),
        });
        assert!(single_row(failed).is_none());
    }

    #[test]
    fn single_row_preserves_zero_positive_and_sql_null() {
        assert_eq!(
            single_row::<Option<i32>, StatementFailure>(Ok(vec![Some(0)])),
            Some(Some(0))
        );
        assert_eq!(
            single_row::<Option<i32>, StatementFailure>(Ok(vec![Some(14)])),
            Some(Some(14))
        );
        assert_eq!(
            single_row::<Option<i32>, StatementFailure>(Ok(vec![None])),
            Some(None)
        );
    }
}
