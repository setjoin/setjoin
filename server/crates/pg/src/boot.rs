//! Pre-listener database operations with explicit credentials.
use crate::{
    pipeline::Preamble,
    pool::{ManagedLease, PlanCacheHint, PreparedStatementMode, SetjoinPool, Timeouts},
    AppPool, Row, Type,
};

/// A dedicated owner connection that can only ensure the current and next
/// monthly partitions when an operator explicitly configured the owner DSN.
pub struct MonthlyPartitions(ManagedLease);

impl MonthlyPartitions {
    pub async fn connect(dsn: &str) -> Result<Self, String> {
        let pool = SetjoinPool::from_dsn_with(
            dsn,
            1,
            Timeouts::resolved(),
            PreparedStatementMode::Unnamed,
            PlanCacheHint::Auto,
        )
        .map_err(|e| e.0)?;
        let lease = pool.get().await.map_err(|e| e.to_string())?;
        Ok(Self(lease))
    }

    pub async fn ensure(self) -> Result<(), String> {
        tokio::time::timeout(
            Timeouts::resolved().statement,
            self.0
                .client()
                .query_typed("SELECT create_monthly_partitions(1)", &[]),
        )
        .await
        .map_err(|_| "monthly partition maintenance timed out".to_owned())?
        .map_err(|e| e.to_string())?;
        self.0.keep();
        Ok(())
    }
}

impl AppPool {
    /// Validate and seal one organization configuration batch under the
    /// request credential. The rows stay locked until all replacements commit.
    pub async fn upgrade_boot_secrets<F>(&self, named: bool, seal: F) -> Result<usize, String>
    where
        F: FnOnce(Vec<Row>) -> Result<(usize, Option<String>), String>,
    {
        let pool = self.setjoin_pool();
        let mut lease = pool.get().await.map_err(|e| e.to_string())?;
        let preamble = Preamble {
            mailbox: String::new(),
            actor: String::new(),
            agent_grant_id: String::new(),
            operation_id: None,
            audit_keys: self.audit_keys_arc().clone(),
            lock_key: None,
        }
        .to_step()
        .map_err(|e| e.message)?;
        let apply = async {
            let tx = lease
                .managed_mut()
                .client
                .transaction()
                .await
                .map_err(|e| e.to_string())?;
            preamble
                .execute(tx.client())
                .await
                .map_err(|e| e.to_string())?;
            let query = if named {
                "SELECT key,value::text,encrypted FROM system_config WHERE key='assist.api_key' ORDER BY key FOR UPDATE"
            } else {
                "SELECT key,value::text,encrypted FROM system_config WHERE encrypted OR right(key,4)='_enc' ORDER BY key FOR UPDATE"
            };
            let rows = tx
                .query_typed(query, &[])
                .await
                .map_err(|e| e.to_string())?;
            let (upgraded, changes) = seal(rows)?;
            if let Some(changes) = changes {
                tx.query_typed(
                    "SELECT boot_config_secret_apply($1::text::jsonb)",
                    &[(&changes, Type::TEXT)],
                )
                .await
                .map_err(|e| e.to_string())?;
            }
            tx.commit().await.map_err(|e| e.to_string())?;
            Ok::<_, String>(upgraded)
        };
        let upgraded = tokio::time::timeout(pool.timeouts.statement, apply)
            .await
            .map_err(|_| "boot configuration upgrade timed out".to_owned())??;
        lease.keep();
        Ok(upgraded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn boot_helpers_fail_closed_on_bad_or_unreachable_dsn() {
        assert!(MonthlyPartitions::connect("postgres://[::1").await.is_err());
        assert!(
            MonthlyPartitions::connect("postgres://u:p@127.0.0.1:1/db?connect_timeout=1")
                .await
                .is_err()
        );
        let app = AppPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
        assert!(app
            .upgrade_boot_secrets(true, |_| Ok((0, None)))
            .await
            .is_err());
    }
}
