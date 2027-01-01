//! One direct owner connection from source selection until activation.
//! A pool checkout or a second connection cannot carry this authority.
use super::{error, OperatorConnection, OperatorSnapshot};
use crate::{
    rls_preflight::{
        check_schema_session as check_session, inspect_rls_posture_operator,
        provision_roles_and_verify_operator, set_role_login_password, DsnRoleSummary,
        PostureContext, ProvisionReport, RlsPreflightReport,
    },
    Type,
};
use setjoin_schema::{
    compare_ledger, feature_registry::COMPILED_REGISTRY_DIGEST, verify_generation, LedgerError,
    SchemaState, SCHEMA_LEDGER_SQL,
};
use tokio_postgres::GenericClient;

mod migrations;
pub use migrations::{MigrationEvidence, MigrationRelease};

pub struct LockedSchema {
    db: OperatorConnection,
    pid: i32,
    database: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RecoveryContext {
    pub installation_id: String,
    pub timeline_id: String,
}

const MISSING_BASELINE: &str = "database has no baseline (schema version 0) — load it first:\n  prod: deploy/scripts/install.sh\n  dev:  bash scripts/load-test-schema.sh\nthen re-run 'mailctl schema apply' for the forward migrations";

async fn read_ledger(client: &impl GenericClient) -> Result<SchemaState, String> {
    let rows = client
        .query_typed(SCHEMA_LEDGER_SQL, &[])
        .await
        .map_err(|e| {
            if e.code().is_some_and(|c| c.code() == "42P01") {
                MISSING_BASELINE.to_owned()
            } else {
                format!("reading schema ledger: {}", error(e))
            }
        })?;
    let versions = rows
        .iter()
        .map(|row| row.try_get::<_, i32>(0))
        .collect::<Result<Vec<_>, _>>()
        .map_err(error)?;
    let state = compare_ledger(&versions).map_err(|e| match e {
        LedgerError::Empty => MISSING_BASELINE.to_owned(),
        _ => e.to_string(),
    })?;
    let marker = rows
        .first()
        .ok_or(MISSING_BASELINE)?
        .try_get(1)
        .map_err(error)?;
    verify_generation(marker).map_err(|e| e.to_string())?;
    Ok(state)
}

impl OperatorConnection {
    /// Read-only status. Never use this result to authorize an apply.
    pub async fn schema_status(&self) -> Result<SchemaState, String> {
        read_ledger(&self.client).await
    }

    /// Acquire the migration lock exactly once, before selecting any ledger.
    /// Dropping the handle closes the driver and releases the session lock.
    pub async fn lock_schema(self, expected_database: &str) -> Result<LockedSchema, String> {
        let login = self
            .client
            .query_typed_one(
                "SELECT current_user = 'setjoin_owner' AND session_user = current_user
                    AND current_database() = $1 AND r.rolcanlogin
                    AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreatedb)
                    AND NOT pg_catalog.pg_is_in_recovery()
             FROM pg_catalog.pg_roles r WHERE r.rolname = current_user",
                &[(&expected_database, Type::TEXT)],
            )
            .await
            .map_err(error)?;
        if !login.try_get::<_, bool>(0).map_err(error)? {
            return Err(
                "migration requires a direct setjoin_owner login on the expected database".into(),
            );
        }
        let row = self
            .client
            .query_typed_one(
                "SELECT pg_catalog.pg_backend_pid(), pg_catalog.pg_try_advisory_lock(21322,21840)",
                &[],
            )
            .await
            .map_err(error)?;
        if !row.try_get::<_, bool>(1).map_err(error)? {
            return Err("schema migration lock is held by another operator".into());
        }
        let pid = row.try_get(0).map_err(error)?;
        let locked = LockedSchema {
            db: self,
            pid,
            database: expected_database.to_owned(),
        };
        locked.check_lock().await?;
        Ok(locked)
    }
}

impl LockedSchema {
    pub fn backend_pid(&self) -> i32 {
        self.pid
    }

    pub async fn check_lock(&self) -> Result<(), String> {
        check_session(self.db.client(), self.pid, &self.database).await
    }

    pub async fn ledger(&self) -> Result<SchemaState, String> {
        self.check_lock().await?;
        let state = self.db.schema_status().await?;
        self.check_lock().await?;
        Ok(state)
    }

    /// Restrict the operator's proof lookup to a read-only snapshot.
    pub async fn read_only(&mut self) -> Result<OperatorSnapshot<'_>, String> {
        self.check_lock().await?;
        let snapshot = self.db.backup_snapshot().await?;
        check_session(&snapshot.tx, self.pid, &self.database).await?;
        Ok(snapshot)
    }

    pub async fn recovery_context(&self) -> Result<RecoveryContext, String> {
        self.ledger().await?;
        let sql = "SELECT installation_id::text, timeline_id::text FROM public.installation_identity_read()";
        let row = self
            .db
            .client
            .query_typed_one(sql, &[])
            .await
            .map_err(error)?;
        self.check_lock().await?;
        Ok(RecoveryContext {
            installation_id: row.try_get(0).map_err(error)?,
            timeline_id: row.try_get(1).map_err(error)?,
        })
    }

    /// JSON text from the owner-only reader for the package verifier.
    pub async fn backup_upgrade_input(&self) -> Result<String, String> {
        self.ledger().await?;
        let row = self
            .db
            .client
            .query_typed_one("SELECT public.backup_upgrade_input()::text", &[])
            .await
            .map_err(error)?;
        self.check_lock().await?;
        row.try_get(0).map_err(error)
    }

    pub async fn registry_digest(&self) -> Result<String, String> {
        self.check_lock().await?;
        let row = self
            .db
            .client
            .query_typed_one(
                "SELECT s.registry_digest FROM public.feature_toggle_registry_state s
                 WHERE s.singleton AND s.mode IN ('observe', 'enforce')
                   AND NOT EXISTS (SELECT FROM public.feature_toggles ft
                                    WHERE public.feature_registry_classify(ft.key) = 'unknown')",
                &[],
            )
            .await
            .map_err(|_| "missing or invalid feature registry".to_owned())?;
        self.check_lock().await?;
        row.try_get(0).map_err(error)
    }

    pub async fn posture(
        &self,
        roles: Option<DsnRoleSummary>,
    ) -> Result<RlsPreflightReport, String> {
        self.check_lock().await?;
        let report =
            inspect_rls_posture_operator(&self.db, PostureContext::OperatorOwner, roles).await?;
        self.check_lock().await?;
        Ok(report)
    }

    pub async fn verify_source(&self) -> Result<SchemaState, String> {
        self.verify_schema(false).await
    }

    async fn verify_schema(&self, require_grants: bool) -> Result<SchemaState, String> {
        let state = self.ledger().await?;
        let failures = self.posture(None).await?.fail_closed_errors();
        if !failures.is_empty() {
            return Err(format!(
                "schema owner preflight failed: {}",
                failures.join("; ")
            ));
        }
        self.check_ownership(require_grants).await?;
        Ok(state)
    }

    pub async fn verify_target(&self) -> Result<(), String> {
        if !self.verify_schema(true).await?.pending.is_empty() {
            return Err("database schema is behind the expected target".into());
        }
        if self.registry_digest().await? != COMPILED_REGISTRY_DIGEST {
            return Err("feature registry differs from the expected target".into());
        }
        self.check_lock().await
    }

    /// A previous attempt may have committed every migration but stopped
    /// before grant repair. Always provision and verify a current target.
    pub async fn provision_and_verify(&mut self) -> Result<ProvisionReport, String> {
        if !self.ledger().await?.pending.is_empty() {
            return Err("apply pending schema migrations before provisioning roles".into());
        }
        self.verify_ownership().await?;
        let report =
            provision_roles_and_verify_operator(&mut self.db, self.pid, &self.database).await?;
        self.verify_target().await?;
        Ok(report)
    }

    pub async fn set_runtime_password(&mut self, role: &str, password: &str) -> Result<(), String> {
        if !matches!(role, "setjoin_app" | "setjoin_worker") {
            return Err("unrecognized runtime role".into());
        }
        self.check_lock().await?;
        set_role_login_password(&mut self.db, role, password).await
    }

    pub async fn verify_ownership(&self) -> Result<(), String> {
        self.check_ownership(false).await
    }

    async fn check_ownership(&self, require_grants: bool) -> Result<(), String> {
        self.check_lock().await?;
        let row = self
            .db
            .client
            .query_typed_one(
                include_str!("schema/ownership.sql"),
                &[(&require_grants, Type::BOOL)],
            )
            .await
            .map_err(error)?;
        for (column, finding) in [
            (0, "setjoin_owner requires CREATE WITH GRANT OPTION and USAGE on public"),
            (1, "required extensions pgcrypto, pg_trgm and pg_stat_statements must be installed in public"),
            (2, "the migration ledger and Setjoin objects require dedicated DDL ownership"),
            (3, "app, worker and owner database roles must remain separate"),
            (4, "V035 evidence and reducer privileges differ from the provisioned contract"),
            (5, "V036 queue durability or reducer privileges differ from the provisioned contract"),
            (6, "V036 IMAP APPEND Message-ID metadata differs from the installed ledger or V037 INTERNALDATE metadata is inconsistent"),
        ] {
            if !row.try_get::<_, bool>(column).map_err(error)? {
                return Err(finding.into());
            }
        }
        Ok(())
    }
}
