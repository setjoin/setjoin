//! One direct owner connection from source selection until activation.
//! A pool checkout or a second connection cannot carry this authority.
use super::{error, OperatorConnection, OperatorSnapshot};
use crate::{
    rls_preflight::{
        inspect_rls_posture_operator, provision_roles_and_verify_operator, set_role_login_password,
        DsnRoleSummary, PostureContext, ProvisionReport, RlsPreflightReport,
    },
    Type,
};
use setjoin_schema::{compare_ledger, feature_registry::COMPILED_REGISTRY_DIGEST, LedgerError, SchemaState};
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
    let versions = client.query_typed("SELECT version FROM public.schema_migrations ORDER BY version", &[])
        .await.map_err(|e| if e.code().is_some_and(|c| c.code() == "42P01") {
            MISSING_BASELINE.to_owned()
        } else {
            format!("reading schema ledger: {}", error(e))
        })?.iter().map(|row| row.try_get::<_, i32>(0))
        .collect::<Result<Vec<_>, _>>().map_err(error)?;
    compare_ledger(&versions).map_err(|e| match e {
        LedgerError::Empty => MISSING_BASELINE.to_owned(),
        _ => e.to_string(),
    })
}

impl OperatorConnection {
    /// Read-only status. Never use this result to authorize an apply.
    pub async fn schema_status(&self) -> Result<SchemaState, String> {
        read_ledger(&self.client).await
    }

    /// Acquire the migration lock exactly once, before selecting any ledger.
    /// Dropping the handle closes the driver and releases the session lock.
    pub async fn lock_schema(self, expected_database: &str) -> Result<LockedSchema, String> {
        let login = self.client.query_typed_one(
            "SELECT current_user = 'setjoin_owner' AND session_user = current_user
                    AND current_database() = $1 AND r.rolcanlogin
                    AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreatedb)
                    AND NOT pg_catalog.pg_is_in_recovery()
             FROM pg_catalog.pg_roles r WHERE r.rolname = current_user",
            &[(&expected_database, Type::TEXT)],
        ).await.map_err(error)?;
        if !login.try_get::<_, bool>(0).map_err(error)? {
            return Err("migration requires a direct setjoin_owner login on the expected database".into());
        }
        let row = self.client.query_typed_one(
            "SELECT pg_catalog.pg_backend_pid(), pg_catalog.pg_try_advisory_lock(21322,21840)", &[]
        ).await.map_err(error)?;
        if !row.try_get::<_,bool>(1).map_err(error)? {
            return Err("schema migration lock is held by another operator".into());
        }
        let pid = row.try_get(0).map_err(error)?;
        let locked = LockedSchema { db: self, pid, database: expected_database.to_owned() };
        locked.check_lock().await?;
        Ok(locked)
    }
}

async fn check_session(client: &impl GenericClient, pid: i32, database: &str) -> Result<(), String> {
    let row = client.query_typed_one(
        "SELECT pg_catalog.pg_backend_pid() = $1 AND current_database() = $2
                AND current_user = 'setjoin_owner' AND session_user = current_user
                AND EXISTS (SELECT FROM pg_catalog.pg_locks
                    WHERE locktype = 'advisory' AND pid = $1 AND granted
                      AND classid = 21322 AND objid = 21840 AND objsubid = 2
                      AND mode = 'ExclusiveLock')",
        &[(&pid, Type::INT4), (&database, Type::TEXT)],
    ).await.map_err(error)?;
    if !row.try_get::<_,bool>(0).map_err(error)? {
        return Err("lost schema migration lock or owner backend, inspect again on a new direct connection".into());
    }
    Ok(())
}

impl LockedSchema {
    pub fn backend_pid(&self) -> i32 { self.pid }

    pub async fn check_lock(&self) -> Result<(), String> {
        check_session(self.db.client(), self.pid, &self.database).await
    }

    pub async fn ledger(&self) -> Result<SchemaState, String> {
        self.check_lock().await?;
        self.db.schema_status().await
    }

    /// Restrict the operator's proof lookup to a read-only snapshot.
    pub async fn read_only(&mut self) -> Result<OperatorSnapshot<'_>, String> {
        self.check_lock().await?;
        self.db.backup_snapshot().await
    }

    /// Use only the reader belonging to the current authenticated schema.
    /// A failure after retirement cannot silently fall back to the old reader.
    pub async fn recovery_context(&self) -> Result<RecoveryContext, String> {
        let sql = if self.ledger().await?.current >= 336 {
            "SELECT (id->>'installationId')::uuid::text, (id->>'timelineId')::uuid::text
             FROM public.installation_identity_read() AS r(id)"
        } else {
            "SELECT (id->>'installationId')::uuid::text, (id->>'timelineId')::uuid::text
             FROM public.upgrade_recovery_identity_read() AS r(id)"
        };
        let row = self.db.client.query_typed_one(sql, &[]).await.map_err(error)?;
        Ok(RecoveryContext {
            installation_id: row.try_get(0).map_err(error)?,
            timeline_id: row.try_get(1).map_err(error)?,
        })
    }

    pub async fn registry_digest(&self) -> Result<String, String> {
        self.check_lock().await?;
        let row = self.db.client.query_typed_one(
            "SELECT s.registry_digest FROM public.feature_toggle_registry_state s
             WHERE s.singleton AND (s.mode = 'observe' OR (s.mode = 'enforce'
                AND NOT EXISTS (SELECT FROM public.feature_toggles ft
                     WHERE public.feature_registry_classify(ft.key) = 'unknown')))", &[]
        ).await.map_err(|_| "missing or invalid feature registry".to_owned())?;
        row.try_get(0).map_err(error)
    }

    pub async fn posture(&self, roles: Option<DsnRoleSummary>) -> Result<RlsPreflightReport, String> {
        self.check_lock().await?;
        inspect_rls_posture_operator(&self.db, PostureContext::OperatorOwner, roles).await
    }

    pub async fn verify_source(&self) -> Result<SchemaState, String> {
        let state = self.ledger().await?;
        let failures = self.posture(None).await?.fail_closed_errors();
        if !failures.is_empty() {
            return Err(format!("schema owner preflight failed: {}", failures.join("; ")));
        }
        self.verify_ownership().await?;
        Ok(state)
    }

    pub async fn verify_target(&self) -> Result<(), String> {
        if !self.verify_source().await?.pending.is_empty() {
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
        let report = provision_roles_and_verify_operator(&mut self.db, None).await?;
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
        self.check_lock().await?;
        let row = self.db.client.query_typed_one(include_str!("schema/ownership.sql"), &[])
            .await.map_err(error)?;
        for (column, finding) in [
            (0, "setjoin_owner requires CREATE WITH GRANT OPTION and USAGE on public"),
            (1, "required extensions pgcrypto, pg_trgm and pg_stat_statements must be installed in public"),
            (2, "the migration ledger and Setjoin objects require dedicated DDL ownership"),
            (3, "app, worker and owner database roles must remain separate"),
        ] {
            if !row.try_get::<_, bool>(column).map_err(error)? {
                return Err(finding.into());
            }
        }
        Ok(())
    }
}
