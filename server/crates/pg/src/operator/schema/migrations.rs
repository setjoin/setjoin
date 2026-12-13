use super::{check_session, error, read_ledger, LockedSchema, Type};
use setjoin_schema::{migration_body, MIGRATIONS};
use std::time::SystemTime;
use tokio_postgres::Transaction;

/// A package verifier supplies the authenticated identity and earliest expiry
/// of its release and recovery evidence. The database checks its own clock.
pub struct MigrationRelease {
    pub release_id: String,
    pub manifest_digest: String,
    pub valid_until: SystemTime,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MigrationEvidence {
    pub schema_version: i32,
    pub release_id: String,
    pub manifest_digest: String,
    pub migration_id: String,
    pub migration_sha256: String,
}

impl LockedSchema {
    pub async fn evidence(&self) -> Result<Vec<MigrationEvidence>, String> {
        let current = self.ledger().await?.current;
        let query = match current {
            ..178 => return Ok(Vec::new()),
            178..336 => {
                "SELECT schema_version,release_id,manifest_digest,migration_id,migration_sha256
                          FROM public.upgrade_schema_migration_evidence ORDER BY schema_version"
            }
            _ => {
                "SELECT schema_version,release_id,manifest_digest,migration_id,migration_sha256
                    FROM public.schema_migration_evidence ORDER BY schema_version"
            }
        };
        let rows = self.db.query(query, &[]).await?;
        self.check_lock().await?;
        rows.iter()
            .map(|row| {
                let schema_version = row.try_get(0).map_err(error)?;
                if schema_version > current || migration_body(schema_version).is_none() {
                    return Err("migration evidence lies outside the installed ledger".into());
                }
                Ok(MigrationEvidence {
                    schema_version,
                    release_id: row.try_get(1).map_err(error)?,
                    manifest_digest: row.try_get(2).map_err(error)?,
                    migration_id: row.try_get(3).map_err(error)?,
                    migration_sha256: row.try_get(4).map_err(error)?,
                })
            })
            .collect()
    }

    /// Commit an exact nonempty prefix of pending files and their provenance
    /// together. Pass a single version for an independently committed step,
    /// or the entire range for maintenance. No caller-supplied SQL is run.
    pub async fn apply_batch(
        &mut self,
        versions: &[i32],
        release: Option<&MigrationRelease>,
        before_step: impl FnMut(i32) -> Result<(), String>,
    ) -> Result<(), String> {
        if versions.is_empty() {
            return Err(
                "migration batch must be an exact nonempty prefix of the pending catalog".into(),
            );
        }
        self.apply_package_batch(&[], versions, release, before_step)
            .await
    }

    /// Commit V336+ adoption provenance for already-applied migrations and an
    /// optional nonempty prefix of pending migrations in one transaction.
    pub async fn apply_package_batch(
        &mut self,
        adoption_versions: &[i32],
        versions: &[i32],
        release: Option<&MigrationRelease>,
        mut before_step: impl FnMut(i32) -> Result<(), String>,
    ) -> Result<(), String> {
        if adoption_versions.is_empty() && versions.is_empty() {
            return Ok(());
        }
        let state = self.verify_source().await?;
        let pending = &MIGRATIONS[MIGRATIONS.len() - state.pending.len()..];
        let batch = if versions.is_empty() {
            &[]
        } else {
            pending
                .get(..versions.len())
                .filter(|steps| {
                    !steps.is_empty() && steps.iter().map(|m| m.0).eq(versions.iter().copied())
                })
                .ok_or("migration batch must be an exact nonempty prefix of the pending catalog")?
        };
        let mut adoption_steps = Vec::with_capacity(adoption_versions.len());
        if !adoption_versions.is_empty() {
            if release.is_none() {
                return Err("release identity is required to record adoption provenance".into());
            }
            for &v in adoption_versions {
                if v < 336 || v > state.current {
                    return Err(format!("invalid adoption migration version V{v}"));
                }
                let step = MIGRATIONS
                    .iter()
                    .copied()
                    .find(|m| m.0 == v)
                    .ok_or("missing embedded adoption migration")?;
                adoption_steps.push(step);
            }
        }
        let tx = self.db.client.transaction().await.map_err(error)?;
        check_session(&tx, self.pid, &self.database).await?;
        tx.batch_execute("LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE")
            .await
            .map_err(error)?;
        if read_ledger(&tx).await? != state {
            return Err("schema changed after preflight, inspect again".into());
        }
        for (version, name, raw) in adoption_steps {
            before_step(version)?;
            check_session(&tx, self.pid, &self.database).await?;
            let rel =
                release.ok_or("release identity is required to record adoption provenance")?;
            check_release_valid(&tx, rel).await?;
            record(&tx, rel, version, name, raw.as_bytes()).await?;
        }
        for &(version, name, raw) in batch {
            let sql = migration_body(version).ok_or("missing embedded migration body")?;
            before_step(version)?;
            check_session(&tx, self.pid, &self.database).await?;
            if let Some(release) = release {
                check_release_valid(&tx, release).await?;
            }
            tx.batch_execute(sql).await.map_err(|e| {
                format!(
                    "{name} failed (rolled back, schema unchanged): {}",
                    error(e)
                )
            })?;
            check_session(&tx, self.pid, &self.database).await?;
            if read_ledger(&tx).await?.current != version {
                return Err(format!("{name} recorded the wrong schema version"));
            }
            if let Some(release) = release.filter(|_| version >= 178) {
                record(&tx, release, version, name, raw.as_bytes()).await?;
            }
        }
        check_session(&tx, self.pid, &self.database).await?;
        tx.commit().await.map_err(|e|
            format!("migration COMMIT failed, inspect the locked ledger and evidence before retrying: {}", error(e)))?;
        self.check_lock().await
    }
}

async fn check_release_valid(
    tx: &Transaction<'_>,
    release: &MigrationRelease,
) -> Result<(), String> {
    let row = tx
        .query_typed_one(
            "SELECT pg_catalog.clock_timestamp() < $1",
            &[(&release.valid_until, Type::TIMESTAMPTZ)],
        )
        .await
        .map_err(error)?;
    if !row.try_get::<_, bool>(0).map_err(error)? {
        return Err("release or recovery evidence expired before migration".into());
    }
    Ok(())
}

async fn record(
    tx: &Transaction<'_>,
    release: &MigrationRelease,
    version: i32,
    name: &str,
    raw: &[u8],
) -> Result<(), String> {
    // V336 moves the evidence within its transaction. A conflicting row must
    // fail, including on a resume. Never replace an existing attestation.
    let (insert, verify) = if version >= 336 {
        (
            "INSERT INTO public.schema_migration_evidence
               (schema_version,release_id,manifest_digest,migration_id,migration_sha256)
             VALUES ($1,$2,$3,$4,pg_catalog.encode(pg_catalog.sha256($5),'hex'))",
            "SELECT FROM public.schema_migration_evidence
             WHERE schema_version=$1 AND release_id=$2 AND manifest_digest=$3
                 AND migration_id=$4 AND migration_sha256=pg_catalog.encode(pg_catalog.sha256($5),'hex')",
        )
    } else {
        (
            "INSERT INTO public.upgrade_schema_migration_evidence
               (schema_version,release_id,manifest_digest,migration_id,migration_sha256)
             VALUES ($1,$2,$3,$4,pg_catalog.encode(pg_catalog.sha256($5),'hex'))",
            "SELECT FROM public.upgrade_schema_migration_evidence
             WHERE schema_version=$1 AND release_id=$2 AND manifest_digest=$3
                 AND migration_id=$4 AND migration_sha256=pg_catalog.encode(pg_catalog.sha256($5),'hex')",
        )
    };
    let params: &[crate::Param<'_>] = &[
        (&version, Type::INT4),
        (&release.release_id, Type::TEXT),
        (&release.manifest_digest, Type::TEXT),
        (&name, Type::TEXT),
        (&raw, Type::BYTEA),
    ];
    tx.query_typed(insert, params).await.map_err(error)?;
    tx.query_typed_one(verify, params)
        .await
        .map_err(|_| format!("{name} migration evidence differs"))?;
    Ok(())
}
