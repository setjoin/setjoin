//! Admin role grants, email address policies, identity jobs and identity transitions.
//!
//! Each worker uses the dedicated worker pool and the deployment audit keys.
//! A tick processes its queue according to the job's lease and retry rules.
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use setjoin_pg::{Param, Row, StatementFailure, Type, WorkerPool, WorkerTx};
use std::future::Future;
use std::time::Duration;

type Error = String;

/// A random version-4 UUID.
pub fn new_uuid() -> String {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).expect("os randomness");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn format_pg_error(failure: StatementFailure) -> Error {
    match failure.sqlstate.as_deref() {
        Some(code) => format!("ERROR: {} (SQLSTATE {code})", failure.message),
        None => failure.message,
    }
}

async fn query_rw(pool: &WorkerPool, sql: &str, params: &[Param<'_>]) -> Result<Vec<Row>, Error> {
    let mut tx = pool.begin_read_write().await.map_err(format_pg_error)?;
    let rows = match tx.query(sql, params).await {
        Ok(rows) => rows,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(format_pg_error(e));
        }
    };
    tx.commit().await.map_err(format_pg_error)?;
    Ok(rows)
}

/// Run on an interval and cancel an in-flight tick when `stop` resolves.
async fn every<F, Fut>(
    interval: Duration,
    immediate: bool,
    stop: impl Future<Output = ()>,
    mut body: F,
) where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    tokio::pin!(stop);
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    if immediate {
        tokio::select! { biased; _ = &mut stop => return, _ = async { body().await } => {} }
    }
    loop {
        tokio::select! {
            biased;
            _ = &mut stop => return,
            _ = ticker.tick() => {
                tokio::select! { biased; _ = &mut stop => return, _ = async { body().await } => {} }
            }
        }
    }
}

// ---------------------------------------------------------------- bulk-role-jobs

// Rollback releases the claim. A peer may have finished the job before this update.
const MARK_BULK_ERROR: &str =
    "UPDATE bulk_role_jobs SET status='error', updated_at=now(), error=$2 \
                               WHERE id=$1 AND status='queued'";
const MARK_EAP_ERROR: &str =
    "UPDATE eap_apply_jobs SET status='error', updated_at=now(), error=$2 \
                              WHERE id=$1 AND status='queued'";

/// Claim, apply and settle a bulk role assignment in one
/// transaction so the row stays locked for the whole run.
pub struct BulkRoleJobs {
    pub db: WorkerPool,
}

impl BulkRoleJobs {
    pub const INTERVAL: Duration = Duration::from_secs(3);

    /// Execute one specific queued `bulk_role_jobs` row by ID (used by the
    /// durable `WorkQueue` `admin.bulk_role_apply` consumer, #549).
    pub async fn process_job_by_id(&self, job_id: i64) -> Result<bool, Error> {
        let mut tx = self
            .db
            .begin_read_write_bounded(Duration::from_secs(300))
            .await
            .map_err(format_pg_error)?;
        let rows = match tx
            .query(
                "SELECT id FROM bulk_role_jobs WHERE id=$1 AND status='queued' FOR UPDATE SKIP LOCKED",
                &[(&job_id, Type::INT8)],
            )
            .await
        {
            Ok(rows) => rows,
            Err(error) => {
                let _ = tx.rollback().await;
                return Err(format_pg_error(error));
            }
        };
        if rows.is_empty() {
            let _ = tx.rollback().await;
            return Ok(false);
        }
        if let Err(error) = tx
            .query(
                "UPDATE bulk_role_jobs SET status='running', updated_at=now() WHERE id=$1",
                &[(&job_id, Type::INT8)],
            )
            .await
        {
            let _ = tx.rollback().await;
            return Err(format_pg_error(error));
        }
        let applied = tx
            .query("SELECT bulk_role_job_apply($1)", &[(&job_id, Type::INT8)])
            .await
            .map(|_| ());
        self.settle_applied(tx, job_id, applied).await
    }

    /// Drain the queued bulk role jobs.
    pub async fn tick(&self) -> Result<(), Error> {
        loop {
            match self.process_once().await {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(error) => {
                    eprintln!("bulkroles: processOnce error: {error}");
                    return Err(error);
                }
            }
        }
    }

    pub async fn process_once(&self) -> Result<bool, Error> {
        self.process_once_bounded(Duration::from_secs(300)).await
    }

    pub async fn process_once_bounded(&self, timeout: Duration) -> Result<bool, Error> {
        let mut tx = self
            .db
            .begin_read_write_bounded(timeout)
            .await
            .map_err(format_pg_error)?;
        let claimed = self.claim_and_apply(&mut tx).await;
        let (id, applied) = match claimed {
            Ok(None) => {
                let _ = tx.rollback().await;
                return Ok(false);
            }
            Ok(Some(found)) => found,
            Err(error) => {
                let _ = tx.rollback().await;
                return Err(error);
            }
        };
        self.settle_applied(tx, id, applied).await
    }

    async fn settle_applied(
        &self,
        mut tx: WorkerTx,
        id: i64,
        applied: Result<(), StatementFailure>,
    ) -> Result<bool, Error> {
        match applied {
            Ok(()) => {
                // The reducer may have set status='error'; only promote running to done.
                let finish = tx
                    .query(
                        "UPDATE bulk_role_jobs SET status='done',updated_at=now() WHERE id=$1 AND status='running'",
                        &[(&id, Type::INT8)],
                    )
                    .await;
                if let Err(error) = finish {
                    let _ = tx.rollback().await;
                    return Err(format_pg_error(error));
                }
                tx.commit().await.map_err(format_pg_error)?;
                Ok(true)
            }
            Err(failure) => {
                // The failed statement left the transaction aborted: roll back (the
                // job returns to queued).
                let _ = tx.rollback().await;
                let detail = match failure.sqlstate.as_deref() {
                    Some(code) => format!("ERROR: {} (SQLSTATE {code})", failure.message),
                    None => failure.message.clone(),
                };
                let text = format!("bulk_role_job_apply: {detail}");
                if failure.sqlstate.as_deref() == Some("57014") {
                    // PostgreSQL query_canceled (statement timeout or cancellation):
                    // keep the job queued for retry.
                    eprintln!(
                        "bulkroles: job apply cancelled — left queued for retry id={id}: {detail}"
                    );
                    return Err(text);
                }
                if let Err(mark) = query_rw(
                    &self.db,
                    MARK_BULK_ERROR,
                    &[(&id, Type::INT8), (&text, Type::TEXT)],
                )
                .await
                {
                    eprintln!(
                        "bulkroles: failed to mark job error id={id}: {mark} (original {detail})"
                    );
                }
                Err(text)
            }
        }
    }

    /// `Ok(None)` when the queue is empty; otherwise the job id and the reducer's outcome.
    async fn claim_and_apply(
        &self,
        tx: &mut WorkerTx,
    ) -> Result<Option<(i64, Result<(), StatementFailure>)>, Error> {
        let rows = tx
            .query(
                "SELECT id FROM bulk_role_jobs WHERE status='queued' ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1",
                &[],
            )
            .await
            .map_err(format_pg_error)?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let id: i64 = row
            .try_get(0)
            .map_err(|e| format!("bulkroles: invalid job id: {e}"))?;
        tx.query(
            "UPDATE bulk_role_jobs SET status='running',updated_at=now() WHERE id=$1",
            &[(&id, Type::INT8)],
        )
        .await
        .map_err(format_pg_error)?;
        let applied = tx
            .query("SELECT bulk_role_job_apply($1)", &[(&id, Type::INT8)])
            .await
            .map(|_| ());
        Ok(Some((id, applied)))
    }

    pub async fn run_until(self: std::sync::Arc<Self>, stop: impl Future<Output = ()>) {
        eprintln!("bulkroles worker started interval={:?}", Self::INTERVAL);
        every(Self::INTERVAL, false, stop, || async {
            let _ = self.tick().await;
        })
        .await;
    }
}

// ------------------------------------------------------- email-address-policy-jobs

/// `email-address-policy-jobs` (`eap_apply_jobs` status/progress table +
/// `SKIP LOCKED` legacy drain + durable `WorkQueue` `admin.eap_apply` consumer, #549).
/// A running job can belong to a peer and must stay untouched on startup.
pub struct EapJobs {
    pub db: WorkerPool,
}

fn eap_applied_count(mut counts: impl Iterator<Item = Option<i32>>) -> Result<i32, Error> {
    match (counts.next(), counts.next()) {
        (Some(Some(count)), None) if count >= 0 => Ok(count),
        _ => Err("eapjobs: invalid applied count".into()),
    }
}

impl EapJobs {
    pub const INTERVAL: Duration = Duration::from_secs(3);

    pub fn new(db: WorkerPool) -> Self {
        Self { db }
    }

    /// Execute one specific queued `eap_apply_jobs` row by ID (used by the
    /// durable `WorkQueue` `admin.eap_apply` consumer, #549).
    pub async fn process_job_by_id(&self, job_id: i64) -> Result<bool, Error> {
        let mut tx = self
            .db
            .begin_read_write_bounded(Duration::from_secs(300))
            .await
            .map_err(|e| format!("eapjobs: begin tx: {}", format_pg_error(e)))?;
        let claim = tx
            .query(
                "UPDATE eap_apply_jobs SET status = 'running', updated_at = now() \
                 WHERE id = (SELECT id FROM eap_apply_jobs WHERE id = $1 AND status = 'queued' FOR UPDATE SKIP LOCKED) \
                 RETURNING id, policy_id",
                &[(&job_id, Type::INT8)],
            )
            .await;
        let rows = match claim {
            Ok(rows) => rows,
            Err(error) => {
                let _ = tx.rollback().await;
                return Err(format!("eapjobs: claim job: {}", format_pg_error(error)));
            }
        };
        let Some(row) = rows.first() else {
            let _ = tx.rollback().await;
            return Ok(false);
        };
        self.apply_claimed(tx, row).await
    }

    /// Drain queued jobs via `FOR UPDATE SKIP LOCKED`.
    pub async fn tick(&self) -> Result<(), Error> {
        loop {
            if !self.process_one().await? {
                return Ok(());
            }
        }
    }

    pub(crate) async fn process_one(&self) -> Result<bool, Error> {
        let mut tx = self
            .db
            .begin_read_write_bounded(Duration::from_secs(300))
            .await
            .map_err(|e| format!("eapjobs: begin tx: {}", format_pg_error(e)))?;
        let claim = tx
            .query(
                "UPDATE eap_apply_jobs SET status = 'running', updated_at = now() \
                 WHERE id = ( SELECT id FROM eap_apply_jobs WHERE status = 'queued' ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1 ) \
                 RETURNING id, policy_id",
                &[],
            )
            .await;
        let rows = match claim {
            Ok(rows) => rows,
            Err(error) => {
                let _ = tx.rollback().await;
                return Err(format!("eapjobs: claim job: {}", format_pg_error(error)));
            }
        };
        let Some(row) = rows.first() else {
            let _ = tx.rollback().await;
            return Ok(false);
        };
        self.apply_claimed(tx, row).await
    }

    async fn apply_claimed(&self, mut tx: WorkerTx, row: &Row) -> Result<bool, Error> {
        let job: i64 = match row.try_get(0) {
            Ok(id) => id,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(format!("eapjobs: invalid job id: {e}"));
            }
        };
        let policy: Option<i64> = match row.try_get(1) {
            Ok(policy) => policy,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(format!("eapjobs: invalid policy_id: {e}"));
            }
        };

        // Total up front: the bulk apply sweeps every policy-enabled primary mailbox.
        match tx
            .query(
                "SELECT email_address_policy_match_count(NULL,NULL,NULL,NULL)",
                &[],
            )
            .await
        {
            Ok(rows) => {
                if let Some(total) = rows.first().and_then(|r| r.try_get::<_, i32>(0).ok()) {
                    if let Err(error) = tx
                        .query(
                            "UPDATE eap_apply_jobs SET total=$2 WHERE id=$1",
                            &[(&job, Type::INT8), (&total, Type::INT4)],
                        )
                        .await
                    {
                        eprintln!(
                            "eapjobs: failed to set initial total job={job}: {}",
                            format_pg_error(error)
                        );
                    }
                }
            }
            Err(error) => {
                eprintln!(
                    "eapjobs: failed to count total candidates job={job}: {}",
                    format_pg_error(error)
                )
            }
        }

        let applied = tx
            .query(
                "SELECT email_address_policy_apply_bulk($1)",
                &[(&policy, Type::INT8)],
            )
            .await;
        let applied: i32 = match applied {
            Ok(rows) => match eap_applied_count(rows.iter().map(|row| row.try_get(0).ok())) {
                Ok(count) => count,
                Err(error) => {
                    let _ = tx.rollback().await;
                    return Err(error);
                }
            },
            Err(failure) => {
                let error = format_pg_error(failure);
                // The transaction is aborted: record the failure on a clean statement.
                let _ = tx.rollback().await;
                if let Err(update) = query_rw(
                    &self.db,
                    MARK_EAP_ERROR,
                    &[(&job, Type::INT8), (&error, Type::TEXT)],
                )
                .await
                {
                    eprintln!("eapjobs: failed to mark job as error job={job}: {update} (reducer {error})");
                }
                eprintln!("eapjobs: reducer failed job={job} policy={policy:?}: {error}");
                return Err(error);
            }
        };
        if let Err(error) = tx
            .query(
                "UPDATE eap_apply_jobs SET status = 'done', applied = $2, total = $2, updated_at = now() WHERE id = $1",
                &[(&job, Type::INT8), (&applied, Type::INT4)],
            )
            .await
        {
            let _ = tx.rollback().await;
            return Err(format!("eapjobs: mark done: {}", format_pg_error(error)));
        }
        tx.commit()
            .await
            .map_err(|e| format!("eapjobs: commit: {}", format_pg_error(e)))?;
        eprintln!("eapjobs: job completed job={job} policy={policy:?} applied={applied}");
        Ok(true)
    }

    pub async fn run_until(self: std::sync::Arc<Self>, stop: impl Future<Output = ()>) {
        eprintln!("eap apply worker started interval={:?}", Self::INTERVAL);
        every(Self::INTERVAL, false, stop, || async {
            let _ = self.tick().await;
        })
        .await;
    }
}

// ------------------------------------------------------------ identity-operations

const MAX_ARTIFACT_BYTES: usize = 25 << 20;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaimedJob {
    job_id: String,
    kind: String,
    source_id: Option<String>,
    transition_id: Option<String>,
    request: Option<Box<RawValue>>,
    progress: Option<Box<RawValue>>,
    #[serde(default)]
    failure_count: i64,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Cursor {
    processed: i64,
    links_observed: i64,
    conflicts_recorded: i64,
    next_after_user_id: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Batch {
    processed: i64,
    links_observed: i64,
    conflicts_recorded: i64,
    next_after_user_id: String,
    complete: bool,
    items: Option<Vec<BatchItem>>,
}

#[derive(Deserialize, Serialize)]
struct BatchItem {
    #[serde(rename = "userId", default)]
    user_id: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    result: Option<Box<RawValue>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BatchProgress<'a> {
    processed: i64,
    links_observed: i64,
    conflicts_recorded: i64,
    next_after_user_id: &'a str,
    complete: bool,
    items: Option<()>,
}

/// Lease one identity job per tick from
/// `identity_job_claim` and settle every batch through a reducer.
pub struct IdentityOperations {
    pub db: WorkerPool,
    worker_id: String,
}

impl IdentityOperations {
    pub const INTERVAL: Duration = Duration::from_secs(2);

    pub fn new(db: WorkerPool) -> Self {
        Self {
            db,
            worker_id: new_uuid(),
        }
    }

    /// Claim at most one job and run it.
    pub async fn tick(&self) -> Result<(), Error> {
        let rows = query_rw(
            &self.db,
            "SELECT identity_job_claim($1::uuid)::text",
            &[(&self.worker_id, Type::TEXT)],
        )
        .await?;
        let raw: Option<String> = rows.first().and_then(|r| r.get::<_, Option<String>>(0));
        let Some(raw) = raw.filter(|r| r != "null") else {
            return Ok(());
        };
        let job: ClaimedJob =
            serde_json::from_str(&raw).map_err(|e| format!("decode identity job claim: {e}"))?;
        if job.job_id.is_empty() || job.job_id == "00000000-0000-0000-0000-000000000000" {
            return Err("identity job claim has a missing or nil jobId".into());
        }
        let outcome = match job.kind.as_str() {
            "upgrade_backfill" => self.run_backfill(&job).await,
            "diagnostics" => self.run_diagnostics(&job).await,
            other => Err(format!("unsupported identity job kind {other:?}")),
        };
        let Err(failure) = outcome else {
            return Ok(());
        };
        let retryable = job.failure_count < 20;
        if let Err(settle) = query_rw(
            &self.db,
            "SELECT identity_job_fail($1::uuid,$2::uuid,$3,$4)",
            &[
                (&job.job_id, Type::TEXT),
                (&self.worker_id, Type::TEXT),
                (&"IDENTITY_JOB_EXECUTION", Type::TEXT),
                (&retryable, Type::BOOL),
            ],
        )
        .await
        {
            return Err(format!(
                "identity job failed ({failure}), settle failed: {settle}"
            ));
        }
        eprintln!(
            "identity operator job attempt failed job={} kind={} retryable={retryable}: {failure}",
            job.job_id, job.kind
        );
        Ok(())
    }

    async fn run_backfill(&self, job: &ClaimedJob) -> Result<(), Error> {
        let current: Cursor = job
            .progress
            .as_ref()
            .and_then(|p| serde_json::from_str(p.get()).ok())
            .unwrap_or_default();
        let after: i64 = if current.next_after_user_id.is_empty() {
            0
        } else {
            match current.next_after_user_id.parse::<i64>() {
                Ok(n) if n >= 0 => n,
                _ => return Err("invalid persisted backfill cursor".into()),
            }
        };
        let rows = query_rw(
            &self.db,
            "SELECT identity_legacy_backfill($1::bigint,$2::integer)::text",
            &[(&after, Type::INT8), (&500i32, Type::INT4)],
        )
        .await?;
        let raw: Option<String> = rows[0].get(0);
        let batch: Batch = serde_json::from_str(raw.as_deref().unwrap_or("null"))
            .map_err(|e| format!("decode identity backfill result: {e}"))?;
        let items = batch.items.as_deref().unwrap_or(&[]);
        if items.len() > 500 {
            return Err("identity backfill result exceeds the 500-person batch bound".into());
        }
        let items_json = match &batch.items {
            Some(items) => serde_json::to_string(items),
            None => Ok("null".to_owned()),
        }
        .map_err(|e| format!("encode identity backfill results: {e}"))?;
        let progress = serde_json::to_string(&BatchProgress {
            processed: batch.processed + current.processed,
            links_observed: batch.links_observed + current.links_observed,
            conflicts_recorded: batch.conflicts_recorded + current.conflicts_recorded,
            next_after_user_id: &batch.next_after_user_id,
            complete: batch.complete,
            items: None,
        })
        .map_err(|e| e.to_string())?;
        let conflicts = batch.conflicts_recorded + current.conflicts_recorded > 0;
        query_rw(
            &self.db,
            "SELECT identity_job_batch_settle($1::uuid,$2::uuid,$3::jsonb,$4::jsonb,$5,$6)",
            &[
                (&job.job_id, Type::TEXT),
                (&self.worker_id, Type::TEXT),
                (&items_json, Type::TEXT),
                (&progress, Type::TEXT),
                (&batch.complete, Type::BOOL),
                (&conflicts, Type::BOOL),
            ],
        )
        .await
        .map(|_| ())
    }

    async fn run_diagnostics(&self, job: &ClaimedJob) -> Result<(), Error> {
        #[derive(Deserialize)]
        struct Scope {
            #[serde(rename = "sinceSeconds", default)]
            since_seconds: i64,
        }
        let scope: Option<Scope> = job
            .request
            .as_ref()
            .and_then(|r| serde_json::from_str(r.get()).ok());
        let Some(since) = scope
            .map(|s| s.since_seconds)
            .filter(|s| (1..=86400).contains(s))
        else {
            return Err("invalid diagnostic request scope".into());
        };
        let evidence = self.diagnostic_evidence(job, since).await?;
        let created = jiff::Timestamp::now().to_string();
        let manifest = manifest_json(job, &created, since);
        let artifact = build_diagnostic_zip(&manifest, &evidence)?;
        if artifact.len() > MAX_ARTIFACT_BYTES {
            return Err("diagnostic artifact exceeds 25 MiB".into());
        }
        let redactions = r#"{"credentials":1,"emails":1,"externalSubjects":1,"personalProfiles":1,"rawAssertions":1}"#;
        let progress = format!(
            "{{\"bytes\":{},\"failed\":0,\"processed\":{}}}",
            artifact.len(),
            evidence.len()
        );
        query_rw(
            &self.db,
            "SELECT identity_job_complete($1::uuid,$2::uuid,'completed',$3::jsonb,$4,$5::jsonb,$6::jsonb)",
            &[
                (&job.job_id, Type::TEXT),
                (&self.worker_id, Type::TEXT),
                (&progress, Type::TEXT),
                (&artifact, Type::BYTEA),
                (&manifest, Type::TEXT),
                (&redactions, Type::TEXT),
            ],
        )
        .await
        .map(|_| ())
    }

    async fn diagnostic_evidence(
        &self,
        job: &ClaimedJob,
        since: i64,
    ) -> Result<Vec<String>, Error> {
        let mut tx = self
            .db
            .begin_repeatable_read_only()
            .await
            .map_err(format_pg_error)?;
        let out = async {
            let mut rows = Vec::new();
            if let Some(source) = &job.source_id {
                let id = match source.parse::<i64>() {
                    Ok(n) if n > 0 => n,
                    _ => return Err("invalid claimed source id".into()),
                };
                let found = tx
                    .query(
                        "SELECT jsonb_build_object( 'type','source', 'sourceId',s.id::text, 'sourceKey',s.source_key, 'kind',s.kind, 'state',s.state, 'generation',s.generation::text, 'mappingVersion',s.mapping_version::text, 'readMode',s.read_mode, 'lastSuccessAt',s.last_success_at, 'lastFailureAt',s.last_failure_at, 'lastErrorCode',s.last_error_code, 'inbox',jsonb_build_object( 'pending',(SELECT count(*) FROM identity_source_inbox i WHERE i.source_id=s.id AND i.state='pending'), 'quarantined',(SELECT count(*) FROM identity_source_inbox i WHERE i.source_id=s.id AND i.state='quarantined') ), 'divergences',jsonb_build_object( 'critical',(SELECT count(*) FROM identity_shadow_divergences d WHERE d.source_id=s.id AND d.state='open' AND d.divergence_class IN ( 'person_mismatch','authority_mismatch','access_mismatch')), 'expectedAmbiguity',(SELECT count(*) FROM identity_shadow_divergences d WHERE d.source_id=s.id AND d.state='open' AND d.divergence_class='expected_legacy_ambiguity') ) )::text FROM identity_sources s WHERE s.id=$1",
                        &[(&id, Type::INT8)],
                    )
                    .await
                    .map_err(format_pg_error)?;
                let row = found.first().ok_or("no rows in result set")?;
                rows.push(row.get::<_, String>(0));
            }
            if let Some(transition) = &job.transition_id {
                let found = tx
                    .query(
                        "SELECT jsonb_build_object( 'type','transition', 'transitionId',t.id, 'state',t.state, 'generation',t.transition_generation::text, 'transitionType',t.kind, 'createdAt',t.created_at, 'updatedAt',t.updated_at, 'effects',COALESCE(( SELECT jsonb_agg(jsonb_build_object( 'effectId',e.effect_id,'kind',e.effect_kind, 'state',e.state,'attemptCount',e.attempt_count, 'lastErrorCode',e.last_error_code ) ORDER BY e.effect_kind) FROM identity_transition_effects e WHERE e.transition_id=t.id ),'[]'::jsonb) )::text FROM identity_transitions t WHERE t.id=$1::uuid",
                        &[(transition, Type::TEXT)],
                    )
                    .await
                    .map_err(format_pg_error)?;
                let row = found.first().ok_or("no rows in result set")?;
                rows.push(row.get::<_, String>(0));
            }
            let since = i32::try_from(since).map_err(|e| e.to_string())?;
            let metrics = tx
                .query(
                    "SELECT jsonb_build_object( 'type','boundedMetrics', 'sinceSeconds',$1::integer, 'jobs',jsonb_build_object( 'queued',(SELECT count(*) FROM identity_jobs WHERE state='queued'), 'running',(SELECT count(*) FROM identity_jobs WHERE state='running') ), 'transitions',jsonb_build_object( 'pendingEffects',(SELECT count(*) FROM identity_transition_effects WHERE state<>'completed'), 'failedEffects',(SELECT count(*) FROM identity_transition_effects WHERE state='failed') ), 'candidates',jsonb_build_object( 'pending',(SELECT count(*) FROM identity_match_candidates WHERE status='pending'), 'deferred',(SELECT count(*) FROM identity_match_candidates WHERE status='deferred') ) )::text",
                    &[(&since, Type::INT4)],
                )
                .await
                .map_err(format_pg_error)?;
            rows.push(metrics[0].get::<_, String>(0));
            Ok(rows)
        }
        .await;
        match out {
            Ok(rows) => {
                tx.commit().await.map_err(format_pg_error)?;
                Ok(rows)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    pub async fn run_until(self: std::sync::Arc<Self>, stop: impl Future<Output = ()>) {
        every(Self::INTERVAL, true, stop, || async {
            if let Err(error) = self.tick().await {
                eprintln!("identity operator job tick failed: {error}");
            }
        })
        .await;
    }
}

/// Retain the compact, sorted manifest layout stored alongside the artifact.
fn manifest_json(job: &ClaimedJob, created: &str, since: i64) -> String {
    let text = |v: &str| serde_json::to_string(v).expect("string");
    let optional = |v: &Option<String>| v.as_deref().map_or("null".to_owned(), text);
    format!(
        "{{\"createdAt\":{},\"files\":[\"evidence.jsonl\"],\"jobId\":{},\"manifestVersion\":\"1\",\"redactionPolicy\":\"identity-diagnostics-v1\",\"scope\":{{\"sinceSeconds\":{since},\"sourceId\":{},\"transitionId\":{}}}}}",
        text(created),
        text(&job.job_id),
        optional(&job.source_id),
        optional(&job.transition_id),
    )
}

/// Store `manifest.json` then `evidence.jsonl` as deflated entries with
/// data descriptors, a fixed extended timestamp and Unix mode 0600.
pub fn build_diagnostic_zip(manifest: &str, evidence: &[String]) -> Result<Vec<u8>, Error> {
    use std::io::Write;
    let mut manifest_bytes = manifest.as_bytes().to_vec();
    manifest_bytes.push(b'\n');
    let mut lines = Vec::new();
    for row in evidence {
        if serde_json::from_str::<serde::de::IgnoredAny>(row).is_err() {
            return Err("invalid diagnostic evidence JSON".into());
        }
        lines.extend_from_slice(row.as_bytes());
        lines.push(b'\n');
    }
    struct Entry {
        name: &'static str,
        crc: u32,
        compressed: usize,
        size: usize,
        offset: usize,
    }
    let mut out: Vec<u8> = Vec::new();
    let mut entries = Vec::new();
    // The stored DOS date for 1970-01-01 wraps the year before the 1980 epoch.
    const DOS_DATE: u16 = 0xEC21;
    const EXTRA: [u8; 9] = [0x55, 0x54, 5, 0, 1, 0, 0, 0, 0];
    for (name, payload) in [
        ("manifest.json", manifest_bytes.as_slice()),
        ("evidence.jsonl", lines.as_slice()),
    ] {
        let offset = out.len();
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&DOS_DATE.to_le_bytes());
        out.extend_from_slice(&[0; 12]);
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(EXTRA.len() as u16).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&EXTRA);
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(payload).map_err(|e| e.to_string())?;
        let compressed = encoder.finish().map_err(|e| e.to_string())?;
        let mut crc = flate2::Crc::new();
        crc.update(payload);
        out.extend_from_slice(&compressed);
        out.extend_from_slice(&0x0807_4b50u32.to_le_bytes());
        out.extend_from_slice(&crc.sum().to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        entries.push(Entry {
            name,
            crc: crc.sum(),
            compressed: compressed.len(),
            size: payload.len(),
            offset,
        });
    }
    let directory = out.len();
    for e in &entries {
        out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        out.extend_from_slice(&0x0314u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&DOS_DATE.to_le_bytes());
        out.extend_from_slice(&e.crc.to_le_bytes());
        out.extend_from_slice(&(e.compressed as u32).to_le_bytes());
        out.extend_from_slice(&(e.size as u32).to_le_bytes());
        out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(EXTRA.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(0o100600u32 << 16).to_le_bytes());
        out.extend_from_slice(&(e.offset as u32).to_le_bytes());
        out.extend_from_slice(e.name.as_bytes());
        out.extend_from_slice(&EXTRA);
    }
    let size = out.len() - directory;
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(size as u32).to_le_bytes());
    out.extend_from_slice(&(directory as u32).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok(out)
}

// ------------------------------------------------------------ identity-transitions

/// Connection details for the configured LiveKit server.
#[derive(Clone)]
pub struct Rooms {
    pub endpoint: String,
    pub key: String,
    pub secret: String,
}

impl Rooms {
    async fn remove(&self, room: &str, identity: &str) -> Result<(), String> {
        crate::guest_worker::remove_participant(
            &self.endpoint,
            &self.key,
            &self.secret,
            room,
            identity,
        )
        .await
    }

    /// Evict through the horizon in microseconds since the epoch. A missing
    /// participant counts as success for one attempt. Keep polling until due.
    async fn evict_through(
        &self,
        room: &str,
        identity: &str,
        until_micros: Option<i64>,
    ) -> Result<(), String> {
        loop {
            self.remove(room, identity).await?;
            let now = now_micros();
            let Some(until) = until_micros.filter(|u| now < *u) else {
                return Ok(());
            };
            let wait = ((until - now) as u64).min(5_000_000);
            tokio::time::sleep(Duration::from_micros(wait)).await;
        }
    }
}

fn now_micros() -> i64 {
    jiff::Timestamp::now().as_microsecond()
}

const TRANSITION_BATCH: usize = 100;
const MAX_SESSION_EVICTION_ATTEMPTS: i32 = 60;
const SETTLE_SESSION_EVICTION: &str = "
    UPDATE identity_session_eviction_intents
       SET completed_at = CASE WHEN $5 THEN statement_timestamp() END,
           next_attempt_at = CASE WHEN $5 THEN statement_timestamp()
               WHEN $6::integer IS NULL THEN 'infinity'::timestamptz
               ELSE statement_timestamp() + make_interval(secs => $6::integer) END,
           last_error = $7
     WHERE id = $1 AND attempt_count = $2 AND room_name = $3 AND identity = $4
       AND completed_at IS NULL
     RETURNING id";

struct Effect {
    transition_id: String,
    effect_id: String,
    kind: String,
}

/// Deliver durable post-commit identity effects and session evictions.
pub struct IdentityTransitions {
    pub db: WorkerPool,
    pub rooms: Option<Rooms>,
    worker_id: String,
}

impl IdentityTransitions {
    pub const INTERVAL: Duration = Duration::from_secs(5);

    pub fn new(db: WorkerPool, rooms: Option<Rooms>) -> Self {
        Self {
            db,
            rooms,
            worker_id: format!("identity-transition-{}", new_uuid()),
        }
    }

    /// Process transition effects before session evictions.
    pub async fn tick(&self) {
        self.drain().await;
        self.drain_session_evictions().await;
    }

    async fn drain(&self) {
        for _ in 0..TRANSITION_BATCH {
            match self.claim().await {
                Err(error) => {
                    eprintln!("identity transition effect claim failed: {error}");
                    return;
                }
                Ok(None) => return,
                Ok(Some(effect)) => match self.process(&effect).await {
                    Err(error) => self.fail(&effect, &error).await,
                    Ok(()) => self.complete(&effect).await,
                },
            }
        }
    }

    async fn claim(&self) -> Result<Option<Effect>, Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Claimed {
            #[serde(default)]
            transition_id: String,
            #[serde(default)]
            effect_id: String,
            #[serde(default)]
            kind: String,
            #[serde(default)]
            attempt_count: i64,
        }
        let rows = query_rw(
            &self.db,
            "SELECT identity_transition_effect_claim($1,$2)::text",
            &[(&self.worker_id, Type::TEXT), (&120i32, Type::INT4)],
        )
        .await?;
        let raw: Option<String> = rows
            .first()
            .and_then(|r| r.get::<_, Option<String>>(0))
            .filter(|r| !r.is_empty());
        let Some(raw) = raw else {
            return Ok(None);
        };
        let claimed: Claimed = serde_json::from_str(&raw)
            .map_err(|e| format!("decode claimed identity transition effect: {e}"))?;
        if !is_uuid(&claimed.transition_id) {
            return Err("claimed identity transition has invalid transition id".into());
        }
        if !is_uuid(&claimed.effect_id) {
            return Err("claimed identity transition has invalid effect id".into());
        }
        if claimed.kind.is_empty() || !(1..=20).contains(&claimed.attempt_count) {
            return Err("claimed identity transition effect is invalid".into());
        }
        Ok(Some(Effect {
            transition_id: claimed.transition_id,
            effect_id: claimed.effect_id,
            kind: claimed.kind,
        }))
    }

    async fn process(&self, e: &Effect) -> Result<(), Error> {
        let (base, rollback) = match e.kind.strip_prefix("rollback_") {
            Some(base) => (base, true),
            None => (e.kind.as_str(), false),
        };
        match base {
            "auth_sessions" => Ok(()),
            "subscriber_notice" => {
                let state = if rollback {
                    "rollback_committed"
                } else {
                    "committed"
                };
                query_rw(
                    &self.db,
                    "SELECT app_notify( 'identity_transition', jsonb_build_object( 'transitionId',$1::text,'state',$2::text )::text )",
                    &[(&e.transition_id, Type::TEXT), (&state, Type::TEXT)],
                )
                .await
                .map(|_| ())
            }
            "livekit_sessions" => {
                let targets = query_rw(
                    &self.db,
                    "SELECT target_key,(extract(epoch FROM evict_until)*1000000)::bigint FROM identity_transition_effect_targets WHERE transition_id=$1::uuid AND effect_kind=$2 AND completed_at IS NULL ORDER BY target_key",
                    &[(&e.transition_id, Type::TEXT), (&e.kind, Type::TEXT)],
                )
                .await?;
                if targets.is_empty() {
                    return Ok(());
                }
                let Some(rooms) = &self.rooms else {
                    return Err("LiveKit is not configured".into());
                };
                for target in &targets {
                    let key: String = target.get(0);
                    let until: Option<i64> = target.get(1);
                    let Some((room, identity)) = key.split_once('|') else {
                        return Err("invalid LiveKit target".into());
                    };
                    rooms.evict_through(room, identity, until).await?;
                    query_rw(
                        &self.db,
                        "UPDATE identity_transition_effect_targets SET completed_at=statement_timestamp(),last_error=NULL WHERE transition_id=$1::uuid AND effect_kind=$2 AND target_key=$3",
                        &[
                            (&e.transition_id, Type::TEXT),
                            (&e.kind, Type::TEXT),
                            (&key, Type::TEXT),
                        ],
                    )
                    .await?;
                }
                Ok(())
            }
            _ => Err(format!("unknown effect kind {:?}", e.kind)),
        }
    }

    async fn complete(&self, e: &Effect) {
        if let Err(error) = query_rw(
            &self.db,
            "SELECT identity_transition_effect_complete($1,$2::uuid,$3::uuid,NULL)",
            &[
                (&self.worker_id, Type::TEXT),
                (&e.transition_id, Type::TEXT),
                (&e.effect_id, Type::TEXT),
            ],
        )
        .await
        {
            eprintln!("identity transition effect completion failed: {error}");
        }
    }

    async fn fail(&self, e: &Effect, effect_error: &str) {
        if let Err(error) = query_rw(
            &self.db,
            "SELECT identity_transition_effect_fail($1,$2::uuid,$3::uuid,$4,NULL)",
            &[
                (&self.worker_id, Type::TEXT),
                (&e.transition_id, Type::TEXT),
                (&e.effect_id, Type::TEXT),
                (&"effect_failed", Type::TEXT),
            ],
        )
        .await
        {
            eprintln!("identity transition effect failure recording failed: {error}");
        }
        eprintln!(
            "identity transition effect failed transition_id={} kind={}: {effect_error}",
            e.transition_id, e.kind
        );
    }

    async fn drain_session_evictions(&self) {
        for _ in 0..TRANSITION_BATCH {
            let rows = match query_rw(
                &self.db,
                "UPDATE identity_session_eviction_intents SET attempt_count=attempt_count+1, last_attempt_at=statement_timestamp(), next_attempt_at=statement_timestamp()+interval '2 minutes' WHERE id=( SELECT id FROM identity_session_eviction_intents WHERE completed_at IS NULL AND next_attempt_at<=statement_timestamp() ORDER BY next_attempt_at,id FOR UPDATE SKIP LOCKED LIMIT 1 ) RETURNING id,room_name,identity,(extract(epoch FROM retry_until)*1000000)::bigint,attempt_count",
                &[],
            )
            .await
            {
                Ok(rows) => rows,
                Err(error) => {
                    eprintln!("identity session eviction claim failed: {error}");
                    return;
                }
            };
            let Some(row) = rows.first() else {
                return;
            };
            let id: i64 = row.get(0);
            let room: String = row.get(1);
            let identity: String = row.get(2);
            let retry_until: i64 = row.get(3);
            let attempts: i32 = row.get(4);
            self.process_session_eviction(id, &room, &identity, retry_until, attempts)
                .await;
        }
    }

    async fn process_session_eviction(
        &self,
        id: i64,
        room: &str,
        identity: &str,
        retry_until: i64,
        attempts: i32,
    ) {
        let removed = match &self.rooms {
            Some(rooms) => rooms.remove(room, identity).await,
            None => Err("LiveKit is not configured".to_owned()),
        };
        let last_error = removed.err();
        let completed = last_error.is_none() && now_micros() >= retry_until;
        let delay = match &last_error {
            Some(_) if attempts >= MAX_SESSION_EVICTION_ATTEMPTS => None,
            Some(_) => Some((attempts.max(1) * 5).min(60)),
            None if completed => None,
            None => Some(5),
        };
        match query_rw(
            &self.db,
            SETTLE_SESSION_EVICTION,
            &[
                (&id, Type::INT8),
                (&attempts, Type::INT4),
                (&room, Type::TEXT),
                (&identity, Type::TEXT),
                (&completed, Type::BOOL),
                (&delay, Type::INT4),
                (&last_error, Type::TEXT),
            ],
        )
        .await
        {
            Err(error) => {
                eprintln!("identity session eviction settlement failed intent_id={id}: {error}");
            }
            Ok(rows) if rows.len() != 1 => {
                eprintln!("identity session eviction claim lost intent_id={id}");
            }
            Ok(_) if last_error.is_some() => match delay {
                Some(secs) => eprintln!("identity session eviction failed intent_id={id} attempt={attempts} retry_in={secs}s"),
                None => eprintln!("identity session eviction intent exhausted, dead-lettered intent_id={id} attempts={attempts}"),
            },
            Ok(_) => {}
        }
    }

    pub async fn run_until(self: std::sync::Arc<Self>, stop: impl Future<Output = ()>) {
        every(Self::INTERVAL, true, stop, || async {
            self.tick().await;
        })
        .await;
    }
}

/// `uuid.Parse` over the canonical hyphenated form the database emits.
fn is_uuid(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn shutdown_preempts_immediate_and_due_admin_dispatch() {
        let interval = Duration::from_secs(1);
        let mut dispatched = 0;
        let mut tick = || {
            dispatched += 1;
            std::future::ready(())
        };
        every(interval, true, std::future::ready(()), &mut tick).await;
        every(interval, false, tokio::time::sleep(interval), tick).await;
        assert_eq!(dispatched, 0);
    }

    #[test]
    fn eap_completion_requires_one_readable_applied_count() {
        for count in [0, 7] {
            assert_eq!(eap_applied_count([Some(count)].into_iter()), Ok(count));
        }
        assert!(eap_applied_count([].into_iter()).is_err());
        assert!(eap_applied_count([None].into_iter()).is_err());
        assert!(eap_applied_count([Some(-1)].into_iter()).is_err());
        assert!(eap_applied_count([Some(0), Some(1)].into_iter()).is_err());
    }

    #[tokio::test]
    async fn post_rollback_error_only_marks_the_still_queued_job() {
        let Some(dsn) = std::env::var("DB_WORKER_DSN")
            .ok()
            .filter(|s| !s.trim().is_empty())
        else {
            assert!(
                std::env::var("REQUIRE_DB").as_deref() != Ok("1"),
                "admin job settlement test requires DB_WORKER_DSN"
            );
            eprintln!("SETJOIN-PG-DB-SKIP (reason=no-dsn) test=admin_job_settlement");
            return;
        };
        let pool = WorkerPool::from_dsn(&dsn, 1).unwrap();
        let mut tx = pool.begin_read_write().await.unwrap();
        for sql in [
            "SET LOCAL search_path = pg_temp",
            "CREATE TEMP TABLE bulk_role_jobs ON COMMIT DROP AS
             SELECT id::bigint, status, now() AS updated_at, NULL::text AS error
             FROM (VALUES (1,'queued'), (2,'running'), (3,'done'), (4,'error')) v(id,status)",
            "CREATE TEMP TABLE eap_apply_jobs ON COMMIT DROP AS TABLE pg_temp.bulk_role_jobs",
        ] {
            tx.execute(sql, &[]).await.unwrap();
        }
        for sql in [MARK_BULK_ERROR, MARK_EAP_ERROR] {
            for (id, expected) in [(2_i64, 0), (3, 0), (4, 0), (1, 1), (1, 0)] {
                let changed = tx
                    .execute(sql, &[(&id, Type::INT8), (&"failed", Type::TEXT)])
                    .await
                    .unwrap();
                assert_eq!(changed, expected, "job {id}");
            }
        }
        tx.rollback().await.unwrap();
    }

    #[tokio::test]
    async fn session_eviction_rejects_stale_or_mismatched_settlement() {
        let Some(dsn) = std::env::var("DB_WORKER_DSN")
            .ok()
            .filter(|s| !s.trim().is_empty())
        else {
            assert!(
                std::env::var("REQUIRE_DB").as_deref() != Ok("1"),
                "session eviction test requires DB_WORKER_DSN"
            );
            eprintln!("SETJOIN-PG-DB-SKIP (reason=no-dsn) test=session_eviction");
            return;
        };
        let pool = WorkerPool::from_dsn(&dsn, 1).unwrap();
        let mut tx = pool.begin_read_write().await.unwrap();
        for sql in [
            "SET LOCAL search_path = pg_temp",
            "CREATE TEMP TABLE identity_session_eviction_intents ON COMMIT DROP AS
             SELECT id::bigint, 61 AS attempt_count, 'room'::text AS room_name,
                    'member'::text AS identity, NULL::timestamptz AS completed_at,
                    now() AS next_attempt_at, NULL::text AS last_error
             FROM (VALUES (1), (2), (3)) v(id)",
        ] {
            tx.execute(sql, &[]).await.unwrap();
        }
        for (id, attempt, room, identity, done, delay, expected) in [
            (1_i64, 60_i32, "room", "member", false, None, 0),
            (1, 61, "other", "member", true, None, 0),
            (1, 61, "room", "other", true, None, 0),
            (1, 61, "room", "member", false, None, 1),
            (1, 60, "room", "member", true, None, 0),
            (1, 60, "room", "member", false, Some(5_i32), 0),
            (2, 61, "room", "member", true, None, 1),
            (2, 61, "room", "member", false, Some(5), 0),
            (3, 61, "room", "member", false, Some(5), 1),
        ] {
            let error = (!done && delay.is_none()).then_some("failed");
            let rows = tx
                .query(
                    SETTLE_SESSION_EVICTION,
                    &[
                        (&id, Type::INT8),
                        (&attempt, Type::INT4),
                        (&room, Type::TEXT),
                        (&identity, Type::TEXT),
                        (&done, Type::BOOL),
                        (&delay, Type::INT4),
                        (&error, Type::TEXT),
                    ],
                )
                .await
                .unwrap();
            assert_eq!(rows.len(), expected);
        }
        let rows = tx
            .query(
                "SELECT id FROM identity_session_eviction_intents WHERE
                 (id=1 AND completed_at IS NULL AND next_attempt_at='infinity' AND last_error='failed')
                 OR (id=2 AND completed_at IS NOT NULL AND last_error IS NULL)
                 OR (id=3 AND completed_at IS NULL AND last_error IS NULL
                     AND next_attempt_at >= now()+interval '5 seconds' AND isfinite(next_attempt_at))",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 3);
        tx.rollback().await.unwrap();
    }

    #[tokio::test]
    async fn admin_job_workers_fail_closed_on_unreachable_pool() {
        let fast = WorkerPool::from_dsn_with(
            "postgres://u:p@127.0.0.1:1/db",
            1,
            setjoin_pg::Timeouts {
                pool_wait: Duration::from_millis(20),
                create: Duration::from_millis(20),
                statement: Duration::from_millis(20),
            },
        )
        .unwrap();
        let bulk = BulkRoleJobs { db: fast.clone() };
        assert!(bulk.process_job_by_id(1).await.is_err());
        assert!(bulk.process_once().await.is_err());
        assert!(bulk
            .process_once_bounded(Duration::from_millis(20))
            .await
            .is_err());
        assert!(bulk.tick().await.is_err());

        let eap = EapJobs::new(fast.clone());
        assert!(eap.process_job_by_id(1).await.is_err());
        assert!(eap.tick().await.is_err());

        let ops = IdentityOperations::new(fast.clone());
        assert!(ops.tick().await.is_err());

        let trans = IdentityTransitions::new(fast, None);
        trans.tick().await;
    }
}
