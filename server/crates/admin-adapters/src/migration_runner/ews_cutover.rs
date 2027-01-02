//! Stage B for a completed EWS import. The authenticated mailbox owner is
//! the holder, the job is the run, and the tenant is the mailbox domain.
//! Never accept those IDs or the identity map from the source document.
//! The private cutover head pins the version mirrored in job progress.
//! Only hashes and checkpoint metadata belong there, never report contents,
//! credentials, signatures, message images or the production write journal.

use super::{
    cutover_orchestrator::{Phase, Step},
    delta_checkpoint::Progress,
    ews_throttle_budget::ThrottleBudget,
    exchange_migration_engine::{
        EngineError, ExchangeIo, ExchangeMigrationEngine, MigrationReceipt, SyncStatus,
    },
    Db, Orchestrator, Type, WorkerTx,
};
use crate::migration_cutover_verify::{CutoverEvidence, VerificationError, VerifiedProperties};
use serde::{Deserialize, Serialize};
use setjoin_mailboxes::{
    permission_migrator::MailboxGrant,
    write_fence::{
        CutoverCheckpoint, CutoverOwners, CutoverReceipt, FenceCheckpoint, FenceError, FenceScope,
        FenceVersion, JournalHead, JournalRecord, MailboxFence, Protocol, Sha256Digest,
        SignedCutover, TargetWrite,
    },
};
use std::collections::BTreeSet;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Fence(FenceError),
    Verification(VerificationError),
    Engine(EngineError),
    Storage,
    PropertiesChanged,
    /// Configure both target policies to match the manifest before retrying.
    SentCopyMismatch {
        required_sent_as: bool,
        required_on_behalf: bool,
    },
    /// The adapter acknowledged this page. Reconcile the fence before polling
    /// again and never replay the page as if the commit had failed.
    CommittedPageRecheck {
        progress: Progress,
        last: bool,
        cause: Box<Error>,
    },
}

impl From<FenceError> for Error {
    fn from(error: FenceError) -> Self {
        Self::Fence(error)
    }
}
impl From<EngineError> for Error {
    fn from(error: EngineError) -> Self {
        Self::Engine(error)
    }
}

/// Fresh epochs must come from trusted authority storage. Resume is a
/// separate operation: a missing durable checkpoint is never a fresh run.
pub enum Start {
    Fresh {
        fence_epoch: u64,
        authority_epoch: u64,
        frozen_at_unix: u64,
    },
    /// Resume the source freeze only. Supply the same batch at Freeze with
    /// its committed folder checkpoints and protected cursors (see freeze_ews).
    Resume(FenceVersion),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredFence {
    checkpoint: FenceCheckpoint,
    version: FenceVersion,
    properties: Sha256Digest,
}

impl StoredFence {
    fn check_successor(
        &self,
        successor: FenceScope,
        epoch: u64,
        authority: u64,
    ) -> Result<(), FenceError> {
        self.checkpoint.verify(self.version)?;
        let prior = self.version.scope;
        if prior.tenant_id != successor.tenant_id
            || prior.mailbox_id != successor.mailbox_id
            || prior.run_id >= successor.run_id
        {
            return Err(FenceError::ScopeMismatch);
        }
        let rolled_back = self.checkpoint.rolled_back_at_unix.is_some();
        if self.checkpoint.cutover_at_unix.is_some() && !rolled_back {
            return Err(FenceError::AlreadyCutOver);
        }
        // freeze_source increments the supplied fence epoch. After rollback
        // the new run must also start with a strictly newer authority.
        if epoch < self.version.fence_epoch
            || authority < self.checkpoint.authority_epoch
            || (rolled_back && authority == self.checkpoint.authority_epoch)
        {
            return Err(FenceError::EpochMismatch);
        }
        Ok(())
    }

    fn capture(fence: &MailboxFence, properties: Sha256Digest) -> Result<Self, Error> {
        Ok(Self {
            checkpoint: fence.checkpoint(),
            version: fence.version()?,
            properties,
        })
    }

    fn restore(
        &self,
        scope: FenceScope,
        expected: FenceVersion,
        signed: Option<SignedCutover<'_>>,
        records: &[JournalRecord],
    ) -> Result<MailboxFence, Error> {
        if expected.scope != scope || self.version.scope != scope {
            return Err(FenceError::ScopeMismatch.into());
        }
        // Compare the independently loaded head, including same-epoch appends.
        if self.version != expected {
            return Err(FenceError::EpochMismatch.into());
        }
        Ok(MailboxFence::restore(
            self.checkpoint,
            self.version,
            signed,
            records,
        )?)
    }

    fn restore_frozen(
        &self,
        expected: FenceVersion,
        properties: &VerifiedProperties,
    ) -> Result<MailboxFence, Error> {
        let fence = self.restore(properties.scope, expected, None, &[])?;
        if self.properties != properties.digest || self.checkpoint.source_frozen_at_unix.is_none() {
            return Err(Error::PropertiesChanged);
        }
        Ok(fence)
    }

    async fn save(
        &self,
        tx: &mut WorkerTx,
        prior: Option<FenceVersion>,
        evidence: Option<Vec<u8>>,
    ) -> Result<(), Error> {
        if self.properties == [0; 32]
            || self.version.sha256 == [0; 32]
            || self.checkpoint.head.is_some_and(|h| h.sha256 == [0; 32])
        {
            return Err(FenceError::InvalidCheckpoint.into());
        }
        self.checkpoint.verify(self.version)?;
        let state = serde_json::to_string(self).map_err(|_| Error::Storage)?;
        let scope = self.version.scope;
        let epoch = self.version.fence_epoch.to_string();
        let authority = self.checkpoint.authority_epoch.to_string();
        let previous = prior.map(|v| v.sha256.to_vec());
        let hash = self.checkpoint.head.map(|h| h.sha256.to_vec());
        let sequence = i64::from(self.checkpoint.head.map_or(0, |h| h.sequence));
        // A new run must insert. A transition must match the independently
        // locked prior version. Never create authority from a progress patch.
        let args: &[setjoin_pg::Param<'_>] = &[
            (&scope.run_id, Type::INT8),
            (&scope.tenant_id, Type::INT8),
            (&scope.mailbox_id, Type::INT8),
            (&scope.holder_id, Type::INT8),
            (&epoch, Type::TEXT),
            (&authority, Type::TEXT),
            (&self.version.sha256.as_slice(), Type::BYTEA),
            (&evidence, Type::BYTEA),
            (&sequence, Type::INT8),
            (&hash, Type::BYTEA),
            (&previous, Type::BYTEA),
        ];
        let heads = tx.query(
            "WITH changed AS (
                UPDATE public.ews_cutover_heads SET fence_epoch=$5::numeric,authority_epoch=$6::numeric,
                  version_sha256=$7,signed_evidence=coalesce($8,signed_evidence),
                  journal_sequence=$9,journal_sha256=$10,updated_at=pg_catalog.clock_timestamp()
                WHERE run_id=$1 AND tenant_id=$2 AND mailbox_id=$3 AND holder_id=$4
                  AND version_sha256=$11 RETURNING run_id
             ), created AS (
                INSERT INTO public.ews_cutover_heads(run_id,tenant_id,mailbox_id,holder_id,
                  fence_epoch,authority_epoch,version_sha256,signed_evidence,journal_sequence,journal_sha256)
                SELECT $1,$2,$3,$4,$5::numeric,$6::numeric,$7,$8,$9,$10 WHERE $11 IS NULL
                RETURNING run_id
             )
             SELECT run_id FROM changed UNION ALL SELECT run_id FROM created", args)
             .await.map_err(|_| Error::Storage)?;
        if !matches!(heads.as_slice(), [row] if row.try_get::<_, i64>(0).ok() == Some(scope.run_id))
        {
            return Err(Error::Storage);
        }
        // The progress guard must see the new head from a prior command in this transaction.
        let rows = tx
            .query(
                "SELECT public.migration_orchestrate($1,'progress',pg_catalog.jsonb_build_object(
                    'progress',pg_catalog.jsonb_build_object('ewsFenceV2',$2::jsonb)))->>'status'",
                &[(&scope.run_id, Type::INT8), (&state, Type::TEXT)],
            )
            .await
            .map_err(|_| Error::Storage)?;
        if !matches!(rows.as_slice(), [row] if matches!(row.try_get::<_,&str>(0),Ok("completed"))) {
            return Err(Error::Storage);
        }
        Ok(())
    }
}

async fn protected_head(
    tx: &mut WorkerTx,
    scope: FenceScope,
    saved: Option<&StoredFence>,
) -> Result<Option<Vec<u8>>, Error> {
    let rows = tx
        .query(
            "SELECT tenant_id,mailbox_id,holder_id,fence_epoch::text,authority_epoch::text,
                version_sha256,journal_sequence,journal_sha256,signed_evidence
         FROM public.ews_cutover_heads WHERE run_id=$1 AND tenant_id=$2 AND mailbox_id=$3 AND holder_id=$4",
            &[(&scope.run_id, Type::INT8), (&scope.tenant_id, Type::INT8), (&scope.mailbox_id, Type::INT8), (&scope.holder_id, Type::INT8)],
        )
        .await
        .map_err(|_| Error::Storage)?;
    let (row, saved) = match (rows.as_slice(), saved) {
        ([], None) => return Ok(None),
        ([row], Some(saved)) => (row, saved),
        _ => return Err(FenceError::InvalidCheckpoint.into()),
    };
    let head = saved.checkpoint.head;
    let evidence: Option<Vec<u8>> = row.try_get(8).map_err(|_| Error::Storage)?;
    if saved.version.scope != scope
        || saved.properties == [0; 32]
        || row.try_get::<_, i64>(0).ok() != Some(scope.tenant_id)
        || row.try_get::<_, i64>(1).ok() != Some(scope.mailbox_id)
        || row.try_get::<_, i64>(2).ok() != Some(scope.holder_id)
        || row.try_get::<_, String>(3).ok() != Some(saved.version.fence_epoch.to_string())
        || row.try_get::<_, String>(4).ok() != Some(saved.checkpoint.authority_epoch.to_string())
        || row.try_get::<_, &[u8]>(5).ok() != Some(saved.version.sha256.as_slice())
        || row.try_get::<_, i64>(6).ok() != Some(i64::from(head.map_or(0, |h| h.sequence)))
        || row.try_get::<_, Option<Vec<u8>>>(7).ok() != Some(head.map(|h| h.sha256.to_vec()))
        || saved.checkpoint.cutover_at_unix.is_some() != evidence.is_some()
        || evidence.as_ref().is_some_and(Vec::is_empty)
    {
        return Err(FenceError::InvalidCheckpoint.into());
    }
    saved.checkpoint.verify(saved.version)?;
    Ok(evidence)
}

// Serialize even unfenced mailboxes. Sort the hash values, since different
// mailbox keys can collide or sort in the opposite order to their IDs.
async fn lock_mailboxes(
    tx: &mut WorkerTx,
    scopes: &[FenceScope],
    grantees: &[i64],
) -> Result<(), Error> {
    let mut users = BTreeSet::new();
    let mut mailboxes = BTreeSet::new();
    let mut keys = Vec::new();
    for s in scopes {
        if !mailboxes.insert(s.mailbox_id) {
            return Err(FenceError::ScopeMismatch.into());
        }
        users.insert((s.holder_id, s.tenant_id));
        keys.push(format!("ews-cutover:{}:{}", s.tenant_id, s.mailbox_id));
        for &user in grantees {
            if !users.insert((user, s.tenant_id)) {
                return Err(FenceError::ScopeMismatch.into());
            }
        }
    }
    tx.query(
        "SELECT pg_catalog.pg_advisory_xact_lock(k) FROM
         (SELECT DISTINCT pg_catalog.hashtextextended(v,0) k
          FROM pg_catalog.unnest($1::text[]) v ORDER BY k) locks ORDER BY k",
        &[(&keys, Type::TEXT_ARRAY)],
    )
    .await
    .map_err(|_| Error::Storage)?;
    let (ids, tenants): (Vec<_>, Vec<_>) = users.into_iter().unzip();
    let rows = tx
        .query(
            "SELECT u.id FROM public.users u JOIN unnest($1::bigint[], $2::bigint[]) s(id,tenant)
         ON u.id=s.id AND u.domain_id=s.tenant WHERE u.enabled ORDER BY u.id FOR UPDATE OF u",
            &[(&ids, Type::INT8_ARRAY), (&tenants, Type::INT8_ARRAY)],
        )
        .await
        .map_err(|_| Error::Storage)?;
    if rows.len() != ids.len() {
        return Err(FenceError::ScopeMismatch.into());
    }
    let ids: Vec<_> = mailboxes.into_iter().collect();
    let rows = tx
        .query(
            "SELECT m.id FROM public.mailboxes m WHERE m.id=ANY($1) AND m.enabled
         ORDER BY m.id FOR UPDATE OF m",
            &[(&ids, Type::INT8_ARRAY)],
        )
        .await
        .map_err(|_| Error::Storage)?;
    if rows.len() != scopes.len() {
        return Err(FenceError::ScopeMismatch.into());
    }
    tx.query(
        "SELECT mailbox_id FROM public.mailbox_lifecycle WHERE mailbox_id=ANY($1)
              ORDER BY mailbox_id FOR SHARE",
        &[(&ids, Type::INT8_ARRAY)],
    )
    .await
    .map_err(|_| Error::Storage)?;
    if !grantees.is_empty() {
        tx.query(
            "SELECT mailbox_id FROM public.mailbox_delegates WHERE mailbox_id=ANY($1)
                  ORDER BY mailbox_id,user_id,permission FOR UPDATE",
            &[(&ids, Type::INT8_ARRAY)],
        )
        .await
        .map_err(|_| Error::Storage)?;
    }
    // Lock all jobs (including predecessors) before their sources and heads.
    let jobs = tx
        .query(
            "SELECT j.id FROM public.migration_jobs j WHERE j.target_mailbox_id=ANY($1)
         AND (j.progress ? 'ewsFenceV2' OR j.id=ANY($2)) ORDER BY j.id FOR UPDATE OF j",
            &[
                (&ids, Type::INT8_ARRAY),
                (
                    &scopes.iter().map(|s| s.run_id).collect::<Vec<_>>(),
                    Type::INT8_ARRAY,
                ),
            ],
        )
        .await
        .map_err(|_| Error::Storage)?;
    let runs = jobs
        .iter()
        .map(|row| row.try_get::<_, i64>(0))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::Storage)?;
    tx.query(
        "SELECT i.job_id FROM public.migration_source_instances i WHERE i.job_id=ANY($1)
              ORDER BY i.job_id,i.id FOR UPDATE OF i",
        &[(&runs, Type::INT8_ARRAY)],
    )
    .await
    .map_err(|_| Error::Storage)?;
    let heads = tx
        .query(
            "SELECT run_id FROM public.ews_cutover_heads WHERE mailbox_id=ANY($1)
              ORDER BY run_id FOR UPDATE",
            &[(&ids, Type::INT8_ARRAY)],
        )
        .await
        .map_err(|_| Error::Storage)?;
    for head in heads {
        let run = head.try_get::<_, i64>(0).map_err(|_| Error::Storage)?;
        if runs.binary_search(&run).is_err() {
            return Err(FenceError::InvalidCheckpoint.into());
        }
    }
    Ok(())
}

async fn lock(
    tx: &mut WorkerTx,
    scope: FenceScope,
    grantees: &[i64],
) -> Result<Option<StoredFence>, Error> {
    lock_mailboxes(tx, &[scope], grantees).await?;
    let saved = locked_job(tx, scope).await?;
    protected_head(tx, scope, saved.as_ref()).await?;
    Ok(saved)
}

async fn locked_job(tx: &mut WorkerTx, scope: FenceScope) -> Result<Option<StoredFence>, Error> {
    let rows = tx
        .query(
            include_str!("ews_cutover_lock.sql"),
            &[
                (&scope.run_id, Type::INT8),
                (&scope.mailbox_id, Type::INT8),
                (&scope.tenant_id, Type::INT8),
                (&scope.holder_id, Type::INT8),
            ],
        )
        .await
        .map_err(|_| Error::Storage)?;
    let [row] = rows.as_slice() else {
        return Err(FenceError::ScopeMismatch.into());
    };
    let raw: Option<String> = row.try_get(0).map_err(|_| Error::Storage)?;
    let saved: Option<StoredFence> = raw
        .map(|value| {
            setjoin_contracts::json::parse_json(value.as_bytes()).map_err(|_| Error::Storage)
        })
        .transpose()?;
    Ok(saved)
}

async fn check_floor(
    tx: &mut WorkerTx,
    scope: FenceScope,
    epoch: u64,
    authority: u64,
) -> Result<(), Error> {
    let rows = tx
        .query(
            "SELECT (progress->'ewsFenceV2')::text, id, user_id FROM public.migration_jobs \
         WHERE target_mailbox_id=$1 AND id<$2 AND progress ? 'ewsFenceV2' ORDER BY id DESC LIMIT 1",
            &[(&scope.mailbox_id, Type::INT8), (&scope.run_id, Type::INT8)],
        )
        .await
        .map_err(|_| Error::Storage)?;
    if let Some(row) = rows.first() {
        let raw: &str = row.try_get(0).map_err(|_| Error::Storage)?;
        let prior: StoredFence =
            setjoin_contracts::json::parse_json(raw.as_bytes()).map_err(|_| Error::Storage)?;
        let run: i64 = row.try_get(1).map_err(|_| Error::Storage)?;
        let holder: i64 = row.try_get(2).map_err(|_| Error::Storage)?;
        if prior.version.scope.run_id != run || prior.version.scope.holder_id != holder {
            return Err(FenceError::ScopeMismatch.into());
        }
        protected_head(tx, prior.version.scope, Some(&prior)).await?;
        prior.check_successor(scope, epoch, authority)?;
    }
    Ok(())
}

async fn load_journal(tx: &mut WorkerTx, scope: FenceScope) -> Result<Vec<JournalRecord>, Error> {
    let rows = tx.query(
        "SELECT sequence,head_sha256,authority_epoch::text,protocol,pg_catalog.uuid_send(operation_id),
                pg_catalog.uuid_send(object_id),before_sha256,after_sha256,
                message_id,received_at IS NOT NULL AND pg_catalog.isfinite(received_at)
         FROM public.ews_target_write_journal
         WHERE run_id=$1 AND tenant_id=$2 AND mailbox_id=$3 AND holder_id=$4 ORDER BY sequence",
        &[(&scope.run_id, Type::INT8), (&scope.tenant_id, Type::INT8),
          (&scope.mailbox_id, Type::INT8), (&scope.holder_id, Type::INT8)]
    ).await.map_err(|_| Error::Storage)?;
    rows.iter()
        .map(|r| {
            let bytes = |i: usize| r.try_get::<_, &[u8]>(i).map_err(|_| Error::Storage);
            let digest = |i: usize| {
                r.try_get::<_, Option<&[u8]>>(i)
                    .map_err(|_| Error::Storage)?
                    .map(|v| v.try_into().map_err(|_| Error::Storage))
                    .transpose()
            };
            let head = JournalHead {
                sequence: r
                    .try_get::<_, i64>(0)
                    .map_err(|_| Error::Storage)?
                    .try_into()
                    .map_err(|_| Error::Storage)?,
                sha256: bytes(1)?.try_into().map_err(|_| Error::Storage)?,
            };
            let write = TargetWrite {
                authority_epoch: r
                    .try_get::<_, &str>(2)
                    .map_err(|_| Error::Storage)?
                    .parse()
                    .map_err(|_| Error::Storage)?,
                protocol: match r.try_get::<_, &str>(3).map_err(|_| Error::Storage)? {
                    "smtp" => Protocol::Smtp,
                    "imap" => Protocol::Imap,
                    "jmap" => Protocol::Jmap,
                    "dav" => Protocol::Dav,
                    "ecf" => Protocol::Ecf,
                    _ => return Err(Error::Storage),
                },
                operation_id: bytes(4)?.try_into().map_err(|_| Error::Storage)?,
                object_id: bytes(5)?.try_into().map_err(|_| Error::Storage)?,
                before: digest(6)?,
                after: digest(7)?,
                mailbox_id: scope.mailbox_id,
            };
            let id: Option<i64> = r.try_get(8).map_err(|_| Error::Storage)?;
            let located: bool = r.try_get(9).map_err(|_| Error::Storage)?;
            if head.sha256 == [0; 32]
                || id.is_some_and(|v| v <= 0)
                || id.is_some() != located
                || (write.protocol == Protocol::Smtp
                    && (!located || write.before.is_some() || write.after.is_none()))
            {
                return Err(Error::Storage);
            }
            Ok(JournalRecord { head, write })
        })
        .collect()
}

/// Independently retained worker inputs. Never accept scope or trusted
/// approvers from the persisted checkpoint itself.
pub struct MailboxTarget<'a> {
    pub scope: FenceScope,
    pub expected: FenceVersion,
    pub signed: SignedCutover<'a>,
    pub records: &'a [JournalRecord],
}

impl MailboxTarget<'_> {
    fn check_envelope(&self, stored: Option<&[u8]>) -> Result<(), Error> {
        let stored = stored.ok_or(FenceError::InvalidCheckpoint)?;
        if stored != self.signed.envelope()? {
            return Err(FenceError::InvalidCheckpoint.into());
        }
        Ok(())
    }

    fn restore_locked(
        &self,
        saved: &StoredFence,
        records: &[JournalRecord],
    ) -> Result<LockedFence, Error> {
        if records != self.records {
            return Err(FenceError::JournalMismatch.into());
        }
        Ok(LockedFence {
            fence: saved.restore(self.scope, self.expected, Some(self.signed), records)?,
            properties: saved.properties,
            rollback_until: self.signed.checkpoint.rollback_until,
        })
    }
}

pub struct LockedFence {
    fence: MailboxFence,
    properties: Sha256Digest,
    rollback_until: u64,
}

pub struct MessageLocator {
    pub message_id: i64,
    pub received_at: String,
}

pub struct WriteReceipt(Option<MessageLocator>);
impl From<()> for WriteReceipt {
    fn from(_: ()) -> Self {
        Self(None)
    }
}
impl From<MessageLocator> for WriteReceipt {
    fn from(locator: MessageLocator) -> Self {
        Self(Some(locator))
    }
}

impl LockedFence {
    fn require_active_cutover(&self, properties: &VerifiedProperties) -> Result<(), Error> {
        let checkpoint = self.fence.checkpoint();
        if checkpoint.scope != properties.scope {
            return Err(FenceError::ScopeMismatch.into());
        }
        if self.properties != properties.digest {
            return Err(Error::PropertiesChanged);
        }
        if checkpoint.source_frozen_at_unix.is_none()
            || checkpoint.cutover_at_unix.is_none()
            || checkpoint.frozen_at_unix.is_some()
            || checkpoint.rolled_back_at_unix.is_some()
        {
            return Err(FenceError::InvalidTransition.into());
        }
        Ok(())
    }

    /// Persist the freeze before beginning inverse execution.
    pub async fn freeze_target_in_tx(
        &mut self,
        tx: &mut WorkerTx,
        now: u64,
    ) -> Result<(FenceVersion, JournalHead), Error> {
        let prior = self.fence.version()?;
        let head = self.fence.freeze_target(prior, now)?;
        let next = StoredFence::capture(&self.fence, self.properties)?;
        next.save(tx, Some(prior), None).await?;
        Ok((next.version, head))
    }

    /// Only the trusted rollback worker may attest disposition of every
    /// inverse through this independently retained head and source reconciliation.
    pub async fn finish_rollback_in_tx(
        &mut self,
        tx: &mut WorkerTx,
        head: JournalHead,
        now: u64,
        source_reconciled: bool,
    ) -> Result<FenceVersion, Error> {
        let prior = self.fence.version()?;
        self.fence
            .finish_rollback(prior, head, now, source_reconciled)?;
        let next = StoredFence::capture(&self.fence, self.properties)?;
        next.save(tx, Some(prior), None).await?;
        Ok(next.version)
    }
}

pub type LockedFences = std::collections::BTreeMap<i64, LockedFence>;

/// All returned fences belong to this worker transaction. Discard them on
/// any error, including failed persistence or a failed caller mutation.
pub async fn lock_ews_targets(
    tx: &mut WorkerTx,
    targets: &[MailboxTarget<'_>],
) -> Result<LockedFences, Error> {
    let scopes = targets.iter().map(|t| t.scope).collect::<Vec<_>>();
    lock_mailboxes(tx, &scopes, &[]).await?;
    let mut locked = LockedFences::new();
    for t in targets {
        let saved = locked_job(tx, t.scope)
            .await?
            .ok_or(FenceError::InvalidCheckpoint)?;
        let evidence = protected_head(tx, t.scope, Some(&saved)).await?;
        t.check_envelope(evidence.as_deref())?;
        let records = load_journal(tx, t.scope).await?;
        locked.insert(t.scope.mailbox_id, t.restore_locked(&saved, &records)?);
    }
    Ok(locked)
}

/// The caller owns the transaction and must roll it back on any failure.
pub async fn append_ews_write_in_tx(
    tx: &mut WorkerTx,
    locked: &mut LockedFence,
    write: TargetWrite,
    locator: Option<MessageLocator>,
) -> Result<FenceVersion, Error> {
    if locator.as_ref().is_some_and(|l| {
        l.message_id <= 0
            || setjoin_contracts::rfc3339::parse_strict(&l.received_at)
                .is_none_or(|parts| parts.nanosecond % 1000 != 0)
    }) || (write.protocol == Protocol::Smtp
        && (locator.is_none() || write.before.is_some() || write.after.is_none()))
    {
        return Err(FenceError::InvalidWrite.into());
    }
    let expected = locked.fence.version()?;
    let now = u64::try_from(jiff::Timestamp::now().as_second()).map_err(|_| Error::Storage)?;
    if now >= locked.rollback_until
        || locked
            .fence
            .checkpoint()
            .cutover_at_unix
            .is_none_or(|at| at > now)
    {
        return Err(FenceError::OutsideRollbackWindow.into());
    }
    let head = locked.fence.append(expected, write)?;
    let next = StoredFence::capture(&locked.fence, locked.properties)?;
    let scope = expected.scope;
    if write.protocol != Protocol::Smtp {
        // The standalone protocol reducers already own the mutation and
        // journal insert. The V035 append reducer admits SMTP creates only.
        if load_journal(tx, scope).await? != locked.fence.records() {
            return Err(FenceError::JournalMismatch.into());
        }
        next.save(tx, Some(expected), None).await?;
        return Ok(next.version);
    }
    let record = serde_json::to_string(&serde_json::json!({
        "head":head,"write":write,
        "message_id":locator.as_ref().map(|l|l.message_id),
        "received_at":locator.as_ref().map(|l|&l.received_at),
    }))
    .map_err(|_| Error::Storage)?;
    let state = serde_json::to_string(&next).map_err(|_| Error::Storage)?;
    let rows = tx
        .query(
            "SELECT public.ews_target_write_append($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb)",
            &[
                (&scope.run_id, Type::INT8),
                (&scope.tenant_id, Type::INT8),
                (&scope.mailbox_id, Type::INT8),
                (&scope.holder_id, Type::INT8),
                (&expected.sha256.as_slice(), Type::BYTEA),
                (&record, Type::TEXT),
                (&state, Type::TEXT),
            ],
        )
        .await
        .map_err(|_| Error::Storage)?;
    if rows.len() != 1 {
        return Err(Error::Storage);
    }
    Ok(next.version)
}

async fn begin_cutover(db: &Db) -> Result<WorkerTx, Error> {
    use std::time::Duration;
    db.0.begin_read_committed_write_bounded_with(
        Duration::from_secs(30),
        Some(Duration::from_secs(30)),
        Some(Duration::from_secs(3)),
    )
    .await
    .map_err(|_| Error::Storage)
}

async fn transaction<T>(
    db: &Db,
    scope: FenceScope,
    grantees: &[i64],
    operation: impl std::ops::AsyncFnOnce(&mut WorkerTx, Option<StoredFence>) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut tx = begin_cutover(db).await?;
    let result = match lock(&mut tx, scope, grantees).await {
        Ok(saved) => operation(&mut tx, saved).await,
        Err(e) => Err(e),
    };
    finish_cutover(tx, result).await
}

async fn finish_cutover<T>(tx: WorkerTx, result: Result<T, Error>) -> Result<T, Error> {
    match result {
        Ok(value) => {
            tx.commit().await.map_err(|_| Error::Storage)?;
            Ok(value)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

fn permission(grant: MailboxGrant) -> &'static str {
    match grant {
        MailboxGrant::Read => "read",
        MailboxGrant::SendAs => "send_as",
        MailboxGrant::SendOnBehalf => "send_on_behalf",
    }
}

async fn migrate_delegates(
    tx: &mut WorkerTx,
    properties: &VerifiedProperties,
) -> Result<(), Error> {
    let scope = properties.scope;
    check_sent_copy(tx, properties).await?;
    for (user, rights) in &properties.grants {
        if *user == scope.holder_id {
            return Err(FenceError::ScopeMismatch.into());
        }
        for &grant in rights {
            // Resolve the trusted individual to a live primary address in this
            // domain. Recheck the entire effective result before commit.
            let rows = tx.query(
                "SELECT public.mailbox_delegate_grant($1,$2,u.email,$3) FROM public.users u \
                 JOIN LATERAL public.resolve_identity(u.email) r ON r.user_id=u.id AND r.domain_id=u.domain_id \
                 WHERE u.id=$4 AND u.domain_id=$5 AND u.enabled",
                &[
                    (&scope.holder_id, Type::INT8),
                    (&scope.mailbox_id, Type::INT8),
                    (&permission(grant), Type::TEXT),
                    (user, Type::INT8),
                    (&scope.tenant_id, Type::INT8),
                ],
            ).await.map_err(|_| Error::Storage)?;
            if rows.len() != 1 {
                return Err(FenceError::ScopeMismatch.into());
            }
        }
    }
    check_target(tx, properties).await
}

fn require_sent_copy(
    properties: &VerifiedProperties,
    sent: bool,
    behalf: bool,
) -> Result<(), Error> {
    if sent != properties.sent_as_copy || behalf != properties.behalf_copy {
        return Err(Error::SentCopyMismatch {
            required_sent_as: properties.sent_as_copy,
            required_on_behalf: properties.behalf_copy,
        });
    }
    Ok(())
}

async fn check_sent_copy(tx: &mut WorkerTx, properties: &VerifiedProperties) -> Result<(), Error> {
    let scope = properties.scope;
    let rows = tx
        .query(
            "SELECT message_copy_for_sent_as_enabled, message_copy_for_send_on_behalf_enabled \
             FROM public.mailboxes WHERE id=$1 AND user_id=$2 AND domain_id=$3 AND enabled",
            &[
                (&scope.mailbox_id, Type::INT8),
                (&scope.holder_id, Type::INT8),
                (&scope.tenant_id, Type::INT8),
            ],
        )
        .await
        .map_err(|_| Error::Storage)?;
    let [row] = rows.as_slice() else {
        return Err(Error::PropertiesChanged);
    };
    require_sent_copy(
        properties,
        row.try_get(0).map_err(|_| Error::Storage)?,
        row.try_get(1).map_err(|_| Error::Storage)?,
    )
}

async fn check_target(tx: &mut WorkerTx, properties: &VerifiedProperties) -> Result<(), Error> {
    let scope = properties.scope;
    let rows = tx
        .query(
            "SELECT m.message_copy_for_sent_as_enabled,m.message_copy_for_send_on_behalf_enabled, \
             d.user_id,d.permission,u.domain_id \
         FROM public.mailboxes m LEFT JOIN public.mailbox_delegates d ON d.mailbox_id=m.id \
         LEFT JOIN public.users u ON u.id=d.user_id AND u.enabled \
         WHERE m.id=$1 AND m.user_id=$2 AND m.domain_id=$3",
            &[
                (&scope.mailbox_id, Type::INT8),
                (&scope.holder_id, Type::INT8),
                (&scope.tenant_id, Type::INT8),
            ],
        )
        .await
        .map_err(|_| Error::Storage)?;
    if rows.is_empty() {
        return Err(Error::PropertiesChanged);
    }
    let mut expected = BTreeSet::new();
    for (&id, rights) in &properties.grants {
        for &grant in rights {
            expected.insert((id, permission(grant).to_owned()));
        }
    }
    for row in &rows {
        let sent: bool = row.try_get(0).map_err(|_| Error::Storage)?;
        let behalf: bool = row.try_get(1).map_err(|_| Error::Storage)?;
        require_sent_copy(properties, sent, behalf)?;
        if let Some(user) = row
            .try_get::<_, Option<i64>>(2)
            .map_err(|_| Error::Storage)?
        {
            let right: String = row.try_get(3).map_err(|_| Error::Storage)?;
            let domain: i64 = row.try_get(4).map_err(|_| Error::PropertiesChanged)?;
            if domain != scope.tenant_id || !expected.remove(&(user, right)) {
                return Err(Error::PropertiesChanged);
            }
        }
    }
    if !expected.is_empty() {
        return Err(Error::PropertiesChanged);
    }
    Ok(())
}

/// IO must be bound to the same independently authorized job as the engine.
/// Fence each durable projection and page acknowledgement against the frozen
/// version in its own transaction. Poll checks cannot protect an in-flight write.
pub trait ScopedExchangeIo: ExchangeIo {
    fn scope(&self) -> FenceScope;
}

pub struct FrozenMigration<'a> {
    db: Db,
    engine: ExchangeMigrationEngine<'a>,
    properties: VerifiedProperties,
    version: FenceVersion,
    published: Option<PublishedApproval>,
}

// Retain just the original approval in memory until confirmation. The caller
// may release its signing inputs immediately after sign_off returns.
struct PublishedApproval {
    checkpoint: CutoverCheckpoint,
    owners: CutoverOwners,
    receipt: CutoverReceipt,
    evidence_sha256: Sha256Digest,
}

impl PublishedApproval {
    fn capture(signed: SignedCutover<'_>) -> Self {
        Self {
            checkpoint: signed.checkpoint.clone(),
            owners: signed.owners.clone(),
            receipt: signed.receipt.clone(),
            evidence_sha256: signed.evidence_sha256,
        }
    }

    fn signed(&self) -> SignedCutover<'_> {
        SignedCutover {
            checkpoint: &self.checkpoint,
            owners: &self.owners,
            receipt: &self.receipt,
            evidence_sha256: self.evidence_sha256,
        }
    }
}

/// A recovered sign-off can only confirm the observed switch. It cannot
/// poll Exchange, change the target, or request another pair of signatures.
pub struct SignedMigration<'a> {
    migration: FrozenMigration<'a>,
    records: &'a [JournalRecord],
}

impl SignedMigration<'_> {
    pub async fn confirm_mx_flip(&mut self) -> Result<MigrationReceipt, Error> {
        self.migration.confirm_with_journal(self.records).await
    }
}

fn check_signed_snapshot(
    engine: &ExchangeMigrationEngine<'_>,
    properties: &VerifiedProperties,
    evidence: &CutoverEvidence<'_>,
    signed: SignedCutover<'_>,
) -> Result<(), Error> {
    if engine.current().phase != Phase::Cutover {
        return Err(FenceError::InvalidTransition.into());
    }
    if !engine.matches_scope(properties.scope)
        || signed.checkpoint.run_id != properties.scope.run_id
    {
        return Err(FenceError::ScopeMismatch.into());
    }
    let verified = properties
        .evidence_digest(evidence)
        .map_err(Error::Verification)?;
    if engine.final_digest(verified)? != signed.evidence_sha256 {
        return Err(FenceError::InvalidCheckpoint.into());
    }
    Ok(())
}

async fn check_published(
    db: &Db,
    properties: &VerifiedProperties,
    target: &MailboxTarget<'_>,
) -> Result<(), Error> {
    if target.scope != properties.scope || target.expected.scope != properties.scope {
        return Err(FenceError::ScopeMismatch.into());
    }
    let mut tx = begin_cutover(db).await?;
    let result = async {
        let locked = lock_ews_targets(&mut tx, std::slice::from_ref(target)).await?;
        let fence = locked
            .get(&properties.scope.mailbox_id)
            .ok_or(FenceError::ScopeMismatch)?;
        fence.require_active_cutover(properties)?;
        check_target(&mut tx, properties).await
    }
    .await;
    finish_cutover(tx, result).await
}

fn complete_mx_flip(
    engine: &mut ExchangeMigrationEngine<'_>,
    recheck: Result<(), Error>,
) -> Result<MigrationReceipt, Error> {
    recheck?;
    let key = engine.current();
    engine.confirm_mx_flip(key)?;
    Ok(engine.apply(key, Step::AdvanceTo(Phase::Completed))?)
}

fn rechecked_page(status: SyncStatus, check: Result<(), Error>) -> Result<SyncStatus, Error> {
    match (status, check) {
        (_, Ok(())) => Ok(status),
        (SyncStatus::Pending, Err(cause)) => Err(cause),
        (SyncStatus::Committed { progress, last }, Err(cause)) => {
            Err(Error::CommittedPageRecheck {
                progress,
                last,
                cause: Box::new(cause),
            })
        }
    }
}

impl Orchestrator {
    /// Resolve unknown commits from the worker pool. A missing row or a
    /// malformed checkpoint must not be mistaken for permission to start over.
    pub async fn ews_fence_version(&self, scope: FenceScope) -> Result<FenceVersion, Error> {
        transaction(&self.0.db(), scope, &[], async |_, saved| {
            let saved = saved.ok_or(FenceError::InvalidCheckpoint)?;
            saved.checkpoint.verify(saved.version)?;
            if saved.version.scope != scope {
                return Err(FenceError::InvalidCheckpoint.into());
            }
            Ok(saved.version)
        })
        .await
    }

    /// Call after draining the source. Use decimal tenant/mailbox IDs and
    /// the job ID as the engine batch. No unsigned path can publish authority.
    ///
    /// For Start::Resume, reconstruct the engine through Freeze by replaying
    /// trusted page receipts locally. Compare each engine.checkpoint(folder)
    /// with the protected checkpoint at that boundary. Replay any subsequent
    /// final pages through sync_next before switching to live requests. The
    /// engine validates ExchangeIo::cursor against each committed checkpoint.
    /// Stop on a missing receipt or cursor. The job fence stores neither.
    pub async fn freeze_ews<'a>(
        &self,
        mut engine: ExchangeMigrationEngine<'a>,
        properties: VerifiedProperties,
        start: Start,
    ) -> Result<FrozenMigration<'a>, Error> {
        let scope = properties.scope;
        if !engine.matches_scope(scope) || engine.current().phase != Phase::Freeze {
            return Err(FenceError::ScopeMismatch.into());
        }
        let db = self.0.db();
        let ids: Vec<_> = match &start {
            Start::Fresh { .. } => properties.grants.keys().copied().collect(),
            Start::Resume(_) => Vec::new(),
        };
        let version = transaction(&db, scope, &ids, async |tx, saved| match (start, saved) {
            (
                Start::Fresh {
                    fence_epoch,
                    authority_epoch,
                    frozen_at_unix,
                },
                None,
            ) => {
                let mut fence = MailboxFence::new(scope, fence_epoch, authority_epoch)?;
                check_floor(tx, scope, fence_epoch, authority_epoch).await?;
                fence.freeze_source(fence.version()?, frozen_at_unix)?;
                migrate_delegates(tx, &properties).await?;
                let next = StoredFence::capture(&fence, properties.digest)?;
                next.save(tx, None, None).await?;
                Ok(next.version)
            }
            (Start::Resume(expected), Some(saved)) => {
                saved.restore_frozen(expected, &properties)?;
                check_target(tx, &properties).await?;
                Ok(expected)
            }
            _ => Err(FenceError::EpochMismatch.into()),
        })
        .await?;
        engine.apply(engine.current(), Step::AdvanceTo(Phase::FinalSync))?;
        Ok(FrozenMigration {
            db,
            engine,
            properties,
            version,
            published: None,
        })
    }

    /// Recover after sign_off committed but before confirming MX. Replay
    /// trusted page receipts locally through Cutover and supply the original
    /// pre-switch inventories. Later deliveries belong only in the journal.
    /// Pin the latest version and complete journal independently, including
    /// appends that did not advance the epoch. This path makes no writes.
    pub async fn resume_ews_cutover<'a>(
        &self,
        engine: ExchangeMigrationEngine<'a>,
        properties: VerifiedProperties,
        evidence: &CutoverEvidence<'_>,
        target: MailboxTarget<'a>,
    ) -> Result<SignedMigration<'a>, Error> {
        check_signed_snapshot(&engine, &properties, evidence, target.signed)?;
        let db = self.0.db();
        check_published(&db, &properties, &target).await?;
        Ok(SignedMigration {
            migration: FrozenMigration {
                db,
                engine,
                properties,
                version: target.expected,
                published: Some(PublishedApproval::capture(target.signed)),
            },
            records: target.records,
        })
    }

    /// Standalone writes still run the caller's mutation on this transaction.
    /// Existing non-SMTP reducers return () and persist the record themselves.
    /// For SMTP the mutation returns its locator for the worker append reducer.
    pub async fn commit_ews_write<L: Into<WriteReceipt>>(
        &self,
        scope: FenceScope,
        expected: FenceVersion,
        signed: SignedCutover<'_>,
        records: &[JournalRecord],
        write: TargetWrite,
        apply: impl std::ops::AsyncFnOnce(&mut WorkerTx, JournalRecord) -> Result<L, Error>,
    ) -> Result<FenceVersion, Error> {
        let target = MailboxTarget {
            scope,
            expected,
            signed,
            records,
        };
        let db = self.0.db();
        let mut tx = begin_cutover(&db).await?;
        let result = async {
            let mut locked = lock_ews_targets(&mut tx, std::slice::from_ref(&target)).await?;
            let fence = locked
                .get_mut(&target.scope.mailbox_id)
                .ok_or(FenceError::ScopeMismatch)?;
            // Preview with the same engine so the mutation sees its exact
            // authorized record before the append checks the created row.
            let mut preview =
                MailboxFence::restore(fence.fence.checkpoint(), expected, Some(signed), records)?;
            let head = preview.append(expected, write)?;
            let WriteReceipt(locator) = apply(&mut tx, JournalRecord { head, write }).await?.into();
            append_ews_write_in_tx(&mut tx, fence, write, locator).await
        }
        .await;
        finish_cutover(tx, result).await
    }
}

impl FrozenMigration<'_> {
    pub fn version(&self) -> FenceVersion {
        self.version
    }

    async fn check_poll_fence(&self) -> Result<(), Error> {
        let scope = self.version.scope;
        transaction(&self.db, scope, &[], async |_, saved| {
            let saved = saved.ok_or(FenceError::InvalidCheckpoint)?;
            saved.restore_frozen(self.version, &self.properties)?;
            Ok(())
        })
        .await
    }

    pub async fn sync_next(
        &mut self,
        folder: &str,
        budget: &mut ThrottleBudget,
        io: &mut impl ScopedExchangeIo,
    ) -> Result<SyncStatus, Error> {
        let scope = self.version.scope;
        if io.scope() != scope {
            return Err(FenceError::ScopeMismatch.into());
        }
        self.check_poll_fence().await?;
        let status = self
            .engine
            .sync_next(self.engine.current(), folder, budget, io)?;
        rechecked_page(status, self.check_poll_fence().await)
    }

    /// Sign the bound digest as CutoverCheckpoint.evidence_sha256. Pass the
    /// unbound digest as SignedCutover.evidence_sha256. Reverify both at commit.
    pub async fn signing_evidence(
        &mut self,
        evidence: &CutoverEvidence<'_>,
    ) -> Result<(Sha256Digest, Sha256Digest), Error> {
        let verified = self
            .properties
            .evidence_digest(evidence)
            .map_err(Error::Verification)?;
        let digest = self.engine.final_digest(verified)?;
        let bound = transaction(&self.db, self.version.scope, &[], async |tx, saved| {
            let saved = saved.ok_or(FenceError::InvalidCheckpoint)?;
            let fence = saved.restore_frozen(self.version, &self.properties)?;
            check_target(tx, &self.properties).await?;
            Ok(fence.bind_evidence(digest)?)
        })
        .await?;
        if self.engine.current().phase == Phase::FinalSync {
            self.engine
                .apply(self.engine.current(), Step::AdvanceTo(Phase::Cutover))?;
        }
        Ok((digest, bound))
    }

    /// Publish the signed authority transfer before changing MX.
    pub async fn sign_off(
        &mut self,
        evidence: &CutoverEvidence<'_>,
        signed: SignedCutover<'_>,
        now: u64,
    ) -> Result<FenceVersion, Error> {
        check_signed_snapshot(&self.engine, &self.properties, evidence, signed)?;
        let scope = self.version.scope;
        let version = transaction(&self.db, scope, &[], async |tx, saved| {
            let saved = saved.ok_or(FenceError::InvalidCheckpoint)?;
            let mut fence = saved.restore_frozen(self.version, &self.properties)?;
            check_target(tx, &self.properties).await?;
            fence.cutover(self.version, signed, now)?;
            let next = StoredFence::capture(&fence, saved.properties)?;
            next.save(tx, Some(self.version), Some(signed.envelope()?))
                .await?;
            Ok(next.version)
        })
        .await?;
        self.version = version;
        self.published = Some(PublishedApproval::capture(signed));
        Ok(version)
    }

    /// Re-lock the exact sign-off before reporting an observed MX flip.
    /// On a concurrent append, resume with the newer independent proof.
    pub async fn confirm_mx_flip(&mut self) -> Result<MigrationReceipt, Error> {
        self.confirm_with_journal(&[]).await
    }

    async fn confirm_with_journal(
        &mut self,
        records: &[JournalRecord],
    ) -> Result<MigrationReceipt, Error> {
        let approval = self
            .published
            .as_ref()
            .ok_or(FenceError::InvalidTransition)?;
        let target = MailboxTarget {
            scope: self.properties.scope,
            expected: self.version,
            signed: approval.signed(),
            records,
        };
        let recheck = check_published(&self.db, &self.properties, &target).await;
        complete_mx_flip(&mut self.engine, recheck)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        cutover_orchestrator::CutoverError,
        delta_checkpoint::{Cursor, DeltaCheckpoint},
        ews_batch_plan::QuarantinedItem,
        ews_throttle_budget::Policy,
        exchange_migration_engine::{BatchLimits, ItemOutcome, RequestError, SyncPage},
    };
    use super::*;
    use crate::migration_cutover_verify::{Attachment, Inventory, Mapping, Message, Snapshot};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use setjoin_contracts::ids::ActorId;
    use setjoin_mailboxes::write_fence::{Approver, InverseStep, Protocol, WriteKind};

    const SCOPE: FenceScope = FenceScope {
        tenant_id: 1,
        mailbox_id: 19,
        run_id: 11,
        holder_id: 3,
    };
    const NEXT_JOB: FenceScope = FenceScope {
        run_id: 12,
        ..SCOPE
    };

    fn persisted(fence: &MailboxFence) -> Result<StoredFence, Error> {
        let bytes = serde_json::to_vec(&StoredFence::capture(fence, [9; 32])?)
            .map_err(|_| Error::Storage)?;
        setjoin_contracts::json::parse_json(&bytes).map_err(|_| Error::Storage)
    }

    #[test]
    fn failed_recheck_preserves_a_durable_page_acknowledgement() {
        let progress = Progress {
            watermark: 41,
            sequence: 3,
        };
        let page = SyncStatus::Committed {
            progress,
            last: true,
        };
        assert_eq!(rechecked_page(page, Ok(())), Ok(page));
        assert_eq!(
            rechecked_page(page, Err(Error::Storage)),
            Err(Error::CommittedPageRecheck {
                progress,
                last: true,
                cause: Box::new(Error::Storage),
            })
        );
        assert_eq!(
            rechecked_page(SyncStatus::Pending, Err(Error::PropertiesChanged)),
            Err(Error::PropertiesChanged)
        );
    }

    #[test]
    fn sent_copy_requires_both_independent_target_policies() {
        for (sent, behalf) in [(false, false), (false, true), (true, false), (true, true)] {
            let plan = VerifiedProperties {
                scope: SCOPE,
                digest: [9; 32],
                grants: Default::default(),
                sent_as_copy: sent,
                behalf_copy: behalf,
            };
            assert_eq!(require_sent_copy(&plan, sent, behalf), Ok(()));
            for (a, b) in [(!sent, behalf), (sent, !behalf)] {
                assert_eq!(
                    require_sent_copy(&plan, a, b),
                    Err(Error::SentCopyMismatch {
                        required_sent_as: sent,
                        required_on_behalf: behalf,
                    })
                );
            }
        }
    }

    #[test]
    fn successor_requires_an_intact_prior_checkpoint() -> Result<(), Error> {
        let mut fence = MailboxFence::new(SCOPE, 22, 7)?;
        fence.freeze_source(fence.version()?, 100)?;
        let mut prior = persisted(&fence)?;
        prior.check_successor(NEXT_JOB, 23, 7)?;
        assert_eq!(
            prior.check_successor(NEXT_JOB, 22, 8),
            Err(FenceError::EpochMismatch)
        );
        prior.checkpoint.scope.run_id += 1;
        assert_eq!(
            prior.check_successor(NEXT_JOB, 24, 8),
            Err(FenceError::ScopeMismatch)
        );
        prior.checkpoint = fence.checkpoint();
        prior.checkpoint.fence_epoch += 1;
        assert_eq!(
            prior.check_successor(NEXT_JOB, 24, 8),
            Err(FenceError::EpochMismatch)
        );
        prior.checkpoint = fence.checkpoint();
        prior.checkpoint.authority_epoch -= 1;
        assert_eq!(
            prior.check_successor(NEXT_JOB, 24, 8),
            Err(FenceError::InvalidCheckpoint)
        );
        Ok(())
    }

    #[test]
    fn restart_refuses_epoch_regression_truncated_state_and_foreign_scope() -> Result<(), Error> {
        let mut fence = MailboxFence::new(SCOPE, 22, 7)?;
        let old = fence.version()?;
        fence.freeze_source(old, 100)?;
        let current = fence.version()?;
        let mut saved = persisted(&fence)?;
        saved.restore(SCOPE, current, None, &[])?;
        assert!(matches!(
            saved.restore(SCOPE, old, None, &[]),
            Err(Error::Fence(FenceError::EpochMismatch))
        ));
        for foreign in [
            FenceScope {
                tenant_id: 2,
                ..SCOPE
            },
            FenceScope {
                mailbox_id: 20,
                ..SCOPE
            },
            FenceScope {
                holder_id: 4,
                ..SCOPE
            },
        ] {
            assert!(matches!(
                saved.restore(foreign, current, None, &[]),
                Err(Error::Fence(FenceError::ScopeMismatch))
            ));
        }
        saved.checkpoint.fence_epoch = old.fence_epoch;
        assert!(matches!(
            saved.restore(SCOPE, current, None, &[]),
            Err(Error::Fence(FenceError::EpochMismatch))
        ));
        Ok(())
    }

    fn signer(id: u8) -> Result<(Approver, Ed25519KeyPair), Error> {
        let key = Ed25519KeyPair::from_seed_unchecked(&[id; 32]).map_err(|_| Error::Storage)?;
        let actor = ActorId::new(id.into()).map_err(|_| Error::Storage)?;
        Ok((Approver::ed25519(actor, key.public_key().as_ref())?, key))
    }

    fn approval(
        fence: &MailboxFence,
        evidence: Sha256Digest,
    ) -> Result<(CutoverCheckpoint, CutoverOwners, CutoverReceipt), Error> {
        let checkpoint = CutoverCheckpoint {
            run_id: SCOPE.run_id,
            authority_epoch: 8,
            evidence_sha256: fence.bind_evidence(evidence)?,
            cutover_at: 101,
            rollback_until: 200,
            max_writes: 2,
            reversible_writes: BTreeSet::from([(Protocol::Smtp, WriteKind::Create)]),
        };
        let (customer_acceptance, customer) = signer(1)?;
        let (product_release, release) = signer(2)?;
        let owners = CutoverOwners {
            customer_acceptance,
            product_release,
        };
        let digest = checkpoint.signing_digest(&owners, None)?;
        let receipt = CutoverReceipt {
            signing_algorithm: None,
            customer_signature: customer.sign(&digest).as_ref().to_vec(),
            release_signature: release.sign(&digest).as_ref().to_vec(),
        };
        Ok((checkpoint, owners, receipt))
    }

    #[test]
    fn tagged_approval_survives_publication_without_reissuing_signatures() -> Result<(), Error> {
        use setjoin_config_secret::artifact_signing::{SigningAlgorithm, SigningKey};
        let mut fence = MailboxFence::new(SCOPE, 22, 7)?;
        fence.freeze_source(fence.version()?, 100)?;
        let (checkpoint, owners, legacy) = approval(&fence, [3; 32])?;
        let sign = |id| {
            let key = SigningKey::from_ed25519_seed(&[id; 32]).map_err(|_| Error::Storage)?;
            checkpoint
                .sign_approval(&owners, &key)
                .map_err(Error::Fence)
        };
        let receipt = CutoverReceipt {
            signing_algorithm: Some(SigningAlgorithm::Ed25519),
            customer_signature: sign(1)?,
            release_signature: sign(2)?,
        };
        let signed = SignedCutover {
            checkpoint: &checkpoint,
            owners: &owners,
            receipt: &receipt,
            evidence_sha256: [3; 32],
        };
        fence.cutover(fence.version()?, signed, 101)?;
        let persisted_bytes = signed.envelope()?;
        let retained = PublishedApproval::capture(signed);
        let target = MailboxTarget {
            scope: SCOPE,
            expected: fence.version()?,
            signed: retained.signed(),
            records: &[],
        };
        published(&target, &fence, &persisted_bytes)?;
        let alternate = SignedCutover {
            receipt: &legacy,
            ..signed
        };
        assert_eq!(
            target.check_envelope(Some(&alternate.envelope()?)),
            Err(Error::Fence(FenceError::InvalidCheckpoint))
        );
        Ok(())
    }

    #[test]
    fn active_cutover_survives_restart_and_blocks_newer_jobs_until_rollback() -> Result<(), Error> {
        let mut fence = MailboxFence::new(SCOPE, 22, 7)?;
        fence.freeze_source(fence.version()?, 100)?;
        let frozen = fence.version()?;
        let (checkpoint, owners, receipt) = approval(&fence, [3; 32])?;
        let signed = SignedCutover {
            checkpoint: &checkpoint,
            owners: &owners,
            receipt: &receipt,
            evidence_sha256: [3; 32],
        };
        let before_delivery = fence.cutover(frozen, signed, 101)?;
        let active = fence.version()?;
        let write = TargetWrite {
            authority_epoch: 8,
            protocol: Protocol::Smtp,
            operation_id: [1; 16],
            mailbox_id: SCOPE.mailbox_id,
            object_id: [2; 16],
            before: None,
            after: Some([1; 32]),
        };
        assert_eq!(fence.append(frozen, write), Err(FenceError::EpochMismatch));
        assert_eq!(
            fence.append(
                active,
                TargetWrite {
                    authority_epoch: 7,
                    ..write
                }
            ),
            Err(FenceError::EpochMismatch)
        );
        let delivered = fence.append(active, write)?;
        let saved = persisted(&fence)?;
        let latest = fence.version()?;
        assert_eq!(active.fence_epoch, latest.fence_epoch);
        assert!(matches!(
            saved.restore(SCOPE, active, Some(signed), &[]),
            Err(Error::Fence(FenceError::EpochMismatch))
        ));
        assert!(matches!(
            saved.restore(SCOPE, latest, Some(signed), &[]),
            Err(Error::Fence(FenceError::JournalMismatch))
        ));
        let mut restored = saved.restore(SCOPE, latest, Some(signed), fence.records())?;
        assert_eq!(
            restored.append(latest, write),
            Err(FenceError::DuplicateOperation)
        );
        assert_eq!(restored.version()?, latest);
        // A newer job cannot supersede live authority, even with larger
        // epochs or while the target is frozen for rollback.
        assert_eq!(
            saved.check_successor(NEXT_JOB, 100, 100),
            Err(FenceError::AlreadyCutOver)
        );
        let head = restored.freeze_target(latest, 102)?;
        assert_eq!(head, delivered);
        let frozen_target = restored.version()?;
        let frozen_state = persisted(&restored)?;
        assert_eq!(
            frozen_state.check_successor(NEXT_JOB, 100, 100),
            Err(FenceError::AlreadyCutOver)
        );
        let mut restored =
            frozen_state.restore(SCOPE, frozen_target, Some(signed), fence.records())?;
        assert_eq!(
            restored.rollback_plan(frozen_target, delivered, 103, true, 1)?,
            [InverseStep {
                run_id: SCOPE.run_id,
                authority_epoch: write.authority_epoch,
                sequence: 1,
                mailbox_id: SCOPE.mailbox_id,
                object_id: write.object_id,
                expected: write.after,
                restore: None,
            }]
        );
        for (proof, reconciled, error) in [
            (before_delivery, true, FenceError::JournalMismatch),
            (delivered, false, FenceError::SourceUnreconciled),
        ] {
            assert_eq!(
                restored.finish_rollback(frozen_target, proof, 103, reconciled),
                Err(error)
            );
            assert_eq!(restored.version()?, frozen_target);
            assert_eq!(
                restored.check_source_commit(frozen_target),
                Err(FenceError::Frozen)
            );
        }
        restored.finish_rollback(frozen_target, delivered, 103, true)?;
        let prior = persisted(&restored)?;
        let terminal = prior.restore(SCOPE, prior.version, Some(signed), fence.records())?;
        terminal.check_source_commit(prior.version)?;
        assert_eq!(
            terminal.check_source_commit(frozen_target),
            Err(FenceError::EpochMismatch)
        );
        let epoch = prior.version.fence_epoch;
        assert_eq!(
            prior.check_successor(NEXT_JOB, epoch + 1, 9),
            Err(FenceError::EpochMismatch)
        );
        assert_eq!(
            prior.check_successor(NEXT_JOB, epoch - 1, 10),
            Err(FenceError::EpochMismatch)
        );
        prior.check_successor(NEXT_JOB, epoch, 10)?;
        Ok(())
    }

    // Replay only locally retained EWS pages. A changed final SyncState
    // must fail even when the mail and all page counts are unchanged.
    #[derive(Default)]
    struct Replay {
        cursor: String,
        sequence: u64,
        changed: bool,
    }

    impl ExchangeIo for Replay {
        fn now_ms(&self) -> u64 {
            1
        }

        fn cursor(&self, _: &str) -> Cursor<'_> {
            Cursor::Available(&self.cursor)
        }

        fn sync_folder_items(
            &mut self,
            _: &str,
            previous: Option<&str>,
        ) -> Result<SyncPage, RequestError> {
            assert_eq!(
                previous,
                (!self.cursor.is_empty()).then_some(self.cursor.as_str())
            );
            self.sequence += 1;
            Ok(SyncPage {
                items: if self.sequence == 1 {
                    vec![("delivery".into(), 1)]
                } else {
                    vec![]
                },
                progress: Progress {
                    watermark: 1,
                    sequence: self.sequence,
                },
                sync_state: if self.changed && self.sequence == 3 {
                    "different".into()
                } else {
                    format!("private-state-{}", self.sequence)
                },
                last: true,
            })
        }

        fn get_items(
            &mut self,
            _: &str,
            ids: &[&str],
        ) -> Result<std::collections::BTreeMap<String, ItemOutcome>, RequestError> {
            assert_eq!(ids, &["delivery"]);
            Ok([("delivery".into(), ItemOutcome::Applied)].into())
        }

        fn commit_page(
            &mut self,
            _: &str,
            _: &DeltaCheckpoint,
            cursor: &str,
            quarantined: &[QuarantinedItem<'_>],
        ) -> bool {
            assert!(quarantined.is_empty());
            self.cursor = cursor.into();
            true
        }
    }

    fn replay(changed: bool) -> Result<ExchangeMigrationEngine<'static>, Error> {
        let mut engine = ExchangeMigrationEngine::new(
            11,
            "1",
            "19",
            &["private-folder"],
            BatchLimits {
                items: 1,
                estimated_bytes: 4,
                attempts: 1,
            },
            &Default::default(),
            &[],
        )?;
        let mut io = Replay {
            changed,
            ..Default::default()
        };
        let mut budget = ThrottleBudget::new(Policy {
            per_mailbox: 1,
            per_tenant: 1,
            min_backoff_ms: 1,
            max_backoff_ms: 10,
        })
        .unwrap();
        for phase in [
            Phase::InitialSync,
            Phase::IncrementalDelta,
            Phase::Freeze,
            Phase::FinalSync,
            Phase::Cutover,
        ] {
            engine.apply(engine.current(), Step::AdvanceTo(phase))?;
            if matches!(
                phase,
                Phase::InitialSync | Phase::IncrementalDelta | Phase::FinalSync
            ) {
                let mut status = SyncStatus::Pending;
                for _ in 0..3 {
                    status = engine.sync_next(
                        engine.current(),
                        "private-folder",
                        &mut budget,
                        &mut io,
                    )?;
                    if status != SyncStatus::Pending {
                        break;
                    }
                }
                assert!(matches!(status, SyncStatus::Committed { last: true, .. }));
            }
        }
        Ok(engine)
    }

    fn properties() -> VerifiedProperties {
        VerifiedProperties {
            scope: SCOPE,
            digest: [9; 32],
            grants: Default::default(),
            sent_as_copy: false,
            behalf_copy: false,
        }
    }

    fn snapshot() -> Snapshot {
        Snapshot {
            messages: vec![Message {
                id: "delivery".into(),
                owner: "19".into(),
                content_sha256: [4; 32],
                attachments: vec![Attachment {
                    sha256: [5; 32],
                    size_bytes: 12,
                }],
                folder: "private-folder".into(),
                tags: Default::default(),
                received_unix_ms: 4,
                sent_unix_ms: None,
                read: true,
                flagged: false,
            }],
            unsupported: vec![],
        }
    }

    fn inventory(mail: &Snapshot) -> Inventory<'_> {
        Inventory {
            scope: SCOPE,
            mail,
            meetings: &[],
        }
    }

    fn arrival() -> TargetWrite {
        TargetWrite {
            authority_epoch: 8,
            protocol: Protocol::Smtp,
            operation_id: [1; 16],
            mailbox_id: SCOPE.mailbox_id,
            object_id: [2; 16],
            before: None,
            after: Some([8; 32]),
        }
    }

    fn published(
        target: &MailboxTarget<'_>,
        fence: &MailboxFence,
        envelope: &[u8],
    ) -> Result<(), Error> {
        target.check_envelope(Some(envelope))?;
        target
            .restore_locked(&persisted(fence)?, fence.records())?
            .require_active_cutover(&properties())
    }

    fn sign_and_crash(
        evidence: &CutoverEvidence<'_>,
    ) -> Result<(MailboxFence, StoredFence, PublishedApproval), Error> {
        let mut fence = MailboxFence::new(SCOPE, 22, 7)?;
        fence.freeze_source(fence.version()?, 100)?;
        let source_frozen = persisted(&fence)?;
        let digest = replay(false)?.final_digest(
            properties()
                .evidence_digest(evidence)
                .map_err(Error::Verification)?,
        )?;
        let (checkpoint, owners, receipt) = approval(&fence, digest)?;
        let signed = SignedCutover {
            checkpoint: &checkpoint,
            owners: &owners,
            receipt: &receipt,
            evidence_sha256: digest,
        };
        fence.cutover(fence.version()?, signed, 101)?;
        let retained = PublishedApproval::capture(signed);
        assert_eq!(retained.signed().envelope()?, signed.envelope()?);
        Ok((fence, source_frozen, retained))
    }

    #[test]
    fn resume_signed_cutover_with_zero_or_one_arrival_completes_once() -> Result<(), Error> {
        let source = snapshot();
        let target = snapshot();
        let evidence = CutoverEvidence {
            source: inventory(&source),
            target: inventory(&target),
            mapping: &Mapping::default(),
        };
        let (mut fence, _, retained) = sign_and_crash(&evidence)?;
        let signed = retained.signed();
        let envelope = signed.envelope()?;
        let initial = fence.version()?;
        for count in 0..=1 {
            if count == 1 {
                fence.append(initial, arrival())?;
            }
            let expected = fence.version()?;
            let journal = fence.records().to_vec();
            let proof = MailboxTarget {
                scope: SCOPE,
                expected,
                signed,
                records: &journal,
            };
            assert_eq!(expected.fence_epoch, initial.fence_epoch);
            if count == 1 {
                assert_ne!(initial, expected);
                assert_eq!(
                    published(
                        &MailboxTarget {
                            expected: initial,
                            ..proof
                        },
                        &fence,
                        &envelope
                    ),
                    Err(Error::Fence(FenceError::EpochMismatch))
                );
                assert_eq!(
                    published(
                        &MailboxTarget {
                            records: &[],
                            ..proof
                        },
                        &fence,
                        &envelope
                    ),
                    Err(Error::Fence(FenceError::JournalMismatch))
                );
            }
            let mut recovered = replay(false)?;
            check_signed_snapshot(&recovered, &properties(), &evidence, signed)?;
            published(&proof, &fence, &envelope)?;
            let key = recovered.current();
            let confirm = || published(&proof, &fence, &envelope);
            let completed = complete_mx_flip(&mut recovered, confirm())?;
            assert_eq!(completed.cutover.resulting_phase, Phase::Completed);
            assert!(completed.cutover.mx_flip_confirmed);
            assert_eq!(completed.sync.applied, 1);
            assert_eq!(completed.sync.pages, 3);
            assert_eq!(
                complete_mx_flip(&mut recovered, confirm()),
                Err(Error::Engine(EngineError::Cutover(
                    CutoverError::InvalidTransition
                )))
            );
            assert_eq!(recovered.receipt(key), Some(completed));
            assert_eq!(
                check_signed_snapshot(&recovered, &properties(), &evidence, signed),
                Err(Error::Fence(FenceError::InvalidTransition))
            );
            assert_eq!(fence.version()?, expected);
            assert_eq!(fence.records(), journal);
            assert_eq!(journal.len(), count);
            assert_eq!(fence.check_source_commit(expected), Err(FenceError::Frozen));
        }
        Ok(())
    }

    #[test]
    fn resume_signed_cutover_rechecks_same_epoch_arrivals_before_mx() -> Result<(), Error> {
        // ARCH-048 Journey 7. A delivery after resume can invalidate the
        // retained journal before confirmation without changing either epoch.
        let source = snapshot();
        let target = snapshot();
        let evidence = CutoverEvidence {
            source: inventory(&source),
            target: inventory(&target),
            mapping: &Mapping::default(),
        };
        let (mut fence, _, retained) = sign_and_crash(&evidence)?;
        let signed = retained.signed();
        let envelope = signed.envelope()?;
        let first = fence.append(fence.version()?, arrival())?;
        let previous = fence.records().to_vec();
        let resumed = MailboxTarget {
            scope: SCOPE,
            expected: fence.version()?,
            signed,
            records: &previous,
        };
        let mut engine = replay(false)?;
        let key = engine.current();
        check_signed_snapshot(&engine, &properties(), &evidence, signed)?;
        published(&resumed, &fence, &envelope)?;

        let next = TargetWrite {
            operation_id: [3; 16],
            object_id: [4; 16],
            after: Some([7; 32]),
            ..arrival()
        };
        let second = fence.append(resumed.expected, next)?;
        let current = fence.version()?;
        assert_eq!(first.sequence, 1);
        assert_eq!(second.sequence, 2);
        assert_eq!(current.fence_epoch, resumed.expected.fence_epoch);
        assert_ne!(current.sha256, resumed.expected.sha256);
        let journal = fence.records().to_vec();
        let reversed = [journal[1], journal[0]];
        for (expected, records, error) in [
            (
                resumed.expected,
                previous.as_slice(),
                FenceError::JournalMismatch,
            ),
            (current, previous.as_slice(), FenceError::JournalMismatch),
            (current, reversed.as_slice(), FenceError::JournalMismatch),
            (
                resumed.expected,
                journal.as_slice(),
                FenceError::EpochMismatch,
            ),
        ] {
            let proof = MailboxTarget {
                expected,
                records,
                ..resumed
            };
            assert_eq!(
                complete_mx_flip(&mut engine, published(&proof, &fence, &envelope)),
                Err(Error::Fence(error))
            );
            assert_eq!(engine.current(), key);
            assert_eq!(engine.receipt(key), None);
            assert_eq!(
                engine.apply(key, Step::AdvanceTo(Phase::Completed)),
                Err(EngineError::MxUnconfirmed)
            );
        }

        // Resume with the complete journal, keeping the original pre-MX
        // inventories and approval. Neither arrival is a new EWS page.
        let latest = MailboxTarget {
            expected: current,
            records: &journal,
            ..resumed
        };
        check_signed_snapshot(&engine, &properties(), &evidence, signed)?;
        published(&latest, &fence, &envelope)?;
        let completed = complete_mx_flip(&mut engine, published(&latest, &fence, &envelope))?;
        assert!(completed.cutover.mx_flip_confirmed);
        assert_eq!(completed.cutover.resulting_phase, Phase::Completed);
        assert_eq!((completed.sync.pages, completed.sync.applied), (3, 1));
        assert_eq!(engine.receipt(key), Some(completed));
        assert_eq!(fence.version()?, current);
        assert_eq!(fence.records(), journal);
        assert_eq!(fence.check_source_commit(current), Err(FenceError::Frozen));
        Ok(())
    }

    #[test]
    fn resume_signed_cutover_requires_original_snapshots_pages_and_proofs() -> Result<(), Error> {
        let source = snapshot();
        let target = snapshot();
        let mut evidence = CutoverEvidence {
            source: inventory(&source),
            target: inventory(&target),
            mapping: &Mapping::default(),
        };
        let (fence, source_frozen, retained) = sign_and_crash(&evidence)?;
        let signed = retained.signed();
        let engine = replay(false)?;
        let proof = MailboxTarget {
            scope: SCOPE,
            expected: fence.version()?,
            signed,
            records: &[],
        };
        let envelope = signed.envelope()?;
        assert_eq!(
            proof.check_envelope(None),
            Err(Error::Fence(FenceError::InvalidCheckpoint))
        );
        assert_eq!(
            proof.check_envelope(Some(b"{}")),
            Err(Error::Fence(FenceError::InvalidCheckpoint))
        );
        assert!(matches!(
            (MailboxTarget {
                expected: source_frozen.version,
                ..proof
            })
            .restore_locked(&source_frozen, &[]),
            Err(Error::Fence(FenceError::InvalidCheckpoint))
        ));
        let mut rewritten = envelope.clone();
        rewritten.push(b' ');
        assert_eq!(
            proof.check_envelope(Some(&rewritten)),
            Err(Error::Fence(FenceError::InvalidCheckpoint))
        );
        let mut altered = PublishedApproval::capture(signed);
        altered.receipt.customer_signature[0] ^= 1;
        let bad = MailboxTarget {
            signed: altered.signed(),
            ..proof
        };
        assert_eq!(
            published(&bad, &fence, &envelope),
            Err(Error::Fence(FenceError::InvalidCheckpoint))
        );
        assert_eq!(
            published(&bad, &fence, &bad.signed.envelope()?),
            Err(Error::Fence(FenceError::InvalidSignature))
        );
        let mut changed_policy = persisted(&fence)?;
        changed_policy.properties = [7; 32];
        assert_eq!(
            proof
                .restore_locked(&changed_policy, &[])?
                .require_active_cutover(&properties()),
            Err(Error::PropertiesChanged)
        );
        assert_eq!(
            check_signed_snapshot(&replay(true)?, &properties(), &evidence, signed),
            Err(Error::Fence(FenceError::InvalidCheckpoint))
        );
        let mut foreign = properties();
        foreign.scope.tenant_id += 1;
        assert_eq!(
            check_signed_snapshot(&engine, &foreign, &evidence, signed),
            Err(Error::Fence(FenceError::ScopeMismatch))
        );
        evidence.source.scope.tenant_id += 1;
        assert_eq!(
            check_signed_snapshot(&engine, &properties(), &evidence, signed),
            Err(Error::Verification(VerificationError::Scope))
        );
        evidence.source.scope = SCOPE;
        let mut changed = source.clone();
        changed.messages[0].attachments[0].sha256 = [6; 32];
        evidence.source.mail = &changed;
        assert_eq!(
            check_signed_snapshot(&engine, &properties(), &evidence, signed),
            Err(Error::Verification(VerificationError::Mail))
        );
        // Even matching replacements are not the signed inventories.
        evidence.target.mail = &changed;
        assert_eq!(
            check_signed_snapshot(&engine, &properties(), &evidence, signed),
            Err(Error::Fence(FenceError::InvalidCheckpoint))
        );
        assert_eq!(fence.version()?, proof.expected);
        assert!(fence.records().is_empty());
        Ok(())
    }

    #[test]
    fn resume_signed_cutover_rechecks_freeze_and_rollback_before_confirmation() -> Result<(), Error>
    {
        let source = snapshot();
        let target = snapshot();
        let evidence = CutoverEvidence {
            source: inventory(&source),
            target: inventory(&target),
            mapping: &Mapping::default(),
        };
        let (mut fence, _, retained) = sign_and_crash(&evidence)?;
        let signed = retained.signed();
        let mut engine = replay(false)?;
        fence.append(fence.version()?, arrival())?;
        let records = fence.records().to_vec();
        let proof = MailboxTarget {
            scope: SCOPE,
            expected: fence.version()?,
            signed,
            records: &records,
        };
        let envelope = signed.envelope()?;
        check_signed_snapshot(&engine, &properties(), &evidence, signed)?;
        published(&proof, &fence, &envelope)?;
        let key = engine.current();
        let head = fence.freeze_target(proof.expected, 102)?;
        for rolled_back in [false, true] {
            if rolled_back {
                fence.finish_rollback(fence.version()?, head, 103, true)?;
            }
            let current = fence.version()?;
            assert_eq!(
                complete_mx_flip(&mut engine, published(&proof, &fence, &envelope)),
                Err(Error::Fence(FenceError::EpochMismatch))
            );
            assert_eq!(
                published(
                    &MailboxTarget {
                        expected: current,
                        ..proof
                    },
                    &fence,
                    &envelope
                ),
                Err(Error::Fence(FenceError::InvalidTransition))
            );
            assert_eq!(engine.current(), key);
            assert_eq!(engine.receipt(key), None);
            assert_eq!(fence.version()?, current);
            assert_eq!(fence.records(), records);
        }
        Ok(())
    }
}
