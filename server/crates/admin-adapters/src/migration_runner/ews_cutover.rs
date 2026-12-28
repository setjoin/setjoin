//! Stage B for a completed EWS import. The authenticated mailbox owner is
//! the holder, the job is the run, and the tenant is the mailbox domain.
//! Never accept those IDs or the identity map from the source document.
//! The job progress reducer retains the protected head across completion.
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
        FenceCheckpoint, FenceError, FenceScope, FenceVersion, JournalRecord, MailboxFence,
        Sha256Digest, SignedCutover, TargetWrite,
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

    async fn save(&self, tx: &mut WorkerTx) -> Result<(), Error> {
        let state = serde_json::to_string(self).map_err(|_| Error::Storage)?;
        let rows = tx
            .query(
                "SELECT public.migration_orchestrate($1,'progress',pg_catalog.jsonb_build_object('progress', \
                 pg_catalog.jsonb_build_object('ewsFenceV2',$2::text::jsonb)))->>'status'",
                &[
                    (&self.version.scope.run_id, Type::INT8),
                    (&state, Type::TEXT),
                ],
            )
            .await
            .map_err(|_| Error::Storage)?;
        if !matches!(rows.as_slice(), [row] if matches!(row.try_get::<_,&str>(0),Ok("completed"))) {
            return Err(Error::Storage);
        }
        Ok(())
    }
}

// Serialize each fence check across runs. Release the transaction and its
// worker connection before any ExchangeIo call.
async fn serialize(tx: &mut WorkerTx, scope: FenceScope) -> Result<(), Error> {
    let key = format!("ews-cutover:{}:{}", scope.tenant_id, scope.mailbox_id);
    tx.query(
        "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1::text,0))",
        &[(&key, Type::TEXT)],
    )
    .await
    .map_err(|_| Error::Storage)?;
    Ok(())
}

async fn lock(
    tx: &mut WorkerTx,
    scope: FenceScope,
    grantees: &[i64],
) -> Result<Option<StoredFence>, Error> {
    serialize(tx, scope).await?;
    // Match mailbox_delegate_grant's users-before-mailboxes lock order.
    // Lock the holder and all fresh grantees together, even if the holder sorts last.
    let users = tx
        .query(
            "SELECT u.id FROM public.users u \
             WHERE u.domain_id=$1 AND u.enabled AND (u.id=$2 OR u.id=ANY($3)) \
             ORDER BY u.id ASC FOR SHARE OF u",
            &[
                (&scope.tenant_id, Type::INT8),
                (&scope.holder_id, Type::INT8),
                (&grantees, Type::INT8_ARRAY),
            ],
        )
        .await
        .map_err(|_| Error::Storage)?;
    if users.len() != grantees.len() + 1 {
        return Err(FenceError::ScopeMismatch.into());
    }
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
    raw.map(|value| {
        setjoin_contracts::json::parse_json(value.as_bytes()).map_err(|_| Error::Storage)
    })
    .transpose()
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
        prior.check_successor(scope, epoch, authority)?;
    }
    Ok(())
}

async fn transaction<T>(
    db: &Db,
    scope: FenceScope,
    grantees: &[i64],
    operation: impl std::ops::AsyncFnOnce(&mut WorkerTx, Option<StoredFence>) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut tx = db.begin().await.map_err(|_| Error::Storage)?;
    let result = match lock(&mut tx, scope, grantees).await {
        Ok(saved) => operation(&mut tx, saved).await,
        Err(e) => Err(e),
    };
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
                next.save(tx).await?;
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
        })
    }

    /// The trusted worker supplies signed policy and independently retained
    /// records. Apply the authorized mutation and journal record via the
    /// caller's reducer on this same transaction. Never perform external I/O.
    pub async fn commit_ews_write(
        &self,
        scope: FenceScope,
        expected: FenceVersion,
        signed: SignedCutover<'_>,
        records: &[JournalRecord],
        write: TargetWrite,
        apply: impl std::ops::AsyncFnOnce(&mut WorkerTx, JournalRecord) -> Result<(), Error>,
    ) -> Result<FenceVersion, Error> {
        transaction(&self.0.db(), scope, &[], async move |tx, saved| {
            let saved = saved.ok_or(FenceError::InvalidCheckpoint)?;
            let mut fence = saved.restore(scope, expected, Some(signed), records)?;
            let head = fence.append(expected, write)?;
            apply(tx, JournalRecord { head, write }).await?;
            let next = StoredFence::capture(&fence, saved.properties)?;
            next.save(tx).await?;
            Ok(next.version)
        })
        .await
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
        if self.engine.current().phase != Phase::Cutover {
            return Err(FenceError::InvalidTransition.into());
        }
        let verified = self
            .properties
            .evidence_digest(evidence)
            .map_err(Error::Verification)?;
        if self.engine.final_digest(verified)? != signed.evidence_sha256 {
            return Err(FenceError::InvalidCheckpoint.into());
        }
        let scope = self.version.scope;
        let version = transaction(&self.db, scope, &[], async |tx, saved| {
            let saved = saved.ok_or(FenceError::InvalidCheckpoint)?;
            let mut fence = saved.restore_frozen(self.version, &self.properties)?;
            check_target(tx, &self.properties).await?;
            fence.cutover(self.version, signed, now)?;
            let next = StoredFence::capture(&fence, saved.properties)?;
            next.save(tx).await?;
            Ok(next.version)
        })
        .await?;
        self.version = version;
        Ok(version)
    }

    /// Report an observed MX flip only after a committed sign-off.
    pub async fn confirm_mx_flip(&mut self) -> Result<MigrationReceipt, Error> {
        transaction(&self.db, self.version.scope, &[], async |_, saved| {
            let saved = saved.ok_or(FenceError::InvalidCheckpoint)?;
            saved.checkpoint.verify(saved.version)?;
            if saved.version.scope != self.version.scope
                || saved.version.fence_epoch != self.version.fence_epoch
                || saved.checkpoint.cutover_at_unix.is_none()
                || saved.checkpoint.frozen_at_unix.is_some()
            {
                return Err(FenceError::EpochMismatch.into());
            }
            Ok(())
        })
        .await?;
        let key = self.engine.current();
        self.engine.confirm_mx_flip(key)?;
        Ok(self.engine.apply(key, Step::AdvanceTo(Phase::Completed))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use setjoin_contracts::ids::ActorId;
    use setjoin_mailboxes::write_fence::{
        Approver, CutoverCheckpoint, CutoverOwners, CutoverReceipt, InverseStep, Protocol,
        WriteKind,
    };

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
        let public_key = key
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| Error::Storage)?;
        Ok((Approver { actor, public_key }, key))
    }

    #[test]
    fn active_cutover_survives_restart_and_blocks_newer_jobs_until_rollback() -> Result<(), Error> {
        let mut fence = MailboxFence::new(SCOPE, 22, 7)?;
        fence.freeze_source(fence.version()?, 100)?;
        let frozen = fence.version()?;
        let checkpoint = CutoverCheckpoint {
            run_id: SCOPE.run_id,
            authority_epoch: 8,
            evidence_sha256: fence.bind_evidence([3; 32])?,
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
        let digest = checkpoint.signing_digest(&owners)?;
        let receipt = CutoverReceipt {
            customer_signature: customer
                .sign(&digest)
                .as_ref()
                .try_into()
                .map_err(|_| Error::Storage)?,
            release_signature: release
                .sign(&digest)
                .as_ref()
                .try_into()
                .map_err(|_| Error::Storage)?,
        };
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
}
