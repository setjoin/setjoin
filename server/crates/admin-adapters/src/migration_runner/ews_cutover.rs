//! Stage B for a completed EWS import. The authenticated mailbox owner is
//! the holder, the job is the run, and the tenant is the mailbox domain.
//! Never accept those IDs or the identity map from the source document.
//! The job progress reducer retains the protected head across completion.
//! Only hashes and checkpoint metadata belong there, never report contents,
//! credentials, signatures, message images or the production write journal.

use super::{
    cutover_orchestrator::{Phase, Step},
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

    async fn save(&self, tx: &mut WorkerTx) -> Result<(), Error> {
        let state = serde_json::to_string(self).map_err(|_| Error::Storage)?;
        let rows = tx
            .query(
                "SELECT migration_orchestrate($1,'progress',jsonb_build_object('progress', \
             jsonb_build_object('ewsFenceV2',$2::text::jsonb)))->>'status'",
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

// Use one transaction lock across runs, including page polls. A poll may
// project via a separate worker session, so never hold a mailbox row lock
// across ExchangeIo. Authority changes also lock the job and grant parent.
async fn serialize(tx: &mut WorkerTx, scope: FenceScope) -> Result<(), Error> {
    let key = format!("ews-cutover:{}:{}", scope.tenant_id, scope.mailbox_id);
    tx.query(
        "SELECT pg_advisory_xact_lock(hashtextextended($1::text,0))",
        &[(&key, Type::TEXT)],
    )
    .await
    .map_err(|_| Error::Storage)?;
    Ok(())
}

async fn lock(tx: &mut WorkerTx, scope: FenceScope) -> Result<Option<StoredFence>, Error> {
    serialize(tx, scope).await?;
    let rows = tx
        .query(
            "SELECT (j.progress->'ewsFenceV2')::text FROM migration_jobs j \
             JOIN mailboxes m ON m.id=j.target_mailbox_id AND m.user_id=j.user_id \
             JOIN migration_source_instances i ON i.job_id=j.id AND i.source_type='ews' \
             WHERE j.id=$1 AND j.target_mailbox_id=$2 AND m.domain_id=$3 AND j.user_id=$4 \
               AND j.source_type='ews' AND j.status='completed' AND m.enabled \
               AND NOT EXISTS (SELECT 1 FROM migration_jobs newer \
                 WHERE newer.target_mailbox_id=m.id AND newer.id>j.id AND newer.progress ? 'ewsFenceV2') \
               AND jsonb_typeof(j.progress)='object' FOR UPDATE OF j,m",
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
            "SELECT (progress->'ewsFenceV2')::text FROM migration_jobs \
         WHERE target_mailbox_id=$1 AND id<$2 AND progress ? 'ewsFenceV2' ORDER BY id DESC LIMIT 1",
            &[(&scope.mailbox_id, Type::INT8), (&scope.run_id, Type::INT8)],
        )
        .await
        .map_err(|_| Error::Storage)?;
    if let Some(row) = rows.first() {
        let raw: &str = row.try_get(0).map_err(|_| Error::Storage)?;
        let prior: StoredFence =
            setjoin_contracts::json::parse_json(raw.as_bytes()).map_err(|_| Error::Storage)?;
        if prior.version.scope.mailbox_id != scope.mailbox_id
            || prior.version.scope.tenant_id != scope.tenant_id
            || prior.version.fence_epoch > epoch
            || prior.checkpoint.authority_epoch > authority
        {
            return Err(FenceError::EpochMismatch.into());
        }
    }
    Ok(())
}

async fn transaction<T>(
    db: &Db,
    scope: FenceScope,
    operation: impl std::ops::AsyncFnOnce(&mut WorkerTx, Option<StoredFence>) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut tx = db.begin().await.map_err(|_| Error::Storage)?;
    let result = match lock(&mut tx, scope).await {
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
    for (user, rights) in &properties.grants {
        if *user == scope.holder_id {
            return Err(FenceError::ScopeMismatch.into());
        }
        for &grant in rights {
            // Resolve the trusted individual to a live primary address in this
            // domain. Recheck the entire effective result before commit.
            let rows = tx.query(
                "SELECT mailbox_delegate_grant($1,$2,u.email,$3) FROM users u \
                 JOIN LATERAL resolve_identity(u.email) r ON r.user_id=u.id AND r.domain_id=u.domain_id \
                 WHERE u.id=$4 AND u.domain_id=$5 AND u.enabled FOR SHARE OF u",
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

async fn check_target(tx: &mut WorkerTx, properties: &VerifiedProperties) -> Result<(), Error> {
    let scope = properties.scope;
    let rows = tx
        .query(
            "SELECT m.message_copy_for_sent_as_enabled,m.message_copy_for_send_on_behalf_enabled, \
             d.user_id,d.permission,u.domain_id \
         FROM mailboxes m LEFT JOIN mailbox_delegates d ON d.mailbox_id=m.id \
         LEFT JOIN users u ON u.id=d.user_id AND u.enabled \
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
        if sent != properties.sent_as_copy || behalf != properties.behalf_copy {
            return Err(Error::PropertiesChanged);
        }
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
pub trait ScopedExchangeIo: ExchangeIo {
    fn scope(&self) -> FenceScope;
}

pub struct FrozenMigration<'a> {
    db: Db,
    engine: ExchangeMigrationEngine<'a>,
    properties: VerifiedProperties,
    version: FenceVersion,
}

impl Orchestrator {
    /// Resolve unknown commits from the worker pool. A missing row or a
    /// malformed checkpoint must not be mistaken for permission to start over.
    pub async fn ews_fence_version(&self, scope: FenceScope) -> Result<FenceVersion, Error> {
        transaction(&self.0.db(), scope, async |_, saved| {
            let saved = saved.ok_or(FenceError::InvalidCheckpoint)?;
            if saved.version.scope != scope
                || saved.checkpoint.scope != scope
                || saved.version.fence_epoch != saved.checkpoint.fence_epoch
            {
                return Err(FenceError::InvalidCheckpoint.into());
            }
            Ok(saved.version)
        })
        .await
    }

    /// Call after draining the source. Use decimal tenant/mailbox IDs and
    /// the job ID as the engine batch. No unsigned path can publish authority.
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
        let version = transaction(&db, scope, async |tx, saved| match (start, saved) {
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
                saved.restore(scope, expected, None, &[])?;
                if saved.properties != properties.digest
                    || saved.checkpoint.source_frozen_at_unix.is_none()
                {
                    return Err(Error::PropertiesChanged);
                }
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
        transaction(&self.0.db(), scope, async move |tx, saved| {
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
        let mut tx = self.db.begin().await.map_err(|_| Error::Storage)?;
        let result = async {
            serialize(&mut tx, scope).await?;
            let rows = tx
                .query(
                    "SELECT (j.progress->'ewsFenceV2')::text FROM migration_jobs j \
                 JOIN mailboxes m ON m.id=j.target_mailbox_id AND m.user_id=j.user_id \
                 WHERE j.target_mailbox_id=$1 AND m.domain_id=$2 AND m.enabled \
                   AND j.progress ? 'ewsFenceV2' ORDER BY j.id DESC LIMIT 1",
                    &[
                        (&scope.mailbox_id, Type::INT8),
                        (&scope.tenant_id, Type::INT8),
                    ],
                )
                .await
                .map_err(|_| Error::Storage)?;
            let [row] = rows.as_slice() else {
                return Err(FenceError::InvalidCheckpoint.into());
            };
            let raw: &str = row.try_get(0).map_err(|_| Error::Storage)?;
            let saved: StoredFence =
                setjoin_contracts::json::parse_json(raw.as_bytes()).map_err(|_| Error::Storage)?;
            saved.restore(scope, self.version, None, &[])?;
            Ok(self
                .engine
                .sync_next(self.engine.current(), folder, budget, io)?)
        }
        .await;
        // This transaction only holds the poll lock. The IO adapter owns
        // durable page acknowledgements and never relies on this rollback.
        tx.rollback().await.map_err(|_| Error::Storage)?;
        result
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
        let bound = transaction(&self.db, self.version.scope, async |tx, saved| {
            let saved = saved.ok_or(FenceError::InvalidCheckpoint)?;
            let fence = saved.restore(self.version.scope, self.version, None, &[])?;
            if saved.properties != self.properties.digest {
                return Err(Error::PropertiesChanged);
            }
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
        let version = transaction(&self.db, scope, async |tx, saved| {
            let saved = saved.ok_or(FenceError::InvalidCheckpoint)?;
            let mut fence = saved.restore(scope, self.version, None, &[])?;
            if saved.properties != self.properties.digest {
                return Err(Error::PropertiesChanged);
            }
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
        transaction(&self.db, self.version.scope, async |_, saved| {
            let saved = saved.ok_or(FenceError::InvalidCheckpoint)?;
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
        Approver, CutoverCheckpoint, CutoverOwners, CutoverReceipt, Protocol, WriteKind,
    };

    const SCOPE: FenceScope = FenceScope {
        tenant_id: 1,
        mailbox_id: 19,
        run_id: 11,
        holder_id: 3,
    };

    fn persisted(fence: &MailboxFence) -> Result<StoredFence, Error> {
        let bytes = serde_json::to_vec(&StoredFence::capture(fence, [9; 32])?)
            .map_err(|_| Error::Storage)?;
        setjoin_contracts::json::parse_json(&bytes).map_err(|_| Error::Storage)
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
    fn target_write_checks_authority_and_same_epoch_journal_after_restart() -> Result<(), Error> {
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
        fence.cutover(frozen, signed, 101)?;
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
        fence.append(active, write)?;
        let saved = persisted(&fence)?;
        let latest = fence.version()?;
        assert_eq!(active.fence_epoch, latest.fence_epoch);
        assert!(matches!(
            saved.restore(SCOPE, active, Some(signed), &[]),
            Err(Error::Fence(FenceError::EpochMismatch))
        ));
        let mut restored = saved.restore(SCOPE, latest, Some(signed), fence.records())?;
        assert_eq!(
            restored.append(latest, write),
            Err(FenceError::DuplicateOperation)
        );
        assert_eq!(restored.version()?, latest);
        Ok(())
    }
}
