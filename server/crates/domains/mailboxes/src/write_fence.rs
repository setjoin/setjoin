//! In-memory production-write gate for one Exchange migration run. The caller
//! supplies trusted checkpoint evidence, role assignments and time, and must
//! commit the accepted write, journal entry and head together. This module
//! neither persists writes nor executes inverses. Use `MailboxFence` for
//! persisted, single-mailbox operation. `WriteFence` is the run-level
//! signature and journal engine, with no tenant or holder context.

use serde::{Deserialize, Serialize};
use setjoin_config_secret::artifact_signing::{PublicKey, SigningAlgorithm, SigningKey};
use setjoin_contracts::ids::ActorId;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub type Sha256Digest = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Jmap,
    Imap,
    Smtp,
    Dav,
    Ecf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum WriteKind {
    Create,
    Update,
    Delete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FenceError {
    InvalidCheckpoint,
    EpochMismatch,
    DuplicateApprover,
    InvalidSignature,
    AlreadyCutOver,
    SourceAuthoritative,
    Frozen,
    WriteNotAllowed,
    InvalidWrite,
    DuplicateOperation,
    StateMismatch,
    JournalFull,
    NotFrozen,
    OutsideRollbackWindow,
    SourceUnreconciled,
    PlanTooLarge,
    JournalMismatch,
    Encoding,
    ScopeMismatch,
    InvalidTransition,
    EpochOverflow,
}

impl std::fmt::Display for FenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "migration write fence: {self:?}")
    }
}

impl std::error::Error for FenceError {}

// v1 signs compact JSON with struct field order and sorted classes. Changing
// that encoding requires a new domain tag. No arbitrary JSON or map keys.
fn digest(domain: &[u8], value: &impl Serialize) -> Result<Sha256Digest, FenceError> {
    let mut hash = Sha256::new();
    hash.update(domain);
    serde_json::to_writer(&mut hash, value).map_err(|_| FenceError::Encoding)?;
    Ok(hash.finalize().into())
}

/// The evidence digest commits to the caller's verified source watermark,
/// target state, identity map, reconciliation and protocol fence attestations.
/// Times are Unix seconds. Only classes with tested inverses may be listed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CutoverCheckpoint {
    pub run_id: i64,
    pub authority_epoch: u64,
    pub evidence_sha256: Sha256Digest,
    pub cutover_at: u64,
    pub rollback_until: u64,
    pub reversible_writes: BTreeSet<(Protocol, WriteKind)>,
    pub max_writes: u32,
}

/// Resolve both owners and their keys independently of the receipt.
#[derive(Clone, Debug)]
pub struct Approver {
    pub actor: ActorId,
    pub public_key: PublicKey,
}

impl Approver {
    pub fn ed25519(actor: ActorId, key: &[u8]) -> Result<Self, FenceError> {
        Ok(Self {
            actor,
            public_key: PublicKey::new(SigningAlgorithm::Ed25519, key)
                .map_err(|_| FenceError::InvalidSignature)?,
        })
    }

    pub fn key_sha256(&self) -> Sha256Digest {
        Sha256::digest(self.public_key.as_bytes()).into()
    }
}

#[derive(Clone, Debug)]
pub struct CutoverOwners {
    pub customer_acceptance: Approver,
    pub product_release: Approver,
}

impl CutoverCheckpoint {
    fn check_rollback_window(&self, now: u64) -> Result<(), FenceError> {
        if !(self.cutover_at..self.rollback_until).contains(&now) {
            return Err(FenceError::OutsideRollbackWindow);
        }
        Ok(())
    }

    /// Sign one role for a tagged receipt, without access to the other private key.
    pub fn sign_approval(
        &self,
        owners: &CutoverOwners,
        signer: &SigningKey,
    ) -> Result<Vec<u8>, FenceError> {
        let key = signer.public_key();
        if key != owners.customer_acceptance.public_key && key != owners.product_release.public_key
        {
            return Err(FenceError::InvalidSignature);
        }
        let digest = self.signing_digest(owners, Some(signer.algorithm()))?;
        signer
            .sign(&digest)
            .map_err(|_| FenceError::InvalidSignature)
    }

    /// Both owners independently sign these 32 bytes. None is the historical Ed25519 wire format.
    pub fn signing_digest(
        &self,
        owners: &CutoverOwners,
        signing_algorithm: Option<SigningAlgorithm>,
    ) -> Result<Sha256Digest, FenceError> {
        let customer = &owners.customer_acceptance;
        let release = &owners.product_release;
        if customer.actor == release.actor || customer.public_key == release.public_key {
            return Err(FenceError::DuplicateApprover);
        }
        let algorithm = signing_algorithm.unwrap_or(SigningAlgorithm::Ed25519);
        if customer.public_key.algorithm() != algorithm
            || release.public_key.algorithm() != algorithm
        {
            return Err(FenceError::InvalidSignature);
        }
        if self.run_id <= 0
            || self.authority_epoch == 0
            || self.evidence_sha256 == [0; 32]
            || self.cutover_at >= self.rollback_until
        {
            return Err(FenceError::InvalidCheckpoint);
        }
        let Some(signing_algorithm) = signing_algorithm else {
            return digest(
                b"setjoin.exchange.cutover/v1\0",
                &(self, customer.actor.get(), release.actor.get()),
            );
        };
        #[derive(Serialize)]
        struct Subject<'a> {
            signing_algorithm: SigningAlgorithm,
            checkpoint: &'a CutoverCheckpoint,
            customer: (i64, Sha256Digest),
            release: (i64, Sha256Digest),
        }
        digest(
            b"setjoin.exchange.cutover/v2\0",
            &Subject {
                signing_algorithm,
                checkpoint: self,
                customer: (customer.actor.get(), customer.key_sha256()),
                release: (release.actor.get(), release.key_sha256()),
            },
        )
    }
}

#[derive(Clone)]
pub struct CutoverReceipt {
    pub signing_algorithm: Option<SigningAlgorithm>,
    pub customer_signature: Vec<u8>,
    pub release_signature: Vec<u8>,
}

impl CutoverReceipt {
    pub fn verify(
        &self,
        checkpoint: &CutoverCheckpoint,
        owners: &CutoverOwners,
    ) -> Result<Sha256Digest, FenceError> {
        let subject = checkpoint.signing_digest(owners, self.signing_algorithm)?;
        for (owner, signature) in [
            (&owners.customer_acceptance, &self.customer_signature),
            (&owners.product_release, &self.release_signature),
        ] {
            owner
                .public_key
                .verify(&subject, signature)
                .map_err(|_| FenceError::InvalidSignature)?;
        }
        if self.signing_algorithm.is_none() {
            return Ok(subject);
        }
        digest(
            b"setjoin.exchange.cutover-receipt/v2\0",
            &(subject, &self.customer_signature, &self.release_signature),
        )
    }
}

/// Content-addressed object images. The caller retains the referenced bytes
/// through the rollback window. Absence denotes a missing object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TargetWrite {
    pub authority_epoch: u64,
    pub protocol: Protocol,
    pub operation_id: [u8; 16],
    pub mailbox_id: i64,
    pub object_id: [u8; 16],
    pub before: Option<Sha256Digest>,
    pub after: Option<Sha256Digest>,
}

impl TargetWrite {
    pub fn kind(&self) -> Result<WriteKind, FenceError> {
        match (self.before, self.after) {
            (None, Some(_)) => Ok(WriteKind::Create),
            (Some(_), None) => Ok(WriteKind::Delete),
            (Some(before), Some(after)) if before != after => Ok(WriteKind::Update),
            _ => Err(FenceError::InvalidWrite),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalHead {
    pub sequence: u32,
    pub sha256: Sha256Digest,
}

impl JournalHead {
    fn advance(self, write: &TargetWrite) -> Result<Self, FenceError> {
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or(FenceError::JournalFull)?;
        let sha256 = digest(
            b"setjoin.exchange.target-write/v1\0",
            &(self, sequence, write),
        )?;
        Ok(Self { sequence, sha256 })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalRecord {
    pub head: JournalHead,
    pub write: TargetWrite,
}

/// Apply only under the same frozen run and epoch, while the rollback window
/// is open and the current object matches `expected`. A missing `restore`
/// means delete. The original sequence identifies the operation being undone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InverseStep {
    pub run_id: i64,
    pub authority_epoch: u64,
    pub sequence: u32,
    pub mailbox_id: i64,
    pub object_id: [u8; 16],
    pub expected: Option<Sha256Digest>,
    pub restore: Option<Sha256Digest>,
}

struct TargetWriteJournal {
    checkpoint: CutoverCheckpoint,
    activated_at: u64,
    anchor: JournalHead,
    records: Vec<JournalRecord>,
    operations: BTreeSet<[u8; 16]>,
    latest: BTreeMap<(i64, [u8; 16]), Option<Sha256Digest>>,
    frozen: bool,
}

impl TargetWriteJournal {
    fn head(&self) -> JournalHead {
        self.records
            .last()
            .map_or(self.anchor, |record| record.head)
    }

    fn check(&self, protocol: Protocol, kind: WriteKind) -> Result<(), FenceError> {
        if self.frozen {
            return Err(FenceError::Frozen);
        }
        if !self
            .checkpoint
            .reversible_writes
            .contains(&(protocol, kind))
        {
            return Err(FenceError::WriteNotAllowed);
        }
        if self.head().sequence >= self.checkpoint.max_writes {
            return Err(FenceError::JournalFull);
        }
        Ok(())
    }
}

/// Source-authoritative until a dual-signed cutover advances the epoch.
/// One fence owns all five protocols and a single contiguous write sequence.
pub struct WriteFence {
    run_id: i64,
    authority_epoch: u64,
    journal: Option<TargetWriteJournal>,
}

impl WriteFence {
    pub fn new(run_id: i64, authority_epoch: u64) -> Result<Self, FenceError> {
        if run_id <= 0 || authority_epoch == 0 {
            return Err(FenceError::InvalidCheckpoint);
        }
        Ok(Self {
            run_id,
            authority_epoch,
            journal: None,
        })
    }

    pub fn authority_epoch(&self) -> u64 {
        self.authority_epoch
    }

    pub fn cutover(
        &mut self,
        checkpoint: CutoverCheckpoint,
        owners: &CutoverOwners,
        receipt: &CutoverReceipt,
        now: u64,
    ) -> Result<JournalHead, FenceError> {
        if self.journal.is_some() {
            return Err(FenceError::AlreadyCutOver);
        }
        if checkpoint.run_id != self.run_id {
            return Err(FenceError::InvalidCheckpoint);
        }
        if self.authority_epoch.checked_add(1) != Some(checkpoint.authority_epoch) {
            return Err(FenceError::EpochMismatch);
        }
        // Rolling authority back to the source consumes one more epoch.
        if checkpoint.authority_epoch == u64::MAX {
            return Err(FenceError::EpochOverflow);
        }
        let sha256 = receipt.verify(&checkpoint, owners)?;
        checkpoint.check_rollback_window(now)?;
        let anchor = JournalHead {
            sequence: 0,
            sha256,
        };
        self.authority_epoch = checkpoint.authority_epoch;
        self.journal = Some(TargetWriteJournal {
            checkpoint,
            activated_at: now,
            anchor,
            records: Vec::new(),
            operations: BTreeSet::new(),
            latest: BTreeMap::new(),
            frozen: false,
        });
        Ok(anchor)
    }

    fn check_epoch(&self, authority_epoch: u64) -> Result<(), FenceError> {
        if authority_epoch != self.authority_epoch {
            return Err(FenceError::EpochMismatch);
        }
        Ok(())
    }

    /// Advisory preflight. Append always checks the current fence again.
    pub fn check_write(
        &self,
        authority_epoch: u64,
        protocol: Protocol,
        kind: WriteKind,
    ) -> Result<(), FenceError> {
        self.check_epoch(authority_epoch)?;
        self.journal
            .as_ref()
            .ok_or(FenceError::SourceAuthoritative)?
            .check(protocol, kind)
    }

    pub fn append(&mut self, write: TargetWrite) -> Result<JournalHead, FenceError> {
        self.check_epoch(write.authority_epoch)?;
        let journal = self
            .journal
            .as_mut()
            .ok_or(FenceError::SourceAuthoritative)?;
        journal.check(write.protocol, write.kind()?)?;
        if write.mailbox_id <= 0
            || write.object_id == [0; 16]
            || write.operation_id == [0; 16]
            || write.before == Some([0; 32])
            || write.after == Some([0; 32])
        {
            return Err(FenceError::InvalidWrite);
        }
        if journal.operations.contains(&write.operation_id) {
            return Err(FenceError::DuplicateOperation);
        }
        let key = (write.mailbox_id, write.object_id);
        if journal
            .latest
            .get(&key)
            .is_some_and(|state| *state != write.before)
        {
            return Err(FenceError::StateMismatch);
        }
        let head = journal.head().advance(&write)?;
        journal.operations.insert(write.operation_id);
        journal.latest.insert(key, write.after);
        journal.records.push(JournalRecord { head, write });
        Ok(head)
    }

    pub fn records(&self) -> &[JournalRecord] {
        self.journal
            .as_ref()
            .map_or(&[], |journal| journal.records.as_slice())
    }

    /// Irreversible for this run, including when rollback planning fails.
    pub fn freeze(&mut self, authority_epoch: u64) -> Result<JournalHead, FenceError> {
        self.check_epoch(authority_epoch)?;
        let journal = self
            .journal
            .as_mut()
            .ok_or(FenceError::SourceAuthoritative)?;
        journal.frozen = true;
        Ok(journal.head())
    }

    fn verify_rollback(
        &self,
        expected_head: JournalHead,
        now: u64,
        source_reconciled: bool,
        max_steps: usize,
    ) -> Result<(), FenceError> {
        let journal = self
            .journal
            .as_ref()
            .ok_or(FenceError::SourceAuthoritative)?;
        if !journal.frozen {
            return Err(FenceError::NotFrozen);
        }
        let checkpoint = &journal.checkpoint;
        checkpoint.check_rollback_window(now)?;
        if now < journal.activated_at {
            return Err(FenceError::OutsideRollbackWindow);
        }
        if !source_reconciled {
            return Err(FenceError::SourceUnreconciled);
        }
        if journal.records.len() > max_steps
            || journal.records.len() > checkpoint.max_writes as usize
        {
            return Err(FenceError::PlanTooLarge);
        }
        let mut head = journal.anchor;
        for record in &journal.records {
            head = head.advance(&record.write)?;
            if head != record.head {
                return Err(FenceError::JournalMismatch);
            }
        }
        if head != expected_head {
            return Err(FenceError::JournalMismatch);
        }
        Ok(())
    }

    /// Supply the independently saved upper bound and a verified source
    /// reconciliation result. Never return a partial plan or restore authority.
    pub fn rollback_plan(
        &self,
        expected_head: JournalHead,
        now: u64,
        source_reconciled: bool,
        max_steps: usize,
    ) -> Result<Vec<InverseStep>, FenceError> {
        self.verify_rollback(expected_head, now, source_reconciled, max_steps)?;
        Ok(self
            .records()
            .iter()
            .rev()
            .map(|record| InverseStep {
                run_id: self.run_id,
                authority_epoch: self.authority_epoch,
                sequence: record.head.sequence,
                mailbox_id: record.write.mailbox_id,
                object_id: record.write.object_id,
                expected: record.write.after,
                restore: record.write.before,
            })
            .collect())
    }
}

/// Resolve all four IDs from trusted context, independently of stored JSON.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FenceScope {
    pub run_id: i64,
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub holder_id: i64,
}

/// Store this version independently of the replay data. Compare it under the
/// same lock or CAS as the write, routing change and replacement checkpoint.
/// The digest also detects competing appends within the same fence epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FenceVersion {
    pub scope: FenceScope,
    pub fence_epoch: u64,
    pub sha256: Sha256Digest,
}

/// An untrusted snapshot until restored. Transition times form a contiguous
/// prefix in execution order. Retain both freezes as evidence after rollback.
/// The journal and original signed receipt are stored separately.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FenceCheckpoint {
    pub scope: FenceScope,
    pub fence_epoch: u64,
    pub authority_epoch: u64,
    pub source_frozen_at_unix: Option<u64>,
    pub cutover_at_unix: Option<u64>,
    pub frozen_at_unix: Option<u64>,
    pub rolled_back_at_unix: Option<u64>,
    pub head: Option<JournalHead>,
}

impl FenceCheckpoint {
    fn version(&self) -> Result<FenceVersion, FenceError> {
        Ok(FenceVersion {
            scope: self.scope,
            fence_epoch: self.fence_epoch,
            sha256: digest(b"setjoin.exchange.fence/v1\0", self)?,
        })
    }

    /// Check scope, epoch and snapshot digest. This consistency check alone
    /// cannot authorize writes. Restore the signed journal before doing so.
    pub fn verify(&self, expected: FenceVersion) -> Result<(), FenceError> {
        if self.scope != expected.scope {
            return Err(FenceError::ScopeMismatch);
        }
        if self.fence_epoch != expected.fence_epoch {
            return Err(FenceError::EpochMismatch);
        }
        if self.version()? != expected {
            return Err(FenceError::InvalidCheckpoint);
        }
        Ok(())
    }

    fn next_epoch(&self) -> Result<u64, FenceError> {
        self.fence_epoch
            .checked_add(1)
            .ok_or(FenceError::EpochOverflow)
    }
}

#[derive(Clone, Copy)]
pub struct SignedCutover<'a> {
    pub checkpoint: &'a CutoverCheckpoint,
    pub owners: &'a CutoverOwners,
    pub receipt: &'a CutoverReceipt,
    /// Digest of the verified evidence before binding the frozen mailbox.
    pub evidence_sha256: Sha256Digest,
}

impl SignedCutover<'_> {
    /// Canonical bytea shared by the EWS publisher, recovery and SMTP.
    /// Store fingerprints only. The two role bindings come from outside this record.
    pub fn envelope(&self) -> Result<Vec<u8>, FenceError> {
        let owner = |a: &Approver, signature: &[u8]| {
            serde_json::json!({
                "actor": a.actor.get(), "key_sha256": a.key_sha256(), "signature": signature
            })
        };
        let mut envelope = serde_json::json!({
            "checkpoint": self.checkpoint,
            "evidence_sha256": self.evidence_sha256,
            "customer": owner(&self.owners.customer_acceptance, &self.receipt.customer_signature),
            "release": owner(&self.owners.product_release, &self.receipt.release_signature)
        });
        if let Some(algorithm) = self.receipt.signing_algorithm {
            envelope["signing_algorithm"] = serde_json::json!(algorithm);
        }
        serde_json::to_vec(&envelope).map_err(|_| FenceError::Encoding)
    }
}

/// Exchange -> both frozen -> Setjoin -> both frozen -> Exchange (terminal).
/// Each edge invalidates outstanding write permits. Only authority transfers
/// also advance the migration shadow's authority epoch. Never expose the
/// inner journal for unscoped mutation.
pub struct MailboxFence {
    saved: FenceCheckpoint,
    gate: WriteFence,
}

impl MailboxFence {
    /// Only for a new run. Supply the current durable epochs, never reset them.
    pub fn new(
        scope: FenceScope,
        fence_epoch: u64,
        authority_epoch: u64,
    ) -> Result<Self, FenceError> {
        if scope.tenant_id <= 0 || scope.mailbox_id <= 0 || scope.holder_id <= 0 || fence_epoch == 0
        {
            return Err(FenceError::InvalidCheckpoint);
        }
        Ok(Self {
            gate: WriteFence::new(scope.run_id, authority_epoch)?,
            saved: FenceCheckpoint {
                scope,
                fence_epoch,
                authority_epoch,
                source_frozen_at_unix: None,
                cutover_at_unix: None,
                frozen_at_unix: None,
                rolled_back_at_unix: None,
                head: None,
            },
        })
    }

    pub fn checkpoint(&self) -> FenceCheckpoint {
        self.saved
    }

    pub fn version(&self) -> Result<FenceVersion, FenceError> {
        self.saved.version()
    }

    pub fn records(&self) -> &[JournalRecord] {
        self.gate.records()
    }

    pub fn check_source_commit(&self, expected: FenceVersion) -> Result<(), FenceError> {
        self.saved.verify(expected)?;
        if self.saved.source_frozen_at_unix.is_some() && self.saved.rolled_back_at_unix.is_none() {
            return Err(FenceError::Frozen);
        }
        Ok(())
    }

    /// Record the drained source fence before requesting either signature.
    pub fn freeze_source(&mut self, expected: FenceVersion, now: u64) -> Result<(), FenceError> {
        self.saved.verify(expected)?;
        if self.saved.source_frozen_at_unix.is_some() || now == 0 {
            return Err(FenceError::InvalidTransition);
        }
        self.saved.fence_epoch = self.saved.next_epoch()?;
        self.saved.source_frozen_at_unix = Some(now);
        Ok(())
    }

    /// Use this value as CutoverCheckpoint.evidence_sha256. Both existing
    /// signatures then cover the scope, holder, epochs and exact source freeze.
    pub fn bind_evidence(&self, evidence: Sha256Digest) -> Result<Sha256Digest, FenceError> {
        if self.saved.source_frozen_at_unix.is_none() || self.saved.cutover_at_unix.is_some() {
            return Err(FenceError::InvalidTransition);
        }
        if evidence == [0; 32] {
            return Err(FenceError::InvalidCheckpoint);
        }
        digest(
            b"setjoin.exchange.frozen-source/v1\0",
            &(self.saved, evidence),
        )
    }

    pub fn cutover(
        &mut self,
        expected: FenceVersion,
        signed: SignedCutover<'_>,
        now: u64,
    ) -> Result<JournalHead, FenceError> {
        self.saved.verify(expected)?;
        let epoch = self.saved.next_epoch()?;
        if self.bind_evidence(signed.evidence_sha256)? != signed.checkpoint.evidence_sha256
            || self.saved.source_frozen_at_unix.is_some_and(|at| now < at)
        {
            return Err(FenceError::InvalidCheckpoint);
        }
        // Do not open production writes if freeze or rollback would wrap.
        if epoch.checked_add(2).is_none() || self.saved.authority_epoch.checked_add(2).is_none() {
            return Err(FenceError::EpochOverflow);
        }
        let head = self.gate.cutover(
            signed.checkpoint.clone(),
            signed.owners,
            signed.receipt,
            now,
        )?;
        self.saved.fence_epoch = epoch;
        self.saved.authority_epoch = self.gate.authority_epoch();
        self.saved.cutover_at_unix = Some(now);
        self.saved.head = Some(head);
        Ok(head)
    }

    pub fn append(
        &mut self,
        expected: FenceVersion,
        write: TargetWrite,
    ) -> Result<JournalHead, FenceError> {
        self.saved.verify(expected)?;
        self.append_verified(write)
    }

    fn append_verified(&mut self, write: TargetWrite) -> Result<JournalHead, FenceError> {
        if write.mailbox_id != self.saved.scope.mailbox_id {
            return Err(FenceError::ScopeMismatch);
        }
        if write.authority_epoch != self.saved.authority_epoch {
            return Err(FenceError::EpochMismatch);
        }
        if self.saved.rolled_back_at_unix.is_some() {
            return Err(FenceError::SourceAuthoritative);
        }
        let head = self.gate.append(write)?;
        self.saved.head = Some(head);
        Ok(head)
    }

    pub fn freeze_target(
        &mut self,
        expected: FenceVersion,
        now: u64,
    ) -> Result<JournalHead, FenceError> {
        self.saved.verify(expected)?;
        if self.saved.cutover_at_unix.is_none_or(|at| now < at)
            || self.saved.frozen_at_unix.is_some()
        {
            return Err(FenceError::InvalidTransition);
        }
        let journal = self
            .gate
            .journal
            .as_ref()
            .ok_or(FenceError::SourceAuthoritative)?;
        journal.checkpoint.check_rollback_window(now)?;
        let epoch = self.saved.next_epoch()?;
        let head = self.gate.freeze(self.saved.authority_epoch)?;
        self.saved.fence_epoch = epoch;
        self.saved.frozen_at_unix = Some(now);
        Ok(head)
    }

    fn check_rollback(&self, expected: FenceVersion, now: u64) -> Result<(), FenceError> {
        self.saved.verify(expected)?;
        if self.saved.rolled_back_at_unix.is_some() {
            return Err(FenceError::InvalidTransition);
        }
        if self.saved.frozen_at_unix.is_some_and(|at| now < at) {
            return Err(FenceError::OutsideRollbackWindow);
        }
        Ok(())
    }

    pub fn rollback_plan(
        &self,
        expected: FenceVersion,
        head: JournalHead,
        now: u64,
        source_reconciled: bool,
        max_steps: usize,
    ) -> Result<Vec<InverseStep>, FenceError> {
        self.check_rollback(expected, now)?;
        self.gate
            .rollback_plan(head, now, source_reconciled, max_steps)
    }

    /// Supply the independently verified upper bound through which every
    /// inverse has been dispositioned. Planning alone never restores writes.
    pub fn finish_rollback(
        &mut self,
        expected: FenceVersion,
        dispositioned_head: JournalHead,
        now: u64,
        source_reconciled: bool,
    ) -> Result<(), FenceError> {
        self.check_rollback(expected, now)?;
        self.gate.verify_rollback(
            dispositioned_head,
            now,
            source_reconciled,
            self.records().len(),
        )?;
        let epoch = self.saved.next_epoch()?;
        let authority = self
            .saved
            .authority_epoch
            .checked_add(1)
            .ok_or(FenceError::EpochOverflow)?;
        self.saved.fence_epoch = epoch;
        self.saved.authority_epoch = authority;
        self.saved.rolled_back_at_unix = Some(now);
        Ok(())
    }

    /// Replay through the live guards. The independently committed version
    /// authenticates historical freeze and rollback decisions, including
    /// reconciliation. Never derive it from the supplied snapshot.
    pub fn restore(
        saved: FenceCheckpoint,
        expected: FenceVersion,
        signed: Option<SignedCutover<'_>>,
        records: &[JournalRecord],
    ) -> Result<Self, FenceError> {
        saved.verify(expected)?;
        if saved.head.map_or(0, |head| head.sequence as usize) != records.len() {
            return Err(FenceError::JournalMismatch);
        }
        let transfers = u64::from(saved.cutover_at_unix.is_some())
            + u64::from(saved.rolled_back_at_unix.is_some());
        let edges = transfers
            + u64::from(saved.source_frozen_at_unix.is_some())
            + u64::from(saved.frozen_at_unix.is_some());
        let mut fence = Self::new(
            saved.scope,
            saved
                .fence_epoch
                .checked_sub(edges)
                .ok_or(FenceError::InvalidCheckpoint)?,
            saved
                .authority_epoch
                .checked_sub(transfers)
                .ok_or(FenceError::InvalidCheckpoint)?,
        )?;
        if let Some(at) = saved.source_frozen_at_unix {
            fence.freeze_source(fence.version()?, at)?;
        }
        match (saved.cutover_at_unix, signed) {
            (Some(at), Some(signed)) => {
                fence.cutover(fence.version()?, signed, at)?;
            }
            (None, None) => {}
            _ => return Err(FenceError::InvalidCheckpoint),
        }
        // The pinned version covers the final head. Check every link against
        // that chain without minting live commit versions during recovery.
        for record in records {
            if fence.append_verified(record.write)? != record.head {
                return Err(FenceError::JournalMismatch);
            }
        }
        if fence.saved.head != saved.head {
            return Err(FenceError::JournalMismatch);
        }
        if let Some(at) = saved.frozen_at_unix {
            fence.freeze_target(fence.version()?, at)?;
        }
        if let Some(at) = saved.rolled_back_at_unix {
            fence.finish_rollback(
                fence.version()?,
                saved.head.ok_or(FenceError::JournalMismatch)?,
                at,
                true,
            )?;
        }
        if fence.saved != saved {
            return Err(FenceError::InvalidCheckpoint);
        }
        Ok(fence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use setjoin_contracts::ids::Digest;
    use FenceError::*;
    use Protocol::*;
    use WriteKind::*;

    const PROTOCOLS: [Protocol; 5] = [Jmap, Imap, Smtp, Dav, Ecf];

    fn checkpoint() -> CutoverCheckpoint {
        CutoverCheckpoint {
            run_id: 42,
            authority_epoch: 8,
            evidence_sha256: [9; 32],
            cutover_at: 100,
            rollback_until: 200,
            reversible_writes: PROTOCOLS
                .into_iter()
                .flat_map(|p| [(p, Create), (p, Update), (p, Delete)])
                .collect(),
            max_writes: 5,
        }
    }

    fn sign(checkpoint: &CutoverCheckpoint) -> (CutoverOwners, CutoverReceipt) {
        let owner = |id: u8| {
            let key = Ed25519KeyPair::from_seed_unchecked(&[id; 32]).unwrap();
            (
                Approver::ed25519(ActorId::new(id.into()).unwrap(), key.public_key().as_ref())
                    .unwrap(),
                key,
            )
        };
        let (customer_acceptance, customer) = owner(1);
        let (product_release, release) = owner(2);
        let owners = CutoverOwners {
            customer_acceptance,
            product_release,
        };
        let digest = checkpoint.signing_digest(&owners, None).unwrap();
        (
            owners,
            CutoverReceipt {
                signing_algorithm: None,
                customer_signature: customer.sign(&digest).as_ref().to_vec(),
                release_signature: release.sign(&digest).as_ref().to_vec(),
            },
        )
    }

    #[test]
    fn historical_ed25519_digest_and_anchor_are_byte_exact() {
        // v1 compact checkpoint, sole SMTP Create class, customer 1 and release 2.
        // SHA-256 taken independently over the pre-migration bytes.
        let expected = [
            0, 144, 47, 44, 117, 39, 135, 18, 152, 159, 150, 170, 88, 133, 36, 250, 146, 141, 44,
            84, 202, 118, 37, 24, 76, 218, 83, 170, 48, 165, 115, 18,
        ];
        let mut cp = checkpoint();
        cp.reversible_writes = [(Smtp, Create)].into();
        let (owners, mut receipt) = sign(&cp);
        assert_eq!(cp.signing_digest(&owners, None), Ok(expected));
        assert_eq!(receipt.verify(&cp, &owners), Ok(expected));
        let legacy = SignedCutover {
            checkpoint: &cp,
            owners: &owners,
            receipt: &receipt,
            evidence_sha256: [9; 32],
        }
        .envelope()
        .unwrap();
        let decoded: serde_json::Value = serde_json::from_slice(&legacy).unwrap();
        assert!(decoded.get("signing_algorithm").is_none());
        let mut gate = WriteFence::new(42, 7).unwrap();
        receipt.signing_algorithm = Some(SigningAlgorithm::Ed25519);
        assert_eq!(
            gate.cutover(cp.clone(), &owners, &receipt, 100),
            Err(InvalidSignature)
        );
        assert_eq!(gate.authority_epoch(), 7);
        let customer = SigningKey::from_ed25519_seed(&[1; 32]).unwrap();
        let release = SigningKey::from_ed25519_seed(&[2; 32]).unwrap();
        receipt.customer_signature = cp.sign_approval(&owners, &customer).unwrap();
        receipt.release_signature = cp.sign_approval(&owners, &release).unwrap();
        assert!(receipt.verify(&cp, &owners).is_ok());
        let other = SigningKey::from_ed25519_seed(&[3; 32]).unwrap();
        assert_eq!(cp.sign_approval(&owners, &other), Err(InvalidSignature));
        receipt.signing_algorithm = None;
        assert_eq!(
            gate.cutover(cp.clone(), &owners, &receipt, 100),
            Err(InvalidSignature)
        );
        assert_eq!(gate.authority_epoch(), 7);
        let (_, legacy) = sign(&cp);
        assert_eq!(
            gate.cutover(cp, &owners, &legacy, 100).unwrap().sha256,
            expected
        );
    }

    fn active(checkpoint: CutoverCheckpoint) -> WriteFence {
        let mut fence = WriteFence::new(42, 7).unwrap();
        let (owners, receipt) = sign(&checkpoint);
        fence.cutover(checkpoint, &owners, &receipt, 100).unwrap();
        fence
    }

    fn create(id: u8, protocol: Protocol) -> TargetWrite {
        TargetWrite {
            authority_epoch: 8,
            protocol,
            operation_id: [id; 16],
            mailbox_id: 7,
            object_id: [id; 16],
            before: None,
            after: Some([id; 32]),
        }
    }

    const SCOPE: FenceScope = FenceScope {
        run_id: 42,
        tenant_id: 3,
        mailbox_id: 7,
        holder_id: 17,
    };

    fn frozen_source(scope: FenceScope, epoch: u64) -> MailboxFence {
        let mut fence = MailboxFence::new(scope, epoch, 7).unwrap();
        fence.freeze_source(fence.version().unwrap(), 99).unwrap();
        fence
    }

    fn approval(fence: &MailboxFence) -> (CutoverCheckpoint, CutoverOwners, CutoverReceipt) {
        let mut cp = checkpoint();
        cp.evidence_sha256 = fence.bind_evidence(cp.evidence_sha256).unwrap();
        let (owners, receipt) = sign(&cp);
        (cp, owners, receipt)
    }

    fn signed(
        (checkpoint, owners, receipt): &(CutoverCheckpoint, CutoverOwners, CutoverReceipt),
    ) -> SignedCutover<'_> {
        SignedCutover {
            checkpoint,
            owners,
            receipt,
            evidence_sha256: [9; 32],
        }
    }

    #[test]
    fn persisted_scope_and_signatures_exclude_other_mailboxes_tenants_and_holders() {
        let mut fence = frozen_source(SCOPE, 20);
        let approval = approval(&fence);
        let frozen = fence.version().unwrap();
        fence.cutover(frozen, signed(&approval), 100).unwrap();
        let current = fence.version().unwrap();
        let write = create(1, Dav);
        for scope in [
            FenceScope {
                tenant_id: 4,
                ..SCOPE
            },
            FenceScope {
                mailbox_id: 8,
                ..SCOPE
            },
            FenceScope {
                holder_id: 18,
                ..SCOPE
            },
            FenceScope {
                run_id: 43,
                ..SCOPE
            },
        ] {
            let other = FenceVersion { scope, ..current };
            assert_eq!(fence.append(other, write), Err(ScopeMismatch));
            assert_eq!(fence.freeze_target(other, 101), Err(ScopeMismatch));
            assert!(matches!(
                MailboxFence::restore(fence.checkpoint(), other, Some(signed(&approval)), &[]),
                Err(ScopeMismatch)
            ));
            let mut foreign = frozen_source(scope, 20);
            assert_eq!(
                foreign.cutover(foreign.version().unwrap(), signed(&approval), 100),
                Err(InvalidCheckpoint)
            );
        }
        assert_eq!(
            fence.append(
                current,
                TargetWrite {
                    mailbox_id: 8,
                    ..write
                }
            ),
            Err(ScopeMismatch)
        );
        assert_eq!(fence.version().unwrap(), current);
        assert!(fence.records().is_empty());
        fence.append(current, write).unwrap();
        assert_eq!(
            fence.append(current, create(2, Jmap)),
            Err(InvalidCheckpoint)
        );
        assert_eq!(fence.records().len(), 1);
    }

    #[test]
    fn expired_target_freeze_preserves_live_writes() {
        let mut fence = frozen_source(SCOPE, 20);
        let approval = approval(&fence);
        fence
            .cutover(fence.version().unwrap(), signed(&approval), 100)
            .unwrap();
        let live = fence.version().unwrap();
        let saved = fence.checkpoint();
        for now in [200, 201, u64::MAX] {
            assert_eq!(fence.freeze_target(live, now), Err(OutsideRollbackWindow));
            assert_eq!(fence.checkpoint(), saved);
        }
        assert_eq!(fence.append(live, create(1, Smtp)).unwrap().sequence, 1);
    }

    #[test]
    fn each_transfer_revokes_stale_commits_and_rollback_is_terminal() {
        let mut fence = MailboxFence::new(SCOPE, 20, 7).unwrap();
        let source = fence.version().unwrap();
        let write = create(1, Imap);
        assert_eq!(fence.check_source_commit(source), Ok(()));
        assert_eq!(
            fence.append(
                source,
                TargetWrite {
                    authority_epoch: 7,
                    ..write
                }
            ),
            Err(SourceAuthoritative)
        );
        assert_eq!(fence.freeze_target(source, 99), Err(InvalidTransition));
        assert_eq!(fence.bind_evidence([9; 32]), Err(InvalidTransition));
        fence.freeze_source(source, 99).unwrap();
        let frozen = fence.version().unwrap();
        assert_eq!(fence.check_source_commit(source), Err(EpochMismatch));
        assert_eq!(fence.check_source_commit(frozen), Err(Frozen));
        let approval = approval(&fence);
        let signed = signed(&approval);
        assert_eq!(fence.cutover(source, signed, 100), Err(EpochMismatch));
        let anchor = fence.cutover(frozen, signed, 100).unwrap();
        let target = fence.version().unwrap();
        assert_eq!(fence.check_source_commit(target), Err(Frozen));
        assert_eq!(fence.append(frozen, write), Err(EpochMismatch));
        assert_eq!(
            fence.finish_rollback(target, anchor, 101, true),
            Err(NotFrozen)
        );
        let head = fence.append(target, write).unwrap();
        let live = fence.version().unwrap();
        assert_eq!(fence.freeze_target(live, 99), Err(InvalidTransition));
        assert_eq!(fence.freeze_target(live, 105), Ok(head));
        let stopped = fence.version().unwrap();
        assert_eq!(fence.append(live, write), Err(EpochMismatch));
        assert_eq!(fence.append(stopped, write), Err(Frozen));
        assert_eq!(fence.check_source_commit(stopped), Err(Frozen));
        for now in [104, 200] {
            assert_eq!(
                fence.finish_rollback(stopped, head, now, true),
                Err(OutsideRollbackWindow)
            );
        }
        assert_eq!(
            fence.finish_rollback(stopped, head, 106, false),
            Err(SourceUnreconciled)
        );
        assert_eq!(
            fence.finish_rollback(stopped, anchor, 106, true),
            Err(JournalMismatch)
        );
        assert_eq!(
            fence
                .rollback_plan(stopped, head, 106, true, 1)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(fence.version().unwrap(), stopped);
        fence.finish_rollback(stopped, head, 107, true).unwrap();
        let rolled = fence.version().unwrap();
        assert_eq!(
            [source, frozen, target, stopped, rolled].map(|v| v.fence_epoch),
            [20, 21, 22, 23, 24]
        );
        assert_eq!(fence.checkpoint().authority_epoch, 9);
        assert_eq!(fence.check_source_commit(source), Err(EpochMismatch));
        assert_eq!(fence.check_source_commit(rolled), Ok(()));
        assert_eq!(fence.append(live, write), Err(EpochMismatch));
        assert_eq!(fence.append(rolled, write), Err(EpochMismatch));
        assert_eq!(
            fence.append(
                rolled,
                TargetWrite {
                    authority_epoch: 9,
                    ..write
                }
            ),
            Err(SourceAuthoritative)
        );
        assert_eq!(
            fence.finish_rollback(rolled, head, 108, true),
            Err(InvalidTransition)
        );
        assert_eq!(fence.cutover(rolled, signed, 108), Err(InvalidTransition));
        assert_eq!(fence.freeze_source(rolled, 108), Err(InvalidTransition));
        assert_eq!(fence.version().unwrap(), rolled);
    }

    #[test]
    fn restart_replays_signed_policy_and_journal_without_thawing_or_rewinding() {
        let mut fence = frozen_source(SCOPE, 20);
        let approval = approval(&fence);
        let signed = signed(&approval);
        let restart = |f: &MailboxFence, proof| {
            let bytes = serde_json::to_vec(&f.checkpoint()).unwrap();
            let saved = serde_json::from_slice(&bytes).unwrap();
            let records: Vec<JournalRecord> =
                serde_json::from_slice(&serde_json::to_vec(f.records()).unwrap()).unwrap();
            let restored =
                MailboxFence::restore(saved, f.version().unwrap(), proof, &records).unwrap();
            assert_eq!(restored.checkpoint(), f.checkpoint());
            assert_eq!(restored.records(), f.records());
            restored
        };
        fence = restart(&fence, None);
        fence
            .cutover(fence.version().unwrap(), signed, 101)
            .unwrap();
        let write = create(1, Smtp);
        let head = fence.append(fence.version().unwrap(), write).unwrap();
        fence = restart(&fence, Some(signed));
        let live = fence.version().unwrap();
        let active = fence.checkpoint();
        assert_eq!(fence.append(live, write), Err(DuplicateOperation));
        assert!(matches!(
            MailboxFence::restore(active, live, Some(signed), &[]),
            Err(JournalMismatch)
        ));
        let mut corrupt = fence.records().to_vec();
        corrupt[0].write.protocol = Jmap;
        assert!(matches!(
            MailboxFence::restore(active, live, Some(signed), &corrupt),
            Err(JournalMismatch)
        ));
        assert!(MailboxFence::restore(active, live, None, fence.records()).is_err());
        let mut receipt = signed.receipt.clone();
        receipt.release_signature[0] ^= 1;
        let bad = SignedCutover {
            receipt: &receipt,
            ..signed
        };
        assert!(matches!(
            MailboxFence::restore(active, live, Some(bad), fence.records()),
            Err(InvalidSignature)
        ));
        fence.freeze_target(live, 110).unwrap();
        fence = restart(&fence, Some(signed));
        let frozen = fence.version().unwrap();
        assert_eq!(fence.checkpoint().frozen_at_unix, Some(110));
        assert_eq!(fence.append(frozen, create(2, Dav)), Err(Frozen));
        let mut altered = fence.checkpoint();
        altered.frozen_at_unix = None;
        assert!(matches!(
            MailboxFence::restore(altered, frozen, Some(signed), fence.records()),
            Err(InvalidCheckpoint)
        ));
        fence.finish_rollback(frozen, head, 120, true).unwrap();
        fence = restart(&fence, Some(signed));
        let rolled = fence.version().unwrap();
        assert_eq!(fence.check_source_commit(rolled), Ok(()));
        assert_eq!(fence.append(live, write), Err(EpochMismatch));
        assert!(matches!(
            MailboxFence::restore(active, rolled, Some(signed), fence.records()),
            Err(EpochMismatch)
        ));
    }

    #[test]
    fn malformed_snapshots_and_overflow_fail_closed() {
        for scope in [
            FenceScope {
                mailbox_id: 0,
                ..SCOPE
            },
            FenceScope {
                tenant_id: -1,
                ..SCOPE
            },
            FenceScope {
                holder_id: 0,
                ..SCOPE
            },
        ] {
            assert!(MailboxFence::new(scope, 1, 7).is_err());
        }
        assert!(MailboxFence::new(SCOPE, 0, 7).is_err());
        let mut fence = MailboxFence::new(SCOPE, u64::MAX, 7).unwrap();
        let last = fence.version().unwrap();
        assert_eq!(fence.freeze_source(last, 99), Err(EpochOverflow));
        assert_eq!(fence.version().unwrap(), last);
        let mut fence = frozen_source(SCOPE, u64::MAX - 3);
        let approval = approval(&fence);
        let frozen = fence.version().unwrap();
        assert_eq!(
            fence.cutover(frozen, signed(&approval), 100),
            Err(EpochOverflow)
        );
        assert_eq!(fence.version().unwrap(), frozen);
        let mut impossible = fence.checkpoint();
        impossible.frozen_at_unix = Some(110);
        assert!(matches!(
            MailboxFence::restore(impossible, impossible.version().unwrap(), None, &[]),
            Err(InvalidTransition)
        ));
        let mut json = serde_json::to_value(impossible).unwrap();
        json["writable"] = true.into();
        assert!(serde_json::from_value::<FenceCheckpoint>(json).is_err());
    }

    #[test]
    fn invalid_evidence_and_empty_windows_are_rejected_before_signing() {
        let cp = checkpoint();
        let (owners, _) = sign(&cp);
        let mut invalid = cp.clone();
        invalid.evidence_sha256 = [0; 32];
        assert_eq!(
            invalid.signing_digest(&owners, None),
            Err(InvalidCheckpoint)
        );
        for rollback_until in [99, 100] {
            let invalid = CutoverCheckpoint {
                rollback_until,
                ..cp.clone()
            };
            assert_eq!(
                invalid.signing_digest(&owners, None),
                Err(InvalidCheckpoint)
            );
        }
    }

    #[test]
    fn distinct_people_and_distinct_trusted_keys_are_required() {
        let cp = checkpoint();
        let (owners, receipt) = sign(&cp);
        let mut same_actor = owners.clone();
        same_actor.product_release.actor = owners.customer_acceptance.actor;
        assert_eq!(receipt.verify(&cp, &same_actor), Err(DuplicateApprover));
        let mut same_key = owners.clone();
        same_key.product_release.public_key = owners.customer_acceptance.public_key.clone();
        assert_eq!(receipt.verify(&cp, &same_key), Err(DuplicateApprover));
        let mut reassigned = owners;
        reassigned.customer_acceptance.actor = ActorId::new(3).unwrap();
        assert_eq!(receipt.verify(&cp, &reassigned), Err(InvalidSignature));
    }

    #[test]
    fn invalid_signatures_or_changed_policy_never_open_the_gate() {
        let cp = checkpoint();
        let (owners, mut receipt) = sign(&cp);
        let mut fence = WriteFence::new(42, 7).unwrap();
        for changed in [
            CutoverCheckpoint {
                max_writes: 6,
                ..cp.clone()
            },
            CutoverCheckpoint {
                rollback_until: 201,
                ..cp.clone()
            },
            CutoverCheckpoint {
                evidence_sha256: [4; 32],
                ..cp.clone()
            },
            CutoverCheckpoint {
                reversible_writes: BTreeSet::new(),
                ..cp.clone()
            },
        ] {
            assert_eq!(
                fence.cutover(changed, &owners, &receipt, 100),
                Err(InvalidSignature)
            );
        }
        receipt.customer_signature[0] ^= 1;
        assert_eq!(
            fence.cutover(cp.clone(), &owners, &receipt, 100),
            Err(InvalidSignature)
        );
        receipt.customer_signature[0] ^= 1;
        receipt.release_signature = receipt.customer_signature.clone();
        assert_eq!(
            fence.cutover(cp, &owners, &receipt, 100),
            Err(InvalidSignature)
        );
        assert_eq!(fence.authority_epoch(), 7);
        assert_eq!(fence.check_write(7, Imap, Create), Err(SourceAuthoritative));
    }

    #[test]
    fn cutover_checks_run_epoch_window_and_replay() {
        let cp = checkpoint();
        let (owners, receipt) = sign(&cp);
        let transfer = |f: &mut WriteFence, now| f.cutover(cp.clone(), &owners, &receipt, now);
        assert!(WriteFence::new(0, 7).is_err());
        assert!(WriteFence::new(42, 0).is_err());
        assert_eq!(
            transfer(&mut WriteFence::new(43, 7).unwrap(), 100),
            Err(InvalidCheckpoint)
        );
        for epoch in [6, 8, u64::MAX] {
            assert_eq!(
                transfer(&mut WriteFence::new(42, epoch).unwrap(), 100),
                Err(EpochMismatch)
            );
        }
        let mut fence = WriteFence::new(42, 7).unwrap();
        for now in [99, 200] {
            assert_eq!(transfer(&mut fence, now), Err(OutsideRollbackWindow));
        }
        assert_eq!(transfer(&mut fence, 100).unwrap().sequence, 0);
        assert_eq!(fence.authority_epoch(), 8);
        fence.append(create(1, Jmap)).unwrap();
        assert_eq!(transfer(&mut fence, 101), Err(AlreadyCutOver));
        assert_eq!(fence.records().len(), 1);
    }

    #[test]
    fn exhausted_rollback_epoch_keeps_the_source_authoritative() {
        let cp = CutoverCheckpoint {
            authority_epoch: u64::MAX,
            ..checkpoint()
        };
        let (owners, receipt) = sign(&cp);
        let mut fence = WriteFence::new(cp.run_id, u64::MAX - 1).unwrap();
        assert_eq!(
            fence.cutover(cp, &owners, &receipt, 100),
            Err(EpochOverflow)
        );
        assert_eq!(fence.authority_epoch(), u64::MAX - 1);
        assert_eq!(
            fence.check_write(u64::MAX - 1, Smtp, Create),
            Err(SourceAuthoritative)
        );
    }

    #[test]
    fn every_protocol_shares_the_epoch_freeze_and_journal_limit() {
        let mut fence = WriteFence::new(42, 7).unwrap();
        for p in PROTOCOLS {
            assert_eq!(fence.check_write(7, p, Create), Err(SourceAuthoritative));
        }
        let cp = checkpoint();
        let (owners, receipt) = sign(&cp);
        fence.cutover(cp, &owners, &receipt, 100).unwrap();
        assert_eq!(fence.freeze(7), Err(EpochMismatch));
        for (index, p) in PROTOCOLS.into_iter().enumerate() {
            let write = create(index as u8 + 1, p);
            for authority_epoch in [7, 9] {
                assert_eq!(
                    fence.append(TargetWrite {
                        authority_epoch,
                        ..write
                    }),
                    Err(EpochMismatch)
                );
            }
            fence.check_write(8, p, Create).unwrap();
            assert_eq!(fence.append(write).unwrap().sequence, index as u32 + 1);
        }
        assert_eq!(fence.append(create(6, Smtp)), Err(JournalFull));
        let head = fence.freeze(8).unwrap();
        assert_eq!(fence.freeze(8), Ok(head));
        for p in PROTOCOLS {
            assert_eq!(fence.append(create(6, p)), Err(Frozen));
        }
        assert_eq!(fence.records().len(), 5);
    }

    #[test]
    fn only_explicitly_approved_protocol_and_class_pairs_pass() {
        let mut cp = checkpoint();
        cp.reversible_writes = [(Dav, Delete)].into();
        let mut fence = active(cp);
        assert_eq!(fence.check_write(8, Dav, Delete), Ok(()));
        assert_eq!(fence.check_write(8, Ecf, Delete), Err(WriteNotAllowed));
        assert_eq!(fence.append(create(1, Dav)), Err(WriteNotAllowed));
        assert!(fence.records().is_empty());
    }

    #[test]
    fn digest_vectors_bind_checkpoint_and_first_record() {
        let cp = checkpoint();
        let (owners, receipt) = sign(&cp);
        let mut fence = WriteFence::new(42, 7).unwrap();
        let anchor = fence.cutover(cp, &owners, &receipt, 100).unwrap();
        assert_eq!(
            Digest(anchor.sha256),
            Digest::from_hex("0d335b28da52dc2adea04ad5d4787dfb1c8b1d3490bce79197c5f8455160ee6e")
                .unwrap()
        );
        let first = fence.append(create(1, Jmap)).unwrap();
        assert_eq!(
            Digest(first.sha256),
            Digest::from_hex("7c2f829a953aaf052eede70c0dea17a8bcdcc9c95ca242c2244f50f172f7ce74")
                .unwrap()
        );
    }

    #[test]
    fn invalid_replayed_and_conflicting_writes_leave_no_gaps() {
        let mut fence = active(checkpoint());
        let first = create(1, Jmap);
        for invalid in [
            TargetWrite {
                mailbox_id: 0,
                ..first
            },
            TargetWrite {
                object_id: [0; 16],
                ..first
            },
            TargetWrite {
                operation_id: [0; 16],
                ..first
            },
            TargetWrite {
                after: None,
                ..first
            },
            TargetWrite {
                after: Some([0; 32]),
                ..first
            },
            TargetWrite {
                before: first.after,
                ..first
            },
        ] {
            assert_eq!(fence.append(invalid), Err(InvalidWrite));
        }
        assert_eq!(fence.append(first).unwrap().sequence, 1);
        assert_eq!(
            fence.append(TargetWrite {
                protocol: Smtp,
                ..first
            }),
            Err(DuplicateOperation)
        );
        let next = TargetWrite {
            object_id: first.object_id,
            ..create(2, Imap)
        };
        assert_eq!(fence.append(next), Err(StateMismatch));
        assert_eq!(
            fence
                .append(TargetWrite {
                    mailbox_id: 8,
                    ..next
                })
                .unwrap()
                .sequence,
            2
        );
    }

    #[test]
    fn rollback_reverses_cross_protocol_changes_with_state_preconditions() {
        let mut fence = active(checkpoint());
        let first = create(1, Smtp);
        let update = TargetWrite {
            object_id: first.object_id,
            before: first.after,
            ..create(2, Imap)
        };
        let delete = TargetWrite {
            object_id: first.object_id,
            before: update.after,
            after: None,
            ..create(3, Jmap)
        };
        for write in [first, update, delete] {
            fence.append(write).unwrap();
        }
        let head = fence.freeze(8).unwrap();
        let plan = fence.rollback_plan(head, 199, true, 3).unwrap();
        let steps: Vec<_> = plan
            .iter()
            .map(|s| (s.sequence, s.expected, s.restore))
            .collect();
        assert_eq!(
            steps,
            [
                (3, None, update.after),
                (2, update.after, first.after),
                (1, first.after, None)
            ]
        );
        for step in plan {
            assert_eq!((step.run_id, step.authority_epoch), (42, 8));
            assert_eq!((step.mailbox_id, step.object_id), (7, first.object_id));
        }
        assert_eq!(fence.records().len(), 3);
    }

    #[test]
    fn rollback_cannot_predate_the_actual_cutover() -> Result<(), FenceError> {
        let cp = checkpoint();
        let (owners, receipt) = sign(&cp);
        let mut fence = WriteFence::new(42, 7)?;
        fence.cutover(cp, &owners, &receipt, 150)?;
        fence.append(create(1, Smtp))?;
        let head = fence.freeze(8)?;
        assert_eq!(
            fence.rollback_plan(head, 149, true, 1),
            Err(OutsideRollbackWindow)
        );
        assert_eq!(fence.rollback_plan(head, 150, true, 1)?.len(), 1);
        Ok(())
    }

    #[test]
    fn rollback_fails_closed_on_incomplete_evidence_time_or_budget() {
        let mut fence = active(checkpoint());
        let head = fence.append(create(1, Ecf)).unwrap();
        assert_eq!(fence.rollback_plan(head, 100, true, 1), Err(NotFrozen));
        fence.freeze(8).unwrap();
        for now in [99, 200, u64::MAX] {
            assert_eq!(
                fence.rollback_plan(head, now, true, 1),
                Err(OutsideRollbackWindow)
            );
        }
        assert_eq!(
            fence.rollback_plan(head, 100, false, 1),
            Err(SourceUnreconciled)
        );
        assert_eq!(fence.rollback_plan(head, 100, true, 0), Err(PlanTooLarge));
        assert_eq!(fence.append(create(2, Jmap)), Err(Frozen));
        let mut empty = active(checkpoint());
        let anchor = empty.freeze(8).unwrap();
        assert_eq!(empty.rollback_plan(anchor, 100, true, 0), Ok(vec![]));
    }

    #[test]
    fn rollback_rejects_tampering_reordering_and_truncation() {
        let mut fence = active(checkpoint());
        let first = fence.append(create(1, Jmap)).unwrap();
        let head = fence.append(create(2, Ecf)).unwrap();
        fence.freeze(8).unwrap();
        assert_eq!(
            fence.rollback_plan(first, 100, true, 2),
            Err(JournalMismatch)
        );
        fence.journal.as_mut().unwrap().records.swap(0, 1);
        assert_eq!(
            fence.rollback_plan(head, 100, true, 2),
            Err(JournalMismatch)
        );
        let records = &mut fence.journal.as_mut().unwrap().records;
        records.swap(0, 1);
        records[0].write.protocol = Imap;
        assert_eq!(
            fence.rollback_plan(head, 100, true, 2),
            Err(JournalMismatch)
        );
        let records = &mut fence.journal.as_mut().unwrap().records;
        records[0].write.protocol = Jmap;
        records.pop();
        assert_eq!(
            fence.rollback_plan(head, 100, true, 2),
            Err(JournalMismatch)
        );
    }
}
