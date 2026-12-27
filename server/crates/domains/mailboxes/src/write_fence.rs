//! In-memory production-write gate for one Exchange migration run. The caller
//! supplies trusted checkpoint evidence, role assignments and time, and must
//! commit the accepted write, journal entry and head together. This module
//! neither persists writes nor executes inverses.

use ring::signature::{UnparsedPublicKey, ED25519};
use serde::Serialize;
use setjoin_contracts::ids::ActorId;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub type Sha256Digest = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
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

/// Resolve both owners and their Ed25519 keys independently of the receipt.
#[derive(Clone, Copy, Debug)]
pub struct Approver {
    pub actor: ActorId,
    pub public_key: [u8; 32],
}

#[derive(Clone, Copy, Debug)]
pub struct CutoverOwners {
    pub customer_acceptance: Approver,
    pub product_release: Approver,
}

impl CutoverCheckpoint {
    /// Both owners sign these exact 32 bytes, with identities in role order.
    pub fn signing_digest(&self, owners: &CutoverOwners) -> Result<Sha256Digest, FenceError> {
        let customer = owners.customer_acceptance;
        let release = owners.product_release;
        if customer.actor == release.actor || customer.public_key == release.public_key {
            return Err(FenceError::DuplicateApprover);
        }
        if self.run_id <= 0
            || self.authority_epoch == 0
            || self.evidence_sha256 == [0; 32]
            || self.cutover_at >= self.rollback_until
        {
            return Err(FenceError::InvalidCheckpoint);
        }
        digest(
            b"setjoin.exchange.cutover/v1\0",
            &(self, customer.actor.get(), release.actor.get()),
        )
    }
}

pub struct CutoverReceipt {
    pub customer_signature: [u8; 64],
    pub release_signature: [u8; 64],
}

impl CutoverReceipt {
    pub fn verify(
        &self,
        checkpoint: &CutoverCheckpoint,
        owners: &CutoverOwners,
    ) -> Result<Sha256Digest, FenceError> {
        let subject = checkpoint.signing_digest(owners)?;
        for (owner, signature) in [
            (owners.customer_acceptance, &self.customer_signature),
            (owners.product_release, &self.release_signature),
        ] {
            UnparsedPublicKey::new(&ED25519, owner.public_key)
                .verify(&subject, signature)
                .map_err(|_| FenceError::InvalidSignature)?;
        }
        Ok(subject)
    }
}

/// Content-addressed object images. The caller retains the referenced bytes
/// through the rollback window. Absence denotes a missing object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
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
        let sha256 = receipt.verify(&checkpoint, owners)?;
        if !(checkpoint.cutover_at..checkpoint.rollback_until).contains(&now) {
            return Err(FenceError::OutsideRollbackWindow);
        }
        let anchor = JournalHead {
            sequence: 0,
            sha256,
        };
        self.authority_epoch = checkpoint.authority_epoch;
        self.journal = Some(TargetWriteJournal {
            checkpoint,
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

    /// Supply the independently saved upper bound and a verified source
    /// reconciliation result. Never return a partial plan or restore authority.
    pub fn rollback_plan(
        &self,
        expected_head: JournalHead,
        now: u64,
        source_reconciled: bool,
        max_steps: usize,
    ) -> Result<Vec<InverseStep>, FenceError> {
        let journal = self
            .journal
            .as_ref()
            .ok_or(FenceError::SourceAuthoritative)?;
        if !journal.frozen {
            return Err(FenceError::NotFrozen);
        }
        let checkpoint = &journal.checkpoint;
        if !(checkpoint.cutover_at..checkpoint.rollback_until).contains(&now) {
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
        Ok(journal
            .records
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
                Approver {
                    actor: ActorId::new(id.into()).unwrap(),
                    public_key: key.public_key().as_ref().try_into().unwrap(),
                },
                key,
            )
        };
        let (customer_acceptance, customer) = owner(1);
        let (product_release, release) = owner(2);
        let owners = CutoverOwners {
            customer_acceptance,
            product_release,
        };
        let digest = checkpoint.signing_digest(&owners).unwrap();
        (
            owners,
            CutoverReceipt {
                customer_signature: customer.sign(&digest).as_ref().try_into().unwrap(),
                release_signature: release.sign(&digest).as_ref().try_into().unwrap(),
            },
        )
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

    #[test]
    fn invalid_evidence_and_empty_windows_are_rejected_before_signing() {
        let cp = checkpoint();
        let (owners, _) = sign(&cp);
        let mut invalid = cp.clone();
        invalid.evidence_sha256 = [0; 32];
        assert_eq!(invalid.signing_digest(&owners), Err(InvalidCheckpoint));
        for rollback_until in [99, 100] {
            let invalid = CutoverCheckpoint {
                rollback_until,
                ..cp.clone()
            };
            assert_eq!(invalid.signing_digest(&owners), Err(InvalidCheckpoint));
        }
    }

    #[test]
    fn distinct_people_and_distinct_trusted_keys_are_required() {
        let cp = checkpoint();
        let (owners, receipt) = sign(&cp);
        let mut same_actor = owners;
        same_actor.product_release.actor = owners.customer_acceptance.actor;
        assert_eq!(receipt.verify(&cp, &same_actor), Err(DuplicateApprover));
        let mut same_key = owners;
        same_key.product_release.public_key = owners.customer_acceptance.public_key;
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
        receipt.release_signature = receipt.customer_signature;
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
