//! F04 in-memory recovery for one trusted Drive root. The host supplies
//! monotonic milliseconds, rechecks live access, and journals each transition
//! before acting. Only use definitive rejections for writes known not to have
//! committed. A failed or incomplete read can never establish absence.
#![forbid(unsafe_code)]

use crate::sync_fault_diagnosis::RootBinding;
use setjoin_contracts::ids::{Digest, NodeId, OperationId, VersionId};

/// One bounded journal window, including its confirmed entries.
pub const MAX_OPERATIONS: usize = 256;
const MAX_ATTEMPTS: u8 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeError {
    WrongScope,
    InvalidOperation,
    DuplicateOperation,
    Full,
    ClockRollback,
    Overflow,
    StaleAttempt,
    InvalidTransition,
    NotDue,
    EvidenceMismatch,
    RescanRequired,
    InvalidCursor,
    StaleRescan,
}

/// The operation ID is the stable idempotency key. The digest covers the
/// intended mutation (including its kind). The base is a separate precondition.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Write {
    pub root: RootBinding,
    pub node: NodeId,
    pub id: OperationId,
    pub payload: Digest,
    pub base: Option<VersionId>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    pub write: Write,
    /// Lifetime sequence, including attempts before explicit recovery.
    pub sequence: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pending {
    AwaitingReply,
    LostReceipt,
    Timeout,
    /// Includes ambiguous 5xx, unknown outcomes and 2xx without a receipt.
    Unconfirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Block {
    StorageFull,
    AttemptsExhausted { retry_at_ms: u64 },
    Fatal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Synced,
    PendingVerification(Pending),
    /// Remember whether access failed during a lookup or the original write.
    AuthRequired {
        verification: Option<Pending>,
    },
    Retryable {
        retry_at_ms: u64,
    },
    Conflict,
    Blocked(Block),
}

/// Normalized transport result for exactly one attempt. Offline means the
/// request never left the device. Supply Retry-After as a checked duration.
#[derive(Clone, Copy)]
pub enum Outcome {
    Committed(Attempt),
    LostReceipt,
    Timeout,
    Unconfirmed,
    Offline,
    Throttled { retry_after_ms: u64 },
    AuthRequired,
    Conflict,
    StorageFull,
    Fatal,
}

/// Bind both positive and negative evidence to the independently observed
/// write and the sequence captured at lookup. Only an authoritative lookup
/// after the attempt has settled can establish absence. An inaccessible
/// object or a missing page is Unknown.
#[derive(Clone, Copy)]
pub enum Readback {
    Present(Attempt),
    Absent(Attempt),
    AuthRequired,
    Unknown,
}

#[derive(Clone, Copy)]
pub enum Recovery {
    AccessRestored,
    ConflictResolved(VersionId),
    SpaceFreed,
    RenewBudget,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub attempt: Attempt,
    pub status: Status,
    attempts: u8,
}

impl Entry {
    fn verify(&self, observed: Attempt) -> Result<(), ResumeError> {
        if observed != self.attempt {
            return Err(ResumeError::EvidenceMismatch);
        }
        Ok(())
    }

    fn retry(&self, now_ms: u64, retry_after_ms: u64) -> Result<Status, ResumeError> {
        let shift = self
            .attempts
            .checked_sub(1)
            .ok_or(ResumeError::InvalidTransition)?;
        let delay = 1_000_u64
            .checked_shl(u32::from(shift))
            .ok_or(ResumeError::Overflow)?;
        let retry_at_ms = now_ms
            .checked_add(delay.max(retry_after_ms))
            .ok_or(ResumeError::Overflow)?;
        Ok(if self.attempts >= MAX_ATTEMPTS {
            Status::Blocked(Block::AttemptsExhausted { retry_at_ms })
        } else {
            Status::Retryable { retry_at_ms }
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rescan {
    pub root: RootBinding,
    pub generation: u64,
}

pub struct ResumeQueue {
    root: RootBinding,
    entries: Vec<Entry>,
    clock_ms: u64,
    change_seq: Option<i64>,
    generation: u64,
}

impl ResumeQueue {
    pub fn new(root: RootBinding, change_seq: i64) -> Result<Self, ResumeError> {
        if root.tenant_id <= 0 || root.domain_id <= 0 || root.device_id == 0 || root.root_id == 0 {
            return Err(ResumeError::WrongScope);
        }
        if change_seq < 0 {
            return Err(ResumeError::InvalidCursor);
        }
        Ok(Self {
            root,
            entries: Vec::new(),
            clock_ms: 0,
            change_seq: Some(change_seq),
            generation: 0,
        })
    }

    fn check_root(&self, root: RootBinding) -> Result<(), ResumeError> {
        if self.root != root {
            return Err(ResumeError::WrongScope);
        }
        Ok(())
    }

    /// Returns the initial handle. Starting a dispatch consumes its sequence.
    pub fn enqueue(&mut self, write: Write) -> Result<Attempt, ResumeError> {
        self.check_root(write.root)?;
        if write.id.0 == [0; 16] || write.payload.0 == [0; 32] {
            return Err(ResumeError::InvalidOperation);
        }
        if self.entries.len() >= MAX_OPERATIONS {
            return Err(ResumeError::Full);
        }
        if self.entries.iter().any(|e| e.attempt.write.id == write.id) {
            return Err(ResumeError::DuplicateOperation);
        }
        let attempt = Attempt { write, sequence: 0 };
        self.entries.push(Entry {
            attempt,
            status: Status::Retryable {
                retry_at_ms: self.clock_ms,
            },
            attempts: 0,
        });
        Ok(attempt)
    }

    /// Journal order is stable across partial confirmations and rescans.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn resume_entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|e| e.status != Status::Synced)
    }

    fn current(&mut self, attempt: Attempt, now_ms: u64) -> Result<&mut Entry, ResumeError> {
        self.check_root(attempt.write.root)?;
        if now_ms < self.clock_ms {
            return Err(ResumeError::ClockRollback);
        }
        self.entries
            .iter_mut()
            .find(|e| e.attempt == attempt)
            .ok_or(ResumeError::StaleAttempt)
    }

    /// Persist the returned attempt before sending. If interrupted while
    /// awaiting a reply, record LostReceipt on resume before reconciling.
    pub fn begin(&mut self, handle: Attempt, now_ms: u64) -> Result<Attempt, ResumeError> {
        if self.change_seq.is_none() {
            return Err(ResumeError::RescanRequired);
        }
        let entry = self.current(handle, now_ms)?;
        let Status::Retryable { retry_at_ms } = entry.status else {
            return Err(ResumeError::InvalidTransition);
        };
        if now_ms < retry_at_ms {
            return Err(ResumeError::NotDue);
        }
        let sequence = handle
            .sequence
            .checked_add(1)
            .ok_or(ResumeError::Overflow)?;
        entry.attempts = entry.attempts.checked_add(1).ok_or(ResumeError::Overflow)?;
        entry.attempt.sequence = sequence;
        entry.status = Status::PendingVerification(Pending::AwaitingReply);
        let attempt = entry.attempt;
        self.clock_ms = now_ms;
        Ok(attempt)
    }

    pub fn record(
        &mut self,
        attempt: Attempt,
        outcome: Outcome,
        now_ms: u64,
    ) -> Result<Status, ResumeError> {
        let entry = self.current(attempt, now_ms)?;
        if entry.status != Status::PendingVerification(Pending::AwaitingReply) {
            return Err(ResumeError::InvalidTransition);
        }
        let status = match outcome {
            Outcome::Committed(receipt) => {
                entry.verify(receipt)?;
                Status::Synced
            }
            Outcome::LostReceipt => Status::PendingVerification(Pending::LostReceipt),
            Outcome::Timeout => Status::PendingVerification(Pending::Timeout),
            Outcome::Unconfirmed => Status::PendingVerification(Pending::Unconfirmed),
            Outcome::Offline => entry.retry(now_ms, 0)?,
            Outcome::Throttled { retry_after_ms } => entry.retry(now_ms, retry_after_ms)?,
            Outcome::AuthRequired => Status::AuthRequired { verification: None },
            Outcome::Conflict => Status::Conflict,
            Outcome::StorageFull => Status::Blocked(Block::StorageFull),
            Outcome::Fatal => Status::Blocked(Block::Fatal),
        };
        entry.status = status;
        self.clock_ms = now_ms;
        Ok(status)
    }

    pub fn reconcile(
        &mut self,
        attempt: Attempt,
        readback: Readback,
        now_ms: u64,
    ) -> Result<Status, ResumeError> {
        let entry = self.current(attempt, now_ms)?;
        let Status::PendingVerification(reason) = entry.status else {
            return Err(ResumeError::InvalidTransition);
        };
        if reason == Pending::AwaitingReply {
            return Err(ResumeError::InvalidTransition);
        }
        let status = match readback {
            Readback::Present(observed) => {
                entry.verify(observed)?;
                Status::Synced
            }
            Readback::Absent(lookup) => {
                entry.verify(lookup)?;
                entry.retry(now_ms, 0)?
            }
            Readback::AuthRequired => Status::AuthRequired {
                verification: Some(reason),
            },
            Readback::Unknown => entry.status,
        };
        entry.status = status;
        self.clock_ms = now_ms;
        Ok(status)
    }

    /// Explicit host-confirmed recovery. Never reset the lifetime sequence
    /// or shorten a server throttle when renewing the automatic retry budget.
    pub fn recover(
        &mut self,
        attempt: Attempt,
        recovery: Recovery,
        now_ms: u64,
    ) -> Result<Attempt, ResumeError> {
        let entry = self.current(attempt, now_ms)?;
        let retry_at_ms = match (entry.status, recovery) {
            (
                Status::AuthRequired {
                    verification: Some(reason),
                },
                Recovery::AccessRestored,
            ) => {
                // Restoring access to a lookup grants no new write attempts.
                entry.status = Status::PendingVerification(reason);
                self.clock_ms = now_ms;
                return Ok(attempt);
            }
            (Status::AuthRequired { verification: None }, Recovery::AccessRestored)
            | (Status::Blocked(Block::StorageFull), Recovery::SpaceFreed) => now_ms,
            (Status::Blocked(Block::AttemptsExhausted { retry_at_ms }), Recovery::RenewBudget) => {
                retry_at_ms.max(now_ms)
            }
            (Status::Conflict, Recovery::ConflictResolved(base))
                if Some(base) != attempt.write.base =>
            {
                entry.attempt.write.base = Some(base);
                now_ms
            }
            _ => return Err(ResumeError::InvalidTransition),
        };
        entry.attempts = 0;
        entry.status = Status::Retryable { retry_at_ms };
        let handle = entry.attempt;
        self.clock_ms = now_ms;
        Ok(handle)
    }

    pub fn change_seq(&self) -> Option<i64> {
        self.change_seq
    }

    /// Invalid or expired change cursor. Repeated invalidations supersede
    /// earlier scans without altering any receipt or pending operation.
    pub fn invalidate(&mut self, root: RootBinding) -> Result<Rescan, ResumeError> {
        self.check_root(root)?;
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(ResumeError::Overflow)?;
        self.change_seq = None;
        Ok(Rescan {
            root,
            generation: self.generation,
        })
    }

    pub fn pending_rescan(&self) -> Option<Rescan> {
        self.change_seq.is_none().then_some(Rescan {
            root: self.root,
            generation: self.generation,
        })
    }

    /// Supply the consistent anchor only after applying the entire rescan.
    pub fn complete_rescan(&mut self, scan: Rescan, change_seq: i64) -> Result<(), ResumeError> {
        self.check_root(scan.root)?;
        if self.pending_rescan() != Some(scan) {
            return Err(ResumeError::StaleRescan);
        }
        if change_seq < 0 {
            return Err(ResumeError::InvalidCursor);
        }
        self.change_seq = Some(change_seq);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{ActorId, SpaceId};
    use ResumeError::*;
    use Status::*;

    fn root() -> RootBinding {
        RootBinding {
            tenant_id: 1,
            domain_id: 2,
            owner: ActorId::new(3).unwrap(),
            space: SpaceId::new(4).unwrap(),
            device_id: 5,
            root_id: 6,
        }
    }

    fn write(id: u16) -> Write {
        Write {
            root: root(),
            node: NodeId::new(i64::from(id)).unwrap(),
            id: OperationId(u128::from(id).to_be_bytes()),
            payload: Digest([9; 32]),
            base: Some(VersionId::new(7).unwrap()),
        }
    }

    fn queue() -> ResumeQueue {
        ResumeQueue::new(root(), 42).unwrap()
    }

    fn start(queue: &mut ResumeQueue, id: u16) -> Attempt {
        let handle = queue.enqueue(write(id)).unwrap();
        queue.begin(handle, 0).unwrap()
    }

    #[test]
    fn only_the_confirmed_item_leaves_the_resume_list() {
        let mut q = queue();
        let a = start(&mut q, 1);
        let b = start(&mut q, 2);
        let c = start(&mut q, 3);
        let d = start(&mut q, 4);
        let e = start(&mut q, 5);
        assert_eq!(q.record(b, Outcome::Committed(b), 1), Ok(Synced));
        assert_eq!(
            q.record(a, Outcome::AuthRequired, 2),
            Ok(AuthRequired { verification: None })
        );
        assert_eq!(q.record(c, Outcome::Conflict, 3), Ok(Conflict));
        assert_eq!(
            q.record(d, Outcome::StorageFull, 4),
            Ok(Blocked(Block::StorageFull))
        );
        assert_eq!(q.record(e, Outcome::Fatal, 5), Ok(Blocked(Block::Fatal)));
        assert!(q
            .resume_entries()
            .map(|entry| entry.attempt)
            .eq([a, c, d, e]));
        assert_eq!(q.entries().len(), 5);
        assert_eq!(q.change_seq(), Some(42));
        for attempt in [a, b, c, d, e] {
            assert!(matches!(q.begin(attempt, 6), Err(InvalidTransition)));
            assert_eq!(
                q.record(attempt, Outcome::Committed(attempt), 6),
                Err(InvalidTransition)
            );
        }
        assert!(matches!(
            q.recover(e, Recovery::RenewBudget, 6),
            Err(InvalidTransition)
        ));
        assert!(matches!(
            q.recover(a, Recovery::SpaceFreed, 6),
            Err(InvalidTransition)
        ));
        let same = VersionId::new(7).unwrap();
        assert!(matches!(
            q.recover(c, Recovery::ConflictResolved(same), 6),
            Err(InvalidTransition)
        ));
        let newer = VersionId::new(8).unwrap();
        let resolved = q.recover(c, Recovery::ConflictResolved(newer), 6).unwrap();
        assert_eq!(resolved.write.base, Some(newer));
        assert!(matches!(q.begin(c, 6), Err(StaleAttempt)));
        let authorized = q.recover(a, Recovery::AccessRestored, 6).unwrap();
        let freed = q.recover(d, Recovery::SpaceFreed, 6).unwrap();
        for handle in [authorized, resolved, freed] {
            let retry = q.begin(handle, 7).unwrap();
            assert_eq!(retry.sequence, 2);
            assert_eq!(retry.write.id, handle.write.id);
        }
        assert_eq!(q.resume_entries().count(), 4);
    }

    #[test]
    fn lost_reply_cannot_be_replayed_or_promoted_by_a_late_outcome() {
        for (outcome, reason) in [
            (Outcome::LostReceipt, Pending::LostReceipt),
            (Outcome::Timeout, Pending::Timeout),
            (Outcome::Unconfirmed, Pending::Unconfirmed),
        ] {
            let mut q = queue();
            let a = start(&mut q, 1);
            assert!(matches!(q.begin(a, 0), Err(InvalidTransition)));
            assert_eq!(
                q.reconcile(a, Readback::Absent(a), 0),
                Err(InvalidTransition)
            );
            assert_eq!(q.record(a, outcome, 1), Ok(PendingVerification(reason)));
            assert_eq!(
                q.record(a, Outcome::Committed(a), 2),
                Err(InvalidTransition)
            );
            assert_eq!(
                q.reconcile(a, Readback::Unknown, 2),
                Ok(PendingVerification(reason))
            );
            assert!(matches!(q.begin(a, 3), Err(InvalidTransition)));
            assert!(matches!(
                q.recover(a, Recovery::RenewBudget, 3),
                Err(InvalidTransition)
            ));
            assert_eq!(q.reconcile(a, Readback::Present(a), 4), Ok(Synced));
            assert_eq!(
                q.reconcile(a, Readback::Absent(a), 5),
                Err(InvalidTransition)
            );
            assert_eq!(q.resume_entries().count(), 0);
        }
    }

    #[test]
    fn reauthorization_during_lookup_only_resumes_verification() {
        let mut q = queue();
        let a = start(&mut q, 1);
        q.record(a, Outcome::LostReceipt, 1).unwrap();
        assert_eq!(
            q.reconcile(a, Readback::AuthRequired, 2),
            Ok(AuthRequired {
                verification: Some(Pending::LostReceipt)
            })
        );
        assert!(matches!(q.begin(a, 3), Err(InvalidTransition)));
        let restored = q.recover(a, Recovery::AccessRestored, 4).unwrap();
        assert!(restored == a);
        assert!(matches!(q.begin(restored, 5), Err(InvalidTransition)));
        assert_eq!(
            q.reconcile(restored, Readback::Unknown, 6),
            Ok(PendingVerification(Pending::LostReceipt))
        );
        assert_eq!(
            q.reconcile(restored, Readback::Absent(a), 7),
            Ok(Retryable { retry_at_ms: 1007 })
        );
    }

    #[test]
    fn absence_unlocks_only_the_matching_attempt_and_preserves_the_key() {
        let mut q = queue();
        let first = start(&mut q, 1);
        q.record(first, Outcome::Timeout, 0).unwrap();
        assert_eq!(
            q.reconcile(first, Readback::Absent(first), 1),
            Ok(Retryable { retry_at_ms: 1001 })
        );
        assert!(matches!(q.begin(first, 1000), Err(NotDue)));
        let second = q.begin(first, 1001).unwrap();
        assert!(first.write == second.write);
        assert_eq!(second.sequence, 2);
        assert_eq!(
            q.record(first, Outcome::Committed(first), 1002),
            Err(StaleAttempt)
        );
        q.record(second, Outcome::LostReceipt, 1002).unwrap();
        for stale in [Readback::Absent(first), Readback::Present(first)] {
            assert_eq!(q.reconcile(second, stale, 1003), Err(EvidenceMismatch));
        }
        assert_eq!(
            q.reconcile(second, Readback::Present(second), 1004),
            Ok(Synced)
        );
    }

    #[test]
    fn offline_backoff_and_server_throttle_survive_budget_renewal() {
        let mut q = queue();
        let mut handle = q.enqueue(write(1)).unwrap();
        let mut now = 0;
        for due in [1_000, 3_000, 7_000, 15_000] {
            handle = q.begin(handle, now).unwrap();
            assert_eq!(
                q.record(handle, Outcome::Offline, now),
                Ok(Retryable { retry_at_ms: due })
            );
            now = due;
        }
        let last = q.begin(handle, now).unwrap();
        let throttled = Outcome::Throttled {
            retry_after_ms: 90_000,
        };
        assert_eq!(
            q.record(last, throttled, now),
            Ok(Blocked(Block::AttemptsExhausted {
                retry_at_ms: 105_000
            }))
        );
        assert!(matches!(q.begin(last, 105_000), Err(InvalidTransition)));
        let renewed = q.recover(last, Recovery::RenewBudget, now).unwrap();
        assert!(matches!(q.begin(renewed, 104_999), Err(NotDue)));
        let retry = q.begin(renewed, 105_000).unwrap();
        assert_eq!(retry.sequence, 6);
        assert!(retry.write == last.write);
        let short = Outcome::Throttled { retry_after_ms: 10 };
        assert_eq!(
            q.record(retry, short, 105_000),
            Ok(Retryable {
                retry_at_ms: 106_000
            })
        );
    }

    #[test]
    fn rescan_is_root_bound_and_preserves_every_resume_handle() {
        let mut q = queue();
        let lost = start(&mut q, 1);
        let delayed = start(&mut q, 2);
        let waiting = q.enqueue(write(3)).unwrap();
        q.record(lost, Outcome::LostReceipt, 0).unwrap();
        let before = q.entries().to_vec();
        let other = RootBinding {
            root_id: 77,
            ..root()
        };
        assert!(matches!(q.invalidate(other), Err(WrongScope)));
        assert_eq!(q.change_seq(), Some(42));
        let stale = q.invalidate(root()).unwrap();
        let scan = q.invalidate(root()).unwrap();
        assert!(q.entries() == before);
        assert!(q.pending_rescan() == Some(scan));
        assert!(matches!(q.begin(waiting, 1), Err(RescanRequired)));
        assert_eq!(q.complete_rescan(stale, 44), Err(StaleRescan));
        assert_eq!(
            q.complete_rescan(
                Rescan {
                    root: other,
                    ..scan
                },
                44
            ),
            Err(WrongScope)
        );
        assert_eq!(q.complete_rescan(scan, -1), Err(InvalidCursor));
        assert_eq!(
            q.record(delayed, Outcome::Committed(delayed), 2),
            Ok(Synced)
        );
        assert_eq!(q.change_seq(), None);
        assert!(q.pending_rescan() == Some(scan));
        q.complete_rescan(scan, 45).unwrap();
        assert_eq!(q.complete_rescan(scan, 46), Err(StaleRescan));
        assert_eq!(q.change_seq(), Some(45));
        assert!(q
            .resume_entries()
            .map(|entry| entry.attempt)
            .eq([lost, waiting]));
        assert!(matches!(q.begin(lost, 3), Err(InvalidTransition)));
        assert!(q.begin(waiting, 3).is_ok());
    }

    #[test]
    fn receipts_and_lookup_evidence_must_match_the_full_write() {
        let mut q = queue();
        let a = start(&mut q, 1);
        let original = a.write;
        let other = write(2);
        let mut mismatches = vec![
            Write {
                id: other.id,
                ..original
            },
            Write {
                node: other.node,
                ..original
            },
            Write {
                base: None,
                ..original
            },
            Write {
                payload: Digest([8; 32]),
                ..original
            },
        ];
        for foreign in [
            RootBinding {
                tenant_id: 11,
                ..root()
            },
            RootBinding {
                domain_id: 12,
                ..root()
            },
            RootBinding {
                owner: ActorId::new(13).unwrap(),
                ..root()
            },
            RootBinding {
                space: SpaceId::new(14).unwrap(),
                ..root()
            },
            RootBinding {
                device_id: 15,
                ..root()
            },
            RootBinding {
                root_id: 16,
                ..root()
            },
        ] {
            let write = Write {
                root: foreign,
                ..original
            };
            assert!(matches!(q.enqueue(write), Err(WrongScope)));
            mismatches.push(write);
        }
        for &write in &mismatches {
            let receipt = Attempt { write, ..a };
            assert_eq!(
                q.record(a, Outcome::Committed(receipt), 0),
                Err(EvidenceMismatch)
            );
        }
        q.record(a, Outcome::LostReceipt, 1).unwrap();
        for write in mismatches {
            let evidence = Attempt { write, ..a };
            for read in [Readback::Present(evidence), Readback::Absent(evidence)] {
                assert_eq!(q.reconcile(a, read, 2), Err(EvidenceMismatch));
            }
        }
        assert_eq!(q.resume_entries().count(), 1);
        assert!(matches!(q.begin(a, 3), Err(InvalidTransition)));
    }

    #[test]
    fn invalid_inputs_and_limits_do_not_advance_the_queue() {
        let invalid = RootBinding {
            tenant_id: 0,
            ..root()
        };
        assert!(matches!(ResumeQueue::new(invalid, 0), Err(WrongScope)));
        assert!(matches!(ResumeQueue::new(root(), -1), Err(InvalidCursor)));
        let mut q = queue();
        let nil = Write {
            id: OperationId([0; 16]),
            ..write(1)
        };
        let empty = Write {
            payload: Digest([0; 32]),
            ..write(1)
        };
        for invalid in [nil, empty] {
            assert!(matches!(q.enqueue(invalid), Err(InvalidOperation)));
        }
        let handle = q.enqueue(write(1)).unwrap();
        assert!(matches!(q.enqueue(write(1)), Err(DuplicateOperation)));
        let a = q.begin(handle, 10).unwrap();
        assert_eq!(q.record(a, Outcome::Committed(a), 9), Err(ClockRollback));
        let overflow = Outcome::Throttled {
            retry_after_ms: u64::MAX,
        };
        assert_eq!(q.record(a, overflow, 10), Err(Overflow));
        assert_eq!(
            q.entries().first().unwrap().status,
            PendingVerification(Pending::AwaitingReply)
        );
        for id in 2..=u16::try_from(MAX_OPERATIONS).unwrap() {
            q.enqueue(write(id)).unwrap();
        }
        assert!(matches!(q.enqueue(write(u16::MAX)), Err(Full)));
        assert_eq!(q.resume_entries().count(), MAX_OPERATIONS);
    }
}
