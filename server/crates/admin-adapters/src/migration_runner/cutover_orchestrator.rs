//! In-memory Exchange SE CU1 cutover for one batch. Keep batch IDs unique
//! within the caller's wave. The caller owns durable receipts, authorization,
//! preflight evidence, write fences and all Exchange and DNS operations.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    PreFlight,
    InitialSync,
    IncrementalDelta,
    Freeze,
    FinalSync,
    Cutover,
    Completed,
    Rollback,
}

impl Phase {
    fn successor(self) -> Option<Self> {
        match self {
            Self::PreFlight => Some(Self::InitialSync),
            Self::InitialSync => Some(Self::IncrementalDelta),
            Self::IncrementalDelta => Some(Self::Freeze),
            Self::Freeze => Some(Self::FinalSync),
            Self::FinalSync => Some(Self::Cutover),
            Self::Cutover => Some(Self::Completed),
            Self::Completed | Self::Rollback => None,
        }
    }
}

/// Identifies the work being reported. Attempts start at one in each phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct StepKey {
    pub batch_id: u64,
    pub phase: Phase,
    pub attempt: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CutoverError {
    WrongBatch,
    StaleStep,
    InvalidTransition,
    ReceiptConflict,
    OverrideRequired,
    InvalidOverride,
    CounterOverflow,
}

/// Proof scoped to a single attempt. Receipts never retain the raw token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RollbackOverride(StepKey);

impl RollbackOverride {
    /// The trusted caller verifies the token against the wave and exact step.
    pub fn verify(
        key: StepKey,
        token: &str,
        verify: impl FnOnce(StepKey, &str) -> bool,
    ) -> Result<Self, CutoverError> {
        if token.trim().is_empty() || !verify(key, token) {
            return Err(CutoverError::InvalidOverride);
        }
        Ok(Self(key))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Report success and enter the immediate successor.
    AdvanceTo(Phase),
    /// Record a failed attempt and stay in the same phase.
    Retry,
    Rollback(Option<RollbackOverride>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StepReceipt {
    pub key: StepKey,
    pub step: Step,
    pub resulting_phase: Phase,
    pub sequence: u64,
    pub mx_flip_confirmed: bool,
}

pub struct CutoverOrchestrator {
    current: StepKey,
    sequence: u64,
    mx_flip_confirmed: bool,
    receipts: BTreeMap<StepKey, StepReceipt>,
}

impl CutoverOrchestrator {
    pub fn new(batch_id: u64) -> Self {
        Self {
            current: StepKey {
                batch_id,
                phase: Phase::PreFlight,
                attempt: 1,
            },
            sequence: 0,
            mx_flip_confirmed: false,
            receipts: BTreeMap::new(),
        }
    }

    /// Terminal phases admit only replays of previously recorded work.
    pub fn current(&self) -> StepKey {
        self.current
    }

    pub fn receipt(&self, key: StepKey) -> Option<StepReceipt> {
        self.receipts.get(&key).copied()
    }

    /// The irreversible DNS change applies to the whole batch across retries.
    pub fn confirm_mx_flip(&mut self, batch_id: u64) -> Result<(), CutoverError> {
        if batch_id != self.current.batch_id {
            return Err(CutoverError::WrongBatch);
        }
        if self.current.phase != Phase::Cutover {
            return Err(CutoverError::InvalidTransition);
        }
        self.mx_flip_confirmed = true;
        Ok(())
    }

    pub fn mx_flip_confirmed(&self) -> bool {
        self.mx_flip_confirmed
    }

    /// Return the original receipt on replay, even after later attempts.
    /// Rejected reports leave the key available for a corrected report.
    pub fn apply(&mut self, key: StepKey, step: Step) -> Result<StepReceipt, CutoverError> {
        if key.batch_id != self.current.batch_id {
            return Err(CutoverError::WrongBatch);
        }
        if let Some(receipt) = self.receipt(key) {
            return if receipt.step == step {
                Ok(receipt)
            } else {
                Err(CutoverError::ReceiptConflict)
            };
        }
        if key != self.current {
            return Err(CutoverError::StaleStep);
        }
        let successor = key
            .phase
            .successor()
            .ok_or(CutoverError::InvalidTransition)?;
        let (phase, attempt) = match step {
            Step::AdvanceTo(target) if target == successor => (target, 1),
            Step::AdvanceTo(_) => return Err(CutoverError::InvalidTransition),
            Step::Retry => (
                key.phase,
                key.attempt
                    .checked_add(1)
                    .ok_or(CutoverError::CounterOverflow)?,
            ),
            Step::Rollback(token) => {
                if token.is_some_and(|proof| proof.0 != key) {
                    return Err(CutoverError::InvalidOverride);
                }
                if self.mx_flip_confirmed && token.is_none() {
                    return Err(CutoverError::OverrideRequired);
                }
                (Phase::Rollback, 1)
            }
        };
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or(CutoverError::CounterOverflow)?;
        let receipt = StepReceipt {
            key,
            step,
            resulting_phase: phase,
            sequence,
            mx_flip_confirmed: self.mx_flip_confirmed,
        };
        self.receipts.insert(key, receipt);
        self.current = StepKey {
            phase,
            attempt,
            ..key
        };
        self.sequence = sequence;
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use CutoverError::*;
    use Phase::*;
    use Step::{AdvanceTo, Retry};

    const PATH: [Phase; 7] = [
        PreFlight,
        InitialSync,
        IncrementalDelta,
        Freeze,
        FinalSync,
        Cutover,
        Completed,
    ];

    fn at_cutover() -> CutoverOrchestrator {
        let mut batch = CutoverOrchestrator::new(42);
        for phase in [InitialSync, IncrementalDelta, Freeze, FinalSync, Cutover] {
            batch.apply(batch.current(), AdvanceTo(phase)).unwrap();
        }
        batch
    }

    fn assert_terminal(batch: &mut CutoverOrchestrator) {
        let key = batch.current();
        for step in [AdvanceTo(Completed), Retry, Step::Rollback(None)] {
            assert_eq!(batch.apply(key, step), Err(InvalidTransition));
        }
        assert_eq!(batch.current(), key);
        assert_eq!(batch.receipt(key), None);
    }

    #[test]
    fn only_the_next_phase_is_reachable_by_advancing() {
        let mut batch = CutoverOrchestrator::new(42);
        for (from, to) in PATH.into_iter().zip(PATH.into_iter().skip(1)) {
            let key = batch.current();
            assert_eq!((key.phase, key.attempt), (from, 1));
            for target in PATH.into_iter().chain([Rollback]).filter(|p| *p != to) {
                assert_eq!(batch.apply(key, AdvanceTo(target)), Err(InvalidTransition));
            }
            assert_eq!(batch.current(), key);
            assert_eq!(batch.receipt(key), None);
            let receipt = batch.apply(key, AdvanceTo(to)).unwrap();
            assert_eq!(receipt.resulting_phase, to);
            assert_eq!(batch.receipt(key), Some(receipt));
            assert_eq!(batch.apply(key, AdvanceTo(to)), Ok(receipt));
        }
        assert_eq!(batch.current().phase, Completed);
        assert_eq!(batch.sequence, 6);
        assert_terminal(&mut batch);
    }

    #[test]
    fn stale_or_conflicting_reports_cannot_consume_an_attempt() {
        let mut batch = CutoverOrchestrator::new(42);
        let key = batch.current();
        let foreign = StepKey {
            batch_id: 43,
            ..key
        };
        assert_eq!(batch.apply(foreign, Retry), Err(WrongBatch));
        for attempt in [0, 2, u32::MAX] {
            assert_eq!(
                batch.apply(StepKey { attempt, ..key }, Retry),
                Err(StaleStep)
            );
        }
        let skipped = StepKey {
            phase: Cutover,
            ..key
        };
        assert_eq!(batch.apply(skipped, AdvanceTo(Completed)), Err(StaleStep));
        let first = batch.apply(key, Retry).unwrap();
        assert_eq!(first.sequence, 1);
        let second = batch.current();
        assert_eq!(second, StepKey { attempt: 2, ..key });
        assert_eq!(
            batch.apply(key, AdvanceTo(InitialSync)),
            Err(ReceiptConflict)
        );
        let success = batch.apply(second, AdvanceTo(InitialSync)).unwrap();
        assert_eq!(success.sequence, 2);
        assert_eq!(batch.apply(key, Retry), Ok(first));
        assert_eq!(batch.current().phase, InitialSync);
        assert_eq!(batch.current().attempt, 1);
        assert_eq!(batch.receipt(foreign), None);
        assert_eq!(batch.receipts.len(), 2);
    }

    #[test]
    fn rollback_before_confirmation_ends_the_batch() {
        let mut batch = CutoverOrchestrator::new(42);
        assert_eq!(batch.confirm_mx_flip(42), Err(InvalidTransition));
        for mut run in [batch, at_cutover()] {
            assert_eq!(run.confirm_mx_flip(43), Err(WrongBatch));
            assert!(!run.mx_flip_confirmed());
            let key = run.current();
            let receipt = run.apply(key, Step::Rollback(None)).unwrap();
            assert_eq!(run.current().phase, Rollback);
            assert_eq!(run.apply(key, Step::Rollback(None)), Ok(receipt));
            assert_terminal(&mut run);
        }
    }

    #[test]
    fn confirmation_survives_retry_and_requires_an_override_for_the_exact_step() {
        let mut batch = at_cutover();
        let first = batch.current();
        let retry = batch.apply(first, Retry).unwrap();
        assert!(!retry.mx_flip_confirmed);
        batch.confirm_mx_flip(42).unwrap();
        batch.confirm_mx_flip(42).unwrap();
        assert_eq!(batch.apply(first, Retry), Ok(retry));
        let second = batch.current();
        assert_eq!(
            batch.apply(second, Step::Rollback(None)),
            Err(OverrideRequired)
        );
        let retried = batch.apply(second, Retry).unwrap();
        assert!(retried.mx_flip_confirmed);
        let key = batch.current();
        assert_eq!(
            batch.apply(key, Step::Rollback(None)),
            Err(OverrideRequired)
        );
        assert_eq!(
            batch.apply(key, AdvanceTo(Rollback)),
            Err(InvalidTransition)
        );
        assert_eq!(
            RollbackOverride::verify(key, " ", |_, _| true),
            Err(InvalidOverride)
        );
        assert_eq!(
            RollbackOverride::verify(key, "denied", |_, _| false),
            Err(InvalidOverride)
        );
        for wrong in [
            second,
            StepKey {
                batch_id: 43,
                ..key
            },
        ] {
            let proof = RollbackOverride::verify(wrong, "approved", |_, _| true).unwrap();
            assert_eq!(
                batch.apply(key, Step::Rollback(Some(proof))),
                Err(InvalidOverride)
            );
        }
        let proof = RollbackOverride::verify(key, "approved", |scope, token| {
            scope == key && token == "approved"
        })
        .unwrap();
        let step = Step::Rollback(Some(proof));
        let receipt = batch.apply(key, step).unwrap();
        assert!(receipt.mx_flip_confirmed);
        assert_eq!(receipt.sequence, 8);
        assert_eq!(batch.current().phase, Rollback);
        assert_eq!(batch.apply(key, step), Ok(receipt));
        assert_terminal(&mut batch);
    }

    #[test]
    fn overflow_is_atomic_and_preserves_replay() {
        let mut batch = CutoverOrchestrator::new(42);
        batch.current.attempt = u32::MAX;
        let key = batch.current();
        assert_eq!(batch.apply(key, Retry), Err(CounterOverflow));
        assert_eq!(batch.current(), key);
        assert_eq!(batch.receipt(key), None);
        assert_eq!(batch.sequence, 0);

        batch.sequence = u64::MAX - 1;
        let step = AdvanceTo(InitialSync);
        let receipt = batch.apply(key, step).unwrap();
        assert_eq!(receipt.sequence, u64::MAX);
        let current = batch.current();
        assert_eq!(batch.apply(current, Retry), Err(CounterOverflow));
        assert_eq!(batch.current(), current);
        assert_eq!(batch.receipt(current), None);
        assert_eq!(batch.apply(key, step), Ok(receipt));
        assert_eq!(batch.sequence, u64::MAX);
    }
}
