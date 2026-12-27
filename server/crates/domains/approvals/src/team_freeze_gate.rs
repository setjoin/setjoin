//! In-memory gate for one team migration attempt. The caller owns one gate per
//! batch, supplies fresh authoritative bindings and verifies reviewer authority.
//! A retry needs a new epoch. This gate performs no persistence or migration.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::ActorId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: u64,
    pub batch_id: u64,
    pub manifest_sha256: [u8; 32],
    pub epoch: u64,
}

impl Binding {
    fn check(&self, observed: &Self) -> Result<(), GateError> {
        if self.tenant_id != observed.tenant_id || self.batch_id != observed.batch_id {
            return Err(GateError::WrongBatch);
        }
        if self.epoch != observed.epoch {
            return Err(GateError::EpochMismatch);
        }
        if self.manifest_sha256 != observed.manifest_sha256 {
            return Err(GateError::ManifestDrift);
        }
        Ok(())
    }
}

/// Keep the binding from the original decision, even when retrying a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Approval {
    pub approver: ActorId,
    pub binding: Binding,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchState {
    Preparing,
    Frozen,
    Reconciling,
    ApprovedCutover,
    Completed,
    RolledBack,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transition<'a> {
    Freeze,
    BeginReconciliation,
    /// Present exactly two independent decisions for the reconciled batch.
    ApproveCutover(&'a [Approval]),
    Complete,
    RollBack,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateError {
    InvalidBinding,
    WrongBatch,
    EpochMismatch,
    ManifestDrift,
    InvalidTransition,
    DualControlRequired,
    DualWriteBlocked,
}

pub struct TeamFreezeGate {
    binding: Binding,
    state: BatchState,
}

impl TeamFreezeGate {
    /// IDs and epochs are positive. The all-zero digest denotes missing evidence.
    pub fn new(binding: Binding) -> Result<Self, GateError> {
        if binding.tenant_id == 0
            || binding.batch_id == 0
            || binding.epoch == 0
            || binding.manifest_sha256 == [0; 32]
        {
            return Err(GateError::InvalidBinding);
        }
        Ok(Self {
            binding,
            state: BatchState::Preparing,
        })
    }

    pub fn state(&self) -> BatchState {
        self.state
    }

    /// Finish both writes synchronously inside the borrow so freeze cannot
    /// overlap an admitted write. Do not queue work for later execution.
    pub fn with_dual_write<T>(
        &self,
        current: &Binding,
        write: impl FnOnce() -> T,
    ) -> Result<T, GateError> {
        self.binding.check(current)?;
        if self.state != BatchState::Preparing {
            return Err(GateError::DualWriteBlocked);
        }
        Ok(write())
    }

    /// Validate the live batch and both decisions before changing any state.
    pub fn transition(
        &mut self,
        current: &Binding,
        transition: Transition<'_>,
    ) -> Result<(), GateError> {
        use BatchState::*;
        use Transition::*;

        self.binding.check(current)?;
        self.state = match (self.state, transition) {
            (Preparing, Freeze) => Frozen,
            (Frozen, BeginReconciliation) => Reconciling,
            (Reconciling, ApproveCutover(approvals)) => {
                let [first, second] = approvals else {
                    return Err(GateError::DualControlRequired);
                };
                self.binding.check(&first.binding)?;
                self.binding.check(&second.binding)?;
                if first.approver == second.approver {
                    return Err(GateError::DualControlRequired);
                }
                ApprovedCutover
            }
            (ApprovedCutover, Complete) => Completed,
            (ApprovedCutover, RollBack) => RolledBack,
            _ => return Err(GateError::InvalidTransition),
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{BatchState::*, GateError::*, Transition::*, *};

    const BATCH: Binding = Binding {
        tenant_id: 1,
        batch_id: 42,
        manifest_sha256: [7; 32],
        epoch: 3,
    };

    fn approvals() -> [Approval; 2] {
        [10, 20].map(|id| Approval {
            approver: ActorId::new(id).expect("positive reviewer ID"),
            binding: BATCH,
        })
    }

    fn reconciling() -> Result<TeamFreezeGate, GateError> {
        let mut gate = TeamFreezeGate::new(BATCH)?;
        gate.transition(&BATCH, Freeze)?;
        gate.transition(&BATCH, BeginReconciliation)?;
        Ok(gate)
    }

    #[test]
    fn rejects_missing_batch_identity_or_evidence() {
        for invalid in [
            Binding {
                tenant_id: 0,
                ..BATCH
            },
            Binding {
                batch_id: 0,
                ..BATCH
            },
            Binding { epoch: 0, ..BATCH },
            Binding {
                manifest_sha256: [0; 32],
                ..BATCH
            },
        ] {
            assert!(matches!(TeamFreezeGate::new(invalid), Err(InvalidBinding)));
        }
    }

    #[test]
    fn only_preparing_allows_dual_writes() -> Result<(), GateError> {
        let mut gate = TeamFreezeGate::new(BATCH)?;
        let mut writes = 0;
        gate.with_dual_write(&BATCH, || writes += 1)?;
        let pair = approvals();
        for step in [Freeze, BeginReconciliation, ApproveCutover(&pair), Complete] {
            gate.transition(&BATCH, step)?;
            assert_eq!(
                gate.with_dual_write(&BATCH, || writes += 1),
                Err(DualWriteBlocked)
            );
        }
        assert_eq!(writes, 1);
        assert_eq!(gate.state(), Completed);
        Ok(())
    }

    #[test]
    fn transition_matrix_includes_both_terminal_outcomes() -> Result<(), GateError> {
        let pair = approvals();
        let approve = ApproveCutover(&pair);
        for (finishes, terminal) in [
            ([Complete, RollBack], Completed),
            ([RollBack, Complete], RolledBack),
        ] {
            let mut gate = TeamFreezeGate::new(BATCH)?;
            let path: [(BatchState, &[Transition<'_>]); 5] = [
                (Preparing, &[Freeze]),
                (Frozen, &[BeginReconciliation]),
                (Reconciling, &[approve]),
                (ApprovedCutover, &finishes),
                (terminal, &[]),
            ];
            for (state, legal) in path {
                assert_eq!(gate.state(), state);
                for step in [Freeze, BeginReconciliation, approve, Complete, RollBack] {
                    if !legal.contains(&step) {
                        assert_eq!(gate.transition(&BATCH, step), Err(InvalidTransition));
                        assert_eq!(gate.state(), state);
                    }
                }
                if let Some(&step) = legal.first() {
                    gate.transition(&BATCH, step)?;
                }
            }
            assert_eq!(gate.with_dual_write(&BATCH, || ()), Err(DualWriteBlocked));
        }
        Ok(())
    }

    #[test]
    fn cutover_requires_two_distinct_reviewers_in_one_decision() -> Result<(), GateError> {
        let mut gate = reconciling()?;
        let pair = approvals();
        let duplicate = [pair[0]; 2];
        for votes in [&pair[..0], &pair[..1], &duplicate[..]] {
            assert_eq!(
                gate.transition(&BATCH, ApproveCutover(votes)),
                Err(DualControlRequired)
            );
            assert_eq!(gate.state(), Reconciling);
        }
        gate.transition(&BATCH, ApproveCutover(&pair))?;
        assert_eq!(gate.state(), ApprovedCutover);
        Ok(())
    }

    #[test]
    fn rejects_wrong_batch_stale_or_future_epoch_and_manifest_drift_on_either_vote(
    ) -> Result<(), GateError> {
        let mut gate = reconciling()?;
        for (binding, error) in [
            (
                Binding {
                    tenant_id: 2,
                    ..BATCH
                },
                WrongBatch,
            ),
            (
                Binding {
                    batch_id: 43,
                    ..BATCH
                },
                WrongBatch,
            ),
            (Binding { epoch: 2, ..BATCH }, EpochMismatch),
            (Binding { epoch: 4, ..BATCH }, EpochMismatch),
            (
                Binding {
                    manifest_sha256: [8; 32],
                    ..BATCH
                },
                ManifestDrift,
            ),
        ] {
            let [mut wrong, valid] = approvals();
            wrong.binding = binding;
            for pair in [[wrong, valid], [valid, wrong]] {
                assert_eq!(gate.transition(&BATCH, ApproveCutover(&pair)), Err(error));
                assert_eq!(gate.state(), Reconciling);
            }
        }
        Ok(())
    }

    #[test]
    fn live_drift_blocks_cutover_and_stale_rollback() -> Result<(), GateError> {
        let mut gate = reconciling()?;
        gate.transition(&BATCH, ApproveCutover(&approvals()))?;
        let changed = Binding {
            manifest_sha256: [9; 32],
            ..BATCH
        };
        let stale = Binding { epoch: 2, ..BATCH };
        assert_eq!(gate.transition(&changed, Complete), Err(ManifestDrift));
        assert_eq!(gate.transition(&stale, RollBack), Err(EpochMismatch));
        assert_eq!(gate.state(), ApprovedCutover);
        gate.transition(&BATCH, RollBack)?;
        assert_eq!(gate.state(), RolledBack);
        assert_eq!(gate.transition(&BATCH, Complete), Err(InvalidTransition));
        Ok(())
    }
}
