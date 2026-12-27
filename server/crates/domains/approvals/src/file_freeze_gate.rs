//! In-memory preflight for one file migration attempt (H08 Stage A).
//! Keep one gate under the batch lock. Supply the current server binding on
//! every call and use a fresh epoch for each new attempt. The caller owns
//! authentication, live authorization and atomic enforcement at the writer.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Digest, SpaceId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub space_id: SpaceId,
    pub batch_id: i64,
    pub manifest_sha256: Digest,
    pub epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Preparing,
    Frozen,
    Reconciling,
    ApprovedCutover,
    Completed,
    RolledBack,
}

/// A verified cutover vote carrying the binding the reviewer actually saw.
#[derive(Clone, Copy)]
pub struct Approval {
    pub binding: Binding,
    pub approver: ActorId,
}

#[derive(Clone, Copy)]
pub enum Action {
    Freeze,
    BeginReconciliation,
    /// Present both votes together against the reconciled manifest.
    ApproveCutover([Approval; 2]),
    Complete,
    RollBack,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    ScopeMismatch,
    EpochMismatch,
    ManifestDrift,
    WritesFrozen,
    InvalidTransition,
    SelfApproval,
    DuplicateApprover,
}

pub struct FileFreezeGate {
    binding: Binding,
    requester: ActorId,
    state: State,
}

impl FileFreezeGate {
    pub fn new(binding: Binding, requester: ActorId) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.batch_id <= 0
            || binding.epoch == 0
            || binding.manifest_sha256 == Digest([0; 32])
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            requester,
            state: State::Preparing,
        })
    }

    pub fn state(&self) -> State {
        self.state
    }

    fn check_binding(&self, live: &Binding) -> Result<(), Denial> {
        if live.tenant_id != self.binding.tenant_id
            || live.space_id != self.binding.space_id
            || live.batch_id != self.binding.batch_id
        {
            return Err(Denial::ScopeMismatch);
        }
        if live.epoch != self.binding.epoch {
            return Err(Denial::EpochMismatch);
        }
        if live.manifest_sha256 != self.binding.manifest_sha256 {
            return Err(Denial::ManifestDrift);
        }
        Ok(())
    }

    /// Ordinary writes stay fenced until the cutover outcome is final.
    pub fn check_write(&self, live: &Binding) -> Result<(), Denial> {
        self.check_binding(live)?;
        match self.state {
            State::Preparing | State::Completed | State::RolledBack => Ok(()),
            State::Frozen | State::Reconciling | State::ApprovedCutover => {
                Err(Denial::WritesFrozen)
            }
        }
    }

    /// A refusal leaves the state and the original binding intact.
    pub fn apply(&mut self, live: &Binding, action: Action) -> Result<State, Denial> {
        self.check_binding(live)?;
        self.state = match (self.state, action) {
            (State::Preparing, Action::Freeze) => State::Frozen,
            (State::Frozen, Action::BeginReconciliation) => State::Reconciling,
            (State::Reconciling, Action::ApproveCutover([first, second])) => {
                for vote in [first, second] {
                    self.check_binding(&vote.binding)?;
                    if vote.approver == self.requester {
                        return Err(Denial::SelfApproval);
                    }
                }
                if first.approver == second.approver {
                    return Err(Denial::DuplicateApprover);
                }
                State::ApprovedCutover
            }
            (State::ApprovedCutover, Action::Complete) => State::Completed,
            (State::ApprovedCutover, Action::RollBack) => State::RolledBack,
            _ => return Err(Denial::InvalidTransition),
        };
        Ok(self.state)
    }
}

#[cfg(test)]
mod tests {
    use super::Action::*;
    use super::State::*;
    use super::*;

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            space_id: SpaceId::new(8).unwrap(),
            batch_id: 9,
            manifest_sha256: Digest([10; 32]),
            epoch: 11,
        }
    }

    fn requester() -> ActorId {
        ActorId::new(1).unwrap()
    }

    fn votes() -> [Approval; 2] {
        [2, 3].map(|id| Approval {
            binding: binding(),
            approver: ActorId::new(id).unwrap(),
        })
    }

    fn mismatches() -> [(Binding, Denial); 6] {
        let b = binding();
        [
            (Binding { tenant_id: 8, ..b }, Denial::ScopeMismatch),
            (
                Binding {
                    space_id: SpaceId::new(9).unwrap(),
                    ..b
                },
                Denial::ScopeMismatch,
            ),
            (Binding { batch_id: 10, ..b }, Denial::ScopeMismatch),
            (Binding { epoch: 10, ..b }, Denial::EpochMismatch),
            (Binding { epoch: 12, ..b }, Denial::EpochMismatch),
            (
                Binding {
                    manifest_sha256: Digest([11; 32]),
                    ..b
                },
                Denial::ManifestDrift,
            ),
        ]
    }

    #[test]
    fn rejects_unset_or_invalid_binding() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { batch_id: -1, ..b },
            Binding { epoch: 0, ..b },
            Binding {
                manifest_sha256: Digest([0; 32]),
                ..b
            },
        ] {
            assert!(matches!(
                FileFreezeGate::new(invalid, requester()),
                Err(Denial::InvalidBinding)
            ));
        }
    }

    #[test]
    fn both_outcomes_release_writes_and_are_terminal() {
        let b = binding();
        for (finish, outcome) in [(Complete, Completed), (RollBack, RolledBack)] {
            let mut gate = FileFreezeGate::new(b, requester()).unwrap();
            assert_eq!(gate.state(), Preparing);
            assert_eq!(gate.check_write(&b), Ok(()));
            for (action, expected) in [
                (Freeze, Frozen),
                (BeginReconciliation, Reconciling),
                (ApproveCutover(votes()), ApprovedCutover),
                (finish, outcome),
            ] {
                let before = gate.state();
                for (other, reason) in mismatches() {
                    assert_eq!(gate.check_write(&other), Err(reason));
                    assert_eq!(gate.apply(&other, action), Err(reason));
                    assert_eq!(gate.state(), before);
                }
                assert_eq!(gate.apply(&b, action), Ok(expected));
                if expected != outcome {
                    assert_eq!(gate.check_write(&b), Err(Denial::WritesFrozen));
                }
            }
            assert_eq!(gate.check_write(&b), Ok(()));
            for action in [
                Freeze,
                BeginReconciliation,
                ApproveCutover(votes()),
                Complete,
                RollBack,
            ] {
                assert_eq!(gate.apply(&b, action), Err(Denial::InvalidTransition));
                assert_eq!(gate.state(), outcome);
            }
        }
    }

    #[test]
    fn no_skips_replays_or_early_rollback() {
        let b = binding();
        let mut gate = FileFreezeGate::new(b, requester()).unwrap();
        let approve = ApproveCutover(votes());
        for (next, forbidden) in [
            (Freeze, [BeginReconciliation, approve, Complete, RollBack]),
            (BeginReconciliation, [Freeze, approve, Complete, RollBack]),
            (approve, [Freeze, BeginReconciliation, Complete, RollBack]),
        ] {
            let before = gate.state();
            for action in forbidden {
                assert_eq!(gate.apply(&b, action), Err(Denial::InvalidTransition));
                assert_eq!(gate.state(), before);
            }
            gate.apply(&b, next).unwrap();
        }
        for action in [Freeze, BeginReconciliation, approve] {
            assert_eq!(gate.apply(&b, action), Err(Denial::InvalidTransition));
            assert_eq!(gate.state(), ApprovedCutover);
        }
    }

    #[test]
    fn both_votes_must_be_independent_and_bound_to_the_reconciled_batch() {
        let b = binding();
        let mut gate = FileFreezeGate::new(b, requester()).unwrap();
        gate.apply(&b, Freeze).unwrap();
        gate.apply(&b, BeginReconciliation).unwrap();
        let [first, second] = votes();
        let mut reject = |approvals, reason| {
            assert_eq!(gate.apply(&b, ApproveCutover(approvals)), Err(reason));
            assert_eq!(gate.state(), Reconciling);
            assert_eq!(gate.check_write(&b), Err(Denial::WritesFrozen));
        };
        reject([first, first], Denial::DuplicateApprover);
        let own = Approval {
            binding: b,
            approver: requester(),
        };
        reject([own, second], Denial::SelfApproval);
        reject([first, own], Denial::SelfApproval);
        for (other, reason) in mismatches() {
            reject(
                [
                    Approval {
                        binding: other,
                        ..first
                    },
                    second,
                ],
                reason,
            );
            reject(
                [
                    first,
                    Approval {
                        binding: other,
                        ..second
                    },
                ],
                reason,
            );
        }
        assert_eq!(gate.apply(&b, ApproveCutover(votes())), Ok(ApprovedCutover));
    }
}
