//! Tenant policy preflight for mail merge (B11, #1160). Keep one in-memory
//! gate per batch. The caller supplies authenticated tenant actors, current
//! manager authority and counts from the same resolved list as the recipient
//! hash. This gate neither grants send permission nor dispatches mail.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Digest};
use sha2::{Digest as _, Sha256};

const BASIS_POINTS: u16 = 10_000;

/// Inclusive ceilings. Zero disables the corresponding count tier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    pub enabled: bool,
    pub auto_confirm_max: u32,
    pub self_confirm_max: u32,
    pub max_recipients: u32,
    /// Above this share, even a small batch needs a manager.
    pub max_external_bps_without_manager: u16,
    /// Current tenant-authorized reviewer for this initiator.
    pub manager_id: Option<ActorId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Batch {
    pub tenant_id: i64,
    pub batch_id: u128,
    pub initiator_id: ActorId,
    pub recipient_count: u32,
    pub external_count: u32,
    pub recipients_sha256: Digest,
}

impl Batch {
    /// Fixed-width, big-endian IDs followed by the raw recipient hash.
    /// The digest identifies what was displayed and conveys no authority.
    pub fn approval_digest(&self) -> Digest {
        let mut hash = Sha256::new();
        hash.update(b"setjoin/mail-merge/org-approval/v1\0");
        hash.update(self.tenant_id.to_be_bytes());
        hash.update(self.batch_id.to_be_bytes());
        hash.update(self.recipients_sha256.0);
        Digest(hash.finalize().into())
    }
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    AutoConfirm,
    RequireSelfConfirm,
    RequireManagerApproval,
    BlockedPolicy,
}

impl Policy {
    pub fn evaluate(&self, batch: &Batch) -> Decision {
        if !self.enabled
            || self.tenant_id <= 0
            || self.tenant_id != batch.tenant_id
            || self.auto_confirm_max > self.self_confirm_max
            || self.self_confirm_max > self.max_recipients
            || self.max_external_bps_without_manager > BASIS_POINTS
            || batch.batch_id == 0
            || batch.recipients_sha256 == Digest([0; 32])
            || batch.recipient_count == 0
            || batch.recipient_count > self.max_recipients
            || batch.external_count > batch.recipient_count
        {
            return Decision::BlockedPolicy;
        }

        // Both u32 by u16 products fit in u64. Preserve fractional basis points.
        let high_external = u64::from(batch.external_count) * u64::from(BASIS_POINTS)
            > u64::from(batch.recipient_count) * u64::from(self.max_external_bps_without_manager);
        if high_external || batch.recipient_count > self.self_confirm_max {
            return match self.manager_id {
                Some(id) if id != batch.initiator_id => Decision::RequireManagerApproval,
                _ => Decision::BlockedPolicy,
            };
        }
        if batch.recipient_count > self.auto_confirm_max {
            Decision::RequireSelfConfirm
        } else {
            Decision::AutoConfirm
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalError {
    BlockedPolicy,
    DigestMismatch,
    WrongActor,
    InvalidTransition,
    AwaitingConfirmation,
    AwaitingManager,
    Invalidated,
}

#[derive(Debug, Eq, PartialEq)]
enum Stage {
    AwaitingConfirmation,
    AwaitingManager,
    Approved,
    Invalidated,
}

#[derive(Debug)]
pub struct BatchApproval {
    policy: Policy,
    batch: Batch,
    stage: Stage,
}

impl BatchApproval {
    pub fn new(policy: Policy, batch: Batch) -> Result<Self, ApprovalError> {
        let stage = match policy.evaluate(&batch) {
            Decision::BlockedPolicy => return Err(ApprovalError::BlockedPolicy),
            Decision::AutoConfirm => Stage::Approved,
            Decision::RequireSelfConfirm | Decision::RequireManagerApproval => {
                Stage::AwaitingConfirmation
            }
        };
        Ok(Self {
            policy,
            batch,
            stage,
        })
    }

    /// Both manual paths start with the authenticated initiator.
    pub fn confirm(&mut self, actor: ActorId, displayed: Digest) -> Result<(), ApprovalError> {
        if self.stage != Stage::AwaitingConfirmation {
            return Err(ApprovalError::InvalidTransition);
        }
        if actor != self.batch.initiator_id {
            return Err(ApprovalError::WrongActor);
        }
        if displayed != self.batch.approval_digest() {
            return Err(ApprovalError::DigestMismatch);
        }
        self.stage = match self.policy.evaluate(&self.batch) {
            Decision::RequireManagerApproval => Stage::AwaitingManager,
            Decision::RequireSelfConfirm => Stage::Approved,
            _ => return Err(ApprovalError::InvalidTransition),
        };
        Ok(())
    }

    pub fn approve(&mut self, actor: ActorId, displayed: Digest) -> Result<(), ApprovalError> {
        if self.stage != Stage::AwaitingManager {
            return Err(ApprovalError::InvalidTransition);
        }
        if actor == self.batch.initiator_id || Some(actor) != self.policy.manager_id {
            return Err(ApprovalError::WrongActor);
        }
        if displayed != self.batch.approval_digest() {
            return Err(ApprovalError::DigestMismatch);
        }
        self.stage = Stage::Approved;
        Ok(())
    }

    /// Supply fresh trusted inputs before release. Observed drift retires
    /// this gate permanently, including changes outside the displayed digest.
    pub fn check_release(&mut self, policy: &Policy, batch: &Batch) -> Result<(), ApprovalError> {
        if policy != &self.policy || batch != &self.batch {
            self.stage = Stage::Invalidated;
        }
        match self.stage {
            Stage::Approved => Ok(()),
            Stage::AwaitingConfirmation => Err(ApprovalError::AwaitingConfirmation),
            Stage::AwaitingManager => Err(ApprovalError::AwaitingManager),
            Stage::Invalidated => Err(ApprovalError::Invalidated),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ApprovalError::*;
    use super::*;

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn policy() -> Policy {
        Policy {
            tenant_id: 7,
            enabled: true,
            auto_confirm_max: 10,
            self_confirm_max: 100,
            max_recipients: 1_000,
            max_external_bps_without_manager: 2_500,
            manager_id: Some(actor(22)),
        }
    }

    fn batch(total: u32, external: u32) -> Batch {
        Batch {
            tenant_id: 7,
            batch_id: 42,
            initiator_id: actor(11),
            recipient_count: total,
            external_count: external,
            recipients_sha256: Digest([0xab; 32]),
        }
    }

    #[test]
    fn count_ceilings_are_inclusive_and_the_hard_cap_wins() {
        for (count, expected) in [
            (1, Decision::AutoConfirm),
            (10, Decision::AutoConfirm),
            (11, Decision::RequireSelfConfirm),
            (100, Decision::RequireSelfConfirm),
            (101, Decision::RequireManagerApproval),
            (1_000, Decision::RequireManagerApproval),
            (1_001, Decision::BlockedPolicy),
        ] {
            assert_eq!(policy().evaluate(&batch(count, 0)), expected, "{count}");
        }
        let small = batch(10, 0);
        let mut gate = BatchApproval::new(policy(), small).unwrap();
        assert_eq!(gate.check_release(&policy(), &small), Ok(()));
        assert_eq!(
            gate.confirm(actor(11), small.approval_digest()),
            Err(InvalidTransition)
        );
    }

    #[test]
    fn tenant_can_require_manual_review_from_the_first_recipient() {
        let mut p = Policy {
            auto_confirm_max: 0,
            max_external_bps_without_manager: 0,
            ..policy()
        };
        assert_eq!(p.evaluate(&batch(1, 0)), Decision::RequireSelfConfirm);
        assert_eq!(p.evaluate(&batch(1, 1)), Decision::RequireManagerApproval);
        p.self_confirm_max = 0;
        assert_eq!(p.evaluate(&batch(1, 0)), Decision::RequireManagerApproval);
    }

    #[test]
    fn external_share_escalates_either_tier_without_rounding_or_overflow() {
        for (total, external, expected) in [
            (8, 2, Decision::AutoConfirm),
            (8, 3, Decision::RequireManagerApproval),
            (100, 25, Decision::RequireSelfConfirm),
            (100, 26, Decision::RequireManagerApproval),
            (1_001, 1_001, Decision::BlockedPolicy),
        ] {
            assert_eq!(policy().evaluate(&batch(total, external)), expected);
        }
        let large = Policy {
            auto_confirm_max: u32::MAX,
            self_confirm_max: u32::MAX,
            max_recipients: u32::MAX,
            ..policy()
        };
        let quarter = u32::MAX / 4;
        assert_eq!(
            large.evaluate(&batch(u32::MAX, quarter)),
            Decision::AutoConfirm
        );
        assert_eq!(
            large.evaluate(&batch(u32::MAX, quarter + 1)),
            Decision::RequireManagerApproval
        );
    }

    #[test]
    fn invalid_policy_or_inconsistent_batch_cannot_open_a_gate() {
        let p = policy();
        let b = batch(1, 0);
        for invalid in [
            Policy {
                enabled: false,
                ..p
            },
            Policy { tenant_id: 8, ..p },
            Policy {
                auto_confirm_max: 101,
                ..p
            },
            Policy {
                max_recipients: 99,
                ..p
            },
            Policy {
                max_external_bps_without_manager: 10_001,
                ..p
            },
        ] {
            assert_eq!(BatchApproval::new(invalid, b).unwrap_err(), BlockedPolicy);
        }
        for invalid in [
            batch(0, 0),
            batch(1, 2),
            Batch { batch_id: 0, ..b },
            Batch {
                recipients_sha256: Digest([0; 32]),
                ..b
            },
        ] {
            assert_eq!(BatchApproval::new(p, invalid).unwrap_err(), BlockedPolicy);
        }
    }

    #[test]
    fn self_confirmation_only_accepts_the_initiator_and_displayed_batch() {
        let b = batch(11, 0);
        let digest = b.approval_digest();
        let mut gate = BatchApproval::new(policy(), b).unwrap();
        assert_eq!(gate.confirm(actor(22), digest), Err(WrongActor));
        assert_eq!(
            gate.confirm(actor(11), b.recipients_sha256),
            Err(DigestMismatch)
        );
        assert_eq!(gate.check_release(&policy(), &b), Err(AwaitingConfirmation));
        assert_eq!(gate.confirm(actor(11), digest), Ok(()));
        assert_eq!(gate.check_release(&policy(), &b), Ok(()));
    }

    #[test]
    fn only_a_designated_second_actor_can_approve_after_confirmation() {
        for b in [batch(101, 0), batch(1, 1)] {
            for manager_id in [None, Some(b.initiator_id)] {
                let invalid = Policy {
                    manager_id,
                    ..policy()
                };
                assert_eq!(invalid.evaluate(&b), Decision::BlockedPolicy);
            }
            let digest = b.approval_digest();
            let mut gate = BatchApproval::new(policy(), b).unwrap();
            assert_eq!(gate.approve(actor(22), digest), Err(InvalidTransition));
            assert_eq!(gate.confirm(actor(11), digest), Ok(()));
            assert_eq!(gate.approve(actor(11), digest), Err(WrongActor));
            assert_eq!(gate.approve(actor(33), digest), Err(WrongActor));
            assert_eq!(
                gate.approve(actor(22), b.recipients_sha256),
                Err(DigestMismatch)
            );
            assert_eq!(gate.check_release(&policy(), &b), Err(AwaitingManager));
            assert_eq!(gate.approve(actor(22), digest), Ok(()));
            assert_eq!(gate.check_release(&policy(), &b), Ok(()));
            assert_eq!(gate.approve(actor(22), digest), Err(InvalidTransition));
        }
    }

    #[test]
    fn digest_binds_tenant_batch_and_recipient_hash() {
        let b = batch(101, 0);
        let digest = b.approval_digest();
        assert_eq!(
            digest,
            Digest::from_hex("981f1cbf86542d6d160eee78a26fb3d13f2ac79b2b2013217d6673a047ed4e6c")
                .unwrap()
        );
        let mut gate = BatchApproval::new(policy(), b).unwrap();
        gate.confirm(actor(11), digest).unwrap();
        for changed in [
            Batch { tenant_id: 8, ..b },
            Batch { batch_id: 43, ..b },
            Batch {
                recipients_sha256: Digest([0xac; 32]),
                ..b
            },
        ] {
            assert_eq!(
                gate.approve(actor(22), changed.approval_digest()),
                Err(DigestMismatch)
            );
        }
        assert_eq!(gate.check_release(&policy(), &b), Err(AwaitingManager));
    }

    #[test]
    fn release_rechecks_authority_and_facts_even_when_the_digest_is_unchanged() {
        let p = policy();
        let b = batch(101, 0);
        for (current, live) in [
            (
                Policy {
                    manager_id: None,
                    ..p
                },
                b,
            ),
            (
                Policy {
                    enabled: false,
                    ..p
                },
                b,
            ),
            (
                p,
                Batch {
                    initiator_id: actor(33),
                    ..b
                },
            ),
            (p, batch(101, 1)),
        ] {
            let mut gate = BatchApproval::new(p, b).unwrap();
            gate.confirm(actor(11), b.approval_digest()).unwrap();
            gate.approve(actor(22), b.approval_digest()).unwrap();
            assert_eq!(gate.check_release(&current, &live), Err(Invalidated));
            assert_eq!(gate.check_release(&p, &b), Err(Invalidated));
        }
    }
}
