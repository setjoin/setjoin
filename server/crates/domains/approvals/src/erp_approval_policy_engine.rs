//! Pure ERP approval preflight (#1985). Re-evaluate under the writer's lock before each
//! transition or effect. The host supplies authenticated scope and fresh server snapshots.

use setjoin_contracts::ids::{ActorId, Generation, MailboxId, ReferenceId};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub company_id: i64,
}

/// Advance the generation on any policy or grant change, including reinstatement.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct PolicyKey {
    pub scope: Scope,
    pub policy_id: ReferenceId,
    pub generation: Generation,
    pub currency: [u8; 3],
}

/// One cumulative step and the current grant for its designated reviewer.
#[derive(Clone, Copy)]
pub struct Tier {
    pub from_minor: i64,
    pub scope: Scope,
    pub approver: ActorId,
    pub revoked: bool,
}

pub struct Policy<'a> {
    pub key: PolicyKey,
    pub tiers: &'a [Tier],
    pub revoked: bool,
}

/// Use a fresh request ID for each revision of the underlying ERP document.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Request {
    pub policy: PolicyKey,
    pub request_id: ReferenceId,
    pub requester: ActorId,
    pub amount_minor: i64,
    pub revoked: bool,
}

/// A verified affirmative decision with the exact request the reviewer saw.
#[derive(Clone, Copy)]
pub struct Approval {
    pub request: Request,
    pub approver: ActorId,
    pub revoked: bool,
}

#[must_use = "only Approved satisfies the approval policy"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Pending { completed: usize, required: usize },
    Approved,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    ScopeMismatch,
    InvalidPolicy,
    InvalidRequest,
    Revoked,
    SelfApproval,
    InvalidApproval,
}

impl Policy<'_> {
    fn validate(&self) -> Result<(), Denial> {
        if self.key.generation.0 == 0
            || !self.key.currency.iter().all(u8::is_ascii_uppercase)
            || self.tiers.first().map(|tier| tier.from_minor) != Some(0)
        {
            return Err(Denial::InvalidPolicy);
        }

        let mut reviewers = BTreeSet::new();
        let mut previous = None;
        for tier in self.tiers {
            if previous.is_some_and(|from| from >= tier.from_minor)
                || !reviewers.insert(tier.approver)
            {
                return Err(Denial::InvalidPolicy);
            }
            previous = Some(tier.from_minor);
        }
        Ok(())
    }
}

/// Supply all affirmative decisions in tier order for a live, unexpired request.
/// Missing later approvals yield `Pending`. Only `Approved` satisfies the policy.
pub fn evaluate(
    scope: Scope,
    policy: &Policy<'_>,
    request: &Request,
    approvals: &[Approval],
) -> Result<Outcome, Denial> {
    if scope.tenant_id <= 0
        || scope.company_id <= 0
        || policy.key.scope != scope
        || request.policy.scope != scope
        || policy.tiers.iter().any(|tier| tier.scope != scope)
        || approvals
            .iter()
            .any(|vote| vote.request.policy.scope != scope)
    {
        return Err(Denial::ScopeMismatch);
    }
    if policy.revoked || request.revoked || approvals.iter().any(|vote| vote.revoked) {
        return Err(Denial::Revoked);
    }
    policy.validate()?;
    if request.policy != policy.key || request.amount_minor <= 0 {
        return Err(Denial::InvalidRequest);
    }

    let required = policy
        .tiers
        .partition_point(|tier| tier.from_minor <= request.amount_minor);
    let steps = &policy.tiers[..required];
    if steps.iter().any(|tier| tier.revoked) {
        return Err(Denial::Revoked);
    }
    if steps.iter().any(|tier| tier.approver == request.requester)
        || approvals
            .iter()
            .any(|vote| vote.approver == request.requester)
    {
        return Err(Denial::SelfApproval);
    }
    if approvals.len() > required
        || approvals
            .iter()
            .zip(steps)
            .any(|(vote, tier)| vote.request != *request || vote.approver != tier.approver)
    {
        return Err(Denial::InvalidApproval);
    }

    if approvals.len() == required {
        Ok(Outcome::Approved)
    } else {
        Ok(Outcome::Pending {
            completed: approvals.len(),
            required,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::Outcome::*;
    use super::*;
    use setjoin_contracts::ids::InvalidId;

    struct Fixture {
        scope: Scope,
        request: Request,
        tiers: [Tier; 3],
        votes: [Approval; 3],
    }

    impl Fixture {
        fn new(amount_minor: i64) -> Result<Self, InvalidId> {
            let scope = Scope {
                tenant_id: 1,
                mailbox_id: MailboxId::new(2)?,
                company_id: 3,
            };
            let request = Request {
                policy: PolicyKey {
                    scope,
                    policy_id: ReferenceId::new(4)?,
                    generation: Generation(5),
                    currency: *b"USD",
                },
                request_id: ReferenceId::new(6)?,
                requester: ActorId::new(7)?,
                amount_minor,
                revoked: false,
            };
            let tier = |from_minor, approver| Tier {
                from_minor,
                scope,
                approver,
                revoked: false,
            };
            let tiers = [
                tier(0, ActorId::new(8)?),
                tier(100, ActorId::new(9)?),
                tier(500, ActorId::new(10)?),
            ];
            let votes = tiers.map(|tier| Approval {
                request,
                approver: tier.approver,
                revoked: false,
            });
            Ok(Self {
                scope,
                request,
                tiers,
                votes,
            })
        }

        fn policy(&self) -> Policy<'_> {
            Policy {
                key: self.request.policy,
                tiers: &self.tiers,
                revoked: false,
            }
        }

        fn check(&self, votes: &[Approval]) -> Result<Outcome, Denial> {
            evaluate(self.scope, &self.policy(), &self.request, votes)
        }
    }

    #[test]
    fn inclusive_thresholds_require_every_step_in_order() -> Result<(), InvalidId> {
        for (amount, required) in [
            (1, 1),
            (99, 1),
            (100, 2),
            (101, 2),
            (499, 2),
            (500, 3),
            (i64::MAX, 3),
        ] {
            let f = Fixture::new(amount)?;
            for completed in 0..required {
                assert_eq!(
                    f.check(&f.votes[..completed]),
                    Ok(Pending {
                        completed,
                        required
                    })
                );
            }
            assert_eq!(f.check(&f.votes[..required]), Ok(Approved));
        }
        Ok(())
    }

    #[test]
    fn invalid_amounts_and_policy_keys_fail_closed() -> Result<(), InvalidId> {
        for amount in [i64::MIN, -1, 0] {
            let f = Fixture::new(amount)?;
            assert_eq!(f.check(&[]), Err(InvalidRequest));
        }
        let f = Fixture::new(100)?;
        let mut policy = f.policy();
        policy.key.generation = Generation(0);
        assert_eq!(
            evaluate(f.scope, &policy, &f.request, &[]),
            Err(InvalidPolicy)
        );
        policy.key = f.request.policy;
        policy.key.currency = *b"US1";
        assert_eq!(
            evaluate(f.scope, &policy, &f.request, &[]),
            Err(InvalidPolicy)
        );
        Ok(())
    }

    #[test]
    fn validate_the_entire_schedule_even_for_small_amounts() -> Result<(), InvalidId> {
        let mut f = Fixture::new(1)?;
        let empty = Policy {
            tiers: &[],
            ..f.policy()
        };
        assert_eq!(
            evaluate(f.scope, &empty, &f.request, &[]),
            Err(InvalidPolicy)
        );
        for floors in [[1, 100, 500], [-1, 100, 500], [0, 100, 100], [0, 100, 99]] {
            for (tier, floor) in f.tiers.iter_mut().zip(floors) {
                tier.from_minor = floor;
            }
            assert_eq!(f.check(&f.votes[..1]), Err(InvalidPolicy));
        }
        f.tiers[2].from_minor = 500;
        f.tiers[2].approver = f.tiers[0].approver;
        assert_eq!(f.check(&f.votes[..1]), Err(InvalidPolicy));
        Ok(())
    }

    #[test]
    fn every_scope_dimension_is_checked_before_disclosing_status() -> Result<(), InvalidId> {
        let f = Fixture::new(500)?;
        let scope = f.scope;
        for foreign in [
            Scope {
                tenant_id: 42,
                ..scope
            },
            Scope {
                mailbox_id: MailboxId::new(42)?,
                ..scope
            },
            Scope {
                company_id: 42,
                ..scope
            },
        ] {
            let mut policy = f.policy();
            let mut request = f.request;
            let mut votes = f.votes;
            assert_eq!(
                evaluate(foreign, &policy, &request, &votes),
                Err(ScopeMismatch)
            );
            policy.key.scope = foreign;
            policy.revoked = true;
            assert_eq!(
                evaluate(scope, &policy, &request, &votes),
                Err(ScopeMismatch)
            );
            request.policy.scope = foreign;
            assert_eq!(
                evaluate(scope, &f.policy(), &request, &votes),
                Err(ScopeMismatch)
            );
            votes[2].request = request;
            votes[2].revoked = true;
            assert_eq!(f.check(&votes), Err(ScopeMismatch));
            let mut tiers = f.tiers;
            tiers[2].scope = foreign;
            let policy = Policy {
                tiers: &tiers,
                ..f.policy()
            };
            assert_eq!(
                evaluate(scope, &policy, &f.request, &[]),
                Err(ScopeMismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn matching_nonpositive_scope_ids_are_invalid() -> Result<(), InvalidId> {
        let mut f = Fixture::new(1)?;
        for (tenant_id, company_id) in [(0, 3), (-1, 3), (1, 0), (1, -1)] {
            f.scope.tenant_id = tenant_id;
            f.scope.company_id = company_id;
            f.request.policy.scope = f.scope;
            for tier in &mut f.tiers {
                tier.scope = f.scope;
            }
            assert_eq!(f.check(&[]), Err(ScopeMismatch));
        }
        Ok(())
    }

    #[test]
    fn requester_cannot_be_assigned_or_vote_at_any_required_tier() -> Result<(), InvalidId> {
        for index in 0..3 {
            let mut f = Fixture::new(500)?;
            f.votes[index].approver = f.request.requester;
            assert_eq!(f.check(&f.votes), Err(SelfApproval));
            f.tiers[index].approver = f.request.requester;
            assert_eq!(f.check(&[]), Err(SelfApproval));
        }
        Ok(())
    }

    #[test]
    fn reject_skipped_duplicate_unassigned_and_excess_votes() -> Result<(), InvalidId> {
        let f = Fixture::new(100)?;
        let [first, second, _] = f.votes;
        let outsider = Approval {
            approver: ActorId::new(11)?,
            ..second
        };
        assert_eq!(f.check(&[second]), Err(InvalidApproval));
        assert_eq!(f.check(&[second, first]), Err(InvalidApproval));
        assert_eq!(f.check(&[first, first]), Err(InvalidApproval));
        assert_eq!(f.check(&[first, outsider]), Err(InvalidApproval));
        assert_eq!(f.check(&f.votes), Err(InvalidApproval));
        Ok(())
    }

    #[test]
    fn policy_replacement_or_reinstatement_requires_a_new_request() -> Result<(), InvalidId> {
        let f = Fixture::new(1)?;
        let key = f.request.policy;
        for changed in [
            PolicyKey {
                policy_id: ReferenceId::new(12)?,
                ..key
            },
            PolicyKey {
                generation: Generation(6),
                ..key
            },
            PolicyKey {
                currency: *b"EUR",
                ..key
            },
        ] {
            let policy = Policy {
                key: changed,
                ..f.policy()
            };
            assert_eq!(
                evaluate(f.scope, &policy, &f.request, &f.votes[..1]),
                Err(InvalidRequest)
            );
        }
        Ok(())
    }

    #[test]
    fn votes_cannot_be_reused_even_within_the_same_tier() -> Result<(), InvalidId> {
        let f = Fixture::new(100)?;
        let original = f.request;
        let mut stale = original.policy;
        stale.generation = Generation(4);
        for changed in [
            Request {
                request_id: ReferenceId::new(13)?,
                ..original
            },
            Request {
                requester: ActorId::new(14)?,
                ..original
            },
            Request {
                amount_minor: 101,
                ..original
            },
            Request {
                policy: stale,
                ..original
            },
        ] {
            let mut votes = f.votes;
            votes[0].request = changed;
            assert_eq!(f.check(&votes[..2]), Err(InvalidApproval));
        }
        Ok(())
    }

    #[test]
    fn revocation_halts_pending_and_previously_complete_reviews() -> Result<(), InvalidId> {
        let mut f = Fixture::new(500)?;
        assert_eq!(f.check(&f.votes), Ok(Approved));
        let policy = Policy {
            revoked: true,
            ..f.policy()
        };
        assert_eq!(
            evaluate(f.scope, &policy, &f.request, &f.votes),
            Err(Revoked)
        );
        for index in 0..3 {
            let mut votes = f.votes;
            votes[index].revoked = true;
            assert_eq!(f.check(&votes), Err(Revoked));
            f.tiers[index].revoked = true;
            assert_eq!(f.check(&f.votes[..1]), Err(Revoked));
            assert_eq!(f.check(&f.votes), Err(Revoked));
            f.tiers[index].revoked = false;
        }
        f.request.revoked = true;
        assert_eq!(f.check(&[]), Err(Revoked));
        assert_eq!(f.check(&f.votes), Err(Revoked));
        Ok(())
    }
}
