//! G02 (#1043) automated SP-0 evidence preflight. The host binds the stage
//! into the context digest. SP-A Web admission requires a separate decision.

use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{Digest as _, Sha256};

// Supply only the fields normally read from a database-minted principal.
// Load this crate's guard in its original module layout for its nested tests.
extern crate self as setjoin_authz;

#[path = "../src"]
pub mod compliance {
    pub mod interop_evidence_guard;
}

mod principals {
    use super::{ActorId, Generation};

    pub struct UserPrincipal(pub ActorId);

    impl UserPrincipal {
        pub fn domain_id(&self) -> Option<i64> {
            Some(7)
        }

        pub fn user(&self) -> ActorId {
            self.0
        }

        pub fn generation(&self) -> Generation {
            Generation(3)
        }

        pub fn is_guest(&self) -> bool {
            false
        }

        pub fn impersonator(&self) -> Option<ActorId> {
            None
        }

        pub fn agent_grant_id(&self) -> Option<&str> {
            None
        }
    }
}

use compliance::interop_evidence_guard::{
    check_evidence_access, Approval, ApprovalState, Evidence,
    EvidenceAction::{self, Record, Review, Withdraw},
    EvidenceDenial::{Forbidden, NotApproved, NotCurrent},
    EvidencePolicy, Scope, Validity,
};
use principals::UserPrincipal;

fn actor(id: i64) -> ActorId {
    ActorId::new(id).expect("positive fixture id")
}

fn context(stage: &str) -> Digest {
    let snapshot = format!("{stage}|C-03|site-1|member|build-4|chat=on|pending");
    Digest(Sha256::digest(snapshot.as_bytes()).into())
}

fn snapshots(user: &UserPrincipal, action: EvidenceAction) -> (EvidencePolicy, Approval) {
    let evidence = Evidence {
        scope: Scope {
            tenant_id: 7,
            owner_id: actor(11),
            object_id: 1043,
            generation: Generation(5),
        },
        context_digest: context("SP-0"),
        validity: Validity {
            valid_from: 10,
            expires_at: 40,
        },
    };
    let policy = EvidencePolicy {
        evidence,
        withdrawn: false,
        approval_id: 41,
        approver_id: actor(13),
    };
    let approval = Approval {
        id: policy.approval_id,
        approver_id: policy.approver_id,
        actor_id: user.user(),
        actor_generation: user.generation(),
        evidence,
        action,
        validity: Validity {
            valid_from: 20,
            expires_at: 30,
        },
        state: ApprovalState::Approved,
    };
    (policy, approval)
}

#[test]
fn every_sp0_action_requires_its_own_live_independent_sign_off() {
    for (id, action) in [(11, Record), (12, Review), (11, Withdraw)] {
        let user = UserPrincipal(actor(id));
        let (policy, approval) = snapshots(&user, action);
        let check = |rule: Option<&EvidencePolicy>, decision: Option<&Approval>| {
            check_evidence_access(&user, policy.evidence, action, rule, decision, 20)
        };
        assert_eq!(check(Some(&policy), Some(&approval)), Ok(()));
        assert_eq!(check(None, Some(&approval)), Err(Forbidden));
        assert_eq!(check(Some(&policy), None), Err(NotApproved));

        for state in [
            ApprovalState::Pending,
            ApprovalState::Denied,
            ApprovalState::Revoked,
        ] {
            let changed = Approval { state, ..approval };
            assert_eq!(
                check(Some(&policy), Some(&changed)),
                Err(NotApproved),
                "{action:?} with {state:?}"
            );
        }

        let assigned = EvidencePolicy {
            approver_id: user.user(),
            ..policy
        };
        let self_signed = Approval {
            approver_id: user.user(),
            ..approval
        };
        assert_eq!(check(Some(&assigned), Some(&self_signed)), Err(NotApproved));
    }
}

#[test]
fn sp0_and_sp_a_contexts_cannot_share_evidence_approvals() {
    let reviewer = UserPrincipal(actor(12));
    let (policy, approval) = snapshots(&reviewer, Review);
    let sp0 = policy.evidence;
    let sp_a = Evidence {
        context_digest: context("SP-A"),
        ..sp0
    };
    let check = |target, rule: &EvidencePolicy, decision: Option<&Approval>| {
        check_evidence_access(&reviewer, target, Review, Some(rule), decision, 20)
    };
    assert_eq!(check(sp0, &policy, Some(&approval)), Ok(()));
    assert_eq!(check(sp_a, &policy, Some(&approval)), Err(Forbidden));

    // Keep the actor, approval reference and evidence revision identical.
    // Only the stage in the independently supplied snapshot changes.
    let other_policy = EvidencePolicy {
        evidence: sp_a,
        ..policy
    };
    let other_decision = Approval {
        evidence: sp_a,
        ..approval
    };
    assert_eq!(check(sp_a, &other_policy, None), Err(NotApproved));
    assert_eq!(
        check(sp_a, &other_policy, Some(&approval)),
        Err(NotApproved)
    );
    assert_eq!(check(sp0, &policy, Some(&other_decision)), Err(NotApproved));
}

#[test]
fn owner_and_reviewer_cannot_exchange_actions_or_replay_an_old_grant() {
    let owner = UserPrincipal(actor(11));
    let reviewer = UserPrincipal(actor(12));
    let (policy, record) = snapshots(&owner, Record);
    let check = |user: &UserPrincipal, action, decision: &Approval| {
        check_evidence_access(
            user,
            policy.evidence,
            action,
            Some(&policy),
            Some(decision),
            20,
        )
    };
    assert_eq!(check(&owner, Record, &record), Ok(()));
    assert_eq!(check(&owner, Withdraw, &record), Err(NotApproved));
    for (user, action) in [(&owner, Review), (&reviewer, Record), (&reviewer, Withdraw)] {
        let (_, decision) = snapshots(user, action);
        assert_eq!(check(user, action, &decision), Err(Forbidden));
    }

    let (_, review) = snapshots(&reviewer, Review);
    assert_eq!(check(&reviewer, Review, &review), Ok(()));
    for stale in [
        Approval { id: 40, ..review },
        Approval {
            approver_id: actor(14),
            ..review
        },
        Approval {
            actor_id: actor(15),
            ..review
        },
        Approval {
            actor_generation: Generation(2),
            ..review
        },
    ] {
        assert_eq!(check(&reviewer, Review, &stale), Err(NotApproved));
    }
}

#[test]
fn revising_evidence_requires_a_fresh_decision_in_the_same_tenant() {
    let reviewer = UserPrincipal(actor(12));
    let (mut policy, mut approval) = snapshots(&reviewer, Review);
    let mut target = policy.evidence;
    target.scope.generation = Generation(6);
    let check = |target, rule: &EvidencePolicy, decision: &Approval| {
        check_evidence_access(&reviewer, target, Review, Some(rule), Some(decision), 20)
    };
    assert_eq!(check(target, &policy, &approval), Err(Forbidden));
    policy.evidence = target;
    assert_eq!(check(target, &policy, &approval), Err(NotApproved));
    approval.evidence = target;
    assert_eq!(check(target, &policy, &approval), Ok(()));

    // Even fully matching snapshots cannot move a reviewer to another tenant.
    target.scope.tenant_id = 8;
    policy.evidence = target;
    approval.evidence = target;
    assert_eq!(check(target, &policy, &approval), Err(Forbidden));
}

#[test]
fn retries_require_both_windows_and_stop_at_withdrawal() {
    let reviewer = UserPrincipal(actor(12));
    let (policy, mut approval) = snapshots(&reviewer, Review);
    for (start, end, first, excluded) in [(20, 50, 20, 40), (5, 30, 10, 30)] {
        approval.validity = Validity {
            valid_from: start,
            expires_at: end,
        };
        let check = |rule: &EvidencePolicy, now| {
            check_evidence_access(
                &reviewer,
                policy.evidence,
                Review,
                Some(rule),
                Some(&approval),
                now,
            )
        };
        assert_eq!(check(&policy, first - 1), Err(NotCurrent));
        assert_eq!(check(&policy, first), Ok(()));
        assert_eq!(check(&policy, excluded - 1), Ok(()));
        assert_eq!(check(&policy, excluded), Err(NotCurrent));
        let withdrawn = EvidencePolicy {
            withdrawn: true,
            ..policy
        };
        assert_eq!(check(&withdrawn, first), Err(NotCurrent));
    }
}
