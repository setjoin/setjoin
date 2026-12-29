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

// As in the G03/G04 fixtures, exercise the standalone gate without a domain dependency.
#[path = "../../conditional-access/src/collab_pilot_gate.rs"]
mod pilot;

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

const FLAGS: &str = "chat=on";

fn pilot_request(user: &UserPrincipal, stage: pilot::Stage) -> pilot::Access<'static> {
    let tenant_id = user.domain_id().expect("synthetic tenant");
    let (surface, operation) = match stage {
        pilot::Stage::Sp0 => (
            pilot::Surface::EvidenceService,
            pilot::Operation::ReviewEvidence,
        ),
        pilot::Stage::SpA => (
            pilot::Surface::SyntheticInternalWeb,
            pilot::Operation::ReadText,
        ),
    };
    pilot::Access {
        scope: pilot::Scope {
            pilot: pilot::Pilot {
                tenant_id,
                pilot_id: 42,
                stage,
            },
            site: "site-1",
            version: "build-4",
            flag_snapshot: Digest(Sha256::digest(FLAGS.as_bytes()).into()),
        },
        requested: pilot::Grant {
            tenant_id,
            account: user.user(),
            role: "member",
            operation,
        },
        surface,
        server_enforced: true,
    }
}

// Reconstruct the target from the live request, independently of the policy and grant.
fn review_target(request: &pilot::Access<'_>) -> Evidence {
    let stage = match request.scope.pilot.stage {
        pilot::Stage::Sp0 => "SP-0",
        pilot::Stage::SpA => "SP-A",
    };
    let snapshot = format!(
        "{stage}|C-03|{}|{}|{}|{FLAGS}|pending",
        request.scope.site, request.requested.role, request.scope.version,
    );
    Evidence {
        scope: Scope {
            tenant_id: request.scope.pilot.tenant_id,
            owner_id: actor(11),
            object_id: 1043,
            generation: Generation(5),
        },
        context_digest: Digest(Sha256::digest(snapshot.as_bytes()).into()),
        validity: Validity {
            valid_from: 10,
            expires_at: 40,
        },
    }
}

fn sign_offs(pilot: pilot::Pilot, manifest: Digest) -> [pilot::SignOff; 5] {
    use pilot::Responsibility::{
        DataHandling, IndependentReview, Licensing, Organization, Retention,
    };
    [
        (Organization, 21),
        (DataHandling, 22),
        (Retention, 23),
        (IndependentReview, 24),
        (Licensing, 25),
    ]
    .map(|(responsibility, id)| pilot::SignOff {
        pilot,
        responsibility,
        signer: actor(id),
        decision: pilot::Decision::Approve,
        manifest,
    })
}

#[test]
fn sp0_review_requires_current_organization_and_evidence_approvals_on_each_attempt() {
    use pilot::Verdict::{RetainExistingSystem, WithinApprovedScope};

    let reviewer = UserPrincipal(actor(12));
    let (policy, approval) = snapshots(&reviewer, Review);
    let review = pilot_request(&reviewer, pilot::Stage::Sp0);
    let read = pilot_request(&reviewer, pilot::Stage::SpA);
    // Distinct opaque manifest digests supplied by the synthetic host.
    let evidence_manifest = Digest([1; 32]);
    let web_manifest = Digest([2; 32]);
    let signatures = sign_offs(review.scope.pilot, evidence_manifest);
    let sp0 = pilot::PilotRecord {
        scope: review.scope,
        allowed: std::slice::from_ref(&review.requested),
        forbidden: &[
            pilot::Operation::UseRealPhoneNumber,
            pilot::Operation::TakeOverEmergencyRouting,
        ],
        retention_days: Some(30),
        manifest: evidence_manifest,
        sign_offs: &signatures,
    };
    let spa = pilot::PilotRecord {
        scope: read.scope,
        allowed: std::slice::from_ref(&read.requested),
        manifest: web_manifest,
        sign_offs: &sign_offs(read.scope.pilot, web_manifest),
        ..sp0
    };

    // #1043 requires both decisions. Observe each verdict independently so a
    // denial from one gate cannot mask a mistaken approval from the other.
    let attempt = |record: Option<&pilot::PilotRecord<'_>>, grant: Option<&Approval>, now| {
        (
            pilot::verify(record, &review),
            check_evidence_access(
                &reviewer,
                review_target(&review),
                Review,
                Some(&policy),
                grant,
                now,
            ),
        )
    };
    assert_eq!(
        attempt(Some(&sp0), Some(&approval), 20),
        (WithinApprovedScope, Ok(()))
    );
    assert_eq!(pilot::verify(Some(&spa), &read), WithinApprovedScope);
    assert_eq!(pilot::verify(Some(&sp0), &read), RetainExistingSystem);

    let [org, data, retention, independent, license] = signatures;
    assert_eq!(license.responsibility, pilot::Responsibility::Licensing);
    let missing_license = pilot::PilotRecord {
        sign_offs: &[org, data, retention, independent],
        ..sp0
    };
    for record in [None, Some(&spa), Some(&missing_license)] {
        assert_eq!(
            attempt(record, Some(&approval), 21),
            (RetainExistingSystem, Ok(()))
        );
    }
    for changed in [
        pilot::SignOff {
            decision: pilot::Decision::Deny,
            ..license
        },
        pilot::SignOff {
            manifest: web_manifest,
            ..license
        },
        pilot::SignOff {
            pilot: read.scope.pilot,
            ..license
        },
    ] {
        let revised = pilot::PilotRecord {
            sign_offs: &[org, data, retention, independent, changed],
            ..sp0
        };
        assert_eq!(
            attempt(Some(&revised), Some(&approval), 22),
            (RetainExistingSystem, Ok(()))
        );
    }

    // Separate retries with unchanged organizational approval. Only the
    // live evidence decision varies, including a grant for another stage.
    let web_grant = Approval {
        evidence: review_target(&read),
        ..approval
    };
    assert_eq!(
        attempt(Some(&sp0), Some(&web_grant), 23),
        (WithinApprovedScope, Err(NotApproved))
    );
    assert_eq!(
        attempt(Some(&sp0), None, 24),
        (WithinApprovedScope, Err(NotApproved))
    );
    assert_eq!(
        attempt(Some(&sp0), Some(&approval), 29),
        (WithinApprovedScope, Ok(()))
    );
    assert_eq!(
        attempt(Some(&sp0), Some(&approval), 30),
        (WithinApprovedScope, Err(NotCurrent))
    );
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
