//! Apply the compliance review guard to synthetic J04 (#1013) receipts.
//! The admin report itself belongs to the conditional-access crate.

use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{Digest as _, Sha256};

// The real principal requires a database-backed mint. Supply only the direct
// reviewer's identity and run this crate's own guard for every access decision.
extern crate self as setjoin_authz;

pub mod principals {
    use super::{ActorId, Generation};

    pub struct UserPrincipal {
        pub tenant: i64,
        pub actor: ActorId,
        pub generation: Generation,
    }

    impl UserPrincipal {
        pub fn domain_id(&self) -> Option<i64> {
            Some(self.tenant)
        }

        pub fn user(&self) -> ActorId {
            self.actor
        }

        pub fn generation(&self) -> Generation {
            self.generation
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

#[path = "../src"]
pub mod compliance {
    pub mod interop_evidence_guard;
}

use compliance::interop_evidence_guard::{
    check_evidence_access, Approval, ApprovalState, Evidence, EvidenceAction, EvidenceDenial,
    EvidencePolicy, Scope, Validity,
};
use principals::UserPrincipal;

fn reviewer() -> UserPrincipal {
    UserPrincipal {
        tenant: 7,
        actor: ActorId::new(23).unwrap(),
        generation: Generation(4),
    }
}

// The host pins the exact catalog keys and expectation in the context.
fn context(keys: [&str; 5]) -> Digest {
    Digest(Sha256::digest(serde_json::to_vec(&keys).unwrap()).into())
}

#[derive(Clone, Copy)]
struct Receipt {
    target: Evidence,
    policy: EvidencePolicy,
    approval: Approval,
}

impl Receipt {
    fn approved(id: i64, keys: [&str; 5]) -> Self {
        let user = reviewer();
        let target = Evidence {
            scope: Scope {
                tenant_id: 7,
                owner_id: ActorId::new(11).unwrap(),
                object_id: id,
                generation: Generation(2),
            },
            context_digest: context(keys),
            validity: Validity {
                valid_from: 10,
                expires_at: 50,
            },
        };
        let policy = EvidencePolicy {
            evidence: target,
            withdrawn: false,
            approval_id: 100 + id,
            approver_id: ActorId::new(31).unwrap(),
        };
        let approval = Approval {
            id: policy.approval_id,
            approver_id: policy.approver_id,
            actor_id: user.actor,
            actor_generation: user.generation,
            evidence: target,
            action: EvidenceAction::Review,
            validity: Validity {
                valid_from: 12,
                expires_at: 60,
            },
            state: ApprovalState::Approved,
        };
        Self {
            target,
            policy,
            approval,
        }
    }

    fn review(&self, user: &UserPrincipal, now: i64) -> Result<(), EvidenceDenial> {
        check_evidence_access(
            user,
            self.target,
            EvidenceAction::Review,
            Some(&self.policy),
            Some(&self.approval),
            now,
        )
    }
}

const DRIVE: [&str; 5] = ["drive", "web", "v1", "share", "PermissionsPreserved"];

#[test]
fn evidence_and_approval_expire_independently_across_apps() {
    let user = reviewer();
    let drive = Receipt::approved(1, DRIVE);
    let mut notes = Receipt::approved(2, ["notes", "web", "v1", "share", "PermissionsPreserved"]);
    notes.approval.validity.expires_at = 30;
    let stale = Err(EvidenceDenial::NotCurrent);

    for (now, expected) in [
        (11, [stale, stale]),
        (12, [Ok(()), Ok(())]),
        (29, [Ok(()), Ok(())]),
        (30, [Ok(()), stale]),
        (49, [Ok(()), stale]),
        (50, [stale, stale]),
    ] {
        assert_eq!(
            [drive, notes].map(|item| item.review(&user, now)),
            expected,
            "review at {now}"
        );
    }
}

#[test]
fn a_changed_catalog_key_or_column_requires_matching_policy_and_approval() {
    let user = reviewer();
    let original = Receipt::approved(1, DRIVE);
    assert_eq!(original.review(&user, 20), Ok(()));

    // Keep the object, revision and approval reference fixed to isolate context binding.
    for (index, replacement) in [
        (0, "notes"),
        (1, "desktop"),
        (2, "v2"),
        (3, "export"),
        (4, "BusinessOutcomeAchieved"),
        (4, "FileRoundTripPreserved"),
        (4, "LegacyClientCompatible"),
        (4, "HistoryPreserved"),
    ] {
        let mut keys = DRIVE;
        keys[index] = replacement;
        let mut changed = original;
        changed.target.context_digest = context(keys);
        assert_eq!(
            changed.review(&user, 20),
            Err(EvidenceDenial::Forbidden),
            "{keys:?}"
        );
        changed.policy.evidence = changed.target;
        assert_eq!(
            changed.review(&user, 20),
            Err(EvidenceDenial::NotApproved),
            "{keys:?}"
        );
        changed.approval.evidence = changed.target;
        assert_eq!(changed.review(&user, 20), Ok(()), "{keys:?}");
    }
}

#[test]
fn withdrawal_and_revocation_invalidate_only_the_affected_column_on_reread() {
    let user = reviewer();
    let mut permissions = Receipt::approved(1, DRIVE);
    let mut history = Receipt::approved(2, ["drive", "web", "v1", "share", "HistoryPreserved"]);
    assert_eq!(permissions.review(&user, 20), Ok(()));
    assert_eq!(history.review(&user, 20), Ok(()));

    permissions.policy.withdrawn = true;
    assert_eq!(
        permissions.review(&user, 21),
        Err(EvidenceDenial::NotCurrent)
    );
    assert_eq!(history.review(&user, 21), Ok(()));

    history.approval.state = ApprovalState::Revoked;
    assert_eq!(history.review(&user, 22), Err(EvidenceDenial::NotApproved));
    assert_eq!(
        permissions.review(&user, 22),
        Err(EvidenceDenial::NotCurrent)
    );
}

#[test]
fn a_current_receipt_cannot_follow_the_reviewer_across_tenants_or_generations() {
    let mut receipt = Receipt::approved(1, DRIVE);
    let mut user = reviewer();
    assert_eq!(receipt.review(&user, 20), Ok(()));

    user.tenant = 8;
    assert_eq!(receipt.review(&user, 21), Err(EvidenceDenial::Forbidden));

    user.tenant = 7;
    user.generation = Generation(5);
    assert_eq!(receipt.review(&user, 22), Err(EvidenceDenial::NotApproved));
    receipt.approval.actor_generation = user.generation;
    assert_eq!(receipt.review(&user, 23), Ok(()));
}
