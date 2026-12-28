use super::*;
use EvidenceAction::{Record, Review, Withdraw};
use ExternalEncryption::{OmeDoNotForward, OmeEncryptOnly, PurviewTemplate, Unknown};
use Route::Mandatory;

const WINDOW: Validity = Validity {
    valid_from: 10,
    expires_at: 20,
};

fn id(value: i64) -> ActorId {
    ActorId::new(value).unwrap()
}

fn actor(value: i64) -> Actor {
    Actor::direct(Some(7), id(value), Generation(8), false, None, None).unwrap()
}

fn scope() -> Scope {
    Scope {
        tenant_id: 7,
        owner_id: id(11),
        object_id: 12,
        generation: Generation(13),
    }
}

fn other_scopes() -> [Scope; 4] {
    [
        Scope {
            tenant_id: 8,
            ..scope()
        },
        Scope {
            owner_id: id(14),
            ..scope()
        },
        Scope {
            object_id: 15,
            ..scope()
        },
        Scope {
            generation: Generation(14),
            ..scope()
        },
    ]
}

#[test]
fn only_direct_current_tenant_principals_can_enter() {
    for (tenant, generation, guest, impersonator, grant) in [
        (None, 8, false, None, None),
        (Some(0), 8, false, None, None),
        (Some(-1), 8, false, None, None),
        (Some(7), 0, false, None, None),
        (Some(7), 8, true, None, None),
        (Some(7), 8, false, Some(id(11)), None),
        (Some(7), 8, false, None, Some("")),
        (Some(7), 8, false, None, Some("delegated")),
    ] {
        assert!(Actor::direct(
            tenant,
            id(11),
            Generation(generation),
            guest,
            impersonator,
            grant
        )
        .is_none());
    }
}

#[test]
fn validity_rejects_invalid_clocks_and_empty_or_unbounded_intervals() {
    for (start, end, now) in [
        (-1, 10, 0),
        (0, 10, -1),
        (10, 10, 10),
        (11, 10, 10),
        (0, MAX_UNIX_SECONDS + 1, 10),
        (0, i64::MAX, 10),
    ] {
        let validity = Validity {
            valid_from: start,
            expires_at: end,
        };
        assert!(!validity.current(now));
    }
    let full = Validity {
        valid_from: 0,
        expires_at: MAX_UNIX_SECONDS,
    };
    assert!(full.current(0));
    assert!(full.current(MAX_UNIX_SECONDS - 1));
    assert!(!full.current(MAX_UNIX_SECONDS));
}

fn requirement(encryption: ExternalEncryption) -> Requirement {
    Requirement {
        message: scope(),
        owner_generation: Generation(8),
        encryption,
    }
}

fn confirmed(requirement: Requirement) -> Option<Capability> {
    Some(Capability::Confirmed {
        requirement,
        validity: WINDOW,
    })
}

#[test]
fn only_exact_mandatory_ome_rights_with_current_confirmation_pass() {
    for (rights, other) in [
        (OmeEncryptOnly, OmeDoNotForward),
        (OmeDoNotForward, OmeEncryptOnly),
    ] {
        let required = requirement(rights);
        let check =
            |route, now| actor(11).check_encryption(required, confirmed(required), route, now);
        for now in [10, 19] {
            assert_eq!(check(Mandatory(rights), now), Ok(rights));
        }
        for now in [9, 20, i64::MAX] {
            assert_eq!(
                check(Mandatory(rights), now),
                Err(InteropDenial::Unavailable)
            );
        }
        for route in [
            Route::Plaintext,
            Route::AllowPlaintextFallback,
            Mandatory(other),
            Mandatory(PurviewTemplate),
            Mandatory(Unknown),
        ] {
            assert_eq!(check(route, 10), Err(InteropDenial::Downgrade));
        }
    }
}

#[test]
fn unsupported_and_unavailable_both_stop_delivery_even_on_retry() {
    for rights in [PurviewTemplate, Unknown] {
        let required = requirement(rights);
        for cap in [None, confirmed(required)] {
            assert_eq!(
                actor(11).check_encryption(required, cap, Mandatory(rights), 10),
                Err(InteropDenial::Unsupported)
            );
        }
    }
    let required = requirement(OmeDoNotForward);
    for route in [
        Mandatory(OmeDoNotForward),
        Route::Plaintext,
        Route::AllowPlaintextFallback,
    ] {
        let check = |cap| actor(11).check_encryption(required, cap, route, 10);
        assert_eq!(
            check(Some(Capability::Unsupported)),
            Err(InteropDenial::Unsupported)
        );
        for cap in [
            None,
            Some(Capability::Unavailable),
            confirmed(requirement(OmeEncryptOnly)),
        ] {
            assert_eq!(check(cap), Err(InteropDenial::Unavailable));
        }
    }
}

#[test]
fn confirmation_cannot_move_between_messages_users_or_generations() {
    let required = requirement(OmeEncryptOnly);
    let check = |cap| actor(11).check_encryption(required, cap, Mandatory(OmeEncryptOnly), 10);
    for message in other_scopes() {
        assert_eq!(
            check(confirmed(Requirement {
                message,
                ..required
            })),
            Err(InteropDenial::Unavailable)
        );
    }
    let stale = Requirement {
        owner_generation: Generation(7),
        ..required
    };
    assert_eq!(check(confirmed(stale)), Err(InteropDenial::Unavailable));
    for invalid in [
        stale,
        Requirement {
            owner_generation: Generation(0),
            ..required
        },
        Requirement {
            message: Scope {
                owner_id: id(17),
                ..scope()
            },
            ..required
        },
    ] {
        assert_eq!(
            actor(11).check_encryption(invalid, confirmed(invalid), Mandatory(OmeEncryptOnly), 10),
            Err(InteropDenial::Forbidden)
        );
    }
}

fn evidence() -> Evidence {
    Evidence {
        scope: scope(),
        context_digest: Digest([23; 32]),
        validity: WINDOW,
    }
}

fn policy() -> EvidencePolicy {
    EvidencePolicy {
        evidence: evidence(),
        withdrawn: false,
        approval_id: 24,
        approver_id: id(25),
    }
}

fn approval() -> Approval {
    Approval {
        id: 24,
        approver_id: id(25),
        actor_id: id(26),
        actor_generation: Generation(8),
        evidence: evidence(),
        action: Review,
        validity: Validity {
            valid_from: 12,
            expires_at: 18,
        },
        state: ApprovalState::Approved,
    }
}

fn review(policy: &EvidencePolicy, approval: &Approval, now: i64) -> Result<(), EvidenceDenial> {
    actor(26).check_evidence(policy.evidence, Review, Some(policy), Some(approval), now)
}

#[test]
fn matching_records_cannot_authorize_invalid_or_foreign_scope() {
    for target in [
        Scope {
            tenant_id: 0,
            ..scope()
        },
        Scope {
            tenant_id: -1,
            ..scope()
        },
        Scope {
            tenant_id: 8,
            ..scope()
        },
        Scope {
            object_id: 0,
            ..scope()
        },
        Scope {
            object_id: -1,
            ..scope()
        },
        Scope {
            generation: Generation(0),
            ..scope()
        },
    ] {
        let required = Requirement {
            message: target,
            ..requirement(OmeEncryptOnly)
        };
        assert_eq!(
            actor(11).check_encryption(
                required,
                confirmed(required),
                Mandatory(OmeEncryptOnly),
                12
            ),
            Err(InteropDenial::Forbidden)
        );
        let mut policy = policy();
        policy.evidence.scope = target;
        let approval = Approval {
            evidence: policy.evidence,
            ..approval()
        };
        assert_eq!(
            actor(26).check_evidence(policy.evidence, Review, Some(&policy), Some(&approval), 12),
            Err(EvidenceDenial::Forbidden)
        );
    }
}

#[test]
fn owner_and_reviewer_have_separate_per_action_approvals() {
    for (user, action) in [(11, Record), (11, Withdraw), (26, Review)] {
        let approval = Approval {
            actor_id: id(user),
            action,
            ..approval()
        };
        let check = |requested| {
            actor(user).check_evidence(evidence(), requested, Some(&policy()), Some(&approval), 12)
        };
        assert_eq!(check(action), Ok(()));
        for other in [Review, Record, Withdraw] {
            if action != other {
                assert!(check(other).is_err());
            }
        }
    }
    for (user, action) in [(11, Review), (26, Record), (26, Withdraw)] {
        let approval = Approval {
            actor_id: id(user),
            action,
            ..approval()
        };
        assert_eq!(
            actor(user).check_evidence(evidence(), action, Some(&policy()), Some(&approval), 12),
            Err(EvidenceDenial::Forbidden)
        );
    }
}

#[test]
fn approval_cannot_move_between_targets_or_evidence_contexts() {
    for scope in other_scopes() {
        let target = Evidence {
            scope,
            ..evidence()
        };
        assert_eq!(
            actor(26).check_evidence(target, Review, Some(&policy()), Some(&approval()), 12),
            Err(EvidenceDenial::Forbidden)
        );
        let mut changed = approval();
        changed.evidence = target;
        assert_eq!(
            review(&policy(), &changed, 12),
            Err(EvidenceDenial::NotApproved)
        );
    }
    let mut changed = policy();
    changed.evidence.context_digest = Digest([24; 32]);
    assert_eq!(
        actor(26).check_evidence(
            changed.evidence,
            Review,
            Some(&policy()),
            Some(&approval()),
            12
        ),
        Err(EvidenceDenial::Forbidden)
    );
    assert_eq!(
        review(&changed, &approval(), 12),
        Err(EvidenceDenial::NotApproved)
    );
    changed.evidence.context_digest = Digest([0; 32]);
    let empty = Approval {
        evidence: changed.evidence,
        ..approval()
    };
    assert_eq!(review(&changed, &empty, 12), Err(EvidenceDenial::Forbidden));
    let mut extended = policy();
    extended.evidence.validity.expires_at += 1;
    assert_eq!(
        review(&extended, &approval(), 12),
        Err(EvidenceDenial::NotApproved)
    );
}

#[test]
fn approval_requires_live_independent_signoff_for_the_exact_grantee() {
    assert_eq!(
        actor(26).check_evidence(evidence(), Review, None, Some(&approval()), 12),
        Err(EvidenceDenial::Forbidden)
    );
    assert_eq!(
        actor(26).check_evidence(evidence(), Review, Some(&policy()), None, 12),
        Err(EvidenceDenial::NotApproved)
    );
    let good = approval();
    for bad in [
        Approval { id: 27, ..good },
        Approval {
            approver_id: id(27),
            ..good
        },
        Approval {
            actor_id: id(27),
            ..good
        },
        Approval {
            actor_generation: Generation(0),
            ..good
        },
        Approval {
            actor_generation: Generation(9),
            ..good
        },
        Approval {
            action: Withdraw,
            ..good
        },
        Approval {
            state: ApprovalState::Pending,
            ..good
        },
        Approval {
            state: ApprovalState::Denied,
            ..good
        },
        Approval {
            state: ApprovalState::Revoked,
            ..good
        },
    ] {
        assert_eq!(
            review(&policy(), &bad, 12),
            Err(EvidenceDenial::NotApproved)
        );
    }
    for (approval_id, approver_id) in [(0, id(25)), (-1, id(25)), (24, id(26))] {
        let policy = EvidencePolicy {
            approval_id,
            approver_id,
            ..policy()
        };
        let bad = Approval {
            id: approval_id,
            approver_id,
            ..good
        };
        assert_eq!(review(&policy, &bad, 12), Err(EvidenceDenial::NotApproved));
    }
}

#[test]
fn both_deadlines_and_withdrawal_apply_on_every_access() {
    let mut policy = policy();
    for grant in [
        approval(),
        Approval {
            validity: Validity {
                valid_from: 1,
                expires_at: 30,
            },
            ..approval()
        },
    ] {
        let start = grant.validity.valid_from.max(WINDOW.valid_from);
        let end = grant.validity.expires_at.min(WINDOW.expires_at);
        assert_eq!(
            review(&policy, &grant, start - 1),
            Err(EvidenceDenial::NotCurrent)
        );
        assert_eq!(review(&policy, &grant, start), Ok(()));
        assert_eq!(review(&policy, &grant, end - 1), Ok(()));
        assert_eq!(
            review(&policy, &grant, end),
            Err(EvidenceDenial::NotCurrent)
        );
    }
    policy.withdrawn = true;
    assert_eq!(
        review(&policy, &approval(), 12),
        Err(EvidenceDenial::NotCurrent)
    );
}

#[test]
fn diagnostics_omit_identity_scope_and_evidence() {
    assert_eq!(format!("{:?}", scope()), "Scope { .. }");
    assert_eq!(format!("{:?}", policy()), "EvidencePolicy { .. }");
    assert_eq!(format!("{:?}", policy().evidence), "Evidence { .. }");
    assert_eq!(format!("{:?}", approval()), "Approval { .. }");
    let required = requirement(OmeDoNotForward);
    assert_eq!(
        format!("{required:?}"),
        "Requirement { encryption: OmeDoNotForward, .. }"
    );
    assert_eq!(
        format!("{:?}", confirmed(required)),
        "Some(Capability { .. })"
    );
}
