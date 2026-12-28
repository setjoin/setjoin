//! Each reached threshold requires its designated reviewer in order.
//! Recheck the full vote history against live grants before release.

use setjoin_approvals::erp_approval_policy_engine::{
    evaluate, Approval, Denial, Outcome, Policy, PolicyKey, Request, Scope, Tier,
};
use setjoin_contracts::ids::{ActorId, Generation, InvalidId, MailboxId, ReferenceId};

fn purchase() -> Result<(Request, [Tier; 4]), InvalidId> {
    let scope = Scope {
        tenant_id: 11,
        mailbox_id: MailboxId::new(22)?,
        company_id: 33,
    };
    let request = Request {
        policy: PolicyKey {
            scope,
            policy_id: ReferenceId::new(44)?,
            generation: Generation(1),
            currency: *b"USD",
        },
        request_id: ReferenceId::new(55)?,
        requester: ActorId::new(66)?,
        amount_minor: 100_000,
        revoked: false,
    };
    let tier = |from_minor, approver| Tier {
        from_minor,
        scope,
        approver,
        revoked: false,
    };
    let tiers = [
        tier(0, ActorId::new(101)?),
        tier(10_000, ActorId::new(102)?),
        tier(100_000, ActorId::new(103)?),
        tier(500_000, ActorId::new(104)?),
    ];
    Ok((request, tiers))
}

fn policy(request: Request, tiers: &[Tier]) -> Policy<'_> {
    Policy {
        key: request.policy,
        tiers,
        revoked: false,
    }
}

fn votes(request: Request, tiers: [Tier; 4]) -> [Approval; 4] {
    tiers.map(|tier| Approval {
        request,
        approver: tier.approver,
        revoked: false,
    })
}

fn pending(completed: usize) -> Outcome {
    Outcome::Pending {
        completed,
        required: 3,
    }
}

#[test]
fn three_stage_quorum_rejects_skips_and_duplicate_votes() -> Result<(), InvalidId> {
    let (request, tiers) = purchase()?;
    let policy = policy(request, &tiers);
    let check = |history: &[Approval]| evaluate(policy.key.scope, &policy, &request, history);
    let [manager, finance, director, executive] = votes(request, tiers);
    let invalid = Err(Denial::InvalidApproval);

    assert_eq!(check(&[]), Ok(pending(0)));
    assert_eq!(check(&[manager]), Ok(pending(1)));
    assert_eq!(check(&[manager, manager]), invalid);
    assert_eq!(check(&[manager, director]), invalid);
    assert_eq!(check(&[manager, finance]), Ok(pending(2)));
    for substitute in [manager, finance, executive] {
        assert_eq!(check(&[manager, finance, substitute]), invalid);
    }
    assert_eq!(check(&[manager, finance, director]), Ok(Outcome::Approved));
    assert_eq!(check(&[manager, finance, director, manager]), invalid);
    Ok(())
}

#[test]
fn revocation_blocks_pending_review_and_release_after_quorum() -> Result<(), InvalidId> {
    let (request, tiers) = purchase()?;
    let scope = request.policy.scope;
    let policy = policy(request, &tiers);
    let approvals = votes(request, tiers);
    let cancelled = Request {
        revoked: true,
        ..request
    };
    let suspended = Policy {
        revoked: true,
        ..policy
    };

    for (completed, expected) in [(2, pending(2)), (3, Outcome::Approved)] {
        let history = &approvals[..completed];
        assert_eq!(evaluate(scope, &policy, &request, history), Ok(expected));
        let revoked = Err(Denial::Revoked);
        assert_eq!(evaluate(scope, &suspended, &request, history), revoked);
        assert_eq!(evaluate(scope, &policy, &cancelled, history), revoked);

        for index in 0..completed {
            let mut withdrawn = approvals;
            withdrawn[index].revoked = true;
            assert_eq!(
                evaluate(scope, &policy, &request, &withdrawn[..completed]),
                revoked,
                "withdrawn vote at stage {} after {completed} votes",
                index + 1
            );
        }
        for index in 0..tiers.len() {
            let mut grants = tiers;
            grants[index].revoked = true;
            let changed = Policy {
                tiers: &grants,
                ..policy
            };
            // The fourth grant is outside this purchase's required stages.
            assert_eq!(
                evaluate(scope, &changed, &request, history),
                if index == 3 { Ok(expected) } else { revoked },
                "revoked grant at stage {} after {completed} votes",
                index + 1
            );
        }
    }
    Ok(())
}
