//! The host resolves delegation before building the tier schedule. Exercise the
//! resulting reviewer identities and the evidence checked before ERP writeback.

use setjoin_approvals::{
    erp_approval_policy_engine::{
        evaluate, Approval, Denial, Outcome, Policy, PolicyKey, Request, Scope, Tier,
    },
    governance::{self, Column, Permission},
};
use setjoin_contracts::{
    erp_contracts::{CompanyTxScope, SuiteApp},
    ids::{ActorId, Digest, Generation, InvalidId, MailboxId, OperationId, ReferenceId},
};

const FINANCE_FLOOR: i64 = 10_000;

fn purchase(amount_minor: i64) -> Result<(Request, [Tier; 2]), InvalidId> {
    let buyer = CompanyTxScope::new(11, 22, 33)?;
    let scope = Scope {
        tenant_id: buyer.tenant_id.get(),
        company_id: buyer.company_id.get(),
        mailbox_id: MailboxId::new(44)?,
    };
    let request = Request {
        policy: PolicyKey {
            scope,
            policy_id: ReferenceId::new(55)?,
            generation: Generation(3),
            currency: *b"USD",
        },
        request_id: ReferenceId::new(66)?,
        requester: buyer.actor,
        amount_minor,
        revoked: false,
    };
    let delegate = Tier {
        scope,
        approver: ActorId::new(77)?,
        from_minor: 0,
        revoked: false,
    };
    let finance = Tier {
        approver: ActorId::new(88)?,
        from_minor: FINANCE_FLOOR,
        ..delegate
    };
    Ok((request, [delegate, finance]))
}

fn policy(request: Request, tiers: &[Tier]) -> Policy<'_> {
    Policy {
        key: request.policy,
        tiers,
        revoked: false,
    }
}

fn vote(request: Request, approver: ActorId) -> Approval {
    Approval {
        request,
        approver,
        revoked: false,
    }
}

#[test]
fn delegation_covers_only_the_named_reviewer_and_one_tier() -> Result<(), InvalidId> {
    let delegator = ActorId::new(70)?;
    let onward_delegate = ActorId::new(79)?;
    for amount in [FINANCE_FLOOR - 1, FINANCE_FLOOR, FINANCE_FLOOR + 1] {
        let (request, tiers) = purchase(amount)?;
        let live = policy(request, &tiers);
        let check = |votes: &[Approval]| evaluate(live.key.scope, &live, &request, votes);
        let [delegate, finance] = tiers.map(|tier| vote(request, tier.approver));
        for actor in [delegator, onward_delegate] {
            assert_eq!(check(&[vote(request, actor)]), Err(Denial::InvalidApproval));
        }
        if amount < FINANCE_FLOOR {
            assert_eq!(check(&[delegate]), Ok(Outcome::Approved));
            assert_eq!(check(&[delegate, finance]), Err(Denial::InvalidApproval));
        } else {
            assert_eq!(
                check(&[delegate]),
                Ok(Outcome::Pending {
                    completed: 1,
                    required: 2,
                })
            );
            assert_eq!(check(&[delegate, delegate]), Err(Denial::InvalidApproval));
            assert_eq!(check(&[delegate, finance]), Ok(Outcome::Approved));
        }
    }
    Ok(())
}

#[test]
fn delegation_cannot_collapse_two_reviewers_or_enable_self_approval() -> Result<(), InvalidId> {
    let (request, tiers) = purchase(FINANCE_FLOOR)?;
    let check = |schedule: &[Tier], votes: &[Approval]| {
        evaluate(
            request.policy.scope,
            &policy(request, schedule),
            &request,
            votes,
        )
    };
    let mut overlapping = tiers;
    overlapping[0].approver = tiers[1].approver;
    assert_eq!(check(&overlapping, &[]), Err(Denial::InvalidPolicy));

    let votes = tiers.map(|tier| vote(request, tier.approver));
    for index in 0..2 {
        let mut assigned = tiers;
        assigned[index].approver = request.requester;
        assert_eq!(check(&assigned, &[]), Err(Denial::SelfApproval));

        let mut forged = votes;
        forged[index] = vote(request, request.requester);
        assert_eq!(check(&tiers, &forged), Err(Denial::SelfApproval));
    }
    assert_eq!(check(&tiers, &votes), Ok(Outcome::Approved));
    Ok(())
}

#[test]
fn scope_precedes_revocation_and_revocation_precedes_self_approval() -> Result<(), InvalidId> {
    let (request, tiers) = purchase(FINANCE_FLOOR)?;
    let scope = request.policy.scope;
    let live = policy(request, &tiers);
    let own = vote(request, request.requester);
    let check = |policy: &Policy<'_>, order: &Request, attempt: Approval| {
        evaluate(scope, policy, order, &[attempt])
    };
    assert_eq!(check(&live, &request, own), Err(Denial::SelfApproval));
    let suspended = Policy {
        revoked: true,
        ..live
    };
    let cancelled = Request {
        revoked: true,
        ..request
    };
    let mut withdrawn = Approval {
        revoked: true,
        ..own
    };
    let mut grants = tiers;
    grants[1].revoked = true;
    let revoked = Err(Denial::Revoked);
    assert_eq!(check(&suspended, &request, own), revoked);
    assert_eq!(check(&live, &cancelled, own), revoked);
    assert_eq!(check(&live, &request, withdrawn), revoked);
    assert_eq!(check(&policy(request, &grants), &request, own), revoked);

    withdrawn.request.policy.scope.company_id += 1;
    assert_eq!(
        check(&suspended, &cancelled, withdrawn),
        Err(Denial::ScopeMismatch)
    );
    Ok(())
}

#[test]
fn replacing_a_delegate_invalidates_even_the_unchanged_finance_vote() -> Result<(), InvalidId> {
    let (request, mut tiers) = purchase(FINANCE_FLOOR)?;
    let scope = request.policy.scope;
    let original = tiers.map(|tier| vote(request, tier.approver));
    assert_eq!(
        evaluate(scope, &policy(request, &tiers), &request, &original),
        Ok(Outcome::Approved)
    );
    tiers[0].revoked = true;
    assert_eq!(
        evaluate(scope, &policy(request, &tiers), &request, &original),
        Err(Denial::Revoked)
    );

    let mut renewed = request;
    renewed.policy.generation = Generation(4);
    tiers[0].revoked = false;
    tiers[0].approver = ActorId::new(99)?;
    let live = policy(renewed, &tiers);
    let [delegate, finance] = tiers.map(|tier| vote(renewed, tier.approver));
    assert_eq!(
        evaluate(scope, &live, &request, &original),
        Err(Denial::InvalidRequest)
    );
    assert_eq!(
        evaluate(scope, &live, &renewed, &[delegate, original[1]]),
        Err(Denial::InvalidApproval)
    );
    assert_eq!(
        evaluate(scope, &live, &renewed, &[delegate, finance]),
        Ok(Outcome::Approved)
    );
    Ok(())
}

#[test]
fn delegated_writeback_rechecks_audit_evidence_deterministically() -> Result<(), InvalidId> {
    let (request, tiers) = purchase(FINANCE_FLOOR - 1)?;
    let live = policy(request, &tiers);
    let delegate = vote(request, tiers[0].approver);
    let action = governance::Request {
        scope: governance::Scope {
            tenant_id: live.key.scope.tenant_id,
            owner: request.requester,
            generation: live.key.generation,
        },
        requester: request.requester,
        operation: OperationId([1; 16]),
        payload_digest: Digest([2; 32]),
        effect: governance::Effect::Act,
        processing: governance::Processing::OnDevice,
    };
    let validity = governance::Validity {
        valid_from: 10,
        expires_at: 30,
        revoked: false,
    };
    let grants = [Permission::Read, Permission::Act].map(|permission| governance::Grant {
        request: action,
        permission,
        validity,
    });
    let permissions = governance::Evidence {
        scope: action.scope,
        app: SuiteApp::Approvals.as_str(),
        platform: "web",
        version: "1.0",
        workflow: "purchase",
        column: Column::Permissions,
        receipt: ReferenceId::new(101)?,
        digest: Digest([3; 32]),
        validity,
    };
    let history = governance::Evidence {
        column: Column::History,
        receipt: ReferenceId::new(102)?,
        digest: Digest([4; 32]),
        ..permissions
    };
    let reviewed = [permissions, history];
    let decision = governance::Approval {
        request: action,
        reviewed: &reviewed,
        human_approver: Some(delegate.approver),
        audit_reason: "Verified purchase amount and delegated authority",
        validity,
    };
    let check = |approval: &governance::Approval<'_>, evidence: &[governance::Evidence<'_>]| {
        governance::authorize(&action, &grants, Some(approval), evidence, 20)
    };
    let missing_reason = governance::Approval {
        audit_reason: "",
        ..decision
    };
    // The delegate's affirmative vote cannot supply a missing write grant.
    assert_eq!(
        evaluate(live.key.scope, &live, &request, &[delegate]),
        Ok(Outcome::Approved)
    );
    assert_eq!(
        governance::authorize(&action, &grants[..1], Some(&decision), &reviewed, 20),
        Err(governance::Denial::MissingGrant(Permission::Act))
    );

    let altered = governance::Evidence {
        digest: Digest([5; 32]),
        ..history
    };
    for (receipts, changed) in [
        (reviewed, [permissions, altered]),
        ([history, permissions], [altered, permissions]),
    ] {
        assert_eq!(check(&decision, &receipts), Ok(()));
        assert_eq!(
            check(&missing_reason, &receipts),
            Err(governance::Denial::InvalidReason)
        );
        assert_eq!(
            check(&decision, &changed),
            Err(governance::Denial::DigestMismatch)
        );
        assert_eq!(check(&decision, &receipts), Ok(()));
    }
    Ok(())
}
