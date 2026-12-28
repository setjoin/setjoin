//! Recheck a purchase against the current policy before each decision and release.
//! Expiry is a host precondition. A reissued purchase gets a fresh request ID here.

use setjoin_approvals::erp_approval_policy_engine::{
    evaluate, Approval, Denial, Outcome, Policy, PolicyKey, Request, Scope, Tier,
};
use setjoin_contracts::ids::{ActorId, Generation, InvalidId, MailboxId, ReferenceId};

fn purchase(amount_minor: i64) -> Result<(Request, [Tier; 3]), InvalidId> {
    let scope = Scope {
        tenant_id: 11,
        mailbox_id: MailboxId::new(22)?,
        company_id: 33,
    };
    let request = Request {
        policy: PolicyKey {
            scope,
            policy_id: ReferenceId::new(44)?,
            generation: Generation(7),
            currency: *b"USD",
        },
        request_id: ReferenceId::new(55)?,
        requester: ActorId::new(66)?,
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
        tier(0, ActorId::new(101)?),
        tier(50_000, ActorId::new(102)?),
        tier(250_000, ActorId::new(103)?),
    ];
    Ok((request, tiers))
}

fn policy(key: PolicyKey, tiers: &[Tier]) -> Policy<'_> {
    Policy {
        key,
        tiers,
        revoked: false,
    }
}

fn vote(request: Request, tier: Tier) -> Approval {
    Approval {
        request,
        approver: tier.approver,
        revoked: false,
    }
}

#[test]
fn ordered_review_is_deterministic_across_retries_and_rejected_votes() -> Result<(), InvalidId> {
    let (request, tiers) = purchase(250_000)?;
    let live = policy(request.policy, &tiers);
    let check = |votes: &[Approval]| evaluate(live.key.scope, &live, &request, votes);
    let [manager, finance, director] = tiers.map(|tier| vote(request, tier));
    let mut history = Vec::new();
    let attempts = [(director, manager), (manager, finance), (finance, director)];
    for (completed, (rejected, next)) in attempts.into_iter().enumerate() {
        let pending = Ok(Outcome::Pending {
            completed,
            required: 3,
        });
        assert_eq!(check(&history), pending);
        let mut attempted = history.clone();
        attempted.push(rejected);
        assert_eq!(check(&attempted), Err(Denial::InvalidApproval));
        assert_eq!(check(&history), pending);
        history.push(next);
    }
    assert_eq!(check(&history), Ok(Outcome::Approved));
    history.swap(1, 2);
    assert_eq!(check(&history), Err(Denial::InvalidApproval));
    history.swap(1, 2);
    assert_eq!(check(&history), Ok(Outcome::Approved));
    Ok(())
}

#[test]
fn scope_mismatch_precedes_revocation_even_outside_the_required_prefix() -> Result<(), InvalidId> {
    let (request, tiers) = purchase(49_999)?;
    let scope = request.policy.scope;
    let live = policy(request.policy, &tiers);
    let first = vote(request, tiers[0]);
    assert_eq!(
        evaluate(scope, &live, &request, &[first]),
        Ok(Outcome::Approved)
    );

    for foreign in [
        Scope {
            tenant_id: 12,
            ..scope
        },
        Scope {
            mailbox_id: MailboxId::new(23)?,
            ..scope
        },
        Scope {
            company_id: 34,
            ..scope
        },
    ] {
        let denied = Err(Denial::ScopeMismatch);
        assert_eq!(evaluate(foreign, &live, &request, &[first]), denied);
        let mut other = request;
        other.policy.scope = foreign;
        other.revoked = true;
        assert_eq!(evaluate(scope, &live, &other, &[]), denied);
        let mut replaced = policy(other.policy, &tiers);
        replaced.revoked = true;
        assert_eq!(evaluate(scope, &replaced, &request, &[]), denied);

        let mut mixed = tiers;
        mixed[2].scope = foreign;
        let misconfigured = policy(request.policy, &mixed);
        assert_eq!(evaluate(scope, &misconfigured, &request, &[first]), denied);
        let mut extra = vote(other, tiers[1]);
        extra.revoked = true;
        assert_eq!(evaluate(scope, &live, &request, &[first, extra]), denied);
    }
    Ok(())
}

#[test]
fn reissue_after_expiry_requires_fresh_votes_even_at_the_same_amount() -> Result<(), InvalidId> {
    let (original, tiers) = purchase(50_000)?;
    let live = policy(original.policy, &tiers);
    let check =
        |request: &Request, votes: &[Approval]| evaluate(live.key.scope, &live, request, votes);
    let [first, second, _] = tiers.map(|tier| vote(original, tier));
    assert_eq!(check(&original, &[first, second]), Ok(Outcome::Approved));

    let renewed = Request {
        // A comparison narrowed to 32 bits would accept the old votes.
        request_id: ReferenceId::new(original.request_id.get() + (1_i64 << 32))?,
        ..original
    };
    let fresh = vote(renewed, tiers[0]);
    let final_vote = vote(renewed, tiers[1]);
    assert_eq!(
        check(&renewed, &[first, second]),
        Err(Denial::InvalidApproval)
    );
    assert_eq!(
        check(&renewed, &[fresh]),
        Ok(Outcome::Pending {
            completed: 1,
            required: 2
        })
    );
    assert_eq!(
        check(&renewed, &[fresh, second]),
        Err(Denial::InvalidApproval)
    );
    let withdrawn = Approval {
        revoked: true,
        ..second
    };
    assert_eq!(check(&renewed, &[fresh, withdrawn]), Err(Denial::Revoked));
    assert_eq!(check(&renewed, &[fresh, final_vote]), Ok(Outcome::Approved));
    Ok(())
}

#[test]
fn reinstating_a_revoked_policy_requires_a_new_review() -> Result<(), InvalidId> {
    let (request, tiers) = purchase(300_000)?;
    let scope = request.policy.scope;
    let votes = tiers.map(|tier| vote(request, tier));
    let mut live = policy(request.policy, &tiers);
    assert_eq!(
        evaluate(scope, &live, &request, &votes),
        Ok(Outcome::Approved)
    );

    let cancelled = Request {
        revoked: true,
        ..request
    };
    assert_eq!(
        evaluate(scope, &live, &cancelled, &votes),
        Err(Denial::Revoked)
    );
    let mut withdrawn = votes;
    withdrawn[0].revoked = true;
    assert_eq!(
        evaluate(scope, &live, &request, &withdrawn),
        Err(Denial::Revoked)
    );
    let mut grants = tiers;
    grants[2].revoked = true;
    let suspended = policy(request.policy, &grants);
    for history in [&votes[..1], &votes[..]] {
        assert_eq!(
            evaluate(scope, &suspended, &request, history),
            Err(Denial::Revoked)
        );
    }

    live.revoked = true;
    live.key.generation = Generation(8);
    assert_eq!(
        evaluate(scope, &live, &request, &votes),
        Err(Denial::Revoked)
    );
    live.revoked = false;
    live.key.generation = Generation(9);
    assert_eq!(
        evaluate(scope, &live, &request, &votes),
        Err(Denial::InvalidRequest)
    );
    let replacement = Request {
        policy: live.key,
        request_id: ReferenceId::new(57)?,
        ..request
    };
    let mut fresh = tiers.map(|tier| vote(replacement, tier));
    fresh[1].request.policy = request.policy;
    assert_eq!(
        evaluate(scope, &live, &replacement, &fresh),
        Err(Denial::InvalidApproval)
    );
    fresh[1] = vote(replacement, tiers[1]);
    assert_eq!(
        evaluate(scope, &live, &replacement, &fresh),
        Ok(Outcome::Approved)
    );
    Ok(())
}

#[test]
fn reaching_a_new_tier_checks_its_grant_before_self_approval() -> Result<(), InvalidId> {
    let (request, mut tiers) = purchase(249_999)?;
    tiers[2].approver = request.requester;
    tiers[2].revoked = true;
    let check = |tiers: &[Tier], order: Request| {
        let live = policy(request.policy, tiers);
        let votes = [vote(order, tiers[0]), vote(order, tiers[1])];
        evaluate(live.key.scope, &live, &order, &votes)
    };
    assert_eq!(check(&tiers, request), Ok(Outcome::Approved));
    let revised = Request {
        request_id: ReferenceId::new(58)?,
        amount_minor: 250_000,
        ..request
    };
    assert_eq!(check(&tiers, revised), Err(Denial::Revoked));
    tiers[2].revoked = false;
    assert_eq!(check(&tiers, revised), Err(Denial::SelfApproval));
    Ok(())
}

#[test]
fn extreme_amounts_and_generations_keep_their_full_width() -> Result<(), InvalidId> {
    let (mut request, mut tiers) = purchase(i64::MAX)?;
    request.policy.generation = Generation(u64::MAX);
    tiers[1].from_minor = i64::MAX - 1;
    tiers[2].from_minor = i64::MAX;
    let live = policy(request.policy, &tiers);
    let check = |order: &Request, votes: &[Approval]| evaluate(live.key.scope, &live, order, votes);
    for amount_minor in [i64::MIN, -1, 0] {
        let invalid = Request {
            amount_minor,
            ..request
        };
        assert_eq!(check(&invalid, &[]), Err(Denial::InvalidRequest));
    }
    for (amount_minor, required) in [(1, 1), (i64::MAX - 2, 1), (i64::MAX - 1, 2), (i64::MAX, 3)] {
        let order = Request {
            amount_minor,
            ..request
        };
        let votes = tiers.map(|tier| vote(order, tier));
        assert_eq!(check(&order, &votes[..required]), Ok(Outcome::Approved));
        assert_eq!(
            check(&order, &votes[..required - 1]),
            Ok(Outcome::Pending {
                completed: required - 1,
                required,
            })
        );
    }
    let mut stale = request;
    stale.policy.generation = Generation(u64::from(u32::MAX));
    assert_eq!(check(&stale, &[]), Err(Denial::InvalidRequest));
    let mut votes = tiers.map(|tier| vote(request, tier));
    votes[2].request.amount_minor -= 1;
    assert_eq!(check(&request, &votes), Err(Denial::InvalidApproval));
    Ok(())
}

#[test]
fn long_schedules_require_the_last_vote_and_reject_extras() -> Result<(), InvalidId> {
    let (request, _) = purchase(256)?;
    let scope = request.policy.scope;
    let mut tiers = Vec::new();
    let mut votes = Vec::new();
    for from_minor in 0..=256 {
        let tier = Tier {
            from_minor,
            scope,
            approver: ActorId::new(1_000 + from_minor)?,
            revoked: false,
        };
        tiers.push(tier);
        votes.push(vote(request, tier));
    }
    let live = policy(request.policy, &tiers);
    let check = |history: &[Approval]| evaluate(scope, &live, &request, history);
    assert_eq!(
        check(&votes[..256]),
        Ok(Outcome::Pending {
            completed: 256,
            required: 257
        })
    );
    assert_eq!(check(&votes), Ok(Outcome::Approved));
    votes.push(votes[0]);
    assert_eq!(check(&votes), Err(Denial::InvalidApproval));
    votes[257].revoked = true;
    assert_eq!(check(&votes), Err(Denial::Revoked));

    tiers[256].approver = tiers[0].approver;
    let malformed = policy(request.policy, &tiers);
    let small = Request {
        amount_minor: 1,
        ..request
    };
    let early = [vote(small, tiers[0]), vote(small, tiers[1])];
    assert_eq!(
        evaluate(scope, &malformed, &small, &early),
        Err(Denial::InvalidPolicy)
    );
    Ok(())
}
