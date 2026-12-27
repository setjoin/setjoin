//! Preflight all outgoing effects of one authorized transport rule together.
//! Resolve identities, group expansion, suppression and approval on the server.
//! Never take the trigger chain or budget evidence from message headers.
//!
//! Serialize evaluation per tenant and reserve the returned charge atomically
//! with enqueue. Propagate the returned chain on every resulting branch.
//! This module neither submits mail nor persists or authorizes a reservation.
#![forbid(unsafe_code)]

pub const WINDOW_SECONDS: i64 = 3_600;
pub const MAX_HOPS: usize = 10;
pub const MAX_ACTIONS: usize = 20;
pub const MAX_DELIVERIES_PER_TRIGGER: usize = 500;
/// Each reservation consumes at least one delivery, bounding the history scan.
pub const MAX_DELIVERIES_PER_HOUR: usize = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trigger {
    pub tenant_id: i64,
    pub rule_id: i64,
}

impl Trigger {
    fn valid(self) -> bool {
        self.tenant_id > 0 && self.rule_id > 0
    }
}

/// Shared across action kinds. Zero disables sending at that scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub per_rule: usize,
    pub per_sender: usize,
    pub per_tenant: usize,
}

/// Counts are expanded envelope deliveries, including repeated destinations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Include forwards and blind copies in the same redirect budget.
    Redirect(usize),
    /// Notifications to third parties only. Callers must never map a
    /// sender-directed notification to `Notify`. Use [Action::AutoReply]
    /// for each such response so suppression applies after expansion.
    Notify(usize),
    ModeratorApproval(usize),
    Bounce,
    AutoReply,
}

pub struct Attempt<'a> {
    pub trigger: Trigger,
    /// Stable server digest of the canonical original envelope sender across
    /// all rules. Reject null senders and unavailable identities with all zeros.
    pub sender_key: [u8; 32],
    /// Complete trusted ancestry, oldest first. Only an original has Some(&[]).
    pub previous: Option<&'a [Trigger]>,
    pub actions: &'a [Action],
    pub bulk_message: bool,
    /// Set for automated mail, delivery reports and response suppression.
    pub suppress_responses: bool,
    /// Only supply after verifying live approval for this exact redirect plan.
    pub bulk_redirect_approval: Option<Trigger>,
}

/// One committed or reserved batch. Keep sender keys out of diagnostics.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Charge {
    pub trigger: Trigger,
    pub sender_key: [u8; 32],
    pub at: i64,
    pub deliveries: usize,
}

#[must_use]
pub struct Admission {
    pub charge: Charge,
    pub chain: Vec<Trigger>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    InvalidScope,
    InvalidLimits,
    InvalidChain,
    HopLimit,
    RuleLoop,
    InvalidActions,
    ResponseSuppressed,
    BulkRedirectNotApproved,
    InvalidHistory,
    RuleLimit,
    SenderLimit,
    TenantLimit,
    Capacity,
}

/// Evaluate at a trusted Unix second. Include the tenant's complete history
/// for (now - WINDOW_SECONDS, now], including pending reservations. Pass None
/// on an incomplete read and Some(&[]) only for a verified empty window.
pub fn evaluate(
    attempt: &Attempt<'_>,
    limits: Limits,
    history: Option<&[Charge]>,
    now: i64,
) -> Result<Admission, Denial> {
    if !attempt.trigger.valid()
        || attempt.sender_key == [0; 32]
        || !(0..=253_402_300_799).contains(&now)
    {
        return Err(Denial::InvalidScope);
    }
    if limits.per_rule > MAX_DELIVERIES_PER_HOUR
        || limits.per_sender > MAX_DELIVERIES_PER_HOUR
        || limits.per_tenant > MAX_DELIVERIES_PER_HOUR
    {
        return Err(Denial::InvalidLimits);
    }
    let previous = attempt.previous.ok_or(Denial::InvalidChain)?;
    if previous.len() >= MAX_HOPS {
        return Err(Denial::HopLimit);
    }
    for (index, &trigger) in previous.iter().enumerate() {
        if !trigger.valid() {
            return Err(Denial::InvalidChain);
        }
        if trigger == attempt.trigger || previous.iter().take(index).any(|&prior| prior == trigger)
        {
            return Err(Denial::RuleLoop);
        }
    }
    let charge = Charge {
        trigger: attempt.trigger,
        sender_key: attempt.sender_key,
        at: now,
        deliveries: attempt.deliveries()?,
    };
    check_budget(charge, limits, history.ok_or(Denial::InvalidHistory)?)?;

    let mut chain = Vec::new();
    chain
        .try_reserve_exact(MAX_HOPS)
        .map_err(|_| Denial::Capacity)?;
    chain.extend_from_slice(previous);
    chain.push(attempt.trigger);
    Ok(Admission { charge, chain })
}

impl Attempt<'_> {
    fn deliveries(&self) -> Result<usize, Denial> {
        if self.actions.is_empty() || self.actions.len() > MAX_ACTIONS {
            return Err(Denial::InvalidActions);
        }
        let mut total = 0usize;
        let mut redirects = 0usize;
        for &action in self.actions {
            let count = match action {
                Action::Redirect(n) => {
                    redirects = redirects.checked_add(n).ok_or(Denial::InvalidActions)?;
                    n
                }
                // Notify excludes the original sender and bypasses response suppression.
                Action::Notify(n) => n,
                Action::Bounce | Action::AutoReply | Action::ModeratorApproval(_)
                    if self.bulk_message || self.suppress_responses =>
                {
                    return Err(Denial::ResponseSuppressed);
                }
                Action::ModeratorApproval(n) => n,
                Action::Bounce | Action::AutoReply => 1,
            };
            total = total
                .checked_add(count)
                .filter(|&sum| count > 0 && sum <= MAX_DELIVERIES_PER_TRIGGER)
                .ok_or(Denial::InvalidActions)?;
        }
        // Splitting a redirect across several actions cannot avoid approval.
        if redirects > 0
            && (self.bulk_message || redirects > 1)
            && self.bulk_redirect_approval != Some(self.trigger)
        {
            return Err(Denial::BulkRedirectNotApproved);
        }
        Ok(total)
    }
}

fn check_budget(next: Charge, mut remaining: Limits, history: &[Charge]) -> Result<(), Denial> {
    if history.len() > MAX_DELIVERIES_PER_HOUR {
        return Err(Denial::InvalidHistory);
    }
    for prior in history.iter().chain([&next]) {
        if !prior.trigger.valid()
            || prior.trigger.tenant_id != next.trigger.tenant_id
            || prior.sender_key == [0; 32]
            || !(0..=next.at).contains(&prior.at)
            || !(1..=MAX_DELIVERIES_PER_TRIGGER).contains(&prior.deliveries)
        {
            return Err(Denial::InvalidHistory);
        }
        let age = next
            .at
            .checked_sub(prior.at)
            .ok_or(Denial::InvalidHistory)?;
        if age >= WINDOW_SECONDS {
            continue;
        }
        if prior.trigger == next.trigger {
            remaining.per_rule = remaining
                .per_rule
                .checked_sub(prior.deliveries)
                .ok_or(Denial::RuleLimit)?;
        }
        if prior.sender_key == next.sender_key {
            remaining.per_sender = remaining
                .per_sender
                .checked_sub(prior.deliveries)
                .ok_or(Denial::SenderLimit)?;
        }
        remaining.per_tenant = remaining
            .per_tenant
            .checked_sub(prior.deliveries)
            .ok_or(Denial::TenantLimit)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;
    use Denial::*;

    const NOW: i64 = 1_700_000_000;
    const RULE: Trigger = Trigger {
        tenant_id: 7,
        rule_id: 11,
    };
    const OTHER: Trigger = Trigger {
        rule_id: 12,
        ..RULE
    };
    const LIMITS: Limits = Limits {
        per_rule: 10,
        per_sender: 8,
        per_tenant: 20,
    };

    fn attempt(actions: &[Action]) -> Attempt<'_> {
        Attempt {
            trigger: RULE,
            sender_key: [1; 32],
            previous: Some(&[]),
            actions,
            bulk_message: false,
            suppress_responses: false,
            bulk_redirect_approval: None,
        }
    }

    fn check(request: &Attempt<'_>, history: &[Charge]) -> Result<Admission, Denial> {
        evaluate(request, LIMITS, Some(history), NOW)
    }

    #[test]
    fn every_delivery_consumes_the_same_budget_across_actions() {
        let batch = attempt(&[
            Redirect(1),
            Notify(2),
            Bounce,
            AutoReply,
            ModeratorApproval(3),
        ]);
        let admitted = check(&batch, &[]).unwrap();
        assert_eq!(admitted.charge.deliveries, 8);
        assert_eq!(admitted.charge.at, NOW);
        assert_eq!(admitted.charge.sender_key, batch.sender_key);
        assert_eq!(admitted.charge.trigger, RULE);
        for action in [
            Redirect(1),
            Notify(1),
            Bounce,
            AutoReply,
            ModeratorApproval(1),
        ] {
            let mut request = attempt(std::slice::from_ref(&action));
            request.trigger = OTHER;
            assert_eq!(check(&request, &[admitted.charge]).err(), Some(SenderLimit));
        }
    }

    #[test]
    fn changing_sender_cannot_reset_rule_and_changing_both_cannot_reset_tenant() {
        let mut request = attempt(&[Notify(5)]);
        let first = check(&request, &[]).unwrap().charge;
        request.sender_key = [2; 32];
        let second = check(&request, &[first]).unwrap().charge;
        request.actions = &[Bounce];
        assert_eq!(check(&request, &[first, second]).err(), Some(RuleLimit));

        request.trigger = OTHER;
        request.actions = &[ModeratorApproval(5)];
        request.sender_key = [3; 32];
        let third = check(&request, &[first, second]).unwrap().charge;
        request.sender_key = [4; 32];
        let fourth = check(&request, &[first, second, third]).unwrap().charge;
        request.trigger.rule_id = 13;
        request.sender_key = [5; 32];
        request.actions = &[AutoReply];
        assert_eq!(
            check(&request, &[first, second, third, fourth]).err(),
            Some(TenantLimit)
        );
    }

    #[test]
    fn rolling_window_expires_only_at_the_exact_boundary() {
        let request = attempt(&[Notify(8)]);
        let mut prior = check(&request, &[]).unwrap().charge;
        prior.at = NOW - WINDOW_SECONDS + 1;
        assert_eq!(check(&request, &[prior]).err(), Some(RuleLimit));
        prior.at = NOW - WINDOW_SECONDS;
        assert!(check(&request, &[prior]).is_ok());
    }

    #[test]
    fn redirects_require_scoped_approval_even_when_split() {
        let mut request = attempt(&[Redirect(1)]);
        assert!(check(&request, &[]).is_ok());
        request.bulk_message = true;
        assert_eq!(check(&request, &[]).err(), Some(BulkRedirectNotApproved));
        request.bulk_redirect_approval = Some(RULE);
        assert!(check(&request, &[]).is_ok());

        request.bulk_message = false;
        request.actions = &[Redirect(1), Notify(1), Redirect(1)];
        for approval in [
            None,
            Some(OTHER),
            Some(Trigger {
                tenant_id: 8,
                ..RULE
            }),
        ] {
            request.bulk_redirect_approval = approval;
            assert_eq!(check(&request, &[]).err(), Some(BulkRedirectNotApproved));
        }
        request.bulk_redirect_approval = Some(RULE);
        assert_eq!(check(&request, &[]).unwrap().charge.deliveries, 3);
        request.actions = &[Redirect(9)];
        assert_eq!(check(&request, &[]).err(), Some(SenderLimit));
        request.bulk_redirect_approval = None;
        assert_eq!(check(&request, &[]).err(), Some(BulkRedirectNotApproved));
    }

    #[test]
    fn sender_notifications_require_response_suppression_after_expansion() {
        let mut request = attempt(&[Notify(1)]);
        request.suppress_responses = true;
        assert_eq!(check(&request, &[]).unwrap().charge.deliveries, 1);
        request.actions = &[Notify(1), AutoReply];
        assert_eq!(check(&request, &[]).err(), Some(ResponseSuppressed));
        request.suppress_responses = false;
        request.bulk_message = true;
        assert_eq!(check(&request, &[]).err(), Some(ResponseSuppressed));
    }

    #[test]
    fn bulk_approval_cannot_override_response_suppression() {
        for response in [AutoReply, Bounce, ModeratorApproval(1)] {
            let actions = [Redirect(1), response];
            let mut request = attempt(&actions);
            request.bulk_redirect_approval = Some(RULE);
            request.suppress_responses = true;
            assert_eq!(check(&request, &[]).err(), Some(ResponseSuppressed));
            request.suppress_responses = false;
            request.bulk_message = true;
            assert_eq!(check(&request, &[]).err(), Some(ResponseSuppressed));
        }
    }

    #[test]
    fn trigger_chain_blocks_direct_indirect_and_preexisting_cycles() {
        let first = check(&attempt(&[AutoReply]), &[]).unwrap();
        assert_eq!(first.chain, [RULE]);
        let mut request = attempt(&[ModeratorApproval(1)]);
        request.previous = Some(&first.chain);
        assert_eq!(check(&request, &[]).err(), Some(RuleLoop));
        request.trigger = OTHER;
        let second = check(&request, &[first.charge]).unwrap();
        assert_eq!(second.chain, [RULE, OTHER]);
        let mut last = attempt(&[Redirect(2)]);
        last.bulk_redirect_approval = Some(RULE);
        last.previous = Some(&second.chain);
        assert_eq!(check(&last, &[]).err(), Some(RuleLoop));
        last.previous = Some(&[OTHER, OTHER]);
        assert_eq!(check(&last, &[]).err(), Some(RuleLoop));
    }

    #[test]
    fn ancestry_must_be_complete_valid_and_bounded() {
        let mut request = attempt(&[AutoReply]);
        request.previous = None;
        assert_eq!(check(&request, &[]).err(), Some(InvalidChain));
        request.previous = Some(&[Trigger { rule_id: 0, ..RULE }]);
        assert_eq!(check(&request, &[]).err(), Some(InvalidChain));
        let previous: Vec<_> = (1..MAX_HOPS)
            .map(|id| Trigger {
                rule_id: i64::try_from(id).unwrap(),
                ..RULE
            })
            .collect();
        request.previous = Some(&previous);
        let last = check(&request, &[]).unwrap();
        assert_eq!(last.chain.len(), MAX_HOPS);
        request.previous = Some(&last.chain);
        request.trigger = OTHER;
        assert_eq!(check(&request, &[]).err(), Some(HopLimit));
    }

    #[test]
    fn missing_malformed_or_cross_tenant_reservations_fail_closed() {
        let request = attempt(&[AutoReply]);
        assert_eq!(
            evaluate(&request, LIMITS, None, NOW).err(),
            Some(InvalidHistory)
        );
        let prior = check(&request, &[]).unwrap().charge;
        for bad in [
            Charge { at: -1, ..prior },
            Charge {
                at: NOW + 1,
                ..prior
            },
            Charge {
                trigger: Trigger {
                    tenant_id: 8,
                    ..RULE
                },
                ..prior
            },
            Charge {
                trigger: Trigger { rule_id: 0, ..RULE },
                ..prior
            },
            Charge {
                sender_key: [0; 32],
                ..prior
            },
            Charge {
                deliveries: 0,
                ..prior
            },
            Charge {
                deliveries: usize::MAX,
                ..prior
            },
        ] {
            assert_eq!(check(&request, &[bad]).err(), Some(InvalidHistory));
        }
        let oversized = vec![prior; MAX_DELIVERIES_PER_HOUR + 1];
        assert_eq!(check(&request, &oversized).err(), Some(InvalidHistory));
    }

    #[test]
    fn invalid_scope_time_and_limits_never_open_a_budget() {
        let mut request = attempt(&[AutoReply]);
        for now in [-1, i64::MAX] {
            assert_eq!(
                evaluate(&request, LIMITS, Some(&[]), now).err(),
                Some(InvalidScope)
            );
        }
        let mut limits = LIMITS;
        limits.per_sender = usize::MAX;
        assert_eq!(
            evaluate(&request, limits, Some(&[]), NOW).err(),
            Some(InvalidLimits)
        );
        limits.per_sender = 0;
        assert_eq!(
            evaluate(&request, limits, Some(&[]), NOW).err(),
            Some(SenderLimit)
        );
        request.trigger.rule_id = 0;
        assert_eq!(check(&request, &[]).err(), Some(InvalidScope));
        request.trigger = Trigger {
            tenant_id: -1,
            ..RULE
        };
        assert_eq!(check(&request, &[]).err(), Some(InvalidScope));
        request.trigger = RULE;
        request.sender_key = [0; 32];
        assert_eq!(check(&request, &[]).err(), Some(InvalidScope));
    }

    #[test]
    fn empty_oversized_and_overflowing_batches_are_rejected_whole() {
        for actions in [
            &[][..],
            &[AutoReply; MAX_ACTIONS + 1],
            &[Notify(0)],
            &[Redirect(0)],
            &[Bounce, ModeratorApproval(0)],
            &[Notify(MAX_DELIVERIES_PER_TRIGGER), AutoReply],
            &[Bounce, Notify(usize::MAX)],
            &[Redirect(1), Redirect(usize::MAX)],
        ] {
            assert_eq!(check(&attempt(actions), &[]).err(), Some(InvalidActions));
        }
    }
}
