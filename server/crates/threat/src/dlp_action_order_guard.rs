//! Stage B preflight for a direct owner's pending message. Load the effective
//! policy independently of the classifier. Only a successful delivery check
//! clears this gate. The writer must recheck live authority and state in the
//! transaction that records the disposition, before any enqueue or delivery.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId, MessageId};
use std::fmt;

// Same inventory and priority bounds as transport policy admission.
pub const MAX_RULES: usize = 100;
const PRIORITY_SLOTS: usize = 101;

/// Increasing enforcement strength. Priority only breaks ties.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Action {
    Allow,
    Audit,
    Quarantine,
    Block,
}

/// Server identities for one immutable message and effective policy revision.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub owner_id: ActorId,
    pub mailbox_id: MailboxId,
    pub generation: Generation,
    pub message_id: MessageId,
    pub policy_id: i64,
    pub policy_generation: Generation,
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Pending,
    Quarantined,
    /// Includes queue handoff, partial delivery and completed delivery.
    DeliveryStarted,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub binding: Binding,
    pub state: State,
    /// Independent count of all applicable rules, including misses.
    pub rule_count: usize,
}

#[derive(Clone, Copy)]
pub struct Rule {
    pub binding: Binding,
    pub rule_id: i64,
    pub rule_version: Option<i64>,
    pub priority: i32,
    pub action: Action,
}

/// One result per rule. Timeouts, errors and skipped predicates are unknown.
#[derive(Clone, Copy)]
pub struct Finding {
    pub binding: Binding,
    pub rule_id: i64,
    pub rule_version: Option<i64>,
    pub matched: Option<bool>,
}

/// Load only from a committed DLP audit record for the winning rule.
pub struct AuditReceipt {
    pub binding: Binding,
    pub rule_id: i64,
    pub rule_version: i64,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidBinding,
    NotPending,
    IncompleteInventory,
    InvalidRuleId,
    InvalidVersion,
    InvalidPriority,
    DuplicatePriority,
    IncompleteScan,
    NoMatch,
    Blocked,
    QuarantineRequired,
    AuditRequired,
    AuditMismatch,
}

/// A classification alone never clears delivery.
#[must_use]
#[derive(Eq, PartialEq)]
pub struct Decision {
    snapshot: Snapshot,
    action: Action,
    rule_id: i64,
    rule_version: i64,
}

impl fmt::Debug for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decision")
            .field("action", &self.action)
            .finish_non_exhaustive()
    }
}

impl Decision {
    pub fn action(&self) -> Action {
        self.action
    }

    /// Winning ID and version for the writer. Keep both out of diagnostics.
    pub fn winning_rule(&self) -> (i64, i64) {
        (self.rule_id, self.rule_version)
    }

    /// Use the live row immediately before delivery. Quarantine is terminal
    /// here, even after persistence. Release needs independent authorization.
    pub fn check_delivery(
        self,
        live: &Snapshot,
        audit: Option<&AuditReceipt>,
    ) -> Result<(), Denial> {
        if live.state != State::Pending {
            return Err(Denial::NotPending);
        }
        if *live != self.snapshot {
            return Err(Denial::InvalidBinding);
        }
        match self.action {
            Action::Block => Err(Denial::Blocked),
            Action::Quarantine => Err(Denial::QuarantineRequired),
            Action::Audit | Action::Allow => match audit {
                None if self.action == Action::Allow => Ok(()),
                None => Err(Denial::AuditRequired),
                Some(row)
                    if row.binding == live.binding
                        && row.action == self.action
                        && row.rule_id == self.rule_id
                        && row.rule_version == self.rule_version =>
                {
                    Ok(())
                }
                Some(_) => Err(Denial::AuditMismatch),
            },
        }
    }
}

/// Supply sealed principals from the same live admission and server-side
/// evidence only. Never derive the inventory or its size from the findings.
pub fn evaluate(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    live: &Snapshot,
    rules: &[Rule],
    findings: &[Finding],
) -> Result<Decision, Denial> {
    let access = Access {
        tenant_id: user.domain_id(),
        user: (user.user(), user.generation()),
        mailbox_actor: (mailbox.actor(), mailbox.generation()),
        mailbox_id: mailbox.mailbox(),
        direct_owner: user.has_entitlement("mail")
            && mailbox.authority().is_owner()
            && !user.is_guest()
            && user.impersonator().is_none()
            && mailbox.impersonator().is_none()
            && user.agent_grant_id().is_none()
            && mailbox.agent_grant_id().is_none(),
    };
    access.resolve(live, rules, findings)
}

// Private projection keeps callers from supplying their own authority.
struct Access {
    tenant_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    mailbox_id: MailboxId,
    direct_owner: bool,
}

impl Access {
    fn resolve(
        &self,
        live: &Snapshot,
        rules: &[Rule],
        findings: &[Finding],
    ) -> Result<Decision, Denial> {
        let binding = live.binding;
        if binding.tenant_id <= 0
            || binding.generation.0 == 0
            || binding.policy_id <= 0
            || binding.policy_generation.0 == 0
        {
            return Err(Denial::InvalidBinding);
        }
        if !self.direct_owner
            || self.tenant_id != Some(binding.tenant_id)
            || self.user != (binding.owner_id, binding.generation)
            || self.mailbox_actor != self.user
            || self.mailbox_id != binding.mailbox_id
        {
            return Err(Denial::Forbidden);
        }
        if live.state != State::Pending {
            return Err(Denial::NotPending);
        }
        if !(1..=MAX_RULES).contains(&live.rule_count) || rules.len() != live.rule_count {
            return Err(Denial::IncompleteInventory);
        }
        if findings.len() != live.rule_count {
            return Err(Denial::IncompleteScan);
        }

        let mut ordered = [None; PRIORITY_SLOTS];
        for (index, rule) in rules.iter().enumerate() {
            if rule.binding != binding {
                return Err(Denial::InvalidBinding);
            }
            if rule.rule_id <= 0 || rules.iter().take(index).any(|r| r.rule_id == rule.rule_id) {
                return Err(Denial::InvalidRuleId);
            }
            let version = rule
                .rule_version
                .filter(|v| *v > 0)
                .ok_or(Denial::InvalidVersion)?;
            let slot = usize::try_from(rule.priority)
                .ok()
                .and_then(|p| ordered.get_mut(p))
                .ok_or(Denial::InvalidPriority)?;
            if slot.replace((rule, version)).is_some() {
                return Err(Denial::DuplicatePriority);
            }
        }

        // Equal counts and unique policy IDs require exactly one finding per
        // rule. Check misses and all remaining rows even after a block.
        let mut winner: Option<Decision> = None;
        for (rule, version) in ordered.into_iter().flatten() {
            let finding = findings
                .iter()
                .find(|f| f.rule_id == rule.rule_id)
                .ok_or(Denial::IncompleteScan)?;
            if finding.binding != binding {
                return Err(Denial::InvalidBinding);
            }
            if finding.rule_version != Some(version) {
                return Err(Denial::InvalidVersion);
            }
            if finding.matched.ok_or(Denial::IncompleteScan)?
                && winner.as_ref().is_none_or(|best| rule.action > best.action)
            {
                winner = Some(Decision {
                    snapshot: *live,
                    action: rule.action,
                    rule_id: rule.rule_id,
                    rule_version: version,
                });
            }
        }
        winner.ok_or(Denial::NoMatch)
    }
}

#[cfg(test)]
mod tests {
    use super::{Action::*, Denial::*, *};

    fn binding() -> Binding {
        Binding {
            tenant_id: 17,
            owner_id: ActorId::new(23).unwrap(),
            mailbox_id: MailboxId::new(29).unwrap(),
            generation: Generation(31),
            message_id: MessageId::new(37).unwrap(),
            policy_id: 41,
            policy_generation: Generation(43),
        }
    }

    fn access() -> Access {
        let b = binding();
        Access {
            tenant_id: Some(b.tenant_id),
            user: (b.owner_id, b.generation),
            mailbox_actor: (b.owner_id, b.generation),
            mailbox_id: b.mailbox_id,
            direct_owner: true,
        }
    }

    fn pending(rule_count: usize) -> Snapshot {
        Snapshot {
            binding: binding(),
            state: State::Pending,
            rule_count,
        }
    }

    fn rule(priority: i32, action: Action) -> Rule {
        Rule {
            binding: binding(),
            rule_id: i64::from(priority) + 1,
            rule_version: Some(i64::from(priority) + 7),
            priority,
            action,
        }
    }

    fn hit(rule: Rule) -> Finding {
        Finding {
            binding: rule.binding,
            rule_id: rule.rule_id,
            rule_version: rule.rule_version,
            matched: Some(true),
        }
    }

    fn resolve(rules: &[Rule], findings: &[Finding]) -> Result<Decision, Denial> {
        access().resolve(&pending(rules.len()), rules, findings)
    }

    fn decision(action: Action) -> Decision {
        let r = rule(0, action);
        resolve(&[r], &[hit(r)]).unwrap()
    }

    fn receipt() -> AuditReceipt {
        AuditReceipt {
            binding: binding(),
            action: Audit,
            rule_id: 1,
            rule_version: 7,
        }
    }

    #[test]
    fn severity_dominates_priority_and_input_order_for_every_pair() {
        let actions = [Allow, Audit, Quarantine, Block];
        for (i, first) in actions.into_iter().enumerate() {
            for (j, last) in actions.into_iter().enumerate() {
                let a = rule(0, first);
                let b = rule(100, last);
                let expected = if i >= j {
                    (first, (1, 7))
                } else {
                    (last, (101, 107))
                };
                for rules in [[a, b], [b, a]] {
                    for findings in [[hit(a), hit(b)], [hit(b), hit(a)]] {
                        let winner = resolve(&rules, &findings).unwrap();
                        assert_eq!((winner.action(), winner.winning_rule()), expected);
                    }
                }
            }
        }
    }

    #[test]
    fn only_explicit_hits_contribute_and_no_match_never_defaults_to_allow() {
        let rules = [
            rule(10, Allow),
            rule(20, Quarantine),
            rule(30, Block),
            rule(40, Audit),
        ];
        let mut findings = rules.map(hit);
        for expected in [Block, Quarantine, Audit, Allow] {
            let winner = resolve(&rules, &findings).unwrap();
            assert_eq!(winner.action(), expected);
            for (r, f) in rules.iter().zip(&mut findings) {
                if r.action == expected {
                    f.matched = Some(false);
                }
            }
        }
        assert_eq!(resolve(&rules, &findings), Err(NoMatch));
    }

    #[test]
    fn bounds_apply_to_inventory_before_matching() {
        let mut rules: Vec<_> = (0..100).map(|i| rule(i, Allow)).collect();
        let mut findings: Vec<_> = rules.iter().copied().map(hit).collect();
        assert_eq!(resolve(&[], &[]), Err(IncompleteInventory));
        assert_eq!(resolve(&rules, &findings).unwrap().winning_rule(), (1, 7));
        rules.push(rule(100, Block));
        findings.push(hit(rule(100, Block)));
        assert_eq!(resolve(&rules, &findings), Err(IncompleteInventory));
        for count in [0, 2, usize::MAX] {
            assert_eq!(
                access().resolve(&pending(count), &rules[..1], &findings[..1]),
                Err(IncompleteInventory)
            );
        }
    }

    #[test]
    fn missing_extra_duplicate_unknown_and_failed_results_cannot_hide_a_rule() {
        let rules = [rule(0, Allow), rule(1, Block)];
        let [a, b] = rules.map(hit);
        for findings in [
            &[][..],
            &[a][..],
            &[a, b, a][..],
            &[a, a][..],
            &[a, hit(rule(2, Allow))][..],
        ] {
            assert_eq!(resolve(&rules, findings), Err(IncompleteScan));
        }
        let unknown = Finding { matched: None, ..b };
        assert_eq!(resolve(&rules, &[a, unknown]), Err(IncompleteScan));
        let rules = [rule(0, Block), rule(1, Allow)];
        assert_eq!(resolve(&rules, &[a, unknown]), Err(IncompleteScan));
    }

    #[test]
    fn even_a_miss_after_block_requires_a_positive_current_rule_version() {
        let first = rule(0, Block);
        let last = rule(1, Allow);
        let miss = Finding {
            matched: Some(false),
            ..hit(last)
        };
        for version in [None, Some(i64::MIN), Some(-1), Some(0)] {
            let invalid = Rule {
                rule_version: version,
                ..last
            };
            assert_eq!(
                resolve(&[first, invalid], &[hit(first), miss]),
                Err(InvalidVersion)
            );
        }
        for version in [None, Some(-1), Some(0), Some(7), Some(9)] {
            let stale = Finding {
                rule_version: version,
                ..miss
            };
            assert_eq!(
                resolve(&[first, last], &[hit(first), stale]),
                Err(InvalidVersion)
            );
        }
        for value in [1, i64::MAX] {
            let r = Rule {
                rule_version: Some(value),
                rule_id: value,
                ..last
            };
            assert_eq!(
                resolve(&[r], &[hit(r)]).unwrap().winning_rule(),
                (value, value)
            );
        }
    }

    #[test]
    fn invalid_ids_and_priorities_or_duplicate_slots_reject_the_entire_policy() {
        let a = rule(0, Block);
        let b = rule(100, Allow);
        let miss = Finding {
            matched: Some(false),
            ..hit(b)
        };
        for rule_id in [i64::MIN, -1, 0, a.rule_id] {
            let bad = Rule { rule_id, ..b };
            assert_eq!(resolve(&[a, bad], &[hit(a), miss]), Err(InvalidRuleId));
        }
        for priority in [i32::MIN, -1, 101, i32::MAX] {
            let bad = Rule { priority, ..b };
            assert_eq!(resolve(&[a, bad], &[hit(a), miss]), Err(InvalidPriority));
        }
        for action in [Block, Allow] {
            let duplicate = Rule {
                priority: a.priority,
                action,
                ..b
            };
            for rules in [[a, duplicate], [duplicate, a]] {
                assert_eq!(resolve(&rules, &[hit(a), miss]), Err(DuplicatePriority));
            }
        }
    }

    #[test]
    fn require_same_direct_owner_tenant_mailbox_and_generation() {
        let b = binding();
        let other = ActorId::new(99).unwrap();
        let stale = (b.owner_id, Generation(30));
        let r = rule(0, Allow);
        for auth in [
            Access {
                direct_owner: false,
                ..access()
            },
            Access {
                tenant_id: None,
                ..access()
            },
            Access {
                tenant_id: Some(18),
                ..access()
            },
            Access {
                user: (other, b.generation),
                ..access()
            },
            Access {
                mailbox_actor: (other, b.generation),
                ..access()
            },
            Access {
                user: stale,
                ..access()
            },
            Access {
                mailbox_actor: stale,
                ..access()
            },
            Access {
                user: stale,
                mailbox_actor: stale,
                ..access()
            },
            Access {
                mailbox_id: MailboxId::new(30).unwrap(),
                ..access()
            },
        ] {
            assert_eq!(auth.resolve(&pending(1), &[r], &[hit(r)]), Err(Forbidden));
        }
    }

    #[test]
    fn zero_generations_and_nonpositive_ids_fail_even_if_all_sources_agree() {
        let b = binding();
        for id in [i64::MIN, -1, 0] {
            assert!(ActorId::new(id).is_err());
            assert!(MailboxId::new(id).is_err());
            assert!(MessageId::new(id).is_err());
            for binding in [
                Binding { tenant_id: id, ..b },
                Binding { policy_id: id, ..b },
                Binding {
                    generation: Generation(0),
                    ..b
                },
                Binding {
                    policy_generation: Generation(0),
                    ..b
                },
            ] {
                let auth = Access {
                    tenant_id: Some(binding.tenant_id),
                    user: (binding.owner_id, binding.generation),
                    mailbox_actor: (binding.owner_id, binding.generation),
                    ..access()
                };
                let live = Snapshot {
                    binding,
                    ..pending(1)
                };
                let r = Rule {
                    binding,
                    ..rule(0, Allow)
                };
                assert_eq!(auth.resolve(&live, &[r], &[hit(r)]), Err(InvalidBinding));
            }
        }
    }

    #[test]
    fn scope_is_checked_on_policy_results_receipt_and_delivery() {
        let b = binding();
        let r = rule(0, Allow);
        for binding in [
            Binding { tenant_id: 18, ..b },
            Binding {
                owner_id: ActorId::new(24).unwrap(),
                ..b
            },
            Binding {
                mailbox_id: MailboxId::new(30).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(32),
                ..b
            },
            Binding {
                message_id: MessageId::new(38).unwrap(),
                ..b
            },
            Binding { policy_id: 42, ..b },
            Binding {
                policy_generation: Generation(44),
                ..b
            },
        ] {
            let foreign = Rule { binding, ..r };
            assert_eq!(resolve(&[foreign], &[hit(r)]), Err(InvalidBinding));
            assert_eq!(resolve(&[r], &[hit(foreign)]), Err(InvalidBinding));
            let changed = Snapshot {
                binding,
                ..pending(1)
            };
            assert_eq!(
                decision(Allow).check_delivery(&changed, None),
                Err(InvalidBinding)
            );
            let row = AuditReceipt {
                binding,
                ..receipt()
            };
            assert_eq!(
                decision(Audit).check_delivery(&pending(1), Some(&row)),
                Err(AuditMismatch)
            );
        }
        assert_eq!(
            decision(Allow).check_delivery(&pending(2), None),
            Err(InvalidBinding)
        );
    }

    #[test]
    fn quarantine_and_block_never_clear_delivery_even_with_a_receipt() {
        let live = pending(1);
        for audit in [None, Some(&receipt())] {
            assert_eq!(decision(Block).check_delivery(&live, audit), Err(Blocked));
            assert_eq!(
                decision(Quarantine).check_delivery(&live, audit),
                Err(QuarantineRequired)
            );
        }
        let r = rule(0, Allow);
        for state in [State::Quarantined, State::DeliveryStarted, State::Unknown] {
            let changed = Snapshot { state, ..live };
            assert_eq!(access().resolve(&changed, &[r], &[hit(r)]), Err(NotPending));
            assert_eq!(
                decision(Allow).check_delivery(&changed, None),
                Err(NotPending)
            );
        }
    }

    #[test]
    fn only_explicit_allow_or_exactly_audited_action_can_clear_delivery() {
        let live = pending(1);
        assert_eq!(decision(Allow).check_delivery(&live, None), Ok(()));
        let allowed = AuditReceipt {
            action: Allow,
            ..receipt()
        };
        assert_eq!(
            decision(Allow).check_delivery(&live, Some(&allowed)),
            Ok(())
        );
        assert_eq!(
            decision(Allow).check_delivery(&live, Some(&receipt())),
            Err(AuditMismatch)
        );
        assert_eq!(
            decision(Audit).check_delivery(&live, Some(&receipt())),
            Ok(())
        );
        assert_eq!(
            decision(Audit).check_delivery(&live, None),
            Err(AuditRequired)
        );
        for row in [
            AuditReceipt {
                action: Allow,
                ..receipt()
            },
            AuditReceipt {
                rule_id: 2,
                ..receipt()
            },
            AuditReceipt {
                rule_version: 8,
                ..receipt()
            },
        ] {
            assert_eq!(
                decision(Audit).check_delivery(&live, Some(&row)),
                Err(AuditMismatch)
            );
        }
    }

    #[test]
    fn debug_omits_scope_and_rule_details() {
        assert_eq!(format!("{:?}", binding()), "Binding([redacted])");
        assert_eq!(
            format!("{:?}", decision(Block)),
            "Decision { action: Block, .. }"
        );
    }
}
