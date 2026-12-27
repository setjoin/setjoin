//! Preflight a complete shared inbox rule replacement under the mailbox lock.
//! Keep one guard per server-issued binding across attempts. Rotate generation
//! after closure or loss of the guard. Recheck live grants, policy and holds
//! in the reducer before committing. No decision grants delivery authority.
#![forbid(unsafe_code)]

use crate::auto_forward_loop_guard as routing;
use crate::inbox_rule_quota::RulesQuota;
pub use crate::inbox_rule_quota::{Action, ExternalForwarding, InboxRule};
pub use crate::recoverable_items::Hold;
use setjoin_authz::principals::{MailboxAuthority, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_mime::header_folding_abuse_guard::validate_unfolded_value;

pub const MAX_RULES: usize = 100;
pub const MAX_EXTERNAL_TARGETS: usize = 100;
pub const MAX_ACTIONS_PER_RULE: usize = 20;
const MAX_NAME_BYTES: usize = 200;
const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub actor_id: ActorId,
    pub generation: Generation,
}

/// Inclusive limits. Zero external targets disables external forwarding even
/// under Allow. Block always wins, regardless of remaining capacity.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub max_rules: usize,
    pub max_external_targets: usize,
    pub external: ExternalForwarding,
    pub internal_domains: &'a [&'a str],
}

/// Trusted live evidence. Supply known holds and revocations even on partial
/// reads. Only an active actor, mailbox and grant establish Some(false).
/// Resolve aliases and groups to bare primary addresses before preflight.
/// Include only reachable downstream forwarding edges after source selection,
/// excluding the replaced rules. Keep duplicate deliveries in this expansion.
/// None means incomplete, never an empty graph.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub hold: Option<Hold>,
    pub revoked: Option<bool>,
    pub policy: Option<Policy<'a>>,
    pub primary_address: &'a str,
    pub downstream: Option<&'a [routing::Forward<'a>]>,
}

/// Internal codes only. Return a uniform refusal to untrusted callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Unavailable,
    LegalHold,
    Revoked,
    InvalidTime,
    InvalidPolicy,
    InvalidRule,
    RuleLimit,
    ExternalBlocked,
    ExternalTargetLimit,
    ForwardingLoop,
    HopLimit,
    TooManyForwards,
    AllocationFailed,
}

#[derive(Clone, Copy)]
struct Session<'a> {
    actor: ActorId,
    generation: Generation,
    domain: Option<i64>,
    mailbox: MailboxId,
    mailbox_actor: ActorId,
    mailbox_generation: Generation,
    authority: &'a MailboxAuthority,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Session<'_> {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if self.domain != Some(binding.tenant_id)
            || self.actor != binding.actor_id
            || self.generation != binding.generation
            || self.guest
            || self.impersonated
            || self.agent
            || self.mailbox != binding.mailbox_id
            || self.mailbox_actor != binding.actor_id
            || self.mailbox_generation != binding.generation
            || self.authority.is_owner()
            || !self.authority.can_mutate()
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct SharedInboxRuleCapGuard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
}

impl SharedInboxRuleCapGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
        })
    }

    /// Record lifecycle evidence without a clock or principal. Success here
    /// conveys no authority. A hold also takes precedence over prior revocation.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if matches!(live.hold, Some(Hold::Litigation | Hold::Discovery)) {
            self.terminal = Some(Denial::LegalHold);
        } else if self.terminal.is_none() && live.revoked == Some(true) {
            self.terminal = Some(Denial::Revoked);
        }
        self.terminal.map_or(Ok(()), Err)
    }

    /// Use fresh sealed principals for the same shared mailbox. Owner-only
    /// personal rules have a separate path. Send and read grants cannot edit.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: &Snapshot<'_>,
        rules: &[InboxRule<'_>],
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate_with(live, rules, now, || Session {
            actor: user.user(),
            generation: user.generation(),
            domain: user.domain_id(),
            mailbox: mailbox.mailbox(),
            mailbox_actor: mailbox.actor(),
            mailbox_generation: mailbox.generation(),
            authority: mailbox.authority(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
            agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
        })
    }

    fn evaluate_with<'a>(
        &mut self,
        live: &Snapshot<'_>,
        rules: &[InboxRule<'_>],
        now: i64,
        session: impl FnOnce() -> Session<'a>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        session().require_direct_user(self.binding)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if live.hold != Some(Hold::None) || live.revoked != Some(false) {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::Unavailable)?;
        if policy.tenant_id != self.binding.tenant_id
            || !(1..=MAX_RULES).contains(&policy.max_rules)
            || policy.max_external_targets > MAX_EXTERNAL_TARGETS
        {
            return Err(Denial::InvalidPolicy);
        }
        policy.check_rules(live, rules)?;
        self.last_now = now;
        Ok(())
    }
}

impl Policy<'_> {
    fn check_rules(&self, live: &Snapshot<'_>, rules: &[InboxRule<'_>]) -> Result<(), Denial> {
        if rules.len() > self.max_rules {
            return Err(Denial::RuleLimit);
        }
        let downstream = live.downstream.ok_or(Denial::Unavailable)?;
        if downstream.len() > routing::MAX_FORWARDS {
            return Err(Denial::TooManyForwards);
        }
        if downstream
            .iter()
            .any(|edge| edge.tenant_id != self.tenant_id)
        {
            return Err(Denial::Forbidden);
        }

        // Count the entire replacement, including disabled and shadowed rules.
        // Every expanded recipient is a separate action, even across duplicates.
        let mut edges = Vec::new();
        edges
            .try_reserve(downstream.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for edge in downstream {
            // Already effective. Never let an admin row suppress a proposed edge.
            edges.push(routing::Forward {
                source: routing::Source::User,
                ..*edge
            });
        }
        for rule in rules {
            validate_rule_header(rule)?;
            for action in rule.actions {
                let target = match action {
                    Action::Local(_) => continue,
                    Action::ForwardTo(to)
                    | Action::ForwardAsAttachmentTo(to)
                    | Action::RedirectTo(to) => *to,
                };
                if target.len() > 254 {
                    return Err(Denial::InvalidRule);
                }
                if edges.len() >= routing::MAX_FORWARDS {
                    return Err(Denial::TooManyForwards);
                }
                edges.try_reserve(1).map_err(|_| Denial::AllocationFailed)?;
                edges.push(routing::Forward {
                    tenant_id: self.tenant_id,
                    mailbox: live.primary_address,
                    target,
                    source: routing::Source::User,
                });
            }
            // Bound opaque payloads too. All strings visited by the UTF-16
            // size calculation have already passed their byte limits.
            if rule.estimate_bytes().map_err(|_| Denial::InvalidRule)? > RulesQuota::MAX_BYTES {
                return Err(Denial::InvalidRule);
            }
        }

        // The graph guard checks exact DNS domains, bare ASCII dot-atoms,
        // case-insensitive cycles and hop limits on every branch.
        let policy = routing::Policy {
            tenant_id: self.tenant_id,
            internal_domains: self.internal_domains,
            external: self.external,
            max_hops: routing::MAX_HOPS,
        };
        routing::evaluate(self.tenant_id, &policy, &edges)?;
        // Local-only replacements have no source edge for the graph to check.
        if edges.len() == downstream.len() && !self.valid_primary(live.primary_address) {
            return Err(Denial::InvalidRule);
        }
        // Charge the original edges before deduplication, including indirect exits.
        let mut external = 0usize;
        for edge in edges {
            let (_, domain) = edge.target.split_once('@').ok_or(Denial::InvalidRule)?;
            if !self.internal(domain) {
                external = external.checked_add(1).ok_or(Denial::ExternalTargetLimit)?;
                if external > self.max_external_targets {
                    return Err(Denial::ExternalTargetLimit);
                }
            }
        }
        Ok(())
    }

    fn internal(&self, domain: &str) -> bool {
        self.internal_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain))
    }

    // The routing check has already validated every accepted domain.
    fn valid_primary(&self, address: &str) -> bool {
        if address.len() > 254 {
            return false;
        }
        let Some((local, domain)) = address.split_once('@') else {
            return false;
        };
        self.internal(domain)
            && local.len() <= 64
            && local.split('.').all(|atom| {
                !atom.is_empty()
                    && atom
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
            })
    }
}

fn validate_rule_header(rule: &InboxRule<'_>) -> Result<(), Denial> {
    if !(1..=MAX_ACTIONS_PER_RULE).contains(&rule.actions.len())
        || rule.name.len() > MAX_NAME_BYTES
        || rule.name.trim_matches(' ').is_empty()
        || rule.name.chars().any(|c| c != ' ' && c.is_whitespace())
        || validate_unfolded_value(rule.name).is_err()
    {
        return Err(Denial::InvalidRule);
    }
    Ok(())
}

impl From<routing::Denial> for Denial {
    fn from(reason: routing::Denial) -> Self {
        use routing::Denial as Route;
        match reason {
            Route::InvalidScope => Self::Forbidden,
            Route::InvalidPolicy => Self::InvalidPolicy,
            Route::InvalidMailbox | Route::InvalidTarget => Self::InvalidRule,
            Route::ExternalBlocked => Self::ExternalBlocked,
            Route::ForwardingLoop => Self::ForwardingLoop,
            Route::HopLimit => Self::HopLimit,
            Route::TooManyForwards => Self::TooManyForwards,
            Route::AllocationFailed => Self::AllocationFailed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_authz::principals::DelegatePermission;

    const PRIMARY: &str = "Team@example.test";
    const LOCAL: &str = "staff@example.test";
    const OUTSIDE: &str = "user@sub.example.test";
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        max_rules: 2,
        max_external_targets: 1,
        external: ExternalForwarding::Allow,
        internal_domains: &["EXAMPLE.test"],
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(23456).expect("positive id"),
            actor_id: ActorId::new(34567).expect("positive id"),
            generation: Generation(4),
        }
    }

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: binding(),
            hold: Some(Hold::None),
            revoked: Some(false),
            policy: Some(POLICY),
            primary_address: PRIMARY,
            downstream: Some(&[]),
        }
    }

    fn session(authority: &MailboxAuthority) -> Session<'_> {
        let b = binding();
        Session {
            actor: b.actor_id,
            generation: b.generation,
            domain: Some(b.tenant_id),
            mailbox: b.mailbox_id,
            mailbox_actor: b.actor_id,
            mailbox_generation: b.generation,
            authority,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn rule<'a>(actions: &'a [Action<'a>]) -> InboxRule<'a> {
        InboxRule {
            name: "Shared inbox",
            enabled: true,
            priority: 1,
            stop_processing: false,
            conditions: &[],
            exceptions: &[],
            actions,
            overhead_bytes: 0,
        }
    }

    fn check(
        guard: &mut SharedInboxRuleCapGuard,
        snapshot: &Snapshot<'_>,
        rules: &[InboxRule<'_>],
        now: i64,
    ) -> Result<(), Denial> {
        let full = MailboxAuthority::Delegated([DelegatePermission::FullAccess].into());
        guard.evaluate_with(snapshot, rules, now, || session(&full))
    }

    #[test]
    fn only_matching_direct_full_access_can_edit() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                SharedInboxRuleCapGuard::new(invalid),
                Err(Denial::Forbidden)
            ));
        }
        let full = MailboxAuthority::Delegated([DelegatePermission::FullAccess].into());
        let direct = session(&full);
        assert_eq!(direct.require_direct_user(b), Ok(()));
        let other = ActorId::new(1).expect("positive id");
        for bad in [
            Session {
                actor: other,
                ..direct
            },
            Session {
                domain: None,
                ..direct
            },
            Session {
                domain: Some(8),
                ..direct
            },
            Session {
                generation: Generation(0),
                ..direct
            },
            Session {
                generation: Generation(5),
                ..direct
            },
            Session {
                mailbox: MailboxId::new(1).expect("positive id"),
                ..direct
            },
            Session {
                mailbox_actor: other,
                ..direct
            },
            Session {
                mailbox_generation: Generation(5),
                ..direct
            },
            Session {
                guest: true,
                ..direct
            },
            Session {
                impersonated: true,
                ..direct
            },
            Session {
                agent: true,
                ..direct
            },
        ] {
            assert_eq!(bad.require_direct_user(b), Err(Denial::Forbidden));
        }
        for authority in [
            MailboxAuthority::Owner,
            MailboxAuthority::Delegated(
                [
                    DelegatePermission::Read,
                    DelegatePermission::SendAs,
                    DelegatePermission::SendOnBehalf,
                ]
                .into(),
            ),
        ] {
            assert_eq!(
                session(&authority).require_direct_user(b),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn terminal_evidence_precedes_auth_clock_and_policy() -> Result<(), Denial> {
        for (hold, revoked, reason) in [
            (Hold::Litigation, Some(true), Denial::LegalHold),
            (Hold::Discovery, None, Denial::LegalHold),
            (Hold::None, Some(true), Denial::Revoked),
        ] {
            let mut guard = SharedInboxRuleCapGuard::new(binding())?;
            let snapshot = Snapshot {
                hold: Some(hold),
                revoked,
                policy: None,
                ..live()
            };
            assert_eq!(
                guard.evaluate_with(&snapshot, &[], -1, || panic!("unexpected auth")),
                Err(reason)
            );
            assert_eq!(guard.observe(&live()), Err(reason));
            assert_eq!(check(&mut guard, &live(), &[], -1), Err(reason));
            assert_eq!(check(&mut guard, &live(), &[], 1), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn clockless_observation_is_isolated_by_all_four_fields() -> Result<(), Denial> {
        let b = binding();
        let mut guard = SharedInboxRuleCapGuard::new(b)?;
        let revoked = Snapshot {
            revoked: Some(true),
            hold: None,
            ..live()
        };
        let held = Snapshot {
            hold: Some(Hold::Discovery),
            ..revoked
        };
        let foreign = [
            Binding { tenant_id: 8, ..b },
            Binding {
                mailbox_id: MailboxId::new(2).expect("positive id"),
                ..b
            },
            Binding {
                actor_id: ActorId::new(2).expect("positive id"),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(5),
                ..b
            },
        ];
        for binding in foreign {
            assert_eq!(
                guard.observe(&Snapshot { binding, ..held }),
                Err(Denial::Forbidden)
            );
        }
        check(&mut guard, &live(), &[], 5)?;
        assert_eq!(guard.observe(&revoked), Err(Denial::Revoked));
        for binding in foreign {
            assert_eq!(
                guard.observe(&Snapshot { binding, ..held }),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(guard.observe(&live()), Err(Denial::Revoked));
        assert_eq!(guard.observe(&held), Err(Denial::LegalHold));
        assert_eq!(guard.observe(&revoked), Err(Denial::LegalHold));
        Ok(())
    }

    #[test]
    fn invalid_policy_and_incomplete_reads_cannot_advance_clock() -> Result<(), Denial> {
        let mut guard = SharedInboxRuleCapGuard::new(binding())?;
        assert_eq!(
            check(&mut guard, &live(), &[], -1),
            Err(Denial::InvalidTime)
        );
        check(&mut guard, &live(), &[], 4)?;
        for policy in [
            Policy {
                tenant_id: 8,
                ..POLICY
            },
            Policy {
                max_rules: 0,
                ..POLICY
            },
            Policy {
                max_rules: MAX_RULES + 1,
                ..POLICY
            },
            Policy {
                max_external_targets: MAX_EXTERNAL_TARGETS + 1,
                ..POLICY
            },
            Policy {
                max_external_targets: usize::MAX,
                ..POLICY
            },
            Policy {
                internal_domains: &[],
                ..POLICY
            },
            Policy {
                internal_domains: &["0x8.0x80808"],
                ..POLICY
            },
        ] {
            let snapshot = Snapshot {
                policy: Some(policy),
                ..live()
            };
            assert_eq!(
                check(&mut guard, &snapshot, &[], MAX_TIME),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(guard.last_now, 4);
        }
        for snapshot in [
            Snapshot {
                hold: None,
                ..live()
            },
            Snapshot {
                revoked: None,
                ..live()
            },
            Snapshot {
                policy: None,
                ..live()
            },
            Snapshot {
                downstream: None,
                ..live()
            },
        ] {
            assert_eq!(
                check(&mut guard, &snapshot, &[], MAX_TIME),
                Err(Denial::Unavailable)
            );
        }
        for now in [3, i64::MAX] {
            assert_eq!(
                check(&mut guard, &live(), &[], now),
                Err(Denial::InvalidTime)
            );
        }
        check(&mut guard, &live(), &[], 4)?;
        check(&mut guard, &live(), &[], 5)
    }

    #[test]
    fn inclusive_caps_charge_all_rules_and_expanded_recipients() -> Result<(), Denial> {
        let mut guard = SharedInboxRuleCapGuard::new(binding())?;
        let local = rule(&[Action::Local(b"move")]);
        let forward = rule(&[
            Action::ForwardTo(LOCAL),
            Action::ForwardAsAttachmentTo(OUTSIDE),
        ]);
        let disabled = InboxRule {
            enabled: false,
            ..rule(&[Action::RedirectTo(OUTSIDE)])
        };
        check(&mut guard, &live(), &[local, forward], 1)?;
        assert_eq!(
            check(&mut guard, &live(), &[local, local, disabled], 1),
            Err(Denial::RuleLimit)
        );
        assert_eq!(
            check(&mut guard, &live(), &[forward, disabled], 1),
            Err(Denial::ExternalTargetLimit)
        );
        let excess = [Action::ForwardTo(LOCAL); MAX_ACTIONS_PER_RULE + 1];
        assert_eq!(
            check(&mut guard, &live(), &[rule(&excess)], 1),
            Err(Denial::InvalidRule)
        );
        let zero = Snapshot {
            policy: Some(Policy {
                max_external_targets: 0,
                ..POLICY
            }),
            ..live()
        };
        check(&mut guard, &zero, &[rule(&[Action::RedirectTo(LOCAL)])], 1)?;
        assert_eq!(
            check(&mut guard, &zero, &[forward], 1),
            Err(Denial::ExternalTargetLimit)
        );
        let ceiling = Snapshot {
            policy: Some(Policy {
                max_rules: MAX_RULES,
                max_external_targets: MAX_EXTERNAL_TARGETS,
                ..POLICY
            }),
            ..live()
        };
        check(&mut guard, &ceiling, &[forward; MAX_RULES], 1)
    }

    #[test]
    fn local_only_rules_require_valid_source_and_bounded_payloads() -> Result<(), Denial> {
        let mut guard = SharedInboxRuleCapGuard::new(binding())?;
        let local = rule(&[Action::Local(b"move")]);
        for primary_address in [
            "",
            OUTSIDE,
            "a..b@example.test",
            "a\u{c}@example.test",
            "x\u{3164}@example.test",
        ] {
            let snapshot = Snapshot {
                primary_address,
                ..live()
            };
            assert_eq!(
                check(&mut guard, &snapshot, &[local], 1),
                Err(Denial::InvalidRule)
            );
        }
        let long = "x".repeat(MAX_NAME_BYTES + 1);
        for item in [
            rule(&[]),
            InboxRule {
                name: "  ",
                ..local
            },
            InboxRule {
                name: &long,
                ..local
            },
            InboxRule {
                overhead_bytes: RulesQuota::MAX_BYTES,
                ..local
            },
            InboxRule {
                overhead_bytes: u64::MAX,
                ..local
            },
        ] {
            assert_eq!(
                check(&mut guard, &live(), &[item], 1),
                Err(Denial::InvalidRule)
            );
        }
        assert_eq!(guard.last_now, 0);
        check(&mut guard, &live(), &[local], 0)
    }

    #[test]
    fn every_action_obeys_external_blocks_and_loop_checks() -> Result<(), Denial> {
        let mut guard = SharedInboxRuleCapGuard::new(binding())?;
        let blocked = Snapshot {
            policy: Some(Policy {
                external: ExternalForwarding::Block,
                ..POLICY
            }),
            ..live()
        };
        for (target, reason) in [
            (OUTSIDE, Denial::ExternalBlocked),
            ("staff@notexample.test", Denial::ExternalBlocked),
            ("TEAM@EXAMPLE.TEST", Denial::ForwardingLoop),
            ("x@010.010.010.010", Denial::InvalidRule),
            ("x@0x8.0x80808", Denial::InvalidRule),
        ] {
            for action in [
                Action::ForwardTo(target),
                Action::ForwardAsAttachmentTo(target),
                Action::RedirectTo(target),
            ] {
                assert_eq!(
                    check(&mut guard, &blocked, &[rule(&[action])], 1),
                    Err(reason)
                );
            }
        }
        let proposed = rule(&[Action::RedirectTo(LOCAL)]);
        let edge = routing::Forward {
            tenant_id: 7,
            mailbox: "STAFF@EXAMPLE.TEST",
            target: OUTSIDE,
            source: routing::Source::Admin,
        };
        let indirect = Snapshot {
            downstream: Some(&[edge]),
            ..live()
        };
        check(&mut guard, &indirect, &[proposed], 1)?;
        let direct = rule(&[Action::ForwardTo(OUTSIDE)]);
        assert_eq!(
            check(&mut guard, &indirect, &[proposed, direct], 1),
            Err(Denial::ExternalTargetLimit)
        );
        let full = vec![edge; routing::MAX_FORWARDS];
        let excess = Snapshot {
            downstream: Some(&full),
            ..live()
        };
        assert_eq!(
            check(&mut guard, &excess, &[proposed], 1),
            Err(Denial::TooManyForwards)
        );
        for (next, reason) in [
            (edge, Denial::ExternalBlocked),
            (
                routing::Forward {
                    target: PRIMARY,
                    ..edge
                },
                Denial::ForwardingLoop,
            ),
            (
                routing::Forward {
                    tenant_id: 8,
                    ..edge
                },
                Denial::Forbidden,
            ),
        ] {
            let snapshot = Snapshot {
                downstream: Some(&[next]),
                ..blocked
            };
            assert_eq!(check(&mut guard, &snapshot, &[proposed], 1), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn rejects_hidden_characters_without_echoing_input() -> Result<(), Denial> {
        let mut guard = SharedInboxRuleCapGuard::new(binding())?;
        let base = rule(&[Action::ForwardTo(LOCAL)]);
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("private{c}rule");
            let target = format!("private{c}@example.test");
            let actions = [Action::RedirectTo(&target)];
            for item in [
                InboxRule {
                    name: &name,
                    ..base
                },
                rule(&actions),
            ] {
                let result = check(&mut guard, &live(), &[item], 0);
                assert_eq!(result, Err(Denial::InvalidRule));
                assert_eq!(format!("{result:?}"), "Err(InvalidRule)");
            }
        }
        check(
            &mut guard,
            &live(),
            &[InboxRule {
                name: "收件箱 1",
                ..base
            }],
            0,
        )
    }
}
