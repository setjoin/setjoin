//! Preflight one personal inbox rule write under the mailbox lock. Keep one
//! guard per trusted binding across attempts. Restore fences or rotate the
//! generation after guard loss. The reducer must recheck the same inventory,
//! ownership, policy and protections before committing the change.
#![forbid(unsafe_code)]

use crate::auto_forward_loop_guard as routing;
use crate::inbox_rule_quota as quota;
pub use crate::inbox_rule_quota::{ExternalForwarding, RulesQuota};
pub use crate::mailbox_quota_warn_guard::{Binding, State};
pub use crate::recoverable_items::Hold;
pub use crate::retention_tag_assign::DefaultFolder;
pub use crate::shared_inbox_rule_cap_guard::{MAX_ACTIONS_PER_RULE, MAX_RULES};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_mime::header_folding_abuse_guard::validate_unfolded_value;
use std::collections::HashSet;

const MAX_NAME_BYTES: usize = 200;
const MAX_TIME: i64 = 253_402_300_799; // Last UTC Unix second of year 9999.

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub max_rules: usize,
    /// Inclusive combined RulesQuota, in bytes.
    pub max_bytes: u64,
    pub external: ExternalForwarding,
    pub internal_domains: &'a [&'a str],
}

/// Resolve folder roles on the server even for localized or renamed folders.
/// MoveToCustom requires a confirmed non-system destination.
#[derive(Clone, Copy)]
pub enum LocalAction {
    MarkRead,
    MoveTo(DefaultFolder),
    MoveToCustom,
    Delete,
}

/// Decode every action. Reject unknowns upstream and expand aliases and groups
/// to one entry per resolved bare destination. Local carries the encoded action.
#[derive(Clone, Copy)]
pub enum Action<'a> {
    Local(LocalAction, &'a [u8]),
    ForwardTo(&'a str),
    ForwardAsAttachmentTo(&'a str),
    RedirectTo(&'a str),
}

/// Trusted canonical encoding, including disabled and shadowed rules. Include
/// framing, flags, priority and any extra recipient data in overhead_bytes.
#[derive(Clone, Copy)]
pub struct Rule<'a> {
    pub name: &'a str,
    pub conditions: &'a [u8],
    pub exceptions: &'a [u8],
    pub actions: &'a [Action<'a>],
    pub overhead_bytes: u64,
}

#[derive(Clone, Copy)]
pub struct StoredRule<'a> {
    pub id: i64,
    pub rule: Rule<'a>,
}

#[derive(Clone, Copy)]
pub enum Change<'a> {
    Create(Rule<'a>),
    Update { id: i64, rule: Rule<'a> },
}

/// Trusted server evidence. Preserve known fences even on incomplete reads.
/// Supply the entire current mailbox inventory and reachable downstream edges
/// after source selection, excluding this mailbox's rules. None means unknown.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub state: State,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub policy: Option<Policy<'a>>,
    pub rules: Option<&'a [StoredRule<'a>]>,
    pub primary_address: &'a str,
    pub downstream: Option<&'a [routing::Forward<'a>]>,
}

/// Internal diagnostics only. Give untrusted callers a uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    InvalidRule,
    HiddenRule,
    RuleLimit,
    ByteLimit,
    ExternalBlocked,
    ForwardingLoop,
    HopLimit,
    TooManyForwards,
    AllocationFailed,
}

#[derive(Clone, Copy)]
struct Session {
    domain: Option<i64>,
    user: (ActorId, Generation),
    owner: (ActorId, Generation),
    mailbox: MailboxId,
    is_owner: bool,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Session {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if self.domain != Some(binding.tenant_id)
            || self.user != (binding.actor_id, binding.generation)
            || self.owner != self.user
            || self.mailbox != binding.mailbox_id
            || !self.is_owner
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct MailboxInboxRuleCapGuard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
}

impl MailboxInboxRuleCapGuard {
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

    /// Clockless and independent of authorization. A stronger fence may
    /// supersede a prior one. Clearance cannot reopen this generation.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        let held = matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
        for (present, reason) in [
            (held, Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == State::Revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Require both fresh sealed principals for the same direct owner.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: &Snapshot<'_>,
        change: Change<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate_with(live, change, now, || Session {
            domain: user.domain_id(),
            user: (user.user(), user.generation()),
            owner: (mailbox.actor(), mailbox.generation()),
            mailbox: mailbox.mailbox(),
            is_owner: mailbox.authority().is_owner(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
            agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
        })
    }

    fn evaluate_with(
        &mut self,
        live: &Snapshot<'_>,
        change: Change<'_>,
        now: i64,
        session: impl FnOnce() -> Session,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        session().require_direct_user(self.binding)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if live.state != State::Active
            || live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::Unavailable)?;
        policy.check(live, change)?;
        self.last_now = now;
        Ok(())
    }
}

impl Policy<'_> {
    fn check(&self, live: &Snapshot<'_>, change: Change<'_>) -> Result<(), Denial> {
        if self.tenant_id != live.binding.tenant_id
            || !(1..=MAX_RULES).contains(&self.max_rules)
            || RulesQuota::from_bytes(self.max_bytes).is_err()
        {
            return Err(Denial::InvalidPolicy);
        }
        let current = live.rules.ok_or(Denial::Unavailable)?;
        let (replace, proposed) = match change {
            Change::Create(rule) => (None, rule),
            Change::Update { id, rule } if id > 0 => (Some(id), rule),
            Change::Update { .. } => return Err(Denial::InvalidRule),
        };
        let count = current
            .len()
            .checked_add(usize::from(replace.is_none()))
            .ok_or(Denial::RuleLimit)?;
        if count > self.max_rules {
            return Err(Denial::RuleLimit);
        }
        let downstream = live.downstream.ok_or(Denial::Unavailable)?;
        if downstream.len() > routing::MAX_FORWARDS {
            return Err(Denial::TooManyForwards);
        }
        if downstream.iter().any(|row| row.tenant_id != self.tenant_id) {
            return Err(Denial::Forbidden);
        }

        let mut ids = HashSet::new();
        ids.try_reserve(current.len())
            .map_err(|_| Denial::AllocationFailed)?;
        if current.iter().any(|row| row.id <= 0 || !ids.insert(row.id)) {
            return Err(Denial::Unavailable);
        }
        if replace.is_some_and(|id| !ids.contains(&id)) {
            return Err(Denial::InvalidRule);
        }
        // Charge the resulting inventory once, including disabled rules.
        // Validate all sizes before constructing or looking up routes.
        let rules = current
            .iter()
            .filter(|row| Some(row.id) != replace)
            .map(|row| row.rule)
            .chain(std::iter::once(proposed));
        let mut total = 0u64;
        let mut edge_count = downstream.len();
        for rule in rules.clone() {
            let bytes = rule.check_and_measure()?;
            total = total.checked_add(bytes).ok_or(Denial::ByteLimit)?;
            if total > self.max_bytes {
                return Err(Denial::ByteLimit);
            }
            let recipients = rule.actions.iter().filter(|a| a.target().is_some()).count();
            edge_count = edge_count
                .checked_add(recipients)
                .ok_or(Denial::TooManyForwards)?;
            if edge_count > routing::MAX_FORWARDS {
                return Err(Denial::TooManyForwards);
            }
        }

        let mut edges = Vec::new();
        edges
            .try_reserve_exact(edge_count)
            .map_err(|_| Denial::AllocationFailed)?;
        // Downstream edges are already effective. Source precedence cannot
        // hide a proposed redirect or one branch of a downstream cycle.
        for edge in downstream {
            edges.push(routing::Forward {
                source: routing::Source::User,
                ..*edge
            });
        }
        for rule in rules {
            for target in rule.actions.iter().filter_map(Action::target) {
                edges.push(routing::Forward {
                    tenant_id: self.tenant_id,
                    mailbox: live.primary_address,
                    target,
                    source: routing::Source::User,
                });
            }
        }
        let policy = routing::Policy {
            tenant_id: self.tenant_id,
            internal_domains: self.internal_domains,
            external: self.external,
            max_hops: routing::MAX_HOPS,
        };
        routing::evaluate(self.tenant_id, &policy, &edges)?;
        // With only local actions the graph never visits the owner's address.
        if edge_count == downstream.len() && !self.valid_primary(live.primary_address) {
            return Err(Denial::InvalidRule);
        }
        Ok(())
    }

    fn valid_primary(&self, address: &str) -> bool {
        if address.len() > 254 {
            return false;
        }
        let Some((local, domain)) = address.split_once('@') else {
            return false;
        };
        self.internal_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain))
            && local.len() <= 64
            && local.split('.').all(|atom| {
                !atom.is_empty()
                    && atom
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
            })
    }
}

impl<'a> Action<'a> {
    fn target(&self) -> Option<&'a str> {
        match self {
            Self::Local(..) => None,
            Self::ForwardTo(to) | Self::ForwardAsAttachmentTo(to) | Self::RedirectTo(to) => {
                Some(to)
            }
        }
    }
}

impl Rule<'_> {
    fn check_and_measure(&self) -> Result<u64, Denial> {
        if self.name.len() > MAX_NAME_BYTES || self.actions.is_empty() {
            return Err(Denial::InvalidRule);
        }
        let mut buffer = [quota::Action::Local(&[]); MAX_ACTIONS_PER_RULE];
        let encoded = buffer
            .get_mut(..self.actions.len())
            .ok_or(Denial::InvalidRule)?;
        if self.name.trim_matches(' ').is_empty()
            || self.name.chars().any(|c| c != ' ' && c.is_whitespace())
            || validate_unfolded_value(self.name).is_err()
        {
            return Err(Denial::HiddenRule);
        }
        let mut mark_read = false;
        let mut conceal = false;
        for (&action, slot) in self.actions.iter().zip(encoded.iter_mut()) {
            if action.target().is_some_and(|target| target.len() > 254) {
                return Err(Denial::InvalidRule);
            }
            *slot = match action {
                Action::Local(kind, payload) => {
                    if payload.is_empty() {
                        return Err(Denial::InvalidRule);
                    }
                    match kind {
                        LocalAction::MarkRead => mark_read = true,
                        LocalAction::MoveTo(
                            DefaultFolder::RssSubscriptions | DefaultFolder::DeletedItems,
                        )
                        | LocalAction::Delete => conceal = true,
                        LocalAction::MoveTo(_) | LocalAction::MoveToCustom => {}
                    }
                    quota::Action::Local(payload)
                }
                Action::ForwardTo(to) => quota::Action::ForwardTo(to),
                Action::ForwardAsAttachmentTo(to) => quota::Action::ForwardAsAttachmentTo(to),
                Action::RedirectTo(to) => quota::Action::RedirectTo(to),
            };
        }
        if mark_read && conceal {
            return Err(Denial::HiddenRule);
        }
        quota::InboxRule {
            name: self.name,
            conditions: self.conditions,
            exceptions: self.exceptions,
            actions: encoded,
            overhead_bytes: self.overhead_bytes,
            // These fields do not affect sizing. Their encoding is in overhead.
            enabled: true,
            priority: 0,
            stop_processing: false,
        }
        .estimate_bytes()
        .map_err(|_| Denial::ByteLimit)
    }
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
    use Denial::*;

    const PRIMARY: &str = "Owner@example.test";
    const LOCAL: &str = "next@example.test";
    const OUTSIDE: &str = "private@sub.example.test";
    const READ: Action<'static> = Action::Local(LocalAction::MarkRead, b"r");
    const RULE: Rule<'static> = Rule {
        name: "A",
        conditions: &[],
        exceptions: &[],
        actions: &[READ],
        overhead_bytes: 0,
    };
    const CREATE: Change<'static> = Change::Create(RULE);
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        max_rules: 2,
        max_bytes: RulesQuota::MIN_BYTES,
        external: ExternalForwarding::Block,
        internal_domains: &["EXAMPLE.test"],
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            actor_id: ActorId::new(2).expect("positive actor"),
            mailbox_id: MailboxId::new(3).expect("positive mailbox"),
            generation: Generation(4),
        }
    }

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: binding(),
            state: State::Active,
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            policy: Some(POLICY),
            rules: Some(&[]),
            primary_address: PRIMARY,
            downstream: Some(&[]),
        }
    }

    fn owner() -> Session {
        let b = binding();
        Session {
            domain: Some(b.tenant_id),
            user: (b.actor_id, b.generation),
            owner: (b.actor_id, b.generation),
            mailbox: b.mailbox_id,
            is_owner: true,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn check(snapshot: &Snapshot<'_>, change: Change<'_>) -> Result<(), Denial> {
        MailboxInboxRuleCapGuard::new(binding())?.evaluate_with(snapshot, change, 0, owner)
    }

    #[test]
    fn requires_both_direct_owner_principals() -> Result<(), Denial> {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(MailboxInboxRuleCapGuard::new(bad), Err(Forbidden)));
        }
        let mut guard = MailboxInboxRuleCapGuard::new(b)?;
        let s = owner();
        let other = ActorId::new(1).expect("positive actor");
        for bad in [
            Session { domain: None, ..s },
            Session {
                domain: Some(8),
                ..s
            },
            Session {
                user: (other, b.generation),
                ..s
            },
            Session {
                owner: (other, b.generation),
                ..s
            },
            Session {
                user: (b.actor_id, Generation(0)),
                ..s
            },
            Session {
                owner: (b.actor_id, Generation(5)),
                ..s
            },
            Session {
                mailbox: MailboxId::new(1).expect("positive mailbox"),
                ..s
            },
            Session {
                is_owner: false,
                ..s
            },
            Session { guest: true, ..s },
            Session {
                impersonated: true,
                ..s
            },
            Session { agent: true, ..s },
        ] {
            assert_eq!(
                guard.evaluate_with(&live(), CREATE, 9, || bad),
                Err(Forbidden)
            );
        }
        guard.evaluate_with(&live(), CREATE, 0, owner)
    }

    #[test]
    fn binding_is_checked_before_recording_or_disclosing_fences() -> Result<(), Denial> {
        let b = binding();
        let mut guard = MailboxInboxRuleCapGuard::new(b)?;
        for expected in [Ok(()), Err(Revoked)] {
            for binding in [
                Binding { tenant_id: 8, ..b },
                Binding {
                    actor_id: ActorId::new(8).expect("positive actor"),
                    ..b
                },
                Binding {
                    mailbox_id: MailboxId::new(8).expect("positive mailbox"),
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
            ] {
                let foreign = Snapshot {
                    binding,
                    hold: Some(Hold::Discovery),
                    ..live()
                };
                assert_eq!(guard.observe(&foreign), Err(Forbidden));
            }
            assert_eq!(guard.observe(&live()), expected);
            assert_eq!(
                guard.observe(&Snapshot {
                    state: State::Revoked,
                    ..live()
                }),
                Err(Revoked)
            );
        }
        Ok(())
    }

    #[test]
    fn partial_evidence_fences_before_auth_time_and_policy_and_only_upgrades() -> Result<(), Denial>
    {
        let revoked = Snapshot {
            state: State::Revoked,
            hold: None,
            immutable: None,
            locked: None,
            policy: None,
            rules: None,
            ..live()
        };
        let locked = Snapshot {
            locked: Some(true),
            ..revoked
        };
        let immutable = Snapshot {
            immutable: Some(true),
            ..locked
        };
        let mut guard = MailboxInboxRuleCapGuard::new(binding())?;
        for (snapshot, reason) in [
            (revoked, Revoked),
            (locked, Locked),
            (immutable, Immutable),
            (
                Snapshot {
                    hold: Some(Hold::Litigation),
                    ..immutable
                },
                LegalHold,
            ),
            (
                Snapshot {
                    hold: Some(Hold::Discovery),
                    ..immutable
                },
                LegalHold,
            ),
        ] {
            let mut fresh = MailboxInboxRuleCapGuard::new(binding())?;
            assert_eq!(
                fresh.evaluate_with(&snapshot, CREATE, -1, || unreachable!()),
                Err(reason)
            );
            assert_eq!(
                fresh.evaluate_with(&live(), CREATE, i64::MAX, || unreachable!()),
                Err(reason)
            );
            assert_eq!(fresh.evaluate_with(&live(), CREATE, 0, owner), Err(reason));
            assert_eq!(guard.observe(&snapshot), Err(reason));
            assert_eq!(guard.observe(&revoked), Err(reason));
            assert_eq!(guard.observe(&live()), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn only_success_advances_time_and_quarantine_is_transient() -> Result<(), Denial> {
        let mut guard = MailboxInboxRuleCapGuard::new(binding())?;
        guard.evaluate_with(&live(), CREATE, 2, owner)?;
        for now in [-1, 1, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                guard.evaluate_with(&live(), CREATE, now, owner),
                Err(InvalidTime)
            );
        }
        for snapshot in [
            Snapshot {
                state: State::Quarantined,
                ..live()
            },
            Snapshot {
                state: State::Unavailable,
                ..live()
            },
            Snapshot {
                hold: None,
                ..live()
            },
            Snapshot {
                immutable: None,
                ..live()
            },
            Snapshot {
                locked: None,
                ..live()
            },
            Snapshot {
                policy: None,
                ..live()
            },
            Snapshot {
                rules: None,
                ..live()
            },
            Snapshot {
                downstream: None,
                ..live()
            },
        ] {
            assert_eq!(
                guard.evaluate_with(&snapshot, CREATE, MAX_TIME, owner),
                Err(Unavailable)
            );
        }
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
                max_bytes: RulesQuota::MIN_BYTES - 1,
                ..POLICY
            },
            Policy {
                max_bytes: RulesQuota::MAX_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_bytes: u64::MAX,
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
                guard.evaluate_with(&snapshot, CREATE, MAX_TIME, owner),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(guard.last_now, 2);
        guard.evaluate_with(&live(), CREATE, 2, owner)?;
        guard.evaluate_with(&live(), CREATE, MAX_TIME, owner)
    }

    #[test]
    fn create_and_update_charge_exact_combined_bytes() -> Result<(), Denial> {
        // A UTF-16 surrogate pair plus NUL, three predicate bytes and one action byte.
        let large = Rule {
            name: "📬",
            conditions: b"ab",
            exceptions: b"c",
            overhead_bytes: POLICY.max_bytes - 15,
            ..RULE
        };
        let first = StoredRule { id: 1, rule: large };
        let second = StoredRule { id: 2, rule: RULE }; // five bytes
        let one = Snapshot {
            rules: Some(&[first]),
            ..live()
        };
        check(&one, CREATE)?;
        let full = Snapshot {
            rules: Some(&[first, second]),
            ..live()
        };
        assert_eq!(check(&full, CREATE), Err(RuleLimit));
        check(&full, Change::Update { id: 1, rule: large })?;
        for bytes in [1, u64::MAX, u64::MAX - 5] {
            let rule = Rule {
                overhead_bytes: bytes,
                ..RULE
            };
            assert_eq!(check(&one, Change::Create(rule)), Err(ByteLimit));
            assert_eq!(check(&full, Change::Update { id: 2, rule }), Err(ByteLimit));
        }
        for id in [0, -1, 3] {
            assert_eq!(
                check(&full, Change::Update { id, rule: RULE }),
                Err(InvalidRule)
            );
        }
        let duplicate = Snapshot {
            rules: Some(&[first, first]),
            ..live()
        };
        assert_eq!(
            check(&duplicate, Change::Update { id: 1, rule: RULE }),
            Err(Unavailable)
        );
        let ceiling = Snapshot {
            policy: Some(Policy {
                max_rules: MAX_RULES,
                max_bytes: RulesQuota::MAX_BYTES,
                ..POLICY
            }),
            ..live()
        };
        check(
            &ceiling,
            Change::Create(Rule {
                overhead_bytes: RulesQuota::MAX_BYTES - 5,
                ..RULE
            }),
        )
    }

    #[test]
    fn hidden_names_and_limited_inputs_disclose_no_content() -> Result<(), Denial> {
        fn create(name: &str) -> Change<'_> {
            Change::Create(Rule {
                name,
                conditions: b"private subject",
                ..RULE
            })
        }
        for name in ["", " ", "    ", "\t", "\u{3000}"] {
            assert_eq!(check(&live(), create(name)), Err(HiddenRule));
        }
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
            let result = check(&live(), create(&name));
            assert_eq!(result, Err(HiddenRule));
            assert_eq!(format!("{result:?}"), "Err(HiddenRule)");
        }
        let long = "x".repeat(MAX_NAME_BYTES + 1);
        let many = [READ; MAX_ACTIONS_PER_RULE + 1];
        for rule in [
            Rule {
                name: &long,
                ..RULE
            },
            Rule {
                actions: &many,
                ..RULE
            },
            Rule {
                actions: &[],
                ..RULE
            },
            Rule {
                actions: &[Action::Local(LocalAction::MarkRead, &[])],
                ..RULE
            },
        ] {
            assert_eq!(check(&live(), Change::Create(rule)), Err(InvalidRule));
        }
        check(&live(), create("收件箱 1"))
    }

    #[test]
    fn hiding_combinations_are_order_independent_and_can_be_repaired() -> Result<(), Denial> {
        for kind in [
            LocalAction::MoveTo(DefaultFolder::RssSubscriptions),
            LocalAction::MoveTo(DefaultFolder::DeletedItems),
            LocalAction::Delete,
        ] {
            let hide = Action::Local(kind, b"move");
            let pair = Rule {
                actions: &[hide, READ],
                ..RULE
            };
            assert_eq!(check(&live(), Change::Create(pair)), Err(HiddenRule));
            check(
                &live(),
                Change::Create(Rule {
                    actions: &[hide],
                    ..RULE
                }),
            )?;
            for actions in [
                [READ, Action::RedirectTo(LOCAL), hide],
                [hide, Action::ForwardTo(OUTSIDE), READ],
            ] {
                let rule = Rule {
                    actions: &actions,
                    ..RULE
                };
                assert_eq!(check(&live(), Change::Create(rule)), Err(HiddenRule));
                let snapshot = Snapshot {
                    rules: Some(&[StoredRule { id: 1, rule }]),
                    ..live()
                };
                assert_eq!(check(&snapshot, CREATE), Err(HiddenRule));
                check(&snapshot, Change::Update { id: 1, rule: RULE })?;
            }
        }
        check(
            &live(),
            Change::Create(Rule {
                actions: &[
                    READ,
                    Action::Local(LocalAction::MoveTo(DefaultFolder::Inbox), b"move"),
                ],
                ..RULE
            }),
        )
    }

    #[test]
    fn updates_replace_both_the_charge_and_the_route() -> Result<(), Denial> {
        let stored = StoredRule {
            id: 1,
            rule: Rule {
                actions: &[Action::RedirectTo(OUTSIDE)],
                ..RULE
            },
        };
        let snapshot = Snapshot {
            rules: Some(&[stored]),
            ..live()
        };
        assert_eq!(check(&snapshot, CREATE), Err(ExternalBlocked));
        // Four name bytes and 18 UTF-16 units including the address terminator.
        let replacement = Rule {
            actions: &[Action::RedirectTo(LOCAL)],
            overhead_bytes: POLICY.max_bytes - 40,
            ..RULE
        };
        check(
            &snapshot,
            Change::Update {
                id: 1,
                rule: replacement,
            },
        )?;
        let excess = Rule {
            conditions: b"x",
            ..replacement
        };
        assert_eq!(
            check(
                &snapshot,
                Change::Update {
                    id: 1,
                    rule: excess
                }
            ),
            Err(ByteLimit)
        );
        Ok(())
    }

    #[test]
    fn all_delivery_actions_obey_exact_domains_and_reject_loops() -> Result<(), Denial> {
        for (to, reason) in [
            (OUTSIDE, ExternalBlocked),
            ("user@notexample.test", ExternalBlocked),
            ("OWNER@EXAMPLE.TEST", ForwardingLoop),
            ("x@010.010.010.010", InvalidRule),
            ("x@0x8.0x80808", InvalidRule),
            ("x\u{fe00}@example.test", InvalidRule),
        ] {
            for action in [
                Action::RedirectTo(to),
                Action::ForwardTo(to),
                Action::ForwardAsAttachmentTo(to),
            ] {
                let result = check(
                    &live(),
                    Change::Create(Rule {
                        actions: &[action],
                        ..RULE
                    }),
                );
                assert_eq!(result, Err(reason));
                assert_eq!(format!("{result:?}"), format!("Err({reason:?})"));
            }
        }
        let allow = Snapshot {
            policy: Some(Policy {
                external: ExternalForwarding::Allow,
                ..POLICY
            }),
            ..live()
        };
        check(
            &allow,
            Change::Create(Rule {
                actions: &[Action::RedirectTo(OUTSIDE)],
                ..RULE
            }),
        )?;
        let redirect = Change::Create(Rule {
            actions: &[Action::RedirectTo(LOCAL)],
            ..RULE
        });
        check(&live(), redirect)?;
        let edge = routing::Forward {
            tenant_id: 7,
            mailbox: "NEXT@EXAMPLE.TEST",
            target: PRIMARY,
            source: routing::Source::Admin,
        };
        for (row, reason) in [
            (edge, ForwardingLoop),
            (
                routing::Forward {
                    target: OUTSIDE,
                    ..edge
                },
                ExternalBlocked,
            ),
            (
                routing::Forward {
                    tenant_id: 8,
                    ..edge
                },
                Forbidden,
            ),
        ] {
            let snapshot = Snapshot {
                downstream: Some(&[row]),
                ..live()
            };
            assert_eq!(check(&snapshot, redirect), Err(reason));
        }
        let full = vec![edge; routing::MAX_FORWARDS];
        assert_eq!(
            check(
                &Snapshot {
                    downstream: Some(&full),
                    ..live()
                },
                redirect
            ),
            Err(TooManyForwards)
        );
        for primary_address in ["", OUTSIDE, "bad..dot@example.test"] {
            assert_eq!(
                check(
                    &Snapshot {
                        primary_address,
                        ..live()
                    },
                    CREATE
                ),
                Err(InvalidRule)
            );
        }
        Ok(())
    }
}
