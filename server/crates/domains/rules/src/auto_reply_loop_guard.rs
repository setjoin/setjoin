//! Offline vacation admission. Keep one guard per rule generation and share
//! one budget across *all* rules, mailboxes and generations of a tenant.
//! Serialize with policy reads and enqueue. Restore history and terminal
//! evidence before use after restart. A successful reservation consumes quota
//! even if handoff later fails.
//!
//! The caller verifies sender authenticity, audience, schedule and delivery
//! eligibility. Reply only to the verified envelope sender, using a null
//! reverse path and Auto-Submitted: auto-replied. Never use Reply-To or From
//! as a fallback. This module neither persists state nor sends mail.
#![forbid(unsafe_code)]

use crate::auto_reply_suppression_guard::{self as suppression, Reason, Verdict};
use crate::rule_action_throttle::{MAX_DELIVERIES_PER_HOUR, WINDOW_SECONDS};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use sha2::{Digest as _, Sha256};
use std::collections::{HashSet, VecDeque};

pub const MAX_COOLDOWN_SECONDS: i64 = 30 * 86_400;
pub const MAX_SENDERS_PER_TENANT: usize = 65_536;
pub const MAX_SELF_ADDRESSES: usize = 128;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub rule_id: i64,
    /// Independent of the owner's session generation.
    pub generation: Generation,
}

/// Tenant-wide limits. Each hourly cap must be positive and the mailbox
/// cap cannot exceed the tenant cap. The budget retains the strictest valid
/// limits it has applied across rule edits.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub cooldown_seconds: i64,
    pub per_mailbox_hour: usize,
    pub per_tenant_hour: usize,
}

/// Server evidence for this binding only. Clone and replay mean confirmed
/// compromise of the binding, never a duplicate message or a sender retry.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Enabled,
    Disabled,
    Quarantined,
    Revoked,
    Wiped,
    Cloned,
    Replay,
}

/// Trusted live evidence. Supply known fences even on partial reads.
/// Missing state or policy cannot authorize a reply.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub state: Option<State>,
    pub policy: Option<Policy>,
    /// Complete directory snapshot including the primary address and aliases.
    pub self_addresses: &'a [&'a str],
}

/// Original SMTP envelope and complete unfolded fields with duplicates intact.
/// Never supply a reconstructed or truncated header block.
pub struct Message<'a> {
    pub reverse_path: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Wiped,
    Cloned,
    Replay,
    NotEnabled,
    InvalidPolicy,
    InvalidClock,
    InvalidDirectory,
    Suppressed(Reason),
    SelfReply,
    Cooldown,
    MailboxLimit,
    TenantLimit,
    Capacity,
}

struct Session {
    tenant: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    mailbox: MailboxId,
    owner: bool,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Session {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if self.tenant != Some(binding.tenant_id)
            || self.mailbox != binding.mailbox_id
            || self.user.1 == Generation(0)
            || self.user != self.mailbox_actor
            || !self.owner
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            terminal: None,
        })
    }

    /// Clockless lifecycle feed. A different binding can neither install
    /// nor discover a stop. Quarantine and disablement are reversible.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let rank = |d: Denial| -> u8 {
            match d {
                Denial::LegalHold => 4,
                Denial::Immutable => 3,
                Denial::Locked => 2,
                Denial::Revoked | Denial::Wiped | Denial::Cloned | Denial::Replay => 1,
                _ => 0,
            }
        };
        let incoming = if live.legal_hold {
            Some(Denial::LegalHold)
        } else if live.immutable {
            Some(Denial::Immutable)
        } else if live.locked {
            Some(Denial::Locked)
        } else {
            match live.state {
                Some(State::Revoked) => Some(Denial::Revoked),
                Some(State::Wiped) => Some(Denial::Wiped),
                Some(State::Cloned) => Some(Denial::Cloned),
                Some(State::Replay) => Some(Denial::Replay),
                Some(State::Enabled | State::Quarantined | State::Disabled) | None => None,
            }
        };
        if let Some(reason) = incoming {
            if self.terminal.is_none_or(|cur| rank(reason) > rank(cur)) {
                self.terminal = Some(reason);
            }
        }
        match self.terminal {
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }

    /// Reserve exactly one reply using fresh sealed principals and Unix seconds.
    pub fn reserve(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: &Snapshot<'_>,
        budget: &mut TenantBudget,
        message: &Message<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.admit(live, budget, message, now, || Session {
            tenant: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            mailbox: mailbox.mailbox(),
            owner: mailbox.authority().is_owner(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
            agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
        })
    }

    fn admit(
        &mut self,
        live: &Snapshot<'_>,
        budget: &mut TenantBudget,
        message: &Message<'_>,
        now: i64,
        session: impl FnOnce() -> Session,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        session().require_direct_user(self.binding)?;
        if budget.tenant_id != self.binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        if live.state != Some(State::Enabled) {
            return Err(Denial::NotEnabled);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let floor = budget.validate(policy, now)?;
        budget.observe(floor, now);
        let sender = message.sender_key(self.binding.tenant_id, live.self_addresses)?;
        budget.charge(self.binding.mailbox_id, sender, floor, now)
    }
}

// Rule edits cannot reset sender history. Keep only a tenant-scoped digest
// and the receiving mailbox, never the raw address or message.
type Sender = (MailboxId, [u8; 32]);

pub struct TenantBudget {
    tenant_id: i64,
    last_now: i64,
    held_floor: Option<Policy>,
    active: HashSet<Sender>,
    cooldowns: VecDeque<(i64, Sender)>,
    replies: VecDeque<(i64, MailboxId)>,
}

impl TenantBudget {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            tenant_id,
            last_now: 0,
            held_floor: None,
            active: HashSet::new(),
            cooldowns: VecDeque::new(),
            replies: VecDeque::new(),
        })
    }

    // Apply only validated tenant-wide policy. Stale snapshots cannot shorten
    // a cooldown or widen an observed limit over this budget's lifetime.
    fn validate(&self, mut policy: Policy, now: i64) -> Result<Policy, Denial> {
        if policy.tenant_id != self.tenant_id
            || !(1..=MAX_COOLDOWN_SECONDS).contains(&policy.cooldown_seconds)
            || !(1..=MAX_DELIVERIES_PER_HOUR).contains(&policy.per_tenant_hour)
            || !(1..=policy.per_tenant_hour).contains(&policy.per_mailbox_hour)
        {
            return Err(Denial::InvalidPolicy);
        }
        if let Some(held) = self.held_floor {
            policy.cooldown_seconds = policy.cooldown_seconds.max(held.cooldown_seconds);
            policy.per_mailbox_hour = policy.per_mailbox_hour.min(held.per_mailbox_hour);
            policy.per_tenant_hour = policy.per_tenant_hour.min(held.per_tenant_hour);
        }
        if now < 0
            || now < self.last_now
            || now
                .checked_add(policy.cooldown_seconds.max(WINDOW_SECONDS))
                .is_none()
        {
            return Err(Denial::InvalidClock);
        }
        Ok(policy)
    }

    // Expiry uses only validated time, separately from clockless lifecycle
    // observation. Both queues are chronological. Reclaim every expired key
    // before lookup, including senders that never return.
    fn observe(&mut self, floor: Policy, now: i64) {
        self.held_floor = Some(floor);
        self.last_now = now;
        while let Some(&(at, key)) = self.cooldowns.front() {
            if now
                .checked_sub(at)
                .is_none_or(|age| age < floor.cooldown_seconds)
            {
                break;
            }
            self.active.remove(&key);
            self.cooldowns.pop_front();
        }
        while self.replies.front().is_some_and(|(at, _)| {
            now.checked_sub(*at)
                .is_some_and(|age| age >= WINDOW_SECONDS)
        }) {
            self.replies.pop_front();
        }
    }

    fn charge(
        &mut self,
        mailbox: MailboxId,
        digest: [u8; 32],
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        let key = (mailbox, digest);
        if self.active.contains(&key) {
            return Err(Denial::Cooldown);
        }
        if self.replies.len() >= policy.per_tenant_hour {
            return Err(Denial::TenantLimit);
        }
        if self.replies.iter().filter(|(_, id)| *id == mailbox).count() >= policy.per_mailbox_hour {
            return Err(Denial::MailboxLimit);
        }
        if self.active.len() >= MAX_SENDERS_PER_TENANT {
            return Err(Denial::Capacity);
        }
        // All fallible allocations precede the first charge.
        self.active.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.cooldowns
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        self.replies.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.active.insert(key);
        self.cooldowns.push_back((now, key));
        self.replies.push_back((now, mailbox));
        Ok(())
    }
}

impl Message<'_> {
    fn sender_key(&self, tenant: i64, addresses: &[&str]) -> Result<[u8; 32], Denial> {
        // The shared guard bounds the block and checks every From, Sender,
        // Return-Path and submission field, including DNS and A-label syntax.
        if let Verdict::Suppress(reason) =
            suppression::evaluate(tenant, self.reverse_path, self.headers)
        {
            return Err(Denial::Suppressed(reason));
        }
        if !(1..=MAX_SELF_ADDRESSES).contains(&addresses.len()) {
            return Err(Denial::InvalidDirectory);
        }
        let sender =
            mailbox_parts(self.reverse_path).ok_or(Denial::Suppressed(Reason::InvalidSender))?;
        for &address in addresses {
            if address.len() > 254
                || address.starts_with('<')
                || suppression::evaluate(tenant, address, &[]) != Verdict::Allow
            {
                return Err(Denial::InvalidDirectory);
            }
            if same_mailbox(sender, address) {
                return Err(Denial::SelfReply);
            }
        }
        for &(name, value) in self.headers {
            if value.chars().any(forbidden) {
                return Err(Denial::Suppressed(Reason::InvalidHeaders));
            }
            if name.eq_ignore_ascii_case("From") || name.eq_ignore_ascii_case("Sender") {
                // The shared validator already established a single mailbox.
                let author = mailbox_parts(value.trim_matches([' ', '\t']))
                    .ok_or(Denial::Suppressed(Reason::InvalidHeaders))?;
                if addresses
                    .iter()
                    .any(|address| same_mailbox(author, address))
                {
                    return Err(Denial::SelfReply);
                }
            }
        }
        let mut canonical = String::new();
        canonical
            .try_reserve_exact(self.reverse_path.len())
            .map_err(|_| Denial::Capacity)?;
        canonical.push_str(sender.0);
        canonical.push('@');
        canonical.push_str(sender.1);
        canonical.make_ascii_lowercase();
        let key: [u8; 32] = Sha256::new()
            .chain_update(tenant.to_be_bytes())
            .chain_update(canonical.as_bytes())
            .finalize()
            .into();
        if key == [0; 32] {
            return Err(Denial::Suppressed(Reason::InvalidSender));
        }
        Ok(key)
    }
}

// Conservatively group plus tags for both self detection and cooldown.
// Only called on single mailboxes accepted by the suppression guard.
fn mailbox_parts(value: &str) -> Option<(&str, &str)> {
    let address = match value.split_once('<') {
        Some((_, path)) => path.strip_suffix('>')?,
        None => value,
    };
    let (local, domain) = address.split_once('@')?;
    let base = local.split_once('+').map_or(local, |(base, _)| base);
    (!base.is_empty()).then_some((base, domain))
}

fn same_mailbox((local, domain): (&str, &str), address: &str) -> bool {
    mailbox_parts(address).is_none_or(|(base, host)| {
        local.eq_ignore_ascii_case(base) && domain.eq_ignore_ascii_case(host)
    })
}

// Reject additional invisible characters even in unrelated unfolded fields.
// Space and horizontal tab are valid RFC 5322 whitespace.
fn forbidden(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, ' ' | '\t'))
        || matches!(c,
            '\u{0600}'..='\u{0605}' | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}'
            | '\u{08e2}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0100}'..='\u{e01ef}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 7,
        cooldown_seconds: 86_400,
        per_mailbox_hour: 2,
        per_tenant_hour: 3,
    };
    const SENDER: &str = "person@example.test";
    const OTHER: &str = "other@example.test";
    const SELF: &[&str] = &["owner@example.test", "alias@example.test"];

    fn snapshot() -> Snapshot<'static> {
        Snapshot {
            binding: Binding {
                tenant_id: 7,
                mailbox_id: MailboxId::new(11).unwrap(),
                rule_id: 5,
                generation: Generation(3),
            },
            legal_hold: false,
            immutable: false,
            locked: false,
            state: Some(State::Enabled),
            policy: Some(POLICY),
            self_addresses: SELF,
        }
    }

    fn owner(binding: Binding) -> Session {
        let user = (ActorId::new(9).unwrap(), Generation(4));
        Session {
            tenant: Some(binding.tenant_id),
            user,
            mailbox_actor: user,
            mailbox: binding.mailbox_id,
            owner: true,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn message(sender: &str) -> Message<'_> {
        Message {
            reverse_path: sender,
            headers: &[],
        }
    }

    fn attempt(
        live: &Snapshot<'_>,
        budget: &mut TenantBudget,
        sender: &str,
        now: i64,
    ) -> Result<(), Denial> {
        Guard::new(live.binding)?.admit(live, budget, &message(sender), now, || owner(live.binding))
    }

    #[test]
    fn original_headers_and_envelope_can_only_veto() {
        let live = snapshot();
        let mut guard = Guard::new(live.binding).unwrap();
        let mut budget = TenantBudget::new(7).unwrap();
        let mut check = |sender: &str, headers: &[(&str, &str)]| {
            guard.admit(
                &live,
                &mut budget,
                &Message {
                    reverse_path: sender,
                    headers,
                },
                0,
                || owner(live.binding),
            )
        };
        for path in ["", "<>"] {
            assert_eq!(
                check(path, &[("From", SENDER)]),
                Err(Suppressed(Reason::NullReversePath))
            );
        }
        for path in [
            "<Mailer-DAEMON+tag@example.test>",
            "postmaster@example.test",
        ] {
            assert_eq!(check(path, &[]), Err(Suppressed(Reason::SystemSender)));
        }
        for path in [
            "+tag@example.test",
            "u@0x08080808",
            "u@010.0.0.1",
            "u@xn--a.test",
            "a@@example.test",
        ] {
            assert_eq!(check(path, &[]), Err(Suppressed(Reason::InvalidSender)));
        }
        for (field, reason) in [
            (("Auto-Submitted", "auto-replied"), Reason::AutoSubmitted),
            (("AuTo-Submitted", "auto-generated"), Reason::AutoSubmitted),
            (("Auto-Submitted", "nope"), Reason::AutoSubmitted),
            (("Precedence", "BuLk"), Reason::BulkPrecedence),
            (("pREcedence", "normal,\tLIST"), Reason::BulkPrecedence),
            (("Precedence", "junk"), Reason::BulkPrecedence),
            (("LIST-Id", ""), Reason::MailingList),
            (("List-Unsubscribe", "private"), Reason::MailingList),
            (
                ("From", "Daemon <mailer-daemon@example.test>"),
                Reason::SystemSender,
            ),
            (("Return-Path", "<>"), Reason::NullReversePath),
        ] {
            assert_eq!(check(SENDER, &[field]), Err(Suppressed(reason)));
        }
        let manual = ("Auto-Submitted", "\tNO ");
        assert_eq!(
            check(SENDER, &[manual, manual]),
            Err(Suppressed(Reason::AutoSubmitted))
        );
        assert_eq!(check("<OWNER@EXAMPLE.test>", &[]), Err(SelfReply));
        for name in ["From", "sEnDeR"] {
            assert_eq!(
                check(SENDER, &[(name, "+tag@example.test")]),
                Err(Suppressed(Reason::InvalidHeaders))
            );
            assert_eq!(
                check(SENDER, &[(name, "Someone\t<Alias+tag@Example.test>")]),
                Err(SelfReply)
            );
        }
        assert_eq!(
            check(SENDER, &[manual, ("Subject", "hello\tworld")]),
            Ok(())
        );
        assert_eq!(budget.replies.len(), 1);
        assert_eq!(budget.active.len(), 1);
    }

    #[test]
    fn invalid_headers_and_missing_directory_fail_without_content() {
        for c in [
            '\r',
            '\n',
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let subject = format!("private{c}subject");
            let result = Message {
                reverse_path: SENDER,
                headers: &[("Subject", &subject)],
            }
            .sender_key(7, SELF)
            .err();
            assert_eq!(format!("{result:?}"), "Some(Suppressed(InvalidHeaders))");
        }
        let oversized = [("X", ""); crate::header_stamp_guard::MAX_HEADERS + 1];
        let invalid = Message {
            reverse_path: SENDER,
            headers: &oversized,
        };
        assert_eq!(
            invalid.sender_key(7, SELF).err(),
            Some(Suppressed(Reason::InvalidHeaders))
        );
        for addresses in [&[][..], &["bad"], &[SENDER; MAX_SELF_ADDRESSES + 1]] {
            assert_eq!(
                message(SENDER).sender_key(7, addresses).err(),
                Some(InvalidDirectory)
            );
        }
    }

    #[test]
    fn only_matching_terminal_evidence_latches_before_every_other_check() {
        let live = snapshot();
        let binding = live.binding;
        let mut budget = TenantBudget::new(7).unwrap();
        for invalid in [
            Binding {
                tenant_id: 0,
                ..binding
            },
            Binding {
                rule_id: -1,
                ..binding
            },
            Binding {
                generation: Generation(0),
                ..binding
            },
        ] {
            assert_eq!(Guard::new(invalid).err(), Some(BindingMismatch));
        }
        for (state, reason) in [
            (State::Revoked, LegalHold),
            (State::Revoked, Immutable),
            (State::Revoked, Locked),
            (State::Revoked, Revoked),
            (State::Wiped, Wiped),
            (State::Cloned, Cloned),
            (State::Replay, Replay),
        ] {
            let mut guard = Guard::new(binding).unwrap();
            let stopped = Snapshot {
                state: Some(state),
                legal_hold: reason == LegalHold,
                immutable: reason == Immutable,
                locked: reason == Locked,
                policy: None,
                ..live
            };
            let foreign = [
                Binding {
                    tenant_id: 8,
                    ..binding
                },
                Binding {
                    mailbox_id: MailboxId::new(12).unwrap(),
                    ..binding
                },
                Binding {
                    rule_id: 6,
                    ..binding
                },
                Binding {
                    generation: Generation(4),
                    ..binding
                },
            ];
            for other in foreign {
                assert_eq!(
                    guard.observe(&Snapshot {
                        binding: other,
                        ..stopped
                    }),
                    Err(BindingMismatch)
                );
            }
            assert_eq!(guard.observe(&live), Ok(()));
            assert_eq!(
                guard.admit(&stopped, &mut budget, &message(""), -1, || unreachable!()),
                Err(reason)
            );
            for other in foreign {
                assert_eq!(
                    guard.observe(&Snapshot {
                        binding: other,
                        ..live
                    }),
                    Err(BindingMismatch)
                );
            }
            for state in [None, Some(State::Quarantined), Some(State::Enabled)] {
                let stale = Snapshot { state, ..live };
                assert_eq!(
                    guard.admit(&stale, &mut budget, &message(SENDER), -1, || unreachable!()),
                    Err(reason)
                );
            }
        }
        assert!(budget.held_floor.is_none());
        let mut next = live;
        next.binding.generation = Generation(4);
        assert_eq!(attempt(&next, &mut budget, SENDER, 0), Ok(()));
    }

    #[test]
    fn only_a_direct_owner_can_reserve_and_quarantine_can_clear() {
        let live = snapshot();
        let mut guard = Guard::new(live.binding).unwrap();
        let mut budget = TenantBudget::new(7).unwrap();
        let direct = || owner(live.binding);
        let zero = (direct().user.0, Generation(0));
        for session in [
            Session {
                tenant: None,
                ..direct()
            },
            Session {
                tenant: Some(8),
                ..direct()
            },
            Session {
                mailbox: MailboxId::new(12).unwrap(),
                ..direct()
            },
            Session {
                user: zero,
                mailbox_actor: zero,
                ..direct()
            },
            Session {
                mailbox_actor: (direct().user.0, Generation(2)),
                ..direct()
            },
            Session {
                mailbox_actor: (ActorId::new(10).unwrap(), direct().user.1),
                ..direct()
            },
            Session {
                guest: true,
                ..direct()
            },
            Session {
                owner: false,
                ..direct()
            },
            Session {
                impersonated: true,
                ..direct()
            },
            Session {
                agent: true,
                ..direct()
            },
        ] {
            assert_eq!(
                guard.admit(&live, &mut budget, &message(SENDER), 500, || session),
                Err(Forbidden)
            );
        }
        for state in [None, Some(State::Disabled), Some(State::Quarantined)] {
            let inactive = Snapshot { state, ..live };
            assert_eq!(
                guard.admit(&inactive, &mut budget, &message(SENDER), 500, direct),
                Err(NotEnabled)
            );
        }
        assert_eq!(
            guard.admit(&live, &mut budget, &message(SENDER), 0, direct),
            Ok(())
        );
        let mut foreign = TenantBudget::new(8).unwrap();
        assert_eq!(attempt(&live, &mut foreign, OTHER, 0), Err(BindingMismatch));
        assert!(foreign.replies.is_empty());
    }

    #[test]
    fn invalid_policy_and_time_neither_age_history_nor_raise_floors() {
        let live = snapshot();
        let mut budget = TenantBudget::new(7).unwrap();
        assert_eq!(attempt(&live, &mut budget, SENDER, 10), Ok(()));
        let strict = Policy {
            cooldown_seconds: MAX_COOLDOWN_SECONDS,
            per_mailbox_hour: 1,
            ..POLICY
        };
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..strict
            }),
            Some(Policy {
                cooldown_seconds: 0,
                ..strict
            }),
            Some(Policy {
                cooldown_seconds: MAX_COOLDOWN_SECONDS + 1,
                ..strict
            }),
            Some(Policy {
                per_mailbox_hour: 0,
                ..strict
            }),
            Some(Policy {
                per_mailbox_hour: 4,
                ..strict
            }),
            Some(Policy {
                per_tenant_hour: usize::MAX,
                ..strict
            }),
        ] {
            let invalid = Snapshot { policy, ..live };
            assert_eq!(
                attempt(&invalid, &mut budget, OTHER, 100_000),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 9, i64::MAX, i64::MAX - MAX_COOLDOWN_SECONDS + 1] {
            let valid = Snapshot {
                policy: Some(strict),
                ..live
            };
            assert_eq!(attempt(&valid, &mut budget, OTHER, now), Err(InvalidClock));
        }
        assert_eq!(budget.last_now, 10);
        assert_eq!(attempt(&live, &mut budget, SENDER, 10), Err(Cooldown));
        assert_eq!(attempt(&live, &mut budget, OTHER, 10), Ok(()));
        assert_eq!(
            attempt(&live, &mut budget, SENDER, 10 + POLICY.cooldown_seconds),
            Ok(())
        );
    }

    #[test]
    fn suppressed_reply_at_expiry_does_not_consume_the_next_reservation() -> Result<(), Denial> {
        let live = snapshot();
        let mut guard = Guard::new(live.binding)?;
        let mut budget = TenantBudget::new(live.binding.tenant_id)?;
        let mut reserve = |mail: &Message<'_>, now| {
            guard.admit(&live, &mut budget, mail, now, || owner(live.binding))
        };
        let manual = message(SENDER);
        reserve(&manual, 0)?;
        let suppressed = Message {
            reverse_path: "<Person+tag@EXAMPLE.test>",
            headers: &[
                ("Auto-Submitted", "no"),
                ("X-Auto-Response-Suppress", "None"),
                ("x-auto-response-suppress", "DR, OoF"),
            ],
        };
        let expiry = POLICY.cooldown_seconds;
        for now in [expiry - 1, expiry] {
            assert_eq!(
                reserve(&suppressed, now),
                Err(Suppressed(Reason::ResponseSuppressed))
            );
        }
        reserve(&manual, expiry)?;
        assert_eq!(reserve(&manual, expiry), Err(Cooldown));
        Ok(())
    }

    #[test]
    fn cooldown_survives_rule_edits_and_retries_do_not_extend_it() {
        let mut live = snapshot();
        let mut budget = TenantBudget::new(7).unwrap();
        assert_eq!(attempt(&live, &mut budget, SENDER, 0), Ok(()));
        live.binding.generation = Generation(5);
        live.binding.rule_id = 6;
        let path = "<Person+tag@EXAMPLE.test>";
        assert_eq!(
            attempt(&live, &mut budget, path, POLICY.cooldown_seconds - 1),
            Err(Cooldown)
        );
        assert_eq!(
            attempt(&live, &mut budget, path, POLICY.cooldown_seconds),
            Ok(())
        );
        assert_eq!(budget.active.len(), 1);
        assert_eq!(budget.cooldowns.len(), 1);
        assert_eq!(budget.replies.len(), 1);
    }

    #[test]
    fn rolling_hour_spans_rules_and_mailboxes_independently_of_short_ttl() {
        let mut live = snapshot();
        live.policy = Some(Policy {
            cooldown_seconds: 1,
            ..POLICY
        });
        let mut budget = TenantBudget::new(7).unwrap();
        assert_eq!(attempt(&live, &mut budget, SENDER, 0), Ok(()));
        assert_eq!(attempt(&live, &mut budget, SENDER, 1), Ok(()));
        live.binding.rule_id = 6;
        assert_eq!(attempt(&live, &mut budget, OTHER, 1), Err(MailboxLimit));
        live.binding.mailbox_id = MailboxId::new(12).unwrap();
        assert_eq!(attempt(&live, &mut budget, SENDER, 1), Ok(()));
        assert_eq!(
            attempt(&live, &mut budget, OTHER, WINDOW_SECONDS - 1),
            Err(TenantLimit)
        );
        assert_eq!(attempt(&live, &mut budget, OTHER, WINDOW_SECONDS), Ok(()));
        assert_eq!(
            attempt(&live, &mut budget, SENDER, WINDOW_SECONDS),
            Err(TenantLimit)
        );
        assert_eq!(
            attempt(&live, &mut budget, SENDER, WINDOW_SECONDS + 1),
            Ok(())
        );
    }

    #[test]
    fn suppressed_message_retains_tighter_limits_without_charging_a_reply() -> Result<(), Denial> {
        let live = snapshot();
        let strict = Snapshot {
            policy: Some(Policy {
                per_mailbox_hour: 1,
                cooldown_seconds: MAX_COOLDOWN_SECONDS,
                ..POLICY
            }),
            ..live
        };
        let mut budget = TenantBudget::new(7)?;
        attempt(&live, &mut budget, SENDER, 0)?;
        assert_eq!(
            attempt(&strict, &mut budget, "<>", 1),
            Err(Suppressed(Reason::NullReversePath))
        );
        assert_eq!(budget.replies.len(), 1);
        assert_eq!(budget.active.len(), 1);
        assert_eq!(attempt(&live, &mut budget, OTHER, 2), Err(MailboxLimit));
        attempt(&live, &mut budget, OTHER, WINDOW_SECONDS)?;
        assert_eq!(
            attempt(&live, &mut budget, SENDER, POLICY.cooldown_seconds),
            Err(Cooldown)
        );
        Ok(())
    }

    #[test]
    fn stricter_valid_floor_persists_across_stale_snapshots() {
        let live = snapshot();
        let strict = Snapshot {
            policy: Some(Policy {
                per_mailbox_hour: 1,
                cooldown_seconds: MAX_COOLDOWN_SECONDS,
                ..POLICY
            }),
            ..live
        };
        let mut budget = TenantBudget::new(7).unwrap();
        assert_eq!(attempt(&strict, &mut budget, SENDER, 0), Ok(()));
        assert_eq!(attempt(&live, &mut budget, OTHER, 1), Err(MailboxLimit));
        assert_eq!(
            attempt(&live, &mut budget, SENDER, POLICY.cooldown_seconds),
            Err(Cooldown)
        );
        assert_eq!(
            attempt(&live, &mut budget, SENDER, MAX_COOLDOWN_SECONDS),
            Ok(())
        );
    }

    #[test]
    fn expired_unrelated_keys_release_a_full_tenant_without_evicting_live_entries() {
        let live = snapshot();
        let mut budget = TenantBudget::new(7).unwrap();
        // Seed older reservations whose one-hour velocity charges already expired.
        for n in 0..MAX_SENDERS_PER_TENANT {
            let digest = Sha256::digest(n.to_be_bytes()).into();
            let key = (live.binding.mailbox_id, digest);
            assert!(budget.active.insert(key));
            budget.cooldowns.push_back((0, key));
        }
        assert_eq!(
            attempt(&live, &mut budget, SENDER, POLICY.cooldown_seconds - 1),
            Err(Capacity)
        );
        assert!(budget.replies.is_empty());
        assert_eq!(
            attempt(&live, &mut budget, SENDER, POLICY.cooldown_seconds),
            Ok(())
        );
        assert_eq!(budget.active.len(), 1);
        assert_eq!(budget.cooldowns.len(), 1);
    }
}
