//! Admission for one fully expanded Exchange journal envelope. Keep one guard
//! per binding under the publication lock. Supply the rule's durable minimum
//! in live policy and replay durable fences before use. A denial stops publication.
//!
//! Use trusted directory and transport snapshots, including all aliases, blind
//! deliveries and nested expansions. Never truncate to fit. Recheck the actual
//! serialized P1 length before delivery. No message content or names are needed.
#![forbid(unsafe_code)]

use crate::hold_scope_resolver::expiry_after_days;
use crate::journal_rule_scope_guard::MAX_RULES_PER_TENANT;
use crate::journal_wrap_envelope::{MAX_METADATA_BYTES, MAX_RECIPIENTS};
pub use crate::journal_wrap_policy::Mailbox;
pub use crate::journal_wrap_size_guard::Binding;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

const WRITE: &str = "compliance.write";
// Security column of the private admin-identity roles::PERM_CLASSES. The
// catalog parity test includes shared reads and rejects unclassified grants.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    WRITE,
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

/// Inclusive tenant ceilings at construction. In a live policy retention_days
/// is the minimum required duration, bounded by the pinned tenant ceiling.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_recipients: usize,
    pub max_envelope_bytes: u64,
    pub retention_days: i64,
}

impl Policy {
    pub const MAX: Self = Self {
        max_recipients: MAX_RECIPIENTS,
        max_envelope_bytes: MAX_METADATA_BYTES as u64,
        // Exchange AgeLimitForRetention in complete days.
        retention_days: 24_855,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_recipients).contains(&self.max_recipients)
            || !(1..=ceiling.max_envelope_bytes).contains(&self.max_envelope_bytes)
            || !(1..=ceiling.retention_days).contains(&self.retention_days)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
}

/// Authoritative evidence independent of the proposed delivery. Forward
/// terminal flags even when policy or route resolution is incomplete.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub state: State,
    /// None for missing, stale or ambiguous policy or rule evidence.
    pub policy: Option<Policy>,
    pub journal_mailbox_id: i64,
}

/// One P1 record with its exact wire cost including label and delimiters.
#[derive(Clone, Copy)]
pub struct Recipient<'a> {
    pub mailbox: Mailbox<'a>,
    pub envelope_bytes: u64,
}

#[derive(Clone, Copy)]
pub struct Envelope<'a> {
    pub binding: Binding,
    /// Transport marker independent of any sender-controlled headers.
    pub already_journaled: bool,
    pub sender: Mailbox<'a>,
    pub on_behalf_of: Option<Mailbox<'a>>,
    /// All non-recipient P1 bytes, including empty section markers.
    pub base_bytes: u64,
    /// To, Cc and Bcc deliveries. Duplicates consume separate slots.
    pub recipients: &'a [Recipient<'a>],
    /// Additional list provenance records, even for an existing recipient.
    pub expanded: &'a [Recipient<'a>],
    /// Complete ordered path beginning at the approved journal mailbox.
    /// None for incomplete resolution, including an unresolved next hop.
    pub target_chain: Option<&'a [Mailbox<'a>]>,
    pub retention_days: i64,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    pub recipients: usize,
    pub envelope_bytes: u64,
    pub retain_until: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Quarantined,
    InvalidClock,
    InvalidPolicy,
    RetentionFloor,
    AlreadyJournaled,
    InvalidRoute,
    InvalidMailbox,
    JournalLoop,
    RecipientLimit,
    EnvelopeSize,
    AllocationFailed,
}

struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn require_direct_user(
        &self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        let expected = "security";
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != (binding.actor_id, binding.generation)
            || self.user != self.admin
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            // A second role can be unconfined without granting the write.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[WRITE]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct JournalRecipientCapGuard {
    binding: Binding,
    ceiling: Policy,
    terminal: Option<Denial>,
    held_floor: i64,
    last_now: i64,
}

impl JournalRecipientCapGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            held_floor: 0,
            last_now: 0,
        })
    }

    /// Clockless. A stronger protection supersedes an earlier denial. A clear
    /// snapshot cannot release a terminal fence. Quarantine is transient.
    pub fn observe(&mut self, live: Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.state == State::Revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply fresh sealed principals from the same session and UTC Unix seconds.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Snapshot,
        envelope: Envelope<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.check_with(live, envelope, now, |binding| {
            Writer {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(binding, |wanted| admin.global_any(wanted))
        })
    }

    fn check_with(
        &mut self,
        live: Snapshot,
        envelope: Envelope<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Admission, Denial> {
        // Matching server evidence must survive even a misbound proposal.
        let observed = self.observe(live);
        if envelope.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        observed?;
        if now < 0 || now < self.last_now || expiry_after_days(now, 1).is_err() {
            return Err(Denial::InvalidClock);
        }
        authorize(self.binding)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        if live.journal_mailbox_id <= 0 {
            return Err(Denial::InvalidPolicy);
        }
        let floor = self.held_floor.max(policy.retention_days);
        expiry_after_days(now, floor).map_err(|_| Denial::InvalidClock)?;
        if !(1..=self.ceiling.retention_days).contains(&envelope.retention_days) {
            return Err(Denial::RetentionFloor);
        }
        let retain_until =
            expiry_after_days(now, envelope.retention_days).map_err(|_| Denial::InvalidClock)?;
        let (recipients, envelope_bytes) = envelope.measure(policy, live.journal_mailbox_id)?;

        // Preserve a verified increase even if this proposal falls short.
        // The proposed duration itself never raises the policy floor.
        self.held_floor = floor;
        if envelope.retention_days < floor {
            return Err(Denial::RetentionFloor);
        }
        self.last_now = now;
        Ok(Admission {
            recipients,
            envelope_bytes,
            retain_until,
        })
    }
}

impl Envelope<'_> {
    fn measure(self, policy: Policy, journal_id: i64) -> Result<(usize, u64), Denial> {
        if self.already_journaled {
            return Err(Denial::AlreadyJournaled);
        }
        let count = self
            .recipients
            .len()
            .checked_add(self.expanded.len())
            .ok_or(Denial::RecipientLimit)?;
        if self.recipients.is_empty() || count > policy.max_recipients {
            return Err(Denial::RecipientLimit);
        }
        let chain = self.target_chain.ok_or(Denial::InvalidRoute)?;
        if chain.len() > MAX_RULES_PER_TENANT
            || chain.first().is_none_or(|m| m.mailbox_id != journal_id)
        {
            return Err(Denial::InvalidRoute);
        }
        let senders = std::iter::once(self.sender).chain(self.on_behalf_of);
        let records = self.recipients.iter().chain(self.expanded);
        for mailbox in chain
            .iter()
            .copied()
            .chain(senders.clone())
            .chain(records.clone().map(|r| r.mailbox))
        {
            if mailbox.tenant_id != self.binding.tenant_id {
                return Err(Denial::Forbidden);
            }
            if mailbox.mailbox_id <= 0 || mailbox.address.len() > 254 {
                return Err(Denial::InvalidMailbox);
            }
        }

        // Preflight every length before allocating or consulting route sets.
        let mut remaining = self.base_bytes;
        for sender in senders.clone() {
            remaining = remaining
                .checked_sub(wire_len(sender.address)?)
                .ok_or(Denial::EnvelopeSize)?;
        }
        // Even the shortest P1 has these fields. A delivery needs at least
        // the To prefix and an expansion also needs a list name and tab.
        let fields = "Sender: \r\nMessage-Id: \r\nRecipients:\r\nOn-Behalf-Of:\r\nTimestamp: 0";
        if remaining < wire_len(fields)? {
            return Err(Denial::EnvelopeSize);
        }
        let mut bytes = self.base_bytes;
        for (entries, prefix) in [
            (self.recipients, "\r\nTo: "),
            (self.expanded, "\r\nExpanded: x\t"),
        ] {
            let overhead = wire_len(prefix)?;
            for record in entries {
                let minimum = overhead
                    .checked_add(wire_len(record.mailbox.address)?)
                    .ok_or(Denial::EnvelopeSize)?;
                if record.envelope_bytes < minimum {
                    return Err(Denial::EnvelopeSize);
                }
                bytes = bytes
                    .checked_add(record.envelope_bytes)
                    .ok_or(Denial::EnvelopeSize)?;
            }
        }
        if bytes > policy.max_envelope_bytes {
            return Err(Denial::EnvelopeSize);
        }

        let mut ids = HashSet::new();
        let mut addresses = HashSet::new();
        ids.try_reserve(chain.len())
            .map_err(|_| Denial::AllocationFailed)?;
        addresses
            .try_reserve(chain.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for target in chain {
            if !ids.insert(target.mailbox_id) || !addresses.insert(canonical(target.address)?) {
                return Err(Denial::JournalLoop);
            }
        }
        for mailbox in senders.chain(records.map(|r| r.mailbox)) {
            if ids.contains(&mailbox.mailbox_id) || addresses.contains(&canonical(mailbox.address)?)
            {
                return Err(Denial::JournalLoop);
            }
        }
        Ok((count, bytes))
    }
}

fn wire_len(text: &str) -> Result<u64, Denial> {
    u64::try_from(text.len()).map_err(|_| Denial::EnvelopeSize)
}

// Match journal_wrap_policy's ASCII dot-atom and DNS contract. The authz URL
// parser applies url::Host::parse rules and permits public IPs, so exclude all
// numeric endings first, including shortened, octal and hexadecimal literals.
fn canonical(address: &str) -> Result<String, Denial> {
    if address.len() > 254 {
        return Err(Denial::InvalidMailbox);
    }
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidMailbox)?;
    let (_, last) = domain.rsplit_once('.').ok_or(Denial::InvalidMailbox)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        || !domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Denial::InvalidMailbox);
    }
    let mut key = String::new();
    key.try_reserve(254 + "https://".len())
        .map_err(|_| Denial::AllocationFailed)?;
    key.push_str("https://");
    key.push_str(domain);
    if !setjoin_authz::ssrf::valid_url(&key) {
        return Err(Denial::InvalidMailbox);
    }
    key.clear();
    key.push_str(address);
    key.make_ascii_lowercase();
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CEILING: Policy = Policy {
        max_recipients: 4,
        max_envelope_bytes: 512,
        retention_days: 365,
    };
    const POLICY: Policy = Policy {
        max_recipients: 2,
        max_envelope_bytes: 192,
        retention_days: 30,
    };
    const JOURNAL: Mailbox<'static> = Mailbox {
        tenant_id: 7,
        mailbox_id: 10,
        address: "Vault@archive.test",
    };
    const NEXT: Mailbox<'static> = Mailbox {
        mailbox_id: 11,
        address: "next@archive.test",
        ..JOURNAL
    };
    const SENDER: Mailbox<'static> = Mailbox {
        mailbox_id: 12,
        address: "sender@example.test",
        ..JOURNAL
    };
    const DELIVERY: Recipient<'static> = Recipient {
        mailbox: Mailbox {
            mailbox_id: 13,
            address: "member@example.test",
            ..JOURNAL
        },
        envelope_bytes: 26,
    };
    const EXPANSION: Recipient<'static> = Recipient {
        envelope_bytes: 38,
        ..DELIVERY
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            rule_id: 15,
            actor_id: ActorId::new(3).unwrap(),
            generation: Generation(2),
        }
    }

    fn guard() -> JournalRecipientCapGuard {
        JournalRecipientCapGuard::new(binding(), CEILING).unwrap()
    }

    fn live() -> Snapshot {
        Snapshot {
            binding: binding(),
            legal_hold: false,
            immutable: false,
            locked: false,
            state: State::Active,
            policy: Some(POLICY),
            journal_mailbox_id: JOURNAL.mailbox_id,
        }
    }

    fn envelope() -> Envelope<'static> {
        Envelope {
            binding: binding(),
            already_journaled: false,
            sender: SENDER,
            on_behalf_of: None,
            base_bytes: 128,
            recipients: &[DELIVERY],
            expanded: &[EXPANSION],
            target_chain: Some(&[JOURNAL, NEXT]),
            retention_days: 30,
        }
    }

    fn check(
        guard: &mut JournalRecipientCapGuard,
        live: Snapshot,
        envelope: Envelope<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        guard.check_with(live, envelope, now, |_| Ok(()))
    }

    #[test]
    fn security_permissions_match_canonical_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn exact_direct_session_tenant_and_unconfined_write_required() {
        let b = binding();
        let session = (b.actor_id, b.generation);
        let writer = Writer {
            user: session,
            admin: session,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&BTreeSet::from(["security".into()])),
            permissions: &BTreeSet::from([WRITE.into(), "users.read".into()]),
        };
        assert_eq!(writer.require_direct_user(b, |_| false), Ok(()));
        for invalid in [
            Writer {
                domain: None,
                ..writer
            },
            Writer {
                domain: Some(8),
                ..writer
            },
            Writer {
                direct: false,
                ..writer
            },
            Writer {
                user: (b.actor_id, Generation(0)),
                ..writer
            },
            Writer {
                admin: (b.actor_id, Generation(3)),
                ..writer
            },
            Writer {
                admin: (ActorId::new(2).unwrap(), b.generation),
                ..writer
            },
            Writer {
                admin_scope: Some(8),
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer {
                classes: None,
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::new()),
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::from(["security.extra".into()])),
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..writer
            },
            Writer {
                permissions: &BTreeSet::from(["compliance.read".into()]),
                ..writer
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(b, |_| true),
                Err(Denial::Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "audit.read",
            "compliance.write.extra",
            "*",
        ] {
            let grants = BTreeSet::from([WRITE.into(), extra.into()]);
            let mixed = Writer {
                permissions: &grants,
                ..writer
            };
            assert_eq!(
                mixed.require_direct_user(b, |_| true),
                Err(Denial::Forbidden)
            );
        }
        for scoped in [
            Writer { roles: 2, ..writer },
            Writer {
                admin_scope: None,
                ..writer
            },
        ] {
            assert_eq!(
                scoped.require_direct_user(b, |_| false),
                Err(Denial::Forbidden)
            );
            assert_eq!(scoped.require_direct_user(b, |p| p == [WRITE]), Ok(()));
        }
    }

    #[test]
    fn binding_mismatch_neither_injects_nor_discloses_a_fence() {
        let b = binding();
        for invalid in [
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding { tenant_id: 0, ..b },
            Binding { rule_id: -1, ..b },
        ] {
            assert!(matches!(
                JournalRecipientCapGuard::new(invalid, CEILING),
                Err(Denial::BindingMismatch)
            ));
        }
        for other in [
            Binding { tenant_id: 8, ..b },
            Binding { rule_id: 16, ..b },
            Binding {
                actor_id: ActorId::new(4).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(3),
                ..b
            },
        ] {
            let mut g = guard();
            let foreign = Snapshot {
                binding: other,
                legal_hold: true,
                ..live()
            };
            assert_eq!(g.observe(foreign), Err(Denial::BindingMismatch));
            assert_eq!(g.observe(live()), Ok(()));
            let wrong = Envelope {
                binding: other,
                ..envelope()
            };
            let locked = Snapshot {
                locked: true,
                ..live()
            };
            assert_eq!(
                check(&mut g, locked, wrong, -1),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(g.observe(foreign), Err(Denial::BindingMismatch));
            assert_eq!(g.observe(live()), Err(Denial::Locked));
        }
    }

    #[test]
    fn terminal_priority_survives_clear_snapshots_bad_clocks_and_denied_writers() {
        let mut g = guard();
        let mut s = Snapshot {
            state: State::Revoked,
            policy: None,
            ..live()
        };
        for reason in [
            Denial::Revoked,
            Denial::Locked,
            Denial::Immutable,
            Denial::LegalHold,
        ] {
            s.locked |= reason == Denial::Locked;
            s.immutable |= reason == Denial::Immutable;
            s.legal_hold |= reason == Denial::LegalHold;
            assert_eq!(
                g.check_with(s, envelope(), i64::MAX, |_| panic!("authorization ran")),
                Err(reason)
            );
            let clear = Snapshot {
                state: State::Quarantined,
                ..live()
            };
            assert_eq!(check(&mut g, clear, envelope(), -1), Err(reason));
            assert_eq!(
                g.check_with(live(), envelope(), 1, |_| Err(Denial::Forbidden)),
                Err(reason)
            );
            assert_eq!(guard().observe(s), Err(reason));
        }
        assert_eq!((g.held_floor, g.last_now), (0, 0));
    }

    #[test]
    fn quarantine_is_transient_and_bad_clocks_are_side_effect_free() {
        let mut g = guard();
        let quarantined = Snapshot {
            state: State::Quarantined,
            ..live()
        };
        assert_eq!(
            check(&mut g, quarantined, envelope(), 100),
            Err(Denial::Quarantined)
        );
        for now in [-1, i64::MAX, 253_402_300_799] {
            assert_eq!(
                g.check_with(live(), envelope(), now, |_| panic!("authorization ran")),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(
            g.check_with(live(), envelope(), 100, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!((g.held_floor, g.last_now), (0, 0));
        assert!(check(&mut g, live(), envelope(), 10).is_ok());
        assert_eq!(
            check(&mut g, live(), envelope(), 9),
            Err(Denial::InvalidClock)
        );
        assert!(check(&mut g, live(), envelope(), 10).is_ok());
    }

    #[test]
    fn invalid_limits_never_clamp_or_poison_floor_or_clock() {
        let mut g = guard();
        for ceiling in [Policy::MAX, CEILING] {
            for invalid in [
                Policy {
                    max_recipients: 0,
                    ..ceiling
                },
                Policy {
                    max_recipients: ceiling.max_recipients + 1,
                    ..ceiling
                },
                Policy {
                    max_envelope_bytes: 0,
                    ..ceiling
                },
                Policy {
                    max_envelope_bytes: ceiling.max_envelope_bytes + 1,
                    ..ceiling
                },
                Policy {
                    retention_days: 0,
                    ..ceiling
                },
                Policy {
                    retention_days: ceiling.retention_days + 1,
                    ..ceiling
                },
                Policy {
                    retention_days: i64::MAX,
                    ..ceiling
                },
            ] {
                if ceiling.max_recipients == MAX_RECIPIENTS {
                    assert!(matches!(
                        JournalRecipientCapGuard::new(binding(), invalid),
                        Err(Denial::InvalidPolicy)
                    ));
                }
                let s = Snapshot {
                    policy: Some(invalid),
                    ..live()
                };
                assert_eq!(
                    check(&mut g, s, envelope(), 200),
                    Err(Denial::InvalidPolicy)
                );
            }
        }
        let missing = Snapshot {
            policy: None,
            ..live()
        };
        assert_eq!(
            check(&mut g, missing, envelope(), 200),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!((g.held_floor, g.last_now), (0, 0));
        assert!(check(&mut g, live(), envelope(), 1).is_ok());
    }

    #[test]
    fn only_policy_minima_ratchet_and_clock_cannot_mask_a_shorter_duration() {
        let mut g = guard();
        let long = Envelope {
            retention_days: 90,
            ..envelope()
        };
        assert!(check(&mut g, live(), long, 0).is_ok());
        assert_eq!(g.held_floor, 30);
        let strict = Snapshot {
            policy: Some(Policy {
                retention_days: 60,
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(
            check(&mut g, strict, envelope(), 5),
            Err(Denial::RetentionFloor)
        );
        assert_eq!(
            check(&mut g, live(), envelope(), 10_000_000),
            Err(Denial::RetentionFloor)
        );
        assert_eq!((g.held_floor, g.last_now), (60, 0));
        let exact = Envelope {
            retention_days: 60,
            ..envelope()
        };
        assert_eq!(
            check(&mut g, live(), exact, 10_000_000)
                .unwrap()
                .retain_until,
            10_000_000 + 60 * 86_400
        );
        assert_eq!(g.held_floor, 60);
    }

    #[test]
    fn retention_must_fit_both_the_tenant_ceiling_and_the_utc_horizon() {
        let mut g = guard();
        for retention_days in [0, -1, CEILING.retention_days + 1, i64::MAX] {
            let e = Envelope {
                retention_days,
                ..envelope()
            };
            assert_eq!(check(&mut g, live(), e, 1), Err(Denial::RetentionFloor));
        }
        let last = 253_402_300_799;
        let latest = last - CEILING.retention_days * 86_400;
        let e = Envelope {
            retention_days: CEILING.retention_days,
            ..envelope()
        };
        assert_eq!(
            check(&mut g, live(), e, latest + 1),
            Err(Denial::InvalidClock)
        );
        assert_eq!((g.held_floor, g.last_now), (0, 0));
        assert_eq!(check(&mut g, live(), e, latest).unwrap().retain_until, last);
    }

    #[test]
    fn blind_delivery_and_list_provenance_match_the_serialized_p1_budget() {
        use crate::journal_wrap_envelope as wire;
        let address = DELIVERY.mailbox.address;
        let p1 = wire::JournalEnvelope {
            sender: SENDER.address,
            message_id: "<m@example.test>",
            recipients: vec![wire::Recipient::Bcc(address)],
            expanded: vec![wire::Expansion {
                list: "staff1",
                member: address,
            }],
            on_behalf_of: None,
            timestamp_unix: 0,
        };
        let report =
            wire::build_journal_envelope(&p1, b"From: a@example.test\r\n\r\nbody", false).unwrap();
        let text = std::str::from_utf8(&report).unwrap();
        let start = text.find("Sender: ").unwrap();
        let body = text.get(start..).unwrap().split_once("\r\n--").unwrap().0;
        let total = wire_len(body).unwrap();
        let (before, records) = body.split_once("\r\nBcc: ").unwrap();
        let (_, after) = records
            .split_once(address)
            .unwrap()
            .1
            .split_once(address)
            .unwrap();
        let base_bytes = wire_len(before).unwrap() + wire_len(after).unwrap();
        let e = Envelope {
            base_bytes,
            ..envelope()
        };
        let mut s = live();
        s.policy = Some(Policy {
            max_envelope_bytes: total,
            ..POLICY
        });
        assert_eq!(check(&mut guard(), s, e, 0).unwrap().envelope_bytes, total);
        s.policy = Some(Policy {
            max_envelope_bytes: total - 1,
            ..POLICY
        });
        assert_eq!(check(&mut guard(), s, e, 0), Err(Denial::EnvelopeSize));
    }

    #[test]
    fn exact_limits_include_duplicates_expansion_records_and_all_overhead() {
        let result = check(&mut guard(), live(), envelope(), 0);
        assert_eq!(
            result,
            Ok(Admission {
                recipients: 2,
                envelope_bytes: 192,
                retain_until: 30 * 86_400
            })
        );
        for denied in [
            Envelope {
                recipients: &[],
                ..envelope()
            },
            Envelope {
                expanded: &[DELIVERY; 2],
                ..envelope()
            },
            Envelope {
                recipients: &[DELIVERY; 2],
                ..envelope()
            },
        ] {
            assert_eq!(
                check(&mut guard(), live(), denied, 0),
                Err(Denial::RecipientLimit)
            );
        }
        for denied in [
            Envelope {
                base_bytes: 129,
                ..envelope()
            },
            Envelope {
                base_bytes: u64::MAX,
                ..envelope()
            },
            Envelope {
                base_bytes: 0,
                ..envelope()
            },
            Envelope {
                expanded: &[DELIVERY],
                ..envelope()
            },
            Envelope {
                expanded: &[Recipient {
                    envelope_bytes: u64::MAX,
                    ..DELIVERY
                }],
                ..envelope()
            },
            Envelope {
                recipients: &[Recipient {
                    envelope_bytes: 1,
                    ..DELIVERY
                }],
                ..envelope()
            },
        ] {
            assert_eq!(
                check(&mut guard(), live(), denied, 0),
                Err(Denial::EnvelopeSize)
            );
        }
    }

    #[test]
    fn require_complete_same_tenant_route_anchored_to_the_journal() {
        for target_chain in [
            None,
            Some(&[][..]),
            Some(&[NEXT]),
            Some(&[JOURNAL; MAX_RULES_PER_TENANT + 1]),
        ] {
            let e = Envelope {
                target_chain,
                ..envelope()
            };
            assert_eq!(check(&mut guard(), live(), e, 0), Err(Denial::InvalidRoute));
        }
        let foreign = Mailbox {
            tenant_id: 8,
            ..NEXT
        };
        for e in [
            Envelope {
                target_chain: Some(&[JOURNAL, foreign]),
                ..envelope()
            },
            Envelope {
                sender: foreign,
                ..envelope()
            },
            Envelope {
                expanded: &[Recipient {
                    mailbox: foreign,
                    ..DELIVERY
                }],
                ..envelope()
            },
        ] {
            assert_eq!(check(&mut guard(), live(), e, 0), Err(Denial::Forbidden));
        }
        let report = Envelope {
            already_journaled: true,
            ..envelope()
        };
        assert_eq!(
            check(&mut guard(), live(), report, 0),
            Err(Denial::AlreadyJournaled)
        );
    }

    #[test]
    fn self_journaling_and_cycles_fail_by_id_or_folded_address_at_any_hop() {
        for alias in [
            Mailbox {
                address: "alias@example.test",
                ..JOURNAL
            },
            Mailbox {
                mailbox_id: 99,
                address: "vAULT@ARCHIVE.TEST",
                ..JOURNAL
            },
            Mailbox {
                address: "other@example.test",
                ..NEXT
            },
            Mailbox {
                mailbox_id: 99,
                address: "NEXT@archive.test",
                ..NEXT
            },
        ] {
            let record = Recipient {
                mailbox: alias,
                ..DELIVERY
            };
            for e in [
                Envelope {
                    target_chain: Some(&[JOURNAL, NEXT, alias]),
                    ..envelope()
                },
                Envelope {
                    sender: alias,
                    ..envelope()
                },
                Envelope {
                    on_behalf_of: Some(alias),
                    ..envelope()
                },
                Envelope {
                    recipients: &[record],
                    ..envelope()
                },
                Envelope {
                    expanded: &[Recipient {
                        mailbox: alias,
                        ..EXPANSION
                    }],
                    ..envelope()
                },
            ] {
                assert_eq!(check(&mut guard(), live(), e, 0), Err(Denial::JournalLoop));
            }
        }
    }

    #[test]
    fn invalid_mailboxes_never_echo_input() {
        assert_eq!(
            canonical("User+Tag@XN--BCHER-KVA.test").unwrap(),
            "user+tag@xn--bcher-kva.test"
        );
        for address in [
            "private@8.8.8.8",
            "private@8.0x080808",
            "private@010.1",
            "private@xn--a.test",
            "private@local",
            "a..b@example.test",
            "x@example.test\r\n",
            "x\u{c}@example.test",
            "x\u{3164}@example.test",
            "x\u{fe0f}@example.test",
            "x\u{e0100}@example.test",
            "x\u{a0}@example.test",
            "x\u{202e}@example.test",
            &"x".repeat(255),
        ] {
            let sender = Mailbox { address, ..SENDER };
            let e = Envelope {
                sender,
                ..envelope()
            };
            assert_eq!(
                format!("{:?}", check(&mut guard(), live(), e, 0)),
                "Err(InvalidMailbox)"
            );
        }
    }
}
