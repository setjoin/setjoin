//! Serialize administrative changes through one guard per provisioned tenant,
//! signing domain and generation. The caller binds the domain to its ID,
//! verifies DNS publication and key custody, and persists history, terminal
//! evidence and clock/policy floors across restarts. Never reset history to
//! make room for a rotation. A denied operation cannot authorize signing.
#![forbid(unsafe_code)]

use crate::dkim_key_length_floor_guard::{Owner, Scope};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub const MAX_ACTIVE: usize = 2;
pub const MAX_GRACE_SECS: u32 = 30 * 86_400;
pub const MAX_HISTORY: usize = crate::dkim_selector_expiry_guard::MAX_HISTORY;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub domain_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_active: usize,
    pub max_grace_secs: u32,
}

impl Policy {
    pub const MAX: Self = Self {
        max_active: MAX_ACTIVE,
        max_grace_secs: MAX_GRACE_SECS,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_active).contains(&self.max_active)
            || !(1..=ceiling.max_grace_secs).contains(&self.max_grace_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Authoritative snapshot for this exact rotation. Stop signals are valid
/// even when the policy service or the clock is unavailable.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub struct Selector<'a> {
    pub name: &'a str,
    /// SHA-256 of the provider-validated DER SubjectPublicKeyInfo.
    pub spki_sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub enum Action {
    Activate,
    Retire { grace_secs: u32 },
    Status,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Active,
    /// Already barred from signing. DNS verification ends at this instant.
    DnsOnly {
        remove_at: i64,
    },
    Retired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidDomain,
    InvalidSelector,
    InvalidDigest,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    Forbidden,
    Compromised,
    Revoked,
    Disabled,
    DuplicateSelector,
    ReusedKey,
    ActiveLimit,
    Capacity,
    UnknownSelector,
    AlreadyRetiring,
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// Include shared permissions. An unknown grant disqualifies the whole set.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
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

fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Denial> {
    let expected = "security";
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || classes.is_none()
        || classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains("mail.security")
        || permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        // An unrelated unconfined assignment cannot widen an OU-only grant.
        || ((roles > 1 || admin_scope.is_none()) && !global_any(&crate::MAIL_SECURITY))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn require_direct_user(
    tenant: i64,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
) -> Result<(), Denial> {
    // Includes the sealed user.domain_id() == Some(tenant) check, nonzero
    // session generation and exclusion of guests, agents and impersonation.
    Scope::require_direct_user(user, tenant).map_err(|_| Denial::Forbidden)?;
    if user.user() != admin.actor() || user.generation() != admin.generation() {
        return Err(Denial::Forbidden);
    }
    require_security(
        tenant,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.is_unconfined(),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        admin.permissions(),
        |wanted| admin.global_any(wanted),
    )
}

struct Entry {
    name: String,
    spki: CtOutput<Sha256>,
    retirement: Option<Retirement>,
}

struct Retirement {
    stopped_at: i64,
    grace_secs: u32,
}

impl Retirement {
    fn state(&self, now: i64, policy: Policy) -> Result<State, Denial> {
        // A later tightening may shorten existing grace, never extend it.
        let ttl = self.grace_secs.min(policy.max_grace_secs);
        let remove_at = self
            .stopped_at
            .checked_add(i64::from(ttl))
            .ok_or(Denial::InvalidClock)?;
        if now < remove_at {
            Ok(State::DnsOnly { remove_at })
        } else {
            Ok(State::Retired)
        }
    }
}

pub struct SelectorRotCapGuard<'a> {
    binding: Binding,
    domain: &'a str,
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    entries: Vec<Entry>,
}

impl<'a> SelectorRotCapGuard<'a> {
    pub fn new(binding: Binding, domain: &'a str, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.domain_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy::MAX)?;
        // Require room for at least one legal selector in the DNS owner.
        Owner::new(domain, "s").map_err(|_| Denial::InvalidDomain)?;
        Ok(Self {
            binding,
            domain,
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            terminal: None,
            entries: Vec::new(),
        })
    }

    /// Feed trusted evidence independently of an administrative request.
    /// A stronger signal supersedes even a previously latched denial.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let reason = if live.compromised || self.terminal == Some(Denial::Compromised) {
            Denial::Compromised
        } else if live.revoked || self.terminal == Some(Denial::Revoked) {
            Denial::Revoked
        } else if live.disabled || self.terminal == Some(Denial::Disabled) {
            Denial::Disabled
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use fresh sealed principals and trusted UTC Unix seconds. Retirement
    /// releases the signing slot immediately but reserves both name and key
    /// permanently. Status requires the same name and key as activation.
    pub fn apply(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        selector: Selector<'_>,
        action: Action,
        now: i64,
    ) -> Result<State, Denial> {
        self.apply_with(live, selector, action, now, |tenant| {
            require_direct_user(tenant, user, admin)
        })
    }

    fn apply_with(
        &mut self,
        live: Live,
        selector: Selector<'_>,
        action: Action,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<State, Denial> {
        self.observe(live)?;
        if now < 0
            || now
                .checked_add(i64::from(MAX_GRACE_SECS))
                .is_none_or(|end| jiff::Timestamp::from_second(end).is_err())
        {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        authorize(self.binding.tenant_id)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        let floor = Policy {
            max_active: policy.max_active.min(self.held_floor.max_active),
            max_grace_secs: policy.max_grace_secs.min(self.held_floor.max_grace_secs),
        };
        if let Action::Retire { grace_secs } = action {
            if !(1..=floor.max_grace_secs).contains(&grace_secs) {
                return Err(Denial::InvalidPolicy);
            }
        }
        self.held_floor = floor;
        self.last_now = now;

        // RFC 6376 multi-label LDH syntax, A-label and complete owner bounds.
        Owner::new(self.domain, selector.name).map_err(|_| Denial::InvalidSelector)?;
        let spki = CtOutput::<Sha256>::new(selector.spki_sha256.into());
        if spki == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidDigest);
        }
        let active = self
            .entries
            .iter()
            .filter(|entry| entry.retirement.is_none())
            .count();
        if matches!(action, Action::Activate) {
            return self.activate(selector.name, spki, active);
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.name.eq_ignore_ascii_case(selector.name) && entry.spki == spki)
            .ok_or(Denial::UnknownSelector)?;
        if let Action::Retire { grace_secs } = action {
            if entry.retirement.is_some() {
                return Err(Denial::AlreadyRetiring);
            }
            entry.retirement = Some(Retirement {
                stopped_at: now,
                grace_secs,
            });
        }
        match &entry.retirement {
            Some(retirement) => retirement.state(now, floor),
            // Tightening below the current count blocks signing until an
            // administrator explicitly retires the surplus key.
            None if active > floor.max_active => Err(Denial::ActiveLimit),
            None => Ok(State::Active),
        }
    }

    fn activate(
        &mut self,
        name: &str,
        spki: CtOutput<Sha256>,
        active: usize,
    ) -> Result<State, Denial> {
        for entry in &self.entries {
            if entry.name.eq_ignore_ascii_case(name) {
                return Err(Denial::DuplicateSelector);
            }
            if entry.spki == spki {
                return Err(Denial::ReusedKey);
            }
        }
        if active >= self.held_floor.max_active {
            return Err(Denial::ActiveLimit);
        }
        if self.entries.len() >= MAX_HISTORY {
            return Err(Denial::Capacity);
        }
        let mut owned = String::new();
        owned
            .try_reserve(name.len())
            .map_err(|_| Denial::Capacity)?;
        owned.push_str(name);
        self.entries.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.entries.push(Entry {
            name: owned,
            spki,
            retirement: None,
        });
        Ok(State::Active)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;
    use Denial::*;
    use State::*;

    const BINDING: Binding = Binding {
        tenant_id: 5,
        domain_id: 9,
        generation: Generation(3),
    };
    const LIVE: Live = Live {
        binding: BINDING,
        compromised: false,
        revoked: false,
        disabled: false,
        policy: Some(Policy::MAX),
    };
    const FIRST: Selector<'static> = key("K-1.2026", 1);
    const SECOND: Selector<'static> = key("next", 2);
    const THIRD: Selector<'static> = key("3", 3);

    const fn key(name: &str, byte: u8) -> Selector<'_> {
        Selector {
            name,
            spki_sha256: [byte; 32],
        }
    }

    fn guard() -> SelectorRotCapGuard<'static> {
        SelectorRotCapGuard::new(BINDING, "example.test", Policy::MAX).unwrap()
    }

    fn run(
        guard: &mut SelectorRotCapGuard<'_>,
        selector: Selector<'_>,
        action: Action,
        now: i64,
    ) -> Result<State, Denial> {
        guard.apply_with(LIVE, selector, action, now, |tenant| {
            assert_eq!(tenant, BINDING.tenant_id);
            Ok(())
        })
    }

    #[test]
    fn overlap_is_bounded_and_grace_is_dns_only_with_an_exclusive_end() {
        let mut g = guard();
        assert_eq!(run(&mut g, FIRST, Activate, 0), Ok(Active));
        assert_eq!(run(&mut g, SECOND, Activate, 0), Ok(Active));
        assert_eq!(run(&mut g, THIRD, Activate, 1), Err(ActiveLimit));
        assert_eq!(
            run(&mut g, key("k-1.2026", 2), Retire { grace_secs: 1 }, 1),
            Err(UnknownSelector)
        );
        assert_eq!(run(&mut g, FIRST, Status, 1), Ok(Active));
        let end = 1 + i64::from(MAX_GRACE_SECS);
        let dns = Ok(DnsOnly { remove_at: end });
        let retire = Retire {
            grace_secs: MAX_GRACE_SECS,
        };
        assert_eq!(run(&mut g, key("k-1.2026", 1), retire, 1), dns);
        assert_eq!(run(&mut g, THIRD, Activate, 1), Ok(Active));
        assert_eq!(run(&mut g, FIRST, retire, 2), Err(AlreadyRetiring));
        assert_eq!(run(&mut g, FIRST, Status, end - 1), dns);
        assert_eq!(run(&mut g, FIRST, Status, end), Ok(Retired));
        assert_eq!(run(&mut g, FIRST, Status, end - 1), Err(ClockRegression));
        assert_eq!(run(&mut g, SECOND, Status, end), Ok(Active));
    }

    #[test]
    fn name_and_key_are_independently_reserved_through_all_phases() {
        let mut g = guard();
        assert_eq!(run(&mut g, FIRST, Activate, 0), Ok(Active));
        for now in 0..=2 {
            if now == 1 {
                assert_eq!(
                    run(&mut g, FIRST, Retire { grace_secs: 1 }, now),
                    Ok(DnsOnly { remove_at: 2 })
                );
            }
            assert_eq!(
                run(&mut g, key("k-1.2026", 2), Activate, now),
                Err(DuplicateSelector)
            );
            assert_eq!(run(&mut g, key("other", 1), Activate, now), Err(ReusedKey));
            assert_eq!(
                run(&mut g, key("other", 0), Activate, now),
                Err(InvalidDigest)
            );
        }
        assert_eq!(run(&mut g, SECOND, Activate, 2), Ok(Active));
    }

    #[test]
    fn reject_invalid_dns_owners_and_bound_the_whole_name() {
        for domain in [
            "bad",
            "bad..test",
            "127.1",
            "0177.0.0.1",
            "127.0.0.1",
            "a\u{3164}.test",
        ] {
            assert!(matches!(
                SelectorRotCapGuard::new(BINDING, domain, Policy::MAX),
                Err(InvalidDomain)
            ));
        }
        let mut g = guard();
        for name in [
            "",
            ".",
            ".a",
            "a.",
            "a..b",
            "-a",
            "a.b-",
            "a_b",
            "xn--a",
            "a b",
            "a\tb",
            "a\rb",
            "a\nb",
            "a\0b",
            "a\u{c}b",
            "a\u{7f}b",
            "a\u{85}b",
            "a\u{a0}b",
            "a\u{34f}b",
            "a\u{200b}b",
            "a\u{202e}b",
            "a\u{2066}b",
            "a\u{115f}b",
            "a\u{1160}b",
            "a\u{3164}b",
            "a\u{ffa0}b",
            "a\u{fe00}b",
            "a\u{fe0f}b",
            "a\u{e0100}b",
            "a\u{e01ef}b",
            &"a".repeat(64),
        ] {
            assert_eq!(run(&mut g, key(name, 1), Activate, 0), Err(InvalidSelector));
        }
        let long = "a".repeat(63);
        let name = format!("{long}.{long}.{long}.{}", "b".repeat(37));
        assert_eq!(name.len() + "._domainkey.example.test".len(), 253);
        assert_eq!(
            run(&mut g, key(&format!("{name}b"), 1), Activate, 0),
            Err(InvalidSelector)
        );
        assert_eq!(run(&mut g, key(&name, 1), Activate, 0), Ok(Active));
        assert_eq!(run(&mut g, key("99.123", 2), Activate, 0), Ok(Active));
    }

    #[test]
    fn binding_precedes_latches_and_matching_events_precede_every_other_check() {
        let mut g = guard();
        for binding in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                domain_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                SelectorRotCapGuard::new(binding, "example.test", Policy::MAX),
                Err(InvalidBinding)
            ));
        }
        let foreign = [
            Binding {
                tenant_id: 6,
                ..BINDING
            },
            Binding {
                domain_id: 10,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ];
        let all = Live {
            disabled: true,
            revoked: true,
            compromised: true,
            policy: None,
            ..LIVE
        };
        for binding in foreign {
            assert_eq!(g.observe(Live { binding, ..all }), Err(InvalidBinding));
        }
        assert_eq!(g.observe(LIVE), Ok(()));
        for (event, reason) in [
            (
                Live {
                    disabled: true,
                    policy: None,
                    ..LIVE
                },
                Disabled,
            ),
            (
                Live {
                    compromised: false,
                    ..all
                },
                Revoked,
            ),
            (all, Compromised),
        ] {
            assert_eq!(
                g.apply_with(event, FIRST, Activate, -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(
                g.apply_with(LIVE, FIRST, Status, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            for binding in foreign {
                assert_eq!(g.observe(Live { binding, ..all }), Err(InvalidBinding));
            }
            assert_eq!(g.observe(LIVE), Err(reason));
        }
        let mut separate = guard();
        assert_eq!(separate.observe(all), Err(Compromised));
        assert_eq!(
            separate.observe(Live {
                revoked: true,
                ..LIVE
            }),
            Err(Compromised)
        );
    }

    #[test]
    fn malformed_policy_clock_and_denied_actor_cannot_poison_either_floor() {
        let mut g = guard();
        let strict = Policy {
            max_active: 1,
            max_grace_secs: 10,
        };
        let tighter = Live {
            policy: Some(strict),
            ..LIVE
        };
        for policy in [
            Policy {
                max_active: 0,
                ..strict
            },
            Policy {
                max_active: MAX_ACTIVE + 1,
                ..strict
            },
            Policy {
                max_grace_secs: 0,
                ..strict
            },
            Policy {
                max_grace_secs: MAX_GRACE_SECS + 1,
                ..strict
            },
        ] {
            assert!(matches!(
                SelectorRotCapGuard::new(BINDING, "example.test", policy),
                Err(InvalidPolicy)
            ));
            let invalid = Live {
                policy: Some(policy),
                ..LIVE
            };
            assert_eq!(
                g.apply_with(invalid, FIRST, Activate, 100, |_| Ok(())),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX - 1, i64::MAX] {
            assert_eq!(
                g.apply_with(tighter, FIRST, Activate, now, |_| Ok(())),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            g.apply_with(tighter, FIRST, Activate, 100, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            g.apply_with(
                Live {
                    policy: None,
                    ..LIVE
                },
                FIRST,
                Activate,
                100,
                |_| Ok(())
            ),
            Err(InvalidPolicy)
        );
        for grace_secs in [0, MAX_GRACE_SECS + 1] {
            assert_eq!(
                run(&mut g, FIRST, Retire { grace_secs }, 100),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(g.held_floor, Policy::MAX);
        assert_eq!(run(&mut g, FIRST, Activate, 0), Ok(Active));

        let mut limited = SelectorRotCapGuard::new(BINDING, "example.test", strict).unwrap();
        assert_eq!(run(&mut limited, FIRST, Activate, 100), Err(InvalidPolicy));
        assert_eq!(
            limited.apply_with(tighter, FIRST, Activate, 0, |_| Ok(())),
            Ok(Active)
        );
    }

    #[test]
    fn stricter_policy_blocks_excess_signers_but_allows_recovery_and_shortens_grace() {
        let mut g = guard();
        assert_eq!(run(&mut g, FIRST, Activate, 1), Ok(Active));
        assert_eq!(run(&mut g, SECOND, Activate, 1), Ok(Active));
        let one = Policy {
            max_active: 1,
            max_grace_secs: 10,
        };
        let live = Live {
            policy: Some(one),
            ..LIVE
        };
        assert_eq!(
            g.apply_with(live, FIRST, Status, 2, |_| Ok(())),
            Err(ActiveLimit)
        );
        assert_eq!(run(&mut g, SECOND, Status, 2), Err(ActiveLimit));
        assert_eq!(
            run(&mut g, FIRST, Retire { grace_secs: 11 }, 20),
            Err(InvalidPolicy)
        );
        assert_eq!(
            run(&mut g, FIRST, Retire { grace_secs: 10 }, 2),
            Ok(DnsOnly { remove_at: 12 })
        );
        assert_eq!(run(&mut g, THIRD, Activate, 2), Err(ActiveLimit));
        assert_eq!(run(&mut g, SECOND, Status, 2), Ok(Active));
        let short = Live {
            policy: Some(Policy {
                max_grace_secs: 2,
                ..one
            }),
            ..LIVE
        };
        assert_eq!(
            g.apply_with(short, FIRST, Status, 3, |_| Ok(())),
            Ok(DnsOnly { remove_at: 4 })
        );
        assert_eq!(run(&mut g, FIRST, Status, 4), Ok(Retired));
    }

    #[test]
    fn full_history_fails_closed_without_evicting_or_blocking_retirement() {
        let mut g = guard();
        for i in 1..=MAX_HISTORY {
            let name = format!("s{i}");
            let selector = Selector {
                name: &name,
                spki_sha256: <Sha256 as sha2::Digest>::digest(name.as_bytes()).into(),
            };
            assert_eq!(run(&mut g, selector, Activate, 1), Ok(Active));
            if i == MAX_HISTORY {
                assert_eq!(run(&mut g, FIRST, Activate, 1), Err(Capacity));
            }
            assert_eq!(
                run(&mut g, selector, Retire { grace_secs: 1 }, 1),
                Ok(DnsOnly { remove_at: 2 })
            );
        }
        assert_eq!(
            run(&mut g, key("S1", 1), Activate, 2),
            Err(DuplicateSelector)
        );
        assert_eq!(run(&mut g, FIRST, Activate, 2), Err(Capacity));
    }

    #[test]
    fn security_grants_match_the_canonical_permission_catalog() {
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
    fn only_unconfined_single_class_mail_security_grants_qualify() {
        let classes = BTreeSet::from([String::from("security")]);
        let mixed = BTreeSet::from([String::from("security"), String::from("audit")]);
        let perms = BTreeSet::from([String::from("mail.security")]);
        let tenant = BINDING.tenant_id;
        let local = Some(tenant);
        let check = |scope, roles, unconfined, sod, permissions: &BTreeSet<String>, global| {
            require_security(
                tenant,
                scope,
                roles,
                unconfined,
                sod,
                permissions,
                |wanted| {
                    assert_eq!(wanted, ["mail.security"]);
                    global
                },
            )
        };
        let good = Some(&classes);
        assert_eq!(check(local, 1, true, good, &perms, false), Ok(()));
        assert_eq!(check(None, 2, true, good, &perms, true), Ok(()));
        assert_eq!(check(None, 1, true, good, &perms, false), Err(Forbidden));
        assert_eq!(check(local, 2, true, good, &perms, false), Err(Forbidden));
        assert_eq!(check(Some(9), 1, true, good, &perms, true), Err(Forbidden));
        assert_eq!(check(local, 0, true, good, &perms, true), Err(Forbidden));
        assert_eq!(check(local, 1, false, good, &perms, true), Err(Forbidden));
        assert_eq!(check(local, 1, true, None, &perms, true), Err(Forbidden));
        assert_eq!(
            check(local, 1, true, Some(&mixed), &perms, true),
            Err(Forbidden)
        );
        for other in [
            "mail.security.extra",
            "users.impersonate",
            "domains.write",
            "audit.read",
        ] {
            let mut invalid = perms.clone();
            invalid.insert(other.into());
            assert_eq!(check(local, 1, true, good, &invalid, true), Err(Forbidden));
        }
    }
}
