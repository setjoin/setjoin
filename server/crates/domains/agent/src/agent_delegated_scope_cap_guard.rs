//! Additional in-memory admission for one tenant. Serialize grant, observation
//! and use through one instance. Supply fresh authority from the server and
//! nondecreasing Unix seconds. Never reuse a grant UUID or change its issuance
//! record. Restore fences and clock continuity on restart or retire all grants.
//! Step-up, durable issuance, resource ACLs and human confirmations still apply.
#![forbid(unsafe_code)]

use crate::agent_grant_scope_cap_guard::{MAX_ACTIVE_PER_TENANT, MAX_ACTIVE_PER_USER};
use setjoin_authz::principals::{AgentPrincipal, UserPrincipal};
use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, Generation};
use std::collections::{BTreeSet, HashMap};

pub const MAX_TTL_SECONDS: i64 = 86_400;

// Pin the vocabulary independently of future OAuth additions. No RBAC
// permissions (including users.impersonate), role grants or wildcards.
const SCOPES: &[&str] = &[
    "mail:read",
    "mail:write_local",
    "mail:act",
    "calendar:read",
    "calendar:write_local",
    "calendar:act",
    "drive:read",
    "drive:write_local",
    "drive:act",
    "chat:read",
    "chat:act",
];

/// Internal reasons only. Return a uniform refusal at the protocol boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    WrongBinding,
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidScope,
    Capacity,
    KillSwitch,
    Revoked,
    Expired,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub agent_id: &'a str,
    pub user_id: ActorId,
    pub grant_id: &'a str,
    pub generation: Generation,
}

impl Binding<'_> {
    fn validate(self, tenant_id: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id
            || self.generation == Generation(0)
            || !(1..=512).contains(&self.agent_id.len())
            || !self
                .agent_id
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'*')
            || self.grant_id.len() != 36
        {
            return Err(Denial::WrongBinding);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ttl_seconds: i64,
    pub max_grants_per_user: usize,
    pub max_grants_per_tenant: usize,
}

impl Policy {
    const HARD_LIMITS: Self = Self {
        max_ttl_seconds: MAX_TTL_SECONDS,
        max_grants_per_user: MAX_ACTIVE_PER_USER,
        max_grants_per_tenant: MAX_ACTIVE_PER_TENANT,
    };

    fn within(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_ttl_seconds).contains(&self.max_ttl_seconds)
            || !(1..=ceiling.max_grants_per_user).contains(&self.max_grants_per_user)
            || !(1..=ceiling.max_grants_per_tenant).contains(&self.max_grants_per_tenant)
            || self.max_grants_per_user > self.max_grants_per_tenant
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trusted directory and policy facts for exactly one binding. Eligibility
/// covers both subjects. Supply known stops even if other facts are unavailable.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub kill_switch: bool,
    pub revoked: bool,
    pub eligible: bool,
    pub policy: Policy,
    /// Current user-delegable scopes after organization and client policy.
    pub user_scopes: &'a [&'a str],
}

/// Immutable, server-resolved consent record. Retries use the original times.
#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub binding: Binding<'a>,
    pub issued_at: i64,
    pub ttl_seconds: i64,
    pub requested_scopes: &'a [&'a str],
    pub granted_scopes: &'a [&'a str],
}

// Private projection so only a sealed principal can supply the grantor.
#[derive(Clone, Copy)]
struct Grantor {
    domain_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonating: bool,
    agent_backed: bool,
}

impl Grantor {
    fn require_direct_user(self, binding: Binding<'_>) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation != binding.generation
            || self.guest
            || self.impersonating
            || self.agent_backed
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Every ceiling is already validated. Exact equality is allowed. No partial
// acceptance, deduplication, case folding or implication between scopes.
fn subset(mut scopes: &[&str], ceiling: &[&str]) -> Result<(), Denial> {
    if scopes.is_empty() || scopes.len() > ceiling.len() {
        return Err(Denial::InvalidScope);
    }
    while let Some((scope, rest)) = scopes.split_first() {
        if scope.len() > 32 || !ceiling.contains(scope) || rest.contains(scope) {
            return Err(Denial::InvalidScope);
        }
        scopes = rest;
    }
    Ok(())
}

struct Entry<'a> {
    binding: Binding<'a>,
    granted_scopes: &'a [&'a str],
    issued_at: i64,
    expires_at: i64,
    terminal: Option<Denial>,
}

pub struct AgentDelegatedScopeCapGuard<'a> {
    tenant_id: i64,
    ceiling: Policy,
    last_now: i64,
    grants: HashMap<&'a str, Entry<'a>>,
}

impl<'a> AgentDelegatedScopeCapGuard<'a> {
    pub fn new(tenant_id: i64, ceiling: Policy) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::WrongBinding);
        }
        ceiling.within(Policy::HARD_LIMITS)?;
        Ok(Self {
            tenant_id,
            ceiling,
            last_now: 0,
            grants: HashMap::new(),
        })
    }

    /// Clockless and allocation-free. Deliver authority events for registered
    /// grants even when no principal can be minted. Success confers no rights.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        self.observe_for(live, Some(live.binding))
    }

    fn observe_for(&mut self, live: Live<'_>, expected: Option<Binding<'_>>) -> Result<(), Denial> {
        live.binding.validate(self.tenant_id)?;
        let entry = self
            .grants
            .get_mut(live.binding.grant_id)
            .filter(|entry| entry.binding == live.binding)
            .ok_or(Denial::WrongBinding)?;
        if live.kill_switch {
            entry.terminal = Some(Denial::KillSwitch);
        } else if live.revoked {
            entry.terminal.get_or_insert(Denial::Revoked);
        }
        // Deliver the authority event even with an unrelated caller, but
        // check the caller's binding before returning any latched reason.
        if expected != Some(live.binding) {
            return Err(Denial::WrongBinding);
        }
        match entry.terminal {
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }

    fn validate_live(&self, live: Live<'_>, now: i64) -> Result<(), Denial> {
        if !live.eligible {
            return Err(Denial::Forbidden);
        }
        live.policy.within(self.ceiling)?;
        if now < 0 || now < self.last_now || now.checked_add(MAX_TTL_SECONDS).is_none() {
            return Err(Denial::InvalidTime);
        }
        subset(live.user_scopes, SCOPES)
    }

    /// Admit one fresh grant after direct user consent and step-up.
    pub fn grant(
        &mut self,
        user: &UserPrincipal,
        grant: Grant<'a>,
        live: Live<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let grantor = Grantor {
            domain_id: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonating: user.impersonator().is_some(),
            agent_backed: user.agent_grant_id().is_some(),
        };
        self.issue(grantor, grant, live, now)
    }

    fn issue(
        &mut self,
        grantor: Grantor,
        grant: Grant<'a>,
        live: Live<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let key = grant.binding;
        // A repeated issuance attempt must still deliver a matching stop.
        live.binding.validate(self.tenant_id)?;
        if self.grants.contains_key(live.binding.grant_id) {
            self.observe_for(live, Some(key))?;
            return Err(Denial::WrongBinding);
        }
        if key != live.binding || parse_nonzero_uuid(key.grant_id).as_deref() != Some(key.grant_id)
        {
            return Err(Denial::WrongBinding);
        }
        if grant.issued_at < 0 || !(1..=MAX_TTL_SECONDS).contains(&grant.ttl_seconds) {
            return Err(Denial::InvalidTime);
        }
        let expires_at = grant
            .issued_at
            .checked_add(grant.ttl_seconds)
            .ok_or(Denial::InvalidTime)?;
        let mut entry = Entry {
            binding: key,
            granted_scopes: &[],
            issued_at: grant.issued_at,
            expires_at,
            terminal: None,
        };
        // A stop can race first issuance. Pin only the trusted record's
        // identity and absolute window, never unvalidated scopes or a new time.
        if live.kill_switch || live.revoked {
            self.store(entry, self.last_now)?;
            return self.observe(live);
        }
        grantor.require_direct_user(key)?;
        self.validate_live(live, now)?;
        if grant.issued_at > now || grant.ttl_seconds > live.policy.max_ttl_seconds {
            return Err(Denial::InvalidTime);
        }
        if now >= expires_at {
            return Err(Denial::Expired);
        }
        subset(grant.requested_scopes, SCOPES)?;
        subset(grant.granted_scopes, grant.requested_scopes)?;
        subset(grant.granted_scopes, live.user_scopes)?;

        let active = self
            .grants
            .values()
            .filter(|e| e.expires_at > now && e.terminal.is_none());
        if active.clone().count() >= live.policy.max_grants_per_tenant
            || active.filter(|e| e.binding.user_id == key.user_id).count()
                >= live.policy.max_grants_per_user
        {
            return Err(Denial::Capacity);
        }
        entry.granted_scopes = grant.granted_scopes;
        self.store(entry, now)?;
        self.last_now = now;
        Ok(())
    }

    // Bound retained stops separately from live concurrency. A revoked
    // UUID cannot be reissued, but another grant can take its active slot.
    fn store(&mut self, entry: Entry<'a>, now: i64) -> Result<(), Denial> {
        let retained = self.grants.values().filter(|e| e.expires_at > now);
        if retained.clone().count() >= MAX_ACTIVE_PER_TENANT
            || retained
                .filter(|e| e.binding.user_id == entry.binding.user_id)
                .count()
                >= MAX_ACTIVE_PER_USER
        {
            return Err(Denial::Capacity);
        }
        // A failed admission must not discard fences using a time that
        // will not be committed to last_now.
        self.grants.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.grants.retain(|_, e| e.expires_at > now);
        self.grants.insert(entry.binding.grant_id, entry);
        Ok(())
    }

    /// Require a fresh PolicyGate principal and server-selected operation scopes.
    pub fn authorize(
        &mut self,
        agent: &AgentPrincipal,
        live: Live<'_>,
        required: &[&str],
        now: i64,
    ) -> Result<(), Denial> {
        let actor = agent.domain_id().map(|tenant_id| Binding {
            tenant_id,
            agent_id: agent.client_id(),
            user_id: agent.user(),
            grant_id: agent.grant_id(),
            generation: agent.generation(),
        });
        self.check(actor, agent.scopes(), live, required, now)
    }

    fn check(
        &mut self,
        actor: Option<Binding<'_>>,
        effective: &BTreeSet<String>,
        live: Live<'_>,
        required: &[&str],
        now: i64,
    ) -> Result<(), Denial> {
        self.observe_for(live, actor)?;
        self.validate_live(live, now)?;
        subset(required, live.user_scopes)?;
        if effective.is_empty()
            || effective.len() > live.user_scopes.len()
            || !effective
                .iter()
                .all(|s| s.len() <= 32 && live.user_scopes.contains(&s.as_str()))
            || !required.iter().all(|s| effective.contains(*s))
        {
            return Err(Denial::InvalidScope);
        }
        let entry = self
            .grants
            .get_mut(live.binding.grant_id)
            .ok_or(Denial::WrongBinding)?;
        let granted = entry.granted_scopes;
        if effective.len() > granted.len()
            || !effective.iter().all(|s| granted.contains(&s.as_str()))
        {
            return Err(Denial::InvalidScope);
        }
        let policy_end = entry
            .issued_at
            .checked_add(live.policy.max_ttl_seconds)
            .ok_or(Denial::InvalidTime)?;
        self.last_now = now;
        if now >= entry.expires_at || now >= policy_end {
            entry.terminal = Some(Denial::Expired);
            return Err(Denial::Expired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const READ: &[&str] = &["mail:read"];
    const BOTH: &[&str] = &["mail:read", "drive:read"];
    const FIRST: &str = "00000000-0000-4000-8000-000000000001";
    const SECOND: &str = "00000000-0000-4000-8000-000000000002";
    const THIRD: &str = "00000000-0000-4000-8000-000000000003";
    const POLICY: Policy = Policy {
        max_ttl_seconds: 100,
        max_grants_per_user: 1,
        max_grants_per_tenant: 2,
    };

    fn key() -> Binding<'static> {
        Binding {
            tenant_id: 9,
            agent_id: "assistant",
            user_id: ActorId::new(11).unwrap(),
            grant_id: FIRST,
            generation: Generation(7),
        }
    }

    fn user(k: Binding<'_>) -> Grantor {
        Grantor {
            domain_id: Some(k.tenant_id),
            user_id: k.user_id,
            generation: k.generation,
            guest: false,
            impersonating: false,
            agent_backed: false,
        }
    }

    fn grant(k: Binding<'_>) -> Grant<'_> {
        Grant {
            binding: k,
            issued_at: 0,
            ttl_seconds: 60,
            requested_scopes: BOTH,
            granted_scopes: READ,
        }
    }

    fn live(k: Binding<'_>) -> Live<'_> {
        Live {
            binding: k,
            kill_switch: false,
            revoked: false,
            eligible: true,
            policy: POLICY,
            user_scopes: BOTH,
        }
    }

    fn scopes(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|s| (*s).to_owned()).collect()
    }

    fn empty<'a>() -> AgentDelegatedScopeCapGuard<'a> {
        AgentDelegatedScopeCapGuard::new(9, POLICY).unwrap()
    }

    fn active() -> AgentDelegatedScopeCapGuard<'static> {
        let mut g = empty();
        let k = key();
        g.issue(user(k), grant(k), live(k), 0).unwrap();
        g
    }

    #[test]
    fn equality_and_narrowing_are_allowed_but_widening_is_atomic() {
        assert_eq!(SCOPES, crate::oauth::ALL_SUPPORTED_SCOPES);
        let k = key();
        let mut g = empty();
        let all = Grant {
            requested_scopes: SCOPES,
            granted_scopes: SCOPES,
            ..grant(k)
        };
        let authority = Live {
            user_scopes: SCOPES,
            ..live(k)
        };
        assert_eq!(g.issue(user(k), all, authority, 0), Ok(()));
        assert_eq!(
            g.check(Some(k), &scopes(SCOPES), authority, SCOPES, 0),
            Ok(())
        );

        let mut g = empty();
        for (requested_scopes, granted_scopes) in [
            (READ, BOTH),
            (READ, &["drive:read"]),
            (BOTH, &["mail:act"]),
            (BOTH, &[]),
            (&[], READ),
            (BOTH, &["mail:read", "mail:read"]),
            (&["mail:read"; 12], READ),
        ] {
            let bad = Grant {
                requested_scopes,
                granted_scopes,
                ..grant(k)
            };
            assert_eq!(g.issue(user(k), bad, live(k), 10), Err(InvalidScope));
        }
        let narrowed = Live {
            user_scopes: READ,
            ..live(k)
        };
        let widened = Grant {
            granted_scopes: BOTH,
            ..grant(k)
        };
        assert_eq!(g.issue(user(k), widened, narrowed, 10), Err(InvalidScope));
        assert_eq!(g.issue(user(k), grant(k), narrowed, 0), Ok(()));
        assert_eq!(
            g.check(Some(k), &scopes(BOTH), live(k), READ, 1),
            Err(InvalidScope)
        );
        assert_eq!(
            g.check(Some(k), &scopes(READ), live(k), BOTH, 1),
            Err(InvalidScope)
        );
        let lost = Live {
            user_scopes: &["drive:read"],
            ..live(k)
        };
        assert_eq!(
            g.check(Some(k), &scopes(READ), lost, READ, 1),
            Err(InvalidScope)
        );
        assert_eq!(g.check(Some(k), &scopes(READ), narrowed, READ, 0), Ok(()));
    }

    #[test]
    fn privileged_or_malformed_scopes_never_enter_any_ceiling() {
        let k = key();
        for invalid in [
            "users.impersonate",
            "roles.grant",
            "admin.roles.grant",
            "admin:write",
            "admin",
            "mail:*",
            "*",
            "mail:read.more",
            "MAIL:READ",
            "mail:read ",
            "mail:read\u{c}",
            "mail:\u{3164}read",
            "mail:read\u{fe00}",
            "",
        ] {
            let mixed = &["mail:read", invalid];
            let mut g = empty();
            let request = Grant {
                requested_scopes: mixed,
                ..grant(k)
            };
            let authority = Live {
                user_scopes: mixed,
                ..live(k)
            };
            assert_eq!(g.issue(user(k), request, live(k), 1), Err(InvalidScope));
            assert_eq!(g.issue(user(k), grant(k), authority, 1), Err(InvalidScope));
            assert_eq!(g.issue(user(k), grant(k), live(k), 0), Ok(()));
            assert_eq!(
                g.check(Some(k), &scopes(mixed), live(k), READ, 1),
                Err(InvalidScope)
            );
            assert_eq!(
                g.check(Some(k), &scopes(READ), live(k), mixed, 1),
                Err(InvalidScope)
            );
            assert_eq!(
                g.check(Some(k), &scopes(READ), authority, READ, 1),
                Err(InvalidScope)
            );
            assert_eq!(g.last_now, 0);
        }
    }

    #[test]
    fn direct_user_only_and_no_unbound_or_ambiguous_ids() {
        let k = key();
        let u = user(k);
        let mut g = empty();
        for bad in [
            Grantor {
                domain_id: None,
                ..u
            },
            Grantor {
                domain_id: Some(8),
                ..u
            },
            Grantor {
                user_id: ActorId::new(12).unwrap(),
                ..u
            },
            Grantor {
                generation: Generation(6),
                ..u
            },
            Grantor { guest: true, ..u },
            Grantor {
                impersonating: true,
                ..u
            },
            Grantor {
                agent_backed: true,
                ..u
            },
        ] {
            assert_eq!(g.issue(bad, grant(k), live(k), 1), Err(Forbidden));
        }
        for bad in [
            Binding { tenant_id: 8, ..k },
            Binding {
                generation: Generation(0),
                ..k
            },
            Binding { agent_id: "", ..k },
            Binding { agent_id: "*", ..k },
            Binding {
                agent_id: "a\u{c}",
                ..k
            },
            Binding {
                agent_id: "a\u{a0}",
                ..k
            },
            Binding {
                agent_id: "a\u{115f}",
                ..k
            },
            Binding {
                agent_id: "a\u{1160}",
                ..k
            },
            Binding {
                agent_id: "a\u{3164}",
                ..k
            },
            Binding {
                agent_id: "a\u{ffa0}",
                ..k
            },
            Binding {
                agent_id: "a\u{e0100}",
                ..k
            },
            Binding {
                agent_id: "a\u{fe0f}",
                ..k
            },
            Binding {
                grant_id: "00000000-0000-0000-0000-000000000000",
                ..k
            },
            Binding {
                grant_id: "00000000-0000-4000-8000-00000000000A",
                ..k
            },
            Binding { grant_id: "", ..k },
        ] {
            assert_eq!(
                g.issue(user(bad), grant(bad), live(bad), 1),
                Err(WrongBinding)
            );
        }
        assert!(g.grants.is_empty());
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn binding_precedes_latch_and_mismatches_cannot_revoke_or_read_it() {
        let k = key();
        let mut g = active();
        let wrong = [
            Binding { tenant_id: 3, ..k },
            Binding {
                agent_id: "other",
                ..k
            },
            Binding {
                user_id: ActorId::new(12).unwrap(),
                ..k
            },
            Binding {
                grant_id: SECOND,
                ..k
            },
            Binding {
                generation: Generation(8),
                ..k
            },
            Binding {
                generation: Generation(0),
                ..k
            },
        ];
        for other in wrong {
            assert_eq!(
                g.observe(Live {
                    revoked: true,
                    ..live(other)
                }),
                Err(WrongBinding)
            );
            assert_eq!(
                g.check(Some(other), &scopes(READ), live(k), READ, 0),
                Err(WrongBinding)
            );
        }
        assert_eq!(g.check(Some(k), &scopes(READ), live(k), READ, 0), Ok(()));
        let stop = Live {
            revoked: true,
            ..live(k)
        };
        assert_eq!(
            g.check(None, &scopes(READ), stop, READ, -1),
            Err(WrongBinding)
        );
        assert_eq!(g.observe(live(k)), Err(Revoked));
        for other in wrong {
            assert_eq!(g.observe(live(other)), Err(WrongBinding));
            assert_eq!(
                g.check(Some(other), &scopes(READ), live(k), READ, 0),
                Err(WrongBinding)
            );
        }
    }

    #[test]
    fn stops_win_over_clock_policy_and_eligibility_and_are_key_local() {
        let k = key();
        let other = Binding {
            grant_id: SECOND,
            ..k
        };
        let mut g = active();
        let bad = Live {
            eligible: false,
            policy: Policy {
                max_ttl_seconds: 0,
                ..POLICY
            },
            user_scopes: &[],
            ..live(k)
        };
        assert_eq!(
            g.check(Some(k), &scopes(READ), bad, READ, 1),
            Err(Forbidden)
        );
        assert_eq!(g.check(Some(k), &scopes(READ), live(k), READ, 0), Ok(()));
        let revoked = Live {
            revoked: true,
            ..bad
        };
        assert_eq!(
            g.check(Some(k), &scopes(&[]), revoked, &[], -1),
            Err(Revoked)
        );
        assert_eq!(
            g.check(Some(k), &scopes(READ), bad, READ, i64::MAX),
            Err(Revoked)
        );
        assert_eq!(
            g.observe(Live {
                kill_switch: true,
                ..revoked
            }),
            Err(KillSwitch)
        );
        assert_eq!(g.observe(revoked), Err(KillSwitch));
        assert_eq!(g.issue(user(k), grant(k), live(k), 0), Err(KillSwitch));
        assert_eq!(g.issue(user(k), grant(other), live(other), 0), Ok(()));
        assert_eq!(
            g.check(Some(other), &scopes(READ), live(other), READ, 0),
            Ok(())
        );
        assert_eq!(g.observe(live(k)), Err(KillSwitch));

        let mut fresh = empty();
        let stop = Live {
            kill_switch: true,
            ..revoked
        };
        let guest = Grantor {
            guest: true,
            ..user(k)
        };
        assert_eq!(
            fresh.issue(guest, grant(k), stop, i64::MAX),
            Err(KillSwitch)
        );
        assert_eq!(fresh.last_now, 0);
        assert_eq!(fresh.issue(user(k), grant(k), live(k), 0), Err(KillSwitch));
    }

    #[test]
    fn policy_bounds_are_not_clamped_and_bad_live_data_cannot_advance_time() {
        let k = key();
        let hard = Policy::HARD_LIMITS;
        for bad in [
            Policy {
                max_ttl_seconds: 0,
                ..hard
            },
            Policy {
                max_ttl_seconds: MAX_TTL_SECONDS + 1,
                ..hard
            },
            Policy {
                max_grants_per_user: 0,
                ..hard
            },
            Policy {
                max_grants_per_user: MAX_ACTIVE_PER_USER + 1,
                ..hard
            },
            Policy {
                max_grants_per_tenant: 0,
                ..hard
            },
            Policy {
                max_grants_per_tenant: MAX_ACTIVE_PER_TENANT + 1,
                ..hard
            },
            Policy {
                max_grants_per_tenant: 1,
                ..hard
            },
        ] {
            assert!(matches!(
                AgentDelegatedScopeCapGuard::new(9, bad),
                Err(InvalidPolicy)
            ));
        }
        assert!(matches!(
            AgentDelegatedScopeCapGuard::new(0, hard),
            Err(WrongBinding)
        ));
        let mut g = active();
        for policy in [
            Policy {
                max_ttl_seconds: -1,
                ..POLICY
            },
            Policy {
                max_ttl_seconds: 101,
                ..POLICY
            },
            Policy {
                max_grants_per_tenant: 3,
                ..POLICY
            },
            Policy {
                max_grants_per_user: 2,
                ..POLICY
            },
        ] {
            let invalid = Live { policy, ..live(k) };
            assert_eq!(
                g.check(Some(k), &scopes(READ), invalid, READ, 100),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                g.check(Some(k), &scopes(READ), live(k), READ, now),
                Err(InvalidTime)
            );
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(g.check(Some(k), &scopes(READ), live(k), READ, 0), Ok(()));
    }

    #[test]
    fn original_deadline_is_exclusive_and_retries_never_extend_it() {
        let k = key();
        let policy = Policy::HARD_LIMITS;
        let authority = Live { policy, ..live(k) };
        let mut g = AgentDelegatedScopeCapGuard::new(9, policy).unwrap();
        for (issued_at, ttl_seconds, now) in [
            (-1, 1, 0),
            (1, 1, 0),
            (0, 0, 0),
            (0, -1, 0),
            (0, MAX_TTL_SECONDS + 1, 0),
            (i64::MAX - 1, 2, i64::MAX - 1),
            (0, 1, -1),
            (0, 1, i64::MAX),
        ] {
            let bad = Grant {
                issued_at,
                ttl_seconds,
                ..grant(k)
            };
            assert_eq!(g.issue(user(k), bad, authority, now), Err(InvalidTime));
        }
        assert!(g.grants.is_empty());
        assert_eq!(g.last_now, 0);
        let day = Grant {
            ttl_seconds: MAX_TTL_SECONDS,
            ..grant(k)
        };
        assert_eq!(g.issue(user(k), day, authority, 5), Ok(()));
        assert_eq!(g.issue(user(k), day, authority, 10), Err(WrongBinding));
        assert_eq!(
            g.check(Some(k), &scopes(READ), authority, READ, 86_399),
            Ok(())
        );
        assert_eq!(
            g.check(Some(k), &scopes(READ), authority, READ, 5),
            Err(InvalidTime)
        );
        assert_eq!(
            g.check(Some(k), &scopes(READ), authority, READ, 86_400),
            Err(Expired)
        );
        assert_eq!(
            g.check(Some(k), &scopes(READ), authority, READ, 5),
            Err(Expired)
        );
    }

    #[test]
    fn shorter_live_ttl_cannot_be_undone_after_expiry() {
        let k = key();
        let mut g = active();
        let policy = Policy {
            max_ttl_seconds: 10,
            ..POLICY
        };
        let shorter = Live { policy, ..live(k) };
        assert_eq!(g.check(Some(k), &scopes(READ), shorter, READ, 9), Ok(()));
        assert_eq!(
            g.check(Some(k), &scopes(READ), shorter, READ, 10),
            Err(Expired)
        );
        assert_eq!(
            g.check(Some(k), &scopes(READ), live(k), READ, 11),
            Err(Expired)
        );
    }

    #[test]
    fn a_users_stops_cannot_evict_another_users_fence_on_failed_admission() {
        let ids: Vec<_> = (0..MAX_ACTIVE_PER_USER)
            .map(|i| format!("10000000-0000-4000-8000-{i:012x}"))
            .collect();
        let mut g = empty();
        let owner = key();
        let peer = Binding {
            user_id: ActorId::new(12).unwrap(),
            grant_id: SECOND,
            ..owner
        };
        g.issue(user(peer), grant(peer), live(peer), 0).unwrap();
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..live(peer)
            }),
            Err(Revoked)
        );
        for id in &ids {
            let k = Binding {
                grant_id: id,
                ..owner
            };
            let long = Grant {
                ttl_seconds: 100,
                ..grant(k)
            };
            g.issue(user(k), long, live(k), 0).unwrap();
            assert_eq!(
                g.observe(Live {
                    revoked: true,
                    ..live(k)
                }),
                Err(Revoked)
            );
        }
        let next = Grant {
            issued_at: 60,
            ..grant(owner)
        };
        assert_eq!(g.issue(user(owner), next, live(owner), 60), Err(Capacity));
        assert_eq!(g.last_now, 0);
        assert_eq!(g.observe(live(peer)), Err(Revoked));
        let other = Binding {
            grant_id: THIRD,
            ..peer
        };
        assert_eq!(g.issue(user(other), grant(other), live(other), 0), Ok(()));
        assert_eq!(g.issue(user(owner), next, live(owner), 100), Ok(()));
        assert_eq!(g.grants.len(), 1);
    }

    #[test]
    fn quotas_isolate_users_and_reclaim_expired_grants_and_stops() {
        let mut g = active();
        let k = key();
        let second = Binding {
            grant_id: SECOND,
            ..k
        };
        let peer = Binding {
            user_id: ActorId::new(12).unwrap(),
            ..second
        };
        let third = Binding {
            grant_id: THIRD,
            user_id: ActorId::new(13).unwrap(),
            ..k
        };
        assert_eq!(
            g.issue(user(second), grant(second), live(second), 0),
            Err(Capacity)
        );
        assert_eq!(g.issue(user(peer), grant(peer), live(peer), 0), Ok(()));
        assert_eq!(
            g.issue(user(third), grant(third), live(third), 0),
            Err(Capacity)
        );
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..live(k)
            }),
            Err(Revoked)
        );
        let replacement = Grant {
            issued_at: 60,
            ..grant(third)
        };
        assert_eq!(g.issue(user(third), replacement, live(third), 60), Ok(()));
        assert_eq!(g.grants.len(), 1);
        assert_eq!(g.issue(user(k), grant(k), live(k), 60), Err(Expired));
        assert_eq!(g.issue(user(k), grant(k), live(k), 59), Err(InvalidTime));
        assert_eq!(
            g.check(Some(k), &scopes(READ), live(k), READ, 60),
            Err(WrongBinding)
        );
        assert_eq!(
            g.check(Some(third), &scopes(READ), live(third), READ, 60),
            Ok(())
        );
    }
}
