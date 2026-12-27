//! Process-local guard for a single tenant. Serialize issuance, use and revocation
//! through one instance. Supply fresh server projections from the directory and
//! PolicyGate, never caller-asserted identities, generations or permissions.
//! A binding identifies a grant but conveys no authority. Recheck at execution.
//! Step-up, durable grants and human confirmation of *:act remain separate gates.
//!
//! Use trusted Unix seconds. On state loss invalidate outstanding grants and
//! restore the tenant's generation high-water mark before allowing new issues.
#![forbid(unsafe_code)]

pub const MIN_TTL_SECONDS: i64 = 60;
pub const MAX_TTL_SECONDS: i64 = 90 * 86_400;
pub const MAX_ACTIVE_PER_USER: usize = 64;
pub const MAX_ACTIVE_PER_TENANT: usize = 4_096;

// Pin the delegation boundary independently of OAuth expansion. No wildcard,
// admin, compliance, audit export or DLP override can be enabled by policy.
const ALLOWED_SCOPES: &[&str] = &[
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

/// The same opaque failure covers invalid requests and unavailable grants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

fn scope_bit(scope: &str) -> Result<u16, Denied> {
    if scope.len() > 32 {
        return Err(Denied);
    }
    let index = ALLOWED_SCOPES
        .iter()
        .position(|&s| s == scope)
        .ok_or(Denied)?;
    1_u16
        .checked_shl(u32::try_from(index).map_err(|_| Denied)?)
        .ok_or(Denied)
}

fn scope_set(scopes: &[&str]) -> Result<u16, Denied> {
    if scopes.is_empty() || scopes.len() > ALLOWED_SCOPES.len() {
        return Err(Denied);
    }
    let mut bits = 0;
    for scope in scopes {
        let bit = scope_bit(scope)?;
        if bits & bit != 0 {
            return Err(Denied);
        }
        bits |= bit;
    }
    Ok(bits)
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub allowed_scopes: &'a [&'a str],
    pub max_ttl_seconds: i64,
    pub max_active_per_user: usize,
    pub max_active_per_tenant: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Origin {
    DirectUser,
    Agent,
    Guest,
    Impersonation,
    Service,
}

/// Verified directory identity. Use eligible=false for disabled, unentitled
/// or unapproved principals. Agent IDs are tenant-local directory keys.
#[derive(Clone, Copy)]
pub struct Actor {
    pub tenant_id: i64,
    pub id: i64,
    pub origin: Origin,
    pub eligible: bool,
}

impl Actor {
    fn require(self, tenant_id: i64, origin: Origin) -> Result<(), Denied> {
        if !self.eligible || self.origin != origin || self.tenant_id != tenant_id || self.id <= 0 {
            return Err(Denied);
        }
        Ok(())
    }

    fn require_direct_user(self, tenant_id: i64) -> Result<(), Denied> {
        self.require(tenant_id, Origin::DirectUser)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub delegator_id: i64,
    pub agent_id: i64,
    pub generation: u64,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub scopes: &'a [&'a str],
    pub ttl_seconds: i64,
    pub depth: u8,
}

/// Bind these fields to the same verified agent session. Effective scopes
/// include current user permissions, grant and organization restrictions.
#[derive(Clone, Copy)]
pub struct Access<'a> {
    pub agent: Actor,
    pub binding: Binding,
    pub depth: u8,
    pub effective_scopes: &'a [&'a str],
}

struct Grant {
    binding: Binding,
    scopes: u16,
    expires_at: i64,
}

pub struct AgentGrantScopeCapGuard {
    tenant_id: i64,
    allowed_scopes: u16,
    max_ttl_seconds: i64,
    max_active_per_user: usize,
    max_active_per_tenant: usize,
    last_generation: u64,
    last_seen: i64,
    active: Vec<Grant>,
}

impl AgentGrantScopeCapGuard {
    /// Use zero for last_generation only for a fresh tenant. The caller owns
    /// the durable high-water mark, including generations no longer active.
    pub fn new(tenant_id: i64, policy: Policy<'_>, last_generation: u64) -> Result<Self, Denied> {
        if tenant_id <= 0
            || !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&policy.max_ttl_seconds)
            || !(1..=MAX_ACTIVE_PER_USER).contains(&policy.max_active_per_user)
            || !(1..=MAX_ACTIVE_PER_TENANT).contains(&policy.max_active_per_tenant)
            || policy.max_active_per_user > policy.max_active_per_tenant
        {
            return Err(Denied);
        }
        let allowed_scopes = scope_set(policy.allowed_scopes)?;
        let mut active = Vec::new();
        active
            .try_reserve_exact(policy.max_active_per_tenant)
            .map_err(|_| Denied)?;
        Ok(Self {
            tenant_id,
            allowed_scopes,
            max_ttl_seconds: policy.max_ttl_seconds,
            max_active_per_user: policy.max_active_per_user,
            max_active_per_tenant: policy.max_active_per_tenant,
            last_generation,
            last_seen: 0,
            active,
        })
    }

    /// Supply the user's currently delegable scopes after interactive step-up.
    /// A mixed request is rejected in full, never reduced to a permitted subset.
    pub fn issue(
        &mut self,
        delegator: Actor,
        agent: Actor,
        delegable_scopes: &[&str],
        request: Request<'_>,
        now: i64,
    ) -> Result<Binding, Denied> {
        delegator.require_direct_user(self.tenant_id)?;
        agent.require(self.tenant_id, Origin::Agent)?;
        if request.depth != 1
            || now < self.last_seen
            || !(MIN_TTL_SECONDS..=self.max_ttl_seconds).contains(&request.ttl_seconds)
        {
            return Err(Denied);
        }
        let expires_at = now.checked_add(request.ttl_seconds).ok_or(Denied)?;
        let generation = self.last_generation.checked_add(1).ok_or(Denied)?;
        let scopes = scope_set(request.scopes)?;
        let ceiling = self.allowed_scopes & scope_set(delegable_scopes)?;
        if scopes & ceiling != scopes {
            return Err(Denied);
        }

        self.active.retain(|grant| now < grant.expires_at);
        if self.active.len() >= self.max_active_per_tenant
            || self
                .active
                .iter()
                .filter(|grant| grant.binding.delegator_id == delegator.id)
                .count()
                >= self.max_active_per_user
        {
            return Err(Denied);
        }

        let binding = Binding {
            tenant_id: self.tenant_id,
            delegator_id: delegator.id,
            agent_id: agent.id,
            generation,
        };
        self.last_seen = now;
        self.last_generation = generation;
        self.active.push(Grant {
            binding,
            scopes,
            expires_at,
        });
        Ok(binding)
    }

    /// Authorize exactly one scope for this call. Expiry is exclusive.
    pub fn authorize(&mut self, access: Access<'_>, scope: &str, now: i64) -> Result<(), Denied> {
        access.agent.require(self.tenant_id, Origin::Agent)?;
        let binding = access.binding;
        if access.depth != 1
            || binding.tenant_id != self.tenant_id
            || binding.agent_id != access.agent.id
            || binding.delegator_id <= 0
            || binding.generation == 0
            || now < self.last_seen
        {
            return Err(Denied);
        }
        let bit = scope_bit(scope)?;
        if bit & self.allowed_scopes & scope_set(access.effective_scopes)? == 0 {
            return Err(Denied);
        }
        // Expire independently of the requested binding. A denied lookup must
        // never advance the clock only when the binding happened to exist.
        self.active.retain(|grant| now < grant.expires_at);
        if !self
            .active
            .iter()
            .any(|grant| grant.binding == binding && grant.scopes & bit != 0)
        {
            return Err(Denied);
        }
        self.last_seen = now;
        Ok(())
    }

    /// Idempotent and independent of clock, expiry and scope policy. Removing
    /// the exact binding is terminal because generations can never be reused.
    pub fn revoke(&mut self, delegator: Actor, binding: Binding) -> Result<(), Denied> {
        delegator.require_direct_user(self.tenant_id)?;
        if binding.tenant_id != self.tenant_id
            || binding.delegator_id != delegator.id
            || binding.agent_id <= 0
            || binding.generation == 0
        {
            return Err(Denied);
        }
        self.active.retain(|grant| grant.binding != binding);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const READ: &str = "mail:read";
    const SCOPES: &[&str] = &[READ, "drive:read"];
    const POLICY: Policy<'_> = Policy {
        allowed_scopes: SCOPES,
        max_ttl_seconds: 120,
        max_active_per_user: 2,
        max_active_per_tenant: 3,
    };
    const USER: Actor = Actor {
        tenant_id: 1,
        id: 7,
        origin: Origin::DirectUser,
        eligible: true,
    };
    const AGENT: Actor = Actor {
        id: 12,
        origin: Origin::Agent,
        ..USER
    };
    const REQUEST: Request<'_> = Request {
        scopes: &[READ],
        ttl_seconds: 60,
        depth: 1,
    };

    fn guard() -> AgentGrantScopeCapGuard {
        AgentGrantScopeCapGuard::new(1, POLICY, 0).unwrap()
    }

    fn access(binding: Binding) -> Access<'static> {
        Access {
            agent: AGENT,
            binding,
            depth: 1,
            effective_scopes: SCOPES,
        }
    }

    #[test]
    fn every_delegable_scope_is_exact_and_independent() {
        assert_eq!(ALLOWED_SCOPES, crate::oauth::ALL_SUPPORTED_SCOPES);
        for &scope in ALLOWED_SCOPES {
            let policy = Policy {
                allowed_scopes: ALLOWED_SCOPES,
                ..POLICY
            };
            let mut guard = AgentGrantScopeCapGuard::new(1, policy, 0).unwrap();
            let req = Request {
                scopes: &[scope],
                ..REQUEST
            };
            let binding = guard.issue(USER, AGENT, ALLOWED_SCOPES, req, 0).unwrap();
            let live = Access {
                effective_scopes: ALLOWED_SCOPES,
                ..access(binding)
            };
            for &other in ALLOWED_SCOPES {
                assert_eq!(guard.authorize(live, other, 0).is_ok(), scope == other);
            }
        }
    }

    #[test]
    fn privileged_unknown_and_malformed_scopes_fail_at_every_boundary() {
        let mut guard = guard();
        let binding = guard.issue(USER, AGENT, SCOPES, REQUEST, 0).unwrap();
        for forbidden in [
            "admin",
            "admin:read",
            "admin.write",
            "compliance.read",
            "compliance:export",
            "audit.export",
            "audit:export",
            "dlp.override",
            "dlp:override",
            "*",
            "mail:*",
            "",
            "MAIL:READ",
            "mail:read ",
            "mail:read\n",
            "mail:\tread",
            "mail:read\0",
            "mail:re\u{200b}ad",
            "mail:read\u{e0001}",
            "mail:\u{202e}read",
            "mail:read-oversized-scope-must-be-denied",
        ] {
            let mixed = &[READ, forbidden];
            assert!(AgentGrantScopeCapGuard::new(
                1,
                Policy {
                    allowed_scopes: mixed,
                    ..POLICY
                },
                0
            )
            .is_err());
            let req = Request {
                scopes: mixed,
                ..REQUEST
            };
            assert!(guard.issue(USER, AGENT, SCOPES, req, 1).is_err());
            assert_eq!(guard.authorize(access(binding), forbidden, 1), Err(Denied));
            let live = Access {
                effective_scopes: mixed,
                ..access(binding)
            };
            assert_eq!(guard.authorize(live, READ, 1), Err(Denied));
        }
        assert_eq!(guard.last_seen, 0);
        assert_eq!(guard.active.len(), 1);
        assert_eq!(format!("{Denied:?}"), "Denied");
    }

    #[test]
    fn malformed_sets_and_scope_escalation_are_atomic() {
        let mut guard = guard();
        for scopes in [
            &[][..],
            &[READ, READ],
            &[READ; 12],
            &[READ, "mail:act"],
            &["drive:read"],
        ] {
            let req = Request { scopes, ..REQUEST };
            assert!(guard.issue(USER, AGENT, &[READ], req, 1).is_err());
        }
        let req = Request {
            scopes: &["mail:act"],
            ..REQUEST
        };
        assert!(guard.issue(USER, AGENT, ALLOWED_SCOPES, req, 1).is_err());
        assert!(guard.active.is_empty());
        let binding = guard.issue(USER, AGENT, SCOPES, REQUEST, 0).unwrap();
        let narrowed = Access {
            effective_scopes: &["drive:read"],
            ..access(binding)
        };
        assert_eq!(guard.authorize(narrowed, READ, 0), Err(Denied));
        assert_eq!(
            guard.authorize(access(binding), "drive:read", 0),
            Err(Denied)
        );
    }

    #[test]
    fn policy_rejects_invalid_bounds_without_clamping() {
        for policy in [
            Policy {
                allowed_scopes: &[],
                ..POLICY
            },
            Policy {
                allowed_scopes: &[READ, READ],
                ..POLICY
            },
            Policy {
                max_ttl_seconds: 59,
                ..POLICY
            },
            Policy {
                max_ttl_seconds: MAX_TTL_SECONDS + 1,
                ..POLICY
            },
            Policy {
                max_active_per_user: 0,
                ..POLICY
            },
            Policy {
                max_active_per_user: 4,
                ..POLICY
            },
            Policy {
                max_active_per_user: MAX_ACTIVE_PER_USER + 1,
                max_active_per_tenant: MAX_ACTIVE_PER_TENANT,
                ..POLICY
            },
            Policy {
                max_active_per_tenant: 0,
                ..POLICY
            },
            Policy {
                max_active_per_tenant: MAX_ACTIVE_PER_TENANT + 1,
                ..POLICY
            },
        ] {
            assert!(AgentGrantScopeCapGuard::new(1, policy, 0).is_err());
        }
        assert!(AgentGrantScopeCapGuard::new(0, POLICY, 0).is_err());
        let max = Policy {
            allowed_scopes: ALLOWED_SCOPES,
            max_ttl_seconds: MAX_TTL_SECONDS,
            max_active_per_user: MAX_ACTIVE_PER_USER,
            max_active_per_tenant: MAX_ACTIVE_PER_TENANT,
        };
        let mut guard = AgentGrantScopeCapGuard::new(1, max, 0).unwrap();
        let request = Request {
            ttl_seconds: MAX_TTL_SECONDS,
            ..REQUEST
        };
        let binding = guard.issue(USER, AGENT, SCOPES, request, 0).unwrap();
        assert_eq!(
            guard.authorize(access(binding), READ, MAX_TTL_SECONDS),
            Err(Denied)
        );
    }

    #[test]
    fn only_eligible_direct_users_delegate_or_revoke_and_only_agents_use() {
        let mut guard = guard();
        let binding = guard.issue(USER, AGENT, SCOPES, REQUEST, 0).unwrap();
        for actor in [
            Actor {
                origin: Origin::Agent,
                ..USER
            },
            Actor {
                origin: Origin::Service,
                ..USER
            },
            Actor {
                origin: Origin::Impersonation,
                ..USER
            },
            Actor {
                origin: Origin::Guest,
                ..USER
            },
            Actor {
                tenant_id: 2,
                ..USER
            },
            Actor {
                eligible: false,
                ..USER
            },
            Actor { id: 0, ..USER },
        ] {
            assert!(guard.issue(actor, AGENT, SCOPES, REQUEST, 1).is_err());
            assert_eq!(guard.revoke(actor, binding), Err(Denied));
        }
        for agent in [
            Actor {
                eligible: false,
                ..AGENT
            },
            Actor {
                tenant_id: 2,
                ..AGENT
            },
            Actor { id: -1, ..AGENT },
            Actor {
                origin: Origin::DirectUser,
                ..AGENT
            },
        ] {
            assert!(guard.issue(USER, agent, SCOPES, REQUEST, 1).is_err());
            let live = Access {
                agent,
                ..access(binding)
            };
            assert_eq!(guard.authorize(live, READ, 1), Err(Denied));
        }
        for depth in [0, 2, u8::MAX] {
            let request = Request { depth, ..REQUEST };
            assert!(guard.issue(USER, AGENT, SCOPES, request, 1).is_err());
            let live = Access {
                depth,
                ..access(binding)
            };
            assert_eq!(guard.authorize(live, READ, 1), Err(Denied));
        }
        assert_eq!(guard.authorize(access(binding), READ, 0), Ok(()));
    }

    #[test]
    fn every_binding_component_must_match_for_use_and_revocation() {
        let mut guard = guard();
        let binding = guard.issue(USER, AGENT, SCOPES, REQUEST, 0).unwrap();
        for other in [
            Binding {
                tenant_id: 2,
                ..binding
            },
            Binding {
                delegator_id: 8,
                ..binding
            },
            Binding {
                agent_id: 13,
                ..binding
            },
            Binding {
                generation: 2,
                ..binding
            },
            Binding {
                generation: 0,
                ..binding
            },
        ] {
            let agent = Actor {
                id: other.agent_id,
                ..AGENT
            };
            let live = Access {
                agent,
                ..access(other)
            };
            assert_eq!(guard.authorize(live, READ, 0), Err(Denied));
            let _ = guard.revoke(USER, other);
        }
        let wrong_agent = Access {
            agent: Actor { id: 13, ..AGENT },
            ..access(binding)
        };
        assert_eq!(guard.authorize(wrong_agent, READ, 0), Err(Denied));
        assert_eq!(guard.revoke(Actor { id: 8, ..USER }, binding), Err(Denied));
        assert_eq!(guard.authorize(access(binding), READ, 0), Ok(()));
    }

    #[test]
    fn denied_scope_cannot_distinguish_an_existing_binding_by_advancing_time() {
        let mut guard = guard();
        let binding = guard.issue(USER, AGENT, SCOPES, REQUEST, 0).unwrap();
        let absent = Binding {
            generation: 2,
            ..binding
        };
        for candidate in [absent, binding] {
            assert_eq!(
                guard.authorize(access(candidate), "drive:read", 1),
                Err(Denied)
            );
            assert_eq!(guard.authorize(access(binding), READ, 0), Ok(()));
        }
    }

    #[test]
    fn invalid_time_or_overflow_cannot_change_state() {
        let mut guard = guard();
        let binding = guard.issue(USER, AGENT, SCOPES, REQUEST, 0).unwrap();
        for (now, ttl_seconds) in [
            (-1, 60),
            (0, -1),
            (0, 0),
            (0, 59),
            (0, 121),
            (i64::MAX - 59, 60),
        ] {
            let request = Request {
                ttl_seconds,
                ..REQUEST
            };
            assert!(guard.issue(USER, AGENT, SCOPES, request, now).is_err());
        }
        assert_eq!(guard.authorize(access(binding), READ, -1), Err(Denied));
        assert_eq!(guard.authorize(access(binding), READ, 0), Ok(()));
        assert_eq!(guard.last_generation, 1);
        let mut end = AgentGrantScopeCapGuard::new(1, POLICY, u64::MAX - 1).unwrap();
        let last = end
            .issue(USER, AGENT, SCOPES, REQUEST, i64::MAX - 60)
            .unwrap();
        assert_eq!(last.generation, u64::MAX);
        assert!(end
            .issue(USER, AGENT, SCOPES, REQUEST, i64::MAX - 60)
            .is_err());
        assert_eq!(end.authorize(access(last), READ, i64::MAX - 1), Ok(()));
        assert_eq!(end.authorize(access(last), READ, i64::MAX), Err(Denied));
    }

    #[test]
    fn quota_is_per_delegator_and_per_tenant_and_expiry_frees_slots() {
        let mut guard = guard();
        let second_user = Actor { id: 8, ..USER };
        let second_agent = Actor { id: 13, ..AGENT };
        let long = Request {
            ttl_seconds: 120,
            ..REQUEST
        };
        let first = guard.issue(USER, AGENT, SCOPES, REQUEST, 0).unwrap();
        let second = guard.issue(USER, second_agent, SCOPES, long, 0).unwrap();
        assert!(guard.issue(USER, AGENT, SCOPES, REQUEST, 0).is_err());
        guard.issue(second_user, AGENT, SCOPES, long, 0).unwrap();
        assert!(guard
            .issue(second_user, second_agent, SCOPES, REQUEST, 0)
            .is_err());

        let mut other = AgentGrantScopeCapGuard::new(2, POLICY, 0).unwrap();
        let user = Actor {
            tenant_id: 2,
            ..USER
        };
        let agent = Actor {
            tenant_id: 2,
            ..AGENT
        };
        let foreign = other.issue(user, agent, SCOPES, REQUEST, 0).unwrap();
        assert_eq!(
            other.authorize(
                Access {
                    agent,
                    ..access(foreign)
                },
                READ,
                0
            ),
            Ok(())
        );
        assert_eq!(guard.authorize(access(foreign), READ, 0), Err(Denied));

        assert_eq!(guard.authorize(access(first), READ, 59), Ok(()));
        assert_eq!(guard.authorize(access(first), READ, 60), Err(Denied));
        assert_eq!(guard.authorize(access(first), READ, 59), Err(Denied));
        let replacement = guard.issue(USER, AGENT, SCOPES, REQUEST, 60).unwrap();
        assert!(replacement.generation > second.generation);
        assert_eq!(guard.authorize(access(first), READ, 60), Err(Denied));
        assert_eq!(guard.authorize(access(replacement), READ, 60), Ok(()));
    }

    #[test]
    fn revocation_is_immediate_idempotent_and_generation_specific() {
        let mut guard = guard();
        let first = guard.issue(USER, AGENT, SCOPES, REQUEST, 10).unwrap();
        let second = guard.issue(USER, AGENT, SCOPES, REQUEST, 10).unwrap();
        assert_eq!(guard.authorize(access(first), READ, 11), Ok(()));
        assert_eq!(guard.revoke(USER, first), Ok(()));
        assert_eq!(guard.authorize(access(first), READ, 11), Err(Denied));
        assert_eq!(guard.authorize(access(first), READ, 10), Err(Denied));
        let replacement = guard.issue(USER, AGENT, SCOPES, REQUEST, 11).unwrap();
        assert_eq!(guard.revoke(USER, first), Ok(()));
        assert_eq!(guard.authorize(access(first), READ, 11), Err(Denied));
        assert_eq!(guard.authorize(access(second), READ, 11), Ok(()));
        assert_eq!(guard.authorize(access(replacement), READ, 11), Ok(()));
        assert_eq!(guard.authorize(access(second), READ, i64::MAX), Err(Denied));
        assert_eq!(guard.revoke(USER, second), Ok(()));
        assert!(!guard.active.iter().any(|grant| grant.binding == second));
    }
}
