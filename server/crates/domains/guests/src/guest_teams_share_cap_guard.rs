//! Serialize all Teams link operations through one guard per host tenant.
//! Keep one Share with each authoritative resource grant for its generation.
//! Fan out domain blocks to all affected grants. Restore fences and outstanding
//! links before serving after state loss. Reducers own durable quotas and audit.
//! Supply fresh entitlement and lifecycle evidence independently of the caller.
//! Use trusted server time and a fresh, unique token for every new grant.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};

pub use super::guest_external_sharing_guard::MAX_TENANT_SHARES;
pub const MAX_ACTIVE_PER_GUEST: usize = super::guest_session_scope_guard::MAX_RESOURCES;
pub const MAX_TTL_SECS: i64 = 30 * 86_400;
const MAX_UTC_SECS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub guest_id: ActorId,
    pub resource_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    DomainBlocked,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_ttl_secs: i64,
    pub max_active_per_guest: usize,
    pub require_authenticated_guest: bool,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    /// Missing, stale or incomplete policy must be supplied as None.
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Audience {
    AuthenticatedGuest,
    AnonymousPublic,
}

#[derive(Clone, Copy)]
pub enum Operation {
    Issue { ttl_secs: i64 },
    Use,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub operation: Operation,
    pub audience: Audience,
    /// Server-computed SHA-256 of a fresh random token at issue or of the
    /// presented token on use. Never accept a client-supplied digest.
    pub token_sha256: [u8; 32],
}

/// Internal outcomes only. Expose a uniform external refusal.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Revoked,
    DomainBlocked,
    Expired,
    InvalidTime,
    InvalidPolicy,
    InvalidTtl,
    Capacity,
}

impl Policy {
    fn validate(self, tenant_id: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id
            || !(1..=MAX_TTL_SECS).contains(&self.max_ttl_secs)
            || !(1..=MAX_ACTIVE_PER_GUEST).contains(&self.max_active_per_guest)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

struct Actor {
    id: ActorId,
    generation: Generation,
    domain: Option<i64>,
    guest: bool,
    delegated: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            id: user.user(),
            generation: user.generation(),
            domain: user.domain_id(),
            guest: user.is_guest(),
            delegated: user.impersonator().is_some() || user.agent_grant_id().is_some(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.guest
            || self.delegated
            || self.domain != Some(binding.tenant_id)
            || self.id != binding.guest_id
            || self.generation != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

enum Status {
    Fresh,
    Issued { expires_at: i64 },
    Closed(Denial),
}

/// Non-cloneable, single-issue lifecycle. Keep this even after releasing the
/// quota slot. Never recreate it for a retired binding on a request.
pub struct Share {
    binding: Binding,
    status: Status,
}

impl Share {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.resource_id <= 0
            || binding.generation == Generation(0)
            || i64::try_from(binding.generation.0).is_err()
        {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            status: Status::Fresh,
        })
    }
}

struct Link {
    binding: Binding,
    audience: Audience,
    token: CtOutput<Sha256>,
    ttl_secs: i64,
    expires_at: i64,
}

pub struct GuestTeamsShareCapGuard {
    tenant_id: i64,
    last_now: i64,
    active: Vec<Link>,
}

impl GuestTeamsShareCapGuard {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            tenant_id,
            last_now: 0,
            active: Vec::new(),
        })
    }

    /// Apply committed evidence even without a principal, policy or clock.
    /// Recording a terminal event returns the corresponding denial.
    pub fn observe(
        &mut self,
        share: &mut Share,
        binding: Binding,
        state: State,
    ) -> Result<(), Denial> {
        if binding.tenant_id != self.tenant_id || binding != share.binding {
            return Err(Denial::Forbidden);
        }
        if let Status::Closed(reason) = share.status {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Quarantined => return Err(Denial::Forbidden),
            State::Revoked => Denial::Revoked,
            State::DomainBlocked => Denial::DomainBlocked,
        };
        share.status = Status::Closed(reason);
        self.active.retain(|link| link.binding != binding);
        Err(reason)
    }

    /// Issue as the bound guest or check one use. Only a public link may be
    /// used without a session. Times are UTC Unix seconds. Expiry is exclusive.
    pub fn authorize(
        &mut self,
        share: &mut Share,
        user: Option<&UserPrincipal>,
        live: Live,
        request: Request,
        now: i64,
    ) -> Result<i64, Denial> {
        self.evaluate(share, live, request, now, || user.map(Actor::from))
    }

    fn evaluate(
        &mut self,
        share: &mut Share,
        live: Live,
        request: Request,
        now: i64,
        actor: impl FnOnce() -> Option<Actor>,
    ) -> Result<i64, Denial> {
        self.observe(share, live.binding, live.state)?;
        let binding = share.binding;
        if request.binding != binding {
            return Err(Denial::Forbidden);
        }
        if !(self.last_now..=MAX_UTC_SECS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        match actor() {
            Some(user) => user.require_direct_user(binding)?,
            None if matches!(request.operation, Operation::Use)
                && request.audience == Audience::AnonymousPublic => {}
            None => return Err(Denial::Forbidden),
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.tenant_id)?;
        if policy.require_authenticated_guest && request.audience == Audience::AnonymousPublic {
            return Err(Denial::Forbidden);
        }
        let token = CtOutput::<Sha256>::new(request.token_sha256.into());
        if token == CtOutput::new([0; 32].into()) {
            return Err(Denial::Forbidden);
        }

        match (&share.status, request.operation) {
            (Status::Fresh, Operation::Issue { ttl_secs }) => {
                if !(1..=policy.max_ttl_secs).contains(&ttl_secs) {
                    return Err(Denial::InvalidTtl);
                }
                let expires_at = now
                    .checked_add(ttl_secs)
                    .filter(|end| *end <= MAX_UTC_SECS)
                    .ok_or(Denial::InvalidTime)?;
                // Check the entire set without disclosing a matching slot.
                let mut duplicate = false;
                for link in &self.active {
                    duplicate |= (link.binding == binding) | (link.token == token);
                }
                if duplicate {
                    return Err(Denial::Forbidden);
                }
                self.advance(now);
                if self.active.len() >= MAX_TENANT_SHARES
                    || self.count(binding.guest_id) >= policy.max_active_per_guest
                {
                    return Err(Denial::Capacity);
                }
                self.active.try_reserve(1).map_err(|_| Denial::Capacity)?;
                self.active.push(Link {
                    binding,
                    audience: request.audience,
                    token,
                    ttl_secs,
                    expires_at,
                });
                share.status = Status::Issued { expires_at };
                Ok(expires_at)
            }
            (Status::Issued { expires_at }, Operation::Use) => {
                // Another admission may already have reclaimed this slot.
                if self.last_now >= *expires_at {
                    share.status = Status::Closed(Denial::Expired);
                    return Err(Denial::Expired);
                }
                let link = self
                    .active
                    .iter()
                    .find(|link| link.binding == binding)
                    .ok_or(Denial::Forbidden)?;
                if link.token != token
                    || link.audience != request.audience
                    || link.expires_at != *expires_at
                {
                    return Err(Denial::Forbidden);
                }
                // Authenticate the presentation before advancing tenant time.
                if now >= *expires_at {
                    self.advance(now);
                    share.status = Status::Closed(Denial::Expired);
                    return Err(Denial::Expired);
                }
                if link.ttl_secs > policy.max_ttl_secs {
                    return Err(Denial::InvalidTtl);
                }
                self.advance(now);
                if self.count(binding.guest_id) > policy.max_active_per_guest {
                    return Err(Denial::Capacity);
                }
                Ok(*expires_at)
            }
            _ => Err(Denial::Forbidden),
        }
    }

    fn advance(&mut self, now: i64) {
        self.last_now = now;
        self.active.retain(|link| now < link.expires_at);
    }

    fn count(&self, guest_id: ActorId) -> usize {
        self.active
            .iter()
            .filter(|link| link.binding.guest_id == guest_id)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    type Guard = GuestTeamsShareCapGuard;

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            guest_id: ActorId::new(11).unwrap(),
            resource_id: 13,
            generation: Generation(17),
        }
    }

    fn live(binding: Binding) -> Live {
        Live {
            binding,
            state: State::Active,
            policy: Some(policy()),
        }
    }

    fn policy() -> Policy {
        Policy {
            tenant_id: 7,
            max_ttl_secs: MAX_TTL_SECS,
            max_active_per_guest: 2,
            require_authenticated_guest: true,
        }
    }

    fn actor(b: Binding) -> Actor {
        Actor {
            id: b.guest_id,
            generation: b.generation,
            domain: Some(b.tenant_id),
            guest: true,
            delegated: false,
        }
    }

    fn issue(binding: Binding, token: u8) -> Request {
        Request {
            binding,
            operation: Operation::Issue { ttl_secs: 10 },
            audience: Audience::AuthenticatedGuest,
            token_sha256: [token; 32],
        }
    }

    fn redeem(request: Request) -> Request {
        Request {
            operation: Operation::Use,
            ..request
        }
    }

    fn check(
        guard: &mut Guard,
        share: &mut Share,
        request: Request,
        now: i64,
    ) -> Result<i64, Denial> {
        guard.evaluate(share, live(request.binding), request, now, || {
            Some(actor(request.binding))
        })
    }

    fn no_actor() -> Option<Actor> {
        panic!("unexpected principal lookup")
    }

    #[test]
    fn identity_and_generation_are_exact_on_issue_and_use() {
        let b = binding();
        assert!(Guard::new(0).is_err());
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                resource_id: -1,
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(u64::MAX),
                ..b
            },
        ] {
            assert!(matches!(Share::new(invalid), Err(Forbidden)));
        }
        let mut guard = Guard::new(7).unwrap();
        let mut share = Share::new(b).unwrap();
        let req = issue(b, 1);
        for request in [req, redeem(req)] {
            for bad in [
                Actor {
                    guest: false,
                    ..actor(b)
                },
                Actor {
                    delegated: true,
                    ..actor(b)
                },
                Actor {
                    domain: None,
                    ..actor(b)
                },
                Actor {
                    domain: Some(8),
                    ..actor(b)
                },
                Actor {
                    id: ActorId::new(12).unwrap(),
                    ..actor(b)
                },
                Actor {
                    generation: Generation(0),
                    ..actor(b)
                },
                Actor {
                    generation: Generation(18),
                    ..actor(b)
                },
            ] {
                assert_eq!(
                    guard.evaluate(&mut share, live(b), request, 20, || Some(bad)),
                    Err(Forbidden)
                );
            }
            assert_eq!(
                guard.authorize(&mut share, None, live(b), request, 20),
                Err(Forbidden)
            );
            assert_eq!(guard.last_now, 0);
            assert_eq!(check(&mut guard, &mut share, request, 0), Ok(10));
        }
    }

    #[test]
    fn matching_terminal_evidence_precedes_every_other_check() {
        let b = binding();
        let mut guard = Guard::new(7).unwrap();
        let req = issue(b, 1);
        let foreign = Binding {
            resource_id: 14,
            ..b
        };
        for (state, denial) in [
            (State::Revoked, Revoked),
            (State::DomainBlocked, DomainBlocked),
        ] {
            let mut share = Share::new(b).unwrap();
            assert_eq!(check(&mut guard, &mut share, req, 1), Ok(11));
            let evidence = Live {
                binding: b,
                state,
                policy: None,
            };
            assert_eq!(
                guard.evaluate(&mut share, evidence, issue(foreign, 0), i64::MAX, no_actor),
                Err(denial)
            );
            assert!(guard.active.is_empty());
            assert_eq!(guard.last_now, 1);
            assert_eq!(guard.observe(&mut share, foreign, state), Err(Forbidden));
            assert_eq!(
                guard.observe(&mut share, b, State::Quarantined),
                Err(denial)
            );
            assert_eq!(
                guard.evaluate(&mut share, live(b), redeem(req), -1, no_actor),
                Err(denial)
            );
            assert_eq!(check(&mut guard, &mut share, req, 2), Err(denial));
        }
        let mut fresh = Share::new(foreign).unwrap();
        assert_eq!(
            guard.observe(&mut fresh, foreign, State::Revoked),
            Err(Revoked)
        );
        assert_eq!(
            check(&mut guard, &mut fresh, issue(foreign, 2), 2),
            Err(Revoked)
        );
    }

    #[test]
    fn foreign_bindings_cannot_read_or_set_a_fence_and_quarantine_is_transient() {
        let b = binding();
        let mut guard = Guard::new(7).unwrap();
        let mut share = Share::new(b).unwrap();
        let req = issue(b, 1);
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                guest_id: ActorId::new(12).unwrap(),
                ..b
            },
            Binding {
                resource_id: 14,
                ..b
            },
            Binding {
                generation: Generation(18),
                ..b
            },
        ] {
            assert_eq!(
                guard.observe(&mut share, foreign, State::Revoked),
                Err(Forbidden)
            );
            assert_eq!(
                guard.evaluate(&mut share, live(b), issue(foreign, 1), 0, no_actor),
                Err(Forbidden)
            );
        }
        let mut other = Guard::new(8).unwrap();
        assert_eq!(
            other.observe(&mut share, b, State::DomainBlocked),
            Err(Forbidden)
        );
        assert_eq!(check(&mut guard, &mut share, req, 0), Ok(10));
        let quarantine = Live {
            state: State::Quarantined,
            ..live(b)
        };
        assert_eq!(
            guard.evaluate(&mut share, quarantine, redeem(req), 1, no_actor),
            Err(Forbidden)
        );
        assert_eq!(check(&mut guard, &mut share, redeem(req), 2), Ok(10));
    }

    #[test]
    fn audience_is_pinned_and_public_access_requires_explicit_policy() {
        let b = binding();
        let mut guard = Guard::new(7).unwrap();
        let mut share = Share::new(b).unwrap();
        let public = Request {
            audience: Audience::AnonymousPublic,
            ..issue(b, 1)
        };
        let allowed = Live {
            policy: Some(Policy {
                require_authenticated_guest: false,
                ..policy()
            }),
            ..live(b)
        };
        assert_eq!(check(&mut guard, &mut share, public, 0), Err(Forbidden));
        assert_eq!(
            guard.authorize(&mut share, None, allowed, public, 0),
            Err(Forbidden)
        );
        assert_eq!(
            guard.evaluate(&mut share, allowed, public, 0, || Some(actor(b))),
            Ok(10)
        );
        assert_eq!(
            guard.authorize(&mut share, None, allowed, redeem(public), 1),
            Ok(10)
        );
        assert_eq!(
            guard.authorize(&mut share, None, live(b), redeem(public), 2),
            Err(Forbidden)
        );
        assert_eq!(
            check(&mut guard, &mut share, redeem(public), 2),
            Err(Forbidden)
        );
        assert_eq!(
            check(&mut guard, &mut share, redeem(issue(b, 1)), 2),
            Err(Forbidden)
        );

        let c = Binding {
            resource_id: 14,
            ..b
        };
        let mut private = Share::new(c).unwrap();
        assert_eq!(check(&mut guard, &mut private, issue(c, 2), 2), Ok(12));
        let downgrade = Request {
            binding: c,
            token_sha256: [2; 32],
            ..redeem(public)
        };
        assert_eq!(
            guard.authorize(
                &mut private,
                None,
                Live {
                    binding: c,
                    ..allowed
                },
                downgrade,
                3
            ),
            Err(Forbidden)
        );
    }

    #[test]
    fn token_is_nonzero_unique_and_immutable() {
        let b = binding();
        let mut guard = Guard::new(7).unwrap();
        let mut share = Share::new(b).unwrap();
        let req = issue(b, 1);
        assert_eq!(
            check(&mut guard, &mut share, redeem(req), 0),
            Err(Forbidden)
        );
        assert_eq!(
            check(&mut guard, &mut share, issue(b, 0), 0),
            Err(Forbidden)
        );
        assert_eq!(check(&mut guard, &mut share, req, 1), Ok(11));
        assert_eq!(
            check(&mut guard, &mut share, issue(b, 2), 2),
            Err(Forbidden)
        );
        let c = Binding {
            resource_id: 14,
            ..b
        };
        let mut other = Share::new(c).unwrap();
        assert_eq!(
            check(&mut guard, &mut other, issue(c, 1), 2),
            Err(Forbidden)
        );
        assert_eq!(check(&mut guard, &mut other, issue(c, 2), 2), Ok(12));
        for wrong in [issue(b, 0), issue(b, 2)] {
            for now in [3, MAX_UTC_SECS] {
                assert_eq!(
                    check(&mut guard, &mut share, redeem(wrong), now),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(guard.last_now, 2);
        assert_eq!(check(&mut guard, &mut share, redeem(req), 4), Ok(11));
        assert_eq!(guard.active.len(), 2);
    }

    #[test]
    fn invalid_policy_and_unrepresentable_time_never_age_out_a_link() {
        let b = binding();
        let mut guard = Guard::new(7).unwrap();
        let mut share = Share::new(b).unwrap();
        let req = issue(b, 1);
        for request in [req, redeem(req)] {
            for now in [-1, i64::MAX, MAX_UTC_SECS + 1] {
                assert_eq!(
                    guard.evaluate(&mut share, live(b), request, now, no_actor),
                    Err(InvalidTime)
                );
            }
            for invalid in [
                None,
                Some(Policy {
                    tenant_id: 8,
                    ..policy()
                }),
                Some(Policy {
                    max_ttl_secs: 0,
                    ..policy()
                }),
                Some(Policy {
                    max_ttl_secs: MAX_TTL_SECS + 1,
                    ..policy()
                }),
                Some(Policy {
                    max_active_per_guest: 0,
                    ..policy()
                }),
                Some(Policy {
                    max_active_per_guest: MAX_ACTIVE_PER_GUEST + 1,
                    ..policy()
                }),
            ] {
                let bad = Live {
                    policy: invalid,
                    ..live(b)
                };
                assert_eq!(
                    guard.evaluate(&mut share, bad, request, 100, || Some(actor(b))),
                    Err(InvalidPolicy)
                );
            }
            assert_eq!(guard.last_now, 0);
            assert_eq!(check(&mut guard, &mut share, request, 0), Ok(10));
        }
        assert_eq!(check(&mut guard, &mut share, redeem(req), 9), Ok(10));
        assert_eq!(
            check(&mut guard, &mut share, redeem(req), 8),
            Err(InvalidTime)
        );
        assert_eq!(check(&mut guard, &mut share, redeem(req), 10), Err(Expired));
        assert!(guard.active.is_empty());
        assert_eq!(check(&mut guard, &mut share, req, 9), Err(Expired));
    }

    #[test]
    fn ttl_is_checked_at_issue_and_against_the_original_term_on_use() {
        let b = binding();
        let mut guard = Guard::new(7).unwrap();
        let mut share = Share::new(b).unwrap();
        let req = issue(b, 1);
        let lifetime = |ttl_secs| Request {
            operation: Operation::Issue { ttl_secs },
            ..req
        };
        assert_eq!(MAX_TTL_SECS, 2_592_000);
        for ttl in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            assert_eq!(
                check(&mut guard, &mut share, lifetime(ttl), 1),
                Err(InvalidTtl)
            );
        }
        assert_eq!(
            check(&mut guard, &mut share, req, MAX_UTC_SECS - 9),
            Err(InvalidTime)
        );
        let shorter = Live {
            policy: Some(Policy {
                max_ttl_secs: 9,
                ..policy()
            }),
            ..live(b)
        };
        assert_eq!(
            guard.evaluate(&mut share, shorter, req, 1, || Some(actor(b))),
            Err(InvalidTtl)
        );
        assert_eq!(guard.last_now, 0);
        assert!(guard.active.is_empty());
        let start = MAX_UTC_SECS - MAX_TTL_SECS;
        assert_eq!(
            check(&mut guard, &mut share, lifetime(MAX_TTL_SECS), start),
            Ok(MAX_UTC_SECS)
        );
        assert_eq!(
            guard.evaluate(&mut share, shorter, redeem(req), MAX_UTC_SECS - 1, || Some(
                actor(b)
            )),
            Err(InvalidTtl)
        );
        assert_eq!(
            check(&mut guard, &mut share, redeem(req), MAX_UTC_SECS - 1),
            Ok(MAX_UTC_SECS)
        );
    }

    #[test]
    fn guest_limit_spans_generations_and_releases_on_closure() {
        let b = binding();
        let c = Binding {
            generation: Generation(18),
            ..b
        };
        let d = Binding {
            resource_id: 14,
            ..b
        };
        let e = Binding {
            guest_id: ActorId::new(12).unwrap(),
            ..b
        };
        let mut guard = Guard::new(7).unwrap();
        let mut first = Share::new(b).unwrap();
        let mut second = Share::new(c).unwrap();
        let mut third = Share::new(d).unwrap();
        let mut other = Share::new(e).unwrap();
        assert_eq!(check(&mut guard, &mut first, issue(b, 1), 0), Ok(10));
        assert_eq!(check(&mut guard, &mut second, issue(c, 2), 1), Ok(11));
        assert_eq!(check(&mut guard, &mut third, issue(d, 3), 2), Err(Capacity));
        assert_eq!(check(&mut guard, &mut other, issue(e, 4), 2), Ok(12));
        let tighter = Live {
            policy: Some(Policy {
                max_active_per_guest: 1,
                ..policy()
            }),
            ..live(c)
        };
        let use_second = redeem(issue(c, 2));
        assert_eq!(
            guard.evaluate(&mut second, tighter, use_second, 3, || Some(actor(c))),
            Err(Capacity)
        );
        assert_eq!(check(&mut guard, &mut second, use_second, 3), Ok(11));
        assert_eq!(guard.observe(&mut first, b, State::Revoked), Err(Revoked));
        assert_eq!(
            guard.evaluate(&mut second, tighter, use_second, 3, || Some(actor(c))),
            Ok(11)
        );
        assert_eq!(check(&mut guard, &mut third, issue(d, 3), 3), Ok(13));
        assert_eq!(check(&mut guard, &mut first, issue(b, 5), 4), Err(Revoked));
        assert_eq!(
            check(&mut guard, &mut other, redeem(issue(e, 4)), 4),
            Ok(12)
        );
    }

    #[test]
    fn full_tenant_reclaims_expired_slots_without_touching_live_ones() {
        use sha2::Digest;

        let mut guard = Guard::new(7).unwrap();
        let b = binding();
        let mut first = Share::new(b).unwrap();
        assert_eq!(check(&mut guard, &mut first, issue(b, 1), 0), Ok(10));
        // Fill the remaining tenant budget with independent, longer-lived grants.
        for i in 1..MAX_TENANT_SHARES {
            let other = Binding {
                guest_id: ActorId::new(i64::try_from(i).unwrap() + 11).unwrap(),
                ..b
            };
            guard.active.push(Link {
                binding: other,
                audience: Audience::AuthenticatedGuest,
                token: CtOutput::new(Sha256::digest(i.to_be_bytes())),
                ttl_secs: 20,
                expires_at: 20,
            });
        }
        let c = Binding {
            resource_id: 14,
            ..b
        };
        let mut next = Share::new(c).unwrap();
        assert_eq!(check(&mut guard, &mut next, issue(c, 3), 9), Err(Capacity));
        assert_eq!(check(&mut guard, &mut next, issue(c, 3), 10), Ok(20));
        assert_eq!(guard.active.len(), MAX_TENANT_SHARES);
        assert_eq!(
            check(&mut guard, &mut first, redeem(issue(b, 1)), 9),
            Err(InvalidTime)
        );
        assert_eq!(
            check(&mut guard, &mut first, redeem(issue(b, 1)), 10),
            Err(Expired)
        );
        assert_eq!(
            check(&mut guard, &mut next, redeem(issue(c, 3)), 20),
            Err(Expired)
        );
        assert!(guard.active.is_empty());
    }
}
