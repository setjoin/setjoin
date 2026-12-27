//! Serialize operations through one guard per tenant. Keep one Share per
//! committed file grant and generation, including after its slot is released.
//! Issue creates a download link for that grant. It cannot add recipients.
//! The host supplies trusted Unix seconds, fresh download authority and lifecycle
//! evidence, fans out blocks to affected grants and restores durable fences,
//! quotas and clock continuity before serving after state loss.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};

pub use super::guest_teams_share_cap_guard::{
    MAX_ACTIVE_PER_GUEST, MAX_TENANT_SHARES, MAX_TTL_SECS,
};
pub const MAX_RESHARE_DEPTH: usize = 8;
const MAX_UTC_SECS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub guest_id: ActorId,
    pub share_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Audience {
    AuthenticatedGuest,
    Anonymous,
    AnyoneWithLink,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    /// Includes permanent withdrawal, wipe, clone and replay evidence.
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_ttl_secs: i64,
    pub max_reshare_depth: usize,
    pub max_active_per_guest: usize,
    pub require_authenticated_guest: bool,
}

/// Committed evidence independent of the presentation. Preserve all known
/// terminal facts even when policy or entitlement lookup fails.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub domain_blocked: bool,
    pub sponsor_revoked: bool,
    pub legal_hold: bool,
    pub allow_download: bool,
    /// Missing, stale or incomplete policy must be supplied as None.
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub enum Operation {
    Issue { ttl_secs: i64 },
    Download,
    Upload,
    Edit,
    Reshare,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub operation: Operation,
    /// Server-computed SHA-256 of a fresh random token on issue or of the
    /// presented token on download. Never accept a client-supplied digest.
    pub token_sha256: [u8; 32],
}

/// Internal only. Map all failures to one externally visible refusal.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    DomainBlocked,
    SponsorRevoked,
    LegalHold,
    Revoked,
    Expired,
    InvalidTime,
    InvalidPolicy,
    InvalidTtl,
    Capacity,
}

use Denial::{Capacity, Forbidden, InvalidPolicy, InvalidTime, InvalidTtl};

impl Policy {
    fn validate(self, tenant_id: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id
            || !(1..=MAX_TTL_SECS).contains(&self.max_ttl_secs)
            || self.max_reshare_depth > MAX_RESHARE_DEPTH
            || !(1..=MAX_ACTIVE_PER_GUEST).contains(&self.max_active_per_guest)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }
}

struct Actor {
    id: ActorId,
    generation: Generation,
    domain: Option<i64>,
    direct_guest: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            id: user.user(),
            generation: user.generation(),
            domain: user.domain_id(),
            direct_guest: user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct_guest
            || self.domain != Some(binding.tenant_id)
            || self.id != binding.guest_id
            || self.generation != binding.generation
        {
            return Err(Forbidden);
        }
        Ok(())
    }
}

struct Limits {
    ttl: i64,
    depth: usize,
    authenticated: bool,
}

enum Status {
    Fresh,
    Issued { ttl_secs: i64, expires_at: i64 },
    Closed(Denial),
}

/// Single-issue record. Construct from the authoritative grant once, never
/// from a request. Depth counts prior reshares on the incoming grant only.
pub struct Share {
    binding: Binding,
    audience: Audience,
    reshare_depth: usize,
    held_floor: Limits,
    status: Status,
}

impl Share {
    pub fn new(binding: Binding, audience: Audience, reshare_depth: usize) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.share_id <= 0
            || binding.generation == Generation(0)
            || i64::try_from(binding.generation.0).is_err()
            || reshare_depth > MAX_RESHARE_DEPTH
        {
            return Err(Forbidden);
        }
        Ok(Self {
            binding,
            audience,
            reshare_depth,
            held_floor: Limits {
                ttl: MAX_TTL_SECS,
                depth: MAX_RESHARE_DEPTH,
                authenticated: false,
            },
            status: Status::Fresh,
        })
    }

    fn tighten(&mut self, policy: Policy, ttl_secs: i64) -> Result<(), Denial> {
        let floor = &mut self.held_floor;
        floor.ttl = floor.ttl.min(policy.max_ttl_secs);
        floor.depth = floor.depth.min(policy.max_reshare_depth);
        floor.authenticated |= policy.require_authenticated_guest;
        if self.reshare_depth > floor.depth
            || (floor.authenticated && self.audience != Audience::AuthenticatedGuest)
        {
            return Err(Forbidden);
        }
        if ttl_secs > floor.ttl {
            return Err(InvalidTtl);
        }
        Ok(())
    }
}

struct Slot {
    binding: Binding,
    token: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct GuestFileShareCapGuard {
    tenant_id: i64,
    last_now: i64,
    active: Vec<Slot>,
}

impl GuestFileShareCapGuard {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Forbidden);
        }
        Ok(Self {
            tenant_id,
            last_now: 0,
            active: Vec::new(),
        })
    }

    /// Clockless lifecycle delivery. Higher-priority evidence can upgrade an
    /// existing fence. Quarantine denies only the current observation.
    pub fn observe(&mut self, share: &mut Share, live: Live) -> Result<(), Denial> {
        if live.binding.tenant_id != self.tenant_id || live.binding != share.binding {
            return Err(Forbidden);
        }
        let prior = match share.status {
            Status::Closed(reason) => Some(reason),
            _ => None,
        };
        let reason = if live.domain_blocked || prior == Some(Denial::DomainBlocked) {
            Denial::DomainBlocked
        } else if live.sponsor_revoked || prior == Some(Denial::SponsorRevoked) {
            Denial::SponsorRevoked
        } else if live.legal_hold || prior == Some(Denial::LegalHold) {
            Denial::LegalHold
        } else if matches!(live.state, State::Revoked) {
            Denial::Revoked
        } else if let Some(reason) = prior {
            return Err(reason);
        } else if matches!(live.state, State::Quarantined) {
            return Err(Forbidden);
        } else {
            return Ok(());
        };
        self.close(share, reason);
        Err(reason)
    }

    fn close(&mut self, share: &mut Share, reason: Denial) {
        if !matches!(share.status, Status::Closed(_)) {
            self.active.retain(|slot| slot.binding != share.binding);
        }
        share.status = Status::Closed(reason);
    }

    /// Returns the exclusive expiry in Unix seconds. Check each download,
    /// including anonymous presentations, against the original grant.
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
        // A foreign request cannot suppress independent lifecycle evidence
        // or learn the terminal reason of a different binding.
        let observed = self.observe(share, live);
        let binding = share.binding;
        if request.binding != binding {
            return Err(Forbidden);
        }
        observed?;
        if !(self.last_now..=MAX_UTC_SECS).contains(&now) {
            return Err(InvalidTime);
        }
        if !live.allow_download {
            return Err(Forbidden);
        }
        let (ttl_secs, expires_at) = match (&share.status, request.operation) {
            (Status::Fresh, Operation::Issue { ttl_secs }) => {
                if !(1..=MAX_TTL_SECS).contains(&ttl_secs) {
                    return Err(InvalidTtl);
                }
                let end = now
                    .checked_add(ttl_secs)
                    .filter(|end| *end <= MAX_UTC_SECS)
                    .ok_or(InvalidTime)?;
                (ttl_secs, end)
            }
            (
                Status::Issued {
                    ttl_secs,
                    expires_at,
                },
                Operation::Download,
            ) => (*ttl_secs, *expires_at),
            _ => return Err(Forbidden),
        };
        match actor() {
            Some(user) => user.require_direct_user(binding)?,
            None if matches!(request.operation, Operation::Download)
                && share.audience != Audience::AuthenticatedGuest => {}
            None => return Err(Forbidden),
        }
        let policy = live.policy.ok_or(InvalidPolicy)?;
        policy.validate(self.tenant_id)?;
        let token = CtOutput::<Sha256>::new(request.token_sha256.into());
        if token == CtOutput::new([0; 32].into()) {
            return Err(Forbidden);
        }

        let issuing = matches!(request.operation, Operation::Issue { .. });
        if issuing {
            // Scan every slot so a duplicate digest cannot reveal its position.
            let mut duplicate = false;
            for slot in &self.active {
                duplicate |= (slot.binding == binding) | (slot.token == token);
            }
            if duplicate {
                return Err(Forbidden);
            }
        } else if self.last_now >= expires_at {
            // Another grant already reclaimed this slot.
            share.status = Status::Closed(Denial::Expired);
            return Err(Denial::Expired);
        } else if !self.active.iter().any(|slot| {
            slot.binding == binding && slot.expires_at == expires_at && slot.token == token
        }) {
            return Err(Forbidden);
        }

        // Only an authenticated presentation or eligible issuer can advance
        // time. Retain valid tightening even when the original term now fails.
        self.last_now = now;
        self.active.retain(|slot| now < slot.expires_at);
        if now >= expires_at {
            share.status = Status::Closed(Denial::Expired);
            return Err(Denial::Expired);
        }
        if let Err(reason) = share.tighten(policy, ttl_secs) {
            // An issued link's term and audience are immutable. It cannot
            // satisfy this floor again, so release its slot immediately.
            if !issuing {
                self.close(share, reason);
            }
            return Err(reason);
        }
        let count = self
            .active
            .iter()
            .filter(|slot| slot.binding.guest_id == binding.guest_id)
            .count();
        if count > policy.max_active_per_guest {
            return Err(Capacity);
        }
        if issuing {
            if count == policy.max_active_per_guest || self.active.len() >= MAX_TENANT_SHARES {
                return Err(Capacity);
            }
            self.active.try_reserve(1).map_err(|_| Capacity)?;
            self.active.push(Slot {
                binding,
                token,
                expires_at,
            });
            share.status = Status::Issued {
                ttl_secs,
                expires_at,
            };
        }
        Ok(expires_at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::{DomainBlocked, Expired, LegalHold, Revoked, SponsorRevoked};

    type Guard = GuestFileShareCapGuard;
    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_ttl_secs: 60,
        max_reshare_depth: 3,
        max_active_per_guest: 2,
        require_authenticated_guest: true,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            guest_id: ActorId::new(11).unwrap(),
            share_id: 13,
            generation: Generation(17),
        }
    }

    fn live(b: Binding) -> Live {
        Live {
            binding: b,
            state: State::Active,
            domain_blocked: false,
            sponsor_revoked: false,
            legal_hold: false,
            allow_download: true,
            policy: Some(POLICY),
        }
    }

    fn actor(b: Binding) -> Actor {
        Actor {
            id: b.guest_id,
            generation: b.generation,
            domain: Some(b.tenant_id),
            direct_guest: true,
        }
    }

    fn no_actor() -> Option<Actor> {
        panic!("unexpected principal lookup")
    }

    fn issue(b: Binding, token: u8) -> Request {
        Request {
            binding: b,
            operation: Operation::Issue { ttl_secs: 10 },
            token_sha256: [token; 32],
        }
    }

    fn download(request: Request) -> Request {
        Request {
            operation: Operation::Download,
            ..request
        }
    }

    fn private(b: Binding) -> Share {
        Share::new(b, Audience::AuthenticatedGuest, 0).unwrap()
    }

    fn check(
        guard: &mut Guard,
        share: &mut Share,
        evidence: Live,
        request: Request,
        now: i64,
    ) -> Result<i64, Denial> {
        guard.evaluate(share, evidence, request, now, || {
            Some(actor(request.binding))
        })
    }

    #[test]
    fn invalid_bindings_and_ineligible_principals_fail_on_both_paths() {
        let b = binding();
        assert!(Guard::new(0).is_err());
        for invalid in [
            Binding { tenant_id: -1, ..b },
            Binding { share_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(u64::MAX),
                ..b
            },
        ] {
            assert!(Share::new(invalid, Audience::AuthenticatedGuest, 0).is_err());
        }
        assert!(Share::new(b, Audience::AuthenticatedGuest, MAX_RESHARE_DEPTH + 1).is_err());
        let mut guard = Guard::new(7).unwrap();
        let mut share = private(b);
        let req = issue(b, 1);
        for request in [req, download(req)] {
            for bad in [
                Actor {
                    domain: None,
                    ..actor(b)
                },
                Actor {
                    domain: Some(8),
                    ..actor(b)
                },
                Actor {
                    direct_guest: false,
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
                Actor {
                    id: ActorId::new(12).unwrap(),
                    ..actor(b)
                },
            ] {
                assert_eq!(
                    guard.evaluate(&mut share, live(b), request, 100, || Some(bad)),
                    Err(Forbidden)
                );
            }
            assert_eq!(
                guard.authorize(&mut share, None, live(b), request, 100),
                Err(Forbidden)
            );
            assert_eq!(check(&mut guard, &mut share, live(b), request, 1), Ok(11));
        }
    }

    #[test]
    fn only_matching_evidence_can_set_or_read_fences() {
        let b = binding();
        let mut guard = Guard::new(7).unwrap();
        let mut share = private(b);
        let foreign = [
            Binding { tenant_id: 8, ..b },
            Binding {
                guest_id: ActorId::new(12).unwrap(),
                ..b
            },
            Binding { share_id: 14, ..b },
            Binding {
                generation: Generation(18),
                ..b
            },
        ];
        let revoked = Live {
            state: State::Revoked,
            ..live(b)
        };
        for binding in foreign {
            assert_eq!(
                guard.observe(&mut share, Live { binding, ..revoked }),
                Err(Forbidden)
            );
            assert_eq!(
                guard.evaluate(&mut share, live(b), issue(binding, 1), 1, no_actor),
                Err(Forbidden)
            );
        }
        assert_eq!(
            Guard::new(8).unwrap().observe(&mut share, revoked),
            Err(Forbidden)
        );
        let quarantine = Live {
            state: State::Quarantined,
            ..live(b)
        };
        assert_eq!(guard.observe(&mut share, quarantine), Err(Forbidden));
        assert_eq!(
            check(&mut guard, &mut share, live(b), issue(b, 1), 1),
            Ok(11)
        );
        for binding in foreign {
            assert_eq!(
                guard.evaluate(&mut share, revoked, issue(binding, 1), -1, no_actor),
                Err(Forbidden)
            );
            assert_eq!(guard.observe(&mut share, live(binding)), Err(Forbidden));
        }
        assert_eq!(guard.observe(&mut share, quarantine), Err(Revoked));
        assert!(guard.active.is_empty());
    }

    #[test]
    fn terminal_priority_survives_bad_inputs_active_replay_and_later_events() {
        let b = binding();
        let mut guard = Guard::new(7).unwrap();
        let mut share = private(b);
        let req = issue(b, 1);
        let revoked = Live {
            state: State::Revoked,
            policy: None,
            allow_download: false,
            ..live(b)
        };
        let held = Live {
            legal_hold: true,
            ..revoked
        };
        let lost = Live {
            sponsor_revoked: true,
            ..held
        };
        let blocked = Live {
            domain_blocked: true,
            ..lost
        };
        for (event, reason) in [
            (revoked, Revoked),
            (held, LegalHold),
            (lost, SponsorRevoked),
            (blocked, DomainBlocked),
        ] {
            let mut fresh = private(b);
            assert_eq!(guard.observe(&mut fresh, event), Err(reason));
            assert_eq!(
                guard.evaluate(&mut fresh, live(b), req, -1, no_actor),
                Err(reason)
            );
            assert_eq!(
                guard.evaluate(&mut share, event, req, i64::MAX, no_actor),
                Err(reason)
            );
            assert_eq!(guard.observe(&mut share, revoked), Err(reason));
            assert_eq!(
                guard.observe(
                    &mut share,
                    Live {
                        state: State::Quarantined,
                        ..live(b)
                    }
                ),
                Err(reason)
            );
            assert_eq!(check(&mut guard, &mut share, live(b), req, 1), Err(reason));
        }
        assert_eq!(guard.last_now, 0);
    }

    #[test]
    fn no_guest_resharing_or_writes_even_with_unused_depth() {
        let b = binding();
        let mut guard = Guard::new(7).unwrap();
        let mut share = private(b);
        let req = issue(b, 1);
        let denied = Live {
            allow_download: false,
            ..live(b)
        };
        for request in [req, download(req)] {
            for operation in [Operation::Reshare, Operation::Upload, Operation::Edit] {
                let bad = Request {
                    operation,
                    ..request
                };
                assert_eq!(
                    guard.evaluate(&mut share, live(b), bad, 100, no_actor),
                    Err(Forbidden)
                );
            }
            assert_eq!(
                guard.evaluate(&mut share, denied, request, 100, no_actor),
                Err(Forbidden)
            );
            assert_eq!(check(&mut guard, &mut share, live(b), request, 0), Ok(10));
        }
    }

    #[test]
    fn both_public_audiences_require_explicit_permission_and_cannot_reopen() {
        let b = binding();
        let req = issue(b, 1);
        let open = Live {
            policy: Some(Policy {
                require_authenticated_guest: false,
                ..POLICY
            }),
            ..live(b)
        };
        for audience in [Audience::Anonymous, Audience::AnyoneWithLink] {
            let mut guard = Guard::new(7).unwrap();
            let mut denied = Share::new(b, audience, 0).unwrap();
            assert_eq!(
                check(&mut guard, &mut denied, live(b), req, 0),
                Err(Forbidden)
            );
            let mut share = Share::new(b, audience, 0).unwrap();
            assert_eq!(
                guard.authorize(&mut share, None, open, req, 0),
                Err(Forbidden)
            );
            assert_eq!(check(&mut guard, &mut share, open, req, 0), Ok(10));
            let use_link = download(req);
            assert_eq!(guard.authorize(&mut share, None, open, use_link, 1), Ok(10));
            assert_eq!(
                guard.authorize(&mut share, None, live(b), use_link, 2),
                Err(Forbidden)
            );
            assert_eq!(
                check(&mut guard, &mut share, open, use_link, 3),
                Err(Forbidden)
            );
            assert_eq!(
                guard.authorize(&mut share, None, open, use_link, 3),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn tokens_are_nonzero_unique_and_bound_to_one_issuance() {
        let b = binding();
        let c = Binding { share_id: 14, ..b };
        let mut guard = Guard::new(7).unwrap();
        let mut share = private(b);
        let mut other = private(c);
        let req = issue(b, 1);
        assert_eq!(
            check(&mut guard, &mut share, live(b), issue(b, 0), 1),
            Err(Forbidden)
        );
        assert_eq!(
            check(&mut guard, &mut share, live(b), download(req), 1),
            Err(Forbidden)
        );
        assert_eq!(check(&mut guard, &mut share, live(b), req, 1), Ok(11));
        assert_eq!(
            check(&mut guard, &mut share, live(b), req, 2),
            Err(Forbidden)
        );
        assert_eq!(
            check(&mut guard, &mut other, live(c), issue(c, 1), 2),
            Err(Forbidden)
        );
        assert_eq!(
            check(&mut guard, &mut other, live(c), issue(c, 2), 2),
            Ok(12)
        );
        for bad in [issue(b, 0), issue(b, 2)] {
            assert_eq!(
                check(&mut guard, &mut share, live(b), download(bad), MAX_UTC_SECS),
                Err(Forbidden)
            );
        }
        assert_eq!(guard.last_now, 2);
        assert_eq!(
            check(&mut guard, &mut share, live(b), download(req), 3),
            Ok(11)
        );
    }

    #[test]
    fn invalid_policy_and_clock_never_tighten_or_reclaim() {
        let b = binding();
        let mut guard = Guard::new(7).unwrap();
        let mut share = Share::new(b, Audience::AuthenticatedGuest, 2).unwrap();
        let req = issue(b, 1);
        let strict = Policy {
            max_ttl_secs: 1,
            max_reshare_depth: 0,
            ..POLICY
        };
        for request in [req, download(req)] {
            let before = (
                guard.last_now,
                share.held_floor.ttl,
                share.held_floor.depth,
                guard.active.len(),
            );
            for policy in [
                None,
                Some(Policy {
                    tenant_id: 8,
                    ..strict
                }),
                Some(Policy {
                    max_ttl_secs: 0,
                    ..strict
                }),
                Some(Policy {
                    max_ttl_secs: MAX_TTL_SECS + 1,
                    ..strict
                }),
                Some(Policy {
                    max_reshare_depth: MAX_RESHARE_DEPTH + 1,
                    ..strict
                }),
                Some(Policy {
                    max_active_per_guest: 0,
                    ..strict
                }),
                Some(Policy {
                    max_active_per_guest: MAX_ACTIVE_PER_GUEST + 1,
                    ..strict
                }),
                Some(Policy {
                    max_active_per_guest: usize::MAX,
                    ..strict
                }),
            ] {
                let bad = Live { policy, ..live(b) };
                assert_eq!(
                    check(&mut guard, &mut share, bad, request, 100),
                    Err(InvalidPolicy)
                );
            }
            for now in [-1, MAX_UTC_SECS + 1, i64::MAX] {
                let tight = Live {
                    policy: Some(strict),
                    ..live(b)
                };
                assert_eq!(
                    guard.evaluate(&mut share, tight, request, now, no_actor),
                    Err(InvalidTime)
                );
            }
            assert_eq!(
                (
                    guard.last_now,
                    share.held_floor.ttl,
                    share.held_floor.depth,
                    guard.active.len()
                ),
                before
            );
            assert_eq!(check(&mut guard, &mut share, live(b), request, 1), Ok(11));
        }
    }

    #[test]
    fn original_ttl_and_incoming_depth_obey_independent_monotone_limits() {
        let b = binding();
        let req = issue(b, 1);
        for (policy, reason) in [
            (
                Policy {
                    max_ttl_secs: 9,
                    ..POLICY
                },
                InvalidTtl,
            ),
            (
                Policy {
                    max_reshare_depth: 1,
                    ..POLICY
                },
                Forbidden,
            ),
        ] {
            let mut guard = Guard::new(7).unwrap();
            let mut share = Share::new(b, Audience::AuthenticatedGuest, 2).unwrap();
            let tight = Live {
                policy: Some(policy),
                ..live(b)
            };
            let mut fresh = Share::new(b, Audience::AuthenticatedGuest, 2).unwrap();
            assert_eq!(check(&mut guard, &mut fresh, tight, req, 0), Err(reason));
            assert_eq!(check(&mut guard, &mut share, live(b), req, 1), Ok(11));
            let exact = Live {
                policy: Some(Policy {
                    max_ttl_secs: 10,
                    max_reshare_depth: 2,
                    ..POLICY
                }),
                ..live(b)
            };
            assert_eq!(
                check(&mut guard, &mut share, exact, download(req), 2),
                Ok(11)
            );
            assert_eq!(
                check(&mut guard, &mut share, tight, download(req), 9),
                Err(reason)
            );
            assert_eq!(share.held_floor.ttl, policy.max_ttl_secs.min(10));
            assert_eq!(share.held_floor.depth, policy.max_reshare_depth.min(2));
            assert!(guard.active.is_empty());
            assert_eq!(
                check(&mut guard, &mut share, live(b), download(req), 10),
                Err(reason)
            );
            assert_eq!(
                guard.observe(
                    &mut share,
                    Live {
                        legal_hold: true,
                        ..live(b)
                    }
                ),
                Err(LegalHold)
            );
        }
    }

    #[test]
    fn tighter_active_limit_denies_excess_until_another_slot_expires() {
        let b = binding();
        let c = Binding { share_id: 14, ..b };
        let mut guard = Guard::new(7).unwrap();
        let mut first = private(b);
        let mut second = private(c);
        let req = issue(c, 2);
        assert_eq!(
            check(&mut guard, &mut first, live(b), issue(b, 1), 0),
            Ok(10)
        );
        assert_eq!(check(&mut guard, &mut second, live(c), req, 1), Ok(11));
        let one = Live {
            policy: Some(Policy {
                max_active_per_guest: 1,
                ..POLICY
            }),
            ..live(c)
        };
        assert_eq!(
            check(&mut guard, &mut second, one, download(req), 9),
            Err(Capacity)
        );
        assert_eq!(
            check(&mut guard, &mut second, one, download(req), 10),
            Ok(11)
        );
        assert_eq!(guard.active.len(), 1);
    }

    #[test]
    fn ttl_and_time_boundaries_are_checked_before_issue() {
        let b = binding();
        let mut guard = Guard::new(7).unwrap();
        let mut share = private(b);
        let req = issue(b, 1);
        for ttl_secs in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            let bad = Request {
                operation: Operation::Issue { ttl_secs },
                ..req
            };
            assert_eq!(
                guard.evaluate(&mut share, live(b), bad, 1, no_actor),
                Err(InvalidTtl)
            );
        }
        assert_eq!(
            guard.evaluate(&mut share, live(b), req, MAX_UTC_SECS - 9, no_actor),
            Err(InvalidTime)
        );
        assert_eq!(guard.last_now, 0);
        let ceiling = Policy {
            max_ttl_secs: MAX_TTL_SECS,
            max_reshare_depth: MAX_RESHARE_DEPTH,
            max_active_per_guest: MAX_ACTIVE_PER_GUEST,
            ..POLICY
        };
        let evidence = Live {
            policy: Some(ceiling),
            ..live(b)
        };
        let max = Request {
            operation: Operation::Issue {
                ttl_secs: MAX_TTL_SECS,
            },
            ..req
        };
        assert_eq!(
            check(
                &mut guard,
                &mut share,
                evidence,
                max,
                MAX_UTC_SECS - MAX_TTL_SECS
            ),
            Ok(MAX_UTC_SECS)
        );
        assert_eq!(
            check(
                &mut guard,
                &mut share,
                evidence,
                download(max),
                MAX_UTC_SECS
            ),
            Err(Expired)
        );
        assert_eq!(
            guard.evaluate(&mut share, live(b), req, -1, no_actor),
            Err(Expired)
        );
        assert!(guard.active.is_empty());
    }

    #[test]
    fn quota_spans_generations_and_preserves_other_guests_on_revocation() {
        let b = binding();
        let c = Binding {
            generation: Generation(18),
            share_id: 14,
            ..b
        };
        let d = Binding {
            guest_id: ActorId::new(12).unwrap(),
            share_id: 15,
            ..b
        };
        let mut guard = Guard::new(7).unwrap();
        let mut first = private(b);
        let mut next = private(c);
        let mut other = private(d);
        let one = |b| Live {
            policy: Some(Policy {
                max_active_per_guest: 1,
                ..POLICY
            }),
            ..live(b)
        };
        assert_eq!(
            check(&mut guard, &mut first, one(b), issue(b, 1), 0),
            Ok(10)
        );
        assert_eq!(
            check(&mut guard, &mut first, one(b), download(issue(b, 1)), 1),
            Ok(10)
        );
        assert_eq!(
            check(&mut guard, &mut next, one(c), issue(c, 2), 1),
            Err(Capacity)
        );
        assert_eq!(
            check(&mut guard, &mut other, one(d), issue(d, 3), 1),
            Ok(11)
        );
        assert_eq!(
            guard.observe(
                &mut first,
                Live {
                    legal_hold: true,
                    ..one(b)
                }
            ),
            Err(LegalHold)
        );
        assert_eq!(check(&mut guard, &mut next, one(c), issue(c, 2), 2), Ok(12));
        assert_eq!(
            check(&mut guard, &mut other, one(d), download(issue(d, 3)), 2),
            Ok(11)
        );
        assert_eq!(guard.active.len(), 2);
    }

    #[test]
    fn full_tenant_and_guest_reclaim_at_exclusive_expiry_without_revival() {
        use sha2::Digest;

        let b = binding();
        let mut guard = Guard::new(7).unwrap();
        let mut first = private(b);
        let req = issue(b, 1);
        assert_eq!(check(&mut guard, &mut first, live(b), req, 0), Ok(10));
        for i in 1..MAX_TENANT_SHARES {
            let id = i64::try_from(i).unwrap() + 20;
            guard.active.push(Slot {
                binding: Binding {
                    guest_id: ActorId::new(id).unwrap(),
                    share_id: id,
                    ..b
                },
                token: CtOutput::new(Sha256::digest(i.to_be_bytes())),
                expires_at: 20,
            });
        }
        let c = Binding { share_id: 14, ..b };
        let mut next = private(c);
        let evidence = Live {
            policy: Some(Policy {
                max_active_per_guest: 1,
                ..POLICY
            }),
            ..live(c)
        };
        assert_eq!(
            check(&mut guard, &mut next, live(c), issue(c, 2), 9),
            Err(Capacity)
        );
        assert_eq!(
            check(&mut guard, &mut next, evidence, issue(c, 2), 10),
            Ok(20)
        );
        assert_eq!(guard.active.len(), MAX_TENANT_SHARES);
        assert_eq!(
            guard.evaluate(&mut first, live(b), download(req), 9, no_actor),
            Err(InvalidTime)
        );
        assert_eq!(
            check(&mut guard, &mut first, live(b), download(req), 10),
            Err(Expired)
        );
        assert_eq!(
            check(&mut guard, &mut next, evidence, download(issue(c, 2)), 20),
            Err(Expired)
        );
        assert!(guard.active.is_empty());
    }
}
