//! Serialize sign-ins, activity, sponsor reviews and lifecycle events through
//! one guard per guest generation. Start without a review. After state loss
//! or sponsor replacement require a fresh generation. The host owns durable
//! revocation, session authentication and resource permissions. All timestamps
//! are trusted Unix seconds and all deadlines are exclusive.
#![forbid(unsafe_code)]

pub use super::guest_idle_reauth_ttl_guard::{Activity, Binding, MAX_REATTEST_SECS};
pub use super::guest_session_idle_cap_guard::{MAX_ABSOLUTE_SECS, MAX_IDLE_SECS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::{collections::BTreeSet, fmt};

const MAX_UTC_SECS: i64 = 253_402_300_799;
pub const MAX_SESSIONS: usize = 64;
const APPROVE: &str = "approvals.manage";

/// Internal decisions only. Return a uniform refusal to clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    ReattestationRequired,
    Expired,
    Replay,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    pub idle_ttl: i64,
    pub absolute_ttl: i64,
    pub max_attest_ttl: i64,
}

impl Policy {
    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_IDLE_SECS).contains(&self.idle_ttl)
            || !(1..=MAX_ABSOLUTE_SECS).contains(&self.absolute_ttl)
            || !(1..=MAX_REATTEST_SECS).contains(&self.max_attest_ttl)
            || self.idle_ttl > self.absolute_ttl
            || self.absolute_ttl > self.max_attest_ttl
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self, approved: Self) -> Result<Self, Denial> {
        live.validate(approved.tenant_id)?;
        if live.idle_ttl > approved.idle_ttl
            || live.absolute_ttl > approved.absolute_ttl
            || live.max_attest_ttl > approved.max_attest_ttl
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id: self.tenant_id,
            idle_ttl: self.idle_ttl.min(live.idle_ttl),
            absolute_ttl: self.absolute_ttl.min(live.absolute_ttl),
            max_attest_ttl: self.max_attest_ttl.min(live.max_attest_ttl),
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    LegalHold,
    Immutable,
    Locked,
}

/// Committed evidence independent of the request. Supply the highest known
/// administrative restriction and all lifecycle flags even on partial reads.
/// Only supply an active, verified member sponsor in the host tenant.
#[derive(Clone, Copy)]
pub struct LiveGuest {
    pub binding: Binding,
    pub state: State,
    pub compromised: bool,
    /// Includes permanent domain or sponsor revocation.
    pub revoked: bool,
    pub disabled: bool,
    pub sponsor_id: Option<ActorId>,
    pub policy: Option<Policy>,
}

#[derive(Default)]
struct Fences {
    legal_hold: bool,
    immutable: bool,
    locked: bool,
    compromised: bool,
    revoked: bool,
    disabled: bool,
}

#[derive(Clone, Copy)]
pub enum Operation {
    /// Only at a fresh sign-in with a unique server-generated session key.
    /// Duplicate issuance closes that key until its original deadline.
    Issue,
    /// Refreshes, background traffic and polling must use Passive.
    Use(Activity),
}

/// Resolve the nonzero SHA-256 fingerprint and immutable issuance time from
/// the authenticated session, never from client-supplied fields.
#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub session_digest: [u8; 32],
    pub issued_at: i64,
    pub operation: Operation,
}

/// An explicit sponsor sign-off at the current trusted second.
#[derive(Clone, Copy)]
pub struct Attestation {
    pub binding: Binding,
    pub signed_at: i64,
    pub expires_at: i64,
}

fn valid_generation(generation: Generation) -> bool {
    generation != Generation(0) && i64::try_from(generation.0).is_ok()
}

// Private projections keep authority tied to freshly sealed principals.
#[derive(Clone, Copy)]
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
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        if self.domain != Some(tenant) || self.delegated || !valid_generation(self.generation) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn require_guest(self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding.tenant_id)?;
        if !self.guest || self.id != binding.guest_id || self.generation != binding.generation {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Sponsor<'a> {
    actor: Actor,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
    global_approval: bool,
}

impl Sponsor<'_> {
    fn authorize(self, binding: Binding, sponsor_id: ActorId) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        self.actor.require_direct_user(tenant)?;
        // PERM_CLASSES maps approvals.manage exclusively to security. Require
        // a single tenant assignment so another role cannot supply its reach.
        if self.actor.guest
            || self.actor.id != sponsor_id
            || self.actor.id == binding.guest_id
            || self.admin != (self.actor.id, self.actor.generation)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.admin_scope.is_none()
            || self.roles != 1
            || !self.unconfined
            || self.global_approval
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || !self.permissions.contains(APPROVE)
            || self.permissions.contains("users.impersonate")
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn deadline(start: i64, ttl: i64) -> Result<i64, Denial> {
    start
        .checked_add(ttl)
        .filter(|end| *end <= MAX_UTC_SECS)
        .ok_or(Denial::InvalidClock)
}

struct Session {
    digest: CtOutput<Sha256>,
    issued_at: i64,
    last_activity: i64,
    replayed: bool,
}

impl Session {
    fn deadline(&self, policy: Policy) -> Result<i64, Denial> {
        let absolute = deadline(self.issued_at, policy.absolute_ttl)?;
        let idle = self
            .last_activity
            .checked_add(policy.idle_ttl)
            .ok_or(Denial::InvalidClock)?;
        Ok(absolute.min(idle))
    }
}

pub struct GuestSessionLifetimeCapGuard {
    binding: Binding,
    sponsor_id: ActorId,
    approved: Policy,
    held_floor: Policy,
    last_now: i64,
    review: Option<Attestation>,
    fences: Fences,
    sessions: Vec<Session>,
}

impl fmt::Debug for GuestSessionLifetimeCapGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestSessionLifetimeCapGuard")
            .finish_non_exhaustive()
    }
}

impl GuestSessionLifetimeCapGuard {
    pub fn new(binding: Binding, sponsor_id: ActorId, approved: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || !valid_generation(binding.generation)
            || sponsor_id == binding.guest_id
        {
            return Err(Denial::InvalidBinding);
        }
        approved.validate(binding.tenant_id)?;
        Ok(Self {
            binding,
            sponsor_id,
            approved,
            held_floor: approved,
            last_now: 0,
            review: None,
            fences: Fences::default(),
            sessions: Vec::new(),
        })
    }

    /// Record terminal evidence without a principal, policy or clock.
    /// Success only means no terminal fence. It never grants access.
    pub fn observe(&mut self, live: LiveGuest) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        let f = &mut self.fences;
        f.legal_hold |= live.state == State::LegalHold;
        f.immutable |= live.state == State::Immutable;
        f.locked |= live.state == State::Locked;
        f.compromised |= live.compromised;
        f.revoked |= live.revoked;
        f.disabled |= live.disabled;
        if f.legal_hold {
            Err(Denial::LegalHold)
        } else if f.immutable {
            Err(Denial::Immutable)
        } else if f.locked {
            Err(Denial::Locked)
        } else if f.compromised {
            Err(Denial::Compromised)
        } else if f.revoked {
            Err(Denial::Revoked)
        } else if f.disabled {
            Err(Denial::Disabled)
        } else {
            Ok(())
        }
    }

    fn advance(
        &mut self,
        binding: Binding,
        live: LiveGuest,
        now: i64,
        authorize: impl FnOnce(Binding, ActorId) -> Result<(), Denial>,
    ) -> Result<Option<i64>, Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live)?;
        authorize(self.binding, self.sponsor_id)?;
        if live.sponsor_id != Some(self.sponsor_id) {
            return Err(Denial::Forbidden);
        }
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let floor = self.held_floor.tighten(policy, self.approved)?;
        if !(self.last_now..=MAX_UTC_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let review_end = match self.review {
            Some(review) => {
                Some(deadline(review.signed_at, floor.max_attest_ttl)?.min(review.expires_at))
            }
            None => None,
        };

        // Keep verified tightening even on a denied use. Purge under the old
        // review before replacing it so a gap cannot revive a session.
        self.held_floor = floor;
        self.last_now = now;
        if let Some(end) = review_end.filter(|end| now < *end) {
            self.sessions
                .retain(|s| s.deadline(floor).is_ok_and(|expiry| now < expiry));
            Ok(Some(end))
        } else {
            self.sessions.clear();
            Ok(None)
        }
    }

    /// Both sealed principals must come from the assigned sponsor's same
    /// direct session. A review never counts as guest activity.
    pub fn reattest(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: LiveGuest,
        review: Attestation,
        now: i64,
    ) -> Result<(), Denial> {
        self.review_for(live, review, now, |binding, sponsor_id| {
            Sponsor {
                actor: user.into(),
                admin: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
                global_approval: admin.global_any(&[APPROVE]),
            }
            .authorize(binding, sponsor_id)
        })
    }

    fn review_for(
        &mut self,
        live: LiveGuest,
        review: Attestation,
        now: i64,
        authorize: impl FnOnce(Binding, ActorId) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.advance(review.binding, live, now, authorize)?;
        if review.signed_at != now
            || review.expires_at <= now
            || review.expires_at > deadline(now, self.held_floor.max_attest_ttl)?
        {
            return Err(Denial::ReattestationRequired);
        }
        if self
            .review
            .is_some_and(|old| review.signed_at <= old.signed_at)
        {
            return Err(Denial::Replay);
        }
        self.review = Some(review);
        Ok(())
    }

    /// Return the earliest exclusive deadline. Recheck every dispatch.
    pub fn check_access(
        &mut self,
        user: &UserPrincipal,
        live: LiveGuest,
        request: Request,
        now: i64,
    ) -> Result<i64, Denial> {
        self.access_for(live, request, now, || user.into())
    }

    fn access_for(
        &mut self,
        live: LiveGuest,
        request: Request,
        now: i64,
        actor: impl FnOnce() -> Actor,
    ) -> Result<i64, Denial> {
        let review_end = self
            .advance(request.binding, live, now, |binding, _| {
                actor().require_guest(binding)
            })?
            .ok_or(Denial::ReattestationRequired)?;
        let digest = CtOutput::<Sha256>::new(request.session_digest.into());
        if digest == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidBinding);
        }
        let floor = self.held_floor;
        match request.operation {
            Operation::Issue => {
                if let Some(existing) = self.sessions.iter_mut().find(|s| s.digest == digest) {
                    existing.replayed = true;
                    return Err(Denial::Replay);
                }
                if request.issued_at != now {
                    return Err(Denial::Replay);
                }
                let session = Session {
                    digest,
                    issued_at: now,
                    last_activity: now,
                    replayed: false,
                };
                let end = session.deadline(floor)?.min(review_end);
                if self.sessions.len() >= MAX_SESSIONS {
                    return Err(Denial::Capacity);
                }
                self.sessions.try_reserve(1).map_err(|_| Denial::Capacity)?;
                self.sessions.push(session);
                Ok(end)
            }
            Operation::Use(activity) => {
                let session = self
                    .sessions
                    .iter_mut()
                    .find(|s| s.digest == digest && s.issued_at == request.issued_at)
                    .ok_or(Denial::Expired)?;
                if session.replayed {
                    return Err(Denial::Replay);
                }
                // advance checked both original anchors before any reset.
                if matches!(activity, Activity::Interactive) {
                    session.last_activity = now;
                }
                Ok(session.deadline(floor)?.min(review_end))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Activity::{Interactive, Passive};
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 7,
        idle_ttl: 10,
        absolute_ttl: 25,
        max_attest_ttl: 50,
    };

    fn id(value: i64) -> ActorId {
        ActorId::new(value).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            guest_id: id(11),
            generation: Generation(3),
        }
    }

    fn live() -> LiveGuest {
        LiveGuest {
            binding: binding(),
            state: State::Active,
            compromised: false,
            revoked: false,
            disabled: false,
            sponsor_id: Some(id(42)),
            policy: Some(POLICY),
        }
    }

    fn guest() -> Actor {
        Actor {
            id: binding().guest_id,
            generation: binding().generation,
            domain: Some(7),
            guest: true,
            delegated: false,
        }
    }

    fn sponsor<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Sponsor<'a> {
        let actor = Actor {
            id: id(42),
            generation: Generation(9),
            guest: false,
            ..guest()
        };
        Sponsor {
            actor,
            admin: (actor.id, actor.generation),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(classes),
            permissions,
            global_approval: false,
        }
    }

    fn approve(key: Binding, sponsor_id: ActorId) -> Result<(), Denial> {
        sponsor(
            &BTreeSet::from(["security".into()]),
            &BTreeSet::from([APPROVE.into()]),
        )
        .authorize(key, sponsor_id)
    }

    fn review(signed_at: i64, expires_at: i64) -> Attestation {
        Attestation {
            binding: binding(),
            signed_at,
            expires_at,
        }
    }

    fn issue(key: u8, issued_at: i64) -> Request {
        Request {
            binding: binding(),
            session_digest: [key; 32],
            issued_at,
            operation: Operation::Issue,
        }
    }

    fn use_session(activity: Activity) -> Request {
        Request {
            operation: Operation::Use(activity),
            ..issue(1, 0)
        }
    }

    fn guard() -> GuestSessionLifetimeCapGuard {
        GuestSessionLifetimeCapGuard::new(binding(), id(42), POLICY).unwrap()
    }

    fn active() -> GuestSessionLifetimeCapGuard {
        let mut g = guard();
        g.review_for(live(), review(0, 50), 0, approve).unwrap();
        assert_eq!(g.access_for(live(), issue(1, 0), 0, guest), Ok(10));
        g
    }

    #[test]
    fn invalid_identity_or_policy_cannot_start_a_generation() {
        for key in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
            Binding {
                generation: Generation(u64::MAX),
                ..binding()
            },
            Binding {
                guest_id: id(42),
                ..binding()
            },
        ] {
            assert_eq!(
                GuestSessionLifetimeCapGuard::new(key, id(42), POLICY).unwrap_err(),
                InvalidBinding
            );
        }
        for (idle_ttl, absolute_ttl, max_attest_ttl) in [
            (-1, 1, 1),
            (0, 1, 1),
            (2, 1, 2),
            (1, 2, 1),
            (MAX_IDLE_SECS + 1, MAX_ABSOLUTE_SECS, MAX_REATTEST_SECS),
            (1, MAX_ABSOLUTE_SECS + 1, MAX_REATTEST_SECS),
            (1, 1, MAX_REATTEST_SECS + 1),
            (1, 1, i64::MAX),
        ] {
            let policy = Policy {
                idle_ttl,
                absolute_ttl,
                max_attest_ttl,
                ..POLICY
            };
            assert_eq!(
                GuestSessionLifetimeCapGuard::new(binding(), id(42), policy).unwrap_err(),
                InvalidPolicy
            );
        }
        let equal = Policy {
            idle_ttl: 1,
            absolute_ttl: 1,
            max_attest_ttl: 1,
            ..POLICY
        };
        assert!(GuestSessionLifetimeCapGuard::new(binding(), id(42), equal).is_ok());
    }

    #[test]
    fn foreign_requests_and_events_cannot_install_or_read_fences() {
        let mut g = active();
        let stop = LiveGuest {
            compromised: true,
            policy: None,
            ..live()
        };
        let foreign = [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                guest_id: id(12),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
        ];
        for binding in foreign {
            assert_eq!(g.observe(LiveGuest { binding, ..stop }), Err(WrongBinding));
            let request = Request {
                binding,
                ..use_session(Passive)
            };
            assert_eq!(g.access_for(stop, request, -1, guest), Err(WrongBinding));
            let other = Attestation {
                binding,
                ..review(1, 20)
            };
            assert_eq!(g.review_for(stop, other, -1, approve), Err(WrongBinding));
        }
        assert_eq!(g.access_for(live(), use_session(Passive), 1, guest), Ok(10));
        assert_eq!(g.observe(stop), Err(Compromised));
        for binding in foreign {
            assert_eq!(
                g.observe(LiveGuest { binding, ..live() }),
                Err(WrongBinding)
            );
            let request = Request {
                binding,
                ..use_session(Passive)
            };
            assert_eq!(g.access_for(live(), request, 2, guest), Err(WrongBinding));
        }
    }

    #[test]
    fn terminal_evidence_precedes_authority_and_escalates_without_a_clock() {
        let mut g = guard();
        let missing = LiveGuest {
            sponsor_id: None,
            policy: None,
            ..live()
        };
        for (event, reason) in [
            (
                LiveGuest {
                    disabled: true,
                    ..missing
                },
                Disabled,
            ),
            (
                LiveGuest {
                    revoked: true,
                    ..missing
                },
                Revoked,
            ),
            (
                LiveGuest {
                    compromised: true,
                    revoked: true,
                    ..missing
                },
                Compromised,
            ),
            (
                LiveGuest {
                    state: State::Locked,
                    ..missing
                },
                Locked,
            ),
            (
                LiveGuest {
                    state: State::Immutable,
                    ..missing
                },
                Immutable,
            ),
            (
                LiveGuest {
                    state: State::LegalHold,
                    ..missing
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.access_for(event, issue(0, 0), i64::MAX, || panic!("actor read")),
                Err(reason)
            );
            assert_eq!(g.observe(live()), Err(reason));
            assert_eq!(
                g.observe(LiveGuest {
                    disabled: true,
                    ..missing
                }),
                Err(reason)
            );
        }
    }

    #[test]
    fn direct_guest_and_sponsor_checks_precede_quarantine_policy_clock_and_inventory() {
        let mut g = active();
        let quarantined = LiveGuest {
            state: State::Quarantined,
            policy: None,
            ..live()
        };
        let missing = LiveGuest {
            policy: None,
            ..live()
        };
        for evidence in [quarantined, missing, live()] {
            for actor in [
                Actor {
                    guest: false,
                    ..guest()
                },
                Actor {
                    id: id(12),
                    ..guest()
                },
                Actor {
                    delegated: true,
                    ..guest()
                },
                Actor {
                    generation: Generation(0),
                    ..guest()
                },
                Actor {
                    generation: Generation(4),
                    ..guest()
                },
                Actor {
                    domain: None,
                    ..guest()
                },
                Actor {
                    domain: Some(8),
                    ..guest()
                },
            ] {
                assert_eq!(
                    g.access_for(evidence, issue(0, 1), -1, || actor),
                    Err(Forbidden)
                );
            }
            assert_eq!(
                g.review_for(evidence, review(0, 0), -1, |_, _| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        let foreign = Request {
            binding: Binding {
                tenant_id: 8,
                ..binding()
            },
            ..issue(1, 0)
        };
        assert_eq!(
            g.access_for(quarantined, foreign, 0, guest),
            Err(WrongBinding)
        );
        assert_eq!(
            g.access_for(quarantined, issue(1, 0), -1, guest),
            Err(Quarantined)
        );
        for sponsor_id in [None, Some(id(43)), Some(binding().guest_id)] {
            let changed = LiveGuest {
                sponsor_id,
                ..live()
            };
            assert_eq!(
                g.access_for(changed, use_session(Interactive), 9, guest),
                Err(Forbidden)
            );
        }
        assert_eq!(g.access_for(live(), use_session(Passive), 0, guest), Ok(10));
    }

    #[test]
    fn only_the_assigned_direct_sponsor_with_tenant_approval_can_sign() {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from([APPROVE.into()]);
        let proof = || sponsor(&classes, &permissions);
        let member = proof().actor;
        let check = |s: Sponsor<'_>| s.authorize(binding(), id(42));
        assert_eq!(check(proof()), Ok(()));
        for actor in [
            Actor {
                guest: true,
                ..member
            },
            Actor {
                id: id(43),
                ..member
            },
            Actor {
                delegated: true,
                ..member
            },
            Actor {
                generation: Generation(0),
                ..member
            },
            Actor {
                domain: Some(8),
                ..member
            },
            Actor {
                domain: None,
                ..member
            },
        ] {
            assert_eq!(
                check(Sponsor {
                    actor,
                    admin: (actor.id, actor.generation),
                    ..proof()
                }),
                Err(Forbidden)
            );
        }
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let wrong = BTreeSet::from(["system".into()]);
        let impersonate = BTreeSet::from([APPROVE.into(), "users.impersonate".into()]);
        let unrelated = BTreeSet::from(["guests.manage".into()]);
        for invalid in [
            Sponsor {
                admin: (id(43), member.generation),
                ..proof()
            },
            Sponsor {
                admin: (member.id, Generation(8)),
                ..proof()
            },
            Sponsor {
                admin_scope: Some(8),
                ..proof()
            },
            Sponsor {
                admin_scope: None,
                ..proof()
            },
            Sponsor {
                roles: 0,
                ..proof()
            },
            Sponsor {
                roles: 2,
                ..proof()
            },
            Sponsor {
                global_approval: true,
                ..proof()
            },
            Sponsor {
                unconfined: false,
                ..proof()
            },
            Sponsor {
                classes: None,
                ..proof()
            },
            Sponsor {
                classes: Some(&wrong),
                ..proof()
            },
            Sponsor {
                classes: Some(&mixed),
                ..proof()
            },
            Sponsor {
                permissions: &impersonate,
                ..proof()
            },
            Sponsor {
                permissions: &unrelated,
                ..proof()
            },
        ] {
            assert_eq!(check(invalid), Err(Forbidden));
        }
    }

    #[test]
    fn invalid_clocks_and_policies_leave_floor_time_and_activity_intact() {
        let mut g = active();
        let strict = Policy {
            idle_ttl: 1,
            absolute_ttl: 2,
            max_attest_ttl: 3,
            ..POLICY
        };
        let tight = LiveGuest {
            policy: Some(strict),
            ..live()
        };
        let request = use_session(Interactive);
        for now in [i64::MIN, -1, MAX_UTC_SECS + 1, i64::MAX] {
            assert_eq!(g.access_for(tight, request, now, guest), Err(InvalidClock));
            assert_eq!(
                g.review_for(tight, review(now, i64::MAX), now, approve),
                Err(InvalidClock)
            );
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..strict
            }),
            Some(Policy {
                idle_ttl: 0,
                ..strict
            }),
            Some(Policy {
                idle_ttl: 11,
                ..POLICY
            }),
            Some(Policy {
                idle_ttl: 1,
                absolute_ttl: 26,
                ..POLICY
            }),
            Some(Policy {
                max_attest_ttl: 51,
                ..strict
            }),
            Some(Policy {
                absolute_ttl: 4,
                ..strict
            }),
        ] {
            let bad = LiveGuest { policy, ..live() };
            assert_eq!(g.access_for(bad, request, 9, guest), Err(InvalidPolicy));
        }
        assert!(g.held_floor == POLICY);
        assert_eq!(g.last_now, 0);
        assert_eq!(g.access_for(live(), use_session(Passive), 9, guest), Ok(10));
        assert_eq!(g.access_for(tight, request, 8, guest), Err(InvalidClock));
        assert_eq!(g.access_for(live(), request, 10, guest), Err(Expired));
        assert_eq!(deadline(i64::MAX, 1), Err(InvalidClock));
        assert_eq!(deadline(MAX_UTC_SECS, 1), Err(InvalidClock));
    }

    #[test]
    fn policy_rollback_cannot_restore_any_window_or_reset_its_anchor() {
        let mut g = active();
        let strict = Policy {
            idle_ttl: 6,
            absolute_ttl: 12,
            max_attest_ttl: 15,
            ..POLICY
        };
        let tight = LiveGuest {
            policy: Some(strict),
            ..live()
        };
        assert_eq!(g.access_for(tight, issue(2, 0), 1, guest), Err(Replay));
        assert!(g.held_floor == strict);
        let passive = use_session(Passive);
        let touch = use_session(Interactive);
        assert_eq!(g.access_for(live(), passive, 4, guest), Ok(6));
        assert_eq!(g.access_for(live(), touch, 5, guest), Ok(11));
        assert_eq!(g.access_for(live(), touch, 10, guest), Ok(12));
        assert_eq!(g.access_for(live(), touch, 12, guest), Err(Expired));
        assert_eq!(g.access_for(live(), issue(2, 13), 13, guest), Ok(15));
        assert_eq!(
            g.access_for(live(), issue(3, 15), 15, guest),
            Err(ReattestationRequired)
        );
        assert_eq!(
            g.review_for(live(), review(15, 31), 15, approve),
            Err(ReattestationRequired)
        );
        assert_eq!(g.review_for(live(), review(15, 30), 15, approve), Ok(()));
        assert_eq!(g.access_for(live(), issue(3, 15), 15, guest), Ok(21));
    }

    #[test]
    fn separate_policy_changes_tighten_all_sessions_before_activity() {
        let mut g = active();
        let idle = LiveGuest {
            policy: Some(Policy {
                idle_ttl: 5,
                ..POLICY
            }),
            ..live()
        };
        let absolute = LiveGuest {
            policy: Some(Policy {
                idle_ttl: 8,
                absolute_ttl: 8,
                ..POLICY
            }),
            ..live()
        };
        let attest = LiveGuest {
            policy: Some(Policy {
                max_attest_ttl: 30,
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(g.access_for(attest, issue(2, 2), 2, guest), Ok(12));
        assert_eq!(
            g.access_for(absolute, use_session(Interactive), 4, guest),
            Ok(8)
        );
        let second = Request {
            operation: Operation::Use(Interactive),
            ..issue(2, 2)
        };
        assert_eq!(g.access_for(idle, second, 7, guest), Err(Expired));
        assert_eq!(
            g.access_for(live(), use_session(Interactive), 8, guest),
            Err(Expired)
        );
        assert_eq!(g.access_for(live(), issue(3, 9), 9, guest), Ok(14));
        assert_eq!(g.access_for(live(), issue(4, 29), 29, guest), Ok(30));
        assert_eq!(
            g.access_for(live(), issue(5, 30), 30, guest),
            Err(ReattestationRequired)
        );
    }

    #[test]
    fn fresh_approval_is_required_and_a_gap_closes_old_sessions() {
        let mut g = guard();
        assert_eq!(
            g.access_for(live(), issue(1, 0), 0, guest),
            Err(ReattestationRequired)
        );
        for invalid in [
            review(-1, 5),
            review(1, 5),
            review(0, 0),
            review(0, 51),
            review(0, i64::MAX),
        ] {
            assert_eq!(
                g.review_for(live(), invalid, 0, approve),
                Err(ReattestationRequired)
            );
        }
        assert!(g.review.is_none());
        assert_eq!(g.review_for(live(), review(0, 5), 0, approve), Ok(()));
        assert_eq!(g.review_for(live(), review(0, 50), 0, approve), Err(Replay));
        assert_eq!(g.access_for(live(), issue(1, 0), 0, guest), Ok(5));
        assert_eq!(
            g.access_for(live(), use_session(Interactive), 4, guest),
            Ok(5)
        );
        assert_eq!(g.review_for(live(), review(5, 50), 5, approve), Ok(()));
        assert_eq!(
            g.access_for(live(), use_session(Passive), 5, guest),
            Err(Expired)
        );
        assert_eq!(g.access_for(live(), issue(1, 0), 5, guest), Err(Replay));
        assert_eq!(g.access_for(live(), issue(2, 5), 5, guest), Ok(15));
        assert_eq!(g.review_for(live(), review(10, 55), 10, approve), Ok(()));
        let check = Request {
            operation: Operation::Use(Passive),
            ..issue(2, 5)
        };
        assert_eq!(g.access_for(live(), check, 15, guest), Err(Expired));
    }

    #[test]
    fn activity_and_replay_are_isolated_and_expired_slots_are_reused() {
        let mut g = active();
        assert_eq!(
            g.access_for(live(), issue(0, 0), 0, guest),
            Err(InvalidBinding)
        );
        for key in 2..=u8::try_from(MAX_SESSIONS).unwrap() {
            assert_eq!(g.access_for(live(), issue(key, 0), 0, guest), Ok(10));
        }
        assert_eq!(g.access_for(live(), issue(2, 0), 0, guest), Err(Replay));
        assert_eq!(g.access_for(live(), issue(255, 1), 1, guest), Err(Capacity));
        assert_eq!(g.access_for(live(), issue(2, 2), 2, guest), Err(Replay));
        assert_eq!(
            g.access_for(live(), use_session(Interactive), 9, guest),
            Ok(19)
        );
        let second = Request {
            operation: Operation::Use(Interactive),
            ..issue(2, 0)
        };
        assert_eq!(g.access_for(live(), second, 9, guest), Err(Replay));
        assert_eq!(g.access_for(live(), second, 10, guest), Err(Expired));
        assert_eq!(g.access_for(live(), issue(255, 10), 10, guest), Ok(20));
        assert_eq!(g.sessions.len(), 2);
        assert_eq!(
            g.access_for(live(), use_session(Passive), 18, guest),
            Ok(19)
        );
        assert_eq!(
            g.access_for(live(), use_session(Interactive), 19, guest),
            Err(Expired)
        );
        assert_eq!(format!("{g:?}"), "GuestSessionLifetimeCapGuard { .. }");
    }
}
