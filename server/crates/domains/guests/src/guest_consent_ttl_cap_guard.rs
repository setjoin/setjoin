//! Serialize OAuth consent checks through one guard per host tenant. Keep one
//! Consent per authoritative binding, even after its quota slot is reclaimed.
//! Fan out committed blocks and revocations to every affected binding. Restore
//! outstanding grants and fences before serving after restart. Replacements
//! need a fresh generation. Reducers own durable quotas, revocation and audit.
//! The host verifies the OAuth exchange and supplies trusted UTC Unix seconds.
#![forbid(unsafe_code)]

pub use super::guest_consent_scope_guard::{
    AdminConsent as SponsorApproval, Binding, Operation, Request, MAX_TTL_SECS, SELF_SERVICE,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_authz::scope_token_binding_guard::MAX_SCOPE_BYTES;
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

pub const MAX_ACTIVE_PER_GUEST: usize = super::guest_session_scope_guard::MAX_RESOURCES;
pub const MAX_TENANT_CONSENTS: usize = super::guest_external_sharing_guard::MAX_TENANT_SHARES;
const MAX_UTC_SECS: i64 = 253_402_300_799;

/// Intersection of the tenant policy, app registration and guest entitlements.
/// The active limit must be the same for every app of this guest.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub app_id: i64,
    pub allowed_scopes: &'a [&'a str],
    pub max_ttl_secs: i64,
    pub max_active_per_guest: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    LegalHold,
    Immutable,
    Locked,
}

/// Committed evidence independent of the caller. Supply lifecycle facts even
/// when the current active sponsor or policy cannot be resolved.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub domain_blocked: bool,
    pub sponsor_revoked: bool,
    /// Includes permanent withdrawal, wipe, clone or replay evidence.
    pub revoked: bool,
    pub sponsor_id: Option<ActorId>,
    pub policy: Option<Policy<'a>>,
}

/// Internal reasons only. Return a uniform external refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    DomainBlocked,
    SponsorRevoked,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Expired,
    InvalidTime,
    InvalidPolicy,
    InvalidTtl,
    InvalidScopes,
    SponsorRequired,
    Capacity,
}

// Only the guest self-service catalog is eligible, even with sponsor approval.
// Retain membership bits only. Reject unknown names, aliases and duplicates.
#[derive(Clone, Copy, Eq, PartialEq)]
struct Scopes([bool; SELF_SERVICE.len()]);

impl Scopes {
    fn parse(names: &[&str]) -> Result<Self, Denial> {
        if names.is_empty() || names.len() > SELF_SERVICE.len() {
            return Err(Denial::InvalidScopes);
        }
        let mut bits = [false; SELF_SERVICE.len()];
        for name in names {
            if name.len() > MAX_SCOPE_BYTES {
                return Err(Denial::InvalidScopes);
            }
            let (_, present) = SELF_SERVICE
                .iter()
                .zip(&mut bits)
                .find(|(known, _)| *known == name)
                .ok_or(Denial::InvalidScopes)?;
            if *present {
                return Err(Denial::InvalidScopes);
            }
            *present = true;
        }
        Ok(Self(bits))
    }

    fn subset_of(self, other: Self) -> bool {
        self.0
            .into_iter()
            .zip(other.0)
            .all(|(scope, allowed)| !scope || allowed)
    }
}

impl Policy<'_> {
    fn validate(self, binding: Binding) -> Result<Scopes, Denial> {
        if self.tenant_id != binding.tenant_id
            || self.app_id != binding.app_id
            || !(1..=MAX_TTL_SECS).contains(&self.max_ttl_secs)
            || !(1..=MAX_ACTIVE_PER_GUEST).contains(&self.max_active_per_guest)
        {
            return Err(Denial::InvalidPolicy);
        }
        Scopes::parse(self.allowed_scopes).map_err(|_| Denial::InvalidPolicy)
    }
}

fn valid_generation(generation: Generation) -> bool {
    generation != Generation(0) && i64::try_from(generation.0).is_ok()
}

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
    fn require_direct_user(self, tenant_id: i64) -> Result<(), Denial> {
        if self.domain != Some(tenant_id) || self.delegated || !valid_generation(self.generation) {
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
}

impl<'a> Sponsor<'a> {
    fn new(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            actor: user.into(),
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        }
    }

    fn check(
        &self,
        binding: Binding,
        sponsor_id: ActorId,
        permitted: impl FnOnce(&str) -> bool,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        // Exact PERM_CLASSES entry in admin-identity/src/roles.rs.
        let (permission, expected) = ("approvals.manage", "security");
        let tenant = binding.tenant_id;
        self.actor.require_direct_user(tenant)?;
        if self.actor.guest
            || self.actor.id != sponsor_id
            || self.actor.id == binding.guest_id
            || self.admin != (self.actor.id, self.actor.generation)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || !permitted(permission)
            // A second assignment cannot widen an OU-only permission.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Grant {
    sponsor_id: ActorId,
    requested: Scopes,
    granted: Scopes,
    issued_at: i64,
    expires_at: i64,
}

impl Grant {
    fn require_sponsor(
        &self,
        binding: Binding,
        approval: Option<SponsorApproval<'_>>,
    ) -> Result<(), Denial> {
        let approval = approval.ok_or(Denial::SponsorRequired)?;
        self.check_approval(
            binding,
            approval.binding,
            approval.scopes,
            approval.approved_at,
            approval.expires_at,
        )?;
        let admin = approval.admin;
        Sponsor::new(approval.user, admin).check(
            binding,
            self.sponsor_id,
            |key| admin.has_permission(key),
            |keys| admin.global_any(keys),
        )
    }

    fn check_approval(
        &self,
        binding: Binding,
        approval: Binding,
        scopes: &[&str],
        approved_at: i64,
        expires_at: i64,
    ) -> Result<(), Denial> {
        if approval != binding
            || !(0..=self.issued_at).contains(&approved_at)
            || !(self.expires_at..=MAX_UTC_SECS).contains(&expires_at)
            || Scopes::parse(scopes)? != self.requested
        {
            return Err(Denial::SponsorRequired);
        }
        Ok(())
    }
}

enum Status {
    Fresh,
    Issued(Grant),
    Closed(Denial),
}

/// Single-issue lifecycle owned by the authoritative guest/app record.
/// Never construct a new handle from a request for an existing binding.
pub struct Consent {
    binding: Binding,
    status: Status,
}

impl Consent {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.app_id <= 0 || !valid_generation(binding.generation) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            status: Status::Fresh,
        })
    }
}

struct Slot {
    binding: Binding,
    expires_at: i64,
}

pub struct GuestConsentTtlCapGuard {
    tenant_id: i64,
    last_now: i64,
    active: Vec<Slot>,
}

impl GuestConsentTtlCapGuard {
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

    fn retire(&mut self, consent: &mut Consent, reason: Denial) -> Denial {
        consent.status = Status::Closed(reason);
        self.active.retain(|slot| slot.binding != consent.binding);
        reason
    }

    /// Record terminal evidence without a principal, policy or clock. The first
    /// terminal observation wins. Simultaneous facts use the priority below.
    pub fn observe(&mut self, consent: &mut Consent, live: Live<'_>) -> Result<(), Denial> {
        if live.binding.tenant_id != self.tenant_id || live.binding != consent.binding {
            return Err(Denial::Forbidden);
        }
        if let Status::Closed(reason) = consent.status {
            return Err(reason);
        }
        let reason = match live.state {
            _ if live.domain_blocked => Denial::DomainBlocked,
            _ if live.sponsor_revoked => Denial::SponsorRevoked,
            State::LegalHold => Denial::LegalHold,
            State::Immutable => Denial::Immutable,
            State::Locked => Denial::Locked,
            _ if live.revoked => Denial::Revoked,
            _ if matches!(&consent.status, Status::Issued(g) if g.expires_at <= self.last_now) => {
                Denial::Expired
            }
            State::Quarantined => return Err(Denial::Forbidden),
            State::Active => return Ok(()),
        };
        Err(self.retire(consent, reason))
    }

    /// Issue once or check one use. Return the exclusive deadline. Supply
    /// the current sponsor's live affirmative decision for the original request
    /// and both sealed principals from that sponsor's direct session.
    pub fn authorize(
        &mut self,
        consent: &mut Consent,
        user: &UserPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        approval: Option<SponsorApproval<'_>>,
        now: i64,
    ) -> Result<i64, Denial> {
        self.evaluate(
            consent,
            live,
            request,
            now,
            || user.into(),
            |grant| grant.require_sponsor(live.binding, approval),
        )
    }

    fn evaluate(
        &mut self,
        consent: &mut Consent,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        actor: impl FnOnce() -> Actor,
        approve: impl FnOnce(&Grant) -> Result<(), Denial>,
    ) -> Result<i64, Denial> {
        self.observe(consent, live)?;
        let binding = consent.binding;
        if request.binding != binding {
            return Err(Denial::Forbidden);
        }
        if !(self.last_now..=MAX_UTC_SECS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        actor().require_guest(binding)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let allowed = policy.validate(binding)?;
        if matches!(&consent.status, Status::Issued(grant) if now >= grant.expires_at) {
            // A rollback must not revive another grant that also expired.
            self.advance(now);
            consent.status = Status::Closed(Denial::Expired);
            return Err(Denial::Expired);
        }
        let requested = Scopes::parse(request.requested_scopes)?;
        if !requested.subset_of(allowed) {
            return Err(Denial::InvalidScopes);
        }
        let sponsor_id = live
            .sponsor_id
            .filter(|id| *id != binding.guest_id)
            .ok_or(Denial::SponsorRequired)?;

        match (&consent.status, request.operation) {
            (
                Status::Fresh,
                Operation::Issue {
                    granted_scopes,
                    ttl_secs,
                },
            ) => {
                if !(1..=policy.max_ttl_secs).contains(&ttl_secs) {
                    return Err(Denial::InvalidTtl);
                }
                let expires_at = now
                    .checked_add(ttl_secs)
                    .filter(|end| *end <= MAX_UTC_SECS)
                    .ok_or(Denial::InvalidTime)?;
                if granted_scopes.len() > request.requested_scopes.len() {
                    return Err(Denial::InvalidScopes);
                }
                let granted = Scopes::parse(granted_scopes)?;
                if !granted.subset_of(requested) {
                    return Err(Denial::InvalidScopes);
                }
                let grant = Grant {
                    sponsor_id,
                    requested,
                    granted,
                    issued_at: now,
                    expires_at,
                };
                approve(&grant)?;
                if self.active.iter().any(|slot| slot.binding == binding) {
                    return Err(Denial::Forbidden);
                }
                self.advance(now);
                if self.active.len() >= MAX_TENANT_CONSENTS
                    || self.count(binding.guest_id) >= policy.max_active_per_guest
                {
                    return Err(Denial::Capacity);
                }
                self.active.try_reserve(1).map_err(|_| Denial::Capacity)?;
                self.active.push(Slot {
                    binding,
                    expires_at,
                });
                consent.status = Status::Issued(grant);
                Ok(expires_at)
            }
            (Status::Issued(grant), Operation::Use) => {
                if grant.sponsor_id != sponsor_id {
                    return Err(Denial::SponsorRequired);
                }
                if !grant.granted.subset_of(allowed) || !requested.subset_of(grant.granted) {
                    return Err(Denial::InvalidScopes);
                }
                let ttl = grant
                    .expires_at
                    .checked_sub(grant.issued_at)
                    .ok_or(Denial::InvalidTime)?;
                if ttl > policy.max_ttl_secs {
                    return Err(Denial::InvalidTtl);
                }
                approve(grant)?;
                if !self
                    .active
                    .iter()
                    .any(|slot| slot.binding == binding && slot.expires_at == grant.expires_at)
                {
                    return Err(Denial::Forbidden);
                }
                self.advance(now);
                if self.count(binding.guest_id) > policy.max_active_per_guest {
                    return Err(Denial::Capacity);
                }
                Ok(grant.expires_at)
            }
            _ => Err(Denial::Forbidden),
        }
    }

    fn advance(&mut self, now: i64) {
        self.last_now = now;
        self.active.retain(|slot| now < slot.expires_at);
    }

    fn count(&self, guest_id: ActorId) -> usize {
        self.active
            .iter()
            .filter(|slot| slot.binding.guest_id == guest_id)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    type Guard = GuestConsentTtlCapGuard;
    const READ: &[&str] = &["chat.read"];
    const JOIN: &[&str] = &["meet.join"];
    const BOTH: &[&str] = &["chat.read", "meet.join"];

    fn id(n: i64) -> ActorId {
        ActorId::new(n).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            guest_id: id(11),
            app_id: 1234567,
            generation: Generation(3),
        }
    }

    fn foreign(b: Binding) -> [Binding; 4] {
        [
            Binding { tenant_id: 8, ..b },
            Binding {
                guest_id: id(12),
                ..b
            },
            Binding { app_id: 23, ..b },
            Binding {
                generation: Generation(4),
                ..b
            },
        ]
    }

    fn policy(b: Binding) -> Policy<'static> {
        Policy {
            tenant_id: b.tenant_id,
            app_id: b.app_id,
            allowed_scopes: BOTH,
            max_ttl_secs: MAX_TTL_SECS,
            max_active_per_guest: 2,
        }
    }

    fn live(b: Binding) -> Live<'static> {
        Live {
            binding: b,
            state: State::Active,
            domain_blocked: false,
            sponsor_revoked: false,
            revoked: false,
            sponsor_id: Some(id(42)),
            policy: Some(policy(b)),
        }
    }

    fn guest(b: Binding) -> Actor {
        Actor {
            id: b.guest_id,
            generation: b.generation,
            domain: Some(b.tenant_id),
            guest: true,
            delegated: false,
        }
    }

    fn issue<'a>(
        b: Binding,
        requested: &'a [&'a str],
        granted: &'a [&'a str],
        ttl: i64,
    ) -> Request<'a> {
        Request {
            binding: b,
            requested_scopes: requested,
            operation: Operation::Issue {
                granted_scopes: granted,
                ttl_secs: ttl,
            },
        }
    }

    fn access(b: Binding, scopes: &'static [&'static str]) -> Request<'static> {
        Request {
            binding: b,
            requested_scopes: scopes,
            operation: Operation::Use,
        }
    }

    fn setup() -> (Guard, Consent) {
        (Guard::new(7).unwrap(), Consent::new(binding()).unwrap())
    }

    fn check(
        g: &mut Guard,
        c: &mut Consent,
        l: Live<'_>,
        r: Request<'_>,
        now: i64,
    ) -> Result<i64, Denial> {
        g.evaluate(c, l, r, now, || guest(l.binding), |_| Ok(()))
    }

    fn no_approval(_: &Grant) -> Result<(), Denial> {
        panic!("unexpected approval lookup")
    }

    #[test]
    fn binding_and_direct_guest_are_required_before_approval() {
        let b = binding();
        assert!(matches!(Guard::new(0), Err(Forbidden)));
        for bad in [
            Binding { tenant_id: -1, ..b },
            Binding { app_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(u64::MAX),
                ..b
            },
        ] {
            assert!(matches!(Consent::new(bad), Err(Forbidden)));
        }
        let (mut g, mut c) = setup();
        for request in [issue(b, READ, READ, 10), access(b, READ)] {
            for actor in [
                Actor {
                    domain: None,
                    ..guest(b)
                },
                Actor {
                    domain: Some(8),
                    ..guest(b)
                },
                Actor {
                    id: id(12),
                    ..guest(b)
                },
                Actor {
                    guest: false,
                    ..guest(b)
                },
                Actor {
                    delegated: true,
                    ..guest(b)
                },
                Actor {
                    generation: Generation(0),
                    ..guest(b)
                },
                Actor {
                    generation: Generation(4),
                    ..guest(b)
                },
            ] {
                assert_eq!(
                    g.evaluate(&mut c, live(b), request, 100, || actor, no_approval),
                    Err(Forbidden)
                );
            }
            for other in foreign(b) {
                let wrong = Request {
                    binding: other,
                    ..request
                };
                assert_eq!(
                    g.evaluate(&mut c, live(b), wrong, 100, || panic!(), no_approval),
                    Err(Forbidden)
                );
            }
            assert_eq!(g.last_now, 0);
            assert_eq!(check(&mut g, &mut c, live(b), request, 0), Ok(10));
        }
    }

    #[test]
    fn simultaneous_terminal_facts_precede_caller_clock_policy_and_quarantine() {
        let b = binding();
        for (state, domain_blocked, sponsor_revoked, reason) in [
            (State::Quarantined, true, true, DomainBlocked),
            (State::Quarantined, false, true, SponsorRevoked),
            (State::Quarantined, false, false, Revoked),
            (State::LegalHold, false, false, LegalHold),
            (State::Immutable, false, false, Immutable),
            (State::Locked, false, false, Locked),
        ] {
            let (mut g, mut c) = setup();
            let evidence = Live {
                state,
                domain_blocked,
                sponsor_revoked,
                revoked: true,
                policy: None,
                sponsor_id: None,
                ..live(b)
            };
            for other in foreign(b) {
                assert_eq!(
                    g.observe(
                        &mut c,
                        Live {
                            binding: other,
                            ..evidence
                        }
                    ),
                    Err(Forbidden)
                );
            }
            let req = issue(b, READ, READ, 10);
            assert_eq!(check(&mut g, &mut c, live(b), req, 1), Ok(11));
            let wrong = access(foreign(b)[2], &[]);
            assert_eq!(
                g.evaluate(&mut c, evidence, wrong, i64::MAX, || panic!(), no_approval),
                Err(reason)
            );
            assert_eq!(g.last_now, 1);
            assert!(g.active.is_empty());
            for other in foreign(b) {
                assert_eq!(g.observe(&mut c, live(other)), Err(Forbidden));
            }
            assert_eq!(
                Guard::new(8).unwrap().observe(&mut c, live(b)),
                Err(Forbidden)
            );
            assert_eq!(
                g.observe(
                    &mut c,
                    Live {
                        state: State::Quarantined,
                        ..live(b)
                    }
                ),
                Err(reason)
            );
            assert_eq!(check(&mut g, &mut c, live(b), req, -1), Err(reason));
            let mut fresh = Consent::new(b).unwrap();
            assert_eq!(g.observe(&mut fresh, evidence), Err(reason));
            assert_eq!(check(&mut g, &mut fresh, live(b), req, 2), Err(reason));
        }
    }

    #[test]
    fn risky_or_malformed_scopes_are_denied_even_when_narrowed_and_never_echoed() {
        let b = binding();
        let (mut g, mut c) = setup();
        let long = "x".repeat(MAX_SCOPE_BYTES + 1);
        for bad in [
            "",
            "*",
            "Mail.ReadWrite.All",
            "Directory.ReadWrite.All",
            "users.impersonate",
            "mail.readwrite.all",
            "Directory.Read.All",
            "approvals.manage",
            "offline_access",
            "chat.read.all",
            "Chat.read",
            "chat.read ",
            "chat.read\t",
            "chat.read\u{c}",
            "chat.read\u{85}",
            "chat.read\u{a0}",
            "chat.read\u{202e}",
            "chat.read\u{200b}",
            "chat.read\u{115f}",
            "chat.read\u{1160}",
            "chat.read\u{3164}",
            "chat.read\u{ffa0}",
            "chat.read\u{fe0f}",
            "chat.read\u{e0100}",
            "guest@example.invalid",
            &long,
        ] {
            let scopes = &["chat.read", bad];
            for req in [issue(b, scopes, READ, 1), issue(b, BOTH, scopes, 1)] {
                let result = g.evaluate(&mut c, live(b), req, 10, || guest(b), no_approval);
                assert_eq!(format!("{result:?}"), "Err(InvalidScopes)");
            }
            let l = Live {
                policy: Some(Policy {
                    allowed_scopes: scopes,
                    ..policy(b)
                }),
                ..live(b)
            };
            assert_eq!(
                check(&mut g, &mut c, l, issue(b, READ, READ, 1), 10),
                Err(InvalidPolicy)
            );
        }
        assert!(g.active.is_empty());
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn grant_is_a_nonempty_subset_and_use_rechecks_the_whole_grant() {
        let b = binding();
        let (mut g, mut c) = setup();
        for req in [
            issue(b, &[], READ, 1),
            issue(b, READ, &[], 1),
            issue(b, READ, JOIN, 1),
            issue(b, READ, BOTH, 1),
            issue(b, &["chat.read"; 2], READ, 1),
            issue(b, BOTH, &["chat.read"; 2], 1),
            issue(b, &["chat.read"; 4], READ, 1),
        ] {
            assert_eq!(
                g.evaluate(&mut c, live(b), req, 1, || guest(b), no_approval),
                Err(InvalidScopes)
            );
        }
        assert_eq!(
            check(&mut g, &mut c, live(b), issue(b, BOTH, READ, 10), 0),
            Ok(10)
        );
        assert_eq!(
            check(&mut g, &mut c, live(b), access(b, JOIN), 1),
            Err(InvalidScopes)
        );
        assert_eq!(check(&mut g, &mut c, live(b), access(b, READ), 1), Ok(10));

        let (mut g, mut c) = setup();
        assert_eq!(
            check(&mut g, &mut c, live(b), issue(b, BOTH, BOTH, 10), 0),
            Ok(10)
        );
        let l = Live {
            policy: Some(Policy {
                allowed_scopes: READ,
                ..policy(b)
            }),
            ..live(b)
        };
        assert_eq!(
            check(&mut g, &mut c, l, access(b, READ), 1),
            Err(InvalidScopes)
        );
        let quarantine = Live {
            state: State::Quarantined,
            ..live(b)
        };
        assert_eq!(
            check(&mut g, &mut c, quarantine, access(b, READ), 1),
            Err(Forbidden)
        );
        assert_eq!(check(&mut g, &mut c, live(b), access(b, READ), 2), Ok(10));
    }

    #[test]
    fn invalid_clock_policy_and_ttl_cannot_age_or_extend_a_consent() {
        let b = binding();
        let (mut g, mut c) = setup();
        let p = policy(b);
        for ttl in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            assert_eq!(
                g.evaluate(
                    &mut c,
                    live(b),
                    issue(b, READ, READ, ttl),
                    2,
                    || guest(b),
                    no_approval
                ),
                Err(InvalidTtl)
            );
        }
        let req = issue(b, READ, READ, MAX_TTL_SECS);
        assert_eq!(
            check(&mut g, &mut c, live(b), req, MAX_UTC_SECS),
            Err(InvalidTime)
        );
        for request in [req, access(b, READ)] {
            for now in [i64::MIN, -1, MAX_UTC_SECS + 1, i64::MAX] {
                assert_eq!(
                    g.evaluate(&mut c, live(b), request, now, || panic!(), no_approval),
                    Err(InvalidTime)
                );
            }
            for policy in [
                None,
                Some(Policy { tenant_id: 8, ..p }),
                Some(Policy { app_id: 2, ..p }),
                Some(Policy {
                    max_ttl_secs: 0,
                    ..p
                }),
                Some(Policy {
                    max_ttl_secs: MAX_TTL_SECS + 1,
                    ..p
                }),
                Some(Policy {
                    max_active_per_guest: 0,
                    ..p
                }),
                Some(Policy {
                    max_active_per_guest: MAX_ACTIVE_PER_GUEST + 1,
                    ..p
                }),
                Some(Policy {
                    allowed_scopes: &[],
                    ..p
                }),
            ] {
                let l = Live { policy, ..live(b) };
                assert_eq!(
                    g.evaluate(&mut c, l, request, MAX_UTC_SECS, || guest(b), no_approval),
                    Err(InvalidPolicy)
                );
            }
            let strict = Live {
                policy: Some(Policy {
                    max_ttl_secs: 60,
                    ..p
                }),
                ..live(b)
            };
            assert_eq!(check(&mut g, &mut c, strict, request, 10), Err(InvalidTtl));
            assert_eq!(g.last_now, 0);
            assert_eq!(check(&mut g, &mut c, live(b), request, 0), Ok(90 * 86_400));
        }
        let use_it = access(b, READ);
        assert_eq!(
            check(&mut g, &mut c, live(b), use_it, MAX_TTL_SECS - 1),
            Ok(MAX_TTL_SECS)
        );
        assert_eq!(check(&mut g, &mut c, live(b), use_it, 0), Err(InvalidTime));
        assert_eq!(
            check(&mut g, &mut c, live(b), use_it, MAX_TTL_SECS),
            Err(Expired)
        );
        assert!(g.active.is_empty());
        assert_eq!(check(&mut g, &mut c, live(b), req, 0), Err(Expired));
    }

    #[test]
    fn sponsor_must_cover_the_binding_original_request_and_full_lifetime() {
        let b = binding();
        let (mut g, mut c) = setup();
        for (request, now) in [(issue(b, BOTH, READ, 10), 2), (access(b, READ), 3)] {
            for sponsor_id in [None, Some(b.guest_id)] {
                let l = Live {
                    sponsor_id,
                    ..live(b)
                };
                assert_eq!(
                    g.evaluate(&mut c, l, request, now, || guest(b), no_approval),
                    Err(SponsorRequired)
                );
            }
            assert_eq!(
                g.evaluate(
                    &mut c,
                    live(b),
                    request,
                    now,
                    || guest(b),
                    |grant| grant.require_sponsor(b, None)
                ),
                Err(SponsorRequired)
            );
            for (target, scopes, start, end) in [
                (foreign(b)[2], BOTH, 2, 12),
                (b, READ, 2, 12),
                (b, BOTH, -1, 12),
                (b, BOTH, 3, 12),
                (b, BOTH, 2, 11),
                (b, BOTH, 2, i64::MAX),
            ] {
                let result = g.evaluate(
                    &mut c,
                    live(b),
                    request,
                    now,
                    || guest(b),
                    |grant| grant.check_approval(b, target, scopes, start, end),
                );
                assert_eq!(result, Err(SponsorRequired));
            }
            assert_eq!(
                g.evaluate(
                    &mut c,
                    live(b),
                    request,
                    now,
                    || guest(b),
                    |grant| grant.check_approval(b, b, &["meet.join", "chat.read"], 2, 12)
                ),
                Ok(12)
            );
        }
        let changed = Live {
            sponsor_id: Some(id(43)),
            ..live(b)
        };
        assert_eq!(
            check(&mut g, &mut c, changed, access(b, READ), 4),
            Err(SponsorRequired)
        );
    }

    #[test]
    fn only_the_direct_sponsor_with_exact_enforced_class_and_reach_can_approve() {
        let b = binding();
        let actor = Actor {
            id: id(42),
            guest: false,
            ..guest(b)
        };
        let security = BTreeSet::from(["security".to_owned()]);
        let valid = || Sponsor {
            actor,
            admin: (actor.id, actor.generation),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&security),
        };
        let allowed = |key: &str| key == "approvals.manage";
        let global = |keys: &[&str]| keys == ["approvals.manage"];
        assert_eq!(valid().check(b, actor.id, allowed, |_| false), Ok(()));
        assert_eq!(valid().check(b, id(43), allowed, global), Err(Forbidden));
        for wrong in ["approvals.manage.all", "approvals", "users.impersonate"] {
            assert_eq!(
                valid().check(b, actor.id, |key| key == wrong, global),
                Err(Forbidden)
            );
        }
        for bad in [
            Actor {
                domain: None,
                ..actor
            },
            Actor {
                domain: Some(8),
                ..actor
            },
            Actor {
                id: b.guest_id,
                ..actor
            },
            Actor {
                guest: true,
                ..actor
            },
            Actor {
                generation: Generation(0),
                ..actor
            },
            Actor {
                delegated: true,
                ..actor
            },
        ] {
            let sponsor = Sponsor {
                actor: bad,
                admin: (bad.id, bad.generation),
                ..valid()
            };
            assert_eq!(sponsor.check(b, bad.id, allowed, global), Err(Forbidden));
        }
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let wrong_class = BTreeSet::from(["system".to_owned()]);
        for sponsor in [
            Sponsor {
                admin: (id(1), actor.generation),
                ..valid()
            },
            Sponsor {
                admin: (actor.id, Generation(0)),
                ..valid()
            },
            Sponsor {
                admin_scope: Some(8),
                ..valid()
            },
            Sponsor {
                roles: 0,
                ..valid()
            },
            Sponsor {
                unconfined: false,
                ..valid()
            },
            Sponsor {
                classes: None,
                ..valid()
            },
            Sponsor {
                classes: Some(&mixed),
                ..valid()
            },
            Sponsor {
                classes: Some(&wrong_class),
                ..valid()
            },
        ] {
            assert_eq!(sponsor.check(b, actor.id, allowed, global), Err(Forbidden));
        }
        for sponsor in [
            Sponsor {
                roles: 2,
                ..valid()
            },
            Sponsor {
                admin_scope: None,
                ..valid()
            },
        ] {
            assert_eq!(
                sponsor.check(b, actor.id, allowed, |_| false),
                Err(Forbidden)
            );
            assert_eq!(sponsor.check(b, actor.id, allowed, global), Ok(()));
        }
    }

    #[test]
    fn quotas_span_apps_and_generations_but_isolate_guests_and_reclaim_expired_slots() {
        let b = binding();
        let (mut g, mut c) = setup();
        let [_, other, app, next] = foreign(b);
        let mut second = Consent::new(app).unwrap();
        let mut third = Consent::new(next).unwrap();
        let mut separate = Consent::new(other).unwrap();
        let req = |b| issue(b, READ, READ, 10);
        assert_eq!(check(&mut g, &mut c, live(b), req(b), 0), Ok(10));
        assert_eq!(check(&mut g, &mut c, live(b), req(b), 1), Err(Forbidden));
        assert_eq!(check(&mut g, &mut second, live(app), req(app), 1), Ok(11));
        assert_eq!(
            check(&mut g, &mut third, live(next), req(next), 2),
            Err(Capacity)
        );
        assert_eq!(
            check(&mut g, &mut separate, live(other), req(other), 2),
            Ok(12)
        );
        let strict = Live {
            policy: Some(Policy {
                max_active_per_guest: 1,
                ..policy(b)
            }),
            ..live(b)
        };
        assert_eq!(
            check(&mut g, &mut c, strict, access(b, READ), 3),
            Err(Capacity)
        );
        assert_eq!(check(&mut g, &mut third, live(next), req(next), 10), Ok(20));
        assert_eq!(
            check(&mut g, &mut c, live(b), access(b, READ), 9),
            Err(Expired)
        );
        assert_eq!(
            g.observe(
                &mut second,
                Live {
                    sponsor_revoked: true,
                    ..live(app)
                }
            ),
            Err(SponsorRevoked)
        );
        assert_eq!(g.count(b.guest_id), 1);
        assert_eq!(
            check(&mut g, &mut third, live(next), access(next, READ), 10),
            Ok(20)
        );
        assert_eq!(
            check(&mut g, &mut separate, live(other), access(other, READ), 10),
            Ok(12)
        );
    }

    #[test]
    fn denied_scope_at_expiry_cannot_reopen_consent_on_clock_rollback() {
        let b = binding();
        let (mut g, mut c) = setup();
        assert_eq!(
            check(&mut g, &mut c, live(b), issue(b, READ, READ, 10), 0),
            Ok(10)
        );
        assert_eq!(
            check(&mut g, &mut c, live(b), access(b, JOIN), 10),
            Err(Expired)
        );
        assert!(g.active.is_empty());
        assert_eq!(
            check(&mut g, &mut c, live(b), access(b, READ), 9),
            Err(Expired)
        );
    }

    #[test]
    fn observing_expiry_closes_other_elapsed_grants_against_rollback() {
        let b = binding();
        let other = Binding { app_id: 22, ..b };
        let (mut g, mut c) = setup();
        let mut second = Consent::new(other).unwrap();
        for (key, consent) in [(b, &mut c), (other, &mut second)] {
            assert_eq!(
                check(&mut g, consent, live(key), issue(key, READ, READ, 10), 0),
                Ok(10)
            );
        }
        assert_eq!(
            check(&mut g, &mut c, live(b), access(b, READ), 10),
            Err(Expired)
        );
        assert!(g.active.is_empty());
        assert_eq!(
            check(&mut g, &mut second, live(other), access(other, READ), 9),
            Err(Expired)
        );
    }

    #[test]
    fn full_tenant_recovers_at_exclusive_deadline() {
        let b = binding();
        let (mut g, mut c) = setup();
        for n in 1..=MAX_TENANT_CONSENTS {
            g.active.push(Slot {
                binding: Binding {
                    guest_id: id(100 + i64::try_from(n).unwrap()),
                    ..b
                },
                expires_at: 5,
            });
        }
        let req = issue(b, READ, READ, 1);
        assert_eq!(check(&mut g, &mut c, live(b), req, 4), Err(Capacity));
        assert_eq!(check(&mut g, &mut c, live(b), req, 5), Ok(6));
        assert_eq!(g.active.len(), 1);
    }
}
