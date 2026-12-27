//! Administrative preflight for one guest generation. Serialize checks and
//! lifecycle events with the guest writer. The host verifies each ceremony,
//! binding its digest to the guest, assigned sponsor, tier, MFA and immutable
//! Unix timestamps. Only committed sign-offs count towards continued access.
//! The writer owns durable suspension, renewal and audit. Sponsor changes,
//! recovery from suspension and loss of these fences require a new generation.
#![forbid(unsafe_code)]

pub use super::guest_directory_enum_ban_guard::{Binding, State};
use super::guest_reverify_cadence_guard::MAX_REVIEW_INTERVAL_SECS;
pub use super::guest_sponsor_transfer_guard::{Account, AccountKind};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_UTC_SECS: i64 = 253_402_300_799;
pub const MAX_RENEWALS: usize = 64;

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum Tier {
    Standard = 1,
    Elevated = 2,
    Restricted = 4,
}

const ALL_TIERS: u8 = Tier::Standard as u8 | Tier::Elevated as u8 | Tier::Restricted as u8;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    /// Nonempty mask of Tier values.
    pub allowed_tiers: u8,
    pub max_attest_ttl_secs: i64,
    pub require_mfa: bool,
}

#[derive(Clone, Copy)]
pub struct Attestation {
    pub binding: Binding,
    pub sponsor_id: ActorId,
    pub tier: Tier,
    pub signed_at: i64,
    pub expires_at: i64,
    pub digest: [u8; 32],
    pub mfa_verified: bool,
}

/// Independent, committed directory evidence. Send lifecycle events even
/// during read failures. For a check, None means confirmed absence of the
/// sponsor or renewal. Never turn a failed read into a confirmed absence.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub compromised: bool,
    pub revoked: bool,
    pub policy: Option<Policy>,
    pub sponsor: Option<Account>,
    pub tier: Tier,
    pub renewal: Option<Attestation>,
}

#[derive(Clone, Copy)]
pub enum Operation {
    /// Check the current review as a tenant security policy administrator.
    Review,
    /// Submit a new approval as the assigned sponsor.
    Renew(Attestation),
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub operation: Operation,
}

/// Internal results only. Give clients a uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    Suspended,
    InvalidPolicy,
    InvalidTime,
    InvalidAttestation,
    Replay,
    Capacity,
}

use Denial::{Forbidden, InvalidAttestation, InvalidPolicy, InvalidTime, Suspended};

impl Policy {
    fn validate(self, binding: Binding) -> Result<(), Denial> {
        if self.binding != binding
            || self.allowed_tiers == 0
            || self.allowed_tiers & !ALL_TIERS != 0
            || !(1..=MAX_REVIEW_INTERVAL_SECS).contains(&self.max_attest_ttl_secs)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self, approved: Self) -> Result<Self, Denial> {
        live.validate(self.binding)?;
        let allowed_tiers = self.allowed_tiers & live.allowed_tiers;
        if allowed_tiers == 0
            || live.allowed_tiers & !approved.allowed_tiers != 0
            || live.max_attest_ttl_secs > approved.max_attest_ttl_secs
            || (approved.require_mfa && !live.require_mfa)
        {
            return Err(InvalidPolicy);
        }
        Ok(Self {
            binding: self.binding,
            allowed_tiers,
            max_attest_ttl_secs: self.max_attest_ttl_secs.min(live.max_attest_ttl_secs),
            require_mfa: self.require_mfa || live.require_mfa,
        })
    }
}

fn valid_generation(generation: Generation) -> bool {
    generation != Generation(0) && i64::try_from(generation.0).is_ok()
}

// Exact security column of admin-identity's private PERM_CLASSES, including
// shared reads. A catalog parity test guards this cross-domain boundary.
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

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    delegated: bool,
    admin_scope: Option<i64>,
    roles: usize,
    global: bool,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Access<'a> {
    fn sealed(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            guest: user.is_guest(),
            delegated: user.impersonator().is_some() || user.agent_grant_id().is_some(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            global: !admin.global_permissions().is_empty(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if self.domain != Some(binding.tenant_id)
            || self.guest
            || self.delegated
            || self.user.0 == binding.guest_id
            || !valid_generation(self.user.1)
            || self.user != self.admin
        {
            return Err(Forbidden);
        }
        Ok(())
    }

    fn authorize(self, binding: Binding, sponsor: ActorId, op: Operation) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        let permission = match op {
            Operation::Review => "security.write",
            Operation::Renew(_) if self.user.0 == sponsor => "approvals.manage",
            Operation::Renew(_) => return Err(Forbidden),
        };
        // An OU grant cannot borrow unconfined reach from another role.
        if self.admin_scope != Some(binding.tenant_id)
            || self.roles != 1
            || self.global
            || !self.unconfined
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        Ok(())
    }
}

type Digest = CtOutput<Sha256>;

impl Attestation {
    fn validate(
        self,
        sponsor: ActorId,
        tier: Tier,
        floor: Policy,
        now: i64,
    ) -> Result<Digest, Denial> {
        let digest = Digest::new(self.digest.into());
        if self.binding != floor.binding
            || self.sponsor_id != sponsor
            || self.tier != tier
            || floor.allowed_tiers & tier as u8 == 0
            || (floor.require_mfa && !self.mfa_verified)
            || digest == Digest::new(Default::default())
            || !(0..=now).contains(&self.signed_at)
            || self.expires_at <= now
            || self.expires_at > MAX_UTC_SECS
        {
            return Err(InvalidAttestation);
        }
        Ok(digest)
    }
}

struct Burn {
    digest: Digest,
    expires_at: i64,
}

struct Review {
    digest: Digest,
    signed_at: i64,
    deadline: i64,
}

pub struct GuestSponsorAttestTtlGuard {
    binding: Binding,
    sponsor_id: ActorId,
    approved: Policy,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    suspended: bool,
    review: Option<Review>,
    burns: Vec<Burn>,
}

impl GuestSponsorAttestTtlGuard {
    /// Initialize from the approved policy and committed sponsor assignment.
    pub fn new(binding: Binding, sponsor_id: ActorId, approved: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || !valid_generation(binding.generation)
            || sponsor_id == binding.guest_id
        {
            return Err(Forbidden);
        }
        approved.validate(binding)?;
        Ok(Self {
            binding,
            sponsor_id,
            approved,
            held_floor: approved,
            last_now: 0,
            terminal: None,
            suspended: false,
            review: None,
            burns: Vec::new(),
        })
    }

    /// Clockless terminal observation. A successful observation grants no access.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Forbidden);
        }
        for (present, reason) in [
            (live.state == State::LegalHold, Denial::LegalHold),
            (live.state == State::Immutable, Denial::Immutable),
            (live.state == State::Locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.revoked, Denial::Revoked),
            (live.state == State::Disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Review returns the current exclusive deadline. Renewal consumes a
    /// fresh sign-off and returns its proposed deadline for the writer.
    /// Recheck the committed review under the lifecycle lock before writing.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request,
        now: i64,
    ) -> Result<i64, Denial> {
        self.evaluate(live, request, now, || Access::sealed(user, admin))
    }

    fn evaluate<'a>(
        &mut self,
        live: Live,
        request: Request,
        now: i64,
        access: impl FnOnce() -> Access<'a>,
    ) -> Result<i64, Denial> {
        if request.binding != self.binding
            || matches!(request.operation, Operation::Renew(proof) if proof.binding != self.binding)
        {
            return Err(Forbidden);
        }
        self.observe(live)?;
        access().authorize(self.binding, self.sponsor_id, request.operation)?;
        if self.suspended {
            return Err(Suspended);
        }
        let floor = self
            .held_floor
            .tighten(live.policy.ok_or(InvalidPolicy)?, self.approved)?;
        if !(self.last_now..=MAX_UTC_SECS).contains(&now) {
            return Err(InvalidTime);
        }

        // A verified tightening survives quarantine and denied renewals.
        self.held_floor = floor;
        self.last_now = now;
        self.burns.retain(|burn| now < burn.expires_at);
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let Some(review) = self.current(live, now) else {
            self.suspended = true;
            return Err(Suspended);
        };
        let current = self.review.insert(review);
        let Operation::Renew(next) = request.operation else {
            return Ok(current.deadline);
        };
        let digest = next.validate(self.sponsor_id, live.tier, floor, now)?;
        if digest == current.digest || self.burns.iter().any(|burn| burn.digest == digest) {
            return Err(Denial::Replay);
        }
        if next.signed_at != now
            || next.signed_at <= current.signed_at
            || next.expires_at
                > now
                    .checked_add(floor.max_attest_ttl_secs)
                    .ok_or(InvalidTime)?
        {
            return Err(InvalidAttestation);
        }
        if self.burns.len() >= MAX_RENEWALS {
            return Err(Denial::Capacity);
        }
        self.burns.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.burns.push(Burn {
            digest,
            expires_at: next.expires_at,
        });
        Ok(next.expires_at)
    }

    fn current(&self, live: Live, now: i64) -> Option<Review> {
        let sponsor = live.sponsor?;
        if sponsor.user_id != self.sponsor_id
            || sponsor.tenant_id != self.binding.tenant_id
            || !sponsor.active
            || sponsor.kind != AccountKind::Member
        {
            return None;
        }
        let review = live.renewal?;
        let digest = review
            .validate(self.sponsor_id, live.tier, self.held_floor, now)
            .ok()?;
        if review.expires_at
            > review
                .signed_at
                .checked_add(self.approved.max_attest_ttl_secs)?
        {
            return None;
        }
        // Tightening shortens an existing review from its original signature.
        let cap = review
            .signed_at
            .checked_add(self.held_floor.max_attest_ttl_secs)?;
        let deadline = review.expires_at.min(cap);
        if let Some(previous) = &self.review {
            // A repeat can only shorten the window. A replacement must
            // establish continuity before the previous exclusive deadline.
            if digest == previous.digest {
                if review.signed_at != previous.signed_at || deadline > previous.deadline {
                    return None;
                }
            } else if review.signed_at <= previous.signed_at
                || review.signed_at >= previous.deadline
            {
                return None;
            }
        }
        (now < deadline).then_some(Review {
            digest,
            signed_at: review.signed_at,
            deadline,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    type Guard = GuestSponsorAttestTtlGuard;

    fn id(n: i64) -> ActorId {
        ActorId::new(n).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            guest_id: id(11),
            generation: Generation(3),
        }
    }

    fn policy() -> Policy {
        Policy {
            binding: binding(),
            allowed_tiers: ALL_TIERS,
            max_attest_ttl_secs: 60,
            require_mfa: false,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), id(19), policy()).unwrap()
    }

    fn sign(key: u8, signed_at: i64, expires_at: i64) -> Attestation {
        Attestation {
            binding: binding(),
            sponsor_id: id(19),
            tier: Tier::Standard,
            signed_at,
            expires_at,
            digest: [key; 32],
            mfa_verified: true,
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            state: State::Active,
            compromised: false,
            revoked: false,
            policy: Some(policy()),
            sponsor: Some(Account {
                tenant_id: 7,
                user_id: id(19),
                kind: AccountKind::Member,
                active: true,
            }),
            tier: Tier::Standard,
            renewal: Some(sign(1, 0, 60)),
        }
    }

    fn request(operation: Operation) -> Request {
        Request {
            binding: binding(),
            operation,
        }
    }

    fn strings(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    fn access<'a>(classes: &'a BTreeSet<String>, permissions: &'a BTreeSet<String>) -> Access<'a> {
        let session = (id(19), Generation(8));
        Access {
            user: session,
            admin: session,
            domain: Some(7),
            guest: false,
            delegated: false,
            admin_scope: Some(7),
            roles: 1,
            global: false,
            unconfined: true,
            classes: Some(classes),
            permissions,
        }
    }

    fn check(g: &mut Guard, live: Live, op: Operation, now: i64) -> Result<i64, Denial> {
        let classes = strings(&["security"]);
        let permissions = strings(&["security.write", "approvals.manage"]);
        g.evaluate(live, request(op), now, || access(&classes, &permissions))
    }

    #[test]
    fn catalog_matches_security_column() {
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
    fn only_a_direct_local_single_role_session_can_approve() {
        let classes = strings(&["security"]);
        let all = strings(SECURITY_PERMISSIONS);
        let a = access(&classes, &all);
        let approve =
            |actor: Access<'_>| actor.authorize(binding(), id(19), Operation::Renew(sign(2, 1, 4)));
        // The guest generation is independent. The exact full catalog is a valid subset.
        assert_ne!(a.user.1, binding().generation);
        assert_eq!(approve(a), Ok(()));
        let zero = (id(19), Generation(0));
        let other = (id(21), Generation(8));
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..a
            },
            Access {
                admin: (id(19), Generation(9)),
                ..a
            },
            Access { admin: other, ..a },
            Access {
                user: other,
                admin: other,
                ..a
            },
            Access { guest: true, ..a },
            Access {
                delegated: true,
                ..a
            },
            Access { domain: None, ..a },
            Access {
                domain: Some(8),
                ..a
            },
            Access {
                admin_scope: None,
                ..a
            },
            Access {
                admin_scope: Some(8),
                ..a
            },
            Access { roles: 0, ..a },
            Access { roles: 2, ..a },
            Access { global: true, ..a },
            Access {
                unconfined: false,
                ..a
            },
            Access { classes: None, ..a },
            Access {
                classes: Some(&strings(&["security", "audit"])),
                ..a
            },
            Access {
                classes: Some(&strings(&["system"])),
                ..a
            },
        ] {
            assert_eq!(approve(bad), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "users.delete",
            "guests.manage",
            "approvals.*",
        ] {
            assert_eq!(
                approve(access(&classes, &strings(&["approvals.manage", extra]))),
                Err(Forbidden)
            );
        }
        assert_eq!(
            approve(access(&classes, &strings(&["security.write"]))),
            Err(Forbidden)
        );
        assert_eq!(
            access(&classes, &strings(&["approvals.manage"])).authorize(
                binding(),
                id(19),
                Operation::Review
            ),
            Err(Forbidden)
        );
    }

    #[test]
    fn binding_precedes_terminal_latches_and_terminal_evidence_precedes_rbac() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(u64::MAX),
                ..b
            },
        ] {
            assert!(matches!(
                Guard::new(
                    bad,
                    id(19),
                    Policy {
                        binding: bad,
                        ..policy()
                    }
                ),
                Err(Forbidden)
            ));
        }
        let mut g = guard();
        let no_auth = || -> Access<'static> { panic!("unexpected authority lookup") };
        let event = Live {
            compromised: true,
            revoked: true,
            policy: None,
            ..live()
        };
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                guest_id: id(12),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let req = Request {
                binding: foreign,
                operation: Operation::Review,
            };
            assert_eq!(g.evaluate(event, req, -1, no_auth), Err(Forbidden));
            assert_eq!(
                g.observe(Live {
                    binding: foreign,
                    ..event
                }),
                Err(Forbidden)
            );
            assert!(g.terminal.is_none());
        }
        assert_eq!(
            g.observe(Live {
                state: State::Disabled,
                ..live()
            }),
            Err(Disabled)
        );
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..live()
            }),
            Err(Revoked)
        );
        assert_eq!(
            g.evaluate(event, request(Operation::Review), i64::MAX, no_auth),
            Err(Compromised)
        );
        assert_eq!(
            g.observe(Live {
                binding: Binding { tenant_id: 8, ..b },
                ..event
            }),
            Err(Forbidden)
        );
        for (state, denial) in [
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            assert_eq!(g.observe(Live { state, ..event }), Err(denial));
            assert_eq!(g.observe(live()), Err(denial));
            let foreign = Request {
                binding: Binding {
                    guest_id: id(21),
                    ..b
                },
                operation: Operation::Review,
            };
            assert_eq!(g.evaluate(live(), foreign, 0, no_auth), Err(Forbidden));
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_inventory_and_suspension() {
        let mut g = guard();
        let classes = strings(&["security"]);
        let missing = BTreeSet::new();
        let deny = || access(&classes, &missing);
        let quarantine = Live {
            state: State::Quarantined,
            policy: Some(Policy {
                max_attest_ttl_secs: 30,
                ..policy()
            }),
            renewal: None,
            ..live()
        };
        let req = request(Operation::Review);
        for input in [
            quarantine,
            Live {
                policy: None,
                ..live()
            },
            Live {
                renewal: None,
                ..live()
            },
            live(),
        ] {
            for now in [i64::MAX, 33] {
                assert_eq!(g.evaluate(input, req, now, deny), Err(Forbidden));
            }
        }
        assert_eq!(
            check(&mut g, quarantine, Operation::Review, 0),
            Err(Quarantined)
        );
        assert_eq!(check(&mut g, live(), Operation::Review, 0), Ok(30));
        assert_eq!(check(&mut g, live(), Operation::Review, 30), Err(Suspended));
        assert_eq!(g.evaluate(live(), req, 60, deny), Err(Forbidden));
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..live()
            }),
            Err(Revoked)
        );
    }

    #[test]
    fn invalid_sponsors_and_missing_or_overdue_reviews_suspend_until_generation_change() {
        let l = live();
        let sponsor = l.sponsor.unwrap();
        assert!(matches!(
            Guard::new(binding(), binding().guest_id, policy()),
            Err(Forbidden)
        ));
        for bad in [
            None,
            Some(Account {
                kind: AccountKind::Guest,
                ..sponsor
            }),
            Some(Account {
                kind: AccountKind::Agent,
                ..sponsor
            }),
            Some(Account {
                active: false,
                ..sponsor
            }),
            Some(Account {
                tenant_id: 8,
                ..sponsor
            }),
            Some(Account {
                user_id: binding().guest_id,
                ..sponsor
            }),
            Some(Account {
                user_id: id(20),
                ..sponsor
            }),
        ] {
            assert_eq!(
                check(
                    &mut guard(),
                    Live { sponsor: bad, ..l },
                    Operation::Review,
                    1
                ),
                Err(Suspended)
            );
        }
        let proof = l.renewal.unwrap();
        for bad in [
            None,
            Some(sign(0, 0, 60)),
            Some(sign(1, -1, 60)),
            Some(sign(1, 11, 60)),
            Some(sign(1, 0, 10)),
            Some(sign(1, 0, 61)),
            Some(sign(1, 0, i64::MAX)),
            Some(Attestation {
                sponsor_id: id(20),
                ..proof
            }),
            Some(Attestation {
                tier: Tier::Restricted,
                ..proof
            }),
        ] {
            let mut g = guard();
            assert_eq!(
                check(
                    &mut g,
                    Live { renewal: bad, ..l },
                    Operation::Renew(sign(2, 10, 70)),
                    10
                ),
                Err(Suspended)
            );
            assert_eq!(check(&mut g, l, Operation::Review, 10), Err(Suspended));
        }
    }

    #[test]
    fn proof_must_match_guest_and_cannot_bridge_a_gap_or_redate_a_review() {
        let foreign = Attestation {
            binding: Binding {
                guest_id: id(12),
                ..binding()
            },
            ..sign(2, 5, 65)
        };
        let mut g = guard();
        let revoked = Live {
            revoked: true,
            ..live()
        };
        assert_eq!(
            check(&mut g, revoked, Operation::Renew(foreign), 5),
            Err(Forbidden)
        );
        assert_eq!(check(&mut g, live(), Operation::Review, 5), Ok(60));
        for invalid in [foreign, sign(1, 6, 66), sign(2, 60, 120)] {
            let mut g = guard();
            assert_eq!(check(&mut g, live(), Operation::Review, 5), Ok(60));
            let changed = Live {
                renewal: Some(invalid),
                ..live()
            };
            assert_eq!(
                check(&mut g, changed, Operation::Review, 61),
                Err(Suspended)
            );
        }
        let renewed = Live {
            renewal: Some(sign(2, 5, 65)),
            ..live()
        };
        assert_eq!(check(&mut g, renewed, Operation::Review, 5), Ok(65));
        assert_eq!(check(&mut g, live(), Operation::Review, 6), Err(Suspended));
    }

    #[test]
    fn only_committed_signoffs_extend_access_and_deadlines_are_exclusive() {
        let mut g = guard();
        let next = sign(2, 59, 119);
        assert_eq!(check(&mut g, live(), Operation::Renew(next), 59), Ok(119));
        assert_eq!(check(&mut g, live(), Operation::Review, 59), Ok(60));
        let updated = Live {
            renewal: Some(next),
            ..live()
        };
        assert_eq!(check(&mut g, updated, Operation::Review, 118), Ok(119));
        assert_eq!(
            check(&mut g, updated, Operation::Renew(sign(3, 119, 179)), 119),
            Err(Suspended)
        );
        assert_eq!(
            check(&mut g, updated, Operation::Review, 118),
            Err(Suspended)
        );
    }

    #[test]
    fn stale_policy_cannot_restore_tier_ttl_or_mfa_after_denied_renewal() {
        let tight = Policy {
            max_attest_ttl_secs: 10,
            require_mfa: true,
            allowed_tiers: Tier::Standard as u8,
            ..policy()
        };
        let input = Live {
            policy: Some(tight),
            ..live()
        };
        let mut g = guard();
        let too_long = Operation::Renew(sign(2, 2, 13));
        assert_eq!(check(&mut g, input, too_long, 2), Err(InvalidAttestation));
        assert_eq!(check(&mut g, live(), too_long, 2), Err(InvalidAttestation));
        let weak = Attestation {
            mfa_verified: false,
            ..sign(2, 2, 12)
        };
        assert_eq!(
            check(&mut g, live(), Operation::Renew(weak), 2),
            Err(InvalidAttestation)
        );
        assert_eq!(
            check(&mut g, live(), Operation::Renew(sign(2, 2, 12)), 2),
            Ok(12)
        );
        assert_eq!(check(&mut g, live(), Operation::Review, 9), Ok(10));
        assert!(g.held_floor == tight);
        assert_eq!(check(&mut g, live(), Operation::Review, 10), Err(Suspended));

        let mut g = guard();
        assert_eq!(check(&mut g, input, Operation::Review, 2), Ok(10));
        let tier = Tier::Elevated;
        let changed = Live {
            tier,
            renewal: Some(Attestation {
                tier,
                ..sign(3, 2, 9)
            }),
            ..live()
        };
        assert_eq!(check(&mut g, changed, Operation::Review, 3), Err(Suspended));
    }

    #[test]
    fn disjoint_intersection_invalid_policy_and_clock_cannot_mutate_fences() {
        let mut g = guard();
        let held = Policy {
            allowed_tiers: Tier::Standard as u8,
            ..policy()
        };
        let input = Live {
            policy: Some(held),
            ..live()
        };
        let renew = Operation::Renew(sign(2, 5, 20));
        assert_eq!(check(&mut g, input, renew, 5), Ok(20));
        let tight = Policy {
            max_attest_ttl_secs: 1,
            require_mfa: true,
            ..policy()
        };
        let disjoint = Policy {
            allowed_tiers: Tier::Elevated as u8,
            ..tight
        };
        assert_eq!(disjoint.validate(binding()), Ok(()));
        for bad in [
            None,
            Some(disjoint),
            Some(Policy {
                allowed_tiers: 0,
                ..tight
            }),
            Some(Policy {
                allowed_tiers: 128,
                ..tight
            }),
            Some(Policy {
                max_attest_ttl_secs: 0,
                ..tight
            }),
            Some(Policy {
                max_attest_ttl_secs: 61,
                ..tight
            }),
            Some(Policy {
                max_attest_ttl_secs: i64::MAX,
                ..tight
            }),
            Some(Policy {
                binding: Binding {
                    tenant_id: 8,
                    ..binding()
                },
                ..tight
            }),
        ] {
            assert_eq!(
                check(
                    &mut g,
                    Live {
                        policy: bad,
                        ..live()
                    },
                    Operation::Review,
                    50
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, 4, MAX_UTC_SECS + 1, i64::MAX] {
            assert_eq!(
                check(
                    &mut g,
                    Live {
                        policy: Some(tight),
                        ..live()
                    },
                    Operation::Review,
                    now
                ),
                Err(InvalidTime)
            );
        }
        assert!(g.held_floor == held);
        assert_eq!(g.last_now, 5);
        assert_eq!(check(&mut g, input, renew, 5), Err(Replay));
        assert_eq!(check(&mut g, live(), Operation::Review, 6), Ok(60));
    }

    #[test]
    fn renewal_requires_current_nonzero_fresh_evidence_and_isolated_replay_keys() {
        let mut g = guard();
        let next = sign(2, 10, 70);
        for bad in [
            sign(0, 10, 70),
            sign(2, 9, 69),
            sign(2, 11, 70),
            sign(2, 10, 10),
            sign(2, 10, 71),
            sign(2, 10, i64::MAX),
            Attestation {
                sponsor_id: binding().guest_id,
                ..next
            },
            Attestation {
                tier: Tier::Elevated,
                ..next
            },
        ] {
            assert_eq!(
                check(&mut g, live(), Operation::Renew(bad), 10),
                Err(InvalidAttestation)
            );
        }
        assert!(g.burns.is_empty());
        assert_eq!(
            check(&mut g, live(), Operation::Renew(sign(1, 10, 70)), 10),
            Err(Replay)
        );
        for key in [2, 3] {
            let renew = Operation::Renew(sign(key, 10, 70));
            assert_eq!(check(&mut g, live(), renew, 10), Ok(70));
            assert_eq!(check(&mut g, live(), renew, 10), Err(Replay));
        }
        assert_eq!(
            check(&mut g, live(), Operation::Renew(next), 11),
            Err(Replay)
        );
    }

    #[test]
    fn capacity_never_evicts_live_keys_and_expiry_reclaims_space() {
        let mut g = guard();
        for index in 0..MAX_RENEWALS {
            let key = u8::try_from(index + 2).unwrap();
            assert_eq!(
                check(&mut g, live(), Operation::Renew(sign(key, 2, 4)), 2),
                Ok(4)
            );
        }
        assert_eq!(
            check(&mut g, live(), Operation::Renew(sign(100, 2, 5)), 2),
            Err(Capacity)
        );
        assert_eq!(
            check(&mut g, live(), Operation::Renew(sign(2, 2, 4)), 2),
            Err(Replay)
        );
        assert_eq!(
            check(&mut g, live(), Operation::Renew(sign(100, 4, 7)), 4),
            Ok(7)
        );
        assert_eq!(g.burns.len(), 1);
    }
}
