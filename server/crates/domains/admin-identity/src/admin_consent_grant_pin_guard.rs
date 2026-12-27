//! Serialize tenant-wide OAuth consent and revocation through one guard per
//! registered app generation. Use locked server facts and freshly resolved
//! principals. The writer persists restrictions, time and terminal evidence
//! even on denial, and consumes approvals with the exact grant and audit
//! atomically. Never reopen an uncertain grant or a revoked generation.
//! Return a uniform refusal externally. No OAuth credentials are needed here.
#![forbid(unsafe_code)]

pub use crate::admin_role_elevation_quorum_guard::{Hold, MAX_APPROVERS, MAX_USED_PROOFS};
use crate::{just_in_time_approval_guard::Role, roles::ALL_PERMISSIONS};
pub use setjoin_authz::delegated_consent_scope_guard::MAX_TTL_SECS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const SECURITY: &str = "security";
const MANAGE: &str = "security.write";
const APPROVE: &str = "approvals.manage";
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub app_id: i64,
    pub generation: Generation,
}

/// Intersect the registered app scopes with tenant policy upstream.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub allowed_scopes: &'a [&'a str],
    pub max_ttl_secs: i64,
    pub min_approvers: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    Quarantined,
    Disabled,
    Revoked,
}

/// Report confirmed lifecycle evidence even when policy is unavailable.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub hold: Option<Hold>,
    pub compromised: bool,
    pub policy: Option<Policy<'a>>,
}

/// Immutable proposal. Grant exactly these scopes for this interval in
/// Unix seconds, with exclusive expiry. Never restart the TTL at admission.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub request_id: i64,
    pub requester_id: ActorId,
    pub requester_generation: Generation,
    pub scopes: &'a [&'a str],
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Resolve a live affirmative decision independently. Verify its signature
/// over signer identity and generation and the entire approved proposal
/// upstream. Supply the digest of that verified decision, never client data.
#[derive(Clone, Copy)]
pub struct Approval<'a> {
    pub signer: Signer<'a>,
    pub approved: Request<'a>,
    pub proof: &'a CtOutput<Sha256>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidTtl,
    InvalidApproval,
    SelfApproval,
    DuplicateApproval,
    Quorum,
    Replay,
    Capacity,
    Quarantined,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
}

/// Only sealed principals can supply these facts outside this module.
#[derive(Clone, Copy)]
pub struct Signer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Signer<'a> {
    pub fn new(user: &'a UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if !self.direct
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn require_permission(&self, tenant: i64, required: &str) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        // A union can splice a confined permission onto another role's reach.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains(SECURITY))
            || self.permissions.len() > ALL_PERMISSIONS.len()
            || !self.permissions.contains(required)
            || self.permissions.iter().any(|key| {
                key == "users.impersonate" || Role::new(SECURITY, &[key.as_str()]).is_err()
            })
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Role checks exact PERM_CLASSES membership, cardinality and duplicates.
// Catalog positions are local to this process and never go on the wire.
fn scope_mask(scopes: &[&str]) -> Result<u64, Denial> {
    Role::new(SECURITY, scopes).map_err(|_| Denial::InvalidPolicy)?;
    let mut mask = 0;
    for scope in scopes {
        if *scope == "users.impersonate" {
            return Err(Denial::InvalidPolicy);
        }
        let bit = ALL_PERMISSIONS
            .iter()
            .position(|known| known == scope)
            .and_then(|i| u32::try_from(i).ok())
            .and_then(|i| 1u64.checked_shl(i))
            .ok_or(Denial::InvalidPolicy)?;
        mask |= bit;
    }
    Ok(mask)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Floor {
    allowed: u64,
    max_ttl_secs: i64,
    min_approvers: usize,
}

impl Floor {
    fn new(policy: Policy<'_>) -> Result<Self, Denial> {
        if !(1..=MAX_TTL_SECS).contains(&policy.max_ttl_secs)
            || !(1..=MAX_APPROVERS).contains(&policy.min_approvers)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            allowed: scope_mask(policy.allowed_scopes)?,
            max_ttl_secs: policy.max_ttl_secs,
            min_approvers: policy.min_approvers,
        })
    }

    fn tighten(self, policy: Policy<'_>) -> Result<Self, Denial> {
        let live = Self::new(policy)?;
        let allowed = self.allowed & live.allowed;
        if allowed == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            allowed,
            max_ttl_secs: self.max_ttl_secs.min(live.max_ttl_secs),
            min_approvers: self.min_approvers.max(live.min_approvers),
        })
    }
}

impl Request<'_> {
    fn authorize(&self, requester: Signer<'_>) -> Result<u64, Denial> {
        requester.require_permission(self.binding.tenant_id, MANAGE)?;
        if requester.user != (self.requester_id, self.requester_generation) {
            return Err(Denial::Forbidden);
        }
        let mask = scope_mask(self.scopes)?;
        if self.scopes.len() > requester.permissions.len()
            || self
                .scopes
                .iter()
                .any(|&s| !requester.permissions.contains(s))
        {
            return Err(Denial::Forbidden);
        }
        Ok(mask)
    }

    fn validate(&self, floor: Floor, mask: u64, now: i64) -> Result<usize, Denial> {
        if self.request_id <= 0 {
            return Err(Denial::InvalidApproval);
        }
        if self.issued_at < 0
            || self.expires_at > MAX_UNIX_SECONDS
            || !(self.issued_at..self.expires_at).contains(&now)
            || self
                .expires_at
                .checked_sub(self.issued_at)
                .is_none_or(|ttl| ttl > floor.max_ttl_secs)
        {
            return Err(Denial::InvalidTtl);
        }
        if mask & floor.allowed != mask {
            return Err(Denial::Forbidden);
        }
        // Only a directory read alone can qualify for single approval.
        // New security permissions default to dual custody.
        let minimum = if self.scopes == ["users.read"] { 1 } else { 2 };
        Ok(floor.min_approvers.max(minimum))
    }

    fn matches(&self, approved: Request<'_>, mask: u64) -> bool {
        approved.binding == self.binding
            && approved.request_id == self.request_id
            && approved.requester_id == self.requester_id
            && approved.requester_generation == self.requester_generation
            && approved.issued_at == self.issued_at
            && approved.expires_at == self.expires_at
            && scope_mask(approved.scopes) == Ok(mask)
    }
}

struct UsedProof {
    request_id: i64,
    proof: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct AdminConsentGrantPinGuard {
    binding: Binding,
    held_floor: Floor,
    terminal: Option<Denial>,
    last_now: i64,
    used: Vec<UsedProof>,
}

impl AdminConsentGrantPinGuard {
    pub fn new(binding: Binding, policy: Policy<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.app_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            held_floor: Floor::new(policy)?,
            terminal: None,
            last_now: 0,
            used: Vec::new(),
        })
    }

    /// Clockless revocation and protection events can only escalate.
    /// Quarantine is transient and visible only to authorized signers.
    pub fn observe(&mut self, live: &Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (
                matches!(live.hold, Some(Hold::LegalHold)),
                Denial::LegalHold,
            ),
            (
                matches!(live.hold, Some(Hold::Immutable)),
                Denial::Immutable,
            ),
            (matches!(live.hold, Some(Hold::Locked)), Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.state == State::Revoked, Denial::Revoked),
            (live.state == State::Disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Admit a single proposal with trusted Unix time and live votes.
    pub fn admit(
        &mut self,
        requester: Signer<'_>,
        live: &Live<'_>,
        request: Request<'_>,
        approvals: &[Approval<'_>],
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live)?;
        let mask = request.authorize(requester)?;
        if approvals.len() > MAX_APPROVERS {
            return Err(Denial::Capacity);
        }
        for vote in approvals {
            vote.signer
                .require_permission(self.binding.tenant_id, APPROVE)?;
            if vote.signer.user.0 == request.requester_id {
                return Err(Denial::SelfApproval);
            }
        }
        let floor = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        // Commit valid restrictions even on later refusal. Neither a bad
        // intersection nor a bad clock can evict prior replay evidence.
        self.held_floor = floor;
        self.last_now = now;
        self.used.retain(|entry| now < entry.expires_at);
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let quorum = request.validate(floor, mask, now)?;
        if approvals.len() < quorum {
            return Err(Denial::Quorum);
        }
        self.consume(request, mask, approvals)
    }

    fn consume(
        &mut self,
        request: Request<'_>,
        mask: u64,
        approvals: &[Approval<'_>],
    ) -> Result<(), Denial> {
        let mut remaining = approvals;
        while let Some((vote, rest)) = remaining.split_first() {
            if vote.proof == &CtOutput::new([0; 32].into()) || !request.matches(vote.approved, mask)
            {
                return Err(Denial::InvalidApproval);
            }
            if rest
                .iter()
                .any(|other| other.signer.user.0 == vote.signer.user.0 || other.proof == vote.proof)
            {
                return Err(Denial::DuplicateApproval);
            }
            if self
                .used
                .iter()
                .any(|entry| entry.request_id == request.request_id || &entry.proof == vote.proof)
            {
                return Err(Denial::Replay);
            }
            remaining = rest;
        }
        if self
            .used
            .len()
            .checked_add(approvals.len())
            .is_none_or(|n| n > MAX_USED_PROOFS)
        {
            return Err(Denial::Capacity);
        }
        self.used
            .try_reserve(approvals.len())
            .map_err(|_| Denial::Capacity)?;
        for vote in approvals {
            self.used.push(UsedProof {
                request_id: request.request_id,
                proof: vote.proof.clone(),
                expires_at: request.expires_at,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        app_id: 21,
        generation: Generation(4),
    };
    const POLICY: Policy<'static> = Policy {
        allowed_scopes: &["users.read", "identity.write", MANAGE],
        max_ttl_secs: 100,
        min_approvers: 1,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        state: State::Active,
        hold: None,
        compromised: false,
        policy: Some(POLICY),
    };

    fn id(n: i64) -> ActorId {
        ActorId::new(n).unwrap()
    }

    fn request() -> Request<'static> {
        Request {
            binding: BINDING,
            request_id: 42,
            requester_id: id(1),
            requester_generation: Generation(3),
            scopes: &["identity.write", "users.read"],
            issued_at: 0,
            expires_at: 100,
        }
    }

    fn guard() -> AdminConsentGrantPinGuard {
        AdminConsentGrantPinGuard::new(BINDING, POLICY).unwrap()
    }

    fn digest(byte: u8) -> CtOutput<Sha256> {
        CtOutput::new([byte; 32].into())
    }

    fn keys(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|&s| s.to_owned()).collect()
    }

    struct Fixture {
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
        first: CtOutput<Sha256>,
        second: CtOutput<Sha256>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                classes: keys(&[SECURITY]),
                permissions: keys(&[MANAGE, APPROVE, "users.read", "identity.write"]),
                first: digest(1),
                second: digest(2),
            }
        }

        fn signer(&self, n: i64) -> Signer<'_> {
            Signer {
                user: (id(n), Generation(3)),
                admin: (id(n), Generation(3)),
                domain: Some(7),
                direct: true,
                admin_scope: Some(7),
                roles: 1,
                unconfined: true,
                global: false,
                classes: Some(&self.classes),
                permissions: &self.permissions,
            }
        }

        fn votes<'a>(&'a self, approved: Request<'a>) -> [Approval<'a>; 2] {
            [
                Approval {
                    signer: self.signer(2),
                    approved,
                    proof: &self.first,
                },
                Approval {
                    signer: self.signer(3),
                    approved,
                    proof: &self.second,
                },
            ]
        }

        fn check(
            &self,
            g: &mut AdminConsentGrantPinGuard,
            live: Live<'_>,
            r: Request<'_>,
            now: i64,
        ) -> Result<(), Denial> {
            g.admit(self.signer(1), &live, r, &self.votes(r), now)
        }
    }

    #[test]
    fn foreign_bindings_neither_set_nor_reveal_fences() {
        let f = Fixture::new();
        for bad in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                app_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                AdminConsentGrantPinGuard::new(bad, POLICY).err(),
                Some(Denial::Forbidden)
            );
        }
        let revoked = Live {
            state: State::Revoked,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                app_id: 22,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let wrong = Request {
                binding,
                ..request()
            };
            let other = Live {
                binding,
                compromised: true,
                ..LIVE
            };
            let denied = Err(Denial::Forbidden);
            assert_eq!(g.observe(&other), denied);
            assert_eq!(f.check(&mut g, revoked, wrong, 1), denied);
            let quarantined = Live {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(f.check(&mut g, quarantined, wrong, 1), denied);
            assert_eq!(g.observe(&LIVE), Ok(()));
            assert_eq!(g.observe(&revoked), Err(Denial::Revoked));
            assert_eq!(f.check(&mut g, LIVE, wrong, 1), denied);
            assert_eq!(f.check(&mut g, other, request(), 1), denied);
            assert_eq!(g.observe(&LIVE), Err(Denial::Revoked));
        }
    }

    #[test]
    fn terminal_observations_precede_authorization_and_only_escalate() {
        let mut g = guard();
        let f = Fixture::new();
        let mut live = Live {
            policy: None,
            state: State::Disabled,
            ..LIVE
        };
        assert_eq!(
            g.admit(f.signer(2), &live, request(), &[], -1),
            Err(Denial::Disabled)
        );
        live.state = State::Revoked;
        assert_eq!(g.observe(&live), Err(Denial::Revoked));
        live.compromised = true;
        assert_eq!(g.observe(&live), Err(Denial::Compromised));
        assert_eq!(
            f.check(&mut g, LIVE, request(), 1),
            Err(Denial::Compromised)
        );
        for (hold, reason) in [
            (Hold::Locked, Denial::Locked),
            (Hold::Immutable, Denial::Immutable),
            (Hold::LegalHold, Denial::LegalHold),
        ] {
            live.hold = Some(hold);
            assert_eq!(g.observe(&live), Err(reason));
            assert_eq!(g.observe(&LIVE), Err(reason));
        }
    }

    #[test]
    fn only_one_direct_tenant_security_role_can_request_or_approve() {
        let f = Fixture::new();
        let mut g = guard();
        let good = f.signer(1);
        let invalid = Live {
            state: State::Quarantined,
            policy: None,
            ..LIVE
        };
        let [vote, _] = f.votes(request());
        let oversized = [vote; MAX_APPROVERS + 1];
        for bad in [
            Signer {
                direct: false,
                ..good
            },
            Signer {
                domain: None,
                ..good
            },
            Signer {
                domain: Some(8),
                ..good
            },
            Signer {
                admin: (id(2), Generation(3)),
                ..good
            },
            Signer {
                admin: (id(1), Generation(4)),
                ..good
            },
            Signer {
                admin_scope: None,
                ..good
            },
            Signer {
                admin_scope: Some(8),
                ..good
            },
            Signer { roles: 0, ..good },
            Signer { roles: 2, ..good },
            Signer {
                global: true,
                ..good
            },
            Signer {
                unconfined: false,
                ..good
            },
            Signer {
                classes: None,
                ..good
            },
            Signer {
                classes: Some(&keys(&["system"])),
                ..good
            },
            Signer {
                classes: Some(&keys(&[SECURITY, "audit"])),
                ..good
            },
            Signer {
                permissions: &keys(&[APPROVE]),
                ..good
            },
            Signer {
                permissions: &keys(&[MANAGE, "users.read"]),
                ..good
            },
        ] {
            assert_eq!(
                g.admit(bad, &invalid, request(), &oversized, i64::MAX),
                Err(Denial::Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "users.create",
            "audit.read",
            "mail.export",
            "security.write.extra",
        ] {
            let permissions = keys(&[APPROVE, extra]);
            let signer = Signer {
                permissions: &permissions,
                ..vote.signer
            };
            let bad = Approval { signer, ..vote };
            assert_eq!(
                g.admit(good, &invalid, request(), &[bad], -1),
                Err(Denial::Forbidden)
            );
        }
        let zero = (id(1), Generation(0));
        let signer = Signer {
            user: zero,
            admin: zero,
            ..good
        };
        let r = Request {
            requester_generation: Generation(0),
            ..request()
        };
        assert_eq!(g.admit(signer, &LIVE, r, &[], 1), Err(Denial::Forbidden));
        assert_eq!(g.last_now, 0);
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(
            f.check(&mut g, quarantine, request(), 1),
            Err(Denial::Quarantined)
        );
        let equal = Signer {
            permissions: &keys(&[MANAGE]),
            ..good
        };
        let r = Request {
            scopes: &[MANAGE],
            ..request()
        };
        assert_eq!(g.admit(equal, &LIVE, r, &f.votes(r), 2), Ok(()));
    }

    #[test]
    fn authorization_precedes_capacity_quarantine_policy_and_time() {
        let f = Fixture::new();
        let mut g = guard();
        let invalid = Live {
            state: State::Quarantined,
            policy: None,
            ..LIVE
        };
        let r = request();
        let [vote, _] = f.votes(r);
        let oversized = [vote; MAX_APPROVERS + 1];
        let actor = f.signer(1);
        assert_eq!(
            g.admit(f.signer(4), &invalid, r, &oversized, -1),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            g.admit(actor, &invalid, r, &oversized, -1),
            Err(Denial::Capacity)
        );
        for signer in [
            Signer {
                permissions: &keys(&[MANAGE]),
                ..vote.signer
            },
            Signer {
                roles: 2,
                ..vote.signer
            },
            Signer {
                classes: None,
                ..vote.signer
            },
        ] {
            let bad = Approval { signer, ..vote };
            assert_eq!(
                g.admit(actor, &invalid, r, &[bad], -1),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(f.check(&mut g, LIVE, r, 0), Ok(()));
    }

    #[test]
    fn high_risk_needs_two_independent_nonzero_approvals() {
        let mut g = guard();
        let f = Fixture::new();
        let r = request();
        let actor = f.signer(1);
        let [a, b] = f.votes(r);
        assert_eq!(g.admit(actor, &LIVE, r, &[a], 0), Err(Denial::Quorum));
        for (bad, denial) in [
            (Approval { signer: actor, ..b }, Denial::SelfApproval),
            (
                Approval {
                    signer: a.signer,
                    ..b
                },
                Denial::DuplicateApproval,
            ),
            (
                Approval {
                    proof: a.proof,
                    ..b
                },
                Denial::DuplicateApproval,
            ),
            (
                Approval {
                    proof: &digest(0),
                    ..b
                },
                Denial::InvalidApproval,
            ),
        ] {
            assert_eq!(g.admit(actor, &LIVE, r, &[a, bad], 0), Err(denial));
        }
        assert!(g.used.is_empty());
        let read = Request {
            scopes: &["users.read"],
            ..r
        };
        let [one, _] = f.votes(read);
        assert_eq!(g.admit(actor, &LIVE, read, &[], 0), Err(Denial::Quorum));
        assert_eq!(g.admit(actor, &LIVE, read, &[one], 0), Ok(()));
    }

    #[test]
    fn each_vote_covers_the_complete_proposal_as_a_set() {
        let f = Fixture::new();
        let mut g = guard();
        let r = request();
        let [a, b] = f.votes(r);
        for approved in [
            Request {
                binding: Binding {
                    app_id: 99,
                    ..BINDING
                },
                ..r
            },
            Request {
                request_id: 41,
                ..r
            },
            Request {
                requester_id: id(4),
                ..r
            },
            Request {
                requester_generation: Generation(2),
                ..r
            },
            Request { issued_at: 1, ..r },
            Request {
                expires_at: 99,
                ..r
            },
            Request {
                scopes: &["identity.write"],
                ..r
            },
            Request {
                scopes: &["identity.write", "users.read", "users.read"],
                ..r
            },
        ] {
            let bad = Approval { approved, ..b };
            assert_eq!(
                g.admit(f.signer(1), &LIVE, r, &[a, bad], 2),
                Err(Denial::InvalidApproval)
            );
        }
        let ordered = Request {
            scopes: &["users.read", "identity.write"],
            ..r
        };
        assert_eq!(g.admit(f.signer(1), &LIVE, ordered, &[a, b], 2), Ok(()));
    }

    #[test]
    fn stale_policy_cannot_restore_scopes_ttl_or_lower_quorum_after_denial() {
        let f = Fixture::new();
        let mut g = guard();
        let tight = Policy {
            allowed_scopes: &["users.read"],
            max_ttl_secs: 50,
            min_approvers: 3,
        };
        let live = Live {
            policy: Some(tight),
            ..LIVE
        };
        let read = Request {
            scopes: &["users.read"],
            expires_at: 50,
            ..request()
        };
        assert_eq!(f.check(&mut g, live, read, 4), Err(Denial::Quorum));
        let long = Request {
            expires_at: 51,
            ..read
        };
        let wide = Request {
            expires_at: 50,
            ..request()
        };
        assert_eq!(f.check(&mut g, LIVE, long, 5), Err(Denial::InvalidTtl));
        assert_eq!(f.check(&mut g, LIVE, wide, 5), Err(Denial::Forbidden));
        assert_eq!(f.check(&mut g, LIVE, read, 5), Err(Denial::Quorum));
        let [a, b] = f.votes(read);
        let c = Approval {
            signer: f.signer(4),
            proof: &digest(3),
            approved: read,
        };
        assert_eq!(g.admit(f.signer(1), &LIVE, read, &[a, b, c], 6), Ok(()));
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_clocks_leave_all_state_untouched() {
        let f = Fixture::new();
        let mut g = guard();
        let narrow = Policy {
            allowed_scopes: request().scopes,
            ..POLICY
        };
        let live = Live {
            policy: Some(narrow),
            ..LIVE
        };
        assert_eq!(f.check(&mut g, live, request(), 10), Ok(()));
        let before = g.held_floor;
        let disjoint = Policy {
            allowed_scopes: &[MANAGE],
            min_approvers: 3,
            max_ttl_secs: 1,
        };
        assert!(Floor::new(disjoint).is_ok());
        for policy in [
            None,
            Some(disjoint),
            Some(Policy {
                allowed_scopes: &["*"],
                ..POLICY
            }),
            Some(Policy {
                max_ttl_secs: 0,
                ..POLICY
            }),
            Some(Policy {
                max_ttl_secs: MAX_TTL_SECS + 1,
                ..POLICY
            }),
            Some(Policy {
                min_approvers: 0,
                ..POLICY
            }),
            Some(Policy {
                min_approvers: MAX_APPROVERS + 1,
                ..POLICY
            }),
        ] {
            let invalid = Live { policy, ..LIVE };
            assert_eq!(
                f.check(&mut g, invalid, request(), 200),
                Err(Denial::InvalidPolicy)
            );
            assert!(g.held_floor == before);
            assert_eq!((g.last_now, g.used.len()), (10, 2));
        }
        let tight = Policy {
            allowed_scopes: &["users.read"],
            ..disjoint
        };
        let invalid = Live {
            policy: Some(tight),
            ..LIVE
        };
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                f.check(&mut g, invalid, request(), now),
                Err(Denial::InvalidTime)
            );
            assert!(g.held_floor == before);
            assert_eq!((g.last_now, g.used.len()), (10, 2));
        }
        assert_eq!(f.check(&mut g, LIVE, request(), 11), Err(Denial::Replay));
    }

    #[test]
    fn scopes_are_closed_exact_and_bounded() {
        let f = Fixture::new();
        let mut g = guard();
        let check = |scopes: &[&str]| {
            assert_eq!(scope_mask(scopes), Err(Denial::InvalidPolicy));
            let policy = Policy {
                allowed_scopes: scopes,
                ..POLICY
            };
            assert_eq!(Floor::new(policy).err(), Some(Denial::InvalidPolicy));
        };
        check(&[]);
        check(&["users.read"; 65]);
        check(&["users.read", "users.read"]);
        for name in [
            "",
            "*",
            "users.*",
            "users.impersonate",
            "audit.read",
            "Users.read",
            "users.read ",
            "unknown",
            "-0.0",
        ] {
            check(&[name]);
            let r = Request {
                scopes: &[name],
                ..request()
            };
            assert_eq!(f.check(&mut g, LIVE, r, 0), Err(Denial::InvalidPolicy));
        }
        for suffix in [
            '\u{c}',
            '\u{a0}',
            '\u{2003}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            check(&[&format!("users.read{suffix}")]);
        }
    }

    #[test]
    fn ttl_uses_original_issue_and_exclusive_expiry() {
        let f = Fixture::new();
        let mut g = guard();
        for r in [
            Request {
                issued_at: -1,
                ..request()
            },
            Request {
                issued_at: 11,
                ..request()
            },
            Request {
                expires_at: 10,
                ..request()
            },
            Request {
                expires_at: 101,
                ..request()
            },
            Request {
                issued_at: i64::MIN,
                expires_at: i64::MAX,
                ..request()
            },
        ] {
            assert_eq!(f.check(&mut g, LIVE, r, 10), Err(Denial::InvalidTtl));
        }
        assert_eq!(f.check(&mut g, LIVE, request(), 99), Ok(()));
        assert_eq!(
            f.check(&mut g, LIVE, request(), 100),
            Err(Denial::InvalidTtl)
        );
        assert!(g.used.is_empty());
        assert_eq!(
            f.check(&mut g, LIVE, request(), 99),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn replay_is_local_and_a_rejected_batch_consumes_no_fresh_vote() {
        let f = Fixture::new();
        let mut g = guard();
        assert_eq!(f.check(&mut g, LIVE, request(), 0), Ok(()));
        let fresh = Fixture {
            first: digest(3),
            second: digest(4),
            ..Fixture::new()
        };
        assert_eq!(fresh.check(&mut g, LIVE, request(), 1), Err(Denial::Replay));
        let next = Request {
            request_id: 43,
            ..request()
        };
        let [a, b] = fresh.votes(next);
        let replay = Approval {
            proof: &f.second,
            ..b
        };
        assert_eq!(
            g.admit(f.signer(1), &LIVE, next, &[a, replay], 2),
            Err(Denial::Replay)
        );
        assert_eq!(fresh.check(&mut g, LIVE, next, 3), Ok(()));
        let binding = Binding {
            app_id: 22,
            ..BINDING
        };
        let mut other = AdminConsentGrantPinGuard::new(binding, POLICY).unwrap();
        let live = Live { binding, ..LIVE };
        let r = Request {
            binding,
            ..request()
        };
        assert_eq!(f.check(&mut other, live, r, 0), Ok(()));
    }

    #[test]
    fn capacity_is_atomic_and_expired_proofs_are_reclaimed() {
        let f = Fixture::new();
        let mut g = guard();
        g.used.resize_with(MAX_USED_PROOFS - 1, || UsedProof {
            request_id: 1,
            proof: digest(5),
            expires_at: 10,
        });
        assert_eq!(f.check(&mut g, LIVE, request(), 9), Err(Denial::Capacity));
        assert_eq!(g.used.len(), MAX_USED_PROOFS - 1);
        assert_eq!(f.check(&mut g, LIVE, request(), 10), Ok(()));
        assert_eq!(g.used.len(), 2);
    }
}
