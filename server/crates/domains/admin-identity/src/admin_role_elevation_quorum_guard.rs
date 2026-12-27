//! Serialize admissions through one guard per target generation. Supply fresh
//! sealed principals, locked role and target facts, and server-verified votes.
//! Persist fences, policy, clock and consumption across retries, even on denial
//! or an uncertain commit. The writer rechecks protection and reach and consumes
//! the decisions, grants the role and audits atomically. Never rebuild from a
//! request. Return one uniform refusal outside the domain.
#![forbid(unsafe_code)]

pub use crate::admin_role_assign_cap_guard::{Hold, Role};
use crate::admin_role_expiry_guard::MAX_TTL_SECS;
use crate::just_in_time_approval_guard::Role as ClassifiedRole;
use crate::roles::{ALL_PERMISSIONS, ROLES_MANAGE};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub const MAX_APPROVERS: usize = 16;
pub const MAX_USED_PROOFS: usize = 1024;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const SECURITY: &str = "security";
const APPROVE: &str = "approvals.manage";

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub target_user_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub min_approvers: usize,
    pub allowed_permissions: &'a [&'a str],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    Quarantined,
    Disabled,
    Revoked,
}

/// Report terminal facts even on a partial read. None indicates an unavailable
/// inventory. Include distinct classes of all assignments, even dormant ones.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub hold: Option<Hold>,
    pub compromised: bool,
    pub state: State,
    pub policy: Option<Policy<'a>>,
    pub target_domain_id: Option<i64>,
    pub target_classes: Option<&'a [&'a str]>,
    pub proposed: Option<Role<'a>>,
}

/// Server-issued, immutable proposal. Times are Unix seconds with exclusive
/// expiry. The requester generation is independent of the target generation.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub request_id: i64,
    pub requester_id: ActorId,
    pub requester_generation: Generation,
    pub role: Role<'a>,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Resolve the original affirmative decision and its unique proof digest
/// together. Verify the signature, signer identity and generation, full
/// proposal and validity window upstream. Never accept a client digest.
pub struct Approval<'a> {
    pub signer: Signer<'a>,
    pub approved: Request<'a>,
    pub proof: &'a CtOutput<Sha256>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    SelfAssignment,
    SelfApproval,
    InvalidPolicy,
    InvalidTime,
    InvalidRole,
    ClassConflict,
    Unavailable,
    InvalidApproval,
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

/// Only sealed principals can construct this projection outside the module.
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

    fn authorize(&self, tenant: i64, required: &str, delegate: &[&str]) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        // The permission union cannot prove which role supplies OU reach.
        // Only one object-unrestricted, tenant-local assignment is admissible.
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
                key == "users.impersonate"
                    || ClassifiedRole::new(SECURITY, &[key.as_str()]).is_err()
            })
            || delegate.len() > self.permissions.len()
            || delegate.iter().any(|&key| !self.permissions.contains(key))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// ClassifiedRole validates exact PERM_CLASSES membership and uniqueness.
// These bit positions are process-local and must never cross a wire boundary.
fn permission_mask(keys: &[&str]) -> Option<u64> {
    ClassifiedRole::new(SECURITY, keys).ok()?;
    if keys.contains(&"users.impersonate") {
        return None;
    }
    let mut mask = 0;
    for key in keys {
        let index = ALL_PERMISSIONS.iter().position(|known| known == key)?;
        mask |= 1u64.checked_shl(u32::try_from(index).ok()?)?;
    }
    Some(mask)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Floor {
    min_approvers: usize,
    allowed: u64,
}

impl Floor {
    fn new(policy: Policy<'_>) -> Result<Self, Denial> {
        if !(2..=MAX_APPROVERS).contains(&policy.min_approvers) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            min_approvers: policy.min_approvers,
            allowed: permission_mask(policy.allowed_permissions).ok_or(Denial::InvalidPolicy)?,
        })
    }

    fn tighten(self, policy: Policy<'_>) -> Result<Self, Denial> {
        let live = Self::new(policy)?;
        let allowed = self.allowed & live.allowed;
        if allowed == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            min_approvers: self.min_approvers.max(live.min_approvers),
            allowed,
        })
    }
}

impl Request<'_> {
    fn matches_role(&self, other: Role<'_>, mask: u64) -> bool {
        other.role_id == self.role.role_id
            && other.domain_scope == self.role.domain_scope
            && other.sod_class == SECURITY
            && permission_mask(other.permissions) == Some(mask)
    }

    fn validate(&self, live: &Live<'_>, floor: Floor, now: i64) -> Result<u64, Denial> {
        let tenant = Some(self.binding.tenant_id);
        if live.target_domain_id != tenant {
            return Err(Denial::Forbidden);
        }
        if self.request_id <= 0
            || self.issued_at < 0
            || self.expires_at > MAX_UNIX_SECONDS
            || !(self.issued_at..self.expires_at).contains(&now)
            || self
                .expires_at
                .checked_sub(self.issued_at)
                .is_none_or(|ttl| ttl > MAX_TTL_SECS)
        {
            return Err(Denial::InvalidApproval);
        }
        let mask = permission_mask(self.role.permissions).ok_or(Denial::InvalidRole)?;
        if self.role.role_id <= 0
            || self.role.domain_scope != tenant
            || self.role.sod_class != SECURITY
            || mask & floor.allowed != mask
            || !self.matches_role(live.proposed.ok_or(Denial::Unavailable)?, mask)
        {
            return Err(Denial::InvalidRole);
        }
        let classes = live.target_classes.ok_or(Denial::Unavailable)?;
        if classes.len() > 1 || classes.first().is_some_and(|&class| class != SECURITY) {
            return Err(Denial::ClassConflict);
        }
        Ok(mask)
    }

    fn matches_vote(&self, approved: Request<'_>, mask: u64) -> bool {
        approved.binding == self.binding
            && approved.request_id == self.request_id
            && approved.requester_id == self.requester_id
            && approved.requester_generation == self.requester_generation
            && approved.issued_at == self.issued_at
            && approved.expires_at == self.expires_at
            && self.matches_role(approved.role, mask)
    }
}

struct UsedProof {
    request_id: i64,
    proof: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct AdminRoleElevationQuorumGuard {
    binding: Binding,
    held_floor: Floor,
    last_now: i64,
    terminal: Option<Denial>,
    used: Vec<UsedProof>,
}

impl AdminRoleElevationQuorumGuard {
    pub fn new(binding: Binding, floor: Policy<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            held_floor: Floor::new(floor)?,
            last_now: 0,
            terminal: None,
            used: Vec::new(),
        })
    }

    /// Clockless terminal evidence only. A stronger observation supersedes a
    /// weaker one. Quarantine is transient and visible only after authorization.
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

    /// Consume all votes together on success. Use trusted Unix seconds.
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
        let tenant = self.binding.tenant_id;
        let [manage] = ROLES_MANAGE;
        requester.authorize(tenant, manage, request.role.permissions)?;
        if requester.user != (request.requester_id, request.requester_generation) {
            return Err(Denial::Forbidden);
        }
        if request.requester_id == self.binding.target_user_id {
            return Err(Denial::SelfAssignment);
        }
        if approvals.len() > MAX_APPROVERS {
            return Err(Denial::Capacity);
        }
        for vote in approvals {
            vote.signer.authorize(tenant, APPROVE, &[])?;
            let id = vote.signer.user.0;
            if id == request.requester_id || id == self.binding.target_user_id {
                return Err(Denial::SelfApproval);
            }
        }
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        // Valid restrictions survive a rejected vote. Invalid policy or time
        // cannot lower the quorum, advance the clock or evict replay evidence.
        self.held_floor = floor;
        self.last_now = now;
        self.used.retain(|entry| now < entry.expires_at);
        let mask = request.validate(live, floor, now)?;
        self.consume(request, mask, approvals)
    }

    fn consume(
        &mut self,
        request: Request<'_>,
        mask: u64,
        approvals: &[Approval<'_>],
    ) -> Result<(), Denial> {
        if approvals.len() < self.held_floor.min_approvers {
            return Err(Denial::Quorum);
        }
        let mut remaining = approvals;
        while let Some((vote, rest)) = remaining.split_first() {
            if !request.matches_vote(vote.approved, mask)
                || vote.proof == &CtOutput::new([0; 32].into())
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

    const POLICY: Policy<'static> = Policy {
        min_approvers: 2,
        allowed_permissions: &["users.read", "security.write"],
    };

    fn id(n: i64) -> ActorId {
        ActorId::new(n).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            target_user_id: id(2),
            generation: Generation(8),
        }
    }

    fn request() -> Request<'static> {
        Request {
            binding: binding(),
            request_id: 42,
            requester_id: id(1),
            requester_generation: Generation(3),
            role: Role {
                role_id: 6,
                domain_scope: Some(7),
                sod_class: SECURITY,
                permissions: &["users.read"],
            },
            issued_at: 0,
            expires_at: 100,
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            hold: None,
            compromised: false,
            state: State::Active,
            policy: Some(POLICY),
            target_domain_id: Some(7),
            target_classes: Some(&[]),
            proposed: Some(request().role),
        }
    }

    fn guard() -> AdminRoleElevationQuorumGuard {
        AdminRoleElevationQuorumGuard::new(binding(), POLICY).unwrap()
    }

    fn keys(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|&name| name.to_owned()).collect()
    }

    fn digest(byte: u8) -> CtOutput<Sha256> {
        CtOutput::new([byte; 32].into())
    }

    struct Fixture {
        classes: BTreeSet<String>,
        grants: BTreeSet<String>,
        first: CtOutput<Sha256>,
        second: CtOutput<Sha256>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                classes: keys(&[SECURITY]),
                grants: keys(&["roles.manage", "users.read", "security.write", APPROVE]),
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
                unconfined: true,
                roles: 1,
                global: false,
                classes: Some(&self.classes),
                permissions: &self.grants,
            }
        }

        fn votes<'a>(&'a self, approved: Request<'a>) -> [Approval<'a>; 2] {
            [
                Approval {
                    signer: self.signer(3),
                    approved,
                    proof: &self.first,
                },
                Approval {
                    signer: self.signer(4),
                    approved,
                    proof: &self.second,
                },
            ]
        }

        fn check(
            &self,
            g: &mut AdminRoleElevationQuorumGuard,
            live: &Live<'_>,
            now: i64,
        ) -> Result<(), Denial> {
            g.admit(self.signer(1), live, request(), &self.votes(request()), now)
        }
    }

    #[test]
    fn foreign_inputs_cannot_set_or_disclose_fences() {
        let f = Fixture::new();
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                AdminRoleElevationQuorumGuard::new(invalid, POLICY).err(),
                Some(Denial::Forbidden)
            );
        }
        let revoked = Live {
            state: State::Revoked,
            ..live()
        };
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                target_user_id: id(5),
                ..b
            },
            Binding {
                generation: Generation(9),
                ..b
            },
        ] {
            let mut g = guard();
            let wrong = Request {
                binding: foreign,
                ..request()
            };
            let other = Live {
                binding: foreign,
                compromised: true,
                ..live()
            };
            let denied = Err(Denial::Forbidden);
            assert_eq!(g.observe(&other), denied);
            for snapshot in [
                revoked,
                Live {
                    state: State::Quarantined,
                    ..live()
                },
            ] {
                assert_eq!(g.admit(f.signer(1), &snapshot, wrong, &[], 1), denied);
            }
            assert_eq!(g.observe(&live()), Ok(()));
            assert_eq!(g.observe(&revoked), Err(Denial::Revoked));
            assert_eq!(g.admit(f.signer(1), &live(), wrong, &[], 1), denied);
            assert_eq!(f.check(&mut g, &other, 1), denied);
            assert_eq!(g.observe(&live()), Err(Denial::Revoked));
        }
    }

    #[test]
    fn clockless_terminal_evidence_only_escalates_and_precedes_authorization() {
        let mut g = guard();
        let f = Fixture::new();
        let mut l = Live {
            state: State::Disabled,
            policy: None,
            ..live()
        };
        assert_eq!(g.observe(&l), Err(Denial::Disabled));
        l.state = State::Revoked;
        assert_eq!(g.observe(&l), Err(Denial::Revoked));
        l.compromised = true;
        for (hold, reason) in [
            (None, Denial::Compromised),
            (Some(Hold::Locked), Denial::Locked),
            (Some(Hold::Immutable), Denial::Immutable),
            (Some(Hold::LegalHold), Denial::LegalHold),
        ] {
            l.hold = hold;
            assert_eq!(g.admit(f.signer(2), &l, request(), &[], -1), Err(reason));
            assert_eq!(g.observe(&live()), Err(reason));
        }
        assert_eq!(
            g.observe(&Live {
                state: State::Disabled,
                ..live()
            }),
            Err(Denial::LegalHold)
        );
    }

    #[test]
    fn only_direct_single_role_tenant_security_admins_can_sign() {
        let f = Fixture::new();
        let good = f.signer(1);
        let zero = (id(1), Generation(0));
        for bad in [
            Signer {
                direct: false,
                ..good
            },
            Signer {
                user: zero,
                admin: zero,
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
                domain: None,
                ..good
            },
            Signer {
                domain: Some(8),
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
        ] {
            assert_eq!(bad.authorize(7, APPROVE, &[]), Err(Denial::Forbidden));
        }
        for extra in [
            "users.impersonate",
            "audit.read",
            "users.create",
            "mail.export",
            "unknown",
        ] {
            let grants = keys(&[APPROVE, extra]);
            let bad = Signer {
                permissions: &grants,
                ..good
            };
            assert_eq!(bad.authorize(7, APPROVE, &[]), Err(Denial::Forbidden));
        }
        let granted = ["roles.manage", "users.read", "compliance.read"];
        let grants = keys(&granted);
        let scoped = Signer {
            permissions: &grants,
            ..good
        };
        assert_eq!(scoped.authorize(7, "roles.manage", &granted), Ok(()));
        assert_eq!(
            scoped.authorize(7, "roles.manage", &["security.write"]),
            Err(Denial::Forbidden)
        );
        assert_eq!(scoped.authorize(7, APPROVE, &[]), Err(Denial::Forbidden));
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_size_and_inventory() {
        let f = Fixture::new();
        let mut g = guard();
        let invalid = Live {
            policy: None,
            proposed: None,
            target_classes: None,
            ..live()
        };
        let quarantine = Live {
            state: State::Quarantined,
            ..invalid
        };
        let oversized: Vec<_> = (0..=MAX_APPROVERS)
            .map(|_| Approval {
                signer: f.signer(3),
                approved: request(),
                proof: &f.first,
            })
            .collect();
        let bad = Signer {
            roles: 2,
            ..f.signer(1)
        };
        for l in [invalid, quarantine, live()] {
            assert_eq!(
                g.admit(bad, &l, request(), &oversized, -1),
                Err(Denial::Forbidden)
            );
            let [mut a, b] = f.votes(request());
            a.signer.classes = None;
            assert_eq!(
                g.admit(f.signer(1), &l, request(), &[a, b], -1),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            g.admit(f.signer(1), &live(), request(), &oversized, 1),
            Err(Denial::Capacity)
        );
        assert_eq!(f.check(&mut g, &quarantine, -1), Err(Denial::Quarantined));
        assert_eq!(f.check(&mut g, &live(), 0), Ok(()));
    }

    #[test]
    fn neither_party_can_approve_or_self_elevate() {
        let f = Fixture::new();
        let mut g = guard();
        let req = Request {
            requester_id: id(2),
            ..request()
        };
        assert_eq!(
            g.admit(f.signer(2), &live(), req, &f.votes(req), 0),
            Err(Denial::SelfAssignment)
        );
        assert_eq!(
            g.admit(f.signer(1), &live(), req, &f.votes(req), 0),
            Err(Denial::Forbidden)
        );
        for n in [1, 2] {
            let [mut a, b] = f.votes(request());
            a.signer = f.signer(n);
            assert_eq!(
                g.admit(f.signer(1), &live(), request(), &[a, b], 0),
                Err(Denial::SelfApproval)
            );
        }
        assert!(g.used.is_empty());
    }

    #[test]
    fn distinct_identities_and_nonzero_proofs_are_both_required() {
        let f = Fixture::new();
        let mut g = guard();
        let zero = digest(0);
        let req = request();
        let run = |g: &mut AdminRoleElevationQuorumGuard, votes: &[Approval<'_>]| {
            g.admit(f.signer(1), &live(), req, votes, 1)
        };
        let [a, _] = f.votes(req);
        assert_eq!(run(&mut g, &[a]), Err(Denial::Quorum));
        let [a, mut b] = f.votes(req);
        b.proof = &zero;
        assert_eq!(run(&mut g, &[a, b]), Err(Denial::InvalidApproval));
        let [a, mut b] = f.votes(req);
        b.proof = a.proof;
        assert_eq!(run(&mut g, &[a, b]), Err(Denial::DuplicateApproval));
        let [a, mut b] = f.votes(req);
        b.signer.user = (a.signer.user.0, Generation(4));
        b.signer.admin = b.signer.user;
        assert_eq!(run(&mut g, &[a, b]), Err(Denial::DuplicateApproval));
        assert!(g.used.is_empty());
        assert_eq!(run(&mut g, &f.votes(req)), Ok(()));
    }

    #[test]
    fn each_vote_pins_the_complete_proposal() {
        let f = Fixture::new();
        let mut g = guard();
        let req = request();
        let role = req.role;
        for changed in [
            Request {
                binding: Binding {
                    generation: Generation(9),
                    ..binding()
                },
                ..req
            },
            Request {
                request_id: 43,
                ..req
            },
            Request {
                requester_id: id(6),
                ..req
            },
            Request {
                requester_generation: Generation(4),
                ..req
            },
            Request {
                issued_at: 1,
                ..req
            },
            Request {
                expires_at: 101,
                ..req
            },
            Request {
                role: Role { role_id: 7, ..role },
                ..req
            },
            Request {
                role: Role {
                    domain_scope: None,
                    ..role
                },
                ..req
            },
            Request {
                role: Role {
                    sod_class: "audit",
                    ..role
                },
                ..req
            },
            Request {
                role: Role {
                    permissions: &["security.write"],
                    ..role
                },
                ..req
            },
        ] {
            let [a, mut b] = f.votes(req);
            b.approved = changed;
            assert_eq!(
                g.admit(f.signer(1), &live(), req, &[a, b], 1),
                Err(Denial::InvalidApproval)
            );
        }
        assert_eq!(f.check(&mut g, &live(), 1), Ok(()));
    }

    #[test]
    fn stored_role_and_complete_target_inventory_must_agree() {
        let f = Fixture::new();
        let mut g = guard();
        let role = request().role;
        for l in [
            Live {
                target_classes: None,
                ..live()
            },
            Live {
                proposed: None,
                ..live()
            },
        ] {
            assert_eq!(f.check(&mut g, &l, 0), Err(Denial::Unavailable));
        }
        for domain in [None, Some(8)] {
            assert_eq!(
                f.check(
                    &mut g,
                    &Live {
                        target_domain_id: domain,
                        ..live()
                    },
                    0
                ),
                Err(Denial::Forbidden)
            );
        }
        for classes in [&["audit"][..], &["security", "system"], &["unknown"]] {
            assert_eq!(
                f.check(
                    &mut g,
                    &Live {
                        target_classes: Some(classes),
                        ..live()
                    },
                    0
                ),
                Err(Denial::ClassConflict)
            );
        }
        for proposed in [
            Role { role_id: 0, ..role },
            Role { role_id: 7, ..role },
            Role {
                domain_scope: None,
                ..role
            },
            Role {
                domain_scope: Some(9),
                ..role
            },
            Role {
                sod_class: "system",
                ..role
            },
            Role {
                permissions: &[],
                ..role
            },
            Role {
                permissions: &["users.read", "users.read"],
                ..role
            },
            Role {
                permissions: &["users.read", "security.write"],
                ..role
            },
            Role {
                permissions: &["users.impersonate"],
                ..role
            },
        ] {
            assert_eq!(
                f.check(
                    &mut g,
                    &Live {
                        proposed: Some(proposed),
                        ..live()
                    },
                    0
                ),
                Err(Denial::InvalidRole)
            );
        }
        assert_eq!(
            f.check(
                &mut g,
                &Live {
                    target_classes: Some(&[SECURITY]),
                    ..live()
                },
                0
            ),
            Ok(())
        );
    }

    #[test]
    fn invalid_policies_and_unrepresentable_clocks_cannot_poison_state() {
        let f = Fixture::new();
        let mut g = guard();
        let initial = g.held_floor;
        for policy in [
            None,
            Some(Policy {
                min_approvers: 1,
                ..POLICY
            }),
            Some(Policy {
                min_approvers: MAX_APPROVERS + 1,
                ..POLICY
            }),
            Some(Policy {
                allowed_permissions: &[],
                ..POLICY
            }),
            Some(Policy {
                allowed_permissions: &["users.impersonate"],
                ..POLICY
            }),
            Some(Policy {
                allowed_permissions: &["users.read", "users.read"],
                ..POLICY
            }),
        ] {
            assert_eq!(
                f.check(&mut g, &Live { policy, ..live() }, 500),
                Err(Denial::InvalidPolicy)
            );
        }
        let tighter = Policy {
            min_approvers: 3,
            allowed_permissions: &["users.read"],
        };
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                f.check(
                    &mut g,
                    &Live {
                        policy: Some(tighter),
                        ..live()
                    },
                    now
                ),
                Err(Denial::InvalidTime)
            );
        }
        assert!(g.held_floor == initial);
        assert_eq!(g.last_now, 0);
        assert_eq!(f.check(&mut g, &live(), 0), Ok(()));
    }

    #[test]
    fn disjoint_valid_policy_cannot_wedge_the_floor_or_erase_replays() {
        let f = Fixture::new();
        let mut g = guard();
        let narrow = Policy {
            allowed_permissions: &["users.read"],
            ..POLICY
        };
        assert_eq!(
            f.check(
                &mut g,
                &Live {
                    policy: Some(narrow),
                    ..live()
                },
                10
            ),
            Ok(())
        );
        let before = g.held_floor;
        let disjoint = Policy {
            min_approvers: 3,
            allowed_permissions: &["security.write"],
        };
        assert!(Floor::new(disjoint).is_ok());
        assert_eq!(
            f.check(
                &mut g,
                &Live {
                    policy: Some(disjoint),
                    ..live()
                },
                200
            ),
            Err(Denial::InvalidPolicy)
        );
        assert!(g.held_floor == before);
        assert_eq!((g.last_now, g.used.len()), (10, 2));
        assert_eq!(f.check(&mut g, &live(), 11), Err(Denial::Replay));
        let fresh = Fixture {
            first: digest(3),
            second: digest(4),
            ..Fixture::new()
        };
        let req = Request {
            request_id: 43,
            ..request()
        };
        assert_eq!(
            g.admit(fresh.signer(1), &live(), req, &fresh.votes(req), 12),
            Ok(())
        );
    }

    #[test]
    fn tightening_survives_insufficient_quorum_and_later_relaxation() {
        let f = Fixture::new();
        let mut g = guard();
        let tighter = Policy {
            min_approvers: 3,
            allowed_permissions: &["users.read"],
        };
        assert_eq!(
            f.check(
                &mut g,
                &Live {
                    policy: Some(tighter),
                    ..live()
                },
                4
            ),
            Err(Denial::Quorum)
        );
        assert_eq!(f.check(&mut g, &live(), 3), Err(Denial::InvalidTime));
        assert_eq!(f.check(&mut g, &live(), 5), Err(Denial::Quorum));
        let role = Role {
            permissions: &["security.write"],
            ..request().role
        };
        let other = Request { role, ..request() };
        let changed = Live {
            proposed: Some(role),
            ..live()
        };
        assert_eq!(
            g.admit(f.signer(1), &changed, other, &f.votes(other), 5),
            Err(Denial::InvalidRole)
        );
        let [a, b] = f.votes(request());
        let c = Approval {
            signer: f.signer(5),
            approved: request(),
            proof: &digest(3),
        };
        assert_eq!(
            g.admit(f.signer(1), &live(), request(), &[a, b, c], 6),
            Ok(())
        );
    }

    #[test]
    fn replay_is_local_to_the_binding_and_does_not_block_fresh_proofs() {
        let f = Fixture::new();
        let mut g = guard();
        assert_eq!(f.check(&mut g, &live(), 0), Ok(()));
        let fresh = Fixture {
            first: digest(3),
            second: digest(4),
            ..Fixture::new()
        };
        assert_eq!(fresh.check(&mut g, &live(), 1), Err(Denial::Replay));
        let req = Request {
            request_id: 43,
            ..request()
        };
        let [a, mut b] = fresh.votes(req);
        b.proof = &f.second;
        assert_eq!(
            g.admit(f.signer(1), &live(), req, &[a, b], 2),
            Err(Denial::Replay)
        );
        assert_eq!(
            g.admit(f.signer(1), &live(), req, &fresh.votes(req), 2),
            Ok(())
        );
        let other = Binding {
            target_user_id: id(9),
            ..binding()
        };
        let mut independent = AdminRoleElevationQuorumGuard::new(other, POLICY).unwrap();
        let l = Live {
            binding: other,
            ..live()
        };
        let r = Request {
            binding: other,
            ..request()
        };
        assert_eq!(
            independent.admit(f.signer(1), &l, r, &f.votes(r), 0),
            Ok(())
        );
    }

    #[test]
    fn capacity_is_atomic_and_expired_entries_are_reclaimed_without_rollback() {
        let f = Fixture::new();
        let mut g = guard();
        g.used.resize_with(MAX_USED_PROOFS - 1, || UsedProof {
            request_id: 1,
            proof: digest(5),
            expires_at: 10,
        });
        assert_eq!(f.check(&mut g, &live(), 9), Err(Denial::Capacity));
        assert_eq!(g.used.len(), MAX_USED_PROOFS - 1);
        assert_eq!(f.check(&mut g, &live(), 10), Ok(()));
        assert_eq!(g.used.len(), 2);
        assert_eq!(f.check(&mut g, &live(), 100), Err(Denial::InvalidApproval));
        assert!(g.used.is_empty());
        assert_eq!(f.check(&mut g, &live(), 99), Err(Denial::InvalidTime));
    }

    #[test]
    fn closed_permission_catalog_rejects_invisible_suffixes() {
        for ch in [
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
            assert!(permission_mask(&[&format!("users.read{ch}")]).is_none());
        }
    }
}
