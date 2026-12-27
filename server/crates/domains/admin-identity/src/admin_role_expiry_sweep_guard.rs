//! One serialized guard per tenant sweep generation. Start at the trusted
//! activation time with a locked, complete inventory. Never recreate the guard
//! from a request. Preserve fences, policy and clock even on denial. The writer
//! must recheck reach and protection, revoke the indicated rows, audit and
//! persist the successful watermark and survivors atomically. Stop on an
//! uncertain commit or missed SLA until reconciled. No result grants access.
#![forbid(unsafe_code)]

pub use crate::admin_role_assign_cap_guard::{Hold, Role};
use crate::admin_role_expiry_guard::MAX_TTL_SECS;
use crate::just_in_time_approval_guard::Role as ClassifiedRole;
use crate::roles::{ALL_PERMISSIONS, ROLES_MANAGE};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};

pub const MAX_BATCH: usize = 1024;
pub const MAX_SWEEP_LAG_SECS: i64 = MAX_TTL_SECS;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const SECURITY: &str = "security";

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub sweep_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub max_grant_ttl_secs: i64,
    pub max_sweep_lag_secs: i64,
    pub allowed_permissions: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub expected_watermark: i64,
    /// Every permission in the inventory must be within this authorized set.
    pub permissions: &'a [&'a str],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    Quarantined,
    Disabled,
    Revoked,
}

/// Trusted, independent evidence. Report terminal facts even on a partial
/// read. Missing or truncated inventories must be None, never an empty slice.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub hold: Option<Hold>,
    pub compromised: bool,
    pub state: State,
    pub policy: Option<Policy<'a>>,
    pub grants: Option<&'a [Grant<'a>]>,
}

/// Complete temporary assignment. Unix seconds, exclusive expiry.
#[derive(Clone, Copy)]
pub struct Term<'a> {
    pub assignment_id: i64,
    pub recipient: ActorId,
    pub target_domain_id: i64,
    pub role: Role<'a>,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub term: Term<'a>,
    /// From the independently verified affirmative decision for this term.
    /// None means confirmed absence. Never accept a request-supplied digest.
    pub approved_digest: Option<&'a CtOutput<Sha256>>,
}

/// Positions in the original locked inventory. Keep all outcomes internal.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct Sweep {
    pub high_watermark: i64,
    pub revoke: Vec<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    StaleWatermark,
    SweepOverdue,
    InvalidInventory,
    Capacity,
    Quarantined,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
}

// Only sealed principals can construct this projection outside the module.
#[derive(Clone, Copy)]
pub struct Operator<'a> {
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

impl<'a> Operator<'a> {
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
            || self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, request: Request<'_>) -> Result<u64, Denial> {
        let tenant = request.binding.tenant_id;
        self.require_direct_user(tenant)?;
        let [manage] = ROLES_MANAGE;
        // A permission union cannot prove which assignment supplies OU reach.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains(SECURITY))
            || self.permissions.len() > ALL_PERMISSIONS.len()
            || !self.permissions.contains(manage)
            || self.permissions.iter().any(|p| {
                p == "users.impersonate" || ClassifiedRole::new(SECURITY, &[p.as_str()]).is_err()
            })
            || request.permissions.len() > self.permissions.len()
            || request
                .permissions
                .iter()
                .any(|&key| !self.permissions.contains(key))
        {
            return Err(Denial::Forbidden);
        }
        permission_mask(request.permissions).ok_or(Denial::Forbidden)
    }
}

// ClassifiedRole checks uniqueness and the parity-tested PERM_CLASSES mirror.
// The catalog bit positions are local to this process.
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
    max_grant_ttl_secs: i64,
    max_sweep_lag_secs: i64,
    allowed: u64,
}

impl Floor {
    fn new(policy: Policy<'_>) -> Result<Self, Denial> {
        if !(1..=MAX_TTL_SECS).contains(&policy.max_grant_ttl_secs)
            || !(1..=MAX_SWEEP_LAG_SECS).contains(&policy.max_sweep_lag_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            max_grant_ttl_secs: policy.max_grant_ttl_secs,
            max_sweep_lag_secs: policy.max_sweep_lag_secs,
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
            max_grant_ttl_secs: self.max_grant_ttl_secs.min(live.max_grant_ttl_secs),
            max_sweep_lag_secs: self.max_sweep_lag_secs.min(live.max_sweep_lag_secs),
            allowed,
        })
    }
}

impl Binding {
    fn validate(self) -> Result<(), Denial> {
        if self.tenant_id <= 0 || self.sweep_id <= 0 || self.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Term<'_> {
    fn validate(self, binding: Binding) -> Result<u64, Denial> {
        if self.target_domain_id != binding.tenant_id
            || self.role.domain_scope != Some(binding.tenant_id)
            || self.role.sod_class != SECURITY
        {
            return Err(Denial::Forbidden);
        }
        if self.assignment_id <= 0
            || self.role.role_id <= 0
            || self.issued_at < 0
            || self.expires_at <= self.issued_at
            || self.expires_at > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidInventory);
        }
        permission_mask(self.role.permissions).ok_or(Denial::InvalidInventory)
    }

    /// Issuer challenge only. The approval store authenticates this digest.
    /// Both domain fields and the security class are fixed by validation.
    pub fn approval_digest(self, binding: Binding) -> Result<CtOutput<Sha256>, Denial> {
        binding.validate()?;
        self.validate(binding)?;
        self.digest(binding)
    }

    fn digest(self, binding: Binding) -> Result<CtOutput<Sha256>, Denial> {
        let mut hash = Sha256::new();
        hash.update(b"setjoin.admin.role.expiry-sweep.v1\0");
        hash.update(binding.tenant_id.to_be_bytes());
        hash.update(binding.sweep_id.to_be_bytes());
        hash.update(binding.generation.0.to_be_bytes());
        hash.update(self.assignment_id.to_be_bytes());
        hash.update(self.recipient.get().to_be_bytes());
        hash.update(self.role.role_id.to_be_bytes());
        hash.update(self.issued_at.to_be_bytes());
        hash.update(self.expires_at.to_be_bytes());
        // Canonical catalog order. Only validated names can reach this point.
        for key in ALL_PERMISSIONS {
            if self.role.permissions.contains(key) {
                hash.update(key.as_bytes());
                hash.update([0]);
            }
        }
        let digest = CtOutput::new(hash.finalize());
        if digest == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidInventory);
        }
        Ok(digest)
    }
}

pub struct AdminRoleExpirySweepGuard {
    binding: Binding,
    held_floor: Floor,
    terminal: Option<Denial>,
    last_now: i64,
    high_watermark: i64,
    // None only for the initial inventory. Once swept, an older term must
    // match a survivor exactly, even if the assignment disappeared and returns.
    survivors: Option<HashMap<i64, CtOutput<Sha256>>>,
}

impl AdminRoleExpirySweepGuard {
    pub fn new(binding: Binding, policy: Policy<'_>, started_at: i64) -> Result<Self, Denial> {
        binding.validate()?;
        if !(0..MAX_UNIX_SECONDS).contains(&started_at) {
            return Err(Denial::InvalidTime);
        }
        Ok(Self {
            binding,
            held_floor: Floor::new(policy)?,
            terminal: None,
            last_now: started_at,
            high_watermark: started_at,
            survivors: None,
        })
    }

    /// Clockless terminal evidence only. A stronger matching fence supersedes
    /// a weaker one. A clear observation cannot release either.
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

    /// Supply fresh principals and trusted UTC Unix seconds. Only a complete
    /// successful sweep advances coverage. Refused attempts cannot buy time.
    pub fn sweep(
        &mut self,
        operator: Operator<'_>,
        live: &Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Sweep, Denial> {
        if request.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live)?;
        let authorized = operator.authorize(request)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        self.held_floor = floor;
        self.last_now = now;
        if request.expected_watermark != self.high_watermark || now <= self.high_watermark {
            return Err(Denial::StaleWatermark);
        }
        let lag = now
            .checked_sub(self.high_watermark)
            .ok_or(Denial::InvalidTime)?;
        if lag > floor.max_sweep_lag_secs {
            return Err(Denial::SweepOverdue);
        }
        let grants = live.grants.ok_or(Denial::InvalidInventory)?;
        if grants.len() > MAX_BATCH {
            return Err(Denial::Capacity);
        }
        let mut seen = HashSet::new();
        let mut survivors = HashMap::new();
        let mut revoke = Vec::new();
        seen.try_reserve(grants.len())
            .map_err(|_| Denial::Capacity)?;
        survivors
            .try_reserve(grants.len())
            .map_err(|_| Denial::Capacity)?;
        revoke
            .try_reserve(grants.len())
            .map_err(|_| Denial::Capacity)?;
        for (index, grant) in grants.iter().enumerate() {
            let term = grant.term;
            let mask = term.validate(self.binding)?;
            if mask & authorized != mask {
                return Err(Denial::Forbidden);
            }
            if term.issued_at > now || !seen.insert(term.assignment_id) {
                return Err(Denial::InvalidInventory);
            }
            let ttl = term
                .expires_at
                .checked_sub(term.issued_at)
                .ok_or(Denial::InvalidInventory)?;
            let digest = term.digest(self.binding)?;
            // A changed or reintroduced assignment needs a new approved term
            // after the last sweep. Moving the deadline alone never suffices.
            let replay = term.issued_at <= self.high_watermark
                && self
                    .survivors
                    .as_ref()
                    .is_some_and(|prior| prior.get(&term.assignment_id) != Some(&digest));
            if now >= term.expires_at
                || ttl > floor.max_grant_ttl_secs
                || mask & floor.allowed != mask
                || replay
                || grant.approved_digest != Some(&digest)
            {
                revoke.push(index);
            } else {
                survivors.insert(term.assignment_id, digest);
            }
        }
        self.survivors = Some(survivors);
        self.high_watermark = now;
        Ok(Sweep {
            high_watermark: now,
            revoke,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        sweep_id: 19,
        generation: Generation(3),
    };
    const POLICY: Policy<'static> = Policy {
        max_grant_ttl_secs: 20,
        max_sweep_lag_secs: 10,
        allowed_permissions: &["users.read", "security.write"],
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        hold: None,
        compromised: false,
        state: State::Active,
        policy: Some(POLICY),
        grants: Some(&[]),
    };

    fn request(expected_watermark: i64) -> Request<'static> {
        Request {
            binding: BINDING,
            expected_watermark,
            permissions: POLICY.allowed_permissions,
        }
    }

    fn guard() -> AdminRoleExpirySweepGuard {
        AdminRoleExpirySweepGuard::new(BINDING, POLICY, 0).unwrap()
    }

    fn id(n: i64) -> ActorId {
        ActorId::new(n).unwrap()
    }

    fn term(assignment_id: i64) -> Term<'static> {
        Term {
            assignment_id,
            recipient: id(2),
            target_domain_id: 7,
            role: Role {
                role_id: 9,
                domain_scope: Some(7),
                sod_class: SECURITY,
                permissions: &["users.read"],
            },
            issued_at: 0,
            expires_at: 10,
        }
    }

    fn grant<'a>(term: Term<'a>, proof: &'a CtOutput<Sha256>) -> Grant<'a> {
        Grant {
            term,
            approved_digest: Some(proof),
        }
    }

    fn inventory<'a>(grants: &'a [Grant<'a>]) -> Live<'a> {
        Live {
            grants: Some(grants),
            ..LIVE
        }
    }

    struct Fixture {
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                classes: BTreeSet::from([SECURITY.into()]),
                permissions: BTreeSet::from([
                    "roles.manage".into(),
                    "users.read".into(),
                    "security.write".into(),
                ]),
            }
        }

        fn operator(&self) -> Operator<'_> {
            Operator {
                user: (id(1), Generation(3)),
                admin: (id(1), Generation(3)),
                domain: Some(7),
                direct: true,
                admin_scope: Some(7),
                unconfined: true,
                roles: 1,
                global: false,
                classes: Some(&self.classes),
                permissions: &self.permissions,
            }
        }
    }

    #[test]
    fn binding_precedes_all_latches_and_foreign_observations_have_no_effect() {
        let b = BINDING;
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { sweep_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                AdminRoleExpirySweepGuard::new(invalid, POLICY, 0).err(),
                Some(Denial::Forbidden)
            );
        }
        let f = Fixture::new();
        let op = f.operator();
        let revoked = Live {
            state: State::Revoked,
            ..LIVE
        };
        for binding in [
            Binding { tenant_id: 8, ..b },
            Binding { sweep_id: 20, ..b },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let mut g = guard();
            let wrong = Request {
                binding,
                ..request(0)
            };
            let other = Live {
                binding,
                compromised: true,
                ..LIVE
            };
            assert_eq!(g.observe(&other), Err(Denial::Forbidden));
            assert_eq!(g.sweep(op, &revoked, wrong, 1), Err(Denial::Forbidden));
            assert_eq!(
                g.sweep(
                    op,
                    &Live {
                        state: State::Quarantined,
                        ..LIVE
                    },
                    wrong,
                    1
                ),
                Err(Denial::Forbidden)
            );
            assert_eq!(g.observe(&LIVE), Ok(()));
            assert_eq!(g.observe(&revoked), Err(Denial::Revoked));
            assert_eq!(g.sweep(op, &LIVE, wrong, 1), Err(Denial::Forbidden));
            assert_eq!(g.sweep(op, &other, request(0), 1), Err(Denial::Forbidden));
            assert_eq!(g.observe(&LIVE), Err(Denial::Revoked));
        }
    }

    #[test]
    fn terminal_priority_is_clockless_and_only_strengthens() {
        let mut g = guard();
        let f = Fixture::new();
        let denied = Operator {
            direct: false,
            ..f.operator()
        };
        let revoked = Live {
            state: State::Revoked,
            policy: None,
            grants: None,
            ..LIVE
        };
        let compromised = Live {
            compromised: true,
            ..revoked
        };
        for (live, reason) in [
            (
                Live {
                    state: State::Disabled,
                    ..revoked
                },
                Denial::Disabled,
            ),
            (revoked, Denial::Revoked),
            (compromised, Denial::Compromised),
            (
                Live {
                    hold: Some(Hold::Locked),
                    ..compromised
                },
                Denial::Locked,
            ),
            (
                Live {
                    hold: Some(Hold::Immutable),
                    ..compromised
                },
                Denial::Immutable,
            ),
            (
                Live {
                    hold: Some(Hold::LegalHold),
                    ..compromised
                },
                Denial::LegalHold,
            ),
        ] {
            assert_eq!(g.sweep(denied, &live, request(0), i64::MIN), Err(reason));
            assert_eq!(g.observe(&LIVE), Err(reason));
            assert_eq!(
                g.observe(&Live {
                    state: State::Disabled,
                    ..LIVE
                }),
                Err(reason)
            );
        }
    }

    #[test]
    fn exact_tenant_single_role_security_authority_precedes_quarantine_and_validation() {
        let f = Fixture::new();
        let op = f.operator();
        let mut g = guard();
        let quarantine = Live {
            state: State::Quarantined,
            policy: None,
            grants: None,
            ..LIVE
        };
        let mut check = |bad: Operator<'_>| {
            for live in [
                quarantine,
                Live {
                    state: State::Active,
                    ..quarantine
                },
                LIVE,
            ] {
                assert_eq!(
                    g.sweep(bad, &live, request(0), i64::MAX),
                    Err(Denial::Forbidden)
                );
            }
        };
        let mixed = BTreeSet::from([SECURITY.into(), "audit".into()]);
        let audit = BTreeSet::from(["audit".into()]);
        for bad in [
            Operator {
                direct: false,
                ..op
            },
            Operator { domain: None, ..op },
            Operator {
                domain: Some(8),
                ..op
            },
            Operator {
                admin: (id(2), Generation(3)),
                ..op
            },
            Operator {
                admin: (id(1), Generation(4)),
                ..op
            },
            Operator {
                admin: (id(1), Generation(0)),
                user: (id(1), Generation(0)),
                ..op
            },
            Operator {
                admin_scope: None,
                ..op
            },
            Operator {
                admin_scope: Some(8),
                ..op
            },
            Operator { roles: 0, ..op },
            Operator { roles: 2, ..op },
            Operator { global: true, ..op },
            Operator {
                unconfined: false,
                ..op
            },
            Operator {
                classes: None,
                ..op
            },
            Operator {
                classes: Some(&mixed),
                ..op
            },
            Operator {
                classes: Some(&audit),
                ..op
            },
        ] {
            check(bad);
        }
        for key in [
            "users.impersonate",
            "audit.read",
            "system.config",
            "roles.manage\u{fe0f}",
            "unknown",
        ] {
            let mut permissions = f.permissions.clone();
            permissions.insert(key.into());
            check(Operator {
                permissions: &permissions,
                ..op
            });
        }
        for key in ["roles.manage", "users.read"] {
            let mut permissions = f.permissions.clone();
            permissions.remove(key);
            check(Operator {
                permissions: &permissions,
                ..op
            });
        }
        assert_eq!(g.observe(&quarantine), Ok(()));
        assert_eq!(
            g.sweep(op, &quarantine, request(0), -1),
            Err(Denial::Quarantined)
        );
        let exact = Request {
            permissions: &["roles.manage", "users.read", "security.write"],
            ..request(0)
        };
        assert!(g.sweep(op, &LIVE, exact, 1).is_ok());
        let other_gen = Operator {
            admin: (id(1), Generation(4)),
            user: (id(1), Generation(4)),
            ..op
        };
        let next = Request {
            permissions: &["roles.manage", "users.read", "security.write"],
            ..request(1)
        };
        assert!(g.sweep(other_gen, &LIVE, next, 2).is_ok());
    }

    #[test]
    fn permission_keys_are_exact_catalog_names() {
        for ch in [
            '\u{000c}',
            '\u{00a0}',
            '\u{2003}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let key = format!("users.read{ch}");
            assert_eq!(permission_mask(&[&key]), None);
        }
    }

    #[test]
    fn stale_policy_cannot_relax_any_limit_even_after_a_failed_batch() {
        let f = Fixture::new();
        let op = f.operator();
        let mut g = guard();
        let tighter = Policy {
            max_grant_ttl_secs: 9,
            max_sweep_lag_secs: 3,
            allowed_permissions: &["users.read"],
        };
        let failed = Live {
            policy: Some(tighter),
            grants: None,
            ..LIVE
        };
        assert_eq!(
            g.sweep(op, &failed, request(0), 1),
            Err(Denial::InvalidInventory)
        );
        let long = term(1);
        let removed = Term {
            role: Role {
                permissions: &["security.write"],
                ..long.role
            },
            expires_at: 9,
            ..term(2)
        };
        let valid = Term {
            expires_at: 9,
            ..term(3)
        };
        let proofs = [long, removed, valid].map(|t| t.approval_digest(BINDING).unwrap());
        let [a, b, c] = &proofs;
        let grants = [grant(long, a), grant(removed, b), grant(valid, c)];
        assert_eq!(
            g.sweep(op, &inventory(&grants), request(0), 3),
            Ok(Sweep {
                high_watermark: 3,
                revoke: vec![0, 1]
            })
        );
        assert_eq!(g.sweep(op, &LIVE, request(3), 7), Err(Denial::SweepOverdue));
        assert_eq!(g.high_watermark, 3);
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_clock_never_poison_state() {
        let f = Fixture::new();
        let op = f.operator();
        let mut g = guard();
        let t = term(1);
        let proof = t.approval_digest(BINDING).unwrap();
        let rows = [grant(t, &proof)];
        let narrow = Policy {
            allowed_permissions: &["users.read"],
            ..POLICY
        };
        let live = Live {
            policy: Some(narrow),
            ..inventory(&rows)
        };
        assert!(g.sweep(op, &live, request(0), 2).unwrap().revoke.is_empty());
        let held = g.held_floor;
        let strict = Policy {
            max_grant_ttl_secs: 1,
            max_sweep_lag_secs: 1,
            ..narrow
        };
        for policy in [
            None,
            Some(Policy {
                allowed_permissions: &["security.write"],
                ..strict
            }),
            Some(Policy {
                allowed_permissions: &["users.impersonate"],
                ..strict
            }),
            Some(Policy {
                allowed_permissions: &[],
                ..strict
            }),
            Some(Policy {
                allowed_permissions: &["users.read", "users.read"],
                ..strict
            }),
            Some(Policy {
                max_grant_ttl_secs: 0,
                ..strict
            }),
            Some(Policy {
                max_grant_ttl_secs: i64::MAX,
                ..strict
            }),
            Some(Policy {
                max_sweep_lag_secs: -1,
                ..strict
            }),
            Some(Policy {
                max_sweep_lag_secs: i64::MAX,
                ..strict
            }),
        ] {
            assert_eq!(
                g.sweep(op, &Live { policy, ..LIVE }, request(2), 11),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, 1, i64::MAX] {
            assert_eq!(
                g.sweep(
                    op,
                    &Live {
                        policy: Some(strict),
                        ..LIVE
                    },
                    request(2),
                    now
                ),
                Err(Denial::InvalidTime)
            );
        }
        assert!(g.held_floor == held);
        assert_eq!((g.last_now, g.high_watermark), (2, 2));
        assert_eq!(g.survivors.as_ref().map(HashMap::len), Some(1));
        assert!(g.sweep(op, &live, request(2), 3).unwrap().revoke.is_empty());
    }

    #[test]
    fn only_completed_sweeps_advance_the_sla_and_replays_cannot_skip_a_window() {
        let f = Fixture::new();
        let op = f.operator();
        for start in [-1, i64::MAX] {
            assert_eq!(
                AdminRoleExpirySweepGuard::new(BINDING, POLICY, start).err(),
                Some(Denial::InvalidTime)
            );
        }
        let mut g = guard();
        assert_eq!(
            g.sweep(op, &LIVE, request(0), 10),
            Ok(Sweep {
                high_watermark: 10,
                revoke: vec![]
            })
        );
        for (mark, now) in [(10, 10), (0, 11), (12, 12)] {
            assert_eq!(
                g.sweep(op, &LIVE, request(mark), now),
                Err(Denial::StaleWatermark)
            );
        }
        assert_eq!(
            g.sweep(
                op,
                &Live {
                    grants: None,
                    ..LIVE
                },
                request(10),
                19
            ),
            Err(Denial::InvalidInventory)
        );
        assert_eq!(
            g.sweep(op, &LIVE, request(10), 18),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            g.sweep(op, &LIVE, request(10), 21),
            Err(Denial::SweepOverdue)
        );
        assert_eq!(g.high_watermark, 10);
    }

    #[test]
    fn exclusive_expiry_and_fresh_approval_bound_to_exact_new_term() {
        let f = Fixture::new();
        let op = f.operator();
        let mut g = guard();
        let t = term(1);
        let original = t.approval_digest(BINDING).unwrap();
        let check = |g: &mut AdminRoleExpirySweepGuard, row, mark, now| {
            g.sweep(op, &inventory(&[row]), request(mark), now)
                .unwrap()
                .revoke
        };
        assert!(check(&mut g, grant(t, &original), 0, 9).is_empty());
        assert_eq!(check(&mut g, grant(t, &original), 9, 10), [0]);
        assert!(g.survivors.as_ref().unwrap().is_empty());
        let extended = Term {
            expires_at: 20,
            ..t
        };
        assert_eq!(check(&mut g, grant(extended, &original), 10, 11), [0]);
        let backdated = extended.approval_digest(BINDING).unwrap();
        assert_eq!(check(&mut g, grant(extended, &backdated), 11, 12), [0]);
        let fresh = Term {
            issued_at: 13,
            ..extended
        };
        let approved = fresh.approval_digest(BINDING).unwrap();
        assert!(check(&mut g, grant(fresh, &approved), 12, 13).is_empty());
        assert!(check(&mut g, grant(fresh, &approved), 13, 14).is_empty());
    }

    #[test]
    fn invalid_or_substituted_approval_never_preserves_a_grant() {
        let f = Fixture::new();
        let t = term(1);
        let proof = t.approval_digest(BINDING).unwrap();
        let other = t
            .approval_digest(Binding {
                sweep_id: 20,
                ..BINDING
            })
            .unwrap();
        let zero = CtOutput::new([0; 32].into());
        for grant in [
            Grant {
                term: t,
                approved_digest: None,
            },
            grant(t, &zero),
            grant(t, &other),
            grant(term(2), &proof),
            grant(
                Term {
                    recipient: id(8),
                    ..t
                },
                &proof,
            ),
            grant(
                Term {
                    role: Role {
                        role_id: 10,
                        ..t.role
                    },
                    ..t
                },
                &proof,
            ),
            grant(
                Term {
                    role: Role {
                        permissions: &["security.write"],
                        ..t.role
                    },
                    ..t
                },
                &proof,
            ),
            grant(Term { issued_at: 1, ..t }, &proof),
            grant(
                Term {
                    expires_at: 11,
                    ..t
                },
                &proof,
            ),
        ] {
            assert_eq!(
                guard()
                    .sweep(f.operator(), &inventory(&[grant]), request(0), 2)
                    .unwrap()
                    .revoke,
                [0]
            );
        }
    }

    #[test]
    fn full_batch_at_the_deadline_reclaims_every_expired_entry() {
        let f = Fixture::new();
        let mut g = guard();
        let terms: Vec<_> = (1..=MAX_BATCH)
            .map(|i| term(i64::try_from(i).unwrap()))
            .collect();
        let proofs: Vec<_> = terms
            .iter()
            .map(|t| t.approval_digest(BINDING).unwrap())
            .collect();
        let rows: Vec<_> = terms
            .into_iter()
            .zip(&proofs)
            .map(|(t, proof)| grant(t, proof))
            .collect();
        let live = inventory(&rows);
        let first = g.sweep(f.operator(), &live, request(0), 1).unwrap();
        assert!(first.revoke.is_empty());
        assert_eq!(g.survivors.as_ref().map(HashMap::len), Some(MAX_BATCH));
        let last = g.sweep(f.operator(), &live, request(1), 10).unwrap();
        assert!(last.revoke.into_iter().eq(0..MAX_BATCH));
        assert_eq!(g.survivors.as_ref().map(HashMap::len), Some(0));
    }

    #[test]
    fn inventory_failures_are_atomic_and_replay_is_isolated_per_assignment() {
        let f = Fixture::new();
        let op = f.operator();
        let mut g = guard();
        let [a, b] = [term(1), term(2)].map(|t| t.approval_digest(BINDING).unwrap());
        let first = grant(term(1), &a);
        let second = grant(term(2), &b);
        assert!(g
            .sweep(op, &inventory(&[first, second]), request(0), 1)
            .unwrap()
            .revoke
            .is_empty());
        let invalid = Grant {
            approved_digest: None,
            ..first
        };
        let t = second.term;
        for bad in [
            term(1),
            term(0),
            Term { issued_at: -1, ..t },
            Term { issued_at: 3, ..t },
            Term { expires_at: 0, ..t },
            Term {
                expires_at: i64::MAX,
                ..t
            },
        ] {
            let rows = [invalid, grant(bad, &b)];
            assert_eq!(
                g.sweep(op, &inventory(&rows), request(1), 2),
                Err(Denial::InvalidInventory)
            );
        }
        for bad in [
            Term {
                target_domain_id: 8,
                ..t
            },
            Term {
                role: Role {
                    domain_scope: None,
                    ..t.role
                },
                ..t
            },
            Term {
                role: Role {
                    sod_class: "audit",
                    ..t.role
                },
                ..t
            },
        ] {
            assert_eq!(
                g.sweep(op, &inventory(&[grant(bad, &b)]), request(1), 2),
                Err(Denial::Forbidden)
            );
        }
        let narrow = Request {
            permissions: &["security.write"],
            ..request(1)
        };
        assert_eq!(
            g.sweep(op, &inventory(&[first]), narrow, 2),
            Err(Denial::Forbidden)
        );
        let oversized = vec![first; MAX_BATCH + 1];
        assert_eq!(
            g.sweep(op, &inventory(&oversized), request(1), 2),
            Err(Denial::Capacity)
        );
        assert!(g
            .sweep(op, &inventory(&[first]), request(1), 2)
            .unwrap()
            .revoke
            .is_empty());
        assert_eq!(
            g.sweep(op, &inventory(&[second, first]), request(2), 3)
                .unwrap()
                .revoke,
            [0]
        );
    }
}
