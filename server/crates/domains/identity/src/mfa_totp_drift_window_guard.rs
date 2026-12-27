//! Serialize one guard per enrolled owner generation under the identity fence.
//! Only the code comes from the client. Supply trusted Unix seconds, enrollment,
//! policy and live evidence. Never recreate a guard on retry or reuse a seed.
//! Preserve terminal observations, policy, claims and failures even on denial.
//! The durable TOTP cycle owns cross-process claims and session admission.
#![forbid(unsafe_code)]

pub use crate::totp_seed_provision_guard::{Algorithm, Profile};
use ring::hmac;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, VecDeque};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};

const PERIOD: u16 = 30;
const MAX_SKEW: u8 = 1;
const MAX_FAILURES: usize = 5;
const MAX_WINDOW_SECS: i64 = 86_400;
type Pin = CtOutput<Sha256>;

/// Internal only. Map all refusals to a uniform response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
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
    InvalidCode,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    generation: Generation,
}

impl Binding {
    pub fn new(tenant_id: i64, user_id: ActorId, generation: Generation) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            generation,
        })
    }
}

/// Increasing severity. Only active and quarantined are transient.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Status {
    Active,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    /// Nonempty union of SHA1, SHA256 and SHA512.
    pub allowed_algorithms: u8,
    /// Zero or one neighboring step on each side.
    pub max_skew_steps: u8,
    pub max_failures: usize,
    pub window_secs: i64,
    pub allow_admin_reset: bool,
}

impl Policy {
    pub const SHA1: u8 = 1;
    pub const SHA256: u8 = 2;
    pub const SHA512: u8 = 4;
    const ALL: u8 = Self::SHA1 | Self::SHA256 | Self::SHA512;

    pub fn standard(tenant_id: i64) -> Self {
        Self {
            tenant_id,
            allowed_algorithms: Self::ALL,
            max_skew_steps: MAX_SKEW,
            max_failures: MAX_FAILURES,
            window_secs: 900,
            allow_admin_reset: false,
        }
    }

    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || self.allowed_algorithms == 0
            || self.allowed_algorithms & !Self::ALL != 0
            || self.max_skew_steps > MAX_SKEW
            || !(1..=MAX_FAILURES).contains(&self.max_failures)
            || !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate(self.tenant_id)?;
        let floor = Self {
            tenant_id: self.tenant_id,
            allowed_algorithms: self.allowed_algorithms & live.allowed_algorithms,
            max_skew_steps: self.max_skew_steps.min(live.max_skew_steps),
            max_failures: self.max_failures.min(live.max_failures),
            window_secs: self.window_secs.max(live.window_secs),
            allow_admin_reset: self.allow_admin_reset && live.allow_admin_reset,
        };
        floor.validate(self.tenant_id)?;
        Ok(floor)
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    /// Supply None for unavailable policy so terminal evidence still wins.
    pub policy: Option<Policy>,
    /// Authoritative claim. None means no claim, never a failed read.
    pub last_used_step: Option<u64>,
}

pub struct Request<'a> {
    pub binding: Binding,
    pub code: &'a str,
}

#[derive(Clone, Copy)]
struct Actor {
    domain: Option<i64>,
    id: ActorId,
    generation: Generation,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            id: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(
        self,
        tenant: i64,
        id: ActorId,
        generation: Generation,
    ) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.id != id
            || self.generation == Generation(0)
            || self.generation != generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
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
struct Admin<'a> {
    id: ActorId,
    generation: Generation,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> From<&'a AdminPrincipal> for Admin<'a> {
    fn from(admin: &'a AdminPrincipal) -> Self {
        Self {
            id: admin.actor(),
            generation: admin.generation(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }
}

impl Admin<'_> {
    fn authorize(self, actor: Actor, target: Binding) -> Result<(), Denial> {
        let tenant = target.tenant_id;
        // The caller's two sealed principals must describe the same session.
        actor.require_direct_user(tenant, self.id, self.generation)?;
        if self.id == target.user_id
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("identity.write")
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    key: Option<hmac::Key>,
    algorithm: u8,
    width: usize,
    terminal: Status,
    held_floor: Policy,
    last_now: i64,
    last_used_step: Option<u64>,
    failures: VecDeque<i64>,
}

impl Guard {
    /// Pin a fresh decoded seed and include any step spent at enrollment.
    pub fn new(
        binding: Binding,
        policy: Policy,
        profile: Profile,
        seed: &[u8],
        last_used_step: Option<u64>,
    ) -> Result<Self, Denial> {
        policy.validate(binding.tenant_id)?;
        let (algorithm, mac) = match profile.algorithm {
            Algorithm::Sha1 => (Policy::SHA1, hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY),
            Algorithm::Sha256 => (Policy::SHA256, hmac::HMAC_SHA256),
            Algorithm::Sha512 => (Policy::SHA512, hmac::HMAC_SHA512),
        };
        if policy.allowed_algorithms & algorithm == 0
            || !matches!(profile.digits, 6 | 8)
            || profile.period_secs != PERIOD
        {
            return Err(Denial::InvalidPolicy);
        }
        let latest = latest_step(step_at(i64::MAX)?)?;
        if last_used_step.is_some_and(|step| step > latest) || !(20..=64).contains(&seed.len()) {
            return Err(Denial::InvalidBinding);
        }
        let first = seed.first().ok_or(Denial::InvalidBinding)?;
        let variation = seed.iter().fold(0u8, |acc, byte| acc | (byte ^ first));
        if bool::from(variation.ct_eq(&0)) {
            return Err(Denial::InvalidBinding);
        }
        let mut failures = VecDeque::new();
        failures
            .try_reserve(MAX_FAILURES)
            .map_err(|_| Denial::Capacity)?;
        Ok(Self {
            binding,
            key: Some(hmac::Key::new(mac, seed)),
            algorithm,
            width: usize::from(profile.digits),
            terminal: Status::Active,
            held_floor: policy,
            last_now: 0,
            last_used_step,
            failures,
        })
    }

    /// Clockless server notification. A terminal lock outlives the local budget.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let strongest = self.terminal.max(live.status);
        let reason = match strongest {
            Status::Active | Status::Quarantined => return Ok(()),
            Status::Disabled => Denial::Disabled,
            Status::Revoked => Denial::Revoked,
            Status::Compromised => Denial::Compromised,
            Status::Locked => Denial::Locked,
            Status::Immutable => Denial::Immutable,
            Status::LegalHold => Denial::LegalHold,
        };
        self.terminal = strongest;
        self.key = None;
        Err(reason)
    }

    fn authorize(
        &mut self,
        binding: Binding,
        live: Live,
        actor: Actor,
        admin: Option<Admin<'_>>,
        now: i64,
    ) -> Result<u64, Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        match admin {
            Some(writer) => writer.authorize(actor, binding)?,
            None => {
                actor.require_direct_user(binding.tenant_id, binding.user_id, binding.generation)?
            }
        }
        if live.status == Status::Quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if now < 0 || now < self.last_now || now.checked_add(MAX_WINDOW_SECS).is_none() {
            return Err(Denial::InvalidClock);
        }
        let current = step_at(now)?;
        // A formerly wider window may already have consumed the next step.
        let latest = latest_step(current)?;
        let used = self.last_used_step.max(live.last_used_step);
        if used.is_some_and(|step| step > latest) {
            return Err(Denial::InvalidClock);
        }
        let cutoff = now
            .checked_sub(MAX_WINDOW_SECS)
            .ok_or(Denial::InvalidClock)?;
        self.held_floor = floor;
        self.last_now = now;
        self.last_used_step = used;
        self.failures.retain(|&at| at > cutoff);
        // A valid, nonempty policy can retire this particular enrollment.
        if floor.allowed_algorithms & self.algorithm == 0 {
            return Err(Denial::Forbidden);
        }
        Ok(current)
    }

    /// Verify and burn in one exclusive operation. Commit the returned counter
    /// under the same owner fence before releasing credentials.
    pub fn verify(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<u64, Denial> {
        self.verify_for(user.into(), live, request, now)
    }

    fn verify_for(
        &mut self,
        actor: Actor,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<u64, Denial> {
        let current = self.authorize(request.binding, live, actor, None, now)?;
        let cutoff = now
            .checked_sub(self.held_floor.window_secs)
            .ok_or(Denial::InvalidClock)?;
        if self.failures.iter().filter(|&&at| at > cutoff).count() >= self.held_floor.max_failures {
            return Err(Denial::Locked);
        }
        if let Some(step) = self.matching_step(current, request.code.as_bytes())? {
            self.last_used_step = Some(step);
            self.failures.clear();
            return Ok(step);
        }
        // Preserve the latest five failures for subsequent window increases.
        // Older ones cannot affect any supported cap.
        if self.failures.len() == MAX_FAILURES {
            self.failures.pop_front();
        }
        self.failures.push_back(now);
        Err(Denial::InvalidCode)
    }

    /// Clear only the transient failure budget, never a claim or external lock.
    pub fn reset_failures(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        binding: Binding,
        now: i64,
    ) -> Result<(), Denial> {
        self.reset_for(user.into(), admin.into(), live, binding, now)
    }

    fn reset_for(
        &mut self,
        actor: Actor,
        admin: Admin<'_>,
        live: Live,
        binding: Binding,
        now: i64,
    ) -> Result<(), Denial> {
        self.authorize(binding, live, actor, Some(admin), now)?;
        if !self.held_floor.allow_admin_reset {
            return Err(Denial::Forbidden);
        }
        self.failures.clear();
        Ok(())
    }

    fn matching_step(&self, current: u64, code: &[u8]) -> Result<Option<u64>, Denial> {
        if code.len() != self.width || !code.iter().all(u8::is_ascii_digit) {
            return Ok(None);
        }
        let key = self.key.as_ref().ok_or(Denial::InvalidBinding)?;
        self.scan_window(current, Pin::new(Sha256::digest(code)), |step| {
            code_digest(key, step, self.width)
        })
    }

    fn scan_window(
        &self,
        current: u64,
        presented: Pin,
        expected_at: impl Fn(u64) -> Result<Pin, Denial>,
    ) -> Result<Option<u64>, Denial> {
        let skew = u64::from(self.held_floor.max_skew_steps);
        let last = current.checked_add(skew).ok_or(Denial::InvalidClock)?;
        let zero = Pin::new([0; 32].into());
        let mut invalid = presented.ct_eq(&zero);
        let mut found = Choice::from(0);
        let mut matched = 0u64;
        // Scan the entire window. Spend the highest match, rejecting collisions
        // with any spent step. The Unix epoch has no preceding counter.
        for step in current.saturating_sub(skew)..=last {
            let expected = expected_at(step)?;
            let hit = expected.ct_eq(&presented);
            let fresh = self
                .last_used_step
                .map_or(Choice::from(1), |used| step.ct_gt(&used));
            invalid |= expected.ct_eq(&zero) | (hit & !fresh);
            matched = u64::conditional_select(&matched, &step, hit);
            found |= hit;
        }
        Ok(bool::from(found & !invalid).then_some(matched))
    }
}

fn step_at(now: i64) -> Result<u64, Denial> {
    Ok(u64::try_from(now).map_err(|_| Denial::InvalidClock)? / u64::from(PERIOD))
}

fn latest_step(current: u64) -> Result<u64, Denial> {
    current
        .checked_add(u64::from(MAX_SKEW))
        .ok_or(Denial::InvalidClock)
}

fn code_digest(key: &hmac::Key, step: u64, width: usize) -> Result<Pin, Denial> {
    let tag = hmac::sign(key, &step.to_be_bytes());
    let mac = tag.as_ref();
    if bool::from(mac.iter().fold(0u8, |acc, byte| acc | byte).ct_eq(&0)) {
        return Err(Denial::InvalidBinding);
    }
    // RFC 4226 dynamic truncation without secret-indexed reads.
    let offset = mac.last().ok_or(Denial::InvalidBinding)? & 0x0f;
    let mut value = 0u32;
    for (index, bytes) in (0u8..16).zip(mac.array_windows::<4>()) {
        let word = u32::from_be_bytes(*bytes) & 0x7fff_ffff;
        value = u32::conditional_select(&value, &word, index.ct_eq(&offset));
    }
    let mut buffer = [0u8; 8];
    let digits = buffer.get_mut(..width).ok_or(Denial::InvalidBinding)?;
    for digit in digits.iter_mut().rev() {
        let remainder = u8::try_from(value % 10).map_err(|_| Denial::InvalidBinding)?;
        *digit = b'0'.checked_add(remainder).ok_or(Denial::InvalidBinding)?;
        value /= 10;
    }
    Ok(Pin::new(Sha256::digest(digits)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    // RFC 6238 Appendix B and RFC 4226 Appendix D public test inputs.
    const SEED: &[u8] = b"12345678901234567890";
    const PROFILE: Profile = Profile {
        algorithm: Algorithm::Sha1,
        digits: 6,
        period_secs: 30,
    };

    fn binding() -> Binding {
        Binding::new(7, ActorId::new(2).unwrap(), Generation(3)).unwrap()
    }

    fn owner() -> Actor {
        Actor {
            domain: Some(7),
            id: binding().user_id,
            generation: Generation(3),
            direct: true,
        }
    }

    fn policy() -> Policy {
        Policy {
            allow_admin_reset: true,
            ..Policy::standard(7)
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            status: Status::Active,
            policy: Some(policy()),
            last_used_step: None,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), policy(), PROFILE, SEED, None).unwrap()
    }

    fn request(code: &str) -> Request<'_> {
        Request {
            binding: binding(),
            code,
        }
    }

    fn verify(g: &mut Guard, evidence: Live, now: i64, code: &str) -> Result<u64, Denial> {
        g.verify_for(owner(), evidence, request(code), now)
    }

    #[test]
    fn rfc6238_profiles_leading_zero_and_large_counter() {
        for (algorithm, seed, first, second, last) in [
            (Algorithm::Sha1, SEED, "94287082", "07081804", "65353130"),
            (
                Algorithm::Sha256,
                b"12345678901234567890123456789012",
                "46119246",
                "68084774",
                "77737706",
            ),
            (
                Algorithm::Sha512,
                b"1234567890123456789012345678901234567890123456789012345678901234",
                "90693936",
                "25091201",
                "47863826",
            ),
        ] {
            let profile = Profile {
                algorithm,
                digits: 8,
                ..PROFILE
            };
            let mut g = Guard::new(binding(), policy(), profile, seed, None).unwrap();
            for (now, code) in [(59, first), (1_111_111_109, second), (20_000_000_000, last)] {
                assert_eq!(
                    verify(&mut g, live(), now, code),
                    Ok(u64::try_from(now).unwrap() / 30)
                );
            }
        }
    }

    #[test]
    fn enrollment_rejects_placeholders_bad_profiles_and_unbound_owners() {
        assert_eq!(
            Guard::new(binding(), policy(), PROFILE, SEED, Some(u64::MAX)).err(),
            Some(InvalidBinding)
        );
        for (tenant, generation) in [(0, 1), (-1, 1), (1, 0)] {
            assert_eq!(
                Binding::new(tenant, owner().id, Generation(generation)).err(),
                Some(InvalidBinding)
            );
        }
        for seed in [b"".as_slice(), &[0; 20], &[7; 64], &[1; 19], &[2; 65]] {
            assert_eq!(
                Guard::new(binding(), policy(), PROFILE, seed, None).err(),
                Some(InvalidBinding)
            );
        }
        for profile in [
            Profile {
                digits: 7,
                ..PROFILE
            },
            Profile {
                period_secs: 0,
                ..PROFILE
            },
            Profile {
                period_secs: 60,
                ..PROFILE
            },
        ] {
            assert_eq!(
                Guard::new(binding(), policy(), profile, SEED, None).err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn zero_digests_and_collisions_with_spent_steps_fail_closed() {
        let mut g = guard();
        let zero = || Pin::new([0; 32].into());
        let hit = || Pin::new([1; 32].into());
        assert_eq!(g.scan_window(1, zero(), |_| Ok(zero())), Ok(None));
        assert_eq!(
            g.scan_window(1, hit(), |step| Ok(if step == 2 { zero() } else { hit() })),
            Ok(None)
        );
        assert_eq!(g.scan_window(1, hit(), |_| Ok(hit())), Ok(Some(2)));
        g.last_used_step = Some(0);
        assert_eq!(g.scan_window(1, hit(), |_| Ok(hit())), Ok(None));
    }

    #[test]
    fn symmetric_window_clips_at_epoch_and_only_advances() {
        let mut g = guard();
        assert_eq!(verify(&mut g, live(), 0, "755224"), Ok(0));
        assert_eq!(verify(&mut g, live(), 29, "359152"), Err(InvalidCode));
        assert_eq!(verify(&mut g, live(), 29, "287082"), Ok(1));
        for (now, code) in [
            (29, "287082"),
            (30, "755224"),
            (59, "287082"),
            (60, "287082"),
        ] {
            assert_eq!(verify(&mut g, live(), now, code), Err(InvalidCode));
        }
        assert_eq!(verify(&mut g, live(), 60, "359152"), Ok(2));
        assert!(g.failures.is_empty());
        let mut lagged = guard();
        assert_eq!(verify(&mut lagged, live(), 60, "755224"), Err(InvalidCode));
        assert_eq!(verify(&mut lagged, live(), 60, "287082"), Ok(1));
    }

    #[test]
    fn enrollment_and_live_claims_survive_stale_reads_and_lock_expiry() {
        let p = Policy {
            max_failures: 2,
            window_secs: 5,
            ..policy()
        };
        let mut g = Guard::new(binding(), p, PROFILE, SEED, Some(0)).unwrap();
        let mut l = Live {
            policy: Some(p),
            ..live()
        };
        assert_eq!(verify(&mut g, l, 30, "755224"), Err(InvalidCode));
        l.last_used_step = Some(2);
        assert_eq!(verify(&mut g, l, 30, "287082"), Err(InvalidCode));
        l.last_used_step = None;
        assert_eq!(verify(&mut g, l, 31, "359152"), Err(Locked));
        assert_eq!(g.last_used_step, Some(2));
        assert_eq!(verify(&mut g, l, 35, "359152"), Err(InvalidCode));
        assert_eq!(g.last_used_step, Some(2));
    }

    #[test]
    fn tightened_limits_and_flags_survive_stale_looser_snapshots() {
        let mut g = guard();
        let tight = Policy {
            allowed_algorithms: Policy::SHA1,
            max_skew_steps: 0,
            max_failures: 2,
            window_secs: 1800,
            allow_admin_reset: false,
            ..policy()
        };
        let l = Live {
            policy: Some(tight),
            ..live()
        };
        assert_eq!(verify(&mut g, l, 30, "755224"), Err(InvalidCode));
        assert_eq!(verify(&mut g, live(), 30, "359152"), Err(InvalidCode));
        assert_eq!(verify(&mut g, live(), 930, "287082"), Err(Locked));
        assert!(g.held_floor == tight);
        assert_eq!(verify(&mut g, live(), 1830, ""), Err(InvalidCode));
        assert!(g.held_floor == tight);
    }

    #[test]
    fn retiring_the_enrolled_algorithm_cannot_be_undone_by_stale_policy() {
        let mut g = guard();
        let l = Live {
            policy: Some(Policy {
                allowed_algorithms: Policy::SHA256,
                ..policy()
            }),
            ..live()
        };
        assert_eq!(verify(&mut g, l, 30, "287082"), Err(Forbidden));
        assert_eq!(verify(&mut g, live(), 30, "287082"), Err(Forbidden));
        assert_eq!(g.last_used_step, None);
    }

    #[test]
    fn disjoint_algorithms_do_not_mutate_policy_time_failures_or_claims() {
        let mut g = guard();
        let p = Policy {
            allowed_algorithms: Policy::SHA1 | Policy::SHA256,
            ..policy()
        };
        let l = Live {
            policy: Some(p),
            ..live()
        };
        assert_eq!(verify(&mut g, l, 30, "755224"), Ok(0));
        assert_eq!(verify(&mut g, l, 31, ""), Err(InvalidCode));
        let disjoint = Policy {
            allowed_algorithms: Policy::SHA512,
            max_failures: 1,
            ..p
        };
        let bad = Live {
            policy: Some(disjoint),
            last_used_step: Some(2),
            ..l
        };
        assert_eq!(verify(&mut g, bad, 100_000, "287082"), Err(InvalidPolicy));
        assert!(g.held_floor == p);
        assert_eq!((g.last_now, g.last_used_step), (31, Some(0)));
        assert_eq!(g.failures, [31]);
        assert_eq!(verify(&mut g, l, 31, "287082"), Ok(1));
    }

    #[test]
    fn invalid_policy_clock_and_impossible_claim_are_atomic() {
        let mut g = guard();
        assert_eq!(verify(&mut g, live(), 30, "755224"), Ok(0));
        let p = Policy {
            max_failures: 1,
            ..policy()
        };
        for bad in [
            None,
            Some(Policy { tenant_id: 8, ..p }),
            Some(Policy {
                max_skew_steps: 2,
                ..p
            }),
            Some(Policy {
                max_failures: 0,
                ..p
            }),
            Some(Policy {
                max_failures: 6,
                ..p
            }),
            Some(Policy {
                window_secs: 0,
                ..p
            }),
            Some(Policy {
                window_secs: 86_401,
                ..p
            }),
            Some(Policy {
                allowed_algorithms: 0,
                ..p
            }),
            Some(Policy {
                allowed_algorithms: 9,
                ..p
            }),
        ] {
            let l = Live {
                policy: bad,
                last_used_step: Some(1),
                ..live()
            };
            assert_eq!(verify(&mut g, l, 900, "invalid"), Err(InvalidPolicy));
        }
        let l = Live {
            policy: Some(p),
            ..live()
        };
        for now in [i64::MIN, -1, 29, i64::MAX - 1, i64::MAX] {
            assert_eq!(verify(&mut g, l, now, ""), Err(InvalidClock));
        }
        let impossible = Live {
            last_used_step: Some(u64::MAX),
            ..l
        };
        assert_eq!(verify(&mut g, impossible, 31, ""), Err(InvalidClock));
        assert!(g.held_floor == policy());
        assert_eq!((g.last_now, g.last_used_step), (30, Some(0)));
        assert!(g.failures.is_empty());
        assert_eq!(verify(&mut g, live(), 30, "287082"), Ok(1));
    }

    #[test]
    fn binding_precedes_observation_and_disclosure_for_both_inputs() {
        let terminal = Live {
            status: Status::Compromised,
            ..live()
        };
        for foreign in [
            Binding {
                tenant_id: 9,
                ..binding()
            },
            Binding {
                user_id: ActorId::new(9).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(9),
                ..binding()
            },
        ] {
            let mut g = guard();
            let other = Live {
                binding: foreign,
                ..terminal
            };
            let req = || Request {
                binding: foreign,
                code: "",
            };
            assert_eq!(
                g.verify_for(owner(), terminal, req(), 0),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(other), Err(InvalidBinding));
            assert_eq!(verify(&mut g, live(), 0, "755224"), Ok(0));
            assert_eq!(g.observe(terminal), Err(Compromised));
            assert_eq!(
                g.verify_for(owner(), live(), req(), -1),
                Err(InvalidBinding)
            );
            assert_eq!(verify(&mut g, other, -1, ""), Err(InvalidBinding));
            assert_eq!(g.observe(other), Err(InvalidBinding));
        }
    }

    #[test]
    fn clockless_terminal_evidence_only_escalates_even_on_denial() {
        let mut g = guard();
        let denied = Actor {
            direct: false,
            ..owner()
        };
        for (status, reason) in [
            (Status::Disabled, Disabled),
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
            (Status::Locked, Locked),
            (Status::Immutable, Immutable),
            (Status::LegalHold, LegalHold),
        ] {
            let event = Live {
                status,
                policy: None,
                ..live()
            };
            assert_eq!(
                g.verify_for(denied, event, request(""), i64::MAX),
                Err(reason)
            );
            assert_eq!(
                g.observe(Live {
                    status: Status::Disabled,
                    ..live()
                }),
                Err(reason)
            );
            assert_eq!(verify(&mut g, live(), 30, "287082"), Err(reason));
            assert!(g.key.is_none());
            assert_eq!(g.last_now, 0);
        }
    }

    #[test]
    fn only_direct_owners_can_see_quarantine_or_spend_budget() {
        let mut g = guard();
        let q = Live {
            status: Status::Quarantined,
            policy: None,
            ..live()
        };
        for actor in [
            Actor {
                id: ActorId::new(4).unwrap(),
                ..owner()
            },
            Actor {
                domain: None,
                ..owner()
            },
            Actor {
                domain: Some(8),
                ..owner()
            },
            Actor {
                generation: Generation(0),
                ..owner()
            },
            Actor {
                generation: Generation(4),
                ..owner()
            },
            Actor {
                direct: false,
                ..owner()
            },
        ] {
            for l in [
                q,
                Live {
                    status: Status::Active,
                    ..q
                },
                live(),
            ] {
                assert_eq!(g.verify_for(actor, l, request(""), -1), Err(Forbidden));
            }
        }
        assert_eq!(verify(&mut g, q, -1, ""), Err(Quarantined));
        assert_eq!(g.last_now, 0);
        assert!(g.failures.is_empty());
        assert_eq!(verify(&mut g, live(), 0, "755224"), Ok(0));
    }

    #[test]
    fn only_exact_ascii_digits_are_admitted() {
        for ch in [
            '\u{c}',
            '\u{a0}',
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
            let code = format!("{}{ch}", "7".repeat(6 - ch.len_utf8()));
            let mut g = guard();
            assert_eq!(verify(&mut g, live(), 0, &code), Err(InvalidCode));
            assert_eq!(g.failures, [0]);
        }
    }

    #[test]
    fn malformed_oversize_and_wrong_codes_share_a_local_rolling_cap() {
        let mut g = guard();
        let oversized = "7".repeat(10_000);
        for code in ["", "75522\u{c}", "755 24", &oversized, "755225"] {
            let err = verify(&mut g, live(), 0, code).unwrap_err();
            assert_eq!(format!("{err:?}"), "InvalidCode");
        }
        assert_eq!(verify(&mut g, live(), 899, "755224"), Err(Locked));
        assert_eq!(g.failures.len(), MAX_FAILURES);
        assert_eq!(verify(&mut g, live(), 900, "invalid"), Err(InvalidCode));
        assert_eq!(g.failures.len(), MAX_FAILURES);
        assert_eq!(verify(&mut g, live(), 86_400, ""), Err(InvalidCode));
        assert_eq!(g.failures, [900, 86_400]);

        let b = Binding {
            user_id: ActorId::new(6).unwrap(),
            ..binding()
        };
        let mut other = Guard::new(b, policy(), PROFILE, SEED, None).unwrap();
        let actor = Actor {
            id: b.user_id,
            ..owner()
        };
        let l = Live {
            binding: b,
            ..live()
        };
        let req = Request {
            binding: b,
            code: "755224",
        };
        assert_eq!(other.verify_for(actor, l, req, 0), Ok(0));
        assert_eq!(g.last_used_step, None);
    }

    #[test]
    fn a_longer_window_counts_recent_failures_after_a_short_window_expired() {
        let p = Policy {
            window_secs: 1,
            ..policy()
        };
        let mut g = Guard::new(binding(), p, PROFILE, SEED, None).unwrap();
        let short = Live {
            policy: Some(p),
            ..live()
        };
        for now in 0..10 {
            assert_eq!(verify(&mut g, short, now, ""), Err(InvalidCode));
        }
        assert_eq!(g.failures, [5, 6, 7, 8, 9]);
        assert_eq!(verify(&mut g, live(), 10, "755224"), Err(Locked));
        assert_eq!(verify(&mut g, short, 11, "755224"), Err(Locked));
    }

    fn operator() -> Actor {
        Actor {
            id: ActorId::new(8).unwrap(),
            generation: Generation(12),
            ..owner()
        }
    }

    fn admin<'a>(classes: &'a BTreeSet<String>, permissions: &'a BTreeSet<String>) -> Admin<'a> {
        Admin {
            id: operator().id,
            generation: operator().generation,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(classes),
            permissions,
        }
    }

    #[test]
    fn reset_uses_the_admin_session_and_preserves_claims_and_restrictions() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let perms = BTreeSet::from(["identity.write".to_owned()]);
        let a = admin(&classes, &perms);
        let mut g = guard();
        let p = Policy {
            max_failures: 1,
            ..policy()
        };
        let l = Live {
            policy: Some(p),
            ..live()
        };
        assert_eq!(verify(&mut g, l, 30, "287082"), Ok(1));
        assert_eq!(verify(&mut g, l, 30, ""), Err(InvalidCode));
        assert_eq!(verify(&mut g, l, 30, "359152"), Err(Locked));
        assert_ne!(operator().generation, binding().generation);
        assert_eq!(g.reset_for(operator(), a, live(), binding(), 30), Ok(()));
        assert_eq!(verify(&mut g, live(), 30, "287082"), Err(InvalidCode));
        assert_eq!(verify(&mut g, live(), 30, "359152"), Err(Locked));
        let no_reset = Live {
            policy: Some(Policy::standard(7)),
            ..l
        };
        for evidence in [no_reset, live()] {
            assert_eq!(
                g.reset_for(operator(), a, evidence, binding(), 30),
                Err(Forbidden)
            );
        }
        assert_eq!(g.failures, [30]);
        let locked = Live {
            status: Status::Locked,
            ..l
        };
        assert_eq!(
            g.reset_for(operator(), a, locked, binding(), 31),
            Err(Locked)
        );
        assert_eq!(g.reset_for(operator(), a, l, binding(), 1000), Err(Locked));
    }

    #[test]
    fn reset_requires_exact_tenant_security_authority_before_quarantine_or_policy() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(
            canonical,
            SECURITY_PERMISSIONS
                .iter()
                .copied()
                .map(String::from)
                .collect()
        );
        let classes = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let a = admin(&classes, &canonical);
        assert_eq!(a.authorize(operator(), binding()), Ok(()));
        let zero = Admin {
            generation: Generation(0),
            ..a
        };
        assert_eq!(
            zero.authorize(
                Actor {
                    generation: Generation(0),
                    ..operator()
                },
                binding()
            ),
            Err(Forbidden)
        );
        let self_reset = Admin {
            id: owner().id,
            generation: owner().generation,
            ..a
        };
        assert_eq!(self_reset.authorize(owner(), binding()), Err(Forbidden));
        let mut g = guard();
        let q = Live {
            status: Status::Quarantined,
            policy: None,
            ..live()
        };
        for bad in [
            Admin {
                admin_scope: None,
                ..a
            },
            Admin {
                admin_scope: Some(8),
                ..a
            },
            Admin {
                unconfined: false,
                ..a
            },
            Admin { global: true, ..a },
            Admin { roles: 0, ..a },
            Admin { roles: 2, ..a },
            Admin { classes: None, ..a },
            Admin {
                classes: Some(&mixed),
                ..a
            },
            Admin {
                generation: binding().generation,
                ..a
            },
            Admin {
                id: binding().user_id,
                ..a
            },
        ] {
            assert_eq!(
                g.reset_for(operator(), bad, q, binding(), -1),
                Err(Forbidden)
            );
        }
        for actor in [
            Actor {
                domain: None,
                ..operator()
            },
            Actor {
                domain: Some(8),
                ..operator()
            },
            Actor {
                direct: false,
                ..operator()
            },
            Actor {
                generation: Generation(0),
                ..operator()
            },
        ] {
            assert_eq!(g.reset_for(actor, a, q, binding(), -1), Err(Forbidden));
        }
        for permissions in [
            BTreeSet::from(["users.read".to_owned()]),
            BTreeSet::from(["identity.write".to_owned(), "users.impersonate".to_owned()]),
            BTreeSet::from(["identity.write".to_owned(), "users.create".to_owned()]),
            BTreeSet::from(["identity.write".to_owned(), "unknown".to_owned()]),
        ] {
            assert_eq!(
                admin(&classes, &permissions).authorize(operator(), binding()),
                Err(Forbidden)
            );
        }
        assert_eq!(
            g.reset_for(operator(), a, q, binding(), -1),
            Err(Quarantined)
        );
        assert_eq!(g.last_now, 0);
    }
}
