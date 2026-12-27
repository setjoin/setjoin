//! Keep one fixed-size guard per verified device generation. Serialize lifecycle
//! events, policy changes and access checks. Restore the strongest requirements,
//! clock, attestation history and fences from durable authority on restart or
//! require re-enrollment. Never allocate a fresh guard on a retry.
//!
//! Supply server-resolved snapshots and independently verified attestations.
//! Only a successful evaluation passes this gate. The host owns persistence,
//! audit and the remaining conditional access checks.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_ATTEST_AGE_SECS: i64 = crate::device_trust_floor_guard::MAX_ATTESTATION_TTL_SECS;
pub const MAX_PATCH_AGE_SECS: i64 = 365 * 86_400;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub device_id: i64,
    pub generation: Generation,
}

/// Declaration order is the trust order. Missing evidence has no level.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum TrustLevel {
    Unmanaged,
    Registered,
    Compliant,
    HardwareAttested,
}

/// Effective requirements for this enrollment. Use positive, numerically
/// ordered build numbers from the same OS lineage. Both ages are exclusive
/// lifetimes in seconds, measured from the original evidence.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    pub min_trust: TrustLevel,
    pub min_os_build: u64,
    pub max_attest_age_secs: i64,
    pub max_patch_age_secs: i64,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if self.binding != ceiling.binding
            || self.min_trust < ceiling.min_trust
            || self.min_os_build < ceiling.min_os_build
            || !(1..=ceiling.max_attest_age_secs).contains(&self.max_attest_age_secs)
            || !(1..=ceiling.max_patch_age_secs).contains(&self.max_patch_age_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn stricter(self, other: Self) -> Self {
        Self {
            min_trust: self.min_trust.max(other.min_trust),
            min_os_build: self.min_os_build.max(other.min_os_build),
            max_attest_age_secs: self.max_attest_age_secs.min(other.max_attest_age_secs),
            max_patch_age_secs: self.max_patch_age_secs.min(other.max_patch_age_secs),
            ..self
        }
    }
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Unknown,
}

/// Report terminal flags independently, including during a policy outage.
/// A completed wipe also sets wipe_pending. Use None for an incomplete read.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub wipe_pending: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub state: State,
    pub policy: Option<Policy>,
}

/// Verified claims for one device. All timestamps are Unix seconds.
#[derive(Clone, Copy)]
pub struct Attestation {
    pub binding: Binding,
    pub trust: TrustLevel,
    pub os_build: u64,
    /// Security patch release time, independent of installation and renewal.
    pub patch_at: i64,
    pub attested_at: i64,
}

impl Attestation {
    fn ages(self, last_attested_at: i64, now: i64) -> Result<(i64, i64), Denial> {
        if self.os_build == 0
            || !(last_attested_at..=now).contains(&self.attested_at)
            || !(0..=self.attested_at).contains(&self.patch_at)
        {
            return Err(Denial::InvalidAttestation);
        }
        let age = |at| now.checked_sub(at).ok_or(Denial::InvalidClock);
        Ok((age(self.attested_at)?, age(self.patch_at)?))
    }
}

/// Fixed internal reasons only. Return a uniform refusal to clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    WipePending,
    Compromised,
    Revoked,
    InvalidClock,
    InvalidPolicy,
    Downgrade,
    InvalidAttestation,
    StaleAttestation,
    StalePatch,
    BelowTrustFloor,
    BelowOsFloor,
}

#[derive(Clone, Copy)]
struct User {
    domain: Option<i64>,
    actor: ActorId,
    generation: Generation,
    direct: bool,
}

impl From<&UserPrincipal> for User {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            actor: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl User {
    fn require_direct_user(
        self,
        tenant: i64,
        actor: ActorId,
        generation: Generation,
    ) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.actor != actor
            || self.generation == Generation(0)
            || self.generation != generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Security column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. The parity test checks this mirror against the whole table.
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

struct Authority<'a> {
    actor: ActorId,
    generation: Generation,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn authorize(
        &self,
        writer: User,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        writer.require_direct_user(tenant, self.actor, self.generation)?;
        let expected = "security";
        let [write] = crate::POLICY_WRITE;
        if writer.actor == binding.user_id
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !(1..=256).contains(&self.roles)
            || !self.unconfined
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(write)
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            // Another role may supply unconfined reach without CA write.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::POLICY_WRITE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct CaDeviceTrustFloorGuard {
    ceiling: Policy,
    policy_floor: Policy,
    attested_trust: TrustLevel,
    attested_os_build: u64,
    last_now: i64,
    last_attested_at: i64,
    terminal: Option<Denial>,
}

impl CaDeviceTrustFloorGuard {
    /// Pin the approved enrollment limits independently of live policy reads.
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.device_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(Policy {
            binding,
            min_trust: TrustLevel::Unmanaged,
            min_os_build: 1,
            max_attest_age_secs: MAX_ATTEST_AGE_SECS,
            max_patch_age_secs: MAX_PATCH_AGE_SECS,
        })?;
        Ok(Self {
            ceiling,
            policy_floor: ceiling,
            attested_trust: ceiling.min_trust,
            attested_os_build: ceiling.min_os_build,
            last_now: 0,
            last_attested_at: 0,
            terminal: None,
        })
    }

    /// Clockless authoritative delivery. A stronger stop supersedes a weaker
    /// one. Success here gives no authorization.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.ceiling.binding {
            return Err(Denial::BindingMismatch);
        }
        let reason = if live.wipe_pending || self.terminal == Some(Denial::WipePending) {
            Denial::WipePending
        } else if live.compromised || self.terminal == Some(Denial::Compromised) {
            Denial::Compromised
        } else if live.revoked || self.terminal == Some(Denial::Revoked) {
            Denial::Revoked
        } else {
            return match live.state {
                State::Active => Ok(()),
                State::Unknown | State::Quarantined => Err(Denial::Forbidden),
            };
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn current_floor(
        &mut self,
        live: Live,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Policy, Denial> {
        self.observe(live)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        authorize(live.binding)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        Ok(self.policy_floor.stricter(policy))
    }

    /// Admit only tightening changes from a separate security administrator.
    /// Supply both sealed principals from the same administrative request.
    pub fn write(
        &mut self,
        writer: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        proposed: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        self.write_for(live, proposed, now, |binding| {
            Authority {
                actor: admin.actor(),
                generation: admin.generation(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .authorize(writer.into(), binding, |keys| admin.global_any(keys))
        })
    }

    fn write_for(
        &mut self,
        live: Live,
        proposed: Policy,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        let floor = self.current_floor(live, now, authorize)?;
        proposed.validate(self.ceiling)?;
        if floor.stricter(proposed) != proposed {
            return Err(Denial::Downgrade);
        }
        self.policy_floor = proposed;
        self.last_now = now;
        Ok(())
    }

    /// Use None for absent, incomplete or unverifiable attestation. Even
    /// Unmanaged requires fresh evidence for the build and patch checks.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        proof: Option<Attestation>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(user, live, proof, now)
    }

    fn check(
        &mut self,
        user: impl Into<User>,
        live: Live,
        proof: Option<Attestation>,
        now: i64,
    ) -> Result<(), Denial> {
        let floor = self.current_floor(live, now, |b| {
            user.into()
                .require_direct_user(b.tenant_id, b.user_id, b.generation)
        })?;
        let evidence = proof
            .map(|p| {
                if p.binding != live.binding {
                    return Err(Denial::BindingMismatch);
                }
                let (attest_age, patch_age) = p.ages(self.last_attested_at, now)?;
                Ok((p, attest_age, patch_age))
            })
            .transpose()?;

        // An authorized tightening and trusted clock survive failed checks.
        // Keep device anti-rollback high-water marks separate from policy_floor
        // so normal up-to-date attestations never wedge subsequent writes.
        self.policy_floor = floor;
        self.last_now = now;
        let (proof, attest_age, patch_age) = evidence.ok_or(Denial::InvalidAttestation)?;
        // A newer verified report of a downgrade supersedes older proofs,
        // even when that older proof would still be within its age window.
        self.last_attested_at = proof.attested_at;
        if attest_age >= floor.max_attest_age_secs {
            return Err(Denial::StaleAttestation);
        }
        if patch_age >= floor.max_patch_age_secs {
            return Err(Denial::StalePatch);
        }
        if proof.trust < floor.min_trust.max(self.attested_trust) {
            return Err(Denial::BelowTrustFloor);
        }
        if proof.os_build < floor.min_os_build.max(self.attested_os_build) {
            return Err(Denial::BelowOsFloor);
        }
        self.attested_trust = self.attested_trust.max(proof.trust);
        self.attested_os_build = self.attested_os_build.max(proof.os_build);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use TrustLevel::*;

    fn fixture() -> (CaDeviceTrustFloorGuard, User, Live, Policy, Attestation) {
        let binding = Binding {
            tenant_id: 11,
            user_id: ActorId::new(22).unwrap(),
            device_id: 33,
            generation: Generation(4),
        };
        let user = User {
            domain: Some(binding.tenant_id),
            actor: binding.user_id,
            generation: binding.generation,
            direct: true,
        };
        let policy = Policy {
            binding,
            min_trust: Unmanaged,
            min_os_build: 10,
            max_attest_age_secs: 60,
            max_patch_age_secs: 100,
        };
        let live = Live {
            binding,
            wipe_pending: false,
            compromised: false,
            revoked: false,
            state: State::Active,
            policy: Some(policy),
        };
        let proof = Attestation {
            binding,
            trust: Registered,
            os_build: 11,
            patch_at: 90,
            attested_at: 100,
        };
        (
            CaDeviceTrustFloorGuard::new(binding, policy).unwrap(),
            user,
            live,
            policy,
            proof,
        )
    }

    #[test]
    fn reject_invalid_enrollments_and_unbounded_ceilings() {
        let (_, _, live, policy, _) = fixture();
        let b = live.binding;
        for binding in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: -1, ..b },
            Binding { device_id: 0, ..b },
            Binding { device_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                CaDeviceTrustFloorGuard::new(binding, Policy { binding, ..policy }),
                Err(BindingMismatch)
            ));
        }
        for bad in [
            Policy {
                min_os_build: 0,
                ..policy
            },
            Policy {
                max_attest_age_secs: MAX_ATTEST_AGE_SECS + 1,
                ..policy
            },
            Policy {
                max_patch_age_secs: MAX_PATCH_AGE_SECS + 1,
                ..policy
            },
        ] {
            assert!(matches!(
                CaDeviceTrustFloorGuard::new(b, bad),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn foreign_evidence_cannot_set_or_probe_history() {
        let (mut guard, user, live, policy, proof) = fixture();
        let b = live.binding;
        for binding in [
            Binding { tenant_id: 12, ..b },
            Binding {
                user_id: ActorId::new(23).unwrap(),
                ..b
            },
            Binding { device_id: 34, ..b },
            Binding {
                generation: Generation(5),
                ..b
            },
        ] {
            let event = Live {
                binding,
                wipe_pending: true,
                ..live
            };
            assert_eq!(guard.observe(event), Err(BindingMismatch));
            let foreign = Attestation { binding, ..proof };
            assert_eq!(
                guard.check(user, live, Some(foreign), 150),
                Err(BindingMismatch)
            );
            let other = Policy { binding, ..policy };
            let mut sibling = CaDeviceTrustFloorGuard::new(binding, other).unwrap();
            assert_eq!(sibling.observe(event), Err(WipePending));
            assert_eq!(sibling.check(user, live, None, -1), Err(BindingMismatch));
        }
        assert_eq!(guard.check(user, live, Some(proof), 100), Ok(()));
    }

    #[test]
    fn terminal_priority_survives_bad_principals_clocks_and_policy_outages() {
        let (_, user, live, policy, _) = fixture();
        let outage = Live {
            state: State::Quarantined,
            policy: None,
            ..live
        };
        let revoked = Live {
            revoked: true,
            ..outage
        };
        let compromised = Live {
            compromised: true,
            ..revoked
        };
        let wipe = Live {
            wipe_pending: true,
            ..compromised
        };
        let indirect = User {
            direct: false,
            ..user
        };
        for (event, reason) in [
            (revoked, Revoked),
            (compromised, Compromised),
            (wipe, WipePending),
        ] {
            let (mut guard, ..) = fixture();
            assert_eq!(guard.check(indirect, event, None, i64::MAX), Err(reason));
            assert_eq!(guard.observe(outage), Err(reason));
            assert_eq!(guard.check(user, live, None, -1), Err(reason));
            let (mut guard, ..) = fixture();
            assert_eq!(
                guard.write_for(event, policy, -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(guard.observe(live), Err(reason));
        }
        let (mut guard, ..) = fixture();
        assert_eq!(guard.observe(revoked), Err(Revoked));
        assert_eq!(guard.observe(compromised), Err(Compromised));
        assert_eq!(guard.observe(revoked), Err(Compromised));
        assert_eq!(guard.observe(wipe), Err(WipePending));
        assert_eq!(guard.observe(compromised), Err(WipePending));
    }

    #[test]
    fn ineligible_users_and_transient_states_do_not_mutate_history() {
        let (mut guard, user, live, policy, proof) = fixture();
        let strict = Live {
            policy: Some(Policy {
                min_trust: HardwareAttested,
                ..policy
            }),
            ..live
        };
        for bad in [
            User {
                direct: false,
                ..user
            },
            User {
                actor: ActorId::new(77).unwrap(),
                ..user
            },
            User {
                generation: Generation(0),
                ..user
            },
            User {
                generation: Generation(5),
                ..user
            },
            User {
                domain: None,
                ..user
            },
            User {
                domain: Some(12),
                ..user
            },
        ] {
            assert_eq!(guard.check(bad, strict, Some(proof), 150), Err(Forbidden));
        }
        for state in [State::Unknown, State::Quarantined] {
            assert_eq!(
                guard.check(user, Live { state, ..strict }, Some(proof), 150),
                Err(Forbidden)
            );
        }
        assert_eq!(guard.check(user, live, Some(proof), 100), Ok(()));
    }

    #[test]
    fn invalid_live_or_proposed_policy_and_extreme_clocks_cannot_poison_state() {
        let (mut guard, user, live, policy, proof) = fixture();
        let high = Policy {
            min_trust: HardwareAttested,
            min_os_build: 99,
            ..policy
        };
        let strict = Live {
            policy: Some(high),
            ..live
        };
        for now in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(guard.check(user, strict, None, now), Err(InvalidClock));
            assert_eq!(
                guard.write_for(strict, high, now, |_| Ok(())),
                Err(InvalidClock)
            );
        }
        let foreign = Binding {
            tenant_id: 12,
            ..live.binding
        };
        for bad in [
            Policy {
                binding: foreign,
                ..high
            },
            Policy {
                min_os_build: 9,
                ..high
            },
            Policy {
                max_attest_age_secs: -1,
                ..high
            },
            Policy {
                max_attest_age_secs: 0,
                ..high
            },
            Policy {
                max_attest_age_secs: 61,
                ..high
            },
            Policy {
                max_attest_age_secs: i64::MAX,
                ..high
            },
            Policy {
                max_patch_age_secs: 0,
                ..high
            },
            Policy {
                max_patch_age_secs: 101,
                ..high
            },
            Policy {
                max_patch_age_secs: i64::MAX,
                ..high
            },
        ] {
            let invalid = Live {
                policy: Some(bad),
                ..live
            };
            assert_eq!(
                guard.check(user, invalid, Some(proof), 150),
                Err(InvalidPolicy)
            );
            assert_eq!(
                guard.write_for(invalid, high, 150, |_| Ok(())),
                Err(InvalidPolicy)
            );
            assert_eq!(
                guard.write_for(strict, bad, 150, |_| Ok(())),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            guard.check(
                user,
                Live {
                    policy: None,
                    ..live
                },
                None,
                150
            ),
            Err(InvalidPolicy)
        );
        assert!(guard.policy_floor == policy);
        assert_eq!(guard.last_now, 0);
        assert_eq!(guard.check(user, live, Some(proof), 100), Ok(()));
    }

    #[test]
    fn age_windows_are_independent_and_renewal_does_not_refresh_patch_age() {
        let (mut guard, user, live, _, proof) = fixture();
        assert_eq!(guard.check(user, live, Some(proof), 159), Ok(()));
        assert_eq!(
            guard.check(user, live, Some(proof), 160),
            Err(StaleAttestation)
        );
        assert_eq!(guard.check(user, live, Some(proof), 159), Err(InvalidClock));
        let renewed = Attestation {
            attested_at: 189,
            ..proof
        };
        assert_eq!(guard.check(user, live, Some(renewed), 189), Ok(()));
        assert_eq!(guard.check(user, live, Some(renewed), 190), Err(StalePatch));
        let patched = Attestation {
            patch_at: 190,
            attested_at: 190,
            ..proof
        };
        assert_eq!(guard.check(user, live, Some(patched), 190), Ok(()));
    }

    #[test]
    fn one_second_windows_accept_the_anchor_including_epoch_zero() {
        let (mut guard, user, live, policy, proof) = fixture();
        let minimum = Policy {
            max_attest_age_secs: 1,
            max_patch_age_secs: 1,
            ..policy
        };
        let tight = Live {
            policy: Some(minimum),
            ..live
        };
        for at in [0, MAX_UNIX_SECONDS] {
            let current = Attestation {
                attested_at: at,
                patch_at: at,
                ..proof
            };
            assert_eq!(guard.check(user, tight, Some(current), at), Ok(()));
        }
    }

    #[test]
    fn reject_missing_malformed_future_and_rolled_back_attestations() {
        let (mut guard, user, live, _, proof) = fixture();
        assert_eq!(guard.check(user, live, None, 100), Err(InvalidAttestation));
        assert_eq!(guard.check(user, live, Some(proof), 100), Ok(()));
        let high = Attestation {
            os_build: u64::MAX,
            trust: HardwareAttested,
            ..proof
        };
        for bad in [
            Attestation {
                os_build: 0,
                ..high
            },
            Attestation {
                patch_at: -1,
                ..high
            },
            Attestation {
                patch_at: 101,
                ..high
            },
            Attestation {
                attested_at: i64::MIN,
                ..high
            },
            Attestation {
                attested_at: 99,
                ..high
            },
            Attestation {
                attested_at: 102,
                ..high
            },
            Attestation {
                attested_at: i64::MAX,
                ..high
            },
        ] {
            assert_eq!(
                guard.check(user, live, Some(bad), 101),
                Err(InvalidAttestation)
            );
        }
        assert_eq!(guard.check(user, live, Some(proof), 100), Ok(()));
    }

    #[test]
    fn trust_and_build_cannot_trade_off_or_regress() {
        let (mut guard, user, live, _, proof) = fixture();
        for trust in [Unmanaged, Registered, Compliant, HardwareAttested] {
            let admitted = Attestation { trust, ..proof };
            assert_eq!(guard.check(user, live, Some(admitted), 100), Ok(()));
            for lower in [Unmanaged, Registered, Compliant]
                .into_iter()
                .take_while(|level| *level != trust)
            {
                let bad = Attestation {
                    trust: lower,
                    os_build: 99,
                    ..proof
                };
                assert_eq!(
                    guard.check(user, live, Some(bad), 100),
                    Err(BelowTrustFloor)
                );
            }
        }
        let upgraded = Attestation {
            trust: HardwareAttested,
            os_build: 20,
            ..proof
        };
        assert_eq!(guard.check(user, live, Some(upgraded), 100), Ok(()));
        let rollback = Attestation {
            os_build: 19,
            attested_at: 101,
            ..upgraded
        };
        assert_eq!(
            guard.check(user, live, Some(rollback), 101),
            Err(BelowOsFloor)
        );
        assert_eq!(
            guard.check(user, live, Some(upgraded), 101),
            Err(InvalidAttestation)
        );
        let repaired = Attestation {
            attested_at: 102,
            ..upgraded
        };
        assert_eq!(guard.check(user, live, Some(repaired), 102), Ok(()));
    }

    #[test]
    fn tightening_survives_missing_evidence_and_later_relaxation() {
        let (mut guard, user, live, policy, proof) = fixture();
        let strict = Policy {
            min_trust: Compliant,
            max_attest_age_secs: 10,
            ..policy
        };
        let changed = Live {
            policy: Some(strict),
            ..live
        };
        assert_eq!(
            guard.check(user, changed, None, 100),
            Err(InvalidAttestation)
        );
        assert_eq!(
            guard.check(user, live, Some(proof), 100),
            Err(BelowTrustFloor)
        );
        let compliant = Attestation {
            trust: Compliant,
            ..proof
        };
        assert_eq!(guard.check(user, live, Some(compliant), 109), Ok(()));
        assert_eq!(
            guard.check(user, live, Some(compliant), 110),
            Err(StaleAttestation)
        );
    }

    #[test]
    fn security_permissions_match_the_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "security"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn writers_need_enforced_security_class_exact_permissions_and_scoped_reach() {
        let (_, target, live, _, _) = fixture();
        let b = live.binding;
        let writer = User {
            actor: ActorId::new(55).unwrap(),
            ..target
        };
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["access.policy_write".into(), "users.read".into()]);
        let auth = Authority {
            actor: writer.actor,
            generation: writer.generation,
            admin_scope: Some(b.tenant_id),
            roles: 1,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(auth.authorize(writer, b, |_| false), Ok(()));
        for wrong in [
            None,
            Some(BTreeSet::new()),
            Some(BTreeSet::from(["Security".into()])),
            Some(BTreeSet::from(["audit".into()])),
            Some(BTreeSet::from(["security".into(), "system".into()])),
        ] {
            let bad = Authority {
                classes: wrong.as_ref(),
                ..auth
            };
            assert_eq!(bad.authorize(writer, b, |_| true), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "users.create",
            "audit.read",
            "access.policy_write.x",
            "*",
        ] {
            let mut mixed = permissions.clone();
            mixed.insert(extra.into());
            let bad = Authority {
                permissions: &mixed,
                ..auth
            };
            assert_eq!(bad.authorize(writer, b, |_| true), Err(Forbidden));
        }
        let read = BTreeSet::from(["access.policy_read".into()]);
        for bad in [
            Authority {
                permissions: &read,
                ..auth
            },
            Authority {
                admin_scope: Some(12),
                ..auth
            },
            Authority { roles: 0, ..auth },
            Authority { roles: 257, ..auth },
            Authority {
                unconfined: false,
                ..auth
            },
            Authority {
                generation: Generation(0),
                ..auth
            },
            Authority {
                actor: target.actor,
                ..auth
            },
        ] {
            assert_eq!(bad.authorize(writer, b, |_| true), Err(Forbidden));
        }
        assert_eq!(
            auth.authorize(
                writer,
                Binding {
                    user_id: writer.actor,
                    ..b
                },
                |_| true
            ),
            Err(Forbidden)
        );
        for broad in [
            Authority { roles: 2, ..auth },
            Authority {
                admin_scope: None,
                ..auth
            },
        ] {
            assert_eq!(broad.authorize(writer, b, |_| false), Err(Forbidden));
            assert_eq!(
                broad.authorize(writer, b, |keys| keys == ["access.policy_write"]),
                Ok(())
            );
        }
    }

    #[test]
    fn writes_must_preserve_every_held_requirement() {
        let (mut guard, user, live, policy, proof) = fixture();
        let strict = Policy {
            min_trust: Compliant,
            min_os_build: 12,
            max_attest_age_secs: 30,
            max_patch_age_secs: 50,
            ..policy
        };
        assert_eq!(
            guard.write_for(live, strict, 150, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert!(guard.policy_floor == policy);
        assert_eq!(guard.write_for(live, strict, 100, |_| Ok(())), Ok(()));
        for weaker in [
            Policy {
                min_trust: Registered,
                ..strict
            },
            Policy {
                min_os_build: 11,
                ..strict
            },
            Policy {
                max_attest_age_secs: 31,
                ..strict
            },
            Policy {
                max_patch_age_secs: 51,
                ..strict
            },
        ] {
            assert_eq!(
                guard.write_for(live, weaker, 150, |_| Ok(())),
                Err(Downgrade)
            );
        }
        let compliant = Attestation {
            trust: Compliant,
            ..proof
        };
        assert_eq!(
            guard.check(user, live, Some(compliant), 100),
            Err(BelowOsFloor)
        );
        let updated = Attestation {
            os_build: 12,
            ..compliant
        };
        assert_eq!(guard.check(user, live, Some(updated), 100), Ok(()));
    }

    #[test]
    fn attested_high_water_marks_do_not_wedge_policy_tightening_writes() {
        let (mut guard, user, live, policy, proof) = fixture();
        let higher = Attestation {
            trust: HardwareAttested,
            os_build: 20,
            ..proof
        };
        assert_eq!(guard.check(user, live, Some(higher), 100), Ok(()));
        let tighter = Policy {
            max_attest_age_secs: 30,
            ..policy
        };
        assert_eq!(guard.write_for(live, tighter, 100, |_| Ok(())), Ok(()));
        let rollback = Attestation {
            trust: Compliant,
            os_build: 20,
            ..proof
        };
        assert_eq!(
            guard.check(user, live, Some(rollback), 100),
            Err(BelowTrustFloor)
        );
        let os_rollback = Attestation {
            trust: HardwareAttested,
            os_build: 19,
            ..proof
        };
        assert_eq!(
            guard.check(user, live, Some(os_rollback), 100),
            Err(BelowOsFloor)
        );
    }
}
