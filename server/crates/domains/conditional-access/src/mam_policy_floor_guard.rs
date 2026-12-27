//! One fixed-size guard per verified app enrollment. Serialize observations,
//! writes and checks. Restore the strongest policy, clock and terminal evidence
//! from durable authority before serving after restart. Never reset on retry.
//!
//! Supply fresh server-resolved snapshots, never client claims. A successful
//! write admits only the proposed change. The reducer owns persistence,
//! reauthorization and audit. This guard never dispatches a wipe.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799; // End of year 9999.
const WRITE: [&str; 2] = ["mam.write", "access.policy_write"];
pub const MAX_OFFLINE_GRACE_SECS: i64 = 86_400;
pub const MIN_PIN_LENGTH: u32 = 4;
pub const MAX_PIN_LENGTH: u32 = 16;

/// Numeric major, minor, patch and build. The major version must be positive.
/// Zero-pad omitted trailing components and reject overflow during decoding.
pub type Version = [u32; 4];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub device_id: i64,
    pub app_id: i64,
    pub generation: Generation,
}

/// Resolve the effective policy for this exact enrollment. Both protection
/// flags are mandatory. PIN length follows the device policy range of 4–16.
/// Offline grace is 1–86,400 seconds with an exclusive expiry.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    pub min_os_version: Version,
    pub min_app_version: Version,
    pub require_encryption: bool,
    pub require_pin: bool,
    pub min_pin_length: u32,
    pub offline_grace_secs: i64,
}

impl Policy {
    fn validate(self, binding: Binding) -> Result<(), Denial> {
        if self.binding != binding
            || self.min_os_version < [1, 0, 0, 0]
            || self.min_app_version < [1, 0, 0, 0]
            || !self.require_encryption
            || !self.require_pin
            || !(MIN_PIN_LENGTH..=MAX_PIN_LENGTH).contains(&self.min_pin_length)
            || !(1..=MAX_OFFLINE_GRACE_SECS).contains(&self.offline_grace_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    // Only combine validated policies. A gain in one dimension cannot
    // compensate for a loss in another.
    fn stricter(self, other: Self) -> Self {
        Self {
            min_os_version: self.min_os_version.max(other.min_os_version),
            min_app_version: self.min_app_version.max(other.min_app_version),
            min_pin_length: self.min_pin_length.max(other.min_pin_length),
            offline_grace_secs: self.offline_grace_secs.min(other.offline_grace_secs),
            ..self
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Unknown,
    /// Includes a pending selective wipe, even before acknowledgement.
    SelectiveWipe,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    /// None on a missing or incomplete policy read. Still deliver known stops.
    pub policy: Option<Policy>,
}

/// Verified facts only. Never pass the PIN or application contents.
#[derive(Clone, Copy)]
pub struct Posture {
    pub binding: Binding,
    pub os_version: Version,
    pub app_version: Version,
    pub encrypted: bool,
    /// Zero when no PIN is enabled.
    pub pin_length: u32,
    /// Last successful online verification in Unix seconds. Offline checks
    /// cannot refresh this anchor.
    pub last_online_at: i64,
}

impl Posture {
    fn with_expiry(self, binding: Binding, grace: i64, now: i64) -> Result<(Self, i64), Denial> {
        if self.binding != binding {
            return Err(Denial::BindingMismatch);
        }
        if !(0..=now).contains(&self.last_online_at) {
            return Err(Denial::InvalidEvidence);
        }
        let expiry = self
            .last_online_at
            .checked_add(grace)
            .ok_or(Denial::InvalidClock)?;
        Ok((self, expiry))
    }
}

/// Fixed internal codes only. Give clients a uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Fenced,
    Forbidden,
    InvalidClock,
    UnknownState,
    InvalidPolicy,
    Downgrade,
    InvalidEvidence,
    OfflineExpired,
    BelowOsFloor,
    BelowAppFloor,
    EncryptionRequired,
    PinRequired,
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

struct Writer<'a> {
    user: User,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    enforced_classes: Option<&'a BTreeSet<String>>,
}

impl Writer<'_> {
    fn authorize(
        self,
        tenant: i64,
        allows_any: impl FnOnce(&[&str]) -> bool,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        self.user
            .require_direct_user(tenant, self.admin.0, self.admin.1)?;
        let classes = self.enforced_classes.ok_or(Denial::Forbidden)?;
        if self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || classes.len() != 1
            || !classes.contains("security")
            || !allows_any(&WRITE)
        {
            return Err(Denial::Forbidden);
        }
        // Only a single unconfined tenant role proves reach without
        // consulting the permission-specific global grant.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&WRITE) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct MamPolicyFloorGuard {
    binding: Binding,
    held_floor: Option<Policy>,
    last_now: i64,
    fenced: bool,
}

impl MamPolicyFloorGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.device_id <= 0
            || binding.app_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            held_floor: None,
            last_now: 0,
            fenced: false,
        })
    }

    /// Accept authoritative events even without a principal, clock or policy.
    /// Success here grants no access.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if self.fenced {
            return Err(Denial::Fenced);
        }
        match state {
            State::SelectiveWipe | State::Revoked | State::Compromised => {
                self.fenced = true;
                Err(Denial::Fenced)
            }
            State::Active => Ok(()),
            State::Unknown => Err(Denial::UnknownState),
        }
    }

    fn current_floor(
        &mut self,
        live: Live,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Policy, Denial> {
        self.observe(live.binding, live.state)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.binding)?;
        authorize(self.binding)?;
        Ok(self.held_floor.map_or(policy, |held| held.stricter(policy)))
    }

    /// The writer and admin must be sealed principals from the same request.
    /// The binding names the independently resolved target, not the writer.
    pub fn write(
        &mut self,
        writer: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        proposed: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        self.write_for(live, proposed, now, |tenant| {
            Writer {
                user: writer.into(),
                admin: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            }
            .authorize(
                tenant,
                |keys| admin.allows_any(keys),
                |keys| admin.global_any(keys),
            )
        })
    }

    fn write_for(
        &mut self,
        live: Live,
        proposed: Policy,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        let floor = self.current_floor(live, now, |binding| {
            proposed.validate(binding)?;
            authorize(binding.tenant_id)
        })?;
        if floor.stricter(proposed) != proposed {
            return Err(Denial::Downgrade);
        }
        self.held_floor = Some(proposed);
        self.last_now = now;
        Ok(())
    }

    /// Only Ok passes this gate. Use None for missing or unverifiable posture.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        posture: Option<Posture>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(user, live, posture, now)
    }

    fn check(
        &mut self,
        user: impl Into<User>,
        live: Live,
        posture: Option<Posture>,
        now: i64,
    ) -> Result<(), Denial> {
        let floor = self.current_floor(live, now, |binding| {
            user.into()
                .require_direct_user(binding.tenant_id, binding.user_id, binding.generation)
        })?;
        let evidence = posture
            .map(|proof| proof.with_expiry(self.binding, floor.offline_grace_secs, now))
            .transpose()?;

        // A valid tightening survives a missing or noncompliant proof.
        // Device claims never set policy or advance the online anchor.
        self.held_floor = Some(floor);
        self.last_now = now;
        let (proof, expiry) = evidence.ok_or(Denial::InvalidEvidence)?;
        if now >= expiry {
            return Err(Denial::OfflineExpired);
        }
        if proof.os_version < floor.min_os_version {
            return Err(Denial::BelowOsFloor);
        }
        if proof.app_version < floor.min_app_version {
            return Err(Denial::BelowAppFloor);
        }
        if !proof.encrypted {
            return Err(Denial::EncryptionRequired);
        }
        if !(floor.min_pin_length..=MAX_PIN_LENGTH).contains(&proof.pin_length) {
            return Err(Denial::PinRequired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (MamPolicyFloorGuard, User, Live, Policy, Posture) {
        let binding = Binding {
            tenant_id: 11,
            user_id: ActorId::new(22).unwrap(),
            device_id: 33,
            app_id: 44,
            generation: Generation(5),
        };
        let user = User {
            domain: Some(binding.tenant_id),
            actor: binding.user_id,
            generation: binding.generation,
            direct: true,
        };
        let policy = Policy {
            binding,
            min_os_version: [17, 10, 2, 0],
            min_app_version: [2, 10, 1, 7],
            require_encryption: true,
            require_pin: true,
            min_pin_length: 6,
            offline_grace_secs: 60,
        };
        let live = Live {
            binding,
            state: State::Active,
            policy: Some(policy),
        };
        let proof = Posture {
            binding,
            os_version: policy.min_os_version,
            app_version: policy.min_app_version,
            encrypted: true,
            pin_length: policy.min_pin_length,
            last_online_at: 100,
        };
        (
            MamPolicyFloorGuard::new(binding).unwrap(),
            user,
            live,
            policy,
            proof,
        )
    }

    #[test]
    fn invalid_bindings_are_never_issued() {
        let (_, _, live, _, _) = fixture();
        let b = live.binding;
        for id in [0, -1, i64::MIN] {
            for binding in [
                Binding { tenant_id: id, ..b },
                Binding { device_id: id, ..b },
                Binding { app_id: id, ..b },
                Binding {
                    generation: Generation(0),
                    ..b
                },
            ] {
                assert!(matches!(
                    MamPolicyFloorGuard::new(binding),
                    Err(Denial::BindingMismatch)
                ));
            }
        }
    }

    #[test]
    fn foreign_events_cannot_set_or_probe_a_fence_or_supply_posture() {
        let (mut guard, user, live, policy, proof) = fixture();
        let b = live.binding;
        for other in [
            Binding { tenant_id: 99, ..b },
            Binding {
                user_id: ActorId::new(99).unwrap(),
                ..b
            },
            Binding { device_id: 99, ..b },
            Binding { app_id: 99, ..b },
            Binding {
                generation: Generation(6),
                ..b
            },
        ] {
            let mut sibling = MamPolicyFloorGuard::new(other).unwrap();
            assert_eq!(
                sibling.observe(other, State::SelectiveWipe),
                Err(Denial::Fenced)
            );
            assert_eq!(
                sibling.check(user, live, None, -1),
                Err(Denial::BindingMismatch)
            );
            let event = Live {
                binding: other,
                state: State::Revoked,
                ..live
            };
            assert_eq!(
                guard.write_for(event, policy, -1, |_| unreachable!()),
                Err(Denial::BindingMismatch)
            );
            let foreign = Posture {
                binding: other,
                ..proof
            };
            assert_eq!(
                guard.check(user, live, Some(foreign), 120),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(guard.check(user, live, Some(proof), 100), Ok(()));
        }
    }

    #[test]
    fn every_stop_precedes_authority_time_policy_and_unknown_state() {
        for state in [State::SelectiveWipe, State::Revoked, State::Compromised] {
            for via_write in [true, false] {
                let (mut guard, user, live, policy, proof) = fixture();
                let event = Live {
                    state,
                    policy: None,
                    ..live
                };
                let denied = if via_write {
                    guard.write_for(event, policy, -1, |_| unreachable!())
                } else {
                    guard.check(
                        User {
                            domain: None,
                            ..user
                        },
                        event,
                        None,
                        -1,
                    )
                };
                assert_eq!(denied, Err(Denial::Fenced));
                assert_eq!(
                    guard.observe(live.binding, State::Unknown),
                    Err(Denial::Fenced)
                );
                assert_eq!(
                    guard.check(user, live, Some(proof), 100),
                    Err(Denial::Fenced)
                );
                assert_eq!(
                    guard.write_for(live, policy, 100, |_| unreachable!()),
                    Err(Denial::Fenced)
                );
                assert!(guard.held_floor.is_none());
                assert_eq!(guard.last_now, 0);
            }
        }
    }

    #[test]
    fn requires_direct_tenant_actor_and_current_generation() {
        let (mut guard, user, live, _, proof) = fixture();
        for bad in [
            User {
                domain: None,
                ..user
            },
            User {
                domain: Some(12),
                ..user
            },
            User {
                actor: ActorId::new(23).unwrap(),
                ..user
            },
            User {
                generation: Generation(0),
                ..user
            },
            User {
                generation: Generation(6),
                ..user
            },
            User {
                direct: false,
                ..user
            },
        ] {
            assert_eq!(
                guard.check(bad, live, Some(proof), 110),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            guard.check(
                user,
                Live {
                    state: State::Unknown,
                    ..live
                },
                None,
                110
            ),
            Err(Denial::UnknownState)
        );
        assert!(guard.held_floor.is_none());
        assert_eq!(guard.check(user, live, Some(proof), 100), Ok(()));
    }

    fn writer(classes: &BTreeSet<String>) -> Writer<'_> {
        let user = User {
            domain: Some(11),
            actor: ActorId::new(55).unwrap(),
            generation: Generation(2),
            direct: true,
        };
        Writer {
            user,
            admin: (user.actor, user.generation),
            admin_scope: user.domain,
            roles: 1,
            unconfined: true,
            enforced_classes: Some(classes),
        }
    }

    #[test]
    fn writer_requires_sealed_identity_scope_and_enforced_security_only() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let base = writer(&classes);
        let user = base.user;
        for bad in [
            Writer {
                user: User {
                    domain: None,
                    ..user
                },
                ..base
            },
            Writer {
                user: User {
                    domain: Some(12),
                    ..user
                },
                ..base
            },
            Writer {
                user: User {
                    direct: false,
                    ..user
                },
                ..base
            },
            Writer {
                admin: (ActorId::new(56).unwrap(), user.generation),
                ..base
            },
            Writer {
                admin: (user.actor, Generation(3)),
                ..base
            },
            Writer {
                user: User {
                    generation: Generation(0),
                    ..user
                },
                admin: (user.actor, Generation(0)),
                ..base
            },
            Writer {
                admin_scope: Some(12),
                ..base
            },
            Writer { roles: 0, ..base },
            Writer {
                unconfined: false,
                ..base
            },
            Writer {
                enforced_classes: None,
                ..base
            },
        ] {
            assert_eq!(
                bad.authorize(11, |_| unreachable!(), |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
        for names in [
            &[][..],
            &["audit"],
            &["system"],
            &["Security"],
            &["security", "audit"],
        ] {
            let classes = names.iter().map(|name| name.to_string()).collect();
            assert_eq!(
                writer(&classes).authorize(11, |_| true, |_| true),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn unrelated_global_roles_cannot_widen_scoped_writes() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let base = writer(&classes);
        assert_eq!(
            writer(&classes).authorize(11, |_| false, |_| true),
            Err(Denial::Forbidden)
        );
        for key in ["mam.write", "access.policy_write"] {
            let has_write = |keys: &[&str]| keys.contains(&key);
            assert_eq!(writer(&classes).authorize(11, has_write, |_| false), Ok(()));
            for (roles, admin_scope) in [(2, Some(11)), (1, None), (2, None)] {
                let mixed = || Writer {
                    roles,
                    admin_scope,
                    ..base
                };
                assert_eq!(
                    mixed().authorize(11, has_write, |keys| keys.contains(&"mam.read")),
                    Err(Denial::Forbidden)
                );
                assert_eq!(mixed().authorize(11, has_write, has_write), Ok(()));
            }
        }
    }

    #[test]
    fn invalid_live_and_proposed_policies_never_change_floor_or_clock() {
        let (mut guard, user, live, policy, proof) = fixture();
        assert_eq!(guard.check(user, live, Some(proof), 100), Ok(()));
        let high = Policy {
            min_os_version: [19, 0, 0, 0],
            ..policy
        };
        for invalid in [
            Policy {
                binding: Binding {
                    app_id: 45,
                    ..live.binding
                },
                ..high
            },
            Policy {
                min_os_version: [0; 4],
                ..high
            },
            Policy {
                min_app_version: [0; 4],
                ..high
            },
            Policy {
                require_encryption: false,
                ..high
            },
            Policy {
                require_pin: false,
                ..high
            },
            Policy {
                min_pin_length: MIN_PIN_LENGTH - 1,
                ..high
            },
            Policy {
                min_pin_length: MAX_PIN_LENGTH + 1,
                ..high
            },
            Policy {
                offline_grace_secs: -1,
                ..high
            },
            Policy {
                offline_grace_secs: 0,
                ..high
            },
            Policy {
                offline_grace_secs: MAX_OFFLINE_GRACE_SECS + 1,
                ..high
            },
            Policy {
                offline_grace_secs: i64::MAX,
                ..high
            },
        ] {
            let bad = Live {
                policy: Some(invalid),
                ..live
            };
            assert_eq!(
                guard.check(user, bad, Some(proof), 120),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                guard.write_for(bad, high, 120, |_| Ok(())),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                guard.write_for(live, invalid, 120, |_| Ok(())),
                Err(Denial::InvalidPolicy)
            );
            assert!(guard.held_floor == Some(policy));
            assert_eq!(guard.last_now, 100);
        }
        assert_eq!(
            guard.check(
                user,
                Live {
                    policy: None,
                    ..live
                },
                Some(proof),
                120
            ),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(guard.check(user, live, Some(proof), 100), Ok(()));
    }

    #[test]
    fn every_posture_control_is_independent_and_versions_are_numeric() {
        let (mut guard, user, live, _, proof) = fixture();
        for (bad, denial) in [
            (
                Posture {
                    os_version: [17, 9, 99, 99],
                    ..proof
                },
                Denial::BelowOsFloor,
            ),
            (
                Posture {
                    app_version: [2, 10, 1, 6],
                    ..proof
                },
                Denial::BelowAppFloor,
            ),
            (
                Posture {
                    encrypted: false,
                    ..proof
                },
                Denial::EncryptionRequired,
            ),
            (
                Posture {
                    pin_length: 0,
                    ..proof
                },
                Denial::PinRequired,
            ),
            (
                Posture {
                    pin_length: 5,
                    ..proof
                },
                Denial::PinRequired,
            ),
            (
                Posture {
                    pin_length: MAX_PIN_LENGTH + 1,
                    ..proof
                },
                Denial::PinRequired,
            ),
        ] {
            assert_eq!(guard.check(user, live, Some(bad), 100), Err(denial));
        }
        assert_eq!(guard.check(user, live, Some(proof), 100), Ok(()));
    }

    #[test]
    fn offline_access_never_extends_the_exclusive_deadline() {
        for grace in [1, MAX_OFFLINE_GRACE_SECS] {
            let (mut guard, user, mut live, policy, proof) = fixture();
            live.policy = Some(Policy {
                offline_grace_secs: grace,
                ..policy
            });
            let deadline = proof.last_online_at + grace;
            assert_eq!(guard.check(user, live, Some(proof), 100), Ok(()));
            assert_eq!(guard.check(user, live, Some(proof), deadline - 1), Ok(()));
            assert_eq!(
                guard.check(user, live, Some(proof), deadline),
                Err(Denial::OfflineExpired)
            );
            assert_eq!(
                guard.check(user, live, Some(proof), deadline - 1),
                Err(Denial::InvalidClock)
            );
            let renewed = Posture {
                last_online_at: deadline,
                ..proof
            };
            assert_eq!(guard.check(user, live, Some(renewed), deadline), Ok(()));
        }
    }

    #[test]
    fn invalid_time_and_failed_writes_do_not_poison_state() {
        let (mut guard, user, live, policy, proof) = fixture();
        let raised = Policy {
            min_pin_length: MAX_PIN_LENGTH,
            ..policy
        };
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.write_for(live, raised, now, |_| unreachable!()),
                Err(Denial::InvalidClock)
            );
            assert_eq!(
                guard.check(user, live, Some(proof), now),
                Err(Denial::InvalidClock)
            );
        }
        for last_online_at in [-1, 121, i64::MAX] {
            let invalid = Posture {
                last_online_at,
                ..proof
            };
            assert_eq!(
                guard.check(user, live, Some(invalid), 120),
                Err(Denial::InvalidEvidence)
            );
        }
        assert_eq!(
            guard.write_for(live, raised, 120, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert!(guard.held_floor.is_none());
        assert_eq!(guard.check(user, live, Some(proof), 100), Ok(()));
        assert_eq!(
            guard.write_for(live, raised, 99, |_| unreachable!()),
            Err(Denial::InvalidClock)
        );
    }

    #[test]
    fn writes_cannot_trade_one_protection_for_another() {
        let (mut guard, user, live, policy, proof) = fixture();
        let raised = Policy {
            min_os_version: [18, 0, 0, 0],
            min_app_version: [3, 0, 0, 0],
            min_pin_length: 8,
            offline_grace_secs: 30,
            ..policy
        };
        let classes = BTreeSet::from(["security".to_owned()]);
        let authorize = |tenant| {
            writer(&classes).authorize(tenant, |keys| keys.contains(&"mam.write"), |_| false)
        };
        assert_eq!(guard.write_for(live, raised, 100, authorize), Ok(()));
        assert_eq!(guard.write_for(live, raised, 100, authorize), Ok(()));
        for downgrade in [
            Policy {
                min_os_version: policy.min_os_version,
                ..raised
            },
            Policy {
                min_app_version: policy.min_app_version,
                ..raised
            },
            Policy {
                min_pin_length: MIN_PIN_LENGTH,
                ..raised
            },
            Policy {
                offline_grace_secs: 31,
                ..raised
            },
        ] {
            assert_eq!(
                guard.write_for(live, downgrade, 120, authorize),
                Err(Denial::Downgrade)
            );
        }
        assert_eq!(
            guard.check(user, live, Some(proof), 100),
            Err(Denial::BelowOsFloor)
        );
        let upgraded = Posture {
            os_version: raised.min_os_version,
            app_version: raised.min_app_version,
            pin_length: raised.min_pin_length,
            ..proof
        };
        assert_eq!(guard.check(user, live, Some(upgraded), 129), Ok(()));
        assert_eq!(
            guard.check(user, live, Some(upgraded), 130),
            Err(Denial::OfflineExpired)
        );
    }

    #[test]
    fn stricter_live_controls_survive_missing_evidence_and_policy_rollback() {
        let (mut guard, user, live, policy, proof) = fixture();
        let first = Policy {
            min_pin_length: 8,
            ..policy
        };
        let second = Policy {
            offline_grace_secs: 10,
            ..policy
        };
        let strict = Live {
            policy: Some(first),
            ..live
        };
        assert_eq!(
            guard.check(user, strict, None, 100),
            Err(Denial::InvalidEvidence)
        );
        let changed = Live {
            policy: Some(second),
            ..live
        };
        assert_eq!(
            guard.check(user, changed, Some(proof), 100),
            Err(Denial::PinRequired)
        );
        assert_eq!(
            guard.check(user, live, Some(proof), 110),
            Err(Denial::OfflineExpired)
        );
        assert!(guard.held_floor == Some(first.stricter(second)));
    }
}
