//! ActiveSync final PolicyKeys for one authenticated enrollment. Serialize
//! Provision results and security events with request admission and completion.
//! The host supplies the live binding and trusted Unix seconds on each call,
//! checks current access policy separately, and persists the issuance floor
//! and invalidations across restarts. A PolicyKey alone proves no identity.
#![forbid(unsafe_code)]

use crate::remote_wipe_ledger::Binding;
use setjoin_http_wire::eas_provision::{PolicyKey, Response};
use std::num::NonZeroU32;

/// Only work admitted before an ordinary rotation can use this overlap.
pub const MAX_GRACE_SECS: u32 = 300;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Invalidation {
    PolicyTightened,
    Wipe,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    InvalidClock,
    InvalidGrace,
    InvalidKey,
    StaleKey,
    ProvisionRequired,
    Closed,
}

/// Single-use evidence for the original operation. Keep it on the server
/// until the last check before dispatch or commit.
#[must_use]
pub struct InFlight {
    binding: Binding,
    key: NonZeroU32,
}

struct Grace {
    key: NonZeroU32,
    until: i64,
}

struct Active {
    key: NonZeroU32,
    previous: Option<Grace>,
}

enum State {
    ProvisionRequired(Option<NonZeroU32>),
    Active(Active),
    Closed,
}

/// The high-water mark survives policy changes. Only one predecessor is
/// retained, so rotation cost and memory are independent of partnership age.
pub struct PolicyKeyGuard {
    binding: Binding,
    state: State,
    last_seen: i64,
}

impl PolicyKeyGuard {
    /// Start denied. Supply the durable issuance floor on recovery and use
    /// None only for a fresh partnership. Never reopen a wiped or revoked one.
    pub fn new(binding: Binding, last_key: Option<NonZeroU32>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 {
            return Err(Denial::WrongBinding);
        }
        Ok(Self {
            binding,
            state: State::ProvisionRequired(last_key),
            last_seen: 0,
        })
    }

    fn check_binding(&self, live: Binding) -> Result<(), Denial> {
        if live != self.binding {
            return Err(Denial::WrongBinding);
        }
        Ok(())
    }

    fn observe_time(&mut self, now: i64) -> Result<(), Denial> {
        if now < self.last_seen {
            return Err(Denial::InvalidClock);
        }
        self.last_seen = now;
        Ok(())
    }

    fn active(&mut self, live: Binding, now: i64) -> Result<&Active, Denial> {
        self.check_binding(live)?;
        self.observe_time(now)?;
        match &self.state {
            State::Active(active) => Ok(active),
            State::ProvisionRequired(_) => Err(Denial::ProvisionRequired),
            State::Closed => Err(Denial::Closed),
        }
    }

    /// Install only the local Provisioner's successful final response. Its
    /// counter also covers temporary offers, so gaps are legitimate. Zero
    /// grace disables overlap. A repeated result cannot extend the deadline.
    /// A newer final key retires the old one even if setup fails.
    pub fn rotate(
        &mut self,
        live: Binding,
        response: Response,
        now: i64,
        grace_secs: u32,
    ) -> Result<(), Denial> {
        self.check_binding(live)?;
        // Even a replay observes time. Defer the error so clock trouble
        // cannot prevent a wipe or leave an already superseded key active.
        let clock = self.observe_time(now);
        let (floor, previous) = match &self.state {
            State::Closed => return Err(Denial::Closed),
            State::ProvisionRequired(last) => (*last, None),
            State::Active(active) => (Some(active.key), Some(active.key)),
        };
        let next = match response {
            Response::RemoteWipe | Response::WipeAcked => {
                self.state = State::Closed;
                return Err(Denial::Closed);
            }
            Response::PolicyOffer(..) => return Err(Denial::InvalidKey),
            Response::Provisioned(key) => NonZeroU32::new(key.0).ok_or(Denial::InvalidKey)?,
        };
        if floor.is_some_and(|last| next <= last) {
            return Err(Denial::StaleKey);
        }
        self.state = State::ProvisionRequired(Some(next));
        clock?;
        if grace_secs > MAX_GRACE_SECS {
            return Err(Denial::InvalidGrace);
        }
        let until = now
            .checked_add(i64::from(grace_secs))
            .ok_or(Denial::InvalidClock)?;
        self.state = State::Active(Active {
            key: next,
            previous: previous
                .filter(|_| grace_secs > 0)
                .map(|key| Grace { key, until }),
        });
        Ok(())
    }

    /// Apply immediately, even with an unavailable clock or exhausted keys.
    /// Tightening requires fresh provisioning. Wipe and revocation are terminal.
    pub fn invalidate(&mut self, live: Binding, reason: Invalidation) -> Result<(), Denial> {
        self.check_binding(live)?;
        match reason {
            Invalidation::Wipe | Invalidation::Revoked => self.state = State::Closed,
            Invalidation::PolicyTightened => {
                if let State::Active(active) = &self.state {
                    self.state = State::ProvisionRequired(Some(active.key));
                }
            }
        }
        Ok(())
    }

    /// New commands always require the exact current final key. Never advance
    /// the issuance floor from the client's X-MS-PolicyKey header.
    pub fn begin(
        &mut self,
        live: Binding,
        presented: PolicyKey,
        now: i64,
    ) -> Result<InFlight, Denial> {
        let active = self.active(live, now)?;
        let key = NonZeroU32::new(presented.0).ok_or(Denial::InvalidKey)?;
        if active.key != key {
            return Err(Denial::StaleKey);
        }
        Ok(InFlight { binding: live, key })
    }

    /// Consume the original admission. The grace deadline is exclusive.
    pub fn finish(&mut self, live: Binding, request: InFlight, now: i64) -> Result<(), Denial> {
        if request.binding != live {
            return Err(Denial::WrongBinding);
        }
        let active = self.active(live, now)?;
        if active.key == request.key
            || active
                .previous
                .as_ref()
                .is_some_and(|g| g.key == request.key && now < g.until)
        {
            return Ok(());
        }
        Err(Denial::StaleKey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::Enrollment;
    use setjoin_contracts::ids::ActorId;
    use setjoin_http_wire::eas_policy::ProvisionDoc;

    fn binding(tenant_id: i64, owner: i64, device: i64, generation: u64) -> Binding {
        Binding {
            tenant_id,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap(),
        }
    }

    fn provisioned(key: u32) -> Response {
        Response::Provisioned(PolicyKey(key))
    }

    fn active(live: Binding) -> PolicyKeyGuard {
        let mut guard = PolicyKeyGuard::new(live, None).unwrap();
        guard.rotate(live, provisioned(2), 10, 0).unwrap();
        guard
    }

    fn offer() -> Response {
        Response::PolicyOffer(
            PolicyKey(1),
            ProvisionDoc {
                min_pin_length: 6,
                allow_simple_pin: false,
                alphanumeric_min_groups: Some(2),
                pin_expiration_days: 90,
                max_failed_attempts: 5,
                require_device_encryption: true,
                max_inactivity_seconds: 300,
            },
        )
    }

    #[test]
    fn only_the_current_nonzero_final_key_admits_new_work() {
        let live = binding(1, 2, 3, 4);
        let mut guard = PolicyKeyGuard::new(live, None).unwrap();
        for response in [offer(), provisioned(0)] {
            assert_eq!(guard.rotate(live, response, 1, 0), Err(Denial::InvalidKey));
        }
        assert_eq!(
            guard.begin(live, PolicyKey(1), 1).err(),
            Some(Denial::ProvisionRequired)
        );
        guard.rotate(live, provisioned(2), 2, 0).unwrap();
        assert_eq!(
            guard.begin(live, PolicyKey(0), 2).err(),
            Some(Denial::InvalidKey)
        );
        for key in [1, 3, u32::MAX] {
            assert_eq!(
                guard.begin(live, PolicyKey(key), 2).err(),
                Some(Denial::StaleKey)
            );
        }
        let request = guard.begin(live, PolicyKey(2), 3).unwrap();
        assert_eq!(guard.finish(live, request, 4), Ok(()));
    }

    #[test]
    fn grace_only_finishes_existing_work_and_cannot_be_extended_by_replay() {
        let live = binding(1, 2, 3, 4);
        let mut guard = active(live);
        let early = guard.begin(live, PolicyKey(2), 10).unwrap();
        let late = guard.begin(live, PolicyKey(2), 10).unwrap();
        guard.rotate(live, provisioned(4), 11, 5).unwrap();
        assert_eq!(
            guard.begin(live, PolicyKey(2), 11).err(),
            Some(Denial::StaleKey)
        );
        for key in [2, 3, 4] {
            assert_eq!(
                guard.rotate(live, provisioned(key), 15, MAX_GRACE_SECS),
                Err(Denial::StaleKey)
            );
        }
        assert_eq!(guard.finish(live, early, 15), Ok(()));
        assert_eq!(guard.finish(live, late, 16), Err(Denial::StaleKey));
        assert_eq!(
            guard.begin(live, PolicyKey(4), 15).err(),
            Some(Denial::InvalidClock)
        );
    }

    #[test]
    fn rollback_cannot_reopen_grace_after_a_rejected_rotation() {
        let live = binding(1, 2, 3, 4);
        let mut guard = active(live);
        let request = guard.begin(live, PolicyKey(2), 10).unwrap();
        guard.rotate(live, provisioned(4), 11, 5).unwrap();
        assert_eq!(
            guard.rotate(live, provisioned(4), 16, 5),
            Err(Denial::StaleKey)
        );
        assert_eq!(guard.finish(live, request, 15), Err(Denial::InvalidClock));
        assert!(guard.begin(live, PolicyKey(4), 16).is_ok());
    }

    #[test]
    fn each_rotation_replaces_the_single_predecessor_and_zero_disables_grace() {
        let live = binding(1, 2, 3, 4);
        let mut guard = active(live);
        let oldest = guard.begin(live, PolicyKey(2), 10).unwrap();
        guard
            .rotate(live, provisioned(4), 10, MAX_GRACE_SECS)
            .unwrap();
        let previous = guard.begin(live, PolicyKey(4), 10).unwrap();
        guard
            .rotate(live, provisioned(6), 10, MAX_GRACE_SECS)
            .unwrap();
        assert_eq!(guard.finish(live, oldest, 10), Err(Denial::StaleKey));
        assert_eq!(guard.finish(live, previous, 10), Ok(()));
        let current = guard.begin(live, PolicyKey(6), 10).unwrap();
        guard.rotate(live, provisioned(8), 10, 0).unwrap();
        assert_eq!(guard.finish(live, current, 10), Err(Denial::StaleKey));
    }

    #[test]
    fn tightening_drops_both_keys_and_preserves_the_issuance_floor() {
        let live = binding(1, 2, 3, 4);
        let mut guard = active(live);
        let previous = guard.begin(live, PolicyKey(2), 10).unwrap();
        guard.rotate(live, provisioned(4), 10, 20).unwrap();
        let current = guard.begin(live, PolicyKey(4), 10).unwrap();
        guard
            .invalidate(live, Invalidation::PolicyTightened)
            .unwrap();
        assert_eq!(
            guard.finish(live, previous, 10),
            Err(Denial::ProvisionRequired)
        );
        assert_eq!(
            guard.begin(live, PolicyKey(4), 10).err(),
            Some(Denial::ProvisionRequired)
        );
        assert_eq!(
            guard.rotate(live, provisioned(4), 10, 0),
            Err(Denial::StaleKey)
        );
        guard.rotate(live, provisioned(6), 10, 20).unwrap();
        assert_eq!(guard.finish(live, current, 10), Err(Denial::StaleKey));
        assert!(guard.begin(live, PolicyKey(6), 10).is_ok());
    }

    #[test]
    fn wipe_and_revocation_are_immediate_and_terminal() {
        let live = binding(1, 2, 3, 4);
        for reason in [Invalidation::Wipe, Invalidation::Revoked] {
            let mut guard = active(live);
            let previous = guard.begin(live, PolicyKey(2), 10).unwrap();
            guard.rotate(live, provisioned(4), 10, 20).unwrap();
            let current = guard.begin(live, PolicyKey(4), 10).unwrap();
            guard.invalidate(live, reason).unwrap();
            guard
                .invalidate(live, Invalidation::PolicyTightened)
                .unwrap();
            for request in [previous, current] {
                assert_eq!(guard.finish(live, request, 10), Err(Denial::Closed));
            }
            assert_eq!(
                guard.begin(live, PolicyKey(4), 10).err(),
                Some(Denial::Closed)
            );
            for response in [offer(), provisioned(0), provisioned(6)] {
                assert_eq!(guard.rotate(live, response, 10, 0), Err(Denial::Closed));
            }
        }
        for response in [Response::RemoteWipe, Response::WipeAcked] {
            let mut guard = active(live);
            assert_eq!(
                guard.rotate(live, response, -1, u32::MAX),
                Err(Denial::Closed)
            );
            assert_eq!(
                guard.begin(live, PolicyKey(2), 10).err(),
                Some(Denial::Closed)
            );
        }
    }

    #[test]
    fn recovery_and_exhaustion_never_wrap_to_a_lower_key() {
        let live = binding(1, 2, 3, 4);
        let mut guard = PolicyKeyGuard::new(live, NonZeroU32::new(u32::MAX - 1)).unwrap();
        assert_eq!(
            guard.rotate(live, provisioned(2), 0, 0),
            Err(Denial::StaleKey)
        );
        guard.rotate(live, provisioned(u32::MAX), 0, 0).unwrap();
        assert!(guard.begin(live, PolicyKey(u32::MAX), 0).is_ok());
        guard
            .invalidate(live, Invalidation::PolicyTightened)
            .unwrap();
        for key in [0, 1, u32::MAX] {
            assert!(guard.rotate(live, provisioned(key), 0, 0).is_err());
            assert!(guard.begin(live, PolicyKey(key), 0).is_err());
        }
    }

    #[test]
    fn refuses_invalid_time_and_unbounded_or_overflowing_grace() {
        let live = binding(1, 2, 3, 4);
        for (now, grace, error) in [
            (-1, 0, Denial::InvalidClock),
            (9, 1, Denial::InvalidClock),
            (10, MAX_GRACE_SECS + 1, Denial::InvalidGrace),
            (i64::MAX, 1, Denial::InvalidClock),
        ] {
            let mut guard = active(live);
            let request = guard.begin(live, PolicyKey(2), 10).unwrap();
            assert_eq!(guard.rotate(live, provisioned(4), now, grace), Err(error));
            let retry = now.max(10);
            assert_eq!(
                guard.finish(live, request, retry),
                Err(Denial::ProvisionRequired)
            );
            for key in [2, 4] {
                assert_eq!(
                    guard.begin(live, PolicyKey(key), retry).err(),
                    Some(Denial::ProvisionRequired)
                );
                assert_eq!(
                    guard.rotate(live, provisioned(key), retry, 0),
                    Err(Denial::StaleKey)
                );
            }
            guard.rotate(live, provisioned(6), retry, 0).unwrap();
        }
    }

    #[test]
    fn every_operation_checks_tenant_owner_device_and_generation() {
        let live = binding(1, 2, 3, 4);
        for tenant in [-1, 0] {
            assert_eq!(
                PolicyKeyGuard::new(binding(tenant, 2, 3, 4), None).err(),
                Some(Denial::WrongBinding)
            );
        }
        let mut guard = active(live);
        for other in [
            binding(9, 2, 3, 4),
            binding(1, 9, 3, 4),
            binding(1, 2, 9, 4),
            binding(1, 2, 3, 9),
        ] {
            let foreign = active(other).begin(other, PolicyKey(2), 10).unwrap();
            assert_eq!(guard.finish(live, foreign, 10), Err(Denial::WrongBinding));
            assert_eq!(
                guard.begin(other, PolicyKey(2), 99).err(),
                Some(Denial::WrongBinding)
            );
            assert_eq!(
                guard.rotate(other, provisioned(4), 99, 0),
                Err(Denial::WrongBinding)
            );
            assert_eq!(
                guard.invalidate(other, Invalidation::Wipe),
                Err(Denial::WrongBinding)
            );
            assert!(guard.begin(live, PolicyKey(2), 10).is_ok());
        }
    }
}
