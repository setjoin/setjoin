//! One serialized ActiveSync Provision negotiation per authenticated enrollment.
//! Record the local Provisioner's temporary offer before sending it. Correlate
//! the ACK with the original server-side generation (MS-ASPROV echoes only the
//! key). Refresh committed device evidence and sample trusted seconds under
//! the same lock. Persist the issuance floor and terminal stops across restarts.
//! Replay security events after a negative or overflowing clock reading, which
//! cannot change any state even when the reported denial is a terminal stop.
//!
//! Success consumes one challenge. The Provisioner still checks compliance
//! and issues the separate final key. This guard never authorizes mailbox use.
#![forbid(unsafe_code)]

pub use crate::eas_ping_backoff_guard::Device;
use crate::eas_provision_nonce::MAX_TTL_SECS;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_http_wire::eas_provision::{PolicyKey, PolicyStatus, Request, Response};
use setjoin_http_wire::eas_sync::RemoteWipe;

/// Store with the enrollment. The challenge generation advances independently
/// of the enrollment generation, including when replacing an unspent offer.
#[derive(Clone, Copy)]
pub struct Issued {
    pub binding: Binding,
    pub key: PolicyKey,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Revoked,
    DeviceNotAllowed,
    InvalidClock,
    InvalidPolicy,
    InvalidOffer,
    GenerationExhausted,
    NoChallenge,
    Expired,
    Replay,
    WrongGeneration,
    WrongKey,
    UnexpectedRequest,
    NotApplied,
}

enum Phase {
    Idle,
    Pending { expires_at: i64 },
    Spent,
    Closed(Denial),
}

pub struct Guard {
    binding: Binding,
    ttl_secs: u32,
    last_seen: i64,
    last: Option<Issued>,
    phase: Phase,
}

impl Guard {
    /// Use None only for a new partnership. Recovery never reopens a pending
    /// challenge. Restore wipes and revocations before serving requests.
    pub fn new(binding: Binding, ttl_secs: u32, last: Option<Issued>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || last.is_some_and(|issue| issue.binding != binding) {
            return Err(Denial::BindingMismatch);
        }
        if !(1..=MAX_TTL_SECS).contains(&ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        if last.is_some_and(|issue| !valid_key(issue.key) || issue.generation == 0) {
            return Err(Denial::InvalidOffer);
        }
        Ok(Self {
            binding,
            ttl_secs,
            last_seen: 0,
            last,
            phase: Phase::Idle,
        })
    }

    fn check(
        &mut self,
        device: Device,
        offer: Option<Issued>,
        wipe_response: bool,
        withdraw: bool,
        now: i64,
    ) -> Result<i64, Denial> {
        // Only evidence for this exact enrollment may disclose or set a stop.
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let wipe = wipe_response
            || device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            );
        let stop = match self.phase {
            Phase::Closed(Denial::WipeFenced) => Some(Denial::WipeFenced),
            _ if wipe => Some(Denial::WipeFenced),
            Phase::Closed(reason) => Some(reason),
            _ if device.state == Some(State::Revoked) => Some(Denial::Revoked),
            _ => None,
        };
        // As in ProvisionNonceLedger, reject clocks beyond the last usable
        // issue time on every path. Report a stop first even on clock failure.
        let deadline = now
            .checked_add(i64::from(self.ttl_secs))
            .filter(|_| now >= 0);
        if let Some(reason) = stop {
            if deadline.is_some() {
                self.phase = Phase::Closed(reason);
            }
            return Err(reason);
        }
        // A stale correlation cannot suppress a trusted stop for this device
        // or advance the clock for another enrollment.
        let allowed = device.state == Some(State::Allowed);
        if (withdraw || !allowed) && deadline.is_some() {
            self.phase = Phase::Idle;
        }
        if offer.is_some_and(|issued| issued.binding != self.binding) {
            return Err(Denial::BindingMismatch);
        }
        let expires_at = deadline
            .filter(|_| now >= self.last_seen)
            .ok_or(Denial::InvalidClock)?;
        if !allowed {
            self.last_seen = now;
            return Err(Denial::DeviceNotAllowed);
        }
        Ok(expires_at)
    }

    /// Only a fresh temporary key may replace an offer. The wire issuer
    /// reserves the next u32 for the final key. Retries cannot renew the TTL.
    pub fn issue(
        &mut self,
        device: Device,
        response: Response,
        now: i64,
    ) -> Result<Issued, Denial> {
        let wipe = matches!(response, Response::RemoteWipe | Response::WipeAcked);
        let expires_at = self.check(device, None, wipe, false, now)?;
        let Response::PolicyOffer(key, policy) = response else {
            return Err(Denial::InvalidOffer);
        };
        policy.validate().map_err(|_| Denial::InvalidPolicy)?;
        let generation = self
            .last
            .map_or(0, |last| last.generation)
            .checked_add(1)
            .ok_or(Denial::GenerationExhausted)?;
        self.last_seen = now;
        if !valid_key(key) || self.last.is_some_and(|last| key.0 <= last.key.0) {
            return Err(Denial::InvalidOffer);
        }
        let issued = Issued {
            binding: self.binding,
            key,
            generation,
        };
        self.last = Some(issued);
        self.phase = Phase::Pending { expires_at };
        Ok(issued)
    }

    /// Withdraw the offer on policy replacement or deliver a terminal event
    /// between requests. Keep the issuance floor even after invalidation.
    pub fn invalidate(&mut self, device: Device, now: i64) -> Result<(), Denial> {
        self.check(device, None, false, true, now)?;
        self.last_seen = now;
        Ok(())
    }

    /// The deadline is exclusive. An unrelated echo cannot consume the offer.
    /// A matching negative status ends this negotiation just as in MS-ASPROV.
    pub fn acknowledge(
        &mut self,
        device: Device,
        offer: Issued,
        request: Request,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(device, Some(offer), false, false, now)?;
        // Even a failed echo must fence rollback across the deadline.
        self.last_seen = now;
        match self.phase {
            Phase::Closed(reason) => return Err(reason),
            Phase::Idle => return Err(Denial::NoChallenge),
            Phase::Spent => return Err(Denial::Replay),
            Phase::Pending { expires_at } if now >= expires_at => return Err(Denial::Expired),
            Phase::Pending { .. } => {}
        }
        let issued = self.last.ok_or(Denial::NoChallenge)?;
        if offer.generation != issued.generation {
            return Err(Denial::WrongGeneration);
        }
        let Request::AckPolicy(key, status) = request else {
            return Err(Denial::UnexpectedRequest);
        };
        if key != issued.key || offer.key != issued.key {
            return Err(Denial::WrongKey);
        }
        self.phase = Phase::Spent;
        if status != PolicyStatus::Applied {
            return Err(Denial::NotApplied);
        }
        Ok(())
    }
}

fn valid_key(key: PolicyKey) -> bool {
    (1..u32::MAX).contains(&key.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_contracts::ids::ActorId;
    use setjoin_http_wire::eas_policy::ProvisionDoc;

    const DOC: ProvisionDoc = ProvisionDoc {
        min_pin_length: 6,
        allow_simple_pin: false,
        alphanumeric_min_groups: Some(3),
        pin_expiration_days: 90,
        max_failed_attempts: 10,
        require_device_encryption: true,
        max_inactivity_seconds: 300,
    };

    fn binding(tenant_id: i64, owner: i64, device: i64, generation: u64) -> Binding {
        Binding {
            tenant_id,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap(),
        }
    }

    fn live() -> Device {
        Device {
            binding: binding(1, 2, 3, 4),
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        }
    }

    fn offer(key: u32) -> Response {
        Response::PolicyOffer(PolicyKey(key), DOC)
    }

    fn ack(key: u32) -> Request {
        Request::AckPolicy(PolicyKey(key), PolicyStatus::Applied)
    }

    fn pending() -> (Guard, Issued) {
        let mut guard = Guard::new(live().binding, 5, None).unwrap();
        let issued = guard.issue(live(), offer(7), 10).unwrap();
        (guard, issued)
    }

    #[test]
    fn only_the_current_offer_can_be_consumed_once() {
        let (mut guard, first) = pending();
        assert_eq!(first.generation, 1);
        let current = guard.issue(live(), offer(9), 11).unwrap();
        assert_eq!(current.generation, 2);
        for generation in [0, first.generation, 3, u64::MAX] {
            let stale = Issued {
                generation,
                ..current
            };
            assert_eq!(
                guard.acknowledge(live(), stale, ack(9), 11),
                Err(Denial::WrongGeneration)
            );
        }
        for key in [0, 7, 8, 10, u32::MAX] {
            assert_eq!(
                guard.acknowledge(live(), current, ack(key), 11),
                Err(Denial::WrongKey)
            );
        }
        let wrong = Issued {
            key: first.key,
            ..current
        };
        assert_eq!(
            guard.acknowledge(live(), wrong, ack(9), 11),
            Err(Denial::WrongKey)
        );
        assert_eq!(guard.acknowledge(live(), current, ack(9), 11), Ok(()));
        assert_eq!(
            guard.acknowledge(live(), current, ack(9), 11),
            Err(Denial::Replay)
        );
        assert_eq!(
            guard.issue(live(), offer(9), 12).err(),
            Some(Denial::InvalidOffer)
        );
    }

    #[test]
    fn policy_failures_spend_the_offer_but_unrelated_commands_do_not() {
        for status in [
            PolicyStatus::PartiallyApplied,
            PolicyStatus::NotApplied,
            PolicyStatus::ExternallyManaged,
        ] {
            let (mut guard, issued) = pending();
            for request in [
                Request::RequestPolicy,
                Request::AckRemoteWipe { success: true },
            ] {
                assert_eq!(
                    guard.acknowledge(live(), issued, request, 10),
                    Err(Denial::UnexpectedRequest)
                );
            }
            let failed = Request::AckPolicy(issued.key, status);
            assert_eq!(
                guard.acknowledge(live(), issued, failed, 10),
                Err(Denial::NotApplied)
            );
            assert_eq!(
                guard.acknowledge(live(), issued, ack(7), 11),
                Err(Denial::Replay)
            );
        }
    }

    #[test]
    fn rejects_foreign_evidence_without_moving_time_or_closing() {
        let (mut guard, issued) = pending();
        for other in [
            binding(0, 2, 3, 4),
            binding(-1, 2, 3, 4),
            binding(9, 2, 3, 4),
            binding(1, 9, 3, 4),
            binding(1, 2, 9, 4),
            binding(1, 2, 3, 9),
        ] {
            if other.tenant_id <= 0 {
                assert_eq!(
                    Guard::new(other, 5, None).err(),
                    Some(Denial::BindingMismatch)
                );
            }
            let foreign = Device {
                binding: other,
                state: Some(State::Revoked),
                ..live()
            };
            let unrelated = Issued {
                binding: other,
                ..issued
            };
            assert_eq!(
                Guard::new(other, 5, Some(issued)).err(),
                Some(Denial::BindingMismatch)
            );
            assert_eq!(guard.invalidate(foreign, 90), Err(Denial::BindingMismatch));
            assert_eq!(
                guard.issue(foreign, Response::RemoteWipe, 90).err(),
                Some(Denial::BindingMismatch)
            );
            assert_eq!(
                guard.acknowledge(foreign, issued, ack(7), 90),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(
                guard.acknowledge(live(), unrelated, ack(7), 90),
                Err(Denial::BindingMismatch)
            );
        }
        assert_eq!(guard.acknowledge(live(), issued, ack(7), 10), Ok(()));
    }

    #[test]
    fn terminal_evidence_preempts_bad_echo_expiry_and_reissue() {
        let level = WipeLevel::Account;
        for (state, remote_wipe, reason) in [
            (State::Revoked, RemoteWipe::None, Denial::Revoked),
            (State::Revoked, RemoteWipe::Pending, Denial::WipeFenced),
            (State::Allowed, RemoteWipe::Acked, Denial::WipeFenced),
            (State::Allowed, RemoteWipe::Wiped, Denial::WipeFenced),
            (
                State::WipeRequested(None),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (
                State::WipeAcknowledged(level),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (
                State::WipeExecuted(level),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
        ] {
            let (mut guard, issued) = pending();
            let stopped = Device {
                state: Some(state),
                remote_wipe,
                ..live()
            };
            assert_eq!(guard.acknowledge(stopped, issued, ack(0), 15), Err(reason));
            assert_eq!(guard.acknowledge(live(), issued, ack(7), -1), Err(reason));
            assert_eq!(guard.invalidate(live(), 16), Err(reason));
            assert_eq!(guard.issue(live(), offer(9), 16).err(), Some(reason));
        }
    }

    #[test]
    fn stale_correlation_cannot_mask_a_live_wipe() {
        let (mut guard, issued) = pending();
        let stale = Issued {
            binding: binding(1, 2, 3, 2),
            ..issued
        };
        let wiping = Device {
            remote_wipe: RemoteWipe::Pending,
            ..live()
        };
        assert_eq!(
            guard.acknowledge(wiping, stale, ack(7), 10),
            Err(Denial::WipeFenced)
        );
        assert_eq!(
            guard.acknowledge(live(), issued, ack(7), 10),
            Err(Denial::WipeFenced)
        );
    }

    #[test]
    fn stale_correlation_cannot_preserve_an_offer_across_access_loss() {
        for state in [Some(State::Blocked), Some(State::Quarantined), None] {
            let (mut guard, issued) = pending();
            let stale = Issued {
                binding: binding(1, 2, 3, 2),
                ..issued
            };
            let denied = Device { state, ..live() };
            assert_eq!(
                guard.acknowledge(denied, stale, ack(7), 11),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(guard.last_seen, 10);
            assert_eq!(
                guard.acknowledge(live(), issued, ack(7), 12),
                Err(Denial::NoChallenge)
            );
            assert_eq!(
                guard.issue(live(), offer(7), 12).err(),
                Some(Denial::InvalidOffer)
            );
            let fresh = guard.issue(live(), offer(8), 12).unwrap();
            assert_eq!(guard.acknowledge(live(), fresh, ack(8), 12), Ok(()));
        }
    }

    #[test]
    fn a_wipe_supersedes_revocation_and_even_a_spent_challenge() {
        for response in [Response::RemoteWipe, Response::WipeAcked] {
            let (mut guard, issued) = pending();
            assert_eq!(guard.acknowledge(live(), issued, ack(7), 10), Ok(()));
            let revoked = Device {
                state: Some(State::Revoked),
                ..live()
            };
            assert_eq!(guard.invalidate(revoked, 11), Err(Denial::Revoked));
            assert_eq!(
                guard.issue(live(), response, 11).err(),
                Some(Denial::WipeFenced)
            );
            assert_eq!(
                guard.acknowledge(revoked, issued, ack(7), 11),
                Err(Denial::WipeFenced)
            );
        }
    }

    #[test]
    fn withdrawal_or_loss_of_access_requires_a_fresh_offer() {
        for state in [
            None,
            Some(State::Blocked),
            Some(State::Quarantined),
            Some(State::Allowed),
        ] {
            let (mut guard, issued) = pending();
            let device = Device { state, ..live() };
            let expected = if state == Some(State::Allowed) {
                Ok(())
            } else {
                Err(Denial::DeviceNotAllowed)
            };
            assert_eq!(guard.invalidate(device, 11), expected);
            assert_eq!(
                guard.acknowledge(live(), issued, ack(7), 11),
                Err(Denial::NoChallenge)
            );
            assert_eq!(
                guard.issue(live(), offer(7), 12).err(),
                Some(Denial::InvalidOffer)
            );
            let next = guard.issue(live(), offer(8), 12).unwrap();
            assert_eq!(guard.acknowledge(live(), next, ack(8), 12), Ok(()));
        }
    }

    #[test]
    fn clock_rollback_cannot_preserve_an_offer_across_withdrawal_or_access_loss() {
        for state in [
            Some(State::Allowed),
            Some(State::Blocked),
            Some(State::Quarantined),
            None,
        ] {
            let (mut guard, issued) = pending();
            let device = Device { state, ..live() };
            let result = if state == Some(State::Allowed) {
                guard.invalidate(device, 9)
            } else {
                guard.acknowledge(device, issued, ack(7), 9)
            };
            assert_eq!(result, Err(Denial::InvalidClock));
            assert_eq!(
                guard.issue(live(), offer(8), 9).err(),
                Some(Denial::InvalidClock)
            );
            assert_eq!(
                guard.acknowledge(live(), issued, ack(7), 10),
                Err(Denial::NoChallenge)
            );
            assert_eq!(
                guard.issue(live(), offer(7), 10).err(),
                Some(Denial::InvalidOffer)
            );
            let fresh = guard.issue(live(), offer(8), 10).unwrap();
            assert_eq!(guard.acknowledge(live(), fresh, ack(8), 10), Ok(()));
        }
    }

    #[test]
    fn deadline_is_exclusive_and_even_failed_echoes_fence_rollback() {
        let (mut guard, issued) = pending();
        assert_eq!(guard.acknowledge(live(), issued, ack(7), 14), Ok(()));
        let (mut guard, issued) = pending();
        assert_eq!(
            guard.issue(live(), offer(7), 13).err(),
            Some(Denial::InvalidOffer)
        );
        assert_eq!(
            guard.acknowledge(live(), issued, ack(7), 12),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            guard.acknowledge(live(), issued, ack(8), 14),
            Err(Denial::WrongKey)
        );
        assert_eq!(
            guard.issue(live(), offer(8), 13).err(),
            Some(Denial::InvalidClock)
        );
        assert_eq!(
            guard.acknowledge(live(), issued, ack(7), 15),
            Err(Denial::Expired)
        );
        assert_eq!(
            guard.acknowledge(live(), issued, ack(7), 14),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            guard.acknowledge(live(), issued, ack(7), 16),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn invalid_clocks_preserve_pending_state_and_do_not_latch_stops() {
        let (mut guard, issued) = pending();
        for now in [i64::MIN, -1, i64::MAX - 4, i64::MAX] {
            assert_eq!(
                guard.issue(live(), offer(9), now).err(),
                Some(Denial::InvalidClock)
            );
            assert_eq!(
                guard.acknowledge(live(), issued, ack(7), now),
                Err(Denial::InvalidClock)
            );
            assert_eq!(guard.invalidate(live(), now), Err(Denial::InvalidClock));
            assert_eq!(
                guard.issue(live(), Response::RemoteWipe, now).err(),
                Some(Denial::WipeFenced)
            );
        }
        assert_eq!(guard.acknowledge(live(), issued, ack(7), 10), Ok(()));
    }

    #[test]
    fn validate_limits_and_only_accept_real_temporary_offers() {
        for ttl in [0, MAX_TTL_SECS + 1, u32::MAX] {
            assert_eq!(
                Guard::new(live().binding, ttl, None).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        let mut guard = Guard::new(live().binding, MAX_TTL_SECS, None).unwrap();
        for response in [
            offer(0),
            offer(u32::MAX),
            Response::Provisioned(PolicyKey(1)),
        ] {
            assert_eq!(
                guard.issue(live(), response, 0).err(),
                Some(Denial::InvalidOffer)
            );
        }
        let bad = ProvisionDoc {
            min_pin_length: 0,
            ..DOC
        };
        assert_eq!(
            guard
                .issue(live(), Response::PolicyOffer(PolicyKey(1), bad), 0)
                .err(),
            Some(Denial::InvalidPolicy)
        );
        let issued = guard.issue(live(), offer(1), 0).unwrap();
        assert_eq!(issued.generation, 1);
        assert_eq!(guard.acknowledge(live(), issued, ack(1), 0), Ok(()));
    }

    #[test]
    fn recovery_and_generation_exhaustion_never_restore_or_destroy_an_offer() {
        let (_, issued) = pending();
        for bad in [
            Issued {
                key: PolicyKey(0),
                ..issued
            },
            Issued {
                generation: 0,
                ..issued
            },
        ] {
            assert_eq!(
                Guard::new(live().binding, 5, Some(bad)).err(),
                Some(Denial::InvalidOffer)
            );
        }
        let floor = Issued {
            generation: u64::MAX - 1,
            ..issued
        };
        let mut guard = Guard::new(live().binding, 5, Some(floor)).unwrap();
        assert_eq!(
            guard.acknowledge(live(), floor, ack(7), 10),
            Err(Denial::NoChallenge)
        );
        assert_eq!(
            guard.issue(live(), offer(6), 10).err(),
            Some(Denial::InvalidOffer)
        );
        let last = guard.issue(live(), offer(8), 10).unwrap();
        assert_eq!(last.generation, u64::MAX);
        assert_eq!(
            guard.issue(live(), offer(9), 99).err(),
            Some(Denial::GenerationExhausted)
        );
        assert_eq!(guard.acknowledge(live(), last, ack(8), 10), Ok(()));
    }
}
