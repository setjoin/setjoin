//! Process-local ActiveSync Provision challenges. Share one ledger across
//! handlers and supply trusted Unix seconds and the current authenticated
//! enrollment on both calls. Never accept the binding or clock from the echo.
//! A restart drops all outstanding challenges. Multiple issuers need a shared
//! atomic store or routing to the issuing ledger.
//!
//! Consume before acting on an acknowledgement. Success proves freshness
//! only. The caller still checks access, policy and the offered PolicyKey.
#![forbid(unsafe_code)]

use crate::remote_wipe_ledger::Binding;
use setjoin_http_wire::response::random_operation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::sync::{Mutex, MutexGuard};

pub const MAX_TTL_SECS: u32 = 300;
pub const MAX_CHALLENGES: usize = 4_096;

/// Send only the nonce to the client. Never log it or trust a returned deadline.
pub struct Challenge {
    pub nonce: [u8; 32],
    pub expires_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidBinding,
    InvalidClock,
    AtCapacity,
    Unavailable,
    /// Includes expired, spent, unknown and foreign challenges.
    InvalidChallenge,
}

struct Pending {
    binding: Binding,
    digest: CtOutput<Sha256>,
    expires_at: i64,
}

struct State {
    pending: Vec<Pending>,
    last_seen: i64,
    sequence: u64,
}

pub struct ProvisionNonceLedger {
    capacity: usize,
    ttl_secs: u32,
    state: Mutex<State>,
}

impl ProvisionNonceLedger {
    /// Reserve the entire bounded table up front. No request grows it.
    pub fn new(capacity: usize, ttl_secs: u32) -> Result<Self, Denial> {
        if !(1..=MAX_CHALLENGES).contains(&capacity) || !(1..=MAX_TTL_SECS).contains(&ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        let mut pending = Vec::new();
        pending
            .try_reserve_exact(capacity)
            .map_err(|_| Denial::Unavailable)?;
        Ok(Self {
            capacity,
            ttl_secs,
            state: Mutex::new(State {
                pending,
                last_seen: 0,
                sequence: 0,
            }),
        })
    }

    fn observe(&self, live: Binding, now: i64) -> Result<(MutexGuard<'_, State>, i64), Denial> {
        // Enrollment already enforces positive owner, device and generation.
        if live.tenant_id <= 0 {
            return Err(Denial::InvalidBinding);
        }
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        // Neither operation may advance the clock beyond the last usable issue time.
        let expires_at = now
            .checked_add(i64::from(self.ttl_secs))
            .ok_or(Denial::InvalidClock)?;
        let mut state = self.state.lock().map_err(|_| Denial::Unavailable)?;
        if now < state.last_seen {
            return Err(Denial::InvalidClock);
        }
        // A bad echo or a full table still fences clock rollback.
        state.last_seen = now;
        state.pending.retain(|entry| now < entry.expires_at);
        Ok((state, expires_at))
    }

    /// Each offer has its own exclusive deadline. A retry cannot replace
    /// another pending challenge or extend its lifetime.
    pub fn issue(&self, live: Binding, now: i64) -> Result<Challenge, Denial> {
        let (mut state, expires_at) = self.observe(live, now)?;
        if state.pending.len() >= self.capacity {
            return Err(Denial::AtCapacity);
        }

        // Mix fresh OS entropy with a non-wrapping issuance number so even
        // repeated entropy cannot recreate a spent challenge in this ledger.
        let sequence = state.sequence.checked_add(1).ok_or(Denial::Unavailable)?;
        let entropy = random_operation()
            .filter(|bytes| *bytes != [0; 16])
            .ok_or(Denial::Unavailable)?;
        let nonce: [u8; 32] = Sha256::new()
            .chain_update(b"setjoin/eas/provision/v1\0")
            .chain_update(sequence.to_be_bytes())
            .chain_update(entropy)
            .finalize()
            .into();
        state.sequence = sequence;
        state.pending.push(Pending {
            binding: live,
            digest: CtOutput::new(Sha256::digest(nonce)),
            expires_at,
        });
        Ok(Challenge { nonce, expires_at })
    }

    /// Match and remove under the same lock. There is no separate check
    /// operation and no way to import a caller-selected nonce.
    pub fn consume(&self, live: Binding, presented: &[u8], now: i64) -> Result<(), Denial> {
        let (mut state, _) = self.observe(live, now)?;
        let nonce: &[u8; 32] = presented.try_into().map_err(|_| Denial::InvalidChallenge)?;
        let digest = CtOutput::<Sha256>::new(Sha256::digest(nonce));
        let mut consumed = false;
        // CtOutput uses constant-time equality. Scan all pending entries
        // for this enrollment even after a match.
        state.pending.retain(|entry| {
            let matches = entry.binding == live && entry.digest == digest;
            consumed |= matches;
            !matches
        });
        if consumed {
            Ok(())
        } else {
            Err(Denial::InvalidChallenge)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::Enrollment;
    use setjoin_contracts::ids::ActorId;
    use std::sync::Barrier;
    use std::thread;

    fn binding(tenant_id: i64, owner: i64, device: i64, generation: u64) -> Binding {
        Binding {
            tenant_id,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap(),
        }
    }

    #[test]
    fn limits_are_checked_before_reserving_the_table() {
        for (capacity, ttl) in [
            (0, 1),
            (MAX_CHALLENGES + 1, 1),
            (usize::MAX, 1),
            (1, 0),
            (1, MAX_TTL_SECS + 1),
            (1, u32::MAX),
        ] {
            assert_eq!(
                ProvisionNonceLedger::new(capacity, ttl).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        assert!(ProvisionNonceLedger::new(MAX_CHALLENGES, MAX_TTL_SECS).is_ok());
    }

    #[test]
    fn each_binding_component_must_match_without_burning_the_challenge() {
        let ledger = ProvisionNonceLedger::new(1, 10).unwrap();
        let live = binding(1, 2, 3, 4);
        for tenant in [0, -1] {
            let invalid = binding(tenant, 2, 3, 4);
            assert_eq!(ledger.issue(invalid, 1).err(), Some(Denial::InvalidBinding));
            assert_eq!(ledger.consume(invalid, &[], 1), Err(Denial::InvalidBinding));
        }
        let challenge = ledger.issue(live, 1).unwrap();
        for foreign in [
            binding(9, 2, 3, 4),
            binding(1, 9, 3, 4),
            binding(1, 2, 9, 4),
            binding(1, 2, 3, 5),
        ] {
            assert_eq!(
                ledger.consume(foreign, &challenge.nonce, 2),
                Err(Denial::InvalidChallenge)
            );
        }
        assert_eq!(ledger.consume(live, &challenge.nonce, 2), Ok(()));
    }

    #[test]
    fn only_the_exact_echo_works_and_slot_reuse_does_not_restore_it() {
        let ledger = ProvisionNonceLedger::new(1, 10).unwrap();
        let live = binding(1, 2, 3, 4);
        let first = ledger.issue(live, 10).unwrap();
        for bad in [&[][..], &[0; 31], &[0; 32], &[0; 33]] {
            assert_eq!(ledger.consume(live, bad, 10), Err(Denial::InvalidChallenge));
        }
        for index in 0..first.nonce.len() {
            let mut bad = first.nonce;
            bad[index] ^= 1;
            assert_eq!(
                ledger.consume(live, &bad, 10),
                Err(Denial::InvalidChallenge)
            );
        }
        assert_eq!(ledger.consume(live, &first.nonce, 10), Ok(()));
        let next = ledger.issue(live, 10).unwrap();
        assert_eq!(
            ledger.consume(live, &first.nonce, 10),
            Err(Denial::InvalidChallenge)
        );
        assert_eq!(ledger.consume(live, &next.nonce, 10), Ok(()));
    }

    #[test]
    fn full_table_refuses_retries_and_other_tenants_without_evicting() {
        let ledger = ProvisionNonceLedger::new(2, 10).unwrap();
        let live = binding(1, 2, 3, 4);
        let other = binding(2, 2, 3, 4);
        let first = ledger.issue(live, 5).unwrap();
        let second = ledger.issue(live, 6).unwrap();
        for target in [live, other] {
            assert_eq!(ledger.issue(target, 13).err(), Some(Denial::AtCapacity));
        }
        assert_eq!(ledger.consume(live, &first.nonce, 14), Ok(()));
        let third = ledger.issue(other, 14).unwrap();
        assert_eq!(ledger.consume(live, &second.nonce, 15), Ok(()));
        assert_eq!(ledger.consume(other, &third.nonce, 15), Ok(()));
    }

    #[test]
    fn expiry_is_exclusive_and_only_reclaims_expired_slots() {
        let ledger = ProvisionNonceLedger::new(2, 3).unwrap();
        let live = binding(1, 2, 3, 4);
        let expired = ledger.issue(live, 10).unwrap();
        assert_eq!(expired.expires_at, 13);
        let pending = ledger.issue(live, 11).unwrap();
        assert_eq!(ledger.issue(live, 12).err(), Some(Denial::AtCapacity));
        let fresh = ledger.issue(live, 13).unwrap();
        assert_eq!(
            ledger.consume(live, &expired.nonce, 13),
            Err(Denial::InvalidChallenge)
        );
        assert_eq!(ledger.consume(live, &pending.nonce, 13), Ok(()));
        assert_eq!(
            ledger.consume(live, &fresh.nonce, 16),
            Err(Denial::InvalidChallenge)
        );
        assert_eq!(
            ledger.consume(live, &fresh.nonce, 15),
            Err(Denial::InvalidClock)
        );
    }

    #[test]
    fn full_table_and_bad_echo_still_fence_clock_rollback() {
        let ledger = ProvisionNonceLedger::new(1, 10).unwrap();
        let live = binding(1, 2, 3, 4);
        assert_eq!(ledger.issue(live, -1).err(), Some(Denial::InvalidClock));
        assert_eq!(ledger.consume(live, &[], -1), Err(Denial::InvalidClock));
        let challenge = ledger.issue(live, 10).unwrap();
        assert_eq!(ledger.issue(live, 14).err(), Some(Denial::AtCapacity));
        assert_eq!(
            ledger.consume(live, &challenge.nonce, 13),
            Err(Denial::InvalidClock)
        );
        assert_eq!(ledger.consume(live, &[], 17), Err(Denial::InvalidChallenge));
        assert_eq!(ledger.issue(live, 16).err(), Some(Denial::InvalidClock));
        assert_eq!(ledger.consume(live, &challenge.nonce, 17), Ok(()));
    }

    #[test]
    fn overflowing_deadline_preserves_clock_and_pending_challenge() {
        let ledger = ProvisionNonceLedger::new(1, 10).unwrap();
        let live = binding(1, 2, 3, 4);
        let pending = ledger.issue(live, 10).unwrap();
        assert_eq!(
            ledger.issue(live, i64::MAX).err(),
            Some(Denial::InvalidClock)
        );
        assert_eq!(
            ledger.consume(live, &pending.nonce, i64::MAX),
            Err(Denial::InvalidClock)
        );
        assert_eq!(ledger.consume(live, &pending.nonce, 10), Ok(()));
        let next = ledger.issue(live, 11).unwrap();
        assert_eq!(ledger.consume(live, &next.nonce, 12), Ok(()));
    }

    #[test]
    fn invalid_tenants_cannot_advance_the_clock_or_expire_challenges() {
        let ledger = ProvisionNonceLedger::new(1, 10).unwrap();
        let live = binding(1, 2, 3, 4);
        for tenant in [0, -1] {
            let pending = ledger.issue(live, 10).unwrap();
            let invalid = binding(tenant, 2, 3, 4);
            for now in [i64::MAX - 10, i64::MAX] {
                assert_eq!(
                    ledger.issue(invalid, now).err(),
                    Some(Denial::InvalidBinding)
                );
                assert_eq!(
                    ledger.consume(invalid, &pending.nonce, now),
                    Err(Denial::InvalidBinding)
                );
            }
            assert_eq!(ledger.consume(live, &pending.nonce, 10), Ok(()));
        }
    }

    #[test]
    fn exhausted_sequence_never_wraps_or_invalidates_pending_entries() {
        let mut ledger = ProvisionNonceLedger::new(2, 1).unwrap();
        let live = binding(1, 2, 3, 4);
        ledger.state.get_mut().unwrap().sequence = u64::MAX - 1;
        let last = ledger.issue(live, 1).unwrap();
        assert_eq!(ledger.issue(live, 1).err(), Some(Denial::Unavailable));
        assert_eq!(ledger.consume(live, &last.nonce, 1), Ok(()));
    }

    #[test]
    fn racing_consumers_have_exactly_one_winner() {
        let ledger = ProvisionNonceLedger::new(1, 1).unwrap();
        let live = binding(1, 2, 3, 4);
        let challenge = ledger.issue(live, 1).unwrap();
        let barrier = Barrier::new(2);
        let attempt = || {
            barrier.wait();
            ledger.consume(live, &challenge.nonce, 1)
        };
        thread::scope(|scope| {
            let peer = scope.spawn(attempt);
            let results = (attempt(), peer.join().unwrap());
            assert!(matches!(
                results,
                (Ok(()), Err(Denial::InvalidChallenge)) | (Err(Denial::InvalidChallenge), Ok(()))
            ));
        });
    }
}
