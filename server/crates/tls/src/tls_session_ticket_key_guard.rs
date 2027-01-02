//! Opt-in admission for one tenant's ticket key store. Serialize each operation
//! with the actual key use. Supply authoritative key metadata and Unix seconds,
//! never a digest, status or clock taken from the ticket. Return a uniform
//! refusal to peers. The guard never consumes key bytes or ticket contents.
//!
//! Keep one guard for the store's lifetime. On state loss or history exhaustion
//! discard the entire key set and start with fresh random keys. Never reload a
//! previously used key into a fresh guard. This does not change rustls's Ticketer.
#![forbid(unsafe_code)]

use crate::cipher_suite_floor_guard::MAX_TICKET_LIFETIME_SECS;
use std::collections::VecDeque;

/// Previous decrypt-only epochs, excluding the issuer.
pub const MAX_OVERLAP: usize = 4;
pub const MAX_EPOCHS_PER_TENANT: usize = 4096;

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    /// Normal rotation is due at this age. Issuance stops even if rotation fails.
    pub rotation_secs: u32,
    /// Absolute key lifetime from installation, including any overlap.
    pub max_lifetime_secs: u32,
    /// Zero requires expiry or explicit retirement before replacement.
    pub max_overlap: usize,
}

/// Bind the generation to the SHA-256 digest of a fresh, random 256-bit key.
/// The key store must ensure entropy. A digest can only identify known bad inputs.
pub struct Epoch<'a> {
    pub tenant_id: i64,
    pub generation: u64,
    pub key_sha256: &'a [u8; 32],
}

#[derive(Clone, Copy)]
pub enum Status {
    Live,
    Unknown,
    Retired,
    Compromised,
}

#[derive(Clone, Copy)]
pub enum Usage {
    Issue { lifetime_secs: u32 },
    Decrypt,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Denial {
    InvalidPolicy,
    InvalidClock,
    InvalidBinding,
    WeakDigest,
    ReusedKey,
    StaleGeneration,
    RotationNotDue,
    OverlapLimit,
    Retired,
    UnknownStatus,
    CannotIssue,
    InvalidLifetime,
    Capacity,
}

/// Trusted host primitives. Compare the entire digest in constant time.
pub trait Checks {
    fn same_digest(&self, left: &[u8; 32], right: &[u8; 32]) -> bool;
    fn sha256(&self, input: &[u8]) -> [u8; 32];
}

/// Invoke `setjoin_tls::tls_session_ticket_key_checks!(KeyChecks)` in the host
/// with sha2 0.10 and digest's mac feature (enabled by hmac 0.12).
#[macro_export]
macro_rules! tls_session_ticket_key_checks {
    ($vis:vis $name:ident) => {
        $vis struct $name;

        impl $crate::tls_session_ticket_key_guard::Checks for $name {
            fn same_digest(&self, left: &[u8; 32], right: &[u8; 32]) -> bool {
                use ::sha2::{digest::CtOutput, Sha256};
                CtOutput::<Sha256>::new((*left).into()) == CtOutput::new((*right).into())
            }

            fn sha256(&self, input: &[u8]) -> [u8; 32] {
                use ::sha2::{Digest, Sha256};
                Sha256::digest(input).into()
            }
        }
    };
}

struct Binding {
    generation: u64,
    // Keep only a second hash for reuse detection after zeroization.
    fingerprint: [u8; 32],
}

struct Window {
    generation: u64,
    rotate_at: i64,
    expires_at: i64,
}

/// History is append-only. An installed generation missing from `live` is
/// permanently retired. Removing the issuer never promotes an older key.
pub struct Guard<C, W: FnMut(u64)> {
    policy: Policy,
    checks: C,
    zeroize: W,
    history: Vec<Binding>,
    live: VecDeque<Window>,
    last_now: i64,
}

impl<C: Checks, W: FnMut(u64)> Guard<C, W> {
    /// Supply an infallible, synchronous key-store eraser scoped to this tenant.
    /// It must wipe all copies for that generation, including cached decryptors.
    pub fn new(policy: Policy, checks: C, zeroize: W) -> Result<Self, Denial> {
        if policy.tenant_id <= 0
            || !(1..=MAX_TICKET_LIFETIME_SECS).contains(&policy.max_lifetime_secs)
            || !(1..=policy.max_lifetime_secs).contains(&policy.rotation_secs)
            || policy.max_overlap > MAX_OVERLAP
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut live = VecDeque::new();
        live.try_reserve_exact(MAX_OVERLAP + 1)
            .map_err(|_| Denial::Capacity)?;
        Ok(Self {
            policy,
            checks,
            zeroize,
            history: Vec::new(),
            live,
            last_now: 0,
        })
    }

    fn binding(&self, epoch: &Epoch<'_>) -> Result<Binding, Denial> {
        if epoch.tenant_id != self.policy.tenant_id || epoch.generation == 0 {
            return Err(Denial::InvalidBinding);
        }
        let digest = epoch.key_sha256;
        let checks = &self.checks;
        let [first, ..] = *digest;
        // Reject uniform placeholders and fingerprints of empty or zero keys.
        if checks.same_digest(digest, &[0; 32])
            | checks.same_digest(digest, &[first; 32])
            | checks.same_digest(digest, &checks.sha256(&[]))
            | checks.same_digest(digest, &checks.sha256(&[0; 32]))
        {
            return Err(Denial::WeakDigest);
        }
        Ok(Binding {
            generation: epoch.generation,
            fingerprint: checks.sha256(digest),
        })
    }

    fn installed(&self, binding: &Binding) -> Result<bool, Denial> {
        let generation = binding.generation;
        let Ok(index) = self
            .history
            .binary_search_by_key(&generation, |b| b.generation)
        else {
            return Ok(false);
        };
        let stored = self.history.get(index).ok_or(Denial::InvalidBinding)?;
        if !self
            .checks
            .same_digest(&stored.fingerprint, &binding.fingerprint)
        {
            return Err(Denial::InvalidBinding);
        }
        if !self.live.iter().any(|w| w.generation == generation) {
            return Err(Denial::Retired);
        }
        Ok(true)
    }

    fn require_live(&self, epoch: &Epoch<'_>) -> Result<(), Denial> {
        let binding = self.binding(epoch)?;
        if !self.installed(&binding)? {
            return Err(Denial::InvalidBinding);
        }
        Ok(())
    }

    fn clock(&self, now: i64, seconds: u32) -> Result<i64, Denial> {
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        now.checked_add(i64::from(seconds))
            .ok_or(Denial::InvalidClock)
    }

    /// Also call on a timer to erase expired keys while the listener is idle.
    pub fn expire(&mut self, now: i64) -> Result<(), Denial> {
        self.clock(now, self.policy.max_lifetime_secs)?;
        self.last_now = now;
        // Fixed lifetime and monotonic installation keep the queue in expiry
        // order. Remove each epoch before calling out to the key store.
        while self.live.front().is_some_and(|w| now >= w.expires_at) {
            let window = self.live.pop_front().ok_or(Denial::InvalidBinding)?;
            (self.zeroize)(window.generation);
        }
        Ok(())
    }

    /// Install the first or next issuer. The caller owns disposal of candidates
    /// that fail admission. A terminal issuer permits immediate replacement.
    pub fn rotate(&mut self, epoch: &Epoch<'_>, now: i64) -> Result<(), Denial> {
        let binding = self.binding(epoch)?;
        let installed = self.installed(&binding)?;
        let expires_at = self.clock(now, self.policy.max_lifetime_secs)?;
        let rotate_at = self.clock(now, self.policy.rotation_secs)?;
        // A failed replacement must not let clock rollback reopen issuance.
        self.last_now = now;
        if installed
            || self
                .history
                .last()
                .is_some_and(|b| b.generation >= epoch.generation)
        {
            return Err(Denial::StaleGeneration);
        }
        if self.history.len() >= MAX_EPOCHS_PER_TENANT {
            return Err(Denial::Capacity);
        }
        let mut reused = false;
        for prior in &self.history {
            reused |= self
                .checks
                .same_digest(&prior.fingerprint, &binding.fingerprint);
        }
        if reused {
            return Err(Denial::ReusedKey);
        }
        if self.live.back().is_some_and(|w| now < w.rotate_at) {
            return Err(Denial::RotationNotDue);
        }
        if self.live.iter().filter(|w| now < w.expires_at).count() > self.policy.max_overlap {
            return Err(Denial::OverlapLimit);
        }
        self.history.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.expire(now)?;
        self.history.push(binding);
        self.live.push_back(Window {
            generation: epoch.generation,
            rotate_at,
            expires_at,
        });
        Ok(())
    }

    /// Latch an authoritative retirement or compromise outside a handshake.
    /// Repeated notices cannot invoke the eraser twice.
    pub fn retire(&mut self, epoch: &Epoch<'_>) -> Result<(), Denial> {
        self.require_live(epoch)?;
        self.live.retain(|w| w.generation != epoch.generation);
        (self.zeroize)(epoch.generation);
        Ok(())
    }

    /// Check every attempted operation, including resumed handshakes. Matching
    /// terminal evidence takes priority over clock, usage and status checks.
    pub fn authorize(
        &mut self,
        epoch: &Epoch<'_>,
        status: Status,
        usage: Usage,
        now: i64,
    ) -> Result<(), Denial> {
        if matches!(status, Status::Retired | Status::Compromised) {
            self.retire(epoch)?;
            return Err(Denial::Retired);
        }
        self.require_live(epoch)?;
        let ticket_expiry = match usage {
            Usage::Issue { lifetime_secs } => {
                if !(1..=self.policy.max_lifetime_secs).contains(&lifetime_secs) {
                    return Err(Denial::InvalidLifetime);
                }
                Some(self.clock(now, lifetime_secs)?)
            }
            Usage::Decrypt => None,
        };
        self.expire(now)?;
        let window = self
            .live
            .iter()
            .find(|w| w.generation == epoch.generation)
            .ok_or(Denial::Retired)?;
        if !matches!(status, Status::Live) {
            return Err(Denial::UnknownStatus);
        }
        if let Some(expires_at) = ticket_expiry {
            if now >= window.rotate_at {
                return Err(Denial::CannotIssue);
            }
            if expires_at > window.expires_at {
                return Err(Denial::InvalidLifetime);
            }
        }
        Ok(())
    }
}

impl<C, W: FnMut(u64)> Drop for Guard<C, W> {
    fn drop(&mut self) {
        for window in &self.live {
            (self.zeroize)(window.generation);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    // The host provides RustCrypto. Use the TLS provider's SHA-256 for fixtures.
    struct TestChecks;

    impl Checks for TestChecks {
        fn same_digest(&self, left: &[u8; 32], right: &[u8; 32]) -> bool {
            left == right
        }

        fn sha256(&self, input: &[u8]) -> [u8; 32] {
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
                .tls13()
                .unwrap()
                .common
                .hash_provider
                .hash(input)
                .as_ref()
                .try_into()
                .unwrap()
        }
    }

    const POLICY: Policy = Policy {
        tenant_id: 7,
        rotation_secs: 10,
        max_lifetime_secs: 30,
        max_overlap: 1,
    };
    const ISSUE: Usage = Usage::Issue { lifetime_secs: 1 };

    fn epoch(generation: u64, key_sha256: &[u8; 32]) -> Epoch<'_> {
        Epoch {
            tenant_id: 7,
            generation,
            key_sha256,
        }
    }

    #[test]
    fn policy_bounds_are_exact() {
        for policy in [
            Policy {
                tenant_id: 0,
                ..POLICY
            },
            Policy {
                rotation_secs: 0,
                ..POLICY
            },
            Policy {
                rotation_secs: 31,
                ..POLICY
            },
            Policy {
                max_lifetime_secs: 0,
                ..POLICY
            },
            Policy {
                max_lifetime_secs: MAX_TICKET_LIFETIME_SECS + 1,
                ..POLICY
            },
            Policy {
                max_overlap: MAX_OVERLAP + 1,
                ..POLICY
            },
            Policy {
                max_overlap: usize::MAX,
                ..POLICY
            },
        ] {
            assert!(matches!(
                Guard::new(policy, TestChecks, |_| {}),
                Err(Denial::InvalidPolicy)
            ));
        }
        let policy = Policy {
            rotation_secs: MAX_TICKET_LIFETIME_SECS,
            max_lifetime_secs: MAX_TICKET_LIFETIME_SECS,
            max_overlap: MAX_OVERLAP,
            ..POLICY
        };
        assert!(Guard::new(policy, TestChecks, |_| {}).is_ok());
    }

    #[test]
    fn reject_weak_digests_and_generation_reuse_without_consuming_a_slot() {
        let mut guard = Guard::new(POLICY, TestChecks, |_| {}).unwrap();
        for digest in [
            [0; 32],
            [1; 32],
            [255; 32],
            TestChecks.sha256(&[]),
            TestChecks.sha256(&[0; 32]),
        ] {
            assert_eq!(guard.rotate(&epoch(1, &digest), 0), Err(Denial::WeakDigest));
        }
        let a = TestChecks.sha256(b"a");
        let b = TestChecks.sha256(b"b");
        assert_eq!(guard.rotate(&epoch(0, &a), 0), Err(Denial::InvalidBinding));
        guard.rotate(&epoch(2, &a), 0).unwrap();
        assert_eq!(
            guard.rotate(&epoch(2, &a), 10),
            Err(Denial::StaleGeneration)
        );
        assert_eq!(
            guard.authorize(&epoch(2, &a), Status::Live, ISSUE, 9),
            Err(Denial::InvalidClock)
        );
        assert_eq!(guard.rotate(&epoch(2, &b), 10), Err(Denial::InvalidBinding));
        assert_eq!(
            guard.rotate(&epoch(1, &b), 10),
            Err(Denial::StaleGeneration)
        );
        assert_eq!(guard.rotate(&epoch(3, &a), 10), Err(Denial::ReusedKey));
        guard.rotate(&epoch(u64::MAX, &b), 10).unwrap();
        assert_eq!(
            guard.rotate(&epoch(3, &a), 20),
            Err(Denial::StaleGeneration)
        );
    }

    #[test]
    fn cadence_overlap_and_exclusive_expiry_do_not_extend_each_other() {
        let wiped = RefCell::new(Vec::new());
        let mut guard = Guard::new(POLICY, TestChecks, |g| wiped.borrow_mut().push(g)).unwrap();
        let keys = [b"a", b"b", b"c"].map(|k| TestChecks.sha256(k));
        let a = epoch(1, &keys[0]);
        let b = epoch(2, &keys[1]);
        let c = epoch(3, &keys[2]);
        guard.rotate(&a, 0).unwrap();
        assert_eq!(guard.rotate(&b, 9), Err(Denial::RotationNotDue));
        for lifetime_secs in [0, 22, u32::MAX] {
            assert_eq!(
                guard.authorize(&a, Status::Live, Usage::Issue { lifetime_secs }, 9),
                Err(Denial::InvalidLifetime)
            );
        }
        guard
            .authorize(&a, Status::Live, Usage::Issue { lifetime_secs: 21 }, 9)
            .unwrap();
        assert_eq!(
            guard.authorize(&a, Status::Live, ISSUE, 10),
            Err(Denial::CannotIssue)
        );
        guard.rotate(&b, 10).unwrap();
        assert_eq!(
            guard.authorize(&a, Status::Live, ISSUE, 10),
            Err(Denial::CannotIssue)
        );
        guard.authorize(&b, Status::Live, ISSUE, 10).unwrap();
        assert_eq!(guard.rotate(&c, 20), Err(Denial::OverlapLimit));
        assert_eq!(
            guard.authorize(&b, Status::Live, ISSUE, 19),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            guard.authorize(&b, Status::Live, ISSUE, 20),
            Err(Denial::CannotIssue)
        );
        guard
            .authorize(&a, Status::Live, Usage::Decrypt, 29)
            .unwrap();
        assert_eq!(
            guard.authorize(&a, Status::Live, Usage::Decrypt, 30),
            Err(Denial::Retired)
        );
        assert_eq!(
            guard.authorize(&a, Status::Live, Usage::Decrypt, 1),
            Err(Denial::Retired)
        );
        assert_eq!(
            guard.rotate(&epoch(3, &keys[0]), 30),
            Err(Denial::ReusedKey)
        );
        guard.rotate(&c, 30).unwrap();
        assert_eq!(*wiped.borrow(), [1]);
        guard.expire(40).unwrap();
        assert_eq!(*wiped.borrow(), [1, 2]);
        drop(guard);
        assert_eq!(wiped.into_inner(), [1, 2, 3]);
    }

    #[test]
    fn terminal_evidence_wins_even_on_invalid_attempts_and_wipes_once() {
        let a = TestChecks.sha256(b"a");
        let b = TestChecks.sha256(b"b");
        let first = epoch(1, &a);
        for status in [Status::Retired, Status::Compromised] {
            for now in [-1, 9, i64::MAX, 100] {
                let wiped = RefCell::new(Vec::new());
                let mut guard =
                    Guard::new(POLICY, TestChecks, |g| wiped.borrow_mut().push(g)).unwrap();
                guard.rotate(&first, 10).unwrap();
                assert_eq!(
                    guard.authorize(&first, status, Usage::Issue { lifetime_secs: 0 }, now),
                    Err(Denial::Retired)
                );
                for retry in [Status::Unknown, Status::Live, status] {
                    for clock in [-1, 11, i64::MAX] {
                        assert_eq!(
                            guard.authorize(&first, retry, Usage::Decrypt, clock),
                            Err(Denial::Retired)
                        );
                    }
                }
                assert_eq!(guard.rotate(&first, -1), Err(Denial::Retired));
                assert_eq!(guard.rotate(&epoch(2, &a), 11), Err(Denial::ReusedKey));
                guard.rotate(&epoch(2, &b), 11).unwrap();
                assert_eq!(*wiped.borrow(), [1]);
            }
        }
    }

    #[test]
    fn only_matching_evidence_can_erase_an_overlap_key() {
        let mut guard = Guard::new(POLICY, TestChecks, |_| {}).unwrap();
        let a = TestChecks.sha256(b"a");
        let b = TestChecks.sha256(b"b");
        let first = epoch(1, &a);
        let second = epoch(2, &b);
        guard.rotate(&first, 0).unwrap();
        guard.rotate(&second, 10).unwrap();
        for wrong in [
            Epoch {
                tenant_id: 8,
                ..first
            },
            epoch(1, &b),
            epoch(3, &a),
            epoch(0, &a),
        ] {
            assert_eq!(
                guard.authorize(&wrong, Status::Compromised, Usage::Decrypt, -1),
                Err(Denial::InvalidBinding)
            );
        }
        assert_eq!(
            guard.authorize(&first, Status::Unknown, Usage::Decrypt, 10),
            Err(Denial::UnknownStatus)
        );
        guard
            .authorize(&first, Status::Live, Usage::Decrypt, 10)
            .unwrap();
        let denied = guard.authorize(&first, Status::Compromised, ISSUE, -1);
        assert_eq!(format!("{denied:?}"), "Err(Retired)");
        assert_eq!(
            guard.authorize(&first, Status::Live, Usage::Decrypt, 10),
            Err(Denial::Retired)
        );
        guard.authorize(&second, Status::Live, ISSUE, 10).unwrap();
    }

    #[test]
    fn full_history_never_evicts_a_latch_or_prevents_erasure() {
        let wiped = RefCell::new(Vec::new());
        let mut guard = Guard::new(POLICY, TestChecks, |g| wiped.borrow_mut().push(g)).unwrap();
        // Preload expired history to avoid a quadratic rotation loop.
        let limit = u64::try_from(MAX_EPOCHS_PER_TENANT).unwrap();
        for generation in 1..limit {
            let digest = TestChecks.sha256(&generation.to_be_bytes());
            let binding = guard.binding(&epoch(generation, &digest)).unwrap();
            guard.history.push(binding);
        }
        let a = TestChecks.sha256(b"a");
        let b = TestChecks.sha256(b"b");
        let current = epoch(limit, &a);
        guard.rotate(&current, 10).unwrap();
        assert_eq!(
            guard.rotate(&epoch(limit + 1, &b), 20),
            Err(Denial::Capacity)
        );
        assert_eq!(
            guard.authorize(&current, Status::Live, ISSUE, 19),
            Err(Denial::InvalidClock)
        );
        guard.retire(&current).unwrap();
        assert_eq!(guard.retire(&current), Err(Denial::Retired));
        assert_eq!(*wiped.borrow(), [limit]);
        let oldest = TestChecks.sha256(&1_u64.to_be_bytes());
        assert_eq!(
            guard.authorize(&epoch(1, &oldest), Status::Live, ISSUE, -1),
            Err(Denial::Retired)
        );
    }

    #[test]
    fn invalid_clocks_cannot_expire_keys_or_poison_future_rotations() {
        let mut guard = Guard::new(
            Policy {
                max_overlap: 0,
                ..POLICY
            },
            TestChecks,
            |_| {},
        )
        .unwrap();
        let a = TestChecks.sha256(b"a");
        let b = TestChecks.sha256(b"b");
        let first = epoch(1, &a);
        let second = epoch(2, &b);
        for now in [-1, i64::MAX, i64::MAX - 29] {
            assert_eq!(guard.rotate(&first, now), Err(Denial::InvalidClock));
        }
        guard.rotate(&first, 10).unwrap();
        assert_eq!(
            guard.authorize(
                &first,
                Status::Live,
                Usage::Issue {
                    lifetime_secs: u32::MAX
                },
                i64::MAX - 31
            ),
            Err(Denial::InvalidLifetime)
        );
        for now in [-1, 9, i64::MAX, i64::MAX - 29] {
            assert_eq!(
                guard.authorize(&first, Status::Live, Usage::Decrypt, now),
                Err(Denial::InvalidClock)
            );
            assert_eq!(guard.rotate(&second, now), Err(Denial::InvalidClock));
        }
        guard.authorize(&first, Status::Live, ISSUE, 11).unwrap();
        assert_eq!(
            guard.authorize(&first, Status::Live, ISSUE, 10),
            Err(Denial::InvalidClock)
        );
        assert_eq!(guard.rotate(&second, 20), Err(Denial::OverlapLimit));
        guard.rotate(&second, 40).unwrap();
        assert_eq!(
            guard.authorize(&first, Status::Live, Usage::Decrypt, 40),
            Err(Denial::Retired)
        );
    }
}
