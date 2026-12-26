//! In-memory freshness and revocation for one authorized direct CRL scope.
//! The caller verifies signatures, issuer authority, distribution point and
//! coverage, and supplies complete lists of positive revocations. Never treat
//! a truncated list, an indirect CRL or an unverified response as evidence.
//! Serialize observations and checks on the same guard. Replay trusted durable
//! history before serving checks after a restart. Dropping a guard loses its
//! latches. Capacity exhaustion permanently disables admission for the scope.
#![forbid(unsafe_code)]

use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::HashSet;

/// Limit both the input count and the lifetime union for this binding.
pub const MAX_SERIALS: usize = 65_536;
pub const MAX_AGE_SECS: i64 = 30 * 86_400;
pub const MAX_FUTURE_SKEW_SECS: i64 = 300;

/// The distribution point ID is an opaque, case-sensitive visible ASCII ID.
#[derive(Clone, Copy)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub issuer_spki_sha256: [u8; 32],
    pub crl_dp_id: &'a str,
}

impl Binding<'_> {
    fn key(self) -> Result<CtOutput<Sha256>, Denial> {
        if self.tenant_id <= 0
            || !(1..=256).contains(&self.crl_dp_id.len())
            || !self.crl_dp_id.bytes().all(|b| b.is_ascii_graphic())
            || CtOutput::<Sha256>::new(self.issuer_spki_sha256.into())
                == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        // Fixed-width tenant and issuer leave just one variable-length field.
        let digest = Sha256::new()
            .chain_update(self.tenant_id.to_be_bytes())
            .chain_update(self.issuer_spki_sha256)
            .chain_update(self.crl_dp_id.as_bytes());
        Ok(CtOutput::new(digest.finalize()))
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive age limit, from one second through MAX_AGE_SECS.
    pub max_age_secs: i64,
    /// Applies only to thisUpdate, never to nextUpdate.
    pub max_future_skew_secs: i64,
}

/// Times are Unix seconds. Reject missing fields and out-of-range integers
/// during decoding. Only a complete base has no deltaCRLIndicator.
#[derive(Clone, Copy)]
pub struct VerifiedCrl<'a> {
    pub binding: Binding<'a>,
    /// Positive and strictly increasing across both complete and delta CRLs.
    pub crl_number: u64,
    /// Must name the current complete CRL, never an intervening delta.
    pub base_crl_number: Option<u64>,
    /// Cannot precede the last accepted update, even on base replacement.
    pub this_update: i64,
    /// Exclusive deadline, strictly later than this_update.
    pub next_update: i64,
    /// Minimal unsigned big-endian magnitudes without DER sign padding.
    pub revoked_serials: &'a [&'a [u8]],
}

/// Fixed diagnostic codes. Inputs and guard state deliberately omit Debug.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    InvalidSerial,
    Revoked,
    Capacity,
    InvalidPolicy,
    InvalidClock,
    MissingBase,
    WrongBase,
    InvalidNumber,
    NumberRollback,
    UpdateRollback,
    InvalidWindow,
    Future,
    Stale,
    Expired,
}

#[derive(Clone, Copy)]
struct Update {
    number: u64,
    this_update: i64,
    next_update: i64,
}

impl Update {
    fn fresh(self, now: i64, latest_allowed: i64, policy: Policy) -> Result<(), Denial> {
        if self.this_update < 0 || self.next_update <= self.this_update {
            return Err(Denial::InvalidWindow);
        }
        if self.this_update > latest_allowed {
            return Err(Denial::Future);
        }
        if now >= self.next_update {
            return Err(Denial::Expired);
        }
        if now
            .checked_sub(self.this_update)
            .ok_or(Denial::InvalidClock)?
            > policy.max_age_secs
        {
            return Err(Denial::Stale);
        }
        Ok(())
    }
}

struct Chain {
    base: Update,
    latest: Update,
}

fn serial_key(serial: &[u8]) -> Result<[u8; 32], Denial> {
    if !(1..=20).contains(&serial.len()) || serial.first() == Some(&0) {
        return Err(Denial::InvalidSerial);
    }
    Ok(Sha256::digest(serial).into())
}

/// One fixed tenant/issuer/DP bucket. Evidence can never create more buckets.
pub struct Guard {
    binding: CtOutput<Sha256>,
    revoked: HashSet<[u8; 32]>,
    exhausted: bool,
    chain: Option<Chain>,
    last_now: i64,
}

impl Guard {
    /// Resolve the expected binding independently of the CRL and certificate.
    pub fn new(expected: Binding<'_>) -> Result<Self, Denial> {
        Ok(Self {
            binding: expected.key()?,
            revoked: HashSet::new(),
            exhausted: false,
            chain: None,
            last_now: 0,
        })
    }

    fn require_binding(&self, binding: Binding<'_>) -> Result<(), Denial> {
        if self.binding != binding.key()? {
            return Err(Denial::WrongBinding);
        }
        Ok(())
    }

    fn latch(&mut self, serials: &[&[u8]]) -> Result<(), Denial> {
        // Losing even one positive would make every subsequent omission unsafe.
        if self.exhausted || serials.len() > MAX_SERIALS {
            self.exhausted = true;
            return Err(Denial::Capacity);
        }
        let mut result = Ok(());
        for serial in serials {
            let Ok(key) = serial_key(serial) else {
                // Still record every valid positive after a malformed entry.
                result = Err(Denial::InvalidSerial);
                continue;
            };
            if self.revoked.contains(&key) {
                continue;
            }
            if self.revoked.len() >= MAX_SERIALS || self.revoked.try_reserve(1).is_err() {
                self.exhausted = true;
                return Err(Denial::Capacity);
            }
            self.revoked.insert(key);
        }
        result
    }

    fn clock(&mut self, policy: Policy, now: i64) -> Result<i64, Denial> {
        if !(1..=MAX_AGE_SECS).contains(&policy.max_age_secs)
            || !(0..=MAX_FUTURE_SKEW_SECS).contains(&policy.max_future_skew_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let latest_allowed = now
            .checked_add(policy.max_future_skew_secs)
            .ok_or(Denial::InvalidClock)?;
        // Even a failed freshness check must prevent clock rollback reviving a list.
        self.last_now = now;
        Ok(latest_allowed)
    }

    /// Observe every verified list, even on a bad clock. Matching revocations
    /// survive any error. Only success advances the accepted base/delta chain.
    pub fn observe(
        &mut self,
        crl: VerifiedCrl<'_>,
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        self.require_binding(crl.binding)?;
        self.latch(crl.revoked_serials)?;
        let latest_allowed = self.clock(policy, now)?;
        let update = Update {
            number: crl.crl_number,
            this_update: crl.this_update,
            next_update: crl.next_update,
        };
        if update.number == 0 {
            return Err(Denial::InvalidNumber);
        }
        update.fresh(now, latest_allowed, policy)?;
        if let Some(chain) = &self.chain {
            if update.number <= chain.latest.number {
                return Err(Denial::NumberRollback);
            }
            if update.this_update < chain.latest.this_update {
                return Err(Denial::UpdateRollback);
            }
        }
        let base = match crl.base_crl_number {
            None => update,
            Some(number) => {
                let base = self.chain.as_ref().ok_or(Denial::MissingBase)?.base;
                if number != base.number {
                    return Err(Denial::WrongBase);
                }
                base.fresh(now, latest_allowed, policy)?;
                base
            }
        };
        self.chain = Some(Chain {
            base,
            latest: update,
        });
        Ok(())
    }

    /// Check a certificate's minimal unsigned serial under the live policy.
    /// Success only clears this revocation check. Never fall back to an older
    /// list when a delta has expired.
    pub fn check(
        &mut self,
        binding: Binding<'_>,
        serial: &[u8],
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        self.require_binding(binding)?;
        if self.revoked.contains(&serial_key(serial)?) {
            return Err(Denial::Revoked);
        }
        if self.exhausted {
            return Err(Denial::Capacity);
        }
        let latest_allowed = self.clock(policy, now)?;
        let chain = self.chain.as_ref().ok_or(Denial::MissingBase)?;
        chain.base.fresh(now, latest_allowed, policy)?;
        chain.latest.fresh(now, latest_allowed, policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const SCOPE: Binding<'_> = Binding {
        tenant_id: 7,
        issuer_spki_sha256: [42; 32],
        crl_dp_id: "primary",
    };
    const POLICY: Policy = Policy {
        max_age_secs: 60,
        max_future_skew_secs: 5,
    };
    const BASE: VerifiedCrl<'_> = VerifiedCrl {
        binding: SCOPE,
        crl_number: 10,
        base_crl_number: None,
        this_update: 100,
        next_update: 200,
        revoked_serials: &[],
    };
    const DELTA: VerifiedCrl<'_> = VerifiedCrl {
        crl_number: 11,
        base_crl_number: Some(10),
        this_update: 110,
        ..BASE
    };

    fn initialized() -> Guard {
        let mut guard = Guard::new(SCOPE).unwrap();
        guard.observe(BASE, POLICY, 100).unwrap();
        guard
    }

    #[test]
    fn exact_binding_is_required_before_reading_or_recording_revocations() {
        let mut guard = initialized();
        for binding in [
            Binding {
                tenant_id: 8,
                ..SCOPE
            },
            Binding {
                issuer_spki_sha256: [41; 32],
                ..SCOPE
            },
            Binding {
                crl_dp_id: "Primary",
                ..SCOPE
            },
        ] {
            let other = VerifiedCrl {
                binding,
                revoked_serials: &[b"a"],
                ..DELTA
            };
            assert_eq!(guard.observe(other, POLICY, 150), Err(WrongBinding));
            assert_eq!(guard.check(SCOPE, b"a", POLICY, 110), Ok(()));
            assert_eq!(guard.check(binding, b"a", POLICY, -1), Err(WrongBinding));
        }
        let local = VerifiedCrl {
            revoked_serials: &[b"a"],
            ..DELTA
        };
        assert_eq!(guard.observe(local, POLICY, 110), Ok(()));
        let other = Binding {
            tenant_id: 8,
            ..SCOPE
        };
        assert_eq!(guard.check(other, b"a", POLICY, 110), Err(WrongBinding));
    }

    #[test]
    fn rejects_invalid_scope_and_serial_encodings() {
        for dp in [
            "",
            " a",
            "a b",
            "a\t",
            "a\u{85}",
            "a\u{202e}",
            "a\u{200b}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "a\u{e0fff}",
            &"a".repeat(257),
        ] {
            let binding = Binding {
                crl_dp_id: dp,
                ..SCOPE
            };
            assert!(matches!(Guard::new(binding), Err(InvalidBinding)));
        }
        for binding in [
            Binding {
                tenant_id: 0,
                ..SCOPE
            },
            Binding {
                tenant_id: -1,
                ..SCOPE
            },
            Binding {
                issuer_spki_sha256: [0; 32],
                ..SCOPE
            },
        ] {
            assert!(matches!(Guard::new(binding), Err(InvalidBinding)));
        }
        let mut guard = initialized();
        for bad in [&[][..], &[0], &[0, 1], &[1; 21]] {
            assert_eq!(guard.check(SCOPE, bad, POLICY, 100), Err(InvalidSerial));
        }
        assert_eq!(guard.check(SCOPE, &[255; 20], POLICY, 100), Ok(()));
    }

    #[test]
    fn strict_numbers_and_nondecreasing_times_span_deltas_and_new_bases() {
        let mut guard = Guard::new(SCOPE).unwrap();
        assert_eq!(guard.check(SCOPE, b"a", POLICY, 110), Err(MissingBase));
        assert_eq!(guard.observe(DELTA, POLICY, 110), Err(MissingBase));
        assert_eq!(
            guard.observe(
                VerifiedCrl {
                    crl_number: 0,
                    ..BASE
                },
                POLICY,
                110
            ),
            Err(InvalidNumber)
        );
        guard.observe(BASE, POLICY, 110).unwrap();
        guard.observe(DELTA, POLICY, 110).unwrap();
        for replay in [
            BASE,
            DELTA,
            VerifiedCrl {
                base_crl_number: None,
                ..DELTA
            },
        ] {
            assert_eq!(guard.observe(replay, POLICY, 110), Err(NumberRollback));
        }
        let next = VerifiedCrl {
            crl_number: 12,
            ..DELTA
        };
        for base_crl_number in [None, Some(10)] {
            let old = VerifiedCrl {
                this_update: 109,
                base_crl_number,
                ..next
            };
            assert_eq!(guard.observe(old, POLICY, 110), Err(UpdateRollback));
        }
        for number in [0, 9, 11, 12] {
            let wrong = VerifiedCrl {
                base_crl_number: Some(number),
                ..next
            };
            assert_eq!(guard.observe(wrong, POLICY, 110), Err(WrongBase));
        }
        guard.observe(next, POLICY, 110).unwrap();
        let replacement = VerifiedCrl {
            crl_number: 13,
            base_crl_number: None,
            ..next
        };
        guard.observe(replacement, POLICY, 110).unwrap();
        let last = VerifiedCrl {
            crl_number: u64::MAX,
            ..next
        };
        assert_eq!(guard.observe(last, POLICY, 110), Err(WrongBase));
        guard
            .observe(
                VerifiedCrl {
                    base_crl_number: Some(13),
                    ..last
                },
                POLICY,
                110,
            )
            .unwrap();
        assert_eq!(guard.observe(replacement, POLICY, 110), Err(NumberRollback));
    }

    #[test]
    fn invalid_clock_or_policy_never_prevents_or_masks_a_latch() {
        let invalid = Policy {
            max_age_secs: 0,
            ..POLICY
        };
        for (policy, now, reason) in [
            (POLICY, -1, InvalidClock),
            (POLICY, 99, InvalidClock),
            (POLICY, i64::MAX, InvalidClock),
            (invalid, 110, InvalidPolicy),
            (POLICY, 104, Future),
            (POLICY, 171, Stale),
            (POLICY, 200, Expired),
        ] {
            let mut guard = initialized();
            let crl = VerifiedCrl {
                revoked_serials: &[b"a", b"a", b"b"],
                ..DELTA
            };
            assert_eq!(guard.observe(crl, policy, now), Err(reason));
            assert_eq!(guard.check(SCOPE, b"a", invalid, -1), Err(Revoked));
            assert_eq!(guard.check(SCOPE, b"b", POLICY, i64::MAX), Err(Revoked));
            assert_eq!(guard.revoked.len(), 2);
            assert_eq!(guard.chain.as_ref().unwrap().latest.number, 10);
        }
    }

    #[test]
    fn an_invalid_update_cannot_hide_a_revocation_or_advance_freshness() {
        let mut guard = initialized();
        guard.observe(DELTA, POLICY, 110).unwrap();
        for (serial, this_update, next_update, reason) in [
            (b"a", -1, 200, InvalidWindow),
            (b"b", 109, 200, UpdateRollback),
            (b"c", 110, 110, InvalidWindow),
        ] {
            let crl = VerifiedCrl {
                crl_number: 12,
                this_update,
                next_update,
                revoked_serials: &[serial],
                ..DELTA
            };
            assert_eq!(guard.observe(crl, POLICY, 110), Err(reason));
            assert_eq!(guard.check(SCOPE, serial, POLICY, 110), Err(Revoked));
        }
        let valid = VerifiedCrl {
            crl_number: 12,
            ..DELTA
        };
        assert_eq!(guard.observe(valid, POLICY, 110), Ok(()));
    }

    #[test]
    fn partial_or_rejected_lists_and_later_omissions_cannot_undo_revocation() {
        let mut guard = Guard::new(SCOPE).unwrap();
        let orphan = VerifiedCrl {
            revoked_serials: &[b"a"],
            ..DELTA
        };
        assert_eq!(guard.observe(orphan, POLICY, 110), Err(MissingBase));
        assert_eq!(guard.check(SCOPE, b"a", POLICY, 110), Err(Revoked));
        guard
            .observe(
                VerifiedCrl {
                    revoked_serials: &[b"b"],
                    ..BASE
                },
                POLICY,
                110,
            )
            .unwrap();
        let bad = VerifiedCrl {
            revoked_serials: &[b"c", &[], b"d"],
            ..DELTA
        };
        assert_eq!(guard.observe(bad, POLICY, 110), Err(InvalidSerial));
        let wrong = VerifiedCrl {
            base_crl_number: Some(9),
            revoked_serials: &[b"e"],
            ..DELTA
        };
        assert_eq!(guard.observe(wrong, POLICY, 110), Err(WrongBase));
        guard
            .observe(
                VerifiedCrl {
                    revoked_serials: &[b"f"],
                    ..DELTA
                },
                POLICY,
                110,
            )
            .unwrap();
        let replay = VerifiedCrl {
            revoked_serials: &[b"g"],
            ..BASE
        };
        assert_eq!(guard.observe(replay, POLICY, 110), Err(NumberRollback));
        guard
            .observe(
                VerifiedCrl {
                    crl_number: 12,
                    ..DELTA
                },
                POLICY,
                110,
            )
            .unwrap();
        guard
            .observe(
                VerifiedCrl {
                    crl_number: 13,
                    this_update: 120,
                    ..BASE
                },
                POLICY,
                120,
            )
            .unwrap();
        for serial in [b"a", b"b", b"c", b"d", b"e", b"f", b"g"] {
            assert_eq!(guard.check(SCOPE, serial, POLICY, 120), Err(Revoked));
        }
        assert_eq!(guard.check(SCOPE, b"h", POLICY, 120), Ok(()));
    }

    #[test]
    fn policy_and_time_boundaries_fail_closed_without_clamping() {
        let mut guard = initialized();
        for (max_age_secs, max_future_skew_secs) in [
            (-1, 0),
            (0, 0),
            (MAX_AGE_SECS + 1, 0),
            (1, -1),
            (1, MAX_FUTURE_SKEW_SECS + 1),
        ] {
            let policy = Policy {
                max_age_secs,
                max_future_skew_secs,
            };
            assert_eq!(guard.check(SCOPE, b"a", policy, 150), Err(InvalidPolicy));
        }
        for (this_update, next_update) in [(-1, 120), (110, 110), (110, 109)] {
            let bad = VerifiedCrl {
                this_update,
                next_update,
                ..DELTA
            };
            assert_eq!(guard.observe(bad, POLICY, 105), Err(InvalidWindow));
        }
        assert_eq!(guard.observe(DELTA, POLICY, i64::MAX), Err(InvalidClock));
        guard.observe(DELTA, POLICY, 105).unwrap();
        let strict = Policy {
            max_future_skew_secs: 0,
            ..POLICY
        };
        assert_eq!(guard.check(SCOPE, b"a", strict, 105), Err(Future));
        assert_eq!(guard.check(SCOPE, b"a", POLICY, 160), Ok(()));
        assert_eq!(guard.check(SCOPE, b"a", POLICY, 161), Err(Stale));
        assert_eq!(guard.check(SCOPE, b"a", POLICY, 160), Err(InvalidClock));
    }

    #[test]
    fn neither_list_can_extend_the_other() {
        for (base_end, delta_end) in [(120, 200), (200, 120)] {
            let mut guard = Guard::new(SCOPE).unwrap();
            guard
                .observe(
                    VerifiedCrl {
                        next_update: base_end,
                        ..BASE
                    },
                    POLICY,
                    100,
                )
                .unwrap();
            guard
                .observe(
                    VerifiedCrl {
                        next_update: delta_end,
                        ..DELTA
                    },
                    POLICY,
                    110,
                )
                .unwrap();
            assert_eq!(guard.check(SCOPE, b"a", POLICY, 119), Ok(()));
            assert_eq!(guard.check(SCOPE, b"a", POLICY, 120), Err(Expired));
            let next = VerifiedCrl {
                crl_number: 12,
                this_update: 120,
                ..DELTA
            };
            if base_end == 120 {
                assert_eq!(guard.observe(next, POLICY, 120), Err(Expired));
                guard
                    .observe(
                        VerifiedCrl {
                            base_crl_number: None,
                            ..next
                        },
                        POLICY,
                        120,
                    )
                    .unwrap();
            } else {
                guard.observe(next, POLICY, 120).unwrap();
            }
            assert_eq!(guard.check(SCOPE, b"a", POLICY, 120), Ok(()));
        }
    }

    #[test]
    fn capacity_never_evicts_a_positive_or_allows_incomplete_checks() {
        let mut guard = initialized();
        let values: Vec<_> = (0x8000_0000_u32..)
            .take(MAX_SERIALS)
            .map(u32::to_be_bytes)
            .collect();
        let entries: Vec<_> = values.iter().map(|n| n.as_slice()).collect();
        let full = VerifiedCrl {
            revoked_serials: &entries,
            ..DELTA
        };
        guard.observe(full, POLICY, 110).unwrap();
        let duplicate = VerifiedCrl {
            crl_number: 12,
            revoked_serials: &[&[128, 0, 0, 0]],
            ..DELTA
        };
        guard.observe(duplicate, POLICY, 110).unwrap();
        let extra = VerifiedCrl {
            crl_number: 13,
            revoked_serials: &[b"a"],
            ..DELTA
        };
        assert_eq!(guard.observe(extra, POLICY, -1), Err(Capacity));
        assert_eq!(
            guard.check(SCOPE, &[128, 0, 0, 0], POLICY, -1),
            Err(Revoked)
        );
        assert_eq!(guard.check(SCOPE, b"a", POLICY, 110), Err(Capacity));
        assert_eq!(guard.observe(DELTA, POLICY, 110), Err(Capacity));

        let mut other = initialized();
        let too_many = vec![b"x".as_slice(); MAX_SERIALS + 1];
        let oversized = VerifiedCrl {
            revoked_serials: &too_many,
            ..DELTA
        };
        assert_eq!(other.observe(oversized, POLICY, 110), Err(Capacity));
        assert_eq!(other.check(SCOPE, b"x", POLICY, 110), Err(Capacity));
    }
}
