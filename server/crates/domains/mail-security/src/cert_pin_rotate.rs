//! One in-memory SPKI rotation per tenant, peer and purpose. Provision both pins
//! independently of the peer. The caller verifies the chain, identity, key usage,
//! revocation and proof of possession before applying this additional check.
//!
//! Serialize all decisions, including resumed sessions, through the same set.
//! The caller owns durable revocations, the clock high-water mark across restarts
//! and eviction of live sessions. All timestamps are trusted UTC Unix seconds.
#![forbid(unsafe_code)]

use sha2::{digest::CtOutput, Sha256};

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Purpose {
    Smime,
    Tls,
}

/// Resolve these positive IDs from the authenticated tenant and its configured
/// mailbox or TLS endpoint. Never select a scope from peer-supplied fields.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub peer_id: i64,
    pub purpose: Purpose,
}

#[derive(Clone, Copy)]
pub struct Pin {
    /// SHA-256 of the complete DER SubjectPublicKeyInfo.
    pub spki_sha256: [u8; 32],
    /// Independent trust deadline. Reissuing the leaf cannot extend it.
    pub expires_at: i64,
}

pub struct Policy {
    pub scope: Scope,
    pub primary: Pin,
    pub backup: Pin,
    /// The backup becomes eligible at this second.
    pub overlap_start: i64,
    /// The primary retires at this second, even if the backup is revoked.
    pub overlap_end: i64,
    /// Positive minimum remaining lifetime of both the pin and the actual leaf.
    pub min_remaining_secs: u32,
}

/// Fresh evidence from the same verified leaf, including the SHA-256 of its
/// entire DER SubjectPublicKeyInfo. Never use a full-certificate fingerprint.
#[derive(Clone, Copy)]
pub struct VerifiedLeaf {
    pub spki_sha256: [u8; 32],
    pub not_before: i64,
    pub not_after: i64,
}

pub enum Revocation {
    SpkiSha256([u8; 32]),
    All,
}

/// Fixed diagnostic codes. Peer checks do not disclose which slot matched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidClock,
    ClockRegression,
    InvalidWindow,
    InvalidExpiryFloor,
    InvalidPin,
    DuplicatePin,
    InsufficientValidity,
    InvalidLeaf,
    PinDenied,
}

// RustCrypto's CtOutput implements equality with subtle::ConstantTimeEq.
type Digest = CtOutput<Sha256>;

fn ct_digest(bytes: [u8; 32]) -> Digest {
    Digest::new(bytes.into())
}

/// Last eligible UTC second, inclusive. Subtract from expiry so applying the
/// floor cannot overflow even when the requested time approaches i64::MAX.
fn valid_through(expiry: i64, floor: i64, required: i64) -> Result<i64, Denial> {
    expiry
        .checked_sub(floor)
        .filter(|&last| last >= required)
        .ok_or(Denial::InsufficientValidity)
}

struct Slot {
    pin: Digest,
    first_second: i64,
    last_second: i64,
    revoked: bool,
}

impl Slot {
    fn eligible(&self, now: i64) -> bool {
        !self.revoked && (self.first_second..=self.last_second).contains(&now)
    }
}

/// A single scheduled cutover. No operation can extend a window, reinstate a
/// revoked key or move the set back to an earlier phase.
pub struct PinSet {
    scope: Scope,
    primary: Slot,
    backup: Slot,
    floor: i64,
    last_now: i64,
}

impl PinSet {
    /// Require a full overlap and at least one backup-only second above or
    /// exactly at the expiry floor. Validate both slots even before overlap.
    pub fn new(policy: Policy, now: i64) -> Result<Self, Denial> {
        if policy.scope.tenant_id <= 0 || policy.scope.peer_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        if policy.overlap_start < 0 || policy.overlap_end <= policy.overlap_start {
            return Err(Denial::InvalidWindow);
        }
        let floor = i64::from(policy.min_remaining_secs);
        if floor == 0 {
            return Err(Denial::InvalidExpiryFloor);
        }
        let primary = ct_digest(policy.primary.spki_sha256);
        let backup = ct_digest(policy.backup.spki_sha256);
        let zero = ct_digest([0; 32]);
        if (primary == zero) | (backup == zero) {
            return Err(Denial::InvalidPin);
        }
        if primary == backup {
            return Err(Denial::DuplicatePin);
        }

        let primary_last = policy
            .overlap_end
            .checked_sub(1)
            .ok_or(Denial::InvalidWindow)?;
        valid_through(policy.primary.expires_at, floor, primary_last)?;
        let backup_last =
            valid_through(policy.backup.expires_at, floor, policy.overlap_end.max(now))?;
        Ok(Self {
            scope: policy.scope,
            primary: Slot {
                pin: primary,
                first_second: 0,
                last_second: primary_last,
                revoked: false,
            },
            backup: Slot {
                pin: backup,
                first_second: policy.overlap_start,
                last_second: backup_last,
                revoked: false,
            },
            floor,
            last_now: now,
        })
    }

    /// Compare both complete digests before considering eligibility or revocation.
    fn matches(&self, spki_sha256: [u8; 32]) -> (bool, bool) {
        let candidate = ct_digest(spki_sha256);
        (candidate == self.primary.pin, candidate == self.backup.pin)
    }

    /// Admit only this operation. A denied check in the correct scope still
    /// advances time so rollback cannot revive a retired or expired pin.
    pub fn verify(&mut self, scope: Scope, leaf: VerifiedLeaf, now: i64) -> Result<(), Denial> {
        if scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        self.last_now = now;
        if leaf.not_before < 0 || leaf.not_before > now || leaf.not_after <= leaf.not_before {
            return Err(Denial::InvalidLeaf);
        }
        valid_through(leaf.not_after, self.floor, now)?;
        let (primary, backup) = self.matches(leaf.spki_sha256);
        if (primary & self.primary.eligible(now)) | (backup & self.backup.eligible(now)) {
            Ok(())
        } else {
            Err(Denial::PinDenied)
        }
    }

    /// Apply an authenticated emergency stop immediately, even for a staged
    /// backup or during clock failure. Repeating a stop is harmless.
    pub fn emergency_revoke(&mut self, scope: Scope, target: Revocation) -> Result<(), Denial> {
        if scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        let (primary, backup) = match target {
            Revocation::All => (true, true),
            Revocation::SpkiSha256(pin) => self.matches(pin),
        };
        if !(primary | backup) {
            return Err(Denial::PinDenied);
        }
        self.primary.revoked |= primary;
        self.backup.revoked |= backup;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        peer_id: 2,
        purpose: Purpose::Smime,
    };
    const PRIMARY: [u8; 32] = [1; 32];
    const BACKUP: [u8; 32] = [2; 32];

    fn policy() -> Policy {
        Policy {
            scope: SCOPE,
            primary: Pin {
                spki_sha256: PRIMARY,
                expires_at: 100,
            },
            backup: Pin {
                spki_sha256: BACKUP,
                expires_at: 120,
            },
            overlap_start: 20,
            overlap_end: 30,
            min_remaining_secs: 5,
        }
    }

    fn leaf(spki_sha256: [u8; 32]) -> VerifiedLeaf {
        VerifiedLeaf {
            spki_sha256,
            not_before: 0,
            not_after: 200,
        }
    }

    #[test]
    fn cutover_is_half_open_for_both_purposes() -> Result<(), Denial> {
        for purpose in [Purpose::Smime, Purpose::Tls] {
            let scope = Scope { purpose, ..SCOPE };
            let mut set = PinSet::new(Policy { scope, ..policy() }, 0)?;
            let denied = Err(Denial::PinDenied);
            for (now, primary, backup) in [
                (0, Ok(()), denied),
                (19, Ok(()), denied),
                (20, Ok(()), Ok(())),
                (29, Ok(()), Ok(())),
                (30, denied, Ok(())),
                (115, denied, Ok(())),
                (116, denied, denied),
            ] {
                assert_eq!(set.verify(scope, leaf(PRIMARY), now), primary);
                assert_eq!(set.verify(scope, leaf(BACKUP), now), backup);
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_pins_reject_the_whole_policy_even_before_overlap() {
        for (primary, backup, reason) in [
            ([0; 32], BACKUP, Denial::InvalidPin),
            (PRIMARY, [0; 32], Denial::InvalidPin),
            (PRIMARY, PRIMARY, Denial::DuplicatePin),
        ] {
            let mut p = policy();
            p.primary.spki_sha256 = primary;
            p.backup.spki_sha256 = backup;
            assert_eq!(PinSet::new(p, 0).err(), Some(reason));
        }
    }

    #[test]
    fn no_empty_window_or_disabled_floor() {
        for (start, end) in [(-1, 10), (0, 0), (1, 1), (20, 19), (0, i64::MIN)] {
            let p = Policy {
                overlap_start: start,
                overlap_end: end,
                ..policy()
            };
            assert_eq!(PinSet::new(p, 0).err(), Some(Denial::InvalidWindow));
        }
        let p = Policy {
            min_remaining_secs: 0,
            ..policy()
        };
        assert_eq!(PinSet::new(p, 0).err(), Some(Denial::InvalidExpiryFloor));
    }

    #[test]
    fn pin_deadlines_must_cover_overlap_and_cutover() -> Result<(), Denial> {
        for (primary, backup) in [(33, 120), (100, 34), (i64::MIN, 120), (100, i64::MIN)] {
            let mut p = policy();
            p.primary.expires_at = primary;
            p.backup.expires_at = backup;
            assert_eq!(PinSet::new(p, 0).err(), Some(Denial::InsufficientValidity));
        }
        let mut p = policy();
        p.primary.expires_at = 34;
        p.backup.expires_at = 35;
        let mut set = PinSet::new(p, 29)?;
        set.verify(SCOPE, leaf(PRIMARY), 29)?;
        set.verify(SCOPE, leaf(BACKUP), 30)?;
        assert_eq!(set.verify(SCOPE, leaf(BACKUP), 31), Err(Denial::PinDenied));
        assert_eq!(
            PinSet::new(policy(), 116).err(),
            Some(Denial::InsufficientValidity)
        );
        Ok(())
    }

    #[test]
    fn expiry_floor_near_the_timestamp_limit_never_wraps() -> Result<(), Denial> {
        let mut p = policy();
        p.backup.expires_at = i64::MAX;
        let mut cert = leaf(BACKUP);
        cert.not_after = i64::MAX;
        let mut set = PinSet::new(p, i64::MAX - 5)?;
        set.verify(SCOPE, cert, i64::MAX - 5)?;
        assert_eq!(
            set.verify(SCOPE, cert, i64::MAX - 4),
            Err(Denial::InsufficientValidity)
        );
        Ok(())
    }

    #[test]
    fn leaf_validity_is_independent_of_pin_validity() -> Result<(), Denial> {
        let mut set = PinSet::new(policy(), 20)?;
        for (not_before, not_after, reason) in [
            (-1, 100, Denial::InvalidLeaf),
            (21, 100, Denial::InvalidLeaf),
            (10, 10, Denial::InvalidLeaf),
            (10, 9, Denial::InvalidLeaf),
            (0, 19, Denial::InsufficientValidity),
            (0, 20, Denial::InsufficientValidity),
            (0, 24, Denial::InsufficientValidity),
        ] {
            let cert = VerifiedLeaf {
                not_before,
                not_after,
                ..leaf(PRIMARY)
            };
            assert_eq!(set.verify(SCOPE, cert, 20), Err(reason));
        }
        set.verify(
            SCOPE,
            VerifiedLeaf {
                not_before: 20,
                not_after: 25,
                ..leaf(PRIMARY)
            },
            20,
        )
    }

    #[test]
    fn failed_checks_advance_time_and_clock_errors_never_rewind_it() -> Result<(), Denial> {
        assert_eq!(PinSet::new(policy(), -1).err(), Some(Denial::InvalidClock));
        let mut set = PinSet::new(policy(), 10)?;
        let primary = leaf(PRIMARY);
        assert_eq!(set.verify(SCOPE, primary, -1), Err(Denial::InvalidClock));
        assert_eq!(set.verify(SCOPE, primary, 9), Err(Denial::ClockRegression));
        assert_eq!(set.verify(SCOPE, primary, 30), Err(Denial::PinDenied));
        assert_eq!(set.verify(SCOPE, primary, 29), Err(Denial::ClockRegression));
        set.verify(SCOPE, leaf(BACKUP), 30)?;
        assert_eq!(
            set.verify(SCOPE, primary, i64::MAX),
            Err(Denial::InsufficientValidity)
        );
        assert_eq!(
            set.verify(SCOPE, leaf(BACKUP), 30),
            Err(Denial::ClockRegression)
        );
        Ok(())
    }

    #[test]
    fn scope_is_required_for_both_verification_and_revocation() -> Result<(), Denial> {
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                peer_id: -1,
                ..SCOPE
            },
        ] {
            let p = Policy { scope, ..policy() };
            assert_eq!(PinSet::new(p, 0).err(), Some(Denial::InvalidScope));
        }
        let mut set = PinSet::new(policy(), 0)?;
        for scope in [
            Scope {
                purpose: Purpose::Tls,
                ..SCOPE
            },
            Scope {
                peer_id: 1,
                ..SCOPE
            },
            Scope {
                tenant_id: 2,
                ..SCOPE
            },
        ] {
            assert_eq!(
                set.verify(scope, leaf(PRIMARY), 30),
                Err(Denial::InvalidScope)
            );
            assert_eq!(
                set.emergency_revoke(scope, Revocation::All),
                Err(Denial::InvalidScope)
            );
        }
        set.verify(SCOPE, leaf(PRIMARY), 0)
    }

    #[test]
    fn revoke_is_immediate_idempotent_and_never_accelerates_cutover() -> Result<(), Denial> {
        let mut set = PinSet::new(policy(), 19)?;
        set.verify(SCOPE, leaf(PRIMARY), 19)?;
        for _ in 0..2 {
            set.emergency_revoke(SCOPE, Revocation::SpkiSha256(PRIMARY))?;
            assert_eq!(set.verify(SCOPE, leaf(PRIMARY), 19), Err(Denial::PinDenied));
            assert_eq!(set.verify(SCOPE, leaf(BACKUP), 19), Err(Denial::PinDenied));
        }
        set.verify(SCOPE, leaf(BACKUP), 20)?;
        assert_eq!(set.verify(SCOPE, leaf(PRIMARY), 20), Err(Denial::PinDenied));
        Ok(())
    }

    #[test]
    fn emergency_stop_closes_both_slots_in_the_same_second() -> Result<(), Denial> {
        let mut set = PinSet::new(policy(), 20)?;
        set.verify(SCOPE, leaf(PRIMARY), 20)?;
        set.verify(SCOPE, leaf(BACKUP), 20)?;
        set.emergency_revoke(SCOPE, Revocation::All)?;
        for pin in [PRIMARY, BACKUP] {
            assert_eq!(set.verify(SCOPE, leaf(pin), 20), Err(Denial::PinDenied));
        }
        assert_eq!(set.verify(SCOPE, leaf(BACKUP), 30), Err(Denial::PinDenied));
        Ok(())
    }

    #[test]
    fn revoked_staged_backup_never_activates_or_extends_primary() -> Result<(), Denial> {
        let mut set = PinSet::new(policy(), 0)?;
        set.emergency_revoke(SCOPE, Revocation::SpkiSha256(BACKUP))?;
        set.verify(SCOPE, leaf(PRIMARY), 20)?;
        assert_eq!(set.verify(SCOPE, leaf(BACKUP), 20), Err(Denial::PinDenied));
        for pin in [PRIMARY, BACKUP] {
            assert_eq!(set.verify(SCOPE, leaf(pin), 30), Err(Denial::PinDenied));
        }
        Ok(())
    }

    #[test]
    fn every_digest_byte_matters_and_diagnostics_omit_material() -> Result<(), Denial> {
        let mut set = PinSet::new(policy(), 20)?;
        for pin in [PRIMARY, BACKUP] {
            for index in 0..pin.len() {
                let mut changed = pin;
                changed[index] ^= 1;
                assert_eq!(set.verify(SCOPE, leaf(changed), 20), Err(Denial::PinDenied));
                assert_eq!(
                    set.emergency_revoke(SCOPE, Revocation::SpkiSha256(changed)),
                    Err(Denial::PinDenied)
                );
            }
            set.verify(SCOPE, leaf(pin), 20)?;
        }
        let result = set.verify(SCOPE, leaf([0; 32]), 20);
        assert_eq!(format!("{result:?}"), "Err(PinDenied)");
        Ok(())
    }
}
