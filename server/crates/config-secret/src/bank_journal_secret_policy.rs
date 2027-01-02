//! Secret rotation for bank direct connect (#1990) and journal dead letters (#1567).
//!
//! Keep one policy per authorized secret. Bootstrap from trusted key state and
//! supply nondecreasing UTC Unix seconds. The host owns durable state, access
//! checks and fresh key material. Rewrap retained secrets before grace ends.
//!
//! This checks detached metadata and EK01 framing only. Authenticate the exact
//! metadata (including scope) with the envelope before trusting plaintext.
//! A denial must stop use of the secret, including any fallback key lookup.

use crate::secret_material::{MAX_OVERLAP_SECS, MAX_SECRET_BYTES};
use crate::{sm4, CryptoProfile};
use std::fmt;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Purpose {
    BankDirectConnect {
        company_id: i64,
        connector_id: i64,
    },
    JournalDeadLetter {
        rule_id: i64,
        journal_mailbox_id: i64,
    },
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub secret_id: i64,
    pub purpose: Purpose,
}

impl Scope {
    fn valid(self) -> bool {
        let (owner, destination) = match self.purpose {
            Purpose::BankDirectConnect {
                company_id,
                connector_id,
            } => (company_id, connector_id),
            Purpose::JournalDeadLetter {
                rule_id,
                journal_mailbox_id,
            } => (rule_id, journal_mailbox_id),
        };
        self.tenant_id > 0 && self.secret_id > 0 && owner > 0 && destination > 0
    }
}

/// Trusted key reference. Validity includes activation and excludes expiry.
#[derive(Clone, Copy)]
pub struct KeyEpoch {
    pub epoch: u32,
    pub key_id: i64,
    pub profile: CryptoProfile,
    pub active_from_utc: i64,
    pub expires_at_utc: i64,
}

impl KeyEpoch {
    fn validate(self, now_utc: i64) -> Result<(), Denial> {
        if self.epoch == 0 || self.key_id <= 0 {
            return Err(Denial::InvalidKey);
        }
        if self.active_from_utc < 0 || self.expires_at_utc <= self.active_from_utc {
            return Err(Denial::InvalidWindow);
        }
        if now_utc < self.active_from_utc {
            return Err(Denial::NotYetActive);
        }
        if now_utc >= self.expires_at_utc {
            return Err(Denial::Expired);
        }
        Ok(())
    }
}

/// Detached claims for one sealed secret. The size excludes EK01 overhead.
/// Journal report bytes and bank payloads remain outside this secret policy.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct EnvelopeMetadata {
    pub scope: Scope,
    pub epoch: u32,
    pub key_id: i64,
    pub sealed_at_utc: i64,
    pub plaintext_bytes: usize,
}

impl fmt::Debug for EnvelopeMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnvelopeMetadata([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EpochUse {
    Active,
    Grace,
}

/// Fixed diagnostic categories never include input or key identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidKey,
    InvalidWindow,
    InvalidTime,
    InvalidRotation,
    InvalidOverlap,
    NotYetActive,
    Expired,
    UnknownEpoch,
    InvalidEnvelope,
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "secret policy denied ({self:?})")
    }
}

impl std::error::Error for Denial {}

/// A single writer epoch and at most one read-only predecessor.
pub struct RotationPolicy {
    scope: Scope,
    active: KeyEpoch,
    grace: Option<(KeyEpoch, i64)>,
    last_utc: i64,
    last_seal_utc: Option<i64>,
}

impl RotationPolicy {
    /// Start with no inherited grace access. A prior writer may have sealed
    /// during the bootstrap second, so grace must wait until the next second.
    pub fn new(scope: Scope, active: KeyEpoch, now_utc: i64) -> Result<Self, Denial> {
        if !scope.valid() {
            return Err(Denial::InvalidScope);
        }
        if now_utc < 0 {
            return Err(Denial::InvalidTime);
        }
        active.validate(now_utc)?;
        Ok(Self {
            scope,
            active,
            grace: None,
            last_utc: now_utc,
            last_seal_utc: Some(now_utc),
        })
    }

    // Observe time even on denial. A rollback cannot restore an expired key.
    fn advance(&mut self, now_utc: i64) -> Result<(), Denial> {
        if now_utc < self.last_utc {
            return Err(Denial::InvalidTime);
        }
        self.last_utc = now_utc;
        if self.grace.is_some_and(|(_, until)| now_utc >= until) {
            self.grace = None;
        }
        self.active.validate(now_utc)
    }

    /// Activate the exact successor now. Zero overlap revokes all older epochs.
    /// Positive overlap must fit both lifetimes and cannot stack or extend grace.
    /// Wait until the second after the last seal before starting grace.
    pub fn rotate(
        &mut self,
        next: KeyEpoch,
        overlap_secs: i64,
        now_utc: i64,
    ) -> Result<(), Denial> {
        self.advance(now_utc)?;
        next.validate(now_utc)?;
        if self.active.epoch.checked_add(1) != Some(next.epoch)
            || next.active_from_utc != now_utc
            || next.key_id == self.active.key_id
            || self.grace.is_some_and(|(old, _)| next.key_id == old.key_id)
        {
            return Err(Denial::InvalidRotation);
        }
        if !(0..=MAX_OVERLAP_SECS).contains(&overlap_secs)
            || (overlap_secs > 0
                && (self.grace.is_some()
                    || now_utc == self.active.active_from_utc
                    || self.last_seal_utc == Some(now_utc)))
        {
            return Err(Denial::InvalidOverlap);
        }
        let until = now_utc
            .checked_add(overlap_secs)
            .ok_or(Denial::InvalidTime)?;
        if until > self.active.expires_at_utc || until > next.expires_at_utc {
            return Err(Denial::InvalidOverlap);
        }
        self.grace = (overlap_secs > 0).then_some((self.active, until));
        self.active = next;
        self.last_seal_utc = None;
        Ok(())
    }

    /// Stamp only the active key. Pass the actual secret length before sealing.
    pub fn metadata_for_seal(
        &mut self,
        plaintext_bytes: usize,
        now_utc: i64,
    ) -> Result<EnvelopeMetadata, Denial> {
        self.advance(now_utc)?;
        if !(1..=MAX_SECRET_BYTES).contains(&plaintext_bytes) {
            return Err(Denial::InvalidEnvelope);
        }
        self.last_seal_utc = Some(now_utc);
        Ok(EnvelopeMetadata {
            scope: self.scope,
            epoch: self.active.epoch,
            key_id: self.active.key_id,
            sealed_at_utc: now_utc,
            plaintext_bytes,
        })
    }

    /// Select exactly one key for authentication. Grace admits only records
    /// sealed strictly before cutover, never a same-second ambiguous write.
    pub fn validate_for_open(
        &mut self,
        metadata: &EnvelopeMetadata,
        frame: &[u8],
        now_utc: i64,
    ) -> Result<EpochUse, Denial> {
        self.advance(now_utc)?;
        if metadata.scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        let (key, usage) = if metadata.epoch == self.active.epoch {
            (self.active, EpochUse::Active)
        } else {
            let (old, _) = self
                .grace
                .filter(|(old, _)| old.epoch == metadata.epoch)
                .ok_or(Denial::UnknownEpoch)?;
            if metadata.sealed_at_utc >= self.active.active_from_utc {
                return Err(Denial::InvalidTime);
            }
            (old, EpochUse::Grace)
        };
        if metadata.key_id != key.key_id {
            return Err(Denial::InvalidKey);
        }
        if metadata.sealed_at_utc < key.active_from_utc || metadata.sealed_at_utc > now_utc {
            return Err(Denial::InvalidTime);
        }
        if !(1..=MAX_SECRET_BYTES).contains(&metadata.plaintext_bytes)
            || !valid_frame(key.profile, metadata.plaintext_bytes, frame)
        {
            return Err(Denial::InvalidEnvelope);
        }
        Ok(usage)
    }
}

// Only the exact EK01 writer profiles qualify. Match algorithm, big-endian
// key length, reserved bytes and nonce length together, before any decryption.
fn valid_frame(profile: CryptoProfile, plaintext_bytes: usize, frame: &[u8]) -> bool {
    let header = match profile {
        CryptoProfile::Standard | CryptoProfile::Hybrid => {
            b"EK01\x00\x00\x00\x00\x20\x00\x00\x00\x0c"
        }
        CryptoProfile::Smx => b"EK01\x01\x00\x00\x00\x10\x00\x00\x00\x0c",
    };
    frame.starts_with(header)
        && plaintext_bytes.checked_add(header.len() + sm4::NONCE_LEN + sm4::TAG_LEN)
            == Some(frame.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn bank(company_id: i64, connector_id: i64) -> Scope {
        Scope {
            tenant_id: 1,
            secret_id: 2,
            purpose: Purpose::BankDirectConnect {
                company_id,
                connector_id,
            },
        }
    }

    const fn journal(rule_id: i64, journal_mailbox_id: i64) -> Scope {
        Scope {
            tenant_id: 1,
            secret_id: 2,
            purpose: Purpose::JournalDeadLetter {
                rule_id,
                journal_mailbox_id,
            },
        }
    }

    const BANK: Scope = bank(3, 4);
    const JOURNAL: Scope = journal(3, 4);
    const FIRST: KeyEpoch = KeyEpoch {
        epoch: 7,
        key_id: 101,
        profile: CryptoProfile::Standard,
        active_from_utc: 10,
        expires_at_utc: 50,
    };
    const NEXT: KeyEpoch = KeyEpoch {
        epoch: 8,
        key_id: 102,
        profile: CryptoProfile::Smx,
        active_from_utc: 20,
        expires_at_utc: 70,
    };

    // Only structural bytes. No actual key, plaintext or authentication tag.
    fn frame(profile: CryptoProfile, len: usize) -> Vec<u8> {
        let (algorithm, key_bytes) = match profile {
            CryptoProfile::Standard | CryptoProfile::Hybrid => (0, 32),
            CryptoProfile::Smx => (1, 16),
        };
        let mut bytes = b"EK01".to_vec();
        bytes.extend_from_slice(&[algorithm, 0, 0, 0, key_bytes, 0, 0, 0, 12]);
        bytes.resize(13 + 12 + len + 16, 0);
        bytes
    }

    #[test]
    fn both_purposes_rotate_with_read_only_grace() -> Result<(), Denial> {
        for scope in [BANK, JOURNAL] {
            let mut policy = RotationPolicy::new(scope, FIRST, 10)?;
            let old = policy.metadata_for_seal(1, 10)?;
            let aes = frame(FIRST.profile, 1);
            assert_eq!(
                policy.validate_for_open(&old, &aes, 19),
                Ok(EpochUse::Active)
            );
            policy.rotate(NEXT, 10, 20)?;
            let current = policy.metadata_for_seal(1, 20)?;
            assert_eq!((current.epoch, current.key_id), (8, 102));
            assert_eq!(
                policy.validate_for_open(&old, &aes, 20),
                Ok(EpochUse::Grace)
            );
            let smx = frame(NEXT.profile, 1);
            assert_eq!(
                policy.validate_for_open(&current, &smx, 20),
                Ok(EpochUse::Active)
            );
            assert_eq!(
                policy.validate_for_open(&old, &smx, 20),
                Err(Denial::InvalidEnvelope)
            );
            assert_eq!(
                policy.validate_for_open(&old, &aes, 29),
                Ok(EpochUse::Grace)
            );
            assert_eq!(
                policy.validate_for_open(&old, &aes, 30),
                Err(Denial::UnknownEpoch)
            );
            assert_eq!(
                policy.validate_for_open(&old, &aes, 29),
                Err(Denial::InvalidTime)
            );
            assert_eq!(
                policy.validate_for_open(&current, &smx, 30),
                Ok(EpochUse::Active)
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_bootstrap_is_denied() {
        for scope in [
            Scope {
                tenant_id: 0,
                ..BANK
            },
            Scope {
                secret_id: -1,
                ..JOURNAL
            },
            bank(0, 4),
            bank(3, -1),
            journal(0, 4),
            journal(3, 0),
        ] {
            assert_eq!(
                RotationPolicy::new(scope, FIRST, 10).err(),
                Some(Denial::InvalidScope)
            );
        }
        for key in [
            KeyEpoch { epoch: 0, ..FIRST },
            KeyEpoch {
                key_id: -1,
                ..FIRST
            },
            KeyEpoch {
                active_from_utc: -1,
                ..FIRST
            },
            KeyEpoch {
                expires_at_utc: 10,
                ..FIRST
            },
            KeyEpoch {
                expires_at_utc: 9,
                ..FIRST
            },
        ] {
            assert!(RotationPolicy::new(BANK, key, 10).is_err());
        }
        for (now, error) in [
            (-1, Denial::InvalidTime),
            (9, Denial::NotYetActive),
            (50, Denial::Expired),
        ] {
            assert_eq!(RotationPolicy::new(BANK, FIRST, now).err(), Some(error));
        }
    }

    #[test]
    fn active_expiry_blocks_all_uses_and_rollback() -> Result<(), Denial> {
        let mut policy = RotationPolicy::new(JOURNAL, FIRST, 10)?;
        let metadata = policy.metadata_for_seal(1, 49)?;
        let bytes = frame(FIRST.profile, 1);
        assert_eq!(
            policy.validate_for_open(&metadata, &bytes, 49),
            Ok(EpochUse::Active)
        );
        assert_eq!(
            policy.validate_for_open(&metadata, &bytes, 50),
            Err(Denial::Expired)
        );
        assert_eq!(policy.metadata_for_seal(1, 49), Err(Denial::InvalidTime));
        assert_eq!(policy.metadata_for_seal(1, 50), Err(Denial::Expired));
        let late = KeyEpoch {
            active_from_utc: 50,
            ..NEXT
        };
        assert_eq!(policy.rotate(late, 0, 50), Err(Denial::Expired));
        Ok(())
    }

    #[test]
    fn wrong_binding_epoch_key_or_seal_time_never_falls_back() -> Result<(), Denial> {
        let mut policy = RotationPolicy::new(BANK, FIRST, 10)?;
        let old = policy.metadata_for_seal(1, 19)?;
        let bytes = frame(FIRST.profile, 1);
        policy.rotate(NEXT, 10, 20)?;
        for scope in [
            JOURNAL,
            Scope {
                tenant_id: 5,
                ..BANK
            },
            Scope {
                secret_id: 6,
                ..BANK
            },
            bank(5, 4),
            bank(3, 5),
        ] {
            let other = EnvelopeMetadata { scope, ..old };
            assert_eq!(
                policy.validate_for_open(&other, &bytes, 20),
                Err(Denial::InvalidScope)
            );
        }
        let mut journal_policy = RotationPolicy::new(JOURNAL, FIRST, 10)?;
        for scope in [journal(3, 5), journal(5, 4)] {
            let other = EnvelopeMetadata { scope, ..old };
            assert_eq!(
                journal_policy.validate_for_open(&other, &bytes, 20),
                Err(Denial::InvalidScope)
            );
        }
        for invalid in [
            EnvelopeMetadata { epoch: 0, ..old },
            EnvelopeMetadata { epoch: 6, ..old },
            EnvelopeMetadata { epoch: 9, ..old },
            EnvelopeMetadata {
                key_id: NEXT.key_id,
                ..old
            },
            EnvelopeMetadata {
                sealed_at_utc: 9,
                ..old
            },
            EnvelopeMetadata {
                sealed_at_utc: 20,
                ..old
            },
        ] {
            assert!(policy.validate_for_open(&invalid, &bytes, 20).is_err());
        }
        let current = policy.metadata_for_seal(1, 20)?;
        for sealed_at_utc in [19, 21] {
            let invalid = EnvelopeMetadata {
                sealed_at_utc,
                ..current
            };
            assert_eq!(
                policy.validate_for_open(&invalid, &frame(NEXT.profile, 1), 20),
                Err(Denial::InvalidTime)
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_rotation_preserves_the_current_epoch() -> Result<(), Denial> {
        let mut policy = RotationPolicy::new(BANK, FIRST, 10)?;
        for next in [
            KeyEpoch { epoch: 7, ..NEXT },
            KeyEpoch { epoch: 9, ..NEXT },
            KeyEpoch {
                key_id: FIRST.key_id,
                ..NEXT
            },
            KeyEpoch {
                active_from_utc: 19,
                ..NEXT
            },
            KeyEpoch {
                active_from_utc: 21,
                ..NEXT
            },
            KeyEpoch {
                expires_at_utc: 29,
                ..NEXT
            },
        ] {
            assert!(policy.rotate(next, 10, 20).is_err());
        }
        for overlap in [-1, 31, MAX_OVERLAP_SECS + 1] {
            assert_eq!(
                policy.rotate(NEXT, overlap, 20),
                Err(Denial::InvalidOverlap)
            );
        }
        assert_eq!(policy.rotate(NEXT, 0, 19), Err(Denial::InvalidTime));
        policy.rotate(NEXT, 30, 20)?;
        Ok(())
    }

    #[test]
    fn same_second_seal_cannot_be_stranded_by_grace() -> Result<(), Denial> {
        let mut policy = RotationPolicy::new(BANK, FIRST, 10)?;
        let old = policy.metadata_for_seal(1, 20)?;
        let bytes = frame(FIRST.profile, 1);
        assert_eq!(policy.rotate(NEXT, 10, 20), Err(Denial::InvalidOverlap));
        assert_eq!(
            policy.validate_for_open(&old, &bytes, 20),
            Ok(EpochUse::Active)
        );
        let next = KeyEpoch {
            active_from_utc: 21,
            ..NEXT
        };
        policy.rotate(next, 10, 21)?;
        assert_eq!(
            policy.validate_for_open(&old, &bytes, 21),
            Ok(EpochUse::Grace)
        );
        Ok(())
    }

    #[test]
    fn restart_preserves_the_same_second_grace_boundary() -> Result<(), Denial> {
        let old = RotationPolicy::new(JOURNAL, FIRST, 10)?.metadata_for_seal(1, 20)?;
        let bytes = frame(FIRST.profile, 1);
        let mut policy = RotationPolicy::new(JOURNAL, FIRST, 20)?;
        assert_eq!(policy.rotate(NEXT, 10, 20), Err(Denial::InvalidOverlap));
        assert_eq!(
            policy.validate_for_open(&old, &bytes, 20),
            Ok(EpochUse::Active)
        );
        let next = KeyEpoch {
            active_from_utc: 21,
            ..NEXT
        };
        policy.rotate(next, 10, 21)?;
        assert_eq!(
            policy.validate_for_open(&old, &bytes, 21),
            Ok(EpochUse::Grace)
        );

        let mut immediate = RotationPolicy::new(JOURNAL, FIRST, 20)?;
        immediate.rotate(NEXT, 0, 20)?;
        assert_eq!(
            immediate.validate_for_open(&old, &bytes, 20),
            Err(Denial::UnknownEpoch)
        );
        Ok(())
    }

    #[test]
    fn no_stacking_or_retained_key_reuse_and_immediate_revocation() -> Result<(), Denial> {
        let mut policy = RotationPolicy::new(JOURNAL, FIRST, 10)?;
        let first = policy.metadata_for_seal(1, 10)?;
        policy.rotate(NEXT, 10, 20)?;
        let second = policy.metadata_for_seal(1, 20)?;
        let third = KeyEpoch {
            epoch: 9,
            key_id: 103,
            active_from_utc: 21,
            ..NEXT
        };
        assert_eq!(policy.rotate(third, 1, 21), Err(Denial::InvalidOverlap));
        let reused = KeyEpoch {
            key_id: FIRST.key_id,
            ..third
        };
        assert_eq!(policy.rotate(reused, 0, 21), Err(Denial::InvalidRotation));
        policy.rotate(third, 0, 21)?;
        for (meta, key) in [(first, FIRST), (second, NEXT)] {
            assert_eq!(
                policy.validate_for_open(&meta, &frame(key.profile, 1), 21),
                Err(Denial::UnknownEpoch)
            );
        }
        assert_eq!(policy.metadata_for_seal(1, 21)?.epoch, third.epoch);
        Ok(())
    }

    #[test]
    fn overlap_and_epoch_arithmetic_are_checked() -> Result<(), Denial> {
        let first = KeyEpoch {
            expires_at_utc: i64::MAX,
            ..FIRST
        };
        let next = KeyEpoch {
            expires_at_utc: i64::MAX,
            ..NEXT
        };
        let mut policy = RotationPolicy::new(BANK, first, 10)?;
        assert_eq!(
            policy.rotate(next, MAX_OVERLAP_SECS + 1, 20),
            Err(Denial::InvalidOverlap)
        );
        policy.rotate(next, MAX_OVERLAP_SECS, 20)?;

        let mut policy = RotationPolicy::new(BANK, first, 10)?;
        let late = KeyEpoch {
            active_from_utc: i64::MAX - 1,
            ..next
        };
        assert_eq!(
            policy.rotate(late, 2, i64::MAX - 1),
            Err(Denial::InvalidTime)
        );
        policy.rotate(late, 1, i64::MAX - 1)?;
        assert_eq!(policy.metadata_for_seal(1, i64::MAX), Err(Denial::Expired));

        let last = KeyEpoch {
            epoch: u32::MAX,
            ..FIRST
        };
        let mut policy = RotationPolicy::new(JOURNAL, last, 10)?;
        assert_eq!(policy.rotate(NEXT, 0, 20), Err(Denial::InvalidRotation));
        Ok(())
    }

    #[test]
    fn exact_ek01_profile_size_and_framing_are_required() -> Result<(), Denial> {
        for profile in [
            CryptoProfile::Standard,
            CryptoProfile::Hybrid,
            CryptoProfile::Smx,
        ] {
            let mut policy = RotationPolicy::new(BANK, KeyEpoch { profile, ..FIRST }, 10)?;
            let meta = policy.metadata_for_seal(1, 10)?;
            let mut bytes = frame(profile, 1);
            for end in 0..bytes.len() {
                assert_eq!(
                    policy.validate_for_open(&meta, &bytes[..end], 10),
                    Err(Denial::InvalidEnvelope)
                );
            }
            for offset in 0..13 {
                bytes[offset] ^= 1;
                assert_eq!(
                    policy.validate_for_open(&meta, &bytes, 10),
                    Err(Denial::InvalidEnvelope)
                );
                bytes[offset] ^= 1;
            }
            bytes.push(0);
            assert_eq!(
                policy.validate_for_open(&meta, &bytes, 10),
                Err(Denial::InvalidEnvelope)
            );
            let largest = policy.metadata_for_seal(MAX_SECRET_BYTES, 10)?;
            let full = frame(profile, MAX_SECRET_BYTES);
            assert_eq!(
                policy.validate_for_open(&largest, &full, 10),
                Ok(EpochUse::Active)
            );
            for plaintext_bytes in [0, MAX_SECRET_BYTES + 1, usize::MAX] {
                assert_eq!(
                    policy.metadata_for_seal(plaintext_bytes, 10),
                    Err(Denial::InvalidEnvelope)
                );
                let invalid = EnvelopeMetadata {
                    plaintext_bytes,
                    ..meta
                };
                assert_eq!(
                    policy.validate_for_open(&invalid, &full, 10),
                    Err(Denial::InvalidEnvelope)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn deterministic_decisions_and_input_free_diagnostics() -> Result<(), Denial> {
        let replay = || -> Result<_, Denial> {
            let mut policy = RotationPolicy::new(JOURNAL, FIRST, 10)?;
            let meta = policy.metadata_for_seal(1, 15)?;
            policy.rotate(NEXT, 5, 20)?;
            let bytes = frame(FIRST.profile, 1);
            let read = policy.validate_for_open(&meta, &bytes, 24)?;
            let denied = policy.validate_for_open(&meta, b"untrusted-marker", 24);
            Ok((meta, read, denied))
        };
        let outcome = replay()?;
        assert_eq!(outcome, replay()?);
        let (meta, usage, denied) = outcome;
        assert_eq!(usage, EpochUse::Grace);
        assert_eq!(denied, Err(Denial::InvalidEnvelope));
        assert_eq!(format!("{meta:?}"), "EnvelopeMetadata([REDACTED])");
        assert_eq!(format!("{denied:?}"), "Err(InvalidEnvelope)");
        assert_eq!(
            Denial::InvalidEnvelope.to_string(),
            "secret policy denied (InvalidEnvelope)"
        );
        Ok(())
    }
}
