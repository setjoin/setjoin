//! In-memory selector history for one authorized signing domain. The caller
//! owns key validation and custody, authoritative DNS checks and signer rollout.
//! Use one monotonic clock. Hold delivery on errors or when no signer is eligible.
//! Keep retired entries to prevent ID, DNS name and public key reuse.
#![forbid(unsafe_code)]

use std::time::Duration;

pub use crate::dkim_key_rotation_plan::PublicKey;
use crate::dkim_key_rotation_plan::{RotationError, Selector};

pub const MAX_SELECTORS: usize = 64;
const MAX_DNS_NAME: usize = 253;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuardError {
    InvalidDomain,
    DomainMismatch,
    InvalidTtl,
    InsufficientOverlap,
    InvalidId,
    InvalidSelector,
    InvalidPublicKey,
    DuplicateId,
    ReusedSelector,
    ReusedKey,
    Capacity,
    UnknownId,
    WrongState,
    ClockRegression,
    DeadlineOverflow,
    TooEarly,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectorState {
    Published {
        activate_at: Duration,
    },
    Signing,
    /// No longer eligible to sign. Await confirmation from all old signers.
    Draining,
    Retiring {
        retire_at: Duration,
    },
    Retired,
    Revoked,
}

/// Supply a provider-validated RSA modulus with 2048 to 8192 significant
/// bits or a nonzero 32-byte Ed25519 public key. Never pass private keys.
#[derive(Clone, Copy)]
pub struct Publication<'a> {
    pub id: u64,
    pub domain: &'a str,
    pub name: &'a str,
    pub key: PublicKey<'a>,
}

struct Entry<'a> {
    publication: Publication<'a>,
    state: SelectorState,
}

pub struct SelectorGuard<'a> {
    domain: &'a str,
    max_selector_len: usize,
    ttl: Duration,
    overlap: Duration,
    last_change: Duration,
    entries: Vec<Entry<'a>>,
}

fn valid_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl<'a> SelectorGuard<'a> {
    /// Supply the longest effective TTL across both records and negative
    /// caches (RFC 2181). The post-signing overlap must cover at least one
    /// full TTL. DES-005 recommends seven days for in-flight mail.
    pub fn new(domain: &'a str, ttl_secs: u32, overlap_secs: u32) -> Result<Self, GuardError> {
        let max_selector_len = MAX_DNS_NAME
            .checked_sub("._domainkey.".len())
            .and_then(|n| n.checked_sub(domain.len()))
            .filter(|&n| n > 0)
            .ok_or(GuardError::InvalidDomain)?;
        if !domain.contains('.') || !domain.split('.').all(valid_label) {
            return Err(GuardError::InvalidDomain);
        }
        if !(1..=0x7fff_ffff).contains(&ttl_secs) {
            return Err(GuardError::InvalidTtl);
        }
        if overlap_secs < ttl_secs {
            return Err(GuardError::InsufficientOverlap);
        }
        Ok(Self {
            domain,
            max_selector_len,
            ttl: Duration::from_secs(ttl_secs.into()),
            overlap: Duration::from_secs(overlap_secs.into()),
            last_change: Duration::ZERO,
            entries: Vec::new(),
        })
    }

    fn validate(&self, record: Publication<'_>) -> Result<(), GuardError> {
        if !self.domain.eq_ignore_ascii_case(record.domain) {
            return Err(GuardError::DomainMismatch);
        }
        if record.id == 0 {
            return Err(GuardError::InvalidId);
        }
        if record.name.len() > self.max_selector_len {
            return Err(GuardError::InvalidSelector);
        }

        // RFC 6376 §3.1 permits multiple labels. Use the planner for the
        // first label and its significant RSA bit / raw Ed25519 checks.
        let mut labels = record.name.split('.');
        let first = labels.next().ok_or(GuardError::InvalidSelector)?;
        Selector::new(first, record.key).map_err(|error| match error {
            RotationError::InvalidPublicKey => GuardError::InvalidPublicKey,
            _ => GuardError::InvalidSelector,
        })?;
        if !labels.all(valid_label) {
            return Err(GuardError::InvalidSelector);
        }
        for entry in &self.entries {
            let previous = entry.publication;
            if previous.id == record.id {
                return Err(GuardError::DuplicateId);
            }
            if previous.name.eq_ignore_ascii_case(record.name) {
                return Err(GuardError::ReusedSelector);
            }
            if previous.key == record.key {
                return Err(GuardError::ReusedKey);
            }
        }
        Ok(())
    }

    fn check_transition(&self, now: Duration) -> Result<(), GuardError> {
        if self
            .entries
            .iter()
            .any(|e| e.state == SelectorState::Revoked)
        {
            return Err(GuardError::Revoked);
        }
        if now < self.last_change {
            return Err(GuardError::ClockRegression);
        }
        Ok(())
    }

    pub fn state(&self, id: u64) -> Result<SelectorState, GuardError> {
        if id == 0 {
            return Err(GuardError::InvalidId);
        }
        self.entries
            .iter()
            .find(|e| e.publication.id == id)
            .map(|e| e.state)
            .ok_or(GuardError::UnknownId)
    }

    pub fn signing_id(&self) -> Option<u64> {
        self.entries
            .iter()
            .find(|e| e.state == SelectorState::Signing)
            .map(|e| e.publication.id)
    }

    /// Start propagation only after authoritative DNS confirms the key.
    pub fn confirm_publication(
        &mut self,
        record: Publication<'a>,
        now: Duration,
    ) -> Result<(), GuardError> {
        self.check_transition(now)?;
        self.validate(record)?;
        let activate_at = now
            .checked_add(self.ttl)
            .ok_or(GuardError::DeadlineOverflow)?;
        if self.entries.len() >= MAX_SELECTORS {
            return Err(GuardError::Capacity);
        }
        self.entries
            .try_reserve(1)
            .map_err(|_| GuardError::Capacity)?;
        self.entries.push(Entry {
            publication: record,
            state: SelectorState::Published { activate_at },
        });
        self.last_change = now;
        Ok(())
    }

    /// Call after rechecking continuous publication of both records. Switch
    /// eligibility atomically without starting the old key's retirement timer.
    pub fn activate(&mut self, id: u64, now: Duration) -> Result<(), GuardError> {
        self.check_transition(now)?;
        let SelectorState::Published { activate_at } = self.state(id)? else {
            return Err(GuardError::WrongState);
        };
        if now < activate_at {
            return Err(GuardError::TooEarly);
        }
        for entry in &mut self.entries {
            if entry.publication.id == id {
                entry.state = SelectorState::Signing;
            } else if entry.state == SelectorState::Signing {
                entry.state = SelectorState::Draining;
            }
        }
        self.last_change = now;
        Ok(())
    }

    /// Call when the last signer has stopped using this selector. Keep its
    /// DNS record published until retirement succeeds.
    pub fn begin_retirement(&mut self, id: u64, now: Duration) -> Result<(), GuardError> {
        self.check_transition(now)?;
        if self.state(id)? != SelectorState::Draining {
            return Err(GuardError::WrongState);
        }
        let retire_at = now
            .checked_add(self.overlap)
            .ok_or(GuardError::DeadlineOverflow)?;
        self.set_state(id, SelectorState::Retiring { retire_at })?;
        self.last_change = now;
        Ok(())
    }

    pub fn retire(&mut self, id: u64, now: Duration) -> Result<(), GuardError> {
        self.check_transition(now)?;
        let SelectorState::Retiring { retire_at } = self.state(id)? else {
            return Err(GuardError::WrongState);
        };
        if now < retire_at {
            return Err(GuardError::TooEarly);
        }
        self.set_state(id, SelectorState::Retired)?;
        self.last_change = now;
        Ok(())
    }

    fn set_state(&mut self, id: u64, state: SelectorState) -> Result<(), GuardError> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.publication.id == id)
            .ok_or(GuardError::UnknownId)?;
        entry.state = state;
        Ok(())
    }

    /// Immediately halt all signing and block further rotation. The caller
    /// must publish an empty DKIM p= for the target, even during overlap.
    pub fn emergency_revoke(&mut self, id: u64) -> Result<(), GuardError> {
        if self.state(id)? == SelectorState::Retired {
            return Err(GuardError::WrongState);
        }
        self.set_state(id, SelectorState::Revoked)?;
        for entry in &mut self.entries {
            if entry.state == SelectorState::Signing {
                entry.state = SelectorState::Draining;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use GuardError::*;

    const DOMAIN: &str = "example.test";
    const OLD: Publication<'static> = Publication {
        id: 1,
        domain: DOMAIN,
        name: "old-1.eu",
        key: PublicKey::RsaModulus(&[0x80; 256]),
    };
    const NEW: Publication<'static> = Publication {
        id: 2,
        domain: "EXAMPLE.test",
        name: "next",
        key: PublicKey::Ed25519(&[0x42; 32]),
    };

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn rotating() -> Result<SelectorGuard<'static>, GuardError> {
        let mut guard = SelectorGuard::new(DOMAIN, 10, 30)?;
        guard.confirm_publication(OLD, secs(0))?;
        guard.activate(OLD.id, secs(10))?;
        guard.confirm_publication(NEW, secs(11))?;
        Ok(guard)
    }

    #[test]
    fn validates_scope_and_policy_even_without_a_signer() -> Result<(), GuardError> {
        for domain in ["", "single", ".test", "a..b", "a-.b", "a.b.", "a.b\u{2066}"] {
            assert_eq!(SelectorGuard::new(domain, 1, 1).err(), Some(InvalidDomain));
        }
        for ttl in [0, 0x8000_0000, u32::MAX] {
            assert_eq!(
                SelectorGuard::new(DOMAIN, ttl, u32::MAX).err(),
                Some(InvalidTtl)
            );
        }
        assert_eq!(
            SelectorGuard::new(DOMAIN, 60, 59).err(),
            Some(InsufficientOverlap)
        );
        let mut guard = SelectorGuard::new(DOMAIN, 60, 60)?;
        let foreign = Publication {
            domain: "other.test",
            ..OLD
        };
        assert_eq!(
            guard.confirm_publication(foreign, secs(0)),
            Err(DomainMismatch)
        );
        assert_eq!(
            guard.confirm_publication(Publication { id: 0, ..OLD }, secs(0)),
            Err(InvalidId)
        );
        assert_eq!(guard.signing_id(), None);
        Ok(())
    }

    #[test]
    fn enforces_label_and_complete_dns_owner_limits() -> Result<(), GuardError> {
        for name in [
            "",
            ".",
            "-a",
            "a-",
            ".x",
            "x.",
            "x..y",
            "x.-y",
            "x.y-",
            "a_b",
            "old key",
            "x.\0",
            "x\n",
            "x.\u{2028}",
            "x\u{2029}",
            "x\u{202e}",
            "x.\u{2069}",
            "é",
            &"x".repeat(64),
            &format!("a.{}", "x".repeat(64)),
        ] {
            let mut guard = SelectorGuard::new(DOMAIN, 1, 1)?;
            assert_eq!(
                guard.confirm_publication(Publication { name, ..OLD }, secs(0)),
                Err(InvalidSelector)
            );
        }
        let label = "a".repeat(63);
        let too_long = format!("{label}.{label}.{label}.{}", "a".repeat(49));
        assert_eq!(
            SelectorGuard::new(&too_long, 1, 1).err(),
            Some(InvalidDomain)
        );
        let limit = format!("{label}.{label}.{label}.{}", "9".repeat(37));
        assert_eq!(format!("{limit}._domainkey.{DOMAIN}").len(), 253);
        let longer = format!("{limit}0");
        let mut guard = SelectorGuard::new(DOMAIN, 1, 1)?;
        assert_eq!(
            guard.confirm_publication(
                Publication {
                    name: &longer,
                    ..OLD
                },
                secs(0)
            ),
            Err(InvalidSelector)
        );
        guard.confirm_publication(
            Publication {
                name: &limit,
                ..OLD
            },
            secs(0),
        )
    }

    #[test]
    fn rejects_weak_keys_and_keeps_diagnostics_fixed() -> Result<(), GuardError> {
        for key in [
            PublicKey::RsaModulus(&[0xff; 255]),
            PublicKey::RsaModulus(&[0x7f; 256]),
            PublicKey::RsaModulus(&[0; 257]),
            PublicKey::RsaModulus(&[0x80; 1025]),
            PublicKey::Ed25519(&[0; 32]),
            PublicKey::Ed25519(&[1; 31]),
            PublicKey::Ed25519(&[1; 33]),
            PublicKey::Ed25519(b"sensitive-marker"),
        ] {
            let mut guard = SelectorGuard::new(DOMAIN, 1, 1)?;
            let result = guard.confirm_publication(Publication { key, ..OLD }, secs(0));
            assert_eq!(result, Err(InvalidPublicKey));
            assert_eq!(format!("{result:?}"), "Err(InvalidPublicKey)");
            assert_eq!(guard.signing_id(), None);
        }
        Ok(())
    }

    #[test]
    fn cutover_and_retirement_require_separate_full_waits() -> Result<(), GuardError> {
        let mut guard = rotating()?;
        assert_eq!(guard.begin_retirement(1, secs(11)), Err(WrongState));
        assert_eq!(
            guard.activate(2, Duration::new(20, 999_999_999)),
            Err(TooEarly)
        );
        assert_eq!(guard.signing_id(), Some(1));
        guard.activate(2, secs(21))?;
        assert_eq!(guard.signing_id(), Some(2));
        assert_eq!(guard.state(1)?, SelectorState::Draining);
        assert_eq!(guard.retire(1, secs(100)), Err(WrongState));
        guard.begin_retirement(1, secs(100))?;
        assert_eq!(
            guard.state(1)?,
            SelectorState::Retiring {
                retire_at: secs(130)
            }
        );
        assert_eq!(
            guard.retire(1, Duration::new(129, 999_999_999)),
            Err(TooEarly)
        );
        guard.retire(1, secs(130))?;
        assert_eq!(guard.state(1)?, SelectorState::Retired);
        assert_eq!(guard.activate(1, secs(131)), Err(WrongState));
        assert_eq!(guard.signing_id(), Some(2));
        Ok(())
    }

    #[test]
    fn retirement_never_releases_id_name_or_key() -> Result<(), GuardError> {
        let mut guard = rotating()?;
        guard.activate(2, secs(21))?;
        guard.begin_retirement(1, secs(21))?;
        guard.retire(1, secs(51))?;
        let next = Publication {
            id: 3,
            name: "third",
            key: PublicKey::Ed25519(&[0xab; 32]),
            ..OLD
        };
        for (record, error) in [
            (Publication { id: 1, ..next }, DuplicateId),
            (
                Publication {
                    name: "OLD-1.Eu",
                    ..next
                },
                ReusedSelector,
            ),
            (
                Publication {
                    key: OLD.key,
                    ..next
                },
                ReusedKey,
            ),
        ] {
            assert_eq!(guard.confirm_publication(record, secs(52)), Err(error));
        }
        guard.confirm_publication(next, secs(52))
    }

    #[test]
    fn full_history_preserves_the_signer_and_allows_revocation() -> Result<(), GuardError> {
        let records: Vec<_> = (1_u8..=u8::MAX)
            .take(MAX_SELECTORS)
            .map(|n| (n, format!("key-{n}"), [n; 32]))
            .collect();
        let mut guard = SelectorGuard::new(DOMAIN, 1, 1)?;
        for (n, name, bytes) in &records {
            let record = Publication {
                id: u64::from(*n),
                domain: DOMAIN,
                name,
                key: PublicKey::Ed25519(bytes),
            };
            guard.confirm_publication(record, secs(0))?;
        }
        guard.activate(1, secs(1))?;
        let extra = Publication {
            id: u64::MAX,
            ..OLD
        };
        assert_eq!(guard.confirm_publication(extra, secs(1)), Err(Capacity));
        assert_eq!(guard.signing_id(), Some(1));
        guard.emergency_revoke(1)?;
        assert_eq!(guard.signing_id(), None);
        Ok(())
    }

    #[test]
    fn bad_clocks_and_unknown_ids_do_not_advance_state() -> Result<(), GuardError> {
        let mut guard = SelectorGuard::new(DOMAIN, 10, 30)?;
        assert_eq!(
            guard.confirm_publication(OLD, Duration::MAX),
            Err(DeadlineOverflow)
        );
        assert_eq!(guard.state(1), Err(UnknownId));
        assert_eq!(guard.emergency_revoke(0), Err(InvalidId));
        let mut guard = rotating()?;
        assert_eq!(guard.activate(3, secs(21)), Err(UnknownId));
        assert_eq!(guard.activate(2, secs(10)), Err(ClockRegression));
        assert_eq!(guard.signing_id(), Some(1));
        guard.activate(2, secs(21))?;
        assert_eq!(guard.begin_retirement(1, secs(20)), Err(ClockRegression));
        assert_eq!(
            guard.begin_retirement(1, Duration::MAX),
            Err(DeadlineOverflow)
        );
        assert_eq!(guard.state(1)?, SelectorState::Draining);
        guard.begin_retirement(1, secs(22))
    }

    #[test]
    fn emergency_revocation_stops_every_signer_without_a_clock() -> Result<(), GuardError> {
        // Revoke the candidate, the signer, or its predecessor on either
        // side of the final signer acknowledgement.
        for (step, target) in [(0, 2), (0, 1), (1, 1), (2, 1), (2, 2)] {
            let mut guard = rotating()?;
            if step >= 1 {
                guard.activate(2, secs(21))?;
            }
            if step >= 2 {
                guard.begin_retirement(1, secs(21))?;
            }
            guard.emergency_revoke(target)?;
            assert_eq!(guard.signing_id(), None);
            assert_eq!(guard.state(target)?, SelectorState::Revoked);
            assert_eq!(guard.activate(2, Duration::MAX), Err(Revoked));
            assert_eq!(guard.retire(1, Duration::MAX), Err(Revoked));
            assert_eq!(guard.confirm_publication(OLD, secs(0)), Err(Revoked));
            guard.emergency_revoke(target)?;
            assert_eq!(guard.signing_id(), None);
        }
        Ok(())
    }
}
