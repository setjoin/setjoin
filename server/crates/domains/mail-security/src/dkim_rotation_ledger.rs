//! In-memory DKIM history for one authorized domain. Serialize rotations and
//! signing decisions through the same ledger using trusted UTC Unix seconds.
//! The caller owns key validation and custody, authoritative DNS observations,
//! signer rollout and durable history across restarts. Hold mail on signing
//! errors. Never cache a signing decision across messages. DNS observations,
//! signing queries and timing decisions advance the clock even on denial.
#![forbid(unsafe_code)]

use crate::dkim_key_rotation_plan::{RotationError, Selector};
pub use crate::dkim_selector_guard::{PublicKey, Publication, MAX_SELECTORS};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Longest effective TTL for both records, including negative caches.
    pub publish_secs: u32,
    /// Both signatures are required from promotion until this interval ends.
    pub dual_sign_secs: u32,
    /// Keep the old record after signing stops. DES-005 recommends seven days.
    pub grace_secs: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LedgerError {
    InvalidDomain,
    DomainMismatch,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    DeadlineOverflow,
    InvalidId,
    UnknownId,
    DuplicateId,
    InvalidSelector,
    InvalidPublicKey,
    ReusedSelector,
    ReusedKey,
    Capacity,
    WrongState,
    DnsMismatch,
    PublicationRequired,
    TooEarly,
    NoActiveSelector,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectorState {
    Staged { promote_at: Option<i64> },
    Active,
    Retiring { sign_until: i64, retire_at: i64 },
    Retired,
    Revoked,
}

/// Bind each fresh DNS answer to its provisioned ID. Report any gap, ambiguity,
/// lookup failure or missing key as Unconfirmed, including between checkpoints.
#[derive(Clone, Copy)]
pub enum DnsObservation<'a> {
    Unconfirmed,
    Published {
        candidate: Publication<'a>,
        /// None only for the first signer.
        active: Option<Publication<'a>>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SigningSet {
    pub active_id: u64,
    pub retiring_id: Option<u64>,
}

struct Entry<'a> {
    record: Publication<'a>,
    state: SelectorState,
}

pub struct RotationLedger<'a> {
    domain: &'a str,
    policy: Policy,
    entries: Vec<Entry<'a>>,
    last_now: i64,
    halted: bool,
}

fn valid_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_domain(name: &str) -> bool {
    matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(name))
}

fn matches_record(expected: Publication<'_>, observed: Publication<'_>) -> bool {
    expected.id == observed.id
        && expected.domain.eq_ignore_ascii_case(observed.domain)
        && expected.name.eq_ignore_ascii_case(observed.name)
        && expected.key == observed.key
}

fn deadline(now: i64, seconds: u32) -> Result<i64, LedgerError> {
    now.checked_add(i64::from(seconds))
        .ok_or(LedgerError::DeadlineOverflow)
}

impl<'a> RotationLedger<'a> {
    pub fn new(domain: &'a str, policy: Policy) -> Result<Self, LedgerError> {
        // Leave room for even the shortest selector in a 253-byte owner.
        if domain.len() > 253 - "s._domainkey.".len()
            || !domain.contains('.')
            || !domain.split('.').all(valid_label)
            || !is_domain(domain)
        {
            return Err(LedgerError::InvalidDomain);
        }
        if !(1..=0x7fff_ffff).contains(&policy.publish_secs)
            || policy.dual_sign_secs == 0
            || policy.grace_secs < policy.publish_secs
        {
            return Err(LedgerError::InvalidPolicy);
        }
        Ok(Self {
            domain,
            policy,
            entries: Vec::new(),
            last_now: 0,
            halted: false,
        })
    }

    fn check_time(&self, now: i64) -> Result<(), LedgerError> {
        if now < 0 {
            return Err(LedgerError::InvalidClock);
        }
        if now < self.last_now {
            return Err(LedgerError::ClockRegression);
        }
        Ok(())
    }

    fn entry_mut(&mut self, id: u64) -> Result<&mut Entry<'a>, LedgerError> {
        if id == 0 {
            return Err(LedgerError::InvalidId);
        }
        self.entries
            .iter_mut()
            .find(|e| e.record.id == id)
            .ok_or(LedgerError::UnknownId)
    }

    pub fn state(&self, id: u64) -> Result<SelectorState, LedgerError> {
        if id == 0 {
            return Err(LedgerError::InvalidId);
        }
        self.entries
            .iter()
            .find(|e| e.record.id == id)
            .map(|e| e.state)
            .ok_or(LedgerError::UnknownId)
    }

    fn active(&self) -> Option<Publication<'a>> {
        self.entries
            .iter()
            .find(|e| e.state == SelectorState::Active)
            .map(|e| e.record)
    }

    fn secondary(&self, now: i64) -> Option<u64> {
        self.entries.iter().find_map(|e| match e.state {
            SelectorState::Retiring { sign_until, .. } if now < sign_until => Some(e.record.id),
            _ => None,
        })
    }

    /// Reserve a unique name, ID and provider-validated public key for life.
    /// Staging alone earns no publication time. Only one candidate may wait.
    pub fn stage(&mut self, record: Publication<'a>, now: i64) -> Result<(), LedgerError> {
        self.check_time(now)?;
        if !self.domain.eq_ignore_ascii_case(record.domain) {
            return Err(LedgerError::DomainMismatch);
        }
        if record.id == 0 {
            return Err(LedgerError::InvalidId);
        }
        if self.halted {
            return Err(LedgerError::Revoked);
        }
        let owner_len = record
            .name
            .len()
            .checked_add("._domainkey.".len())
            .and_then(|len| len.checked_add(self.domain.len()));
        if owner_len.is_none_or(|len| len > 253) {
            return Err(LedgerError::InvalidSelector);
        }
        // RFC 6376 allows multiple labels. Share the planner's significant RSA
        // bit count and raw Ed25519 checks on the first label.
        let mut labels = record.name.split('.');
        let first = labels.next().ok_or(LedgerError::InvalidSelector)?;
        Selector::new(first, record.key).map_err(|error| match error {
            RotationError::InvalidPublicKey => LedgerError::InvalidPublicKey,
            _ => LedgerError::InvalidSelector,
        })?;
        // Numeric selector labels are legal. Apply IDNA checks specifically
        // to A-labels so a numeric selector is not parsed as an IPv4 host.
        if !labels.all(valid_label)
            || record.name.split('.').any(|label| {
                label
                    .get(..4)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"))
                    && !is_domain(label)
            })
        {
            return Err(LedgerError::InvalidSelector);
        }
        for entry in &self.entries {
            if entry.record.id == record.id {
                return Err(LedgerError::DuplicateId);
            }
            if entry.record.name.eq_ignore_ascii_case(record.name) {
                return Err(LedgerError::ReusedSelector);
            }
            if entry.record.key == record.key {
                return Err(LedgerError::ReusedKey);
            }
            if matches!(entry.state, SelectorState::Staged { .. }) {
                return Err(LedgerError::WrongState);
            }
        }
        if self.entries.len() >= MAX_SELECTORS {
            return Err(LedgerError::Capacity);
        }
        self.entries
            .try_reserve(1)
            .map_err(|_| LedgerError::Capacity)?;
        self.entries.push(Entry {
            record,
            state: SelectorState::Staged { promote_at: None },
        });
        self.last_now = now;
        Ok(())
    }

    fn check_publication(
        &mut self,
        id: u64,
        dns: DnsObservation<'_>,
        now: i64,
    ) -> Result<Option<i64>, LedgerError> {
        self.check_time(now)?;
        if self.halted {
            return Err(LedgerError::Revoked);
        }
        let active = self.active();
        let entry = self.entry_mut(id)?;
        let promote_at = match entry.state {
            SelectorState::Staged { promote_at } => promote_at,
            SelectorState::Revoked => return Err(LedgerError::Revoked),
            _ => return Err(LedgerError::WrongState),
        };
        if let DnsObservation::Published {
            candidate,
            active: observed,
        } = dns
        {
            let active_matches = match (active, observed) {
                (Some(old), Some(answer)) => matches_record(old, answer),
                (None, None) => true,
                _ => false,
            };
            if active_matches && matches_record(entry.record, candidate) {
                return Ok(promote_at);
            }
        }
        // A failed recheck invalidates the entire wait, even at cutover.
        entry.state = SelectorState::Staged { promote_at: None };
        self.last_now = now;
        Err(LedgerError::DnsMismatch)
    }

    /// Start a full wait after both records are confirmed. Repeated successful
    /// observations preserve the original deadline.
    pub fn confirm_publication(
        &mut self,
        id: u64,
        dns: DnsObservation<'_>,
        now: i64,
    ) -> Result<(), LedgerError> {
        if self.check_publication(id, dns, now)?.is_none() {
            let promote_at = deadline(now, self.policy.publish_secs)?;
            self.entry_mut(id)?.state = SelectorState::Staged {
                promote_at: Some(promote_at),
            };
        }
        self.last_now = now;
        Ok(())
    }

    /// Recheck DNS and switch both roles atomically. A third signer cannot
    /// displace a predecessor still required during its dual-sign window.
    pub fn promote(
        &mut self,
        id: u64,
        dns: DnsObservation<'_>,
        now: i64,
    ) -> Result<(), LedgerError> {
        let Some(promote_at) = self.check_publication(id, dns, now)? else {
            self.last_now = now;
            return Err(LedgerError::PublicationRequired);
        };
        if now < promote_at || self.secondary(now).is_some() {
            self.last_now = now;
            return Err(LedgerError::TooEarly);
        }
        let retiring = if self.active().is_some() {
            let sign_until = deadline(now, self.policy.dual_sign_secs)?;
            let retire_at = deadline(sign_until, self.policy.grace_secs)?;
            Some(SelectorState::Retiring {
                sign_until,
                retire_at,
            })
        } else {
            None
        };
        // The staged ID was checked above. Commit only after both deadlines fit.
        for entry in &mut self.entries {
            if entry.record.id == id {
                entry.state = SelectorState::Active;
            } else if let (SelectorState::Active, Some(state)) = (entry.state, retiring) {
                entry.state = state;
            }
        }
        self.last_now = now;
        Ok(())
    }

    /// Both returned IDs must sign this message. Remember the query time so
    /// clock rollback cannot bring back the secondary signer.
    pub fn signers(&mut self, now: i64) -> Result<SigningSet, LedgerError> {
        self.check_time(now)?;
        self.last_now = now;
        let active = self.active().ok_or(LedgerError::NoActiveSelector)?;
        Ok(SigningSet {
            active_id: active.id,
            retiring_id: self.secondary(now),
        })
    }

    /// Remove DNS only after this succeeds and all signers obeyed the cutoff.
    pub fn retire(&mut self, id: u64, now: i64) -> Result<(), LedgerError> {
        self.check_time(now)?;
        let entry = self.entry_mut(id)?;
        let SelectorState::Retiring { retire_at, .. } = entry.state else {
            return Err(LedgerError::WrongState);
        };
        if now < retire_at {
            self.last_now = now;
            return Err(LedgerError::TooEarly);
        }
        entry.state = SelectorState::Retired;
        self.last_now = now;
        Ok(())
    }

    /// Stop using this key without a clock or allocation. The caller must
    /// immediately publish an empty p= for this ID. Losing the active key
    /// requires out-of-band recovery and prevents bootstrap or fallback.
    pub fn revoke(&mut self, id: u64) -> Result<(), LedgerError> {
        let entry = self.entry_mut(id)?;
        let was_active = entry.state == SelectorState::Active;
        entry.state = SelectorState::Revoked;
        self.halted |= was_active;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use LedgerError::*;
    use SelectorState::{Active, Retired, Retiring, Staged};

    const DOMAIN: &str = "example.test";
    const POLICY: Policy = Policy {
        publish_secs: 10,
        dual_sign_secs: 20,
        grace_secs: 30,
    };
    const OLD: Publication<'static> = Publication {
        id: 1,
        domain: DOMAIN,
        name: "old-1.eu",
        key: PublicKey::RsaModulus(&[0x81; 256]),
    };
    const NEW: Publication<'static> = Publication {
        id: 2,
        domain: "EXAMPLE.test",
        name: "next",
        key: PublicKey::Ed25519(&[0x42; 32]),
    };
    const THIRD: Publication<'static> = Publication {
        id: 3,
        name: "third",
        key: PublicKey::Ed25519(&[0x43; 32]),
        ..OLD
    };
    const FIRST: DnsObservation<'static> = DnsObservation::Published {
        candidate: OLD,
        active: None,
    };
    const BOTH: DnsObservation<'static> = DnsObservation::Published {
        candidate: NEW,
        active: Some(Publication {
            name: "OLD-1.EU",
            ..OLD
        }),
    };

    fn waiting() -> Result<RotationLedger<'static>, LedgerError> {
        let mut ledger = RotationLedger::new(DOMAIN, POLICY)?;
        ledger.stage(OLD, 0)?;
        ledger.confirm_publication(1, FIRST, 0)?;
        ledger.promote(1, FIRST, 10)?;
        ledger.stage(NEW, 10)?;
        ledger.confirm_publication(2, BOTH, 11)?;
        Ok(ledger)
    }

    fn signing(active_id: u64, retiring_id: Option<u64>) -> Result<SigningSet, LedgerError> {
        Ok(SigningSet {
            active_id,
            retiring_id,
        })
    }

    #[test]
    fn staging_is_not_publication_even_for_bootstrap() -> Result<(), LedgerError> {
        let mut ledger = RotationLedger::new(DOMAIN, POLICY)?;
        assert_eq!(ledger.stage(OLD, -1), Err(InvalidClock));
        ledger.stage(OLD, 0)?;
        assert_eq!(ledger.stage(NEW, 0), Err(WrongState));
        assert_eq!(ledger.promote(1, FIRST, 99), Err(PublicationRequired));
        assert_eq!(ledger.signers(99), Err(NoActiveSelector));
        ledger.confirm_publication(1, FIRST, 100)?;
        ledger.confirm_publication(1, FIRST, 105)?;
        assert_eq!(ledger.promote(1, FIRST, 109), Err(TooEarly));
        ledger.promote(1, FIRST, 110)?;
        assert_eq!(ledger.signers(110), signing(1, None));
        assert_eq!(ledger.promote(1, FIRST, 110), Err(WrongState));
        assert_eq!(ledger.retire(1, 110), Err(WrongState));
        Ok(())
    }

    #[test]
    fn a_gap_or_mismatched_answer_restarts_the_full_wait() -> Result<(), LedgerError> {
        use DnsObservation::{Published, Unconfirmed};
        for bad in [
            Unconfirmed,
            Published {
                candidate: NEW,
                active: None,
            },
            Published {
                candidate: OLD,
                active: Some(NEW),
            },
            Published {
                candidate: NEW,
                active: Some(Publication {
                    key: THIRD.key,
                    ..OLD
                }),
            },
            Published {
                candidate: Publication {
                    domain: "other.test",
                    ..NEW
                },
                active: Some(OLD),
            },
            Published {
                candidate: Publication {
                    name: "other",
                    ..NEW
                },
                active: Some(OLD),
            },
            Published {
                candidate: Publication { id: 3, ..NEW },
                active: Some(OLD),
            },
            Published {
                candidate: Publication {
                    key: OLD.key,
                    ..NEW
                },
                active: Some(OLD),
            },
        ] {
            let mut ledger = waiting()?;
            assert_eq!(ledger.promote(2, bad, 21), Err(DnsMismatch));
            assert_eq!(ledger.state(2)?, Staged { promote_at: None });
            assert_eq!(
                ledger.confirm_publication(2, BOTH, 20),
                Err(ClockRegression)
            );
            assert_eq!(ledger.promote(2, BOTH, 21), Err(PublicationRequired));
            ledger.confirm_publication(2, BOTH, 21)?;
            assert_eq!(
                ledger.confirm_publication(2, Unconfirmed, 22),
                Err(DnsMismatch)
            );
            ledger.confirm_publication(2, BOTH, 23)?;
            assert_eq!(ledger.promote(2, BOTH, 32), Err(TooEarly));
            assert_eq!(ledger.signers(32), signing(1, None));
            ledger.promote(2, BOTH, 33)?;
        }
        Ok(())
    }

    #[test]
    fn late_promotion_starts_full_dual_sign_then_dns_only_grace() -> Result<(), LedgerError> {
        let mut ledger = waiting()?;
        assert_eq!(ledger.promote(2, BOTH, 20), Err(TooEarly));
        ledger.promote(2, BOTH, 100)?;
        assert_eq!(ledger.state(2)?, Active);
        assert_eq!(
            ledger.state(1)?,
            Retiring {
                sign_until: 120,
                retire_at: 150
            }
        );
        assert_eq!(ledger.signers(100), signing(2, Some(1)));
        assert_eq!(ledger.signers(119), signing(2, Some(1)));
        assert_eq!(ledger.signers(120), signing(2, None));
        assert_eq!(ledger.signers(119), Err(ClockRegression));
        assert_eq!(ledger.retire(1, 149), Err(TooEarly));
        ledger.retire(1, 150)?;
        assert_eq!(ledger.state(1)?, Retired);
        assert_eq!(ledger.promote(1, FIRST, 150), Err(WrongState));
        assert_eq!(ledger.signers(150), signing(2, None));
        for (record, error) in [
            (Publication { id: 1, ..THIRD }, DuplicateId),
            (
                Publication {
                    name: "OLD-1.EU",
                    ..THIRD
                },
                ReusedSelector,
            ),
            (
                Publication {
                    key: OLD.key,
                    ..THIRD
                },
                ReusedKey,
            ),
        ] {
            assert_eq!(ledger.stage(record, 150), Err(error));
        }
        Ok(())
    }

    #[test]
    fn an_early_retirement_check_cannot_reopen_dual_signing() -> Result<(), LedgerError> {
        let mut ledger = waiting()?;
        ledger.promote(2, BOTH, 21)?;
        assert_eq!(ledger.retire(1, 41), Err(TooEarly));
        assert_eq!(ledger.signers(40), Err(ClockRegression));
        assert_eq!(ledger.signers(41), signing(2, None));
        Ok(())
    }

    #[test]
    fn next_rotation_never_creates_three_signers() -> Result<(), LedgerError> {
        let mut ledger = waiting()?;
        ledger.promote(2, BOTH, 21)?;
        let next = DnsObservation::Published {
            candidate: THIRD,
            active: Some(NEW),
        };
        ledger.stage(THIRD, 21)?;
        ledger.confirm_publication(3, next, 21)?;
        assert_eq!(ledger.promote(3, next, 40), Err(TooEarly));
        assert_eq!(ledger.signers(40), signing(2, Some(1)));
        ledger.promote(3, next, 41)?;
        assert_eq!(ledger.signers(41), signing(3, Some(2)));
        ledger.retire(1, 71)?;
        assert_eq!(ledger.signers(71), signing(3, None));
        ledger.retire(2, 91)
    }

    #[test]
    fn revocation_is_immediate_permanent_and_idempotent() -> Result<(), LedgerError> {
        let mut ledger = waiting()?;
        ledger.revoke(2)?;
        ledger.revoke(2)?;
        assert_eq!(ledger.state(2)?, SelectorState::Revoked);
        assert_eq!(ledger.confirm_publication(2, BOTH, 21), Err(Revoked));
        assert_eq!(ledger.promote(2, BOTH, 21), Err(Revoked));
        assert_eq!(ledger.signers(21), signing(1, None));
        assert_eq!(
            ledger.stage(
                Publication {
                    key: NEW.key,
                    ..THIRD
                },
                21
            ),
            Err(ReusedKey)
        );
        assert_eq!(
            ledger.stage(
                Publication {
                    name: "NEXT",
                    ..THIRD
                },
                21
            ),
            Err(ReusedSelector)
        );
        ledger.stage(THIRD, 21)?;

        let mut ledger = waiting()?;
        ledger.promote(2, BOTH, 21)?;
        ledger.revoke(1)?;
        ledger.revoke(1)?;
        assert_eq!(ledger.signers(21), signing(2, None));
        assert_eq!(ledger.retire(1, 71), Err(WrongState));
        assert_eq!(ledger.state(1)?, SelectorState::Revoked);
        Ok(())
    }

    #[test]
    fn active_revocation_cannot_trigger_bootstrap_or_fallback() -> Result<(), LedgerError> {
        let mut ledger = waiting()?;
        ledger.revoke(1)?;
        ledger.revoke(1)?;
        let alone = DnsObservation::Published {
            candidate: NEW,
            active: None,
        };
        assert_eq!(ledger.promote(2, alone, 21), Err(Revoked));
        assert_eq!(ledger.promote(2, BOTH, 21), Err(Revoked));
        assert_eq!(ledger.signers(21), Err(NoActiveSelector));

        let mut ledger = waiting()?;
        ledger.promote(2, BOTH, 21)?;
        ledger.revoke(2)?;
        ledger.revoke(2)?;
        assert_eq!(ledger.signers(21), Err(NoActiveSelector));
        assert_eq!(ledger.stage(THIRD, 22), Err(Revoked));
        ledger.revoke(1)
    }

    #[test]
    fn invalid_clocks_and_overflow_cannot_partially_commit() -> Result<(), LedgerError> {
        let mut ledger = RotationLedger::new(DOMAIN, POLICY)?;
        ledger.stage(OLD, 0)?;
        assert_eq!(
            ledger.confirm_publication(1, FIRST, i64::MAX),
            Err(DeadlineOverflow)
        );
        assert_eq!(ledger.state(1)?, Staged { promote_at: None });
        ledger.confirm_publication(1, FIRST, 0)?;

        let mut ledger = waiting()?;
        for (now, error) in [(-1, InvalidClock), (10, ClockRegression)] {
            assert_eq!(
                ledger.confirm_publication(2, DnsObservation::Unconfirmed, now),
                Err(error)
            );
            assert_eq!(ledger.stage(THIRD, now), Err(error));
            assert_eq!(ledger.promote(2, BOTH, now), Err(error));
            assert_eq!(ledger.signers(now), Err(error));
            assert_eq!(ledger.retire(1, now), Err(error));
        }
        for now in [i64::MAX, i64::MAX - 49] {
            assert_eq!(ledger.promote(2, BOTH, now), Err(DeadlineOverflow));
            assert_eq!(ledger.state(1)?, Active);
            assert_eq!(
                ledger.state(2)?,
                Staged {
                    promote_at: Some(21)
                }
            );
        }
        ledger.promote(2, BOTH, i64::MAX - 50)?;
        ledger.retire(1, i64::MAX)?;
        ledger.revoke(2)
    }

    #[test]
    fn validates_domain_scope_ids_and_policy_before_staging() -> Result<(), LedgerError> {
        for domain in [
            "",
            "single",
            "a..test",
            ".test",
            "a.test.",
            "-a.test",
            "a-.test",
            "a_b.test",
            "a.test\n",
            "a.\u{202e}test",
            "a.\u{2028}test",
            "a.\u{2029}test",
            "a%2etest",
            "192.0.2.1",
            "0xc0.0x00.0x02.0x01",
            "127.1",
            "[::1]",
            "xn--a.test",
            &format!("{}.test", "a".repeat(64)),
            &"x.".repeat(125),
        ] {
            assert_eq!(
                RotationLedger::new(domain, POLICY).err(),
                Some(InvalidDomain)
            );
        }
        assert!(RotationLedger::new("xn--bcher-kva.test", POLICY).is_ok());
        for policy in [
            Policy {
                publish_secs: 0,
                ..POLICY
            },
            Policy {
                publish_secs: 0x8000_0000,
                grace_secs: u32::MAX,
                ..POLICY
            },
            Policy {
                dual_sign_secs: 0,
                ..POLICY
            },
            Policy {
                grace_secs: 9,
                ..POLICY
            },
        ] {
            assert_eq!(
                RotationLedger::new(DOMAIN, policy).err(),
                Some(InvalidPolicy)
            );
        }
        let mut ledger = RotationLedger::new(DOMAIN, POLICY)?;
        assert_eq!(
            ledger.stage(
                Publication {
                    domain: "other.test",
                    ..OLD
                },
                0
            ),
            Err(DomainMismatch)
        );
        assert_eq!(
            ledger.stage(Publication { id: 0, ..OLD }, 0),
            Err(InvalidId)
        );
        assert_eq!(ledger.state(0), Err(InvalidId));
        assert_eq!(ledger.revoke(0), Err(InvalidId));
        assert_eq!(ledger.revoke(1), Err(UnknownId));
        assert_eq!(ledger.promote(1, FIRST, 0), Err(UnknownId));
        Ok(())
    }

    #[test]
    fn bounded_owner_and_key_strength_errors_do_not_echo_input() -> Result<(), LedgerError> {
        let label = "x".repeat(63);
        let limit = format!("{label}.{label}.{label}.{}", "x".repeat(37));
        assert_eq!(format!("{limit}._domainkey.{DOMAIN}").len(), 253);
        let longer = format!("{limit}x");
        let oversized_label = "x".repeat(64);
        let mut ledger = RotationLedger::new(DOMAIN, POLICY)?;
        for name in [
            "",
            "-s",
            "s-",
            "a.-b",
            "a..b",
            "x.y_",
            "xn--a",
            "x.XN--A",
            "s\r",
            "s\t",
            "s\u{2066}",
            "s\u{2029}",
            &oversized_label,
            &longer,
        ] {
            assert_eq!(
                ledger.stage(Publication { name, ..OLD }, 0),
                Err(InvalidSelector)
            );
        }
        for key in [
            PublicKey::RsaModulus(&[0xff; 255]),
            PublicKey::RsaModulus(&[0x7f; 256]),
            PublicKey::RsaModulus(&[0; 257]),
            PublicKey::RsaModulus(&[0x81; 1025]),
            PublicKey::Ed25519(&[0; 32]),
            PublicKey::Ed25519(&[1; 31]),
            PublicKey::Ed25519(&[1; 33]),
            PublicKey::Ed25519(b"sensitive-marker"),
        ] {
            let result = ledger.stage(Publication { key, ..OLD }, 0);
            assert_eq!(result, Err(InvalidPublicKey));
            assert_eq!(format!("{result:?}"), "Err(InvalidPublicKey)");
        }
        ledger.stage(
            Publication {
                name: &limit,
                ..OLD
            },
            0,
        )
    }

    #[test]
    fn capacity_never_evicts_history_or_blocks_emergency_stop() -> Result<(), LedgerError> {
        let records: Vec<_> = (1_u8..=u8::MAX)
            .take(MAX_SELECTORS)
            .map(|n| (u64::from(n), format!("s-{n}"), [n; 32]))
            .collect();
        let mut ledger = RotationLedger::new(DOMAIN, POLICY)?;
        for (id, name, bytes) in &records {
            ledger.stage(
                Publication {
                    id: *id,
                    name,
                    key: PublicKey::Ed25519(bytes),
                    domain: DOMAIN,
                },
                0,
            )?;
            ledger.revoke(*id)?;
        }
        assert_eq!(
            ledger.stage(
                Publication {
                    id: u64::MAX,
                    ..OLD
                },
                0
            ),
            Err(Capacity)
        );
        assert_eq!(ledger.state(1)?, SelectorState::Revoked);
        ledger.revoke(1)
    }
}
