//! Expiry alerts for a complete, authorized snapshot of one tenant.
//!
//! Use the same trusted UTC clock for holds and case links. On any error retain
//! protection and escalate. Counts are for notification only. Recheck the
//! snapshot and approvals at write time. This module never releases a hold,
//! extends a deadline or authorizes deletion.
#![forbid(unsafe_code)]

use crate::hold_scope_resolver::{expiry_after_days, Hold, Scope, MAX_HOLDS};
use std::collections::{HashMap, HashSet};

pub const MAX_CASE_LINKS: usize = 16_384;
// Same upper bound as hold_scope_resolver, 9999-12-31T23:59:59Z.
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaseStatus {
    Active,
    Closed,
}

/// One verified association. A case may cover multiple holds and vice versa.
#[derive(Clone, Copy)]
pub struct CaseLink {
    pub tenant_id: i64,
    pub hold_id: i64,
    pub case_id: i64,
    pub status: CaseStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TenantMismatch,
    InvalidId,
    InvalidTime,
    TooManyHolds,
    TooManyCaseLinks,
    IncompleteCaseEvidence,
    DuplicateHold,
    DuplicateCaseLink,
    ConflictingCaseStatus,
    UnknownHold,
    PreservationLocked,
    AlreadyReleased,
    Indefinite,
    ActiveCase,
    NotExpired,
    AlreadyExpired,
    StaleExpiry,
    NotAnExtension,
    AllocationFailed,
    CountOverflow,
}

/// Each unreleased, finite protection contributes to at most one time bucket.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AlertCounts {
    pub upcoming: Counts,
    pub expired: Counts,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    /// All scopes except preservation locks.
    pub holds: usize,
    pub preservation_locks: usize,
    /// Subset of both kinds. Count each protection once regardless of case count.
    pub blocked_by_active_case: usize,
}

struct Protection {
    expiry: Option<i64>,
    released: bool,
    lock: bool,
    active_case: bool,
}

// Keep identifiers private and out of Debug output.
#[must_use = "check expiry alerts and case conflicts before acting"]
pub struct Scan {
    tenant_id: i64,
    now: i64,
    protections: HashMap<i64, Protection>,
    counts: AlertCounts,
}

impl Scan {
    pub fn counts(&self) -> AlertCounts {
        self.counts
    }

    fn finite_hold(&self, tenant_id: i64, hold_id: i64) -> Result<(i64, bool), Error> {
        if tenant_id != self.tenant_id {
            return Err(Error::TenantMismatch);
        }
        let protection = self.protections.get(&hold_id).ok_or(Error::UnknownHold)?;
        if protection.released {
            return Err(Error::AlreadyReleased);
        }
        Ok((
            protection.expiry.ok_or(Error::Indefinite)?,
            protection.active_case,
        ))
    }

    /// Only an elapsed deadline without any active case can lapse quietly.
    /// The case veto applies even outside the notification window.
    pub fn check_lapse(&self, tenant_id: i64, hold_id: i64) -> Result<(), Error> {
        let (expiry, active_case) = self.finite_hold(tenant_id, hold_id)?;
        if active_case {
            return Err(Error::ActiveCase);
        }
        if self.now < expiry {
            return Err(Error::NotExpired);
        }
        Ok(())
    }

    /// Preview a strict extension of a live deadline, including for a lock.
    /// An active case requires continued protection. A late renewal cannot
    /// retroactively cover a lapse, even if the proposed deadline is future.
    pub fn check_renewal(
        &self,
        tenant_id: i64,
        hold_id: i64,
        expected_expiry_unix_seconds: i64,
        new_expiry_unix_seconds: i64,
    ) -> Result<(), Error> {
        let (expiry, _) = self.finite_hold(tenant_id, hold_id)?;
        if expiry != expected_expiry_unix_seconds {
            return Err(Error::StaleExpiry);
        }
        if self.now >= expiry {
            return Err(Error::AlreadyExpired);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&new_expiry_unix_seconds) {
            return Err(Error::InvalidTime);
        }
        if new_expiry_unix_seconds <= expiry {
            return Err(Error::NotAnExtension);
        }
        Ok(())
    }
}

/// Inspect every scope, including records the item resolver would filter out.
fn validate(hold: &Hold, now: i64) -> Result<Protection, Error> {
    let valid_scope = match hold.scope {
        Scope::Tenant => true,
        Scope::PreservationLock { mailbox_id } => mailbox_id.is_none_or(|id| id > 0),
        Scope::Litigation { mailbox_id } => mailbox_id > 0,
        Scope::InPlaceQuery {
            mailbox_id,
            search_id,
        } => mailbox_id > 0 && search_id > 0,
    };
    if hold.hold_id <= 0 || !valid_scope {
        return Err(Error::InvalidId);
    }
    let start = hold.placed_at_unix_seconds;
    let expiry = hold.expires_at_unix_seconds;
    let lock = matches!(hold.scope, Scope::PreservationLock { .. });
    if !(0..=now).contains(&start)
        || expiry.is_some_and(|end| end <= start || end > MAX_UNIX_SECONDS)
    {
        return Err(Error::InvalidTime);
    }
    if let Some(released) = hold.released_at_unix_seconds {
        if !(start..=now).contains(&released) {
            return Err(Error::InvalidTime);
        }
        if lock && expiry.is_none_or(|end| released < end) {
            return Err(Error::PreservationLocked);
        }
    }
    Ok(Protection {
        expiry,
        released: hold.released_at_unix_seconds.is_some(),
        lock,
        active_case: false,
    })
}

fn bind_cases(protections: &mut HashMap<i64, Protection>, links: &[CaseLink]) -> Result<(), Error> {
    let mut statuses = HashMap::new();
    let mut seen = HashSet::new();
    statuses
        .try_reserve(links.len())
        .map_err(|_| Error::AllocationFailed)?;
    seen.try_reserve(links.len())
        .map_err(|_| Error::AllocationFailed)?;
    for link in links {
        if link.hold_id <= 0 || link.case_id <= 0 {
            return Err(Error::InvalidId);
        }
        let protection = protections
            .get_mut(&link.hold_id)
            .ok_or(Error::UnknownHold)?;
        if statuses
            .insert(link.case_id, link.status)
            .is_some_and(|old| old != link.status)
        {
            return Err(Error::ConflictingCaseStatus);
        }
        if !seen.insert((link.hold_id, link.case_id)) {
            return Err(Error::DuplicateCaseLink);
        }
        protection.active_case |= link.status == CaseStatus::Active;
    }
    Ok(())
}

fn increment(value: &mut usize) -> Result<(), Error> {
    *value = value.checked_add(1).ok_or(Error::CountOverflow)?;
    Ok(())
}

/// Scan through the inclusive end of a positive number of 24-hour UTC days.
/// Expiry itself is exclusive for protection, so equality with now is expired.
/// Pass None for missing, partial or unresolved case evidence and Some(&[])
/// only for a verified absence of links. No partial counts escape on failure.
pub fn scan(
    tenant_id: i64,
    holds: &[Hold],
    case_links: Option<&[CaseLink]>,
    now_unix_seconds: i64,
    warning_days: i64,
) -> Result<Scan, Error> {
    let links = case_links.ok_or(Error::IncompleteCaseEvidence)?;
    if holds.len() > MAX_HOLDS {
        return Err(Error::TooManyHolds);
    }
    if links.len() > MAX_CASE_LINKS {
        return Err(Error::TooManyCaseLinks);
    }
    if tenant_id <= 0
        || holds.iter().any(|h| h.tenant_id != tenant_id)
        || links.iter().any(|link| link.tenant_id != tenant_id)
    {
        return Err(Error::TenantMismatch);
    }
    let end = expiry_after_days(now_unix_seconds, warning_days).map_err(|_| Error::InvalidTime)?;
    let mut protections = HashMap::new();
    protections
        .try_reserve(holds.len())
        .map_err(|_| Error::AllocationFailed)?;
    for hold in holds {
        if protections
            .insert(hold.hold_id, validate(hold, now_unix_seconds)?)
            .is_some()
        {
            return Err(Error::DuplicateHold);
        }
    }
    bind_cases(&mut protections, links)?;

    let mut counts = AlertCounts::default();
    for protection in protections.values() {
        let Some(expiry) = protection.expiry else {
            continue;
        };
        if protection.released || expiry > end {
            continue;
        }
        let bucket = if expiry <= now_unix_seconds {
            &mut counts.expired
        } else {
            &mut counts.upcoming
        };
        if protection.lock {
            increment(&mut bucket.preservation_locks)?;
        } else {
            increment(&mut bucket.holds)?;
        }
        if protection.active_case {
            increment(&mut bucket.blocked_by_active_case)?;
        }
    }
    Ok(Scan {
        tenant_id,
        now: now_unix_seconds,
        protections,
        counts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 100;
    const HOLD: Hold = Hold {
        tenant_id: 1,
        hold_id: 10,
        scope: Scope::Litigation { mailbox_id: 20 },
        placed_at_unix_seconds: 5,
        expires_at_unix_seconds: Some(NOW),
        released_at_unix_seconds: None,
    };
    const LOCK: Hold = Hold {
        hold_id: 11,
        scope: Scope::PreservationLock { mailbox_id: None },
        expires_at_unix_seconds: Some(86_500),
        ..HOLD
    };
    const ACTIVE: CaseLink = CaseLink {
        tenant_id: 1,
        hold_id: HOLD.hold_id,
        case_id: 30,
        status: CaseStatus::Active,
    };

    fn evaluate(holds: &[Hold], links: &[CaseLink]) -> Result<Scan, Error> {
        scan(1, holds, Some(links), NOW, 1)
    }

    #[test]
    fn counts_both_kinds_at_exact_utc_boundaries() -> Result<(), Error> {
        let past = Hold {
            hold_id: 12,
            scope: Scope::PreservationLock {
                mailbox_id: Some(20),
            },
            expires_at_unix_seconds: Some(99),
            ..LOCK
        };
        let next = Hold {
            hold_id: 13,
            scope: Scope::InPlaceQuery {
                mailbox_id: 20,
                search_id: 40,
            },
            expires_at_unix_seconds: Some(101),
            ..HOLD
        };
        let outside = Hold {
            hold_id: 14,
            scope: Scope::Tenant,
            expires_at_unix_seconds: Some(86_501),
            ..HOLD
        };
        let holds = [past, HOLD, next, LOCK, outside];
        let links = [
            ACTIVE,
            CaseLink {
                case_id: 31,
                ..ACTIVE
            },
            CaseLink {
                case_id: 32,
                status: CaseStatus::Closed,
                ..ACTIVE
            },
            CaseLink {
                hold_id: LOCK.hold_id,
                ..ACTIVE
            },
            CaseLink {
                hold_id: outside.hold_id,
                ..ACTIVE
            },
        ];
        let report = evaluate(&holds, &links)?;
        let bucket = Counts {
            holds: 1,
            preservation_locks: 1,
            blocked_by_active_case: 1,
        };
        assert_eq!(
            report.counts(),
            AlertCounts {
                upcoming: bucket,
                expired: bucket
            }
        );
        for hold in [HOLD, LOCK, outside] {
            assert_eq!(report.check_lapse(1, hold.hold_id), Err(Error::ActiveCase));
        }
        assert_eq!(report.check_lapse(1, next.hold_id), Err(Error::NotExpired));
        report.check_lapse(1, past.hold_id)?;
        Ok(())
    }

    #[test]
    fn closure_removes_only_the_case_veto() -> Result<(), Error> {
        let closed = CaseLink {
            status: CaseStatus::Closed,
            ..ACTIVE
        };
        let report = evaluate(&[HOLD, LOCK], &[closed])?;
        report.check_lapse(1, HOLD.hold_id)?;
        assert_eq!(report.check_lapse(1, LOCK.hold_id), Err(Error::NotExpired));
        assert_eq!(
            report.counts().expired,
            Counts {
                holds: 1,
                ..Counts::default()
            }
        );
        assert_eq!(report.counts().upcoming.preservation_locks, 1);
        Ok(())
    }

    #[test]
    fn renewal_cannot_shorten_overwrite_or_backfill() -> Result<(), Error> {
        let link = CaseLink {
            hold_id: LOCK.hold_id,
            ..ACTIVE
        };
        let report = evaluate(&[HOLD, LOCK], &[link])?;
        report.check_renewal(1, LOCK.hold_id, 86_500, MAX_UNIX_SECONDS)?;
        for (expected, proposed, error) in [
            (86_499, 86_501, Error::StaleExpiry),
            (86_500, 86_500, Error::NotAnExtension),
            (86_500, 101, Error::NotAnExtension),
            (86_500, -1, Error::InvalidTime),
            (86_500, MAX_UNIX_SECONDS + 1, Error::InvalidTime),
        ] {
            assert_eq!(
                report.check_renewal(1, LOCK.hold_id, expected, proposed),
                Err(error)
            );
        }
        assert_eq!(
            report.check_renewal(1, HOLD.hold_id, NOW, 200),
            Err(Error::AlreadyExpired)
        );
        assert_eq!(report.counts().upcoming.blocked_by_active_case, 1);
        Ok(())
    }

    #[test]
    fn indefinite_and_committed_releases_are_never_due() -> Result<(), Error> {
        let released = Hold {
            released_at_unix_seconds: Some(99),
            ..HOLD
        };
        let permanent = Hold {
            expires_at_unix_seconds: None,
            ..LOCK
        };
        let report = evaluate(&[released, permanent], &[])?;
        assert_eq!(report.counts(), AlertCounts::default());
        for (hold, error) in [
            (released, Error::AlreadyReleased),
            (permanent, Error::Indefinite),
        ] {
            assert_eq!(report.check_lapse(1, hold.hold_id), Err(error));
            assert_eq!(report.check_renewal(1, hold.hold_id, NOW, 200), Err(error));
        }
        let ended = Hold {
            expires_at_unix_seconds: Some(99),
            released_at_unix_seconds: Some(99),
            ..LOCK
        };
        assert_eq!(evaluate(&[ended], &[])?.counts(), AlertCounts::default());
        for lock in [ended, permanent] {
            let early = Hold {
                released_at_unix_seconds: Some(98),
                ..lock
            };
            assert_eq!(
                evaluate(&[HOLD, early], &[]).err(),
                Some(Error::PreservationLocked)
            );
        }
        Ok(())
    }

    #[test]
    fn tenant_is_checked_before_filtering_and_before_lookup() -> Result<(), Error> {
        let foreign = Hold {
            tenant_id: 2,
            released_at_unix_seconds: Some(NOW),
            ..HOLD
        };
        let link = CaseLink {
            tenant_id: 2,
            hold_id: 999,
            ..ACTIVE
        };
        assert_eq!(
            scan(0, &[], Some(&[]), NOW, 1).err(),
            Some(Error::TenantMismatch)
        );
        assert_eq!(
            evaluate(&[HOLD, foreign], &[]).err(),
            Some(Error::TenantMismatch)
        );
        assert_eq!(
            evaluate(&[HOLD], &[link]).err(),
            Some(Error::TenantMismatch)
        );
        let report = evaluate(&[HOLD], &[])?;
        for id in [HOLD.hold_id, 999] {
            assert_eq!(report.check_lapse(2, id), Err(Error::TenantMismatch));
            assert_eq!(
                report.check_renewal(2, id, NOW, 200),
                Err(Error::TenantMismatch)
            );
        }
        assert_eq!(report.check_lapse(1, 999), Err(Error::UnknownHold));
        Ok(())
    }

    #[test]
    fn incomplete_or_ambiguous_evidence_fails_the_whole_scan() {
        assert_eq!(
            scan(1, &[HOLD], None, NOW, 1).err(),
            Some(Error::IncompleteCaseEvidence)
        );
        assert_eq!(
            evaluate(&[HOLD, HOLD], &[]).err(),
            Some(Error::DuplicateHold)
        );
        let conflict = CaseLink {
            hold_id: LOCK.hold_id,
            status: CaseStatus::Closed,
            ..ACTIVE
        };
        for (link, error) in [
            (ACTIVE, Error::DuplicateCaseLink),
            (conflict, Error::ConflictingCaseStatus),
            (
                CaseLink {
                    hold_id: 99,
                    ..ACTIVE
                },
                Error::UnknownHold,
            ),
            (
                CaseLink {
                    case_id: 0,
                    ..ACTIVE
                },
                Error::InvalidId,
            ),
        ] {
            assert_eq!(evaluate(&[HOLD, LOCK], &[ACTIVE, link]).err(), Some(error));
        }
        assert_eq!(
            evaluate(&vec![HOLD; MAX_HOLDS + 1], &[]).err(),
            Some(Error::TooManyHolds)
        );
        assert_eq!(
            evaluate(&[HOLD], &vec![ACTIVE; MAX_CASE_LINKS + 1]).err(),
            Some(Error::TooManyCaseLinks)
        );
    }

    #[test]
    fn malformed_scopes_and_chronology_never_yield_partial_alerts() {
        for scope in [
            Scope::Litigation { mailbox_id: 0 },
            Scope::PreservationLock {
                mailbox_id: Some(-1),
            },
            Scope::InPlaceQuery {
                mailbox_id: 20,
                search_id: 0,
            },
        ] {
            let bad = Hold {
                scope,
                expires_at_unix_seconds: None,
                ..LOCK
            };
            assert_eq!(evaluate(&[HOLD, bad], &[]).err(), Some(Error::InvalidId));
        }
        for bad in [
            Hold {
                placed_at_unix_seconds: -1,
                ..LOCK
            },
            Hold {
                placed_at_unix_seconds: 101,
                ..LOCK
            },
            Hold {
                expires_at_unix_seconds: Some(5),
                ..LOCK
            },
            Hold {
                expires_at_unix_seconds: Some(i64::MAX),
                ..LOCK
            },
            Hold {
                released_at_unix_seconds: Some(4),
                ..LOCK
            },
            Hold {
                released_at_unix_seconds: Some(101),
                ..LOCK
            },
        ] {
            assert_eq!(evaluate(&[HOLD, bad], &[]).err(), Some(Error::InvalidTime));
        }
    }

    #[test]
    fn utc_window_must_fit_even_for_an_empty_snapshot() -> Result<(), Error> {
        for (now, days) in [
            (-1, 1),
            (0, 0),
            (0, -1),
            (0, i64::MAX),
            (i64::MAX, 1),
            (MAX_UNIX_SECONDS - 86_399, 1),
        ] {
            assert_eq!(
                scan(1, &[], Some(&[]), now, days).err(),
                Some(Error::InvalidTime)
            );
        }
        let last = Hold {
            expires_at_unix_seconds: Some(MAX_UNIX_SECONDS),
            ..HOLD
        };
        let report = scan(1, &[last], Some(&[]), MAX_UNIX_SECONDS - 86_400, 1)?;
        assert_eq!(report.counts().upcoming.holds, 1);
        Ok(())
    }
}
