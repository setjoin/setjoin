//! Item protection and single-hold release previews for one verified tenant snapshot.
//!
//! Supply the complete hold inventory, trusted UTC clock and any committed releases
//! from the same snapshot. On error retain the item and refuse release. The caller
//! owns authorization, eDiscovery approvals, audit and rechecking at write time.
//! Even a clear result conveys no permission to delete.
#![forbid(unsafe_code)]

use crate::retention_label_cascade::Holds;
use std::collections::HashSet;

pub const MAX_HOLDS: usize = 4096;
pub const MAX_SEARCH_IDS: usize = 4096;
// Same nonnegative epoch as eDiscovery, through 9999-12-31T23:59:59Z.
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Item {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub item_id: i64,
}

/// Complete search membership bound to the item that was actually checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SearchMatches<'a> {
    pub item: Item,
    pub search_ids: &'a [i64],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    /// A missing mailbox means the lock covers the whole tenant.
    PreservationLock {
        mailbox_id: Option<i64>,
    },
    Tenant,
    Litigation {
        mailbox_id: i64,
    },
    InPlaceQuery {
        mailbox_id: i64,
        search_id: i64,
    },
}

impl Scope {
    fn priority(self) -> u8 {
        match self {
            Self::PreservationLock { .. } => 0,
            Self::Tenant => 1,
            Self::Litigation { .. } => 2,
            Self::InPlaceQuery { .. } => 3,
        }
    }

    fn covers(self, mailbox: i64, matches: Option<&[i64]>) -> Result<bool, Error> {
        let target = match self {
            Self::Tenant | Self::PreservationLock { mailbox_id: None } => return Ok(true),
            Self::PreservationLock {
                mailbox_id: Some(id),
            }
            | Self::Litigation { mailbox_id: id } => id,
            Self::InPlaceQuery {
                mailbox_id,
                search_id,
            } => {
                if search_id <= 0 || mailbox_id <= 0 {
                    return Err(Error::InvalidId);
                }
                return Ok(mailbox_id == mailbox
                    && matches.is_none_or(|ids| ids.binary_search(&search_id).is_ok()));
            }
        };
        if target <= 0 {
            return Err(Error::InvalidId);
        }
        Ok(target == mailbox)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hold {
    pub tenant_id: i64,
    /// Unique within the tenant, including expired and released records.
    pub hold_id: i64,
    pub scope: Scope,
    pub placed_at_unix_seconds: i64,
    /// Exclusive. None means indefinite, including for preservation locks.
    pub expires_at_unix_seconds: Option<i64>,
    /// Verified historical evidence only. Use preview_release for proposals.
    pub released_at_unix_seconds: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TenantMismatch,
    ItemMismatch,
    InvalidId,
    DuplicateHold,
    InvalidTime,
    TooManyHolds,
    TooManySearches,
    AllocationFailed,
    NoActiveHold,
    IncompleteSearch,
    PreservationLocked,
}

/// Convert positive, complete 24-hour days to an exclusive UTC deadline.
pub fn expiry_after_days(start_unix_seconds: i64, days: i64) -> Result<i64, Error> {
    if start_unix_seconds < 0 || days <= 0 {
        return Err(Error::InvalidTime);
    }
    days.checked_mul(86_400)
        .and_then(|seconds| start_unix_seconds.checked_add(seconds))
        .filter(|end| *end <= MAX_UNIX_SECONDS)
        .ok_or(Error::InvalidTime)
}

impl Hold {
    fn active_at(self, now: i64) -> Result<bool, Error> {
        let start = self.placed_at_unix_seconds;
        let expiry = self.expires_at_unix_seconds;
        if !(0..=now).contains(&start)
            || expiry.is_some_and(|end| end <= start || end > MAX_UNIX_SECONDS)
        {
            return Err(Error::InvalidTime);
        }
        if let Some(released) = self.released_at_unix_seconds {
            if !(start..=now).contains(&released) {
                return Err(Error::InvalidTime);
            }
            // Reject an early release even if the lock has since expired.
            if matches!(self.scope, Scope::PreservationLock { .. })
                && expiry.is_none_or(|end| released < end)
            {
                return Err(Error::PreservationLocked);
            }
            return Ok(false);
        }
        Ok(expiry.is_none_or(|end| now < end))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Coverage {
    Clear,
    UntilUnixSeconds(i64),
    Indefinite,
}

#[derive(Debug, Eq, PartialEq)]
#[must_use = "check all remaining protection before acting"]
pub struct Resolution {
    item: Item,
    search_complete: bool,
    active: Vec<Hold>,
}

impl Resolution {
    /// Highest precedence first, then ascending hold ID within each kind.
    /// Precedence explains protection. Every entry independently vetoes removal.
    pub fn active(&self) -> &[Hold] {
        &self.active
    }

    /// Latest exclusive expiry assuming no further placements or releases.
    pub fn coverage(&self) -> Coverage {
        let mut latest = None;
        for hold in &self.active {
            let Some(end) = hold.expires_at_unix_seconds else {
                return Coverage::Indefinite;
            };
            latest = latest.max(Some(end));
        }
        latest.map_or(Coverage::Clear, Coverage::UntilUnixSeconds)
    }

    /// The label cascade has three flags. Tenant holds use the unconditional
    /// litigation veto while retaining their distinct scope in active().
    pub fn retention_holds(&self) -> Holds {
        let mut flags = Holds {
            litigation: false,
            in_place: false,
            retention_lock: false,
        };
        for hold in &self.active {
            match hold.scope {
                Scope::PreservationLock { .. } => flags.retention_lock = true,
                Scope::Tenant | Scope::Litigation { .. } => flags.litigation = true,
                Scope::InPlaceQuery { .. } => flags.in_place = true,
            }
        }
        flags
    }

    /// Evaluate eligibility for this item only. Success returns the hypothetical
    /// remaining holds and leaves the verified snapshot intact. Locks end by expiry.
    pub fn preview_release(&self, tenant_id: i64, hold_id: i64) -> Result<Self, Error> {
        if tenant_id != self.item.tenant_id {
            return Err(Error::TenantMismatch);
        }
        let target = self
            .active
            .iter()
            .find(|h| h.hold_id == hold_id)
            .ok_or(Error::NoActiveHold)?;
        match target.scope {
            Scope::PreservationLock { .. } => return Err(Error::PreservationLocked),
            Scope::InPlaceQuery { .. } if !self.search_complete => {
                return Err(Error::IncompleteSearch)
            }
            _ => {}
        }
        let mut active = reserved_vec(self.active.len())?;
        active.extend(self.active.iter().copied().filter(|h| h.hold_id != hold_id));
        Ok(Self {
            item: self.item,
            search_complete: self.search_complete,
            active,
        })
    }
}

fn reserved_vec<T>(len: usize) -> Result<Vec<T>, Error> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(len)
        .map_err(|_| Error::AllocationFailed)?;
    Ok(values)
}

/// Bind the item and all evidence to the authenticated tenant before filtering.
/// Pass None for missing or partial searches. Only complete membership can rule
/// out a query hold. A future placement is invalid in a current snapshot.
pub fn resolve(
    tenant_id: i64,
    item: Item,
    holds: &[Hold],
    matches: Option<SearchMatches<'_>>,
    now_unix_seconds: i64,
) -> Result<Resolution, Error> {
    if holds.len() > MAX_HOLDS {
        return Err(Error::TooManyHolds);
    }
    if tenant_id <= 0
        || item.tenant_id != tenant_id
        || holds.iter().any(|h| h.tenant_id != tenant_id)
        || matches.is_some_and(|m| m.item.tenant_id != tenant_id)
    {
        return Err(Error::TenantMismatch);
    }
    if item.mailbox_id <= 0 || item.item_id <= 0 {
        return Err(Error::InvalidId);
    }
    if !(0..=MAX_UNIX_SECONDS).contains(&now_unix_seconds) {
        return Err(Error::InvalidTime);
    }
    let searches = if let Some(membership) = matches {
        if membership.item != item {
            return Err(Error::ItemMismatch);
        }
        if membership.search_ids.len() > MAX_SEARCH_IDS {
            return Err(Error::TooManySearches);
        }
        if membership.search_ids.iter().any(|id| *id <= 0) {
            return Err(Error::InvalidId);
        }
        let mut ids = reserved_vec(membership.search_ids.len())?;
        ids.extend_from_slice(membership.search_ids);
        ids.sort_unstable();
        Some(ids)
    } else {
        None
    };

    let mut seen = HashSet::new();
    seen.try_reserve(holds.len())
        .map_err(|_| Error::AllocationFailed)?;
    let mut active = reserved_vec(holds.len())?;
    for &hold in holds {
        if hold.hold_id <= 0 {
            return Err(Error::InvalidId);
        }
        if !seen.insert(hold.hold_id) {
            return Err(Error::DuplicateHold);
        }
        let covers = hold.scope.covers(item.mailbox_id, searches.as_deref())?;
        if hold.active_at(now_unix_seconds)? && covers {
            active.push(hold);
        }
    }
    active.sort_unstable_by_key(|h| (h.scope.priority(), h.hold_id));
    Ok(Resolution {
        item,
        search_complete: searches.is_some(),
        active,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention_label_cascade as cascade;

    const ITEM: Item = Item {
        tenant_id: 1,
        mailbox_id: 10,
        item_id: 100,
    };
    const MATCHES: SearchMatches<'static> = SearchMatches {
        item: ITEM,
        search_ids: &[25, 20, 18],
    };
    const QUERY: Hold = Hold {
        tenant_id: 1,
        hold_id: 1,
        scope: Scope::InPlaceQuery {
            mailbox_id: 10,
            search_id: 20,
        },
        placed_at_unix_seconds: 100,
        expires_at_unix_seconds: None,
        released_at_unix_seconds: None,
    };
    const LITIGATION: Hold = Hold {
        hold_id: 2,
        scope: Scope::Litigation { mailbox_id: 10 },
        expires_at_unix_seconds: Some(500),
        ..QUERY
    };
    const TENANT: Hold = Hold {
        hold_id: 3,
        scope: Scope::Tenant,
        expires_at_unix_seconds: Some(400),
        ..QUERY
    };
    const LOCK: Hold = Hold {
        hold_id: 4,
        scope: Scope::PreservationLock {
            mailbox_id: Some(10),
        },
        expires_at_unix_seconds: Some(300),
        ..QUERY
    };

    fn evaluate(holds: &[Hold], now: i64) -> Result<Resolution, Error> {
        resolve(1, ITEM, holds, Some(MATCHES), now)
    }

    #[test]
    fn precedence_is_stable_and_never_shortens_coverage() -> Result<(), Error> {
        let holds = [QUERY, TENANT, LOCK, LITIGATION];
        let report = evaluate(&holds, 100)?;
        assert_eq!(report.active(), &[LOCK, TENANT, LITIGATION, QUERY]);
        assert_eq!(evaluate(&[LOCK, LITIGATION, TENANT, QUERY], 100)?, report);
        assert_eq!(report.coverage(), Coverage::Indefinite);
        assert_eq!(
            report.retention_holds(),
            Holds {
                litigation: true,
                in_place: true,
                retention_lock: true,
            }
        );
        let remaining = report.preview_release(1, QUERY.hold_id)?;
        assert_eq!(remaining.active(), &[LOCK, TENANT, LITIGATION]);
        assert_eq!(remaining.coverage(), Coverage::UntilUnixSeconds(500));
        assert_eq!(report.active().len(), 4);
        assert_eq!(evaluate(&holds, 500)?.active(), &[QUERY]);
        Ok(())
    }

    #[test]
    fn every_release_removes_only_its_own_id_even_within_one_kind() -> Result<(), Error> {
        let second = Hold {
            hold_id: 5,
            ..LITIGATION
        };
        let all = [LOCK, TENANT, LITIGATION, second, QUERY];
        let report = evaluate(&[second, QUERY, TENANT, LITIGATION, LOCK], 200)?;
        assert_eq!(report.active(), &all);
        for target in [TENANT, LITIGATION, second, QUERY] {
            let preview = report.preview_release(1, target.hold_id)?;
            let mut committed = all;
            for hold in &mut committed {
                if hold.hold_id == target.hold_id {
                    hold.released_at_unix_seconds = Some(200);
                }
            }
            assert_eq!(preview, evaluate(&committed, 200)?);
            assert_eq!(preview.active().len(), 4);
            assert_eq!(
                preview.preview_release(1, target.hold_id),
                Err(Error::NoActiveHold)
            );
            assert!(preview.retention_holds().litigation);
        }
        assert_eq!(report.preview_release(1, 99), Err(Error::NoActiveHold));
        Ok(())
    }

    #[test]
    fn each_scope_alone_vetoes_retention_and_only_last_release_clears() -> Result<(), Error> {
        for hold in [LOCK, TENANT, LITIGATION, QUERY] {
            let report = evaluate(&[hold], 101)?;
            let decision = cascade::resolve(
                cascade::PolicyTags::default(),
                None,
                report.retention_holds(),
                0,
                101,
            )
            .map(|report| report.decision);
            assert_eq!(decision, Ok(cascade::Decision::RetainUnderHold));
            if hold != LOCK {
                assert_eq!(
                    report.preview_release(1, hold.hold_id)?.coverage(),
                    Coverage::Clear
                );
            }
        }
        Ok(())
    }

    #[test]
    fn lock_expires_at_exact_second_and_cannot_be_released_early() -> Result<(), Error> {
        let before = evaluate(&[LOCK, LITIGATION], 299)?;
        assert_eq!(
            before.preview_release(1, LOCK.hold_id),
            Err(Error::PreservationLocked)
        );
        let expired = evaluate(&[LOCK, LITIGATION], 300)?;
        assert_eq!(expired.active(), &[LITIGATION]);
        assert_eq!(
            expired.preview_release(1, LOCK.hold_id),
            Err(Error::NoActiveHold)
        );
        assert_eq!(evaluate(&[LOCK], 300)?.coverage(), Coverage::Clear);
        let early = Hold {
            released_at_unix_seconds: Some(299),
            ..LOCK
        };
        assert_eq!(evaluate(&[early], 301), Err(Error::PreservationLocked));
        let permanent = Hold {
            expires_at_unix_seconds: None,
            ..LOCK
        };
        let report = evaluate(&[permanent], MAX_UNIX_SECONDS)?;
        assert_eq!(report.coverage(), Coverage::Indefinite);
        assert_eq!(
            report.preview_release(1, LOCK.hold_id),
            Err(Error::PreservationLocked)
        );
        Ok(())
    }

    #[test]
    fn only_verified_search_absence_can_exclude_a_query() -> Result<(), Error> {
        let unknown = resolve(1, ITEM, &[QUERY, TENANT], None, 200)?;
        assert_eq!(
            unknown.preview_release(1, QUERY.hold_id),
            Err(Error::IncompleteSearch)
        );
        assert_eq!(
            unknown.preview_release(1, TENANT.hold_id)?.active(),
            &[QUERY]
        );
        let miss = SearchMatches {
            search_ids: &[21],
            ..MATCHES
        };
        let clear = resolve(1, ITEM, &[QUERY], Some(miss), 200)?;
        assert_eq!(clear.coverage(), Coverage::Clear);
        assert_eq!(
            clear.preview_release(1, QUERY.hold_id),
            Err(Error::NoActiveHold)
        );
        let other = Item {
            mailbox_id: 11,
            ..ITEM
        };
        let global = Hold {
            scope: Scope::PreservationLock { mailbox_id: None },
            ..LOCK
        };
        let holds = [TENANT, global, LITIGATION, QUERY];
        assert_eq!(
            resolve(1, other, &holds, None, 200)?.active(),
            &[global, TENANT]
        );
        assert_eq!(
            resolve(1, other, &[LOCK], None, 200)?.coverage(),
            Coverage::Clear
        );
        Ok(())
    }

    #[test]
    fn foreign_evidence_fails_before_filtering_or_lookup() -> Result<(), Error> {
        let foreign = Item {
            tenant_id: 2,
            ..ITEM
        };
        let mixed = [
            TENANT,
            Hold {
                tenant_id: 2,
                ..TENANT
            },
        ];
        assert_eq!(evaluate(&mixed, 500), Err(Error::TenantMismatch));
        assert_eq!(
            resolve(1, foreign, &[], None, 200),
            Err(Error::TenantMismatch)
        );
        let foreign_matches = SearchMatches {
            item: foreign,
            search_ids: &[],
        };
        assert_eq!(
            resolve(1, ITEM, &[QUERY], Some(foreign_matches), 200),
            Err(Error::TenantMismatch)
        );
        for item in [
            Item {
                mailbox_id: 11,
                ..ITEM
            },
            Item {
                item_id: 101,
                ..ITEM
            },
        ] {
            assert_eq!(
                resolve(1, item, &[QUERY], Some(MATCHES), 200),
                Err(Error::ItemMismatch)
            );
        }
        let report = evaluate(&[LOCK], 200)?;
        for id in [LOCK.hold_id, 99] {
            assert_eq!(report.preview_release(2, id), Err(Error::TenantMismatch));
        }
        Ok(())
    }

    #[test]
    fn utc_bounds_reject_overflow_and_invalid_chronology() {
        assert_eq!(expiry_after_days(1, 2), Ok(172_801));
        assert_eq!(
            expiry_after_days(MAX_UNIX_SECONDS - 86_400, 1),
            Ok(MAX_UNIX_SECONDS)
        );
        for (start, days) in [
            (-1, 1),
            (0, 0),
            (0, -1),
            (0, i64::MAX),
            (i64::MAX, 1),
            (MAX_UNIX_SECONDS, 1),
        ] {
            assert_eq!(expiry_after_days(start, days), Err(Error::InvalidTime));
        }
        for now in [-1, 99, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(evaluate(&[QUERY], now), Err(Error::InvalidTime));
        }
        for bad in [
            Hold {
                placed_at_unix_seconds: -1,
                ..QUERY
            },
            Hold {
                expires_at_unix_seconds: Some(100),
                ..QUERY
            },
            Hold {
                expires_at_unix_seconds: Some(i64::MAX),
                ..QUERY
            },
            Hold {
                released_at_unix_seconds: Some(99),
                ..QUERY
            },
            Hold {
                released_at_unix_seconds: Some(201),
                ..QUERY
            },
        ] {
            assert_eq!(evaluate(&[LOCK, bad], 200), Err(Error::InvalidTime));
        }
    }

    #[test]
    fn malformed_or_ambiguous_snapshot_never_returns_partial_coverage() {
        let reused = Hold {
            hold_id: LOCK.hold_id,
            ..QUERY
        };
        assert_eq!(evaluate(&[reused, LOCK], 300), Err(Error::DuplicateHold));
        for bad in [
            Hold {
                hold_id: 0,
                ..QUERY
            },
            Hold {
                scope: Scope::Litigation { mailbox_id: 0 },
                ..QUERY
            },
            Hold {
                scope: Scope::InPlaceQuery {
                    mailbox_id: 11,
                    search_id: -1,
                },
                ..QUERY
            },
        ] {
            assert_eq!(evaluate(&[LOCK, bad], 200), Err(Error::InvalidId));
        }
        let bad = SearchMatches {
            search_ids: &[0],
            ..MATCHES
        };
        assert_eq!(
            resolve(1, ITEM, &[QUERY], Some(bad), 200),
            Err(Error::InvalidId)
        );
        assert_eq!(
            evaluate(&vec![QUERY; MAX_HOLDS + 1], 200),
            Err(Error::TooManyHolds)
        );
        let ids = vec![1; MAX_SEARCH_IDS + 1];
        let huge = SearchMatches {
            search_ids: &ids,
            ..MATCHES
        };
        assert_eq!(
            resolve(1, ITEM, &[QUERY], Some(huge), 200),
            Err(Error::TooManySearches)
        );
    }
}
