//! Process-local cache for one calendar. Rebuild the key and policy from the
//! authenticated principal and live grants on every access. Never accept a
//! client-supplied epoch, tier or private-read flag. A miss requires a fresh
//! authorized read and says nothing about availability.
//!
//! Advance the calendar-wide epoch on ACL changes, including revocations.
//! In-flight fills must keep the epoch of their original snapshot. Entries
//! borrow visible details and external rules for the lifetime of the cache.
#![forbid(unsafe_code)]

use crate::freebusy_sharing_policy::{Event, Publication, SharingError, SharingPolicy, Viewer};
use crate::org_freebusy::DomainRule;
use jiff::Timestamp;
use std::collections::VecDeque;
use std::ops::Range;
use std::time::{Duration, Instant};

pub const MAX_TTL: Duration = Duration::from_secs(60);
/// Each publication is also bounded by the sharing policy's occurrence,
/// attendee and visible detail limits.
pub const MAX_ENTRIES: usize = 32;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CalendarScope {
    pub tenant_id: i64,
    pub owner_mailbox_id: i64,
    pub calendar_id: i64,
}

#[derive(Clone)]
pub struct CacheKey<'a> {
    pub calendar: CalendarScope,
    /// Stable principal ID, unique within the tenant even for external users.
    pub viewer_id: i64,
    pub viewer: Viewer<'a>,
    pub acl_epoch: u64,
    /// Exact half-open query in absolute instants.
    pub window: Range<Timestamp>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheError {
    InvalidScope,
    InvalidEpoch,
    ZeroTtl,
    Publication(SharingError),
    Capacity,
}

struct CacheEntry<'a> {
    key: CacheKey<'a>,
    external_rules: &'a [DomainRule<'a>],
    inserted_at: Instant,
    ttl: Duration,
    publication: Publication<'a>,
}

impl CacheEntry<'_> {
    fn same_query(&self, key: &CacheKey<'_>) -> bool {
        self.key.calendar == key.calendar
            && self.key.acl_epoch == key.acl_epoch
            && self.key.viewer_id == key.viewer_id
            && self.key.window == key.window
    }

    // An external grant may be capped below the viewer's nominal level.
    // Bind the exact validated rules so a narrower ceiling forces a miss
    // even before an epoch notification arrives.
    fn same_grant(&self, viewer: Viewer<'_>, policy: &SharingPolicy<'_>) -> bool {
        match (self.key.viewer, viewer) {
            (
                Viewer::Delegate {
                    level,
                    private_read,
                },
                Viewer::Delegate {
                    level: current,
                    private_read: can_read,
                },
            ) => level == current && private_read == can_read,
            (
                Viewer::External {
                    verified_domain,
                    level,
                },
                Viewer::External {
                    verified_domain: domain,
                    level: current,
                },
            ) => {
                level == current
                    && verified_domain == domain
                    && self.external_rules.len() == policy.external_allowlist.len()
                    && self
                        .external_rules
                        .iter()
                        .zip(policy.external_allowlist)
                        .all(|(old, new)| old.domain == new.domain && old.level == new.level)
            }
            _ => false,
        }
    }
}

/// FIFO eviction bounds both storage and the work of invalidating a viewer.
/// The epoch survives eviction of the last entry.
pub struct FreeBusyCache<'a> {
    calendar: CalendarScope,
    acl_epoch: u64,
    entries: VecDeque<CacheEntry<'a>>,
}

impl<'a> FreeBusyCache<'a> {
    pub fn new(calendar: CalendarScope, acl_epoch: u64) -> Result<Self, CacheError> {
        if calendar.tenant_id <= 0 || calendar.owner_mailbox_id <= 0 || calendar.calendar_id <= 0 {
            return Err(CacheError::InvalidScope);
        }
        if acl_epoch == 0 {
            return Err(CacheError::InvalidEpoch);
        }
        Ok(Self {
            calendar,
            acl_epoch,
            entries: VecDeque::new(),
        })
    }

    /// Accept a trusted notification or live snapshot. Never roll back to a
    /// previous generation, even after a failed refresh.
    pub fn advance_epoch(&mut self, calendar: CalendarScope, epoch: u64) -> Result<(), CacheError> {
        if calendar != self.calendar {
            return Err(CacheError::InvalidScope);
        }
        if epoch < self.acl_epoch {
            return Err(CacheError::InvalidEpoch);
        }
        if epoch > self.acl_epoch {
            self.entries.clear();
            self.acl_epoch = epoch;
        }
        Ok(())
    }

    fn validate_and_prune(
        &mut self,
        key: &CacheKey<'_>,
        policy: &SharingPolicy<'_>,
        now: Instant,
    ) -> Result<(), CacheError> {
        if key.viewer_id <= 0 {
            return Err(CacheError::InvalidScope);
        }
        self.advance_epoch(key.calendar, key.acl_epoch)?;
        // Drop all incompatible windows for this principal, including on
        // revocation. Never attempt to down-project an existing publication.
        self.entries.retain(|entry| {
            now.checked_duration_since(entry.inserted_at)
                .is_some_and(|age| age < entry.ttl)
                && (entry.key.viewer_id != key.viewer_id
                    || (entry.same_grant(key.viewer, policy)
                        && entry.key.window.start >= policy.window.start
                        && entry.key.window.end <= policy.window.end))
        });
        Ok(())
    }

    /// Only a complete publication for the exact live grant can hit.
    /// Neither a hit nor a miss extends the original TTL.
    pub fn get(
        &mut self,
        key: &CacheKey<'_>,
        policy: &SharingPolicy<'_>,
        now: Instant,
    ) -> Option<&Publication<'a>> {
        self.validate_and_prune(key, policy, now).ok()?;
        self.entries
            .iter()
            .find(|entry| entry.same_query(key))
            .map(|entry| &entry.publication)
    }

    /// Project under the key's own grant so callers cannot relabel a more
    /// privileged publication. Unknown coverage or a failed refresh removes
    /// the previous answer. Use an empty slice only for known free time.
    pub fn insert(
        &mut self,
        key: CacheKey<'a>,
        policy: &SharingPolicy<'a>,
        occurrences: Option<&[Event<'a>]>,
        now: Instant,
        ttl: Duration,
    ) -> Result<(), CacheError> {
        self.validate_and_prune(&key, policy, now)?;
        self.entries.retain(|entry| !entry.same_query(&key));
        if ttl.is_zero() {
            return Err(CacheError::ZeroTtl);
        }
        let publication = policy
            .publish(key.viewer, key.window.clone(), occurrences)
            .map_err(CacheError::Publication)?;
        let external_rules: &[DomainRule<'_>] = match key.viewer {
            Viewer::Delegate { .. } => &[],
            Viewer::External { .. } => policy.external_allowlist,
        };
        if self.entries.len() == MAX_ENTRIES {
            self.entries.pop_front();
        }
        self.entries
            .try_reserve(1)
            .map_err(|_| CacheError::Capacity)?;
        self.entries.push_back(CacheEntry {
            key,
            external_rules,
            inserted_at: now,
            ttl: ttl.min(MAX_TTL),
            publication,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freebusy_sharing_policy::{SharingLevel, MAX_EVENTS};
    use crate::org_freebusy::{BusyStatus, Sensitivity, SharingLevel as ExternalLevel};
    use SharingLevel::{BusyOnly, Full, Limited};

    const CALENDAR: CalendarScope = CalendarScope {
        tenant_id: 1,
        owner_mailbox_id: 2,
        calendar_id: 3,
    };

    fn span(start: i64, end: i64) -> Range<Timestamp> {
        Timestamp::from_second(start).unwrap()..Timestamp::from_second(end).unwrap()
    }

    fn policy() -> SharingPolicy<'static> {
        SharingPolicy {
            window: span(0, 100),
            external_allowlist: &[],
        }
    }

    fn key(level: SharingLevel) -> CacheKey<'static> {
        CacheKey {
            calendar: CALENDAR,
            viewer_id: 4,
            viewer: Viewer::Delegate {
                level,
                // Keep this bit constant to test tier changes in isolation.
                private_read: true,
            },
            acl_epoch: 1,
            window: span(0, 50),
        }
    }

    fn event() -> Event<'static> {
        Event {
            window: span(10, 20),
            status: BusyStatus::Busy,
            sensitivity: Sensitivity::Normal,
            title: "Planning",
            location: "Room 1",
            attendees: &["guest@example.org"],
            notes: "Agenda",
        }
    }

    fn populated(now: Instant) -> FreeBusyCache<'static> {
        let mut cache = FreeBusyCache::new(CALENDAR, 1).unwrap();
        cache
            .insert(key(Full), &policy(), Some(&[event()]), now, MAX_TTL)
            .unwrap();
        cache
    }

    #[test]
    fn isolates_calendar_viewer_and_exact_window() {
        let now = Instant::now();
        let mut cache = populated(now);
        for calendar in [
            CalendarScope {
                tenant_id: 9,
                ..CALENDAR
            },
            CalendarScope {
                owner_mailbox_id: 9,
                ..CALENDAR
            },
            CalendarScope {
                calendar_id: 9,
                ..CALENDAR
            },
        ] {
            let foreign = CacheKey {
                calendar,
                ..key(Full)
            };
            assert!(cache.get(&foreign, &policy(), now).is_none());
            assert_eq!(
                cache.advance_epoch(calendar, 2),
                Err(CacheError::InvalidScope)
            );
        }
        for other in [
            CacheKey {
                viewer_id: 5,
                ..key(Full)
            },
            CacheKey {
                viewer_id: 5,
                ..key(BusyOnly)
            },
            CacheKey {
                window: span(1, 50),
                ..key(Full)
            },
            CacheKey {
                window: span(0, 49),
                ..key(Full)
            },
        ] {
            assert!(cache.get(&other, &policy(), now).is_none());
        }
        let hit = cache.get(&key(Full), &policy(), now).unwrap();
        assert_eq!(
            hit.events.first().unwrap().full.as_ref().unwrap().notes,
            "Agenda"
        );
    }

    #[test]
    fn full_and_busy_only_viewers_can_share_a_cache_without_sharing_details() {
        let now = Instant::now();
        let mut cache = populated(now);
        let busy = CacheKey {
            viewer_id: 5,
            ..key(BusyOnly)
        };
        cache
            .insert(busy.clone(), &policy(), Some(&[event()]), now, MAX_TTL)
            .unwrap();
        let hit = cache.get(&busy, &policy(), now).unwrap();
        assert_eq!(hit.busy, [span(10, 20)]);
        assert!(hit.events.is_empty());
        assert_eq!(
            cache.get(&key(Full), &policy(), now).unwrap().events.len(),
            1
        );
        assert!(cache
            .get(&key(SharingLevel::None), &policy(), now)
            .is_none());
        assert!(cache.get(&busy, &policy(), now).unwrap().events.is_empty());
    }

    #[test]
    fn tier_change_evicts_all_windows_even_without_an_epoch_bump() {
        let now = Instant::now();
        for level in [BusyOnly, Limited, SharingLevel::None] {
            let mut cache = populated(now);
            let other = CacheKey {
                window: span(50, 100),
                ..key(Full)
            };
            cache
                .insert(other.clone(), &policy(), Some(&[]), now, MAX_TTL)
                .unwrap();
            assert!(cache.get(&key(level), &policy(), now).is_none());
            assert!(cache.get(&key(Full), &policy(), now).is_none());
            assert!(cache.get(&other, &policy(), now).is_none());
            let fill = cache.insert(key(level), &policy(), Some(&[event()]), now, MAX_TTL);
            if level == SharingLevel::None {
                assert_eq!(fill, Err(CacheError::Publication(SharingError::Denied)));
                continue;
            }
            fill.unwrap();
            let hit = cache.get(&key(level), &policy(), now).unwrap();
            assert_eq!(hit.busy, [span(10, 20)]);
            assert_eq!(hit.events.len(), usize::from(level == Limited));
            assert!(hit.events.iter().all(|detail| detail.full.is_none()));
            assert!(cache.get(&key(Full), &policy(), now).is_none());
        }
    }

    #[test]
    fn private_read_and_publication_bounds_are_rechecked() {
        let now = Instant::now();
        let mut cache = FreeBusyCache::new(CALENDAR, 1).unwrap();
        let events = [Event {
            sensitivity: Sensitivity::Private,
            ..event()
        }];
        cache
            .insert(key(Full), &policy(), Some(&events), now, MAX_TTL)
            .unwrap();
        assert_eq!(
            cache.get(&key(Full), &policy(), now).unwrap().events.len(),
            1
        );
        let restricted = CacheKey {
            viewer: Viewer::Delegate {
                level: Full,
                private_read: false,
            },
            ..key(Full)
        };
        assert!(cache.get(&restricted, &policy(), now).is_none());
        cache
            .insert(restricted.clone(), &policy(), Some(&events), now, MAX_TTL)
            .unwrap();
        let hit = cache.get(&restricted, &policy(), now).unwrap();
        assert_eq!(hit.busy, [span(10, 20)]);
        assert!(hit.events.is_empty());
        let narrow = SharingPolicy {
            window: span(0, 49),
            ..policy()
        };
        assert!(cache.get(&restricted, &narrow, now).is_none());
    }

    #[test]
    fn external_ceiling_can_drop_while_the_nominal_grant_stays_full() {
        let now = Instant::now();
        let mut cache = populated(now);
        let peer = CacheKey {
            viewer: Viewer::External {
                verified_domain: "partner.example",
                level: Full,
            },
            ..key(Full)
        };
        let mut rules = SharingPolicy {
            external_allowlist: &[DomainRule {
                domain: "partner.example",
                level: ExternalLevel::FreeBusyTimeAndSubjectAndLocation,
            }],
            ..policy()
        };
        assert!(cache.get(&peer, &rules, now).is_none());
        cache
            .insert(peer.clone(), &rules, Some(&[event()]), now, MAX_TTL)
            .unwrap();
        let hit = cache.get(&peer, &rules, now).unwrap();
        assert_eq!(hit.events.first().unwrap().title, "Planning");
        rules.external_allowlist = &[DomainRule {
            domain: "partner.example",
            level: ExternalLevel::FreeBusyTimeOnly,
        }];
        assert!(cache.get(&peer, &rules, now).is_none());
        cache
            .insert(peer.clone(), &rules, Some(&[event()]), now, MAX_TTL)
            .unwrap();
        assert!(cache.get(&peer, &rules, now).unwrap().events.is_empty());
        assert!(cache.get(&peer, &policy(), now).is_none());
    }

    #[test]
    fn epoch_advance_invalidates_every_viewer_and_rejects_late_fills() {
        let now = Instant::now();
        let mut cache = populated(now);
        let other = CacheKey {
            viewer_id: 5,
            ..key(BusyOnly)
        };
        cache
            .insert(other.clone(), &policy(), Some(&[]), now, MAX_TTL)
            .unwrap();
        let current = CacheKey {
            acl_epoch: 2,
            ..key(Full)
        };
        assert!(cache.get(&current, &policy(), now).is_none());
        assert!(cache.entries.is_empty());
        assert!(cache.get(&other, &policy(), now).is_none());
        assert_eq!(
            cache.insert(key(Full), &policy(), Some(&[event()]), now, MAX_TTL),
            Err(CacheError::InvalidEpoch)
        );
        cache
            .insert(current.clone(), &policy(), Some(&[]), now, MAX_TTL)
            .unwrap();
        cache.advance_epoch(CALENDAR, 2).unwrap();
        assert!(cache.get(&current, &policy(), now).unwrap().busy.is_empty());
        cache.advance_epoch(CALENDAR, u64::MAX).unwrap();
        assert_eq!(
            cache.advance_epoch(CALENDAR, 0),
            Err(CacheError::InvalidEpoch)
        );
        assert!(cache.get(&current, &policy(), now).is_none());
    }

    #[test]
    fn ttl_is_clamped_exclusive_and_never_slides() {
        let now = Instant::now();
        for ttl in [Duration::from_secs(1), Duration::MAX] {
            let mut cache = FreeBusyCache::new(CALENDAR, 1).unwrap();
            cache
                .insert(key(Full), &policy(), Some(&[]), now, ttl)
                .unwrap();
            let deadline = now.checked_add(ttl.min(MAX_TTL)).unwrap();
            let before = deadline.checked_sub(Duration::from_nanos(1)).unwrap();
            assert!(cache.get(&key(Full), &policy(), before).is_some());
            assert!(cache.get(&key(Full), &policy(), deadline).is_none());
        }
        let mut future = populated(now.checked_add(MAX_TTL).unwrap());
        assert!(future.get(&key(Full), &policy(), now).is_none());
        let mut cache = populated(now);
        assert_eq!(
            cache.insert(key(Full), &policy(), Some(&[]), now, Duration::ZERO),
            Err(CacheError::ZeroTtl)
        );
        assert!(cache.get(&key(Full), &policy(), now).is_none());
    }

    #[test]
    fn invalid_scope_epoch_window_and_failed_refresh_never_hit() {
        let now = Instant::now();
        assert!(FreeBusyCache::new(CALENDAR, 0).is_err());
        assert!(FreeBusyCache::new(
            CalendarScope {
                calendar_id: -1,
                ..CALENDAR
            },
            1
        )
        .is_err());
        let mut cache = populated(now);
        for invalid in [
            CacheKey {
                viewer_id: 0,
                ..key(Full)
            },
            CacheKey {
                acl_epoch: 0,
                ..key(Full)
            },
            CacheKey {
                window: span(1, 1),
                ..key(Full)
            },
            CacheKey {
                window: span(2, 1),
                ..key(Full)
            },
        ] {
            assert!(cache
                .insert(invalid.clone(), &policy(), Some(&[]), now, MAX_TTL)
                .is_err());
            assert!(cache.get(&invalid, &policy(), now).is_none());
        }
        let oversized = vec![event(); MAX_EVENTS + 1];
        for (events, error) in [
            (None, SharingError::Unavailable),
            (Some(oversized.as_slice()), SharingError::LimitExceeded),
        ] {
            let mut cache = populated(now);
            assert_eq!(
                cache.insert(key(Full), &policy(), events, now, MAX_TTL),
                Err(CacheError::Publication(error))
            );
            assert!(cache.get(&key(Full), &policy(), now).is_none());
        }
    }

    #[test]
    fn capacity_evicts_oldest_and_replacement_uses_one_slot() {
        let now = Instant::now();
        let mut cache = FreeBusyCache::new(CALENDAR, 1).unwrap();
        let viewer = |viewer_id| CacheKey {
            viewer_id,
            ..key(BusyOnly)
        };
        for id in 1..=i64::try_from(MAX_ENTRIES).unwrap() {
            cache
                .insert(viewer(id), &policy(), Some(&[]), now, MAX_TTL)
                .unwrap();
        }
        cache
            .insert(viewer(2), &policy(), Some(&[event()]), now, MAX_TTL)
            .unwrap();
        assert!(cache.get(&viewer(1), &policy(), now).is_some());
        cache
            .insert(viewer(i64::MAX), &policy(), Some(&[]), now, MAX_TTL)
            .unwrap();
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
        assert!(cache.get(&viewer(1), &policy(), now).is_none());
        assert_eq!(
            cache.get(&viewer(2), &policy(), now).unwrap().busy,
            [span(10, 20)]
        );
        assert!(cache.get(&viewer(i64::MAX), &policy(), now).is_some());
    }
}
