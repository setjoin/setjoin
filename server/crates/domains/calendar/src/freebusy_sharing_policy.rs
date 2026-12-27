//! Free/busy publication for one calendar. Supply a current, verified grant
//! and complete, expanded occurrences for the query. Resolve civil times
//! upstream. All bounds here are half-open intervals of absolute instants.
//!
//! BusyOnly exposes the union of blocking time. Limited adds titles and
//! locations. Full adds attendees and notes. Private occurrences contribute
//! only busy time unless a Full delegate also has explicit private-read access.
//! The tenant allowlist can grant at most Limited to an external viewer.
#![forbid(unsafe_code)]

use crate::org_freebusy::{BusyStatus, DomainRule, Sensitivity, SharingLevel as ExternalLevel};
use jiff::{SignedDuration, Timestamp};
use std::{fmt, ops::Range};

pub const MAX_QUERY_DAYS: i64 = 366;
pub const MAX_EVENTS: usize = 4096;
pub const MAX_EXTERNAL_DOMAINS: usize = 256;
pub const MAX_ATTENDEES_PER_EVENT: usize = 256;
pub const MAX_DETAIL_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub enum SharingLevel {
    #[default]
    None,
    BusyOnly,
    Limited,
    Full,
}

/// Resolved by the caller from the authenticated principal and live ACL.
/// A missing or revoked grant must use `SharingLevel::None`.
#[derive(Clone, Copy)]
pub enum Viewer<'a> {
    Delegate {
        level: SharingLevel,
        private_read: bool,
    },
    External {
        verified_domain: &'a str,
        level: SharingLevel,
    },
}

pub struct SharingPolicy<'a> {
    /// Trusted publication bounds. The entire query must be covered.
    pub window: Range<Timestamp>,
    /// Exact tenant-approved domains only. Subdomains need their own entry.
    /// Duplicate rules use the lowest level. An empty list disables sharing
    /// externally, as does any malformed entry.
    pub external_allowlist: &'a [DomainRule<'a>],
}

#[derive(Clone)]
pub struct Event<'a> {
    pub window: Range<Timestamp>,
    pub status: BusyStatus,
    pub sensitivity: Sensitivity,
    pub title: &'a str,
    pub location: &'a str,
    pub attendees: &'a [&'a str],
    pub notes: &'a str,
}

#[derive(Eq, PartialEq)]
pub struct FullDetails<'a> {
    pub attendees: &'a [&'a str],
    pub notes: &'a str,
}

#[derive(Eq, PartialEq)]
pub struct PublishedEvent<'a> {
    pub window: Range<Timestamp>,
    pub title: &'a str,
    pub location: &'a str,
    pub full: Option<FullDetails<'a>>,
}

impl fmt::Debug for PublishedEvent<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishedEvent")
            .field("window", &self.window)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Publication<'a> {
    /// Union of all blocking time, including events with visible details.
    pub busy: Vec<Range<Timestamp>>,
    /// Only separately authorized details. Hidden events leave no placeholder.
    pub events: Vec<PublishedEvent<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharingError {
    Denied,
    InvalidWindow,
    Unavailable,
    InvalidEvent,
    LimitExceeded,
}

fn domain_name(value: &str) -> Result<&str, SharingError> {
    let name = value.strip_suffix('.').unwrap_or(value);
    setjoin_http_wire::input::domain(name).map_err(|_| SharingError::Denied)?;
    if name.parse::<std::net::IpAddr>().is_ok() {
        return Err(SharingError::Denied);
    }
    Ok(name)
}

impl SharingPolicy<'_> {
    fn external_limit(&self, verified_domain: &str) -> Result<SharingLevel, SharingError> {
        if self.external_allowlist.len() > MAX_EXTERNAL_DOMAINS {
            return Err(SharingError::Denied);
        }
        let peer = domain_name(verified_domain)?;
        let mut limit = None;
        for rule in self.external_allowlist {
            // Validate even after a match. A later restriction may narrow it.
            if domain_name(rule.domain)?.eq_ignore_ascii_case(peer) {
                limit = Some(rule.level.min(limit.unwrap_or(rule.level)));
            }
        }
        match limit {
            Some(ExternalLevel::FreeBusyTimeOnly) => Ok(SharingLevel::BusyOnly),
            Some(ExternalLevel::FreeBusyTimeAndSubjectAndLocation) => Ok(SharingLevel::Limited),
            Some(ExternalLevel::None) | None => Err(SharingError::Denied),
        }
    }

    /// Publish a complete result or fail without returning any intervals.
    /// Use `None` for unknown coverage and `Some(&[])` for known free time.
    /// The query limit counts elapsed 24-hour days, including through DST.
    pub fn publish<'a>(
        &self,
        viewer: Viewer<'_>,
        query: Range<Timestamp>,
        occurrences: Option<&[Event<'a>]>,
    ) -> Result<Publication<'a>, SharingError> {
        use SharingError::*;
        let (level, private_read) = match viewer {
            Viewer::Delegate {
                level,
                private_read,
            } => (level, private_read),
            Viewer::External {
                verified_domain,
                level,
            } => (level.min(self.external_limit(verified_domain)?), false),
        };
        if level == SharingLevel::None {
            return Err(Denied);
        }
        if query.is_empty()
            || query.start < self.window.start
            || query.end > self.window.end
            || query.end.duration_since(query.start)
                > SignedDuration::from_hours(MAX_QUERY_DAYS * 24)
        {
            return Err(InvalidWindow);
        }
        let occurrences = occurrences.ok_or(Unavailable)?;
        if occurrences.len() > MAX_EVENTS {
            return Err(LimitExceeded);
        }

        let mut blocking = Vec::new();
        for event in occurrences {
            if event.window.is_empty() {
                return Err(InvalidEvent);
            }
            let window = event.window.start.max(query.start)..event.window.end.min(query.end);
            if event.status != BusyStatus::Free && !window.is_empty() {
                blocking.push((window, event));
            }
        }
        // Ordering must not reveal original bounds outside the published window.
        blocking.sort_by_key(|(window, _)| (window.start, window.end));

        let mut busy: Vec<Range<Timestamp>> = Vec::new();
        let mut events = Vec::new();
        let mut remaining = MAX_DETAIL_BYTES;
        for (window, event) in blocking {
            // Merge across privacy and status boundaries, including touching
            // instants on opposite sides of a clock change.
            match busy.last_mut() {
                Some(last) if window.start <= last.end => last.end = last.end.max(window.end),
                _ => busy.push(window.clone()),
            }

            if let Some(detail) = event.project(window, level, private_read, &mut remaining)? {
                events.push(detail);
            }
        }
        Ok(Publication { busy, events })
    }
}

impl<'a> Event<'a> {
    // Only charge visible data. A hidden field's size must not change the result.
    fn project(
        &self,
        window: Range<Timestamp>,
        level: SharingLevel,
        private_read: bool,
        remaining: &mut usize,
    ) -> Result<Option<PublishedEvent<'a>>, SharingError> {
        use SharingError::LimitExceeded;
        match (self.sensitivity, level) {
            (Sensitivity::Normal, SharingLevel::Limited | SharingLevel::Full) => {}
            (Sensitivity::Private, SharingLevel::Full) if private_read => {}
            _ => return Ok(None),
        }
        let mut charge = |text: &str| {
            *remaining = remaining.checked_sub(text.len()).ok_or(LimitExceeded)?;
            Ok(())
        };
        charge(self.title)?;
        charge(self.location)?;
        let full = if level == SharingLevel::Full {
            if self.attendees.len() > MAX_ATTENDEES_PER_EVENT {
                return Err(LimitExceeded);
            }
            charge(self.notes)?;
            for attendee in self.attendees {
                charge(attendee)?;
            }
            Some(FullDetails {
                attendees: self.attendees,
                notes: self.notes,
            })
        } else {
            None
        };
        Ok(Some(PublishedEvent {
            window,
            title: self.title,
            location: self.location,
            full,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use SharingError::*;
    use SharingLevel::{BusyOnly, Full, Limited};

    const PARTNER: DomainRule<'static> = DomainRule {
        domain: "partner.example",
        level: ExternalLevel::FreeBusyTimeAndSubjectAndLocation,
    };

    fn policy() -> SharingPolicy<'static> {
        SharingPolicy {
            window: Timestamp::MIN..Timestamp::MAX,
            external_allowlist: &[PARTNER],
        }
    }

    fn delegate(level: SharingLevel, private_read: bool) -> Viewer<'static> {
        Viewer::Delegate {
            level,
            private_read,
        }
    }

    fn external(verified_domain: &str, level: SharingLevel) -> Viewer<'_> {
        Viewer::External {
            verified_domain,
            level,
        }
    }

    fn span(start: i64, end: i64) -> Range<Timestamp> {
        Timestamp::from_second(start).unwrap()..Timestamp::from_second(end).unwrap()
    }

    fn event(window: Range<Timestamp>) -> Event<'static> {
        Event {
            window,
            status: BusyStatus::Busy,
            sensitivity: Sensitivity::Normal,
            title: "Planning",
            location: "Room 42",
            attendees: &["guest@example.org"],
            notes: "Agenda",
        }
    }

    #[test]
    fn private_requires_both_full_and_explicit_private_read() {
        let private = Event {
            sensitivity: Sensitivity::Private,
            ..event(span(10, 20))
        };
        let run =
            |viewer| policy().publish(viewer, span(0, 30), Some(std::slice::from_ref(&private)));
        for viewer in [
            delegate(BusyOnly, true),
            delegate(Limited, false),
            delegate(Limited, true),
            delegate(Full, false),
            external(PARTNER.domain, Full),
        ] {
            let published = run(viewer).unwrap();
            assert_eq!(published.busy, [span(10, 20)]);
            assert!(published.events.is_empty());
        }
        let published = run(delegate(Full, true)).unwrap();
        assert_eq!(
            published.events,
            [PublishedEvent {
                window: span(10, 20),
                title: private.title,
                location: private.location,
                full: Some(FullDetails {
                    attendees: private.attendees,
                    notes: private.notes
                }),
            }]
        );
        let debug = format!("{published:?}");
        for field in [
            private.title,
            private.location,
            private.notes,
            private.attendees[0],
        ] {
            assert!(!debug.contains(field));
        }
    }

    #[test]
    fn mixed_visibility_clips_details_and_hides_private_boundaries() {
        let events = [
            event(span(20, 40)),
            Event {
                sensitivity: Sensitivity::Private,
                ..event(span(8, 20))
            },
            event(span(-10, 10)),
            Event {
                status: BusyStatus::Free,
                ..event(span(0, 30))
            },
            event(span(-10, 0)),
            event(span(30, 40)),
        ];
        for viewer in [
            delegate(Limited, false),
            external("PARTNER.Example.", Full),
            delegate(Full, false),
        ] {
            let published = policy()
                .publish(viewer, span(0, 30), Some(&events))
                .unwrap();
            assert_eq!(published.busy, [span(0, 30)]);
            let full = matches!(viewer, Viewer::Delegate { level: Full, .. });
            assert_eq!(
                published.events,
                [span(0, 10), span(20, 30)].map(|window| PublishedEvent {
                    window,
                    title: "Planning",
                    location: "Room 42",
                    full: full.then_some(FullDetails {
                        attendees: &["guest@example.org"],
                        notes: "Agenda"
                    }),
                })
            );
        }
    }

    #[test]
    fn visible_order_and_busy_union_use_clipped_bounds() {
        let events = [event(span(-20, 30)), event(span(-10, 5)), event(span(8, 9))];
        let published = policy()
            .publish(delegate(Limited, false), span(0, 20), Some(&events))
            .unwrap();
        assert_eq!(published.busy, [span(0, 20)]);
        let windows: Vec<_> = published
            .events
            .into_iter()
            .map(|item| item.window)
            .collect();
        assert_eq!(windows, [span(0, 5), span(0, 20), span(8, 9)]);
    }

    #[test]
    fn external_access_requires_a_valid_exact_match_and_live_grant() {
        let run =
            |policy: &SharingPolicy<'_>, viewer| policy.publish(viewer, span(0, 10), Some(&[]));
        for domain in [
            "",
            "other.example",
            "sub.partner.example",
            "notpartner.example",
            "partner.example.net",
            "person@partner.example",
            "partner.example..",
            "partner..example",
            "partner.example ",
            "*.example",
            "pärtner.example",
        ] {
            assert_eq!(run(&policy(), external(domain, Full)), Err(Denied));
        }
        for viewer in [
            delegate(SharingLevel::default(), true),
            external(PARTNER.domain, SharingLevel::None),
        ] {
            assert_eq!(run(&policy(), viewer), Err(Denied));
        }
        let peer = external(PARTNER.domain, Full);
        let closed = SharingPolicy {
            external_allowlist: &[],
            ..policy()
        };
        assert_eq!(run(&closed, peer), Err(Denied));
        assert!(run(&closed, delegate(BusyOnly, false)).is_ok());
        for bad in ["*.example", "bad..example", "192.0.2.1", &"a".repeat(254)] {
            let rules = [
                PARTNER,
                DomainRule {
                    domain: bad,
                    ..PARTNER
                },
            ];
            let invalid = SharingPolicy {
                external_allowlist: &rules,
                ..policy()
            };
            assert_eq!(run(&invalid, peer), Err(Denied));
        }
        let oversized = SharingPolicy {
            external_allowlist: &[PARTNER; MAX_EXTERNAL_DOMAINS + 1],
            ..policy()
        };
        assert_eq!(run(&oversized, peer), Err(Denied));
    }

    #[test]
    fn external_ceilings_intersect_regardless_of_rule_order() {
        let events = [event(span(0, 10))];
        let run = |policy: &SharingPolicy<'_>, level| {
            policy.publish(external(PARTNER.domain, level), span(0, 10), Some(&events))
        };
        let busy = run(&policy(), BusyOnly).unwrap();
        assert!(busy.events.is_empty());
        assert_eq!(busy.busy, [span(0, 10)]);
        for level in [ExternalLevel::FreeBusyTimeOnly, ExternalLevel::None] {
            let narrow = DomainRule {
                domain: "Partner.Example.",
                level,
            };
            for rules in [[PARTNER, narrow], [narrow, PARTNER]] {
                let tenant = SharingPolicy {
                    external_allowlist: &rules,
                    ..policy()
                };
                if level == ExternalLevel::None {
                    assert_eq!(run(&tenant, Full), Err(Denied));
                } else {
                    assert_eq!(run(&tenant, Full).unwrap(), busy);
                }
            }
        }
    }

    fn ts(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    #[test]
    fn busy_only_merges_across_spring_gap_and_fall_fold_by_instant() {
        for (before, transition, after) in [
            (
                "2026-03-08T01:45-05:00",
                "2026-03-08T03:00-04:00",
                "2026-03-08T03:15-04:00",
            ),
            (
                "2026-11-01T01:45-04:00",
                "2026-11-01T01:00-05:00",
                "2026-11-01T01:15-05:00",
            ),
        ] {
            let window = ts(before)..ts(after);
            let change = ts(transition);
            let events = [
                Event {
                    status: BusyStatus::Tentative,
                    ..event(change..window.end)
                },
                Event {
                    sensitivity: Sensitivity::Private,
                    ..event(window.start..change)
                },
                Event {
                    status: BusyStatus::OutOfOffice,
                    ..event(window.start..change)
                },
            ];
            let published = policy()
                .publish(delegate(BusyOnly, false), window.clone(), Some(&events))
                .unwrap();
            assert_eq!(published.busy, [window]);
            assert!(published.events.is_empty());
        }
    }

    #[test]
    fn repeated_wall_times_with_a_real_gap_stay_separate() {
        let first = ts("2026-11-01T01:10-04:00")..ts("2026-11-01T01:20-04:00");
        let second = ts("2026-11-01T01:10-05:00")..ts("2026-11-01T01:20-05:00");
        let window = first.start..second.end;
        let events = [
            event(second.clone()),
            event(first.clone()),
            Event {
                status: BusyStatus::Free,
                ..event(window.clone())
            },
        ];
        let published = policy()
            .publish(delegate(BusyOnly, false), window, Some(&events))
            .unwrap();
        assert_eq!(published.busy, [first, second]);
    }

    #[test]
    fn horizon_is_exact_even_at_timestamp_limits() {
        let viewer = delegate(BusyOnly, false);
        let run = |window| policy().publish(viewer, window, Some(&[]));
        let start = Timestamp::MAX
            .checked_sub(SignedDuration::from_hours(366 * 24))
            .unwrap();
        let earlier = start.checked_sub(SignedDuration::from_nanos(1)).unwrap();
        let free = run(start..Timestamp::MAX).unwrap();
        assert!(free.busy.is_empty() && free.events.is_empty());
        for window in [
            earlier..Timestamp::MAX,
            Timestamp::MIN..Timestamp::MAX,
            span(0, 0),
            span(1, 0),
        ] {
            assert_eq!(run(window), Err(InvalidWindow));
        }
        let bounded = SharingPolicy {
            window: span(0, 10),
            ..policy()
        };
        for window in [span(-1, 5), span(5, 11)] {
            assert_eq!(
                bounded.publish(viewer, window, Some(&[])),
                Err(InvalidWindow)
            );
        }
        assert_eq!(bounded.publish(viewer, span(0, 10), None), Err(Unavailable));
    }

    #[test]
    fn invalid_or_excess_occurrences_fail_without_a_partial_publication() {
        let run = |events: &[Event<'static>]| {
            policy().publish(delegate(Full, true), span(0, 10), Some(events))
        };
        for invalid in [span(5, 5), span(12, 11)] {
            assert_eq!(run(&[event(span(0, 5)), event(invalid)]), Err(InvalidEvent));
        }
        let mut events = vec![event(span(0, 10)); MAX_EVENTS];
        assert_eq!(run(&events).unwrap().events.len(), MAX_EVENTS);
        events.push(event(span(0, 10)));
        assert_eq!(run(&events), Err(LimitExceeded));
    }

    #[test]
    fn detail_budget_is_shared_across_events() {
        let title = "x".repeat(MAX_DETAIL_BYTES / 2);
        let item = Event {
            title: &title,
            location: "",
            ..event(span(0, 10))
        };
        let viewer = delegate(Limited, false);
        let mut events = vec![item; 2];
        assert!(policy().publish(viewer, span(0, 10), Some(&events)).is_ok());
        events.push(event(span(0, 10)));
        assert_eq!(
            policy().publish(viewer, span(0, 10), Some(&events)),
            Err(LimitExceeded)
        );
    }

    #[test]
    fn only_disclosed_fields_consume_the_detail_budget() {
        let large = "x".repeat(MAX_DETAIL_BYTES);
        let too_many = &["guest@example.org"; MAX_ATTENDEES_PER_EVENT + 1];
        for mut item in [
            Event {
                notes: &large,
                ..event(span(0, 10))
            },
            Event {
                attendees: too_many,
                ..event(span(0, 10))
            },
        ] {
            let publish = |item: &Event<'_>, level| {
                policy()
                    .publish(
                        delegate(level, false),
                        span(0, 10),
                        Some(std::slice::from_ref(item)),
                    )
                    .map(|result| result.events.len())
            };
            assert_eq!(publish(&item, Full), Err(LimitExceeded));
            assert_eq!(publish(&item, Limited), Ok(1));
            item.sensitivity = Sensitivity::Private;
            assert_eq!(publish(&item, Full), Ok(0));
        }
    }
}
