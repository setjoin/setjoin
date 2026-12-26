//! Cross-organization free/busy projection. The caller supplies the authenticated
//! peer's domain, trusted sharing limits and the owner's expanded occurrences.
//! No request-supplied identity or time window grants access.
#![forbid(unsafe_code)]

/// Ordered from least to most disclosure so intersecting grants takes the minimum.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub enum SharingLevel {
    #[default]
    None,
    FreeBusyTimeOnly,
    FreeBusyTimeAndSubjectAndLocation,
}

/// One Organization Relationship or Sharing Policy entry per DNS suffix.
/// A disabled entry has level `None` and still shadows less specific entries.
#[derive(Clone, Copy, Debug)]
pub struct DomainRule<'a> {
    pub domain: &'a str,
    pub level: SharingLevel,
}

/// Half-open interval [start, end) in UTC Unix seconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeWindow {
    pub start: i64,
    pub end: i64,
}

impl TimeWindow {
    fn intersection(self, other: Self) -> Option<Self> {
        let start = self.start.max(other.start);
        let end = self.end.min(other.end);
        (start < end).then_some(Self { start, end })
    }
}

pub struct SharingPolicy<'a> {
    pub domains: &'a [DomainRule<'a>],
    /// Absolute publication bounds, independent of the requested interval.
    pub window: TimeWindow,
    /// Owner-local work periods already expanded to UTC, including DST changes.
    /// `None` permits all hours within the window. An empty schedule permits none.
    pub working_hours: Option<&'a [TimeWindow]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sensitivity {
    Normal,
    Private,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BusyStatus {
    Free,
    Tentative,
    Busy,
    OutOfOffice,
}

#[derive(Clone, Copy)]
pub struct CalendarItem<'a> {
    pub window: TimeWindow,
    pub status: BusyStatus,
    pub sensitivity: Sensitivity,
    pub subject: Option<&'a str>,
    pub location: Option<&'a str>,
}

/// Only the fields permitted on the wire. Never carry the source item through.
#[derive(Debug, Eq, PartialEq)]
pub struct BusyInterval<'a> {
    pub window: TimeWindow,
    pub status: BusyStatus,
    pub subject: Option<&'a str>,
    pub location: Option<&'a str>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct FreeBusy<'a> {
    /// Only these periods can be inferred free in the absence of a busy interval.
    pub coverage: Vec<TimeWindow>,
    pub intervals: Vec<BusyInterval<'a>>,
}

// Accept ASCII DNS names (including IDNA A-labels) with an optional root dot.
fn domain_name(value: &str) -> Option<&str> {
    let name = value.strip_suffix('.').unwrap_or(value);
    (name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }))
    .then_some(name)
}

fn matching_level(domain: &str, rules: &[DomainRule<'_>]) -> SharingLevel {
    let mut longest = 0;
    let mut level = SharingLevel::None;
    for rule in rules {
        let Some(suffix) = domain_name(rule.domain) else {
            // A malformed restriction must not silently fall back to a broader grant.
            return SharingLevel::None;
        };
        let Some(offset) = domain.len().checked_sub(suffix.len()) else {
            continue;
        };
        let Some((prefix, tail)) = domain.split_at_checked(offset) else {
            continue;
        };
        if (prefix.is_empty() || prefix.ends_with('.')) && tail.eq_ignore_ascii_case(suffix) {
            match suffix.len().cmp(&longest) {
                std::cmp::Ordering::Greater => {
                    longest = suffix.len();
                    level = rule.level;
                }
                std::cmp::Ordering::Equal => level = level.min(rule.level),
                std::cmp::Ordering::Less => {}
            }
        }
    }
    level
}

fn coverage(window: TimeWindow, working_hours: Option<&[TimeWindow]>) -> Vec<TimeWindow> {
    let Some(hours) = working_hours else {
        return vec![window];
    };
    let mut periods: Vec<_> = hours
        .iter()
        .filter_map(|h| window.intersection(*h))
        .collect();
    periods.sort_unstable_by_key(|period| period.start);
    let mut merged: Vec<TimeWindow> = Vec::new();
    for period in periods {
        if let Some(last) = merged.last_mut() {
            if period.start <= last.end {
                last.end = last.end.max(period.end);
                continue;
            }
        }
        merged.push(period);
    }
    merged
}

/// Resolve the longest matching suffix independently for each set of rules.
/// Both must grant access. Ties and the combined grant use the lower level.
/// Returns `None` for denied or uncovered requests, including invalid bounds.
pub fn filter_free_busy<'a>(
    verified_domain: &str,
    relationships: &[DomainRule<'_>],
    policy: &SharingPolicy<'_>,
    requested: TimeWindow,
    items: &[CalendarItem<'a>],
) -> Option<FreeBusy<'a>> {
    let domain = domain_name(verified_domain)?;
    let level = matching_level(domain, relationships).min(matching_level(domain, policy.domains));
    if level == SharingLevel::None {
        return None;
    }
    let coverage = coverage(requested.intersection(policy.window)?, policy.working_hours);
    if coverage.is_empty() {
        return None;
    }

    let mut intervals = Vec::new();
    for item in items {
        if item.status == BusyStatus::Free {
            continue;
        }
        let details = level == SharingLevel::FreeBusyTimeAndSubjectAndLocation
            && item.sensitivity == Sensitivity::Normal;
        let first = coverage.partition_point(|period| period.end <= item.window.start);
        for period in coverage.iter().skip(first) {
            if period.start >= item.window.end {
                break;
            }
            if let Some(window) = item.window.intersection(*period) {
                intervals.push(BusyInterval {
                    window,
                    status: item.status,
                    subject: if details { item.subject } else { None },
                    location: if details { item.location } else { None },
                });
            }
        }
    }
    Some(FreeBusy {
        coverage,
        intervals,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use SharingLevel::{FreeBusyTimeAndSubjectAndLocation as FULL, FreeBusyTimeOnly as TIME};

    const PEER: &str = "partner.example";
    const WINDOW: TimeWindow = window(0, 100);
    const GRANTS: &[DomainRule<'static>] = &[rule(PEER, FULL)];
    const POLICY: SharingPolicy<'static> = SharingPolicy {
        domains: GRANTS,
        window: WINDOW,
        working_hours: None,
    };
    const MEETING: CalendarItem<'static> = CalendarItem {
        window: WINDOW,
        status: BusyStatus::Busy,
        sensitivity: Sensitivity::Normal,
        subject: Some("Planning"),
        location: Some("Room 3"),
    };

    const fn window(start: i64, end: i64) -> TimeWindow {
        TimeWindow { start, end }
    }

    const fn rule(domain: &str, level: SharingLevel) -> DomainRule<'_> {
        DomainRule { domain, level }
    }

    #[test]
    fn denies_unverified_shapes_unknown_domains_and_missing_grants() {
        for domain in [
            "",
            "other.example",
            "impartner.example",
            "partner.example.other",
            "user@team.partner.example",
            ".partner.example",
            "x..partner.example",
            "-x.partner.example",
            "partner.example..",
            " partner.example",
        ] {
            assert_eq!(
                filter_free_busy(domain, GRANTS, &POLICY, WINDOW, &[MEETING]),
                None,
                "{domain}"
            );
        }
        assert_eq!(
            filter_free_busy(PEER, &[], &POLICY, WINDOW, &[MEETING]),
            None
        );
        let missing = SharingPolicy {
            domains: &[],
            ..POLICY
        };
        assert_eq!(
            filter_free_busy(PEER, GRANTS, &missing, WINDOW, &[MEETING]),
            None
        );
    }

    #[test]
    fn malformed_restriction_cannot_expose_a_broader_grant() {
        let rules = [
            rule(PEER, FULL),
            rule("team..partner.example", SharingLevel::None),
        ];
        let policy = SharingPolicy {
            domains: &rules,
            ..POLICY
        };
        assert_eq!(
            filter_free_busy("team.partner.example", GRANTS, &policy, WINDOW, &[MEETING]),
            None
        );
    }

    #[test]
    fn longest_label_suffix_wins_and_ties_restrict_in_either_order() {
        let mut rules = [
            rule("team.PARTNER.example.", FULL),
            rule(PEER, TIME),
            rule("blocked.team.partner.example", SharingLevel::None),
            rule("tie.partner.example", TIME),
            rule("TIE.partner.example.", FULL),
        ];
        for _ in 0..2 {
            assert_eq!(matching_level("team.partner.example", &rules), FULL);
            assert_eq!(matching_level("a.team.partner.example", &rules), FULL);
            assert_eq!(matching_level("steam.partner.example", &rules), TIME);
            assert_eq!(matching_level("tie.partner.example", &rules), TIME);
            assert_eq!(
                matching_level("x.blocked.team.partner.example", &rules),
                SharingLevel::None
            );
            rules.reverse();
        }
    }

    #[test]
    fn each_layer_can_limit_or_deny_a_subdomain() {
        for limit in [TIME, SharingLevel::None] {
            let rules = [rule(PEER, FULL), rule("team.partner.example", limit)];
            for (relationships, domains) in [(GRANTS, &rules[..]), (&rules[..], GRANTS)] {
                let policy = SharingPolicy { domains, ..POLICY };
                let result = filter_free_busy(
                    "A.Team.Partner.Example.",
                    relationships,
                    &policy,
                    WINDOW,
                    &[MEETING],
                );
                if limit == SharingLevel::None {
                    assert_eq!(result, None);
                } else {
                    assert_eq!(
                        result.unwrap().intervals,
                        [BusyInterval {
                            window: WINDOW,
                            status: BusyStatus::Busy,
                            subject: None,
                            location: None,
                        }]
                    );
                }
            }
        }
    }

    #[test]
    fn full_sharing_projects_details_only_for_non_private_busy_items() {
        let private = CalendarItem {
            window: window(10, 20),
            status: BusyStatus::Tentative,
            sensitivity: Sensitivity::Private,
            ..MEETING
        };
        let free = CalendarItem {
            status: BusyStatus::Free,
            ..MEETING
        };
        let result =
            filter_free_busy(PEER, GRANTS, &POLICY, WINDOW, &[private, MEETING, free]).unwrap();
        assert_eq!(
            result.intervals,
            [
                BusyInterval {
                    window: private.window,
                    status: BusyStatus::Tentative,
                    subject: None,
                    location: None,
                },
                BusyInterval {
                    window: WINDOW,
                    status: BusyStatus::Busy,
                    subject: MEETING.subject,
                    location: MEETING.location,
                },
            ]
        );
    }

    #[test]
    fn clips_to_both_limits_and_splits_only_at_real_work_breaks() {
        let policy = SharingPolicy {
            working_hours: Some(&[
                window(60, 120),
                window(0, 30),
                window(20, 40),
                window(40, 50),
            ]),
            ..POLICY
        };
        let result = filter_free_busy(
            PEER,
            GRANTS,
            &policy,
            window(10, 120),
            &[
                CalendarItem {
                    window: window(-10, 150),
                    ..MEETING
                },
                CalendarItem {
                    window: window(50, 60),
                    ..MEETING
                },
                CalendarItem {
                    window: window(90, 90),
                    ..MEETING
                },
                CalendarItem {
                    window: window(80, 75),
                    ..MEETING
                },
                CalendarItem {
                    window: window(70, 80),
                    ..MEETING
                },
            ],
        )
        .unwrap();
        assert_eq!(result.coverage, [window(10, 50), window(60, 100)]);
        let intervals: Vec<_> = result.intervals.iter().map(|i| i.window).collect();
        assert_eq!(intervals, [window(10, 50), window(60, 100), window(70, 80)]);
    }

    #[test]
    fn unavailable_coverage_is_distinct_from_known_free_time() {
        for requested in [window(100, 200), window(-1, 0), window(5, 5), window(8, 4)] {
            assert_eq!(
                filter_free_busy(PEER, GRANTS, &POLICY, requested, &[]),
                None
            );
        }
        let closed = SharingPolicy {
            working_hours: Some(&[]),
            ..POLICY
        };
        assert_eq!(filter_free_busy(PEER, GRANTS, &closed, WINDOW, &[]), None);
        let result =
            filter_free_busy(PEER, GRANTS, &POLICY, window(i64::MIN, i64::MAX), &[]).unwrap();
        assert_eq!(result.coverage, [WINDOW]);
        assert!(result.intervals.is_empty());
    }
}
