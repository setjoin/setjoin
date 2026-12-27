//! Read-only audit of one timed series against its calendar's validated zone.
//! Supply the complete set of nominal wall times for the audit window, before
//! resolving DST, applying EXDATE or moving detached instances. Deriving these
//! times from the stored UTC starts would hide drift and skipped gaps.
#![forbid(unsafe_code)]

use crate::recurrence_dst::{DstPolicy, FoldPolicy, GapPolicy, MAX_OCCURRENCES};
use crate::vtimezone_validator::{TransitionCache, ZoneError};
use jiff::{civil::DateTime, SignedDuration, Timestamp};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SeriesSlot {
    pub local: DateTime,
    /// Materialized original UTC start, never a replacement's destination.
    /// Use None for skipped or excluded starts and detached cancellations.
    /// For a move, either omit the original or supply its RECURRENCE-ID.
    pub observed_utc: Option<Timestamp>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finding {
    /// Report a gap even when the policy correctly skips or shifts it.
    Gap {
        local: DateTime,
        shifted_utc: Timestamp,
    },
    /// Both candidates map to the same wall time. Only the policy-selected
    /// one belongs to the recurrence set.
    Fold {
        local: DateTime,
        first_utc: Timestamp,
        second_utc: Timestamp,
    },
    UtcDrift {
        local: DateTime,
        expected_utc: Timestamp,
        observed_utc: Timestamp,
        /// Observed minus expected, positive for a late start.
        delta: SignedDuration,
    },
    MissingStart {
        local: DateTime,
        expected_utc: Timestamp,
    },
    UnexpectedStart {
        local: DateTime,
        observed_utc: Timestamp,
    },
    OrphanRecurrenceId(Timestamp),
    /// EXDATE does not identify an original start.
    ExdateMismatch(Timestamp),
    /// An excluded original is still present without a detached override.
    ExcludedStart(Timestamp),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditError {
    InputLimit,
    DuplicateWallTime(DateTime),
    DuplicateRecurrenceId(Timestamp),
    Zone(ZoneError),
    Overflow,
}

/// Audit one master and its single-instance exceptions. Each slice is bounded
/// by [MAX_OCCURRENCES]. The cache must cover observations, references, shifted
/// gaps and both sides of folds. Incomplete coverage fails the entire audit.
///
/// Findings are ordered by wall time (transition before start discrepancy),
/// then unmatched RECURRENCE-IDs and EXDATEs in UTC order. Each slot contributes
/// at most one transition and one start discrepancy. Each reference contributes
/// at most one finding. Repeated EXDATEs are idempotent.
pub fn audit_series(
    zone: &TransitionCache,
    policy: DstPolicy,
    slots: &[SeriesSlot],
    recurrence_ids: &[Timestamp],
    exdates: &[Timestamp],
) -> Result<Vec<Finding>, AuditError> {
    if slots.len() > MAX_OCCURRENCES
        || recurrence_ids.len() > MAX_OCCURRENCES
        || exdates.len() > MAX_OCCURRENCES
    {
        return Err(AuditError::InputLimit);
    }

    let mut schedule = BTreeMap::new();
    for slot in slots {
        if schedule.insert(slot.local, slot.observed_utc).is_some() {
            return Err(AuditError::DuplicateWallTime(slot.local));
        }
        if let Some(at) = slot.observed_utc {
            zone.offset_at(at).map_err(AuditError::Zone)?;
        }
    }
    let mut detached = BTreeSet::new();
    for &id in recurrence_ids {
        zone.offset_at(id).map_err(AuditError::Zone)?;
        if !detached.insert(id) {
            return Err(AuditError::DuplicateRecurrenceId(id));
        }
    }
    let mut excluded = BTreeSet::new();
    for &id in exdates {
        zone.offset_at(id).map_err(AuditError::Zone)?;
        excluded.insert(id);
    }

    let mut findings = Vec::new();
    let mut originals = BTreeSet::new();
    for (local, observed) in schedule {
        // Like Series::expand, keep the first slot when a whole-day gap
        // shifts one occurrence onto the next.
        let resolved = resolve_slot(zone, local, policy, &mut findings)?;
        let Some(expected) = resolved.filter(|&id| originals.insert(id)) else {
            if let Some(observed_utc) = observed {
                findings.push(Finding::UnexpectedStart {
                    local,
                    observed_utc,
                });
            }
            continue;
        };

        // Match both sets independently, even for a moved instance that
        // also has an EXDATE. A drifted observation cannot legitimize an ID.
        let replaced = detached.remove(&expected);
        let omitted = excluded.remove(&expected);
        if omitted && !replaced && observed.is_some() {
            findings.push(Finding::ExcludedStart(expected));
        }
        match observed {
            Some(at) if at != expected => {
                let delta = at
                    .as_duration()
                    .checked_sub(expected.as_duration())
                    .ok_or(AuditError::Overflow)?;
                findings.push(Finding::UtcDrift {
                    local,
                    expected_utc: expected,
                    observed_utc: at,
                    delta,
                });
            }
            None if !replaced && !omitted => findings.push(Finding::MissingStart {
                local,
                expected_utc: expected,
            }),
            _ => {}
        }
    }
    findings.extend(detached.into_iter().map(Finding::OrphanRecurrenceId));
    findings.extend(excluded.into_iter().map(Finding::ExdateMismatch));
    Ok(findings)
}

fn resolve_slot(
    zone: &TransitionCache,
    local: DateTime,
    policy: DstPolicy,
    findings: &mut Vec<Finding>,
) -> Result<Option<Timestamp>, AuditError> {
    // Probe opposite policies through the cache. This also handles transition
    // onsets outside the visible window and non-hour offset changes.
    let resolve = |gap, fold| {
        zone.resolve_local(local, DstPolicy { gap, fold })
            .map_err(AuditError::Zone)
    };
    let first = resolve(GapPolicy::Skip, FoldPolicy::First)?;
    let second = resolve(GapPolicy::ShiftForward, FoldPolicy::Second)?
        .ok_or(AuditError::Zone(ZoneError::OutOfRange))?;
    let Some(first) = first else {
        findings.push(Finding::Gap {
            local,
            shifted_utc: second,
        });
        return Ok((policy.gap == GapPolicy::ShiftForward).then_some(second));
    };
    if first != second {
        findings.push(Finding::Fold {
            local,
            first_utc: first,
            second_utc: second,
        });
    }
    Ok(Some(match policy.fold {
        FoldPolicy::First => first,
        FoldPolicy::Second => second,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vtimezone_validator::{resolve_timezone, validate_vtimezone};

    fn ts(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    fn slot(local: &str, observed: Option<&str>) -> SeriesSlot {
        SeriesSlot {
            local: local.parse().unwrap(),
            observed_utc: observed.map(ts),
        }
    }

    fn eastern() -> TransitionCache {
        resolve_timezone(
            "America/New_York",
            None,
            ts("2026-01-01T00:00Z")..ts("2027-01-01T00:00Z"),
        )
        .unwrap()
    }

    #[test]
    fn wall_clock_weekly_expansion_stays_clean_across_spring_forward() {
        use crate::recurrence_dst::Series;
        use jiff::tz::TimeZone;

        let zone = TimeZone::get("America/New_York").unwrap();
        let series = Series {
            dtstart: "2026-03-01T09:00".parse().unwrap(),
            zone: &zone,
            duration: SignedDuration::from_hours(1),
            rrule: "FREQ=WEEKLY;COUNT=3",
            policy: DstPolicy::default(),
            overrides: &[],
            exdates: &[],
        };
        let events = series
            .expand(ts("2026-03-01T00:00Z")..ts("2026-04-01T00:00Z"), 3)
            .unwrap();
        let dates = ["2026-03-01T09:00", "2026-03-08T09:00", "2026-03-15T09:00"];
        assert_eq!(events.len(), dates.len());
        let slots: Vec<_> = dates
            .into_iter()
            .zip(events)
            .map(|(local, event)| SeriesSlot {
                local: local.parse().unwrap(),
                observed_utc: Some(event.start),
            })
            .collect();
        assert_eq!(
            audit_series(&eastern(), series.policy, &slots, &[], &[]),
            Ok(vec![])
        );
    }

    #[test]
    fn fixed_utc_repetition_drifts_in_opposite_directions_across_dst() {
        let zone = eastern();
        let spring = slot("2026-03-08T09:00", Some("2026-03-08T14:00Z"));
        let fall = slot("2026-11-01T09:00", Some("2026-11-01T13:00Z"));
        let mut slots = [
            fall,
            slot("2026-03-07T09:00", Some("2026-03-07T14:00Z")),
            spring,
            slot("2026-10-31T09:00", Some("2026-10-31T13:00Z")),
        ];
        let expected = vec![
            Finding::UtcDrift {
                local: spring.local,
                expected_utc: ts("2026-03-08T13:00Z"),
                observed_utc: ts("2026-03-08T14:00Z"),
                delta: SignedDuration::from_hours(1),
            },
            Finding::UtcDrift {
                local: fall.local,
                expected_utc: ts("2026-11-01T14:00Z"),
                observed_utc: ts("2026-11-01T13:00Z"),
                delta: SignedDuration::from_hours(-1),
            },
        ];
        for _ in 0..2 {
            assert_eq!(
                audit_series(&zone, DstPolicy::default(), &slots, &[], &[]).unwrap(),
                expected
            );
            slots.reverse();
        }
    }

    #[test]
    fn custom_half_hour_gap_is_half_open_and_skip_has_no_original() {
        let zone = validate_vtimezone(
            "BEGIN:VTIMEZONE\nTZID:Custom/Half\nBEGIN:DAYLIGHT\n\
             DTSTART:20260308T020000\nTZOFFSETFROM:+0100\nTZOFFSETTO:+0130\n\
             END:DAYLIGHT\nEND:VTIMEZONE\n",
            ts("2026-03-08T00:00Z")..ts("2026-03-09T00:00Z"),
        )
        .unwrap();
        let start = slot("2026-03-08T02:00", Some("2026-03-08T01:00Z"));
        let gap = slot("2026-03-08T02:15", Some("2026-03-08T01:15Z"));
        let shifted = ts("2026-03-08T01:15Z");
        let finding = Finding::Gap {
            local: gap.local,
            shifted_utc: shifted,
        };
        assert_eq!(
            audit_series(&zone, DstPolicy::default(), &[start, gap], &[shifted], &[]),
            Ok(vec![
                Finding::Gap {
                    local: start.local,
                    shifted_utc: ts("2026-03-08T01:00Z"),
                },
                finding,
            ])
        );
        let skip = DstPolicy {
            gap: GapPolicy::Skip,
            ..DstPolicy::default()
        };
        let end = slot("2026-03-08T02:30", Some("2026-03-08T01:00Z"));
        assert_eq!(
            audit_series(&zone, skip, &[gap, end], &[shifted], &[shifted]),
            Ok(vec![
                finding,
                Finding::UnexpectedStart {
                    local: gap.local,
                    observed_utc: shifted,
                },
                Finding::OrphanRecurrenceId(shifted),
                Finding::ExdateMismatch(shifted),
            ])
        );
    }

    #[test]
    fn fold_preserves_both_candidates_but_only_one_identity() {
        let zone = eastern();
        let slot = slot("2026-11-01T01:30", Some("2026-11-01T05:30Z"));
        let first = ts("2026-11-01T05:30Z");
        let second = ts("2026-11-01T06:30Z");
        let fold = Finding::Fold {
            local: slot.local,
            first_utc: first,
            second_utc: second,
        };
        assert_eq!(
            audit_series(&zone, DstPolicy::default(), &[slot], &[first], &[first]),
            Ok(vec![fold])
        );
        let later = DstPolicy {
            fold: FoldPolicy::Second,
            ..DstPolicy::default()
        };
        assert_eq!(
            audit_series(&zone, later, &[slot], &[second, first], &[first, second]),
            Ok(vec![
                fold,
                Finding::UtcDrift {
                    local: slot.local,
                    expected_utc: second,
                    observed_utc: first,
                    delta: SignedDuration::from_hours(-1),
                },
                Finding::OrphanRecurrenceId(first),
                Finding::ExdateMismatch(first),
            ])
        );
    }

    #[test]
    fn exceptions_match_unfiltered_originals_to_the_nanosecond() {
        let zone = eastern();
        let moved = ts("2026-03-09T13:00Z");
        let excluded = ts("2026-03-10T13:00Z");
        let late = ts("2026-03-10T13:00:00.000000001Z");
        let earlier = ts("2026-03-09T12:59:59.999999999Z");
        let slots = [
            slot("2026-03-09T09:00", None),
            slot("2026-03-10T09:00", None),
        ];
        assert_eq!(
            audit_series(
                &zone,
                DstPolicy::default(),
                &slots,
                &[late, moved, earlier],
                &[excluded, moved, late, late, excluded],
            ),
            Ok(vec![
                Finding::OrphanRecurrenceId(earlier),
                Finding::OrphanRecurrenceId(late),
                Finding::ExdateMismatch(late),
            ])
        );
    }

    #[test]
    fn missing_and_still_present_starts_are_distinct_from_drift() {
        let zone = eastern();
        let missing = slot("2026-03-09T09:00", None);
        let retained = slot("2026-03-10T09:00", Some("2026-03-10T13:00Z"));
        let excluded = ts("2026-03-10T13:00Z");
        assert_eq!(
            audit_series(
                &zone,
                DstPolicy::default(),
                &[missing, retained],
                &[],
                &[excluded]
            ),
            Ok(vec![
                Finding::MissingStart {
                    local: missing.local,
                    expected_utc: ts("2026-03-09T13:00Z"),
                },
                Finding::ExcludedStart(excluded),
            ])
        );
    }

    #[test]
    fn whole_day_shift_coalesces_like_the_expander() {
        let zone = resolve_timezone(
            "Pacific/Apia",
            None,
            ts("2011-12-29T00:00Z")..ts("2012-01-02T00:00Z"),
        )
        .unwrap();
        let skipped_day = slot("2011-12-30T09:00", Some("2011-12-30T19:00Z"));
        let next = slot("2011-12-31T09:00", None);
        assert_eq!(
            audit_series(&zone, DstPolicy::default(), &[skipped_day, next], &[], &[]),
            Ok(vec![Finding::Gap {
                local: skipped_day.local,
                shifted_utc: ts("2011-12-30T19:00Z"),
            }])
        );
    }

    #[test]
    fn incomplete_coverage_never_yields_partial_findings() {
        let end = ts("2026-11-01T06:00Z");
        let zone =
            resolve_timezone("America/New_York", None, ts("2026-11-01T04:00Z")..end).unwrap();
        let fold = slot("2026-11-01T01:30", Some("2026-11-01T05:30Z"));
        let missing = slot("2026-11-01T00:00", None);
        let outside = slot("2026-11-01T00:00", Some("2026-11-01T06:00Z"));
        let policy = DstPolicy::default();
        let error = Err(AuditError::Zone(ZoneError::OutOfRange));
        assert_eq!(
            audit_series(&zone, policy, &[missing, fold], &[], &[]),
            error
        );
        assert_eq!(audit_series(&zone, policy, &[outside], &[], &[]), error);
        assert_eq!(audit_series(&zone, policy, &[], &[end], &[]), error);
        assert_eq!(audit_series(&zone, policy, &[], &[], &[end]), error);
    }

    #[test]
    fn limits_precede_deduplication_and_duplicates_fail_closed() {
        let zone = eastern();
        let policy = DstPolicy::default();
        let original = slot("2026-03-09T09:00", None);
        let id = ts("2026-03-09T13:00Z");
        let too_many = vec![id; MAX_OCCURRENCES + 1];
        assert_eq!(
            audit_series(&zone, policy, &[original, original], &[], &[]),
            Err(AuditError::DuplicateWallTime(original.local))
        );
        assert_eq!(
            audit_series(&zone, policy, &[], &[id, id], &[]),
            Err(AuditError::DuplicateRecurrenceId(id))
        );
        let limit = Err(AuditError::InputLimit);
        assert_eq!(
            audit_series(
                &zone,
                policy,
                &vec![original; MAX_OCCURRENCES + 1],
                &[],
                &[]
            ),
            limit
        );
        assert_eq!(audit_series(&zone, policy, &[], &too_many, &[]), limit);
        assert_eq!(audit_series(&zone, policy, &[], &[], &too_many), limit);
        assert_eq!(
            audit_series(&zone, policy, &[original], &[], &vec![id; MAX_OCCURRENCES]),
            Ok(vec![])
        );
    }
}
