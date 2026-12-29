//! Merge decoded, single-instance RFC 5545 exceptions for one timed series.
//! The caller supplies the authenticated organizer's current master and scopes
//! replay state to that organizer and calendar. Persist [ReplayState::export]
//! atomically with the decision, including cancellations and orphan revisions.
//! After restart, use [ReplayState::rehydrate] before accepting more updates.
//! Floating times, DATE values and RANGE=THISANDFUTURE are outside this model.
#![forbid(unsafe_code)]

use crate::recurrence_dst::{
    resolve_local, DstPolicy, ExpansionError, Occurrence, Series, MAX_OCCURRENCES, MAX_WINDOW_DAYS,
};
use jiff::{civil::DateTime, tz::TimeZone, SignedDuration, Timestamp};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

const MAX_UID_BYTES: usize = 1024;

/// A UTC instant or a wall time with its resolved TZID. Absolute values never
/// round-trip through wall time, which would lose the side of a DST fold.
#[derive(Clone, Copy, Debug)]
pub enum EventTime<'a> {
    Utc(Timestamp),
    Zoned(DateTime, &'a TimeZone),
}

impl EventTime<'_> {
    fn resolve(self, policy: DstPolicy) -> Result<Timestamp, MergeError> {
        match self {
            Self::Utc(ts) => Ok(ts),
            Self::Zoned(local, zone) => resolve_local(zone, local, policy)
                .map_err(MergeError::Expansion)?
                .ok_or(MergeError::SkippedLocalTime),
        }
    }
}

#[derive(Debug)]
pub struct MeetingSeries<'a> {
    pub uid: &'a str,
    pub sequence: i32,
    pub dtstart: DateTime,
    pub zone: &'a TimeZone,
    pub duration: SignedDuration,
    /// Same supported RRULE subset and limits as [Series].
    pub rrule: &'a str,
    pub policy: DstPolicy,
    pub exdates: &'a [EventTime<'a>],
}

#[derive(Clone, Debug)]
pub struct Exception<'a> {
    pub uid: &'a str,
    /// Use zero for absent SEQUENCE.
    pub sequence: i32,
    /// The original DTSTART, even after multiple moves.
    pub recurrence_id: EventTime<'a>,
    /// None represents STATUS:CANCELLED. Otherwise supply DTSTART..DTEND.
    pub replacement: Option<Range<EventTime<'a>>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Revision {
    pub sequence: i32,
    pub replacement: Option<Range<Timestamp>>,
}

/// Latest accepted detached components, keyed by original UTC start.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayState {
    uid: String,
    master_sequence: i32,
    revisions: BTreeMap<Timestamp, Revision>,
}

/// Persist all rows with their header, preserving UTC nanoseconds. A list
/// keeps duplicate original starts detectable when reading back the rows.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplaySnapshot {
    pub uid: String,
    pub master_sequence: i32,
    pub revisions: Vec<(Timestamp, Revision)>,
}

impl ReplayState {
    pub fn revision(&self, recurrence_id: Timestamp) -> Option<&Revision> {
        self.revisions.get(&recurrence_id)
    }

    /// Export every retained revision in original start order, even when
    /// there are no visible occurrences in the last query window.
    pub fn export(&self) -> ReplaySnapshot {
        ReplaySnapshot {
            uid: self.uid.clone(),
            master_sequence: self.master_sequence,
            revisions: self
                .revisions
                .iter()
                .map(|(&id, r)| (id, r.clone()))
                .collect(),
        }
    }

    /// Restore a complete snapshot from the same organizer and calendar.
    /// On error, do not fall back to an empty history. The next merge checks
    /// the current master, recurrence membership and effective start collisions.
    pub fn rehydrate(snapshot: &ReplaySnapshot) -> Result<Self, MergeError> {
        validate_master(&snapshot.uid, snapshot.master_sequence)?;
        if snapshot.revisions.len() > MAX_OCCURRENCES {
            return Err(MergeError::Expansion(ExpansionError::ExceptionLimit));
        }
        let mut revisions = BTreeMap::new();
        for (id, revision) in &snapshot.revisions {
            if revision.sequence < snapshot.master_sequence {
                return Err(MergeError::InvalidSequence);
            }
            if revision.replacement.as_ref().is_some_and(Range::is_empty) {
                return Err(MergeError::Expansion(ExpansionError::InvalidDuration));
            }
            if revisions.insert(*id, revision.clone()).is_some() {
                return Err(MergeError::Expansion(ExpansionError::DuplicateOverride));
            }
        }
        let state = Self {
            uid: snapshot.uid.clone(),
            master_sequence: snapshot.master_sequence,
            revisions,
        };
        // Every persisted ID and move destination must fit in one scan.
        if let Some((&first, _)) = state.revisions.first_key_value() {
            let scan = state.scan_window(first..first)?;
            if scan.end.duration_since(scan.start)
                > SignedDuration::from_hours(MAX_WINDOW_DAYS * 24)
            {
                return Err(MergeError::Expansion(ExpansionError::InvalidWindow));
            }
        }
        Ok(state)
    }

    fn scan_window(&self, mut scan: Range<Timestamp>) -> Result<Range<Timestamp>, MergeError> {
        for (&id, revision) in &self.revisions {
            include(&mut scan, id)?;
            if let Some(span) = &revision.replacement {
                include(&mut scan, span.start)?;
            }
        }
        Ok(scan)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct MergeResult {
    pub occurrences: Vec<Occurrence>,
    pub state: ReplayState,
    /// IDs absent from the unfiltered recurrence set, sorted in UTC order.
    /// Look up each revision in state to distinguish cancellations from moves.
    pub orphaned_exceptions: Vec<Timestamp>,
    pub orphaned_exdates: Vec<Timestamp>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MergeError {
    InvalidUid,
    UidMismatch,
    InvalidSequence,
    StaleMaster,
    ConflictingRevision {
        recurrence_id: Timestamp,
        sequence: i32,
    },
    DuplicateStart(Timestamp),
    SkippedLocalTime,
    Expansion(ExpansionError),
}

fn validate_master(uid: &str, sequence: i32) -> Result<(), MergeError> {
    if uid.len() > MAX_UID_BYTES || uid.trim().is_empty() || uid.chars().any(char::is_control) {
        return Err(MergeError::InvalidUid);
    }
    if sequence < 0 {
        return Err(MergeError::InvalidSequence);
    }
    Ok(())
}

impl MeetingSeries<'_> {
    /// Apply a batch in SEQUENCE order per original instant. Older revisions
    /// are ignored, identical replays are harmless, and contradictory payloads
    /// at the same revision fail the entire batch. The master is a lower bound
    /// (a detached component may share its SEQUENCE).
    ///
    /// The half-open window filters effective intervals only. The window,
    /// EXDATEs, original IDs and move destinations must fit in one bounded
    /// [Series::expand] scan. Each list and retained state is independently
    /// capped at [MAX_OCCURRENCES]. No partial state is returned on failure.
    pub fn merge(
        &self,
        previous: Option<&ReplayState>,
        updates: &[Exception<'_>],
        window: Range<Timestamp>,
        limit: usize,
    ) -> Result<MergeResult, MergeError> {
        validate_master(self.uid, self.sequence)?;
        if updates.len() > MAX_OCCURRENCES || self.exdates.len() > MAX_OCCURRENCES {
            return Err(MergeError::Expansion(ExpansionError::ExceptionLimit));
        }
        if window.is_empty() {
            return Err(MergeError::Expansion(ExpansionError::InvalidWindow));
        }
        if !(1..=MAX_OCCURRENCES).contains(&limit) {
            return Err(MergeError::Expansion(ExpansionError::OccurrenceLimit));
        }

        let state = self.reconcile(previous, updates)?;
        let mut excluded = self
            .exdates
            .iter()
            .map(|date| date.resolve(self.policy))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let mut scan = state.scan_window(window.clone())?;
        for &id in &excluded {
            include(&mut scan, id)?;
        }

        // Expand before applying EXDATE or moves. This preserves COUNT and
        // verifies membership even for a cancellation outside the query.
        let originals = Series {
            dtstart: self.dtstart,
            zone: self.zone,
            duration: self.duration,
            rrule: self.rrule,
            policy: self.policy,
            exdates: &[],
            overrides: &[],
        }
        .expand(scan, MAX_OCCURRENCES)
        .map_err(MergeError::Expansion)?;

        let mut unmatched: BTreeSet<_> = state.revisions.keys().copied().collect();
        let mut starts = BTreeSet::new();
        let mut occurrences = Vec::new();
        for mut event in originals {
            let id = event.recurrence_id;
            let is_excluded = excluded.remove(&id);
            if let Some(revision) = state.revision(id) {
                unmatched.remove(&id);
                let Some(span) = &revision.replacement else {
                    continue;
                };
                event.start = span.start;
                event.end = span.end;
                event.overridden = true;
            } else if is_excluded {
                continue;
            }

            // Check final starts so swaps and moves into vacated slots work.
            if !starts.insert(event.start) {
                return Err(MergeError::DuplicateStart(event.start));
            }
            if event.start < window.end && event.end > window.start {
                if occurrences.len() >= limit {
                    return Err(MergeError::Expansion(ExpansionError::OccurrenceLimit));
                }
                occurrences.push(event);
            }
        }
        occurrences.sort_unstable_by_key(|event| event.start);
        Ok(MergeResult {
            occurrences,
            state,
            orphaned_exceptions: unmatched.into_iter().collect(),
            orphaned_exdates: excluded.into_iter().collect(),
        })
    }

    fn reconcile(
        &self,
        previous: Option<&ReplayState>,
        updates: &[Exception<'_>],
    ) -> Result<ReplayState, MergeError> {
        let mut revisions = BTreeMap::new();
        if let Some(last) = previous {
            if last.uid != self.uid {
                return Err(MergeError::UidMismatch);
            }
            if last.master_sequence > self.sequence {
                return Err(MergeError::StaleMaster);
            }
            revisions = last.revisions.clone();
            revisions.retain(|_, r| r.sequence >= self.sequence);
        }

        // Sorting also exposes conflicting duplicates when a newer update
        // appears first in the same batch.
        let mut batch = Vec::with_capacity(updates.len());
        for update in updates {
            if update.uid != self.uid {
                return Err(MergeError::UidMismatch);
            }
            if update.sequence < 0 {
                return Err(MergeError::InvalidSequence);
            }
            let id = update.recurrence_id.resolve(self.policy)?;
            let replacement = if let Some(span) = &update.replacement {
                let range = span.start.resolve(self.policy)?..span.end.resolve(self.policy)?;
                if range.is_empty() {
                    return Err(MergeError::Expansion(ExpansionError::InvalidDuration));
                }
                Some(range)
            } else {
                None
            };
            if update.sequence >= self.sequence {
                batch.push((
                    id,
                    Revision {
                        sequence: update.sequence,
                        replacement,
                    },
                ));
            }
        }
        batch.sort_unstable_by_key(|(id, revision)| (*id, revision.sequence));
        for pair in batch.windows(2) {
            let (id, first) = &pair[0];
            let (next_id, next) = &pair[1];
            if id == next_id && first.sequence == next.sequence && first != next {
                return Err(MergeError::ConflictingRevision {
                    recurrence_id: *id,
                    sequence: first.sequence,
                });
            }
        }
        for (id, revision) in batch {
            if let Some(current) = revisions.get(&id) {
                if revision.sequence == current.sequence && revision != *current {
                    return Err(MergeError::ConflictingRevision {
                        recurrence_id: id,
                        sequence: revision.sequence,
                    });
                }
                if revision.sequence <= current.sequence {
                    continue;
                }
            } else if revisions.len() >= MAX_OCCURRENCES {
                return Err(MergeError::Expansion(ExpansionError::ExceptionLimit));
            }
            revisions.insert(id, revision);
        }
        Ok(ReplayState {
            uid: self.uid.to_owned(),
            master_sequence: self.sequence,
            revisions,
        })
    }
}

/// Include an exact instant in a half-open scan without rounding to seconds.
fn include(scan: &mut Range<Timestamp>, instant: Timestamp) -> Result<(), MergeError> {
    scan.start = scan.start.min(instant);
    if instant >= scan.end {
        scan.end = instant
            .checked_add(SignedDuration::from_nanos(1))
            .map_err(|_| MergeError::Expansion(ExpansionError::OutOfRange))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recurrence_dst::{FoldPolicy, GapPolicy};
    use EventTime::{Utc, Zoned};
    use MergeError::Expansion;

    static UTC: TimeZone = TimeZone::UTC;
    const UID: &str = "Series@example.org";
    const FIRST: &str = "2026-06-01T09:00Z";
    const SECOND: &str = "2026-06-02T09:00Z";
    const THIRD: &str = "2026-06-03T09:00Z";

    fn ts(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    fn window() -> Range<Timestamp> {
        ts("2026-06-01T00:00Z")..ts("2026-06-05T00:00Z")
    }

    fn master<'a>() -> MeetingSeries<'a> {
        MeetingSeries {
            uid: UID,
            sequence: 2,
            dtstart: "2026-06-01T09:00".parse().unwrap(),
            zone: &UTC,
            duration: SignedDuration::from_hours(1),
            rrule: "FREQ=DAILY;COUNT=3",
            policy: DstPolicy::default(),
            exdates: &[],
        }
    }

    fn cancel<'a>(id: &str, sequence: i32) -> Exception<'a> {
        Exception {
            uid: UID,
            sequence,
            recurrence_id: Utc(ts(id)),
            replacement: None,
        }
    }

    fn moved<'a>(id: &str, sequence: i32, start: &str, end: &str) -> Exception<'a> {
        Exception {
            replacement: Some(Utc(ts(start))..Utc(ts(end))),
            ..cancel(id, sequence)
        }
    }

    #[test]
    fn restart_retains_moves_cancellations_orphans_and_replay_fences() -> Result<(), MergeError> {
        let orphan = "2026-06-04T09:00:00.000000001Z";
        let changes = [
            cancel(orphan, 5),
            moved(SECOND, 2, "2026-06-02T10:00:00.123456789Z", THIRD),
            cancel(FIRST, 4),
        ];
        let prior = master().merge(None, &changes, window(), 3)?;
        let mut snapshot = prior.state.export();
        assert_eq!(snapshot.uid, UID);
        assert_eq!(snapshot.master_sequence, 2);
        assert_eq!(
            snapshot
                .revisions
                .iter()
                .map(|(id, _)| *id)
                .collect::<Vec<_>>(),
            [ts(FIRST), ts(SECOND), ts(orphan)]
        );
        snapshot.revisions.reverse();
        let restored = ReplayState::rehydrate(&snapshot)?;
        let stale = [
            moved(FIRST, 3, SECOND, THIRD),
            moved(orphan, 4, FIRST, SECOND),
        ];
        assert_eq!(master().merge(Some(&restored), &stale, window(), 3)?, prior);
        assert_eq!(
            master().merge(Some(&restored), &[cancel(SECOND, 2)], window(), 3),
            Err(MergeError::ConflictingRevision {
                recurrence_id: ts(SECOND),
                sequence: 2,
            })
        );
        Ok(())
    }

    #[test]
    fn rehydration_rejects_invalid_headers_and_rows() -> Result<(), MergeError> {
        let empty = master().merge(None, &[], window(), 3)?.state;
        let mut snapshot = empty.export();
        assert_eq!(ReplayState::rehydrate(&snapshot)?, empty);
        for uid in [" ", "a\nb", &"x".repeat(MAX_UID_BYTES + 1)] {
            snapshot.uid = uid.to_owned();
            assert_eq!(
                ReplayState::rehydrate(&snapshot),
                Err(MergeError::InvalidUid)
            );
        }
        snapshot.uid = UID.to_owned();
        snapshot.master_sequence = -1;
        assert_eq!(
            ReplayState::rehydrate(&snapshot),
            Err(MergeError::InvalidSequence)
        );
        snapshot.master_sequence = 2;
        let row = (
            ts(FIRST),
            Revision {
                sequence: 2,
                replacement: None,
            },
        );
        snapshot.revisions = vec![row; MAX_OCCURRENCES + 1];
        assert_eq!(
            ReplayState::rehydrate(&snapshot),
            Err(Expansion(ExpansionError::ExceptionLimit))
        );
        snapshot.revisions.truncate(2);
        assert_eq!(
            ReplayState::rehydrate(&snapshot),
            Err(Expansion(ExpansionError::DuplicateOverride))
        );
        let mut restore = |id, sequence, replacement| {
            snapshot.revisions = vec![(
                id,
                Revision {
                    sequence,
                    replacement,
                },
            )];
            ReplayState::rehydrate(&snapshot)
        };
        assert_eq!(
            restore(ts(FIRST), 1, None),
            Err(MergeError::InvalidSequence)
        );
        for end in [FIRST, SECOND] {
            assert_eq!(
                restore(ts(FIRST), 2, Some(ts(SECOND)..ts(end))),
                Err(Expansion(ExpansionError::InvalidDuration))
            );
        }
        let far = ts("2050-01-01T00:00Z")..Timestamp::MAX;
        assert_eq!(
            restore(ts(FIRST), 2, Some(far)),
            Err(Expansion(ExpansionError::InvalidWindow))
        );
        assert_eq!(
            restore(Timestamp::MAX, 2, None),
            Err(Expansion(ExpansionError::OutOfRange))
        );
        Ok(())
    }

    #[test]
    fn detached_move_wins_over_exdate_and_preserves_original_identity_and_count() {
        let dates = [Utc(ts(FIRST)), Utc(ts(FIRST)), Utc(ts(SECOND))];
        let series = MeetingSeries {
            exdates: &dates,
            ..master()
        };
        let result = series
            .merge(
                None,
                &[
                    moved(FIRST, 2, SECOND, "2026-06-02T09:25Z"),
                    cancel(THIRD, 3),
                ],
                window(),
                1,
            )
            .unwrap();
        assert_eq!(
            result.occurrences,
            [Occurrence {
                recurrence_id: ts(FIRST),
                start: ts(SECOND),
                end: ts("2026-06-02T09:25Z"),
                overridden: true,
            }]
        );
        assert!(result.orphaned_exdates.is_empty());
        assert!(result.orphaned_exceptions.is_empty());
    }

    #[test]
    fn both_window_edges_use_the_effective_half_open_intervals() {
        let changes = [
            moved(FIRST, 3, "2026-06-02T11:00Z", "2026-06-02T12:00Z"),
            moved(SECOND, 3, "2026-06-04T12:00Z", "2026-06-04T13:00Z"),
            moved(THIRD, 3, "2026-06-02T07:00Z", "2026-06-02T08:30Z"),
        ];
        let query = ts("2026-06-02T08:00Z")..ts("2026-06-02T12:00Z");
        let result = master().merge(None, &changes, query, 2).unwrap();
        assert_eq!(result.occurrences.len(), 2);
        assert_eq!(result.occurrences[0].recurrence_id, ts(THIRD));
        assert_eq!(result.occurrences[1].recurrence_id, ts(FIRST));
        assert!(result.orphaned_exceptions.is_empty());
        let between = ts("2026-06-02T08:30Z")..ts("2026-06-02T11:00Z");
        let empty = master()
            .merge(Some(&result.state), &[], between, 1)
            .unwrap();
        assert!(empty.occurrences.is_empty());
    }

    #[test]
    fn cancellation_survives_out_of_order_delivery_and_replay_until_a_newer_move() {
        let old = moved(FIRST, 3, "2026-06-01T13:00Z", "2026-06-01T14:00Z");
        let mut batch = [
            cancel(FIRST, 4),
            old.clone(),
            cancel(SECOND, 1),
            cancel(THIRD, 2),
        ];
        let result = master().merge(None, &batch, window(), 1).unwrap();
        assert_eq!(result.occurrences[0].start, ts(SECOND));
        assert!(!result.occurrences[0].overridden);
        assert_eq!(
            result.state.revision(ts(FIRST)),
            Some(&Revision {
                sequence: 4,
                replacement: None,
            })
        );
        batch.reverse();
        assert_eq!(master().merge(None, &batch, window(), 1).unwrap(), result);
        assert_eq!(
            master()
                .merge(Some(&result.state), &batch, window(), 1)
                .unwrap(),
            result
        );
        let newer = Exception { sequence: 5, ..old };
        let reopened = master()
            .merge(Some(&result.state), &[newer], window(), 2)
            .unwrap();
        assert_eq!(reopened.occurrences[0].start, ts("2026-06-01T13:00Z"));
        assert_eq!(reopened.occurrences[1].start, ts(SECOND));
    }

    #[test]
    fn equal_sequence_conflicts_are_atomic_even_when_a_newer_revision_arrives_first() {
        let change = moved(FIRST, 3, SECOND, THIRD);
        let conflict = Err(MergeError::ConflictingRevision {
            recurrence_id: ts(FIRST),
            sequence: 3,
        });
        let batch = [cancel(FIRST, 4), change.clone(), cancel(FIRST, 3)];
        assert_eq!(master().merge(None, &batch, window(), 3), conflict);
        let prior = master()
            .merge(None, &[cancel(FIRST, 3)], window(), 3)
            .unwrap();
        assert_eq!(
            master().merge(Some(&prior.state), &[change], window(), 3),
            conflict
        );
        assert_eq!(
            master()
                .merge(Some(&prior.state), &[], window(), 3)
                .unwrap(),
            prior
        );
    }

    #[test]
    fn retained_revision_cannot_mask_a_conflict_in_the_incoming_batch() -> Result<(), MergeError> {
        let prior = master().merge(None, &[cancel(FIRST, 4)], window(), 3)?;
        let stale = [cancel(FIRST, 3), cancel(FIRST, 3)];
        assert_eq!(
            master().merge(Some(&prior.state), &stale, window(), 3)?,
            prior
        );

        let batch = [
            cancel(SECOND, 5),
            moved(FIRST, 3, SECOND, THIRD),
            cancel(FIRST, 3),
        ];
        assert_eq!(
            master().merge(Some(&prior.state), &batch, window(), 3),
            Err(MergeError::ConflictingRevision {
                recurrence_id: ts(FIRST),
                sequence: 3,
            })
        );
        Ok(())
    }

    #[test]
    fn advancing_the_master_retires_only_older_revisions_and_blocks_rollback() {
        let prior = master()
            .merge(None, &[cancel(FIRST, 2), cancel(SECOND, 4)], window(), 3)
            .unwrap();
        let next = MeetingSeries {
            sequence: 3,
            ..master()
        }
        .merge(Some(&prior.state), &[cancel(FIRST, 2)], window(), 2)
        .unwrap();
        assert!(next.state.revision(ts(FIRST)).is_none());
        assert_eq!(next.occurrences[0].start, ts(FIRST));
        assert_eq!(next.occurrences[1].start, ts(THIRD));
        let restored = ReplayState::rehydrate(&next.state.export()).unwrap();
        assert_eq!(
            master().merge(Some(&restored), &[], window(), 3),
            Err(MergeError::StaleMaster)
        );
    }

    #[test]
    fn collisions_use_final_starts_including_outside_the_window_and_allow_swaps() {
        let to_second = moved(FIRST, 3, SECOND, "2026-06-02T09:20Z");
        let other = moved(THIRD, 3, SECOND, "2026-06-02T10:00Z");
        let collision = Err(MergeError::DuplicateStart(ts(SECOND)));
        let first_only = ts(FIRST)..ts(SECOND);
        assert_eq!(
            master().merge(None, std::slice::from_ref(&to_second), first_only, 1),
            collision
        );
        assert_eq!(
            master().merge(
                None,
                &[to_second.clone(), cancel(SECOND, 3), other],
                window(),
                3
            ),
            collision
        );
        let swap = [to_second, moved(SECOND, 3, FIRST, "2026-06-01T10:00Z")];
        let result = master().merge(None, &swap, window(), 3).unwrap();
        assert_eq!(result.occurrences[0].recurrence_id, ts(SECOND));
        assert_eq!(result.occurrences[1].recurrence_id, ts(FIRST));
    }

    #[test]
    fn orphaned_moves_cancellations_and_exdates_are_sorted_and_never_create_slots() {
        let fourth = "2026-06-04T09:00Z";
        let wrong_time = "2026-06-02T09:00:01Z";
        let dates = [Utc(ts(fourth)), Utc(ts(fourth))];
        let series = MeetingSeries {
            exdates: &dates,
            ..master()
        };
        let changes = [moved(fourth, 3, FIRST, SECOND), cancel(wrong_time, 4)];
        let result = series.merge(None, &changes, window(), 3).unwrap();
        assert_eq!(result.orphaned_exceptions, [ts(wrong_time), ts(fourth)]);
        assert_eq!(result.orphaned_exdates, [ts(fourth)]);
        assert_eq!(result.state.revision(ts(wrong_time)).unwrap().sequence, 4);
        assert_eq!(result.occurrences.len(), 3);
        assert!(result.occurrences.iter().all(|e| !e.overridden));
    }

    #[test]
    fn zoned_and_utc_inputs_agree_without_aliasing_the_other_fold() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let local = "2026-11-01T01:30".parse().unwrap();
        let first = ts("2026-11-01T05:30Z");
        let second = ts("2026-11-01T06:30Z");
        let day = ts("2026-11-01T00:00Z")..ts("2026-11-02T00:00Z");
        for (fold, id, other) in [
            (FoldPolicy::First, first, second),
            (FoldPolicy::Second, second, first),
        ] {
            let dates = [Utc(other)];
            let mut series = MeetingSeries {
                dtstart: local,
                zone: &ny,
                rrule: "FREQ=DAILY;COUNT=1",
                exdates: &dates,
                ..master()
            };
            series.policy.fold = fold;
            let wrong = Exception {
                recurrence_id: Utc(other),
                ..cancel(FIRST, 2)
            };
            let result = series.merge(None, &[wrong], day.clone(), 1).unwrap();
            assert_eq!(result.occurrences[0].start, id);
            assert_eq!(result.orphaned_exceptions, [other]);
            assert_eq!(result.orphaned_exdates, [other]);

            let local_dates = [Zoned(local, &ny)];
            series.exdates = &local_dates;
            assert!(series
                .merge(None, &[], day.clone(), 1)
                .unwrap()
                .occurrences
                .is_empty());
            let local_move = Exception {
                recurrence_id: Zoned(local, &ny),
                replacement: Some(
                    Zoned("2026-11-01T02:00".parse().unwrap(), &ny)
                        ..Zoned("2026-11-01T03:00".parse().unwrap(), &ny),
                ),
                ..cancel(FIRST, 3)
            };
            let absolute_move = Exception {
                recurrence_id: Utc(id),
                ..moved(FIRST, 3, "2026-11-01T07:00Z", "2026-11-01T08:00Z")
            };
            let result = series
                .merge(None, &[local_move, absolute_move], day.clone(), 1)
                .unwrap();
            assert_eq!(result.occurrences[0].recurrence_id, id);
            assert_eq!(result.occurrences[0].start, ts("2026-11-01T07:00Z"));
        }
    }

    #[test]
    fn gap_inputs_follow_master_policy_and_never_fall_back_to_utc() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let local = "2026-03-08T02:30".parse().unwrap();
        let day = ts("2026-03-08T00:00Z")..ts("2026-03-09T00:00Z");
        let mut series = MeetingSeries {
            dtstart: local,
            zone: &ny,
            ..master()
        };
        let changes = [Exception {
            recurrence_id: Zoned(local, &ny),
            ..cancel(FIRST, 2)
        }];
        let result = series.merge(None, &changes, day.clone(), 1).unwrap();
        assert!(result.occurrences.is_empty());
        assert!(result.orphaned_exceptions.is_empty());
        assert!(result.state.revision(ts("2026-03-08T07:30Z")).is_some());
        series.policy.gap = GapPolicy::Skip;
        assert_eq!(
            series.merge(None, &changes, day, 1),
            Err(MergeError::SkippedLocalTime)
        );
    }

    #[test]
    fn invalid_identity_sequence_and_intervals_fail_closed() {
        let prior = master().merge(None, &[], window(), 3).unwrap();
        let other_uid = "series@example.org";
        let other = MeetingSeries {
            uid: other_uid,
            ..master()
        };
        assert_eq!(
            other.merge(Some(&prior.state), &[], window(), 3),
            Err(MergeError::UidMismatch)
        );
        let wrong = Exception {
            uid: other_uid,
            ..cancel(FIRST, 3)
        };
        assert_eq!(
            master().merge(None, &[wrong], window(), 3),
            Err(MergeError::UidMismatch)
        );
        for uid in [" ", "a\nb", &"x".repeat(MAX_UID_BYTES + 1)] {
            let bad = MeetingSeries { uid, ..master() };
            assert_eq!(
                bad.merge(None, &[], window(), 3),
                Err(MergeError::InvalidUid)
            );
        }
        let negative = MeetingSeries {
            sequence: -1,
            ..master()
        };
        assert_eq!(
            negative.merge(None, &[], window(), 3),
            Err(MergeError::InvalidSequence)
        );
        assert_eq!(
            master().merge(None, &[cancel(FIRST, -1)], window(), 3),
            Err(MergeError::InvalidSequence)
        );
        for end in [FIRST, SECOND] {
            let invalid = moved(FIRST, 3, SECOND, end);
            assert_eq!(
                master().merge(None, &[invalid], window(), 3),
                Err(Expansion(ExpansionError::InvalidDuration))
            );
        }
    }

    #[test]
    fn bounds_apply_before_deduplication_and_across_calls() {
        let too_many = Err(Expansion(ExpansionError::ExceptionLimit));
        let dates = vec![Utc(ts(FIRST)); MAX_OCCURRENCES + 1];
        let series = MeetingSeries {
            exdates: &dates,
            ..master()
        };
        assert_eq!(series.merge(None, &[], window(), 3), too_many);
        let changes = vec![cancel(FIRST, 2); MAX_OCCURRENCES + 1];
        assert_eq!(master().merge(None, &changes, window(), 3), too_many);
        let mut full = Vec::new();
        for seconds in 0..MAX_OCCURRENCES {
            let id = ts(FIRST)
                .checked_add(SignedDuration::from_secs(seconds as i64))
                .unwrap();
            full.push(Exception {
                recurrence_id: Utc(id),
                ..cancel(FIRST, 2)
            });
        }
        let prior = master().merge(None, &full, window(), 3).unwrap();
        assert_eq!(
            ReplayState::rehydrate(&prior.state.export()).unwrap(),
            prior.state
        );
        assert_eq!(
            master().merge(Some(&prior.state), &[cancel(SECOND, 3)], window(), 3),
            too_many
        );
    }

    #[test]
    fn invalid_window_limit_or_unverifiable_membership_never_returns_partial_data() {
        for limit in [0, 2, MAX_OCCURRENCES + 1] {
            assert_eq!(
                master().merge(None, &[], window(), limit),
                Err(Expansion(ExpansionError::OccurrenceLimit))
            );
        }
        let empty = ts(SECOND)..ts(SECOND);
        assert_eq!(
            master().merge(None, &[cancel(FIRST, 2)], empty, 3),
            Err(Expansion(ExpansionError::InvalidWindow))
        );
        let far = cancel("2050-01-01T00:00Z", 3);
        assert_eq!(
            master().merge(None, &[far], window(), 3),
            Err(Expansion(ExpansionError::InvalidWindow))
        );
        let extreme = Exception {
            recurrence_id: Utc(Timestamp::MAX),
            ..cancel(FIRST, 3)
        };
        assert_eq!(
            master().merge(None, &[extreme], window(), 3),
            Err(Expansion(ExpansionError::OutOfRange))
        );
    }
}
