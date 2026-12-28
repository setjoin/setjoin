//! EX13-16 (#1564). Check one recurring meeting against the live EWS migration
//! fence. Resolve the holder, grant, checkpoint and component provenance on the
//! server. Repeat under the commit lock on every attempt, including retries.
//! This check neither verifies cutover signatures nor journals a write.

use crate::delegate_booking_audit::Actor;
use crate::freebusy_cache_guard::CalendarScope;
use crate::ical_uid_dedup::MAX_UID_BYTES;
use crate::recurrence_dst::MAX_OCCURRENCES;
use jiff::Timestamp;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub calendar: CalendarScope,
    pub company_id: i64,
}

/// Retain the version observed when preparing the write. The checkpoint
/// digest also changes on journal appends within a single fence epoch.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Version {
    pub scope: Scope,
    pub run_id: i64,
    pub holder_id: i64,
    pub fence_epoch: u64,
    pub authority_epoch: u64,
    pub checkpoint_digest: [u8; 32],
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Writer {
    Exchange,
    Setjoin,
}

/// Exchange owns production writes before cutover and after rollback.
/// Both the source freeze and the target freeze close both write paths.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Authority {
    Frozen,
    Writable(Writer),
}

/// Fresh, independently verified write grant for the holder and this UID.
/// Expiry and revocation are the first unusable UTC instants.
#[derive(Clone, Copy)]
pub struct Fence<'a> {
    pub version: Version,
    pub uid: &'a str,
    pub authority: Authority,
    pub valid_from: Timestamp,
    pub expires_at: Timestamp,
    pub revoked_at: Option<Timestamp>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SeriesKey<'a> {
    pub scope: Scope,
    pub uid: &'a str,
}

#[derive(Clone, Copy)]
pub struct Instance<'a> {
    pub master: SeriesKey<'a>,
    /// Original scheduled UTC instant, even after a move.
    pub original_start: Timestamp,
}

pub struct Detached<'a> {
    pub recurrence_id: Instance<'a>,
    /// None means a detached cancellation. Keep it distinct from an EXDATE.
    pub replacement: Option<Range<Timestamp>>,
}

/// Complete expansion for the same reconciliation window on both sides.
/// Supply original starts before exclusions and moves. Preserve duplicates.
#[derive(Clone, Copy)]
pub struct Series<'a> {
    pub master: SeriesKey<'a>,
    pub original_starts: &'a [Timestamp],
    pub exdates: &'a [Instance<'a>],
    pub detached: &'a [Detached<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    Fenced,
    InvalidSeries,
    FidelityMismatch,
}

impl Fence<'_> {
    fn check(
        &self,
        actor: Actor,
        expected: Version,
        writer: Writer,
        now: Timestamp,
    ) -> Result<(), Denial> {
        let version = self.version;
        let calendar = version.scope.calendar;
        if calendar.tenant_id <= 0
            || calendar.owner_mailbox_id <= 0
            || calendar.calendar_id <= 0
            || version.scope.company_id <= 0
            || version.run_id <= 0
            || version.holder_id <= 0
            || actor.tenant_id != calendar.tenant_id
            || actor.actor_id != version.holder_id
            || expected.scope != version.scope
            || expected.holder_id != version.holder_id
            || expected.run_id != version.run_id
            || self.valid_from < Timestamp::UNIX_EPOCH
            || !(self.valid_from..self.expires_at).contains(&now)
            || self.revoked_at.is_some_and(|at| now >= at)
        {
            return Err(Denial::AccessDenied);
        }
        if version.fence_epoch == 0
            || version.authority_epoch == 0
            || version.checkpoint_digest == [0; 32]
            || version != expected
            || self.authority != Authority::Writable(writer)
        {
            return Err(Denial::Fenced);
        }
        Ok(())
    }
}

#[derive(Eq, PartialEq)]
struct Index {
    starts: BTreeSet<Timestamp>,
    exdates: BTreeSet<Timestamp>,
    detached: BTreeMap<Timestamp, Option<Range<Timestamp>>>,
}

// Gregorian year 0001 through Jiff's upper bound in year 9999.
const FIRST_DATE: Timestamp = Timestamp::constant(-62_135_596_800, 0);

impl Series<'_> {
    fn check_binding(self, key: SeriesKey<'_>) -> Result<(), Denial> {
        if self.original_starts.is_empty()
            || self.original_starts.len() > MAX_OCCURRENCES
            || self.exdates.len() > MAX_OCCURRENCES
            || self.detached.len() > MAX_OCCURRENCES
        {
            return Err(Denial::InvalidSeries);
        }
        if self.master != key
            || self.exdates.iter().any(|date| date.master != key)
            || self
                .detached
                .iter()
                .any(|row| row.recurrence_id.master != key)
        {
            return Err(Denial::AccessDenied);
        }
        Ok(())
    }

    fn index(self) -> Result<Index, Denial> {
        let mut starts = BTreeSet::new();
        for &start in self.original_starts {
            if start < FIRST_DATE || !starts.insert(start) {
                return Err(Denial::InvalidSeries);
            }
        }
        let mut exdates = BTreeSet::new();
        for date in self.exdates {
            if !starts.contains(&date.original_start) || !exdates.insert(date.original_start) {
                return Err(Denial::InvalidSeries);
            }
        }
        let mut detached = BTreeMap::new();
        for row in self.detached {
            let id = row.recurrence_id.original_start;
            // The EWS migration evidence requires disjoint exception lists.
            if !starts.contains(&id) || exdates.contains(&id) {
                return Err(Denial::InvalidSeries);
            }
            if let Some(span) = &row.replacement {
                if span.is_empty() || span.start < FIRST_DATE {
                    return Err(Denial::InvalidSeries);
                }
            }
            if detached.insert(id, row.replacement.clone()).is_some() {
                return Err(Denial::InvalidSeries);
            }
        }
        // Check final destinations together so two moves may swap slots.
        let mut effective = BTreeSet::new();
        for &start in starts.difference(&exdates) {
            let destination = match detached.get(&start) {
                Some(Some(span)) => span.start,
                Some(None) => continue,
                None => start,
            };
            if !effective.insert(destination) {
                return Err(Denial::InvalidSeries);
            }
        }
        Ok(Index {
            starts,
            exdates,
            detached,
        })
    }
}

/// Supply None for missing, ambiguous or incomplete reads. Bind both decoded
/// masters to the authorized UID byte for byte. Success covers only this
/// comparison and still requires the mailbox fence and transactional journal.
pub fn check_write(
    actor: Actor,
    live: Option<Fence<'_>>,
    expected: Version,
    writer: Writer,
    source: Option<Series<'_>>,
    target: Option<Series<'_>>,
    now: Timestamp,
) -> Result<(), Denial> {
    let fence = live.ok_or(Denial::AccessDenied)?;
    fence.check(actor, expected, writer, now)?;
    let uid = fence.uid;
    if uid.is_empty()
        || uid.len() > MAX_UID_BYTES
        || uid.trim() != uid
        || uid.chars().any(char::is_control)
    {
        return Err(Denial::InvalidSeries);
    }
    let key = SeriesKey {
        scope: fence.version.scope,
        uid,
    };
    let source = source.ok_or(Denial::AccessDenied)?;
    let target = target.ok_or(Denial::AccessDenied)?;
    source.check_binding(key)?;
    target.check_binding(key)?;
    if source.index()? != target.index()? {
        return Err(Denial::FidelityMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::{AccessDenied, Fenced, FidelityMismatch, InvalidSeries};
    use Writer::{Exchange, Setjoin};

    const ACTOR: Actor = Actor {
        tenant_id: 1,
        actor_id: 2,
    };
    const CALENDAR: CalendarScope = CalendarScope {
        tenant_id: ACTOR.tenant_id,
        owner_mailbox_id: 3,
        calendar_id: 4,
    };
    const SCOPE: Scope = Scope {
        calendar: CALENDAR,
        company_id: 5,
    };
    const KEY: SeriesKey<'static> = SeriesKey {
        scope: SCOPE,
        uid: "Planning-é@example.org",
    };
    const VERSION: Version = Version {
        scope: SCOPE,
        holder_id: ACTOR.actor_id,
        run_id: 6,
        fence_epoch: 7,
        authority_epoch: 8,
        checkpoint_digest: [9; 32],
    };
    const NOW: Timestamp = Timestamp::constant(1_800_000_000, 0);
    const NEXT: Timestamp = Timestamp::constant(1_800_000_000, 1);
    const FENCE: Fence<'static> = Fence {
        version: VERSION,
        uid: KEY.uid,
        authority: Authority::Writable(Setjoin),
        valid_from: NOW,
        expires_at: Timestamp::constant(1_800_003_600, 0),
        revoked_at: None,
    };
    const A: Timestamp = Timestamp::constant(1_810_000_000, 0);
    const B: Timestamp = Timestamp::constant(1_810_086_400, 0);
    const C: Timestamp = Timestamp::constant(1_810_172_800, 0);
    const D: Timestamp = Timestamp::constant(1_810_259_200, 0);
    const SERIES: Series<'static> = Series {
        master: KEY,
        original_starts: &[A, B, C],
        exdates: &[],
        detached: &[],
    };

    const fn instance(original_start: Timestamp) -> Instance<'static> {
        Instance {
            master: KEY,
            original_start,
        }
    }

    fn change(start: Timestamp, replacement: Option<Range<Timestamp>>) -> Detached<'static> {
        Detached {
            recurrence_id: instance(start),
            replacement,
        }
    }

    fn excluding<'a>(exdates: &'a [Instance<'a>]) -> Series<'a> {
        Series { exdates, ..SERIES }
    }

    fn edited<'a>(detached: &'a [Detached<'a>]) -> Series<'a> {
        Series { detached, ..SERIES }
    }

    fn compare(source: Series<'_>, target: Series<'_>) -> Result<(), Denial> {
        check_write(
            ACTOR,
            Some(FENCE),
            VERSION,
            Setjoin,
            Some(source),
            Some(target),
            NOW,
        )
    }

    #[test]
    fn only_the_current_writer_can_pass_and_freeze_blocks_both() {
        for writer in [Exchange, Setjoin] {
            for authority in [
                Authority::Frozen,
                Authority::Writable(Exchange),
                Authority::Writable(Setjoin),
            ] {
                let live = Fence { authority, ..FENCE };
                let expected = if authority == Authority::Writable(writer) {
                    Ok(())
                } else {
                    Err(Fenced)
                };
                assert_eq!(live.check(ACTOR, VERSION, writer, NOW), expected);
            }
        }
        assert_eq!(
            check_write(ACTOR, Some(FENCE), VERSION, Exchange, None, None, NOW),
            Err(Fenced)
        );
    }

    #[test]
    fn missing_grant_or_either_incomplete_read_denies() {
        for (live, source, target) in [
            (None, Some(SERIES), Some(SERIES)),
            (Some(FENCE), None, Some(SERIES)),
            (Some(FENCE), Some(SERIES), None),
        ] {
            assert_eq!(
                check_write(ACTOR, live, VERSION, Setjoin, source, target, NOW),
                Err(AccessDenied)
            );
        }
    }

    #[test]
    fn retry_rechecks_revocation_and_half_open_grant_at_full_precision() {
        let check = |fence: Fence<'_>, now| fence.check(ACTOR, VERSION, Setjoin, now);
        assert_eq!(check(FENCE, Timestamp::UNIX_EPOCH), Err(AccessDenied));
        assert_eq!(check(FENCE, NOW), Ok(()));
        assert_eq!(check(FENCE, FENCE.expires_at), Err(AccessDenied));
        let revoked = Fence {
            revoked_at: Some(NEXT),
            ..FENCE
        };
        assert_eq!(check(revoked, NOW), Ok(()));
        assert_eq!(check(revoked, NEXT), Err(AccessDenied));
        assert_eq!(
            check(revoked, Timestamp::constant(1_800_000_001, 0)),
            Err(AccessDenied)
        );
        let empty = Fence {
            expires_at: NOW,
            ..FENCE
        };
        let invalid = Fence {
            valid_from: FIRST_DATE,
            ..FENCE
        };
        assert_eq!(check(empty, NOW), Err(AccessDenied));
        assert_eq!(check(invalid, NOW), Err(AccessDenied));
    }

    #[test]
    fn actor_run_holder_and_each_scope_dimension_are_independent() {
        let mut actors = [ACTOR; 2];
        actors[0].tenant_id += 1;
        actors[1].actor_id += 1;
        for actor in actors {
            assert_eq!(FENCE.check(actor, VERSION, Setjoin, NOW), Err(AccessDenied));
        }
        let mut versions = [VERSION; 2];
        versions[0].run_id += 1;
        versions[1].holder_id += 1;
        for expected in versions {
            assert_eq!(
                FENCE.check(ACTOR, expected, Setjoin, NOW),
                Err(AccessDenied)
            );
        }
        let mut scopes = [SCOPE; 4];
        scopes[0].calendar.tenant_id += 1;
        scopes[1].calendar.owner_mailbox_id += 1;
        scopes[2].calendar.calendar_id += 1;
        scopes[3].company_id += 1;
        for scope in scopes {
            let expected = Version { scope, ..VERSION };
            assert_eq!(
                FENCE.check(ACTOR, expected, Setjoin, NOW),
                Err(AccessDenied)
            );
            let master = SeriesKey { scope, ..KEY };
            let foreign = Series { master, ..SERIES };
            assert_eq!(compare(foreign, SERIES), Err(AccessDenied));
            assert_eq!(compare(SERIES, foreign), Err(AccessDenied));
            let id = Instance {
                master,
                ..instance(A)
            };
            let detached = [Detached {
                recurrence_id: id,
                replacement: None,
            }];
            assert_eq!(compare(SERIES, excluding(&[id])), Err(AccessDenied));
            assert_eq!(compare(edited(&detached), SERIES), Err(AccessDenied));
        }
    }

    #[test]
    fn matching_invalid_bindings_do_not_grant_access() {
        let mut invalid = [VERSION; 6];
        invalid[0].scope.calendar.tenant_id = 0;
        invalid[1].scope.calendar.owner_mailbox_id = -1;
        invalid[2].scope.calendar.calendar_id = 0;
        invalid[3].scope.company_id = 0;
        invalid[4].run_id = 0;
        invalid[5].holder_id = 0;
        for version in invalid {
            let actor = Actor {
                tenant_id: version.scope.calendar.tenant_id,
                actor_id: version.holder_id,
            };
            let live = Fence { version, ..FENCE };
            assert_eq!(live.check(actor, version, Setjoin, NOW), Err(AccessDenied));
        }
    }

    #[test]
    fn stale_or_empty_checkpoint_evidence_never_passes() {
        let mut stale = [VERSION; 3];
        stale[0].fence_epoch -= 1;
        stale[1].authority_epoch += 1;
        stale[2].checkpoint_digest[0] ^= 1;
        for expected in stale {
            assert_eq!(FENCE.check(ACTOR, expected, Setjoin, NOW), Err(Fenced));
        }
        let mut invalid = [VERSION; 3];
        invalid[0].fence_epoch = 0;
        invalid[1].authority_epoch = 0;
        invalid[2].checkpoint_digest = [0; 32];
        for version in invalid {
            let live = Fence { version, ..FENCE };
            assert_eq!(live.check(ACTOR, version, Setjoin, NOW), Err(Fenced));
        }
    }

    #[test]
    fn uid_is_opaque_case_sensitive_and_bounded_in_bytes() {
        let bound = |uid: &str| {
            let live = Fence { uid, ..FENCE };
            let master = SeriesKey { uid, ..KEY };
            let series = Some(Series { master, ..SERIES });
            check_write(ACTOR, Some(live), VERSION, Setjoin, series, series, NOW)
        };
        let limit = "é".repeat(MAX_UID_BYTES / 2);
        assert_eq!(bound(&limit), Ok(()));
        for uid in ["", " ", " a", "a ", "a\nb", "a\0b", &format!("{limit}x")] {
            assert_eq!(bound(uid), Err(InvalidSeries));
        }
        for uid in ["planning-é@example.org", "Planning-e\u{301}@example.org"] {
            let master = SeriesKey { uid, ..KEY };
            let other = Series { master, ..SERIES };
            assert_eq!(compare(other, other), Err(AccessDenied));
            assert_eq!(compare(SERIES, other), Err(AccessDenied));
            let exdates = [Instance {
                master,
                ..instance(B)
            }];
            let wrong_parent = excluding(&exdates);
            assert_eq!(compare(wrong_parent, wrong_parent), Err(AccessDenied));
        }
    }

    #[test]
    fn order_is_irrelevant_but_exclusion_loss_addition_and_substitution_fail() {
        let source = Series {
            exdates: &[instance(A), instance(B)],
            ..SERIES
        };
        let reordered = Series {
            original_starts: &[C, A, B],
            exdates: &[instance(B), instance(A)],
            ..SERIES
        };
        assert_eq!(compare(source, reordered), Ok(()));
        for target in [
            SERIES,
            excluding(&[instance(A)]),
            excluding(&[instance(A), instance(C)]),
            Series {
                original_starts: &[A, B, D],
                ..source
            },
        ] {
            assert_eq!(compare(source, target), Err(FidelityMismatch));
            assert_eq!(compare(target, source), Err(FidelityMismatch));
        }
    }

    #[test]
    fn exdates_are_exact_utc_instants_even_one_nanosecond_apart() {
        let source = Series {
            original_starts: &[NOW, NEXT],
            exdates: &[instance(NOW)],
            ..SERIES
        };
        let target = Series {
            exdates: &[instance(NEXT)],
            ..source
        };
        assert_eq!(compare(source, target), Err(FidelityMismatch));
        let orphan = Series {
            original_starts: &[NOW],
            ..target
        };
        assert_eq!(compare(orphan, orphan), Err(InvalidSeries));
    }

    #[test]
    fn duplicate_or_orphan_rows_are_invalid_even_on_both_sides() {
        let duplicates = [change(C, None), change(C, None)];
        let orphan = [change(D, None)];
        let conflict = [change(A, Some(B..C))];
        for series in [
            Series {
                original_starts: &[],
                ..SERIES
            },
            Series {
                original_starts: &[A, B, B],
                ..SERIES
            },
            Series {
                original_starts: &[Timestamp::MIN],
                ..SERIES
            },
            excluding(&[instance(A), instance(A)]),
            excluding(&[instance(D)]),
            edited(&duplicates),
            edited(&orphan),
            Series {
                exdates: &[instance(A), instance(B)],
                detached: &conflict,
                ..SERIES
            },
        ] {
            assert_eq!(compare(series, series), Err(InvalidSeries));
            assert_eq!(compare(SERIES, series), Err(InvalidSeries));
        }
    }

    #[test]
    fn moves_keep_original_identity_end_time_and_cancellation_kind() {
        let changes = [change(A, Some(C..D)), change(C, None)];
        let source = edited(&changes);
        let reordered = [change(C, None), change(A, Some(C..D))];
        assert_eq!(compare(source, edited(&reordered)), Ok(()));
        let changed_end = [
            change(A, Some(C..Timestamp::constant(1_810_259_200, 1))),
            change(C, None),
        ];
        let changed_id = [change(B, Some(C..D)), change(C, None)];
        let moved_only = [change(A, Some(C..D))];
        for target in [
            SERIES,
            edited(&changed_end),
            edited(&changed_id),
            Series {
                exdates: &[instance(C)],
                detached: &moved_only,
                ..SERIES
            },
        ] {
            assert_eq!(compare(source, target), Err(FidelityMismatch));
        }
    }

    #[test]
    fn final_starts_may_swap_but_must_be_unique_and_spans_positive() {
        let swap = [change(A, Some(B..C)), change(B, Some(A..B))];
        let valid = edited(&swap);
        assert_eq!(compare(valid, valid), Ok(()));
        for span in [B..C, B..B, C..B, Timestamp::MIN..A] {
            let detached = [change(A, Some(span))];
            let invalid = edited(&detached);
            assert_eq!(compare(invalid, invalid), Err(InvalidSeries));
        }
    }

    #[test]
    fn raw_input_limits_apply_before_deduplication() {
        let starts: Vec<_> = (0..=MAX_OCCURRENCES)
            .map(|n| Timestamp::constant(1_800_000_000, n as i32))
            .collect();
        let at_limit = Series {
            original_starts: &starts[..MAX_OCCURRENCES],
            ..SERIES
        };
        assert_eq!(compare(at_limit, at_limit), Ok(()));
        let dates = vec![instance(A); MAX_OCCURRENCES + 1];
        let changes: Vec<_> = (0..=MAX_OCCURRENCES).map(|_| change(A, None)).collect();
        for series in [
            Series {
                original_starts: &starts,
                ..SERIES
            },
            excluding(&dates),
            edited(&changes),
        ] {
            assert_eq!(compare(series, series), Err(InvalidSeries));
        }
    }
}
