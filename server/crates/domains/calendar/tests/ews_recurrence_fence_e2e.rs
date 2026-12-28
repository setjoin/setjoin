//! EX13-16 (#1564) checks the live grant and both decoded expansions on each retry.

use jiff::Timestamp;
use setjoin_calendar::{
    delegate_booking_audit::Actor,
    ews_recurrence_fence::{
        check_write, Authority, Denial,
        Denial::{AccessDenied, Fenced, FidelityMismatch, InvalidSeries},
        Detached, Fence, Instance, Scope, Series, SeriesKey, Version,
        Writer::{Exchange, Setjoin},
    },
    freebusy_cache_guard::CalendarScope,
    ical_uid_dedup::MAX_UID_BYTES,
    recurrence_dst::MAX_OCCURRENCES,
};

const HOLDER: Actor = Actor {
    tenant_id: 11,
    actor_id: 21,
};
const MASTER: SeriesKey<'static> = SeriesKey {
    scope: Scope {
        calendar: CalendarScope {
            tenant_id: HOLDER.tenant_id,
            owner_mailbox_id: 31,
            calendar_id: 41,
        },
        company_id: 51,
    },
    uid: "Weekly-Planning",
};
const PREPARED: Version = Version {
    scope: MASTER.scope,
    run_id: 61,
    holder_id: HOLDER.actor_id,
    fence_epoch: 7,
    authority_epoch: 8,
    checkpoint_digest: [9; 32],
};
const NOW: Timestamp = Timestamp::constant(1_800_000_000, 0);
const LIVE: Fence<'static> = Fence {
    version: PREPARED,
    uid: MASTER.uid,
    authority: Authority::Writable(Exchange),
    valid_from: NOW,
    expires_at: Timestamp::constant(1_800_003_600, 0),
    revoked_at: None,
};
const FIRST: Timestamp = Timestamp::constant(1_800_086_400, 0);
const SECOND: Timestamp = Timestamp::constant(1_800_691_200, 0);
const THIRD: Timestamp = Timestamp::constant(1_801_296_000, 0);
const FOURTH: Timestamp = Timestamp::constant(1_801_900_800, 0);
const WEEKLY: Series<'static> = Series {
    master: MASTER,
    original_starts: &[FIRST, SECOND, THIRD, FOURTH],
    exdates: &[],
    detached: &[],
};

fn instance(original_start: Timestamp) -> Instance<'static> {
    Instance {
        master: MASTER,
        original_start,
    }
}

fn cancel(start: Timestamp) -> Detached<'static> {
    Detached {
        recurrence_id: instance(start),
        replacement: None,
    }
}

fn compare(source: Series<'_>, target: Series<'_>) -> Result<(), Denial> {
    check_write(
        HOLDER,
        Some(LIVE),
        PREPARED,
        Exchange,
        Some(source),
        Some(target),
        NOW,
    )
}

#[test]
fn cutover_and_rollback_require_fresh_evidence_even_when_the_writer_returns() {
    let attempt = |live, expected, writer| {
        check_write(
            HOLDER,
            Some(live),
            expected,
            writer,
            Some(WEEKLY),
            Some(WEEKLY),
            NOW,
        )
    };
    let mut live = LIVE;
    assert_eq!(attempt(live, PREPARED, Exchange), Ok(()));
    live.authority = Authority::Frozen;
    for writer in [Exchange, Setjoin] {
        assert_eq!(attempt(live, PREPARED, writer), Err(Fenced));
    }

    live.authority = Authority::Writable(Setjoin);
    live.version.authority_epoch += 1;
    assert_eq!(attempt(live, PREPARED, Setjoin), Err(Fenced));
    assert_eq!(attempt(live, live.version, Exchange), Err(Fenced));
    assert_eq!(attempt(live, live.version, Setjoin), Ok(()));

    // A journal append invalidates the prepared write within the same epoch.
    let before_append = live.version;
    live.version.checkpoint_digest[31] ^= 1;
    assert_eq!(attempt(live, before_append, Setjoin), Err(Fenced));
    assert_eq!(attempt(live, live.version, Setjoin), Ok(()));

    live.authority = Authority::Frozen;
    assert_eq!(attempt(live, live.version, Setjoin), Err(Fenced));
    live.authority = Authority::Writable(Exchange);
    live.version.authority_epoch += 1;
    let before_renewal = live.version;
    live.version.fence_epoch += 1;
    assert_eq!(attempt(live, before_renewal, Exchange), Err(Fenced));
    assert_eq!(attempt(live, PREPARED, Exchange), Err(Fenced));
    assert_eq!(attempt(live, live.version, Exchange), Ok(()));
}

#[test]
fn expiry_and_revocation_override_stale_checkpoint_and_bad_series_on_retry() {
    let invalid = Series {
        original_starts: &[],
        ..WEEKLY
    };
    let attempt = |live, target, now| {
        check_write(
            HOLDER,
            Some(live),
            PREPARED,
            Exchange,
            Some(WEEKLY),
            Some(target),
            now,
        )
    };
    let revocation = Timestamp::constant(1_800_000_000, 1);
    let revoked = Fence {
        revoked_at: Some(revocation),
        ..LIVE
    };
    let before_start = Timestamp::constant(1_799_999_999, 999_999_999);
    assert_eq!(attempt(LIVE, WEEKLY, before_start), Err(AccessDenied));
    for (live, last_valid, cutoff) in [
        (revoked, NOW, revocation),
        (
            LIVE,
            Timestamp::constant(1_800_003_599, 999_999_999),
            LIVE.expires_at,
        ),
    ] {
        assert_eq!(attempt(live, WEEKLY, last_valid), Ok(()));
        assert_eq!(attempt(live, WEEKLY, cutoff), Err(AccessDenied));
        assert_eq!(attempt(live, invalid, last_valid), Err(InvalidSeries));
        let mut stale = live;
        stale.version.checkpoint_digest[0] ^= 1;
        assert_eq!(attempt(stale, invalid, last_valid), Err(Fenced));
        assert_eq!(attempt(stale, invalid, cutoff), Err(AccessDenied));
    }
}

#[test]
fn partial_reads_cannot_reuse_a_previous_success() {
    let full = Some(WEEKLY);
    let grant = Some(LIVE);
    assert_eq!(compare(WEEKLY, WEEKLY), Ok(()));
    for (live, source, target) in [(None, full, full), (grant, None, full), (grant, full, None)] {
        assert_eq!(
            check_write(HOLDER, live, PREPARED, Exchange, source, target, NOW),
            Err(AccessDenied)
        );
    }
    assert_eq!(compare(WEEKLY, WEEKLY), Ok(()));
}

#[test]
fn same_uid_cannot_cross_actor_run_or_component_scope() {
    let attempt = |actor, expected| {
        check_write(
            actor,
            Some(LIVE),
            expected,
            Exchange,
            Some(WEEKLY),
            Some(WEEKLY),
            NOW,
        )
    };
    assert_eq!(attempt(HOLDER, PREPARED), Ok(()));
    for actor in [
        Actor {
            tenant_id: 12,
            ..HOLDER
        },
        Actor {
            actor_id: 22,
            ..HOLDER
        },
    ] {
        assert_eq!(attempt(actor, PREPARED), Err(AccessDenied));
    }
    let mut other_run = PREPARED;
    other_run.run_id += 1;
    assert_eq!(attempt(HOLDER, other_run), Err(AccessDenied));
    let mut other_holder = PREPARED;
    other_holder.holder_id += 1;
    assert_eq!(attempt(HOLDER, other_holder), Err(AccessDenied));

    let mut scopes = [MASTER.scope; 4];
    scopes[0].calendar.tenant_id += 1;
    scopes[1].calendar.owner_mailbox_id += 1;
    scopes[2].calendar.calendar_id += 1;
    scopes[3].company_id += 1;
    for scope in scopes {
        assert_eq!(
            attempt(HOLDER, Version { scope, ..PREPARED }),
            Err(AccessDenied)
        );
        let master = SeriesKey { scope, ..MASTER };
        let foreign = Instance {
            master,
            ..instance(SECOND)
        };
        let exdates = [foreign];
        let detached = [Detached {
            recurrence_id: foreign,
            replacement: None,
        }];
        for mixed in [
            Series { master, ..WEEKLY },
            Series {
                exdates: &exdates,
                ..WEEKLY
            },
            Series {
                detached: &detached,
                ..WEEKLY
            },
        ] {
            assert_eq!(compare(mixed, WEEKLY), Err(AccessDenied));
            assert_eq!(compare(WEEKLY, mixed), Err(AccessDenied));
            assert_eq!(compare(mixed, mixed), Err(AccessDenied));
        }
    }
}

#[test]
fn reordered_replays_preserve_moves_exclusions_and_cancellations_exactly() {
    // The fourth occurrence was cancelled, so the second may move into its slot.
    let moved = |end| Detached {
        recurrence_id: instance(SECOND),
        replacement: Some(FOURTH..end),
    };
    let end = Timestamp::constant(1_801_904_400, 0);
    let source_changes = [moved(end), cancel(FOURTH)];
    let exclusions = [instance(FIRST), instance(THIRD)];
    let source = Series {
        exdates: &exclusions,
        detached: &source_changes,
        ..WEEKLY
    };
    let mut starts = [FOURTH, THIRD, SECOND, FIRST];
    let mut dates = [instance(THIRD), instance(FIRST)];
    let mut changes = [cancel(FOURTH), moved(end)];
    for _ in 0..starts.len() {
        let target = Series {
            original_starts: &starts,
            exdates: &dates,
            detached: &changes,
            ..WEEKLY
        };
        assert_eq!(compare(source, target), Ok(()));
        assert_eq!(compare(target, source), Ok(()));
        starts.rotate_left(1);
        dates.reverse();
        changes.reverse();
    }

    let drift = [cancel(FOURTH), moved(Timestamp::constant(1_801_904_400, 1))];
    let changed_end = Series {
        detached: &drift,
        ..source
    };
    assert_eq!(compare(source, changed_end), Err(FidelityMismatch));

    // Flattening the cancellation into an EXDATE leaves the same visible meeting.
    let flattened = [instance(FIRST), instance(THIRD), instance(FOURTH)];
    let target = Series {
        exdates: &flattened,
        detached: &source_changes[..1],
        ..source
    };
    assert_eq!(compare(source, target), Err(FidelityMismatch));
    let collision = Series {
        detached: &source_changes[..1],
        ..source
    };
    assert_eq!(compare(collision, collision), Err(InvalidSeries));
    assert_eq!(compare(source, source), Ok(()));
}

#[test]
fn identical_bad_exports_cannot_hide_duplicate_or_conflicting_exceptions() {
    let dates = [instance(SECOND), instance(SECOND)];
    let changes = [cancel(THIRD), cancel(THIRD)];
    let clean = Series {
        exdates: &dates[..1],
        detached: &changes[..1],
        ..WEEKLY
    };
    assert_eq!(compare(clean, clean), Ok(()));
    let overlap = [cancel(SECOND)];
    for bad in [
        Series {
            original_starts: &[FIRST, SECOND, THIRD, THIRD],
            ..clean
        },
        Series {
            original_starts: &[FIRST, SECOND, FOURTH],
            ..clean
        },
        Series {
            exdates: &dates,
            ..clean
        },
        Series {
            detached: &changes,
            ..clean
        },
        Series {
            detached: &overlap,
            ..clean
        },
    ] {
        assert_eq!(compare(clean, bad), Err(InvalidSeries));
        assert_eq!(compare(bad, bad), Err(InvalidSeries));
    }
}

#[test]
fn uid_limit_counts_bytes_and_never_normalizes_or_clips_the_last_character() {
    let attempt = |uid: &str, target_uid: &str| {
        let live = Fence { uid, ..LIVE };
        let source = Series {
            master: SeriesKey { uid, ..MASTER },
            ..WEEKLY
        };
        let target = Series {
            master: SeriesKey {
                uid: target_uid,
                ..MASTER
            },
            ..WEEKLY
        };
        check_write(
            HOLDER,
            Some(live),
            PREPARED,
            Exchange,
            Some(source),
            Some(target),
            NOW,
        )
    };
    let prefix = "p".repeat(MAX_UID_BYTES - 2);
    let limit = format!("{prefix}\u{e9}");
    let different = format!("{prefix}\u{c9}");
    let decomposed = format!("{prefix}e\u{301}");
    assert_eq!(limit.len(), MAX_UID_BYTES);
    assert_eq!(attempt(&limit, &limit), Ok(()));
    assert_eq!(attempt(&limit, &different), Err(AccessDenied));
    assert_eq!(attempt(&limit, &decomposed), Err(AccessDenied));
    assert_eq!(attempt(&decomposed, &decomposed), Err(InvalidSeries));
    let overflow = format!("{limit}x");
    assert_eq!(attempt(&overflow, &limit), Err(InvalidSeries));
}

#[test]
fn every_list_checks_its_last_row_and_rejects_overflow_instead_of_truncating() {
    let starts: Vec<_> = (0..=MAX_OCCURRENCES)
        .map(|hour| Timestamp::constant(1_800_086_400 + hour as i64 * 3600, 0))
        .collect();
    let dates: Vec<_> = starts.iter().copied().map(instance).collect();
    let changes: Vec<_> = starts.iter().copied().map(cancel).collect();
    let full = Series {
        original_starts: &starts[..MAX_OCCURRENCES],
        ..WEEKLY
    };
    let excluded = Series {
        exdates: &dates[..MAX_OCCURRENCES],
        ..full
    };
    let cancelled = Series {
        detached: &changes[..MAX_OCCURRENCES],
        ..full
    };
    let short = MAX_OCCURRENCES - 1;
    for (complete, missing_last, overflow) in [
        (
            full,
            Series {
                original_starts: &starts[..short],
                ..full
            },
            Series {
                original_starts: &starts,
                ..full
            },
        ),
        (
            excluded,
            Series {
                exdates: &dates[..short],
                ..full
            },
            Series {
                exdates: &dates,
                ..full
            },
        ),
        (
            cancelled,
            Series {
                detached: &changes[..short],
                ..full
            },
            Series {
                detached: &changes,
                ..full
            },
        ),
    ] {
        assert_eq!(compare(complete, complete), Ok(()));
        assert_eq!(compare(complete, missing_last), Err(FidelityMismatch));
        assert_eq!(compare(missing_last, complete), Err(FidelityMismatch));
        assert_eq!(compare(complete, overflow), Err(InvalidSeries));
        assert_eq!(compare(overflow, complete), Err(InvalidSeries));
        assert_eq!(compare(overflow, overflow), Err(InvalidSeries));
    }
}
