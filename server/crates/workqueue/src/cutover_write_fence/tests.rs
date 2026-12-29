use super::*;

const SCOPE: Scope = Scope {
    tenant_id: 1,
    mailbox_id: 2,
    run_id: 3,
    holder_id: 4,
};
const POLICY: Policy = Policy {
    batch_size: 2,
    lease_secs: 10,
    retry_secs: 3,
    delta_delay_secs: 5,
};

fn entry(sequence: u64) -> Entry {
    Entry {
        sequence,
        sha256: hash(&sequence.to_be_bytes()),
    }
}

#[derive(Default)]
struct Journal {
    row: Option<(Version, Vec<u8>)>,
    applied: Vec<Batch>,
    writes: Vec<(Side, Entry)>,
    fail_before: bool,
    lose_reply: bool,
}

impl Store for Journal {
    fn load(&mut self, _: Scope) -> Result<(Version, Vec<u8>), Error> {
        self.row.clone().ok_or(Error::Storage)
    }

    fn commit(
        &mut self,
        expected: Option<Version>,
        next: Version,
        bytes: &[u8],
        effect: Effect<'_>,
    ) -> Result<(), Error> {
        if self.row.as_ref().map(|r| r.0) != expected {
            return Err(Error::Conflict);
        }
        if std::mem::take(&mut self.fail_before) {
            return Err(Error::Storage);
        }
        match effect {
            Effect::Apply(batch, entries) => {
                if entries.iter().any(|e| *e != entry(e.sequence)) {
                    return Err(Error::Incomplete);
                }
                assert!(!self.applied.contains(&batch));
                self.applied.push(batch);
            }
            Effect::Write(side, item) => self.writes.push((side, item)),
            _ => {}
        }
        self.row = Some((next, bytes.to_vec()));
        if std::mem::take(&mut self.lose_reply) {
            return Err(Error::Storage);
        }
        Ok(())
    }
}

fn start(db: &mut Journal, head: u64) -> Fence {
    Fence::start(db, SCOPE, 7, head, POLICY, 100).unwrap()
}

fn target(db: &mut Journal) -> Fence {
    let mut f = start(db, 1);
    let copy = f.claim(db, 100).unwrap();
    f.checkpoint(db, copy, &[entry(1)], 101).unwrap();
    f.freeze(db, 1, 102).unwrap();
    f.cutover(db, f.version(), [1; 32], 103).unwrap();
    Fence::resume(db, SCOPE).unwrap()
}

#[test]
fn drained_source_and_exact_approval_are_required_to_switch_writers() {
    let mut db = Journal::default();
    let mut f = start(&mut db, 1);
    assert_eq!(
        f.write(&mut db, 7, Side::Target, entry(1), 100),
        Err(Error::Fenced)
    );
    assert_eq!(
        f.cutover(&mut db, f.version(), [1; 32], 100),
        Err(Error::Fenced)
    );
    let initial = f.claim(&mut db, 100).unwrap();
    f.write(&mut db, 7, Side::Source, entry(2), 101).unwrap();
    assert_eq!(f.freeze(&mut db, 1, 101), Err(Error::Incomplete));
    f.freeze(&mut db, 2, 102).unwrap();
    let mut f = Fence::resume(&mut db, SCOPE).unwrap();
    let frozen = f.version();
    assert_eq!(frozen.epoch, 8);
    assert_eq!(f.phase(), Phase::Frozen);
    for side in [Side::Source, Side::Target] {
        assert_eq!(f.write(&mut db, 8, side, entry(3), 102), Err(Error::Fenced));
    }
    assert_eq!(
        f.cutover(&mut db, frozen, [1; 32], 102),
        Err(Error::Incomplete)
    );
    assert_eq!(
        f.checkpoint(&mut db, initial, &[entry(1)], 102),
        Err(Error::LeaseLost)
    );
    let drain = f.claim(&mut db, 102).unwrap();
    assert_eq!(drain.batch, initial.batch);
    f.checkpoint(&mut db, drain, &[entry(1)], 103).unwrap();
    let tail = f.claim(&mut db, 103).unwrap();
    assert_eq!((tail.batch.after, tail.batch.through), (1, 2));
    f.checkpoint(&mut db, tail, &[entry(2)], 104).unwrap();
    assert_eq!(f.cutover(&mut db, frozen, [1; 32], 104), Err(Error::Fenced));
    assert_eq!(
        f.cutover(&mut db, f.version(), [0; 32], 104),
        Err(Error::Fenced)
    );
    f.cutover(&mut db, f.version(), [1; 32], 104).unwrap();
    assert_eq!(f.version().epoch, 9);
    assert_eq!(f.progress(Side::Source), (2, 2));
    assert_eq!(f.schedule(104), Ok(Schedule::CaughtUp));
    assert_eq!(f.freeze(&mut db, 2, 104), Err(Error::Fenced));
    assert_eq!(
        f.cutover(&mut db, f.version(), [1; 32], 104),
        Err(Error::Fenced)
    );
    assert_eq!(
        f.write(&mut db, 9, Side::Source, entry(3), 104),
        Err(Error::Fenced)
    );
    assert_eq!(
        f.write(&mut db, 8, Side::Target, entry(1), 104),
        Err(Error::Fenced)
    );
    f.write(&mut db, 9, Side::Target, entry(1), 104).unwrap();
    assert_eq!(
        db.writes,
        [(Side::Source, entry(2)), (Side::Target, entry(1))]
    );
}

#[test]
fn recovery_coalesces_without_starvation_and_retries_the_identical_range() {
    let mut db = Journal::default();
    let mut f = target(&mut db);
    f.write(&mut db, 9, Side::Target, entry(1), 105).unwrap();
    f.write(&mut db, 9, Side::Target, entry(2), 109).unwrap();
    let mut f = Fence::resume(&mut db, SCOPE).unwrap();
    assert_eq!(f.schedule(109), Ok(Schedule::WaitUntil(110)));
    assert_eq!(f.claim(&mut db, 109), Err(Error::NotDue));
    let first = f.claim(&mut db, 110).unwrap();
    assert_eq!(
        first.batch,
        Batch {
            scope: SCOPE,
            side: Side::Target,
            after: 0,
            through: 2
        }
    );
    f.write(&mut db, 9, Side::Target, entry(3), 111).unwrap();
    f.retry(&mut db, first, 112).unwrap();
    let mut f = Fence::resume(&mut db, SCOPE).unwrap();
    assert_eq!(f.schedule(114), Ok(Schedule::WaitUntil(115)));
    assert_eq!(f.progress(Side::Target), (0, 3));
    let second = f.claim(&mut db, 115).unwrap();
    assert_eq!(first.batch, second.batch);
    assert_ne!(first.generation, second.generation);
    let page = [entry(1), entry(2)];
    assert_eq!(
        f.checkpoint(&mut db, first, &page, 115),
        Err(Error::LeaseLost)
    );
    f.checkpoint(&mut db, second, &page, 116).unwrap();
    let last = f.claim(&mut db, 116).unwrap();
    assert_eq!((last.batch.after, last.batch.through), (2, 3));
    f.checkpoint(&mut db, last, &[entry(3)], 117).unwrap();
    let mut f = Fence::resume(&mut db, SCOPE).unwrap();
    assert_eq!(f.progress(Side::Target), (3, 3));
    assert_eq!(f.schedule(117), Ok(Schedule::CaughtUp));
    assert_eq!(f.claim(&mut db, 118), Err(Error::NotDue));
    f.write(&mut db, 9, Side::Target, entry(4), 119).unwrap();
    assert_eq!(f.schedule(119), Ok(Schedule::WaitUntil(124)));
}

#[test]
fn crash_expiry_reclaims_original_short_page_and_fences_old_worker() {
    let mut db = Journal::default();
    let mut f = target(&mut db);
    f.write(&mut db, 9, Side::Target, entry(1), 104).unwrap();
    let first = f.claim(&mut db, 109).unwrap();
    f.write(&mut db, 9, Side::Target, entry(2), 110).unwrap();
    let mut f = Fence::resume(&mut db, SCOPE).unwrap();
    assert_eq!(f.schedule(118), Ok(Schedule::WaitUntil(119)));
    assert_eq!(
        f.checkpoint(&mut db, first, &[entry(1)], 119),
        Err(Error::LeaseLost)
    );
    assert_eq!(f.retry(&mut db, first, 119), Err(Error::LeaseLost));
    let replacement = f.claim(&mut db, 119).unwrap();
    assert_eq!(replacement.batch, first.batch);
    assert_eq!(replacement.batch.through, 1);
    assert_eq!(f.retry(&mut db, first, 120), Err(Error::LeaseLost));
    f.checkpoint(&mut db, replacement, &[entry(1)], 121)
        .unwrap();
    assert_eq!(f.progress(Side::Target), (1, 2));
}

#[test]
fn resume_rejects_waits_beyond_the_scheduling_policy() -> Result<(), Error> {
    let source = start(&mut Journal::default(), 1);
    let mut db = Journal::default();
    let mut delta = target(&mut db);
    delta.write(&mut db, 9, Side::Target, entry(1), 104)?;
    let mut retry = Fence::resume(&mut db, SCOPE)?;
    let claim = retry.claim(&mut db, 109)?;
    retry.retry(&mut db, claim, 110)?;

    for fence in [source, delta, retry] {
        let mut state = fence.state;
        let Pending::Waiting { due_utc, .. } = &mut state.pending else {
            return Err(Error::Incomplete);
        };
        *due_utc += 1;
        let bytes = serde_json::to_vec(&state).map_err(|_| Error::Storage)?;
        let version = Version {
            sha256: hash(&bytes),
            ..fence.version()
        };
        let mut invalid = Journal {
            row: Some((version, bytes)),
            ..Journal::default()
        };
        assert!(matches!(
            Fence::resume(&mut invalid, SCOPE),
            Err(Error::InvalidCheckpoint)
        ));
    }
    Ok(())
}

#[test]
fn resume_rejects_impossible_cutover_lease_deadlines() -> Result<(), Error> {
    let mut db = Journal::default();
    let mut f = start(&mut db, 1);
    let claim = f.claim(&mut db, 100)?;
    let reject = |f: &Fence, expires_utc| {
        let mut state = f.state;
        state.pending = Pending::Leased(Claim {
            expires_utc,
            ..claim
        });
        let bytes = serde_json::to_vec(&state).unwrap();
        let version = Version {
            sha256: hash(&bytes),
            ..f.version()
        };
        let mut invalid = Journal {
            row: Some((version, bytes)),
            ..Journal::default()
        };
        assert!(matches!(
            Fence::resume(&mut invalid, SCOPE),
            Err(Error::InvalidCheckpoint)
        ));
    };
    reject(&f, 109);
    reject(&f, 111);

    f.write(&mut db, 7, Side::Source, entry(2), 105)?;
    reject(&f, 10);
    reject(&f, 116);
    reject(&f, i64::MAX);
    let mut resumed = Fence::resume(&mut db, SCOPE)?;
    assert_eq!(resumed.schedule(109)?, Schedule::WaitUntil(110));
    assert_eq!(resumed.claim(&mut db, 110)?.batch, claim.batch);
    Ok(())
}

#[test]
fn resume_rejects_impossible_receipt_deadlines_but_allows_late_replay() -> Result<(), Error> {
    let mut db = Journal::default();
    let mut f = start(&mut db, 1);
    let claim = f.claim(&mut db, 100)?;
    let page = [entry(1)];
    assert_eq!(f.checkpoint(&mut db, claim, &page, 101)?, Outcome::Advanced);
    let completed = f.state;
    f.write(&mut db, 7, Side::Source, entry(2), 110)?;

    // Expired at completion, issued after completion, or issued at Unix second zero.
    for (mut state, expires_utc) in [(completed, 101), (completed, 112), (f.state, 10)] {
        let receipt = state.source.last.as_mut().ok_or(Error::Incomplete)?;
        receipt.claim.expires_utc = expires_utc;
        let bytes = serde_json::to_vec(&state).map_err(|_| Error::Storage)?;
        let version = Version {
            revision: state.revision,
            sha256: hash(&bytes),
            ..f.version()
        };
        let mut invalid = Journal {
            row: Some((version, bytes)),
            ..Journal::default()
        };
        assert!(matches!(
            Fence::resume(&mut invalid, SCOPE),
            Err(Error::InvalidCheckpoint)
        ));
    }

    let mut resumed = Fence::resume(&mut db, SCOPE)?;
    assert_eq!(
        resumed.checkpoint(&mut db, claim, &page, 111)?,
        Outcome::AlreadyCommitted
    );
    assert_eq!(db.applied, [claim.batch]);
    assert_eq!(resumed.progress(Side::Source), (1, 2));
    Ok(())
}

#[test]
fn clock_rollback_cannot_revive_an_expired_cutover_claim() -> Result<(), Error> {
    let mut db = Journal::default();
    let mut f = start(&mut db, 1);
    let first = f.claim(&mut db, 100)?;
    let before = db.row.clone();
    assert_eq!(
        f.checkpoint(&mut db, first, &[entry(1)], 110),
        Err(Error::LeaseLost)
    );
    assert_eq!(
        f.checkpoint(&mut db, first, &[entry(1)], 109),
        Err(Error::ClockRegression)
    );
    assert_eq!(f.retry(&mut db, first, 109), Err(Error::ClockRegression));
    assert_eq!(db.row, before);
    assert!(db.applied.is_empty());

    let second = f.claim(&mut db, 110)?;
    assert_eq!(f.retry(&mut db, second, 120), Err(Error::LeaseLost));
    assert_eq!(f.retry(&mut db, second, 119), Err(Error::ClockRegression));
    let third = f.claim(&mut db, 120)?;
    assert_eq!(f.schedule(130)?, Schedule::Ready(first.batch));
    assert_eq!(f.retry(&mut db, third, 129), Err(Error::ClockRegression));
    let fresh = f.claim(&mut db, 130)?;
    assert_eq!(fresh.batch, first.batch);
    assert!(fresh.generation > third.generation);
    assert_eq!(
        f.checkpoint(&mut db, fresh, &[entry(1)], 131)?,
        Outcome::Advanced
    );
    assert_eq!(db.applied, [first.batch]);
    Ok(())
}

#[test]
fn bad_evidence_never_moves_the_cursor_or_releases_the_claim() {
    let mut db = Journal::default();
    let mut f = start(&mut db, 3);
    let c = f.claim(&mut db, 100).unwrap();
    let before = db.row.clone();
    for page in [
        vec![],
        vec![entry(1)],
        vec![entry(1), entry(1)],
        vec![entry(2), entry(1)],
        vec![entry(1), entry(3)],
        vec![entry(1), entry(2), entry(3)],
        vec![
            entry(1),
            Entry {
                sequence: 2,
                sha256: [0; 32],
            },
        ],
        vec![
            entry(1),
            Entry {
                sequence: 2,
                sha256: [9; 32],
            },
        ],
    ] {
        assert_eq!(f.checkpoint(&mut db, c, &page, 101), Err(Error::Incomplete));
    }
    let mut wrong = c;
    wrong.batch.scope.mailbox_id += 1;
    assert_eq!(
        f.checkpoint(&mut db, wrong, &[entry(1), entry(2)], 101),
        Err(Error::LeaseLost)
    );
    assert_eq!(f.progress(Side::Source), (0, 3));
    assert_eq!(db.row, before);
    assert!(db.applied.is_empty());
    f.checkpoint(&mut db, c, &[entry(1), entry(2)], 101)
        .unwrap();
    assert_eq!(f.progress(Side::Source), (2, 3));
}

#[test]
fn lost_commit_reply_restarts_without_double_application_or_cursor_rewind() {
    let mut db = Journal::default();
    let mut f = start(&mut db, 3);
    let c = f.claim(&mut db, 100).unwrap();
    let page = [entry(1), entry(2)];
    db.lose_reply = true;
    assert_eq!(f.checkpoint(&mut db, c, &page, 100), Err(Error::Storage));
    assert_eq!(f.progress(Side::Source), (0, 3));
    assert_eq!(f.checkpoint(&mut db, c, &page, 101), Err(Error::Conflict));
    let mut f = Fence::resume(&mut db, SCOPE).unwrap();
    let tail = f.claim(&mut db, 120).unwrap();
    let before = f.version();
    assert_eq!(
        f.checkpoint(&mut db, c, &page, 121),
        Ok(Outcome::AlreadyCommitted)
    );
    let mut changed = page;
    changed[0].sha256 = [7; 32];
    assert_eq!(
        f.checkpoint(&mut db, c, &changed, 121),
        Err(Error::ReplayMismatch)
    );
    assert_eq!(f.version(), before);
    assert_eq!(db.applied, [c.batch]);
    f.checkpoint(&mut db, tail, &[entry(3)], 121).unwrap();
    assert_eq!(f.checkpoint(&mut db, c, &page, 121), Err(Error::LeaseLost));
    assert_eq!(f.progress(Side::Source), (3, 3));
}

#[test]
fn mailbox_compare_exchange_rejects_competing_run_claim_and_late_source_write() {
    let mut db = Journal::default();
    let mut f = start(&mut db, 1);
    let mut stale = Fence::resume(&mut db, SCOPE).unwrap();
    let other = Scope { run_id: 5, ..SCOPE };
    assert!(matches!(
        Fence::start(&mut db, other, 8, 1, POLICY, 100),
        Err(Error::Conflict)
    ));
    db.fail_before = true;
    let old = f.version();
    assert_eq!(f.claim(&mut db, 100), Err(Error::Storage));
    assert_eq!(f.version(), old);
    f.claim(&mut db, 101).unwrap();
    assert_eq!(stale.claim(&mut db, 101), Err(Error::Conflict));
    let mut writer = Fence::resume(&mut db, SCOPE).unwrap();
    f.freeze(&mut db, 1, 102).unwrap();
    assert_eq!(
        writer.write(&mut db, 7, Side::Source, entry(2), 103),
        Err(Error::Conflict)
    );
    assert!(db.writes.is_empty());
    assert_eq!(
        Fence::resume(&mut db, SCOPE).unwrap().phase(),
        Phase::Frozen
    );
}

#[test]
fn missing_corrupt_ambiguous_or_foreign_checkpoint_cannot_reopen_a_writer() {
    let mut db = Journal::default();
    assert!(matches!(Fence::resume(&mut db, SCOPE), Err(Error::Storage)));
    let mut f = start(&mut db, 1);
    let (old, old_bytes) = db.load(SCOPE).unwrap();
    f.freeze(&mut db, 1, 101).unwrap();
    let (version, valid) = db.load(SCOPE).unwrap();
    for scope in [
        Scope {
            tenant_id: 5,
            ..SCOPE
        },
        Scope {
            mailbox_id: 5,
            ..SCOPE
        },
        Scope { run_id: 5, ..SCOPE },
        Scope {
            holder_id: 5,
            ..SCOPE
        },
    ] {
        assert!(matches!(
            Fence::resume(&mut db, scope),
            Err(Error::InvalidCheckpoint)
        ));
    }
    db.row = Some((version, old_bytes));
    assert!(matches!(
        Fence::resume(&mut db, SCOPE),
        Err(Error::InvalidCheckpoint)
    ));
    db.row = Some((old, valid.clone()));
    assert!(matches!(
        Fence::resume(&mut db, SCOPE),
        Err(Error::InvalidCheckpoint)
    ));

    let text = String::from_utf8(valid).unwrap();
    for bytes in [
        vec![],
        vec![b' '; 8193],
        text.replacen('{', "{\"format\":1,", 1).into_bytes(),
        text.replacen('{', "{\"unknown\":1,", 1).into_bytes(),
        format!("{text}{{}}").into_bytes(),
        text.replace("\"format\":1", "\"format\":2").into_bytes(),
        text.replace("\"Frozen\"", "\"Source\"")
            .replace("\"epoch\":8", "\"epoch\":7")
            .into_bytes(),
        text.replace("\"through\":null", "\"through\":0")
            .into_bytes(),
        text.replace("\"head\":1", "\"head\":0").into_bytes(),
    ] {
        assert_ne!(bytes, text.as_bytes());
        db.row = Some((
            Version {
                sha256: hash(&bytes),
                ..version
            },
            bytes,
        ));
        assert!(matches!(
            Fence::resume(&mut db, SCOPE),
            Err(Error::InvalidCheckpoint)
        ));
    }
}

#[test]
fn invalid_scope_empty_inventory_and_invalid_policy_create_no_row() {
    let mut db = Journal::default();
    for (scope, epoch, head, policy, now) in [
        (
            Scope {
                mailbox_id: -1,
                ..SCOPE
            },
            7,
            2,
            POLICY,
            100,
        ),
        (
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            7,
            2,
            POLICY,
            100,
        ),
        (Scope { run_id: 0, ..SCOPE }, 7, 2, POLICY, 100),
        (
            Scope {
                holder_id: 0,
                ..SCOPE
            },
            7,
            2,
            POLICY,
            100,
        ),
        (SCOPE, 0, 2, POLICY, 100),
        (SCOPE, 7, 0, POLICY, 100),
        (SCOPE, 7, 2, POLICY, 0),
        (
            SCOPE,
            7,
            2,
            Policy {
                batch_size: 0,
                ..POLICY
            },
            100,
        ),
        (
            SCOPE,
            7,
            2,
            Policy {
                lease_secs: 0,
                ..POLICY
            },
            100,
        ),
        (
            SCOPE,
            7,
            2,
            Policy {
                retry_secs: 0,
                ..POLICY
            },
            100,
        ),
        (
            SCOPE,
            7,
            2,
            Policy {
                delta_delay_secs: 0,
                ..POLICY
            },
            100,
        ),
    ] {
        assert!(matches!(
            Fence::start(&mut db, scope, epoch, head, policy, now),
            Err(Error::InvalidInput)
        ));
    }
    assert!(matches!(
        Fence::start(&mut db, SCOPE, u64::MAX - 1, 1, POLICY, 100),
        Err(Error::Overflow)
    ));
    assert!(db.row.is_none());
}

#[test]
fn invalid_sequence_time_and_arithmetic_fail_without_writes() {
    let mut db = Journal::default();
    let mut f = target(&mut db);
    let before = db.row.clone();
    for item in [
        entry(0),
        entry(2),
        Entry {
            sequence: 1,
            sha256: [0; 32],
        },
    ] {
        assert_eq!(
            f.write(&mut db, 9, Side::Target, item, 103),
            Err(Error::InvalidInput)
        );
    }
    assert_eq!(
        f.write(&mut db, 9, Side::Target, entry(1), 102),
        Err(Error::ClockRegression)
    );
    assert_eq!(
        f.write(&mut db, 9, Side::Target, entry(1), i64::MAX),
        Err(Error::Overflow)
    );
    assert_eq!(db.row, before);
    assert!(db.writes.is_empty());

    let mut db = Journal::default();
    let mut f = start(&mut db, u64::MAX);
    let before = f.version();
    assert_eq!(
        f.write(&mut db, 7, Side::Source, entry(1), 101),
        Err(Error::Overflow)
    );
    assert_eq!(f.claim(&mut db, i64::MAX), Err(Error::Overflow));
    assert_eq!(f.version(), before);
    let c = f.claim(&mut db, i64::MAX - 10).unwrap();
    assert_eq!(c.expires_utc, i64::MAX);
    let before = f.version();
    assert_eq!(f.retry(&mut db, c, i64::MAX - 1), Err(Error::Overflow));
    assert_eq!(f.version(), before);
}

#[test]
fn same_inputs_and_restart_produce_identical_bytes_and_dispatch() {
    fn run(restart: bool) -> (Version, Vec<u8>, Schedule) {
        let mut db = Journal::default();
        let mut f = target(&mut db);
        f.write(&mut db, 9, Side::Target, entry(1), 104).unwrap();
        let claim = f.claim(&mut db, 109).unwrap();
        if restart {
            f = Fence::resume(&mut db, SCOPE).unwrap();
        }
        f.retry(&mut db, claim, 110).unwrap();
        let (version, bytes) = db.load(SCOPE).unwrap();
        (version, bytes, f.schedule(113).unwrap())
    }
    assert_eq!(run(true), run(false));
}

#[test]
fn a_due_time_must_leave_room_for_the_lease() {
    let mut db = Journal::default();
    let mut f = target(&mut db);
    let before = f.version();
    assert_eq!(
        f.write(&mut db, 9, Side::Target, entry(1), i64::MAX - 14),
        Err(Error::Overflow)
    );
    assert_eq!(f.version(), before);
    assert!(db.writes.is_empty());
    f.write(&mut db, 9, Side::Target, entry(1), i64::MAX - 15)
        .unwrap();
    let mut f = Fence::resume(&mut db, SCOPE).unwrap();
    let c = f.claim(&mut db, i64::MAX - 10).unwrap();
    assert_eq!(c.expires_utc, i64::MAX);
    f.checkpoint(&mut db, c, &[entry(1)], i64::MAX - 1).unwrap();
    assert_eq!(f.schedule(i64::MAX), Ok(Schedule::CaughtUp));
}

#[test]
fn a_write_behind_a_pinned_batch_must_leave_room_for_the_next_lease() -> Result<(), Error> {
    let mut db = Journal::default();
    let mut f = target(&mut db);
    f.write(&mut db, 9, Side::Target, entry(1), 104)?;
    let claim = f.claim(&mut db, i64::MAX - 10)?;
    let before = db.row.clone();
    assert_eq!(
        f.write(&mut db, 9, Side::Target, entry(2), i64::MAX - 9),
        Err(Error::Overflow)
    );
    assert_eq!(db.row, before);
    assert_eq!(db.writes, [(Side::Target, entry(1))]);
    let mut f = Fence::resume(&mut db, SCOPE)?;
    assert_eq!(
        f.checkpoint(&mut db, claim, &[entry(1)], i64::MAX - 1)?,
        Outcome::Advanced
    );
    assert_eq!(f.schedule(i64::MAX)?, Schedule::CaughtUp);
    Ok(())
}

#[test]
fn replay_of_a_delta_after_restart_preserves_subsequent_work() {
    let mut db = Journal::default();
    let mut f = target(&mut db);
    f.write(&mut db, 9, Side::Target, entry(1), 104).unwrap();
    let c = f.claim(&mut db, 109).unwrap();
    f.checkpoint(&mut db, c, &[entry(1)], 110).unwrap();
    f.write(&mut db, 9, Side::Target, entry(2), 111).unwrap();
    let mut f = Fence::resume(&mut db, SCOPE).unwrap();
    let before = db.row.clone();
    assert_eq!(
        f.checkpoint(&mut db, c, &[entry(1)], 112),
        Ok(Outcome::AlreadyCommitted)
    );
    assert_eq!(db.row, before);
    assert_eq!(f.progress(Side::Target), (1, 2));
    assert_eq!(f.schedule(112), Ok(Schedule::WaitUntil(116)));
    let second = f.claim(&mut db, 116).unwrap();
    assert_eq!((second.batch.after, second.batch.through), (1, 2));
}
