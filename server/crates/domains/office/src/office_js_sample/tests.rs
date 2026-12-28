use super::*;
use setjoin_contracts::ids::{NodeId, SpaceId};

const WORD: Target = Target::WordRange { start: 0, end: 12 };
const SLIDE: Target = Target::SlideObject { slide: 2, shape: 3 };
const INPUT: Digest = Digest([1; 32]);
const READ: Digest = Digest([2; 32]);
const EDIT: Digest = Digest([3; 32]);
const CALLBACKS: Digest = Digest([4; 32]);
const SAVED: Snapshot = Snapshot {
    revision: 8,
    file_sha256: Digest([5; 32]),
};

fn area(row: u32, column: u32) -> Target {
    Target::ExcelArea {
        sheet: 1,
        first: CellAddr::new(1, 1).expect("A1"),
        last: CellAddr::new(row, column).expect("valid grid endpoint"),
    }
}

fn pair(host: Host, target: Target) -> (Run<'static>, Run<'static>) {
    let reference = Run {
        sample: Sample {
            source: Source::ApprovedIsolatedOriginal,
            add_in: "sample",
            add_in_version: "1.0",
            package_sha256: Digest([6; 32]),
            host,
            target,
            sample_id: "synthetic-1",
            input_sha256: INPUT,
            steps_sha256: Digest([7; 32]),
            role: "editor",
            language: "zh",
            region: "CN",
            settings_sha256: Digest([8; 32]),
        },
        build: "ref-1",
        file: File {
            tenant_id: 1,
            space: SpaceId::new(2).expect("space"),
            node: NodeId::new(3).expect("reference copy"),
        },
        actor: ActorId::new(4).expect("actor"),
        operation: OperationId([1; 16]),
        base_revision: 7,
        permission_epoch: 9,
    };
    let mut candidate = reference;
    candidate.build = "candidate-2";
    candidate.file.node = NodeId::new(5).expect("candidate copy");
    candidate.operation = OperationId([2; 16]);
    (reference, candidate)
}

fn live<'a>(run: &'a Run<'a>) -> Live<'a> {
    Live {
        run,
        permission_epoch: 9,
        can_read_write: true,
        head: Snapshot {
            revision: 7,
            file_sha256: INPUT,
        },
    }
}

fn events(run: &Run<'_>) -> [Event; 4] {
    [
        Event::Selected(run.sample.target),
        Event::Read(READ),
        Event::Edited(EDIT),
        Event::Triggered(run.sample.host, CALLBACKS),
    ]
}

fn commit(operation: OperationId, target: Target, saved: Snapshot) -> Receipt {
    Receipt::Committed {
        operation,
        saved,
        reopened: saved,
        target,
        value: EDIT,
    }
}

fn complete(plan: &mut Comparison<'_>, run: &Run<'_>, log: &[Event], saved: Snapshot) {
    let mut current = live(run);
    let trace = Trace { run, events: log };
    assert_eq!(plan.prepare(&current, &trace), Ok(Action::PlanOnce));
    current.head = saved;
    let receipt = commit(run.operation, run.sample.target, saved);
    let result = plan.settle(&current, &trace, receipt);
    assert!(matches!(result, Ok(State::Saved(_, s)) if s == saved));
    assert_eq!(plan.settle(&current, &trace, receipt), result);
    assert_eq!(plan.prepare(&current, &trace), Ok(Action::Replay(saved)));
}

#[test]
fn each_host_needs_both_independent_reopens() -> Result<(), Error> {
    for (host, target) in [
        (Host::Word, WORD),
        (Host::Excel, area(64, 64)),
        (Host::PowerPoint, SLIDE),
    ] {
        let (a, b) = pair(host, target);
        let mut plan = Comparison::new(a, b)?;
        complete(&mut plan, &a, &events(&a), SAVED);
        assert_eq!(plan.review().local, LocalResult::Pending);
        complete(&mut plan, &b, &events(&b), SAVED);
        let report = plan.review();
        assert_eq!(report.local, LocalResult::SyntheticMatch);
        assert_eq!(report.reference.run, a);
        assert_eq!(report.candidate.run, b);
    }
    Ok(())
}

#[test]
fn different_reads_callbacks_or_saved_files_stay_visible() -> Result<(), Error> {
    let (a, b) = pair(Host::Word, WORD);
    let [select, read, edit, trigger] = events(&b);
    let other = Digest([99; 32]);
    for (log, saved) in [
        ([select, Event::Read(other), edit, trigger], SAVED),
        (
            [select, read, edit, Event::Triggered(Host::Word, other)],
            SAVED,
        ),
        (
            events(&b),
            Snapshot {
                file_sha256: other,
                ..SAVED
            },
        ),
    ] {
        let mut plan = Comparison::new(a, b)?;
        complete(&mut plan, &a, &events(&a), SAVED);
        complete(&mut plan, &b, &log, saved);
        let report = plan.review();
        assert_eq!(report.local, LocalResult::Difference);
        assert_ne!(report.reference.state, report.candidate.state);
    }
    Ok(())
}

#[test]
fn reject_substitutes_shared_copies_or_unpaired_inputs() {
    let (a, b) = pair(Host::Word, WORD);
    for source in [Source::Unavailable, Source::Unapproved, Source::Rewrite] {
        let mut bad = b;
        bad.sample.source = source;
        assert_eq!(Comparison::new(a, bad).err(), Some(Error::OriginalRequired));
    }
    for sample in [
        Sample {
            package_sha256: READ,
            ..b.sample
        },
        Sample {
            add_in_version: "2.0",
            ..b.sample
        },
        Sample {
            host: Host::PowerPoint,
            target: SLIDE,
            ..b.sample
        },
        Sample {
            input_sha256: READ,
            ..b.sample
        },
        Sample {
            steps_sha256: READ,
            ..b.sample
        },
        Sample {
            settings_sha256: READ,
            ..b.sample
        },
        Sample {
            role: "guest",
            ..b.sample
        },
        Sample {
            language: "de",
            ..b.sample
        },
    ] {
        assert_eq!(
            Comparison::new(a, Run { sample, ..b }).err(),
            Some(Error::ScopeMismatch)
        );
    }
    for bad in [
        Run { file: a.file, ..b },
        Run {
            operation: a.operation,
            ..b
        },
        Run {
            file: File {
                tenant_id: 2,
                ..b.file
            },
            ..b
        },
        Run {
            actor: ActorId::new(77).expect("other actor"),
            ..b
        },
    ] {
        assert_eq!(Comparison::new(a, bad).err(), Some(Error::ScopeMismatch));
    }
}

#[test]
fn reject_invalid_bounds_even_on_identical_inputs() {
    for (host, target) in [
        (Host::Word, SLIDE),
        (Host::Word, Target::WordRange { start: 3, end: 3 }),
        (
            Host::Word,
            Target::WordRange {
                start: 3,
                end: u32::MAX,
            },
        ),
        (Host::Excel, area(1, 4097)),
        (Host::Excel, area(CellAddr::MAX_ROW, CellAddr::MAX_COLUMN)),
        (Host::PowerPoint, Target::SlideObject { slide: 1, shape: 0 }),
    ] {
        let (a, b) = pair(host, target);
        assert_eq!(Comparison::new(a, b).err(), Some(Error::InvalidRun));
    }
    let (a, b) = pair(Host::Word, WORD);
    let long = "x".repeat(97);
    for build in ["", "bad\nlabel", " padded", long.as_str()] {
        assert_eq!(
            Comparison::new(a, Run { build, ..b }).err(),
            Some(Error::InvalidRun)
        );
    }
    for bad in [
        Run {
            base_revision: u64::MAX,
            ..b
        },
        Run {
            permission_epoch: 0,
            ..b
        },
        Run {
            sample: Sample {
                package_sha256: EMPTY,
                ..b.sample
            },
            ..b
        },
    ] {
        assert_eq!(Comparison::new(a, bad).err(), Some(Error::InvalidRun));
    }
}

#[test]
fn only_an_ordered_host_bound_edit_reserves_the_copy() -> Result<(), Error> {
    let (a, b) = pair(Host::Word, WORD);
    let mut plan = Comparison::new(a, b)?;
    let [select, read, edit, trigger] = events(&a);
    for log in [
        &[select, read, edit][..],
        &[select, read, edit, trigger, trigger],
        &[select, edit, read, trigger],
        &[Event::Selected(SLIDE), read, edit, trigger],
        &[select, read, Event::Edited(READ), trigger],
        &[select, Event::Read(EMPTY), edit, trigger],
        &[select, read, edit, Event::Triggered(Host::Excel, CALLBACKS)],
    ] {
        let trace = Trace {
            run: &a,
            events: log,
        };
        assert_eq!(plan.prepare(&live(&a), &trace), Err(Error::InvalidTrace));
    }
    assert_eq!(plan.review().reference.state, State::Fresh);
    complete(&mut plan, &a, &events(&a), SAVED);
    Ok(())
}

#[test]
fn contention_lost_ack_and_failure_never_reserve_twice() -> Result<(), Error> {
    let (a, b) = pair(Host::Excel, area(3, 4));
    let mut plan = Comparison::new(a, b)?;
    let trace = Trace {
        run: &b,
        events: &events(&b),
    };
    let mut current = live(&b);
    current.head.revision = 8;
    assert_eq!(plan.prepare(&current, &trace), Err(Error::Conflict));
    current.head.revision = 7;
    assert_eq!(
        plan.settle(&current, &trace, Receipt::Failed(b.operation)),
        Err(Error::InvalidReceipt)
    );
    assert_eq!(plan.prepare(&current, &trace), Ok(Action::PlanOnce));
    assert!(matches!(
        plan.settle(&current, &trace, Receipt::Unknown),
        Ok(State::Reserved(_))
    ));
    assert_eq!(plan.prepare(&current, &trace), Ok(Action::AwaitReceipt));
    let [select, read, _, trigger] = events(&b);
    let changed = Trace {
        run: &b,
        events: &[select, read, Event::Edited(INPUT), trigger],
    };
    assert_eq!(plan.prepare(&current, &changed), Err(Error::ReplayMismatch));
    assert_eq!(
        plan.settle(&current, &changed, Receipt::Failed(b.operation)),
        Err(Error::ReplayMismatch)
    );
    assert_eq!(
        plan.settle(&current, &trace, Receipt::Failed(a.operation)),
        Err(Error::InvalidReceipt)
    );
    assert!(matches!(
        plan.settle(&current, &trace, Receipt::Failed(b.operation)),
        Ok(State::Failed(_))
    ));
    assert_eq!(plan.prepare(&current, &trace), Err(Error::Failed));
    assert_eq!(plan.review().local, LocalResult::Failed);
    Ok(())
}

#[test]
fn scope_and_live_permissions_apply_to_reservation_receipt_and_replay() -> Result<(), Error> {
    let (a, b) = pair(Host::PowerPoint, SLIDE);
    let mut plan = Comparison::new(a, b)?;
    let trace = Trace {
        run: &a,
        events: &events(&a),
    };
    let mut current = live(&a);
    let mut foreign = a;
    foreign.file.tenant_id = 44;
    assert_eq!(
        plan.prepare(&live(&foreign), &trace),
        Err(Error::ScopeMismatch)
    );
    current.can_read_write = false;
    assert_eq!(plan.prepare(&current, &trace), Err(Error::Denied));
    current.can_read_write = true;
    assert_eq!(plan.prepare(&current, &trace), Ok(Action::PlanOnce));
    current.head = SAVED;
    let receipt = commit(a.operation, SLIDE, SAVED);
    current.permission_epoch = 10;
    assert_eq!(plan.settle(&current, &trace, receipt), Err(Error::Denied));
    current.permission_epoch = 9;
    let other = Trace {
        run: &b,
        events: &events(&b),
    };
    assert_eq!(
        plan.settle(&current, &other, receipt),
        Err(Error::ScopeMismatch)
    );
    assert!(matches!(
        plan.settle(&current, &trace, receipt),
        Ok(State::Saved(..))
    ));
    current.can_read_write = false;
    assert_eq!(plan.prepare(&current, &trace), Err(Error::Denied));
    current.can_read_write = true;
    current.head.revision = 9;
    assert_eq!(plan.prepare(&current, &trace), Err(Error::Conflict));
    Ok(())
}

#[test]
fn confirmation_requires_the_exact_reopened_file_object_and_value() -> Result<(), Error> {
    let (a, b) = pair(Host::Word, WORD);
    let mut plan = Comparison::new(a, b)?;
    let trace = Trace {
        run: &a,
        events: &events(&a),
    };
    let mut current = live(&a);
    assert_eq!(plan.prepare(&current, &trace), Ok(Action::PlanOnce));
    assert!(matches!(
        plan.settle(&current, &trace, Receipt::Unknown),
        Ok(State::Reserved(_))
    ));
    let base = current.head;
    current.head = SAVED;
    for receipt in [
        commit(b.operation, WORD, SAVED),
        commit(a.operation, SLIDE, SAVED),
        commit(a.operation, WORD, base),
        Receipt::Committed {
            operation: a.operation,
            saved: SAVED,
            reopened: base,
            target: WORD,
            value: EDIT,
        },
        Receipt::Committed {
            operation: a.operation,
            saved: SAVED,
            reopened: SAVED,
            target: WORD,
            value: READ,
        },
    ] {
        assert_eq!(
            plan.settle(&current, &trace, receipt),
            Err(Error::InvalidReceipt)
        );
        assert_eq!(plan.prepare(&current, &trace), Err(Error::Conflict));
    }
    let saved = plan.settle(&current, &trace, commit(a.operation, WORD, SAVED))?;
    assert_eq!(
        plan.settle(&current, &trace, Receipt::Failed(a.operation)),
        Err(Error::ReplayMismatch)
    );
    assert_eq!(plan.review().reference.state, saved);
    Ok(())
}
