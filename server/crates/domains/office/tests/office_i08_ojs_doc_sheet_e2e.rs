//! I08 (#1155) exercises the public Office.js comparison with synthetic host evidence.

use setjoin_contracts::ids::{ActorId, Digest, NodeId, OperationId, SpaceId};
use setjoin_office::{
    office_js_sample::{
        Action, Calls, Comparison, Error, Event, Host, Live, LocalResult, Receipt, Run, Sample,
        Snapshot, Source, State, Target, Trace,
    },
    version_relay::File,
};
use setjoin_spreadsheet::CellAddr;

const CALLS: Calls = Calls {
    read: Digest([1; 32]),
    edited: Digest([2; 32]),
    callbacks: Digest([3; 32]),
};

fn word(start: u32, end: u32) -> Target {
    Target::WordRange { start, end }
}

fn area(sheet: u32, first: (u32, u32), last: (u32, u32)) -> Target {
    Target::ExcelArea {
        sheet,
        first: CellAddr::new(first.0, first.1).expect("first cell in grid"),
        last: CellAddr::new(last.0, last.1).expect("last cell in grid"),
    }
}

fn copies(host: Host, target: Target) -> (Run<'static>, Run<'static>) {
    let reference = Run {
        sample: Sample {
            source: Source::ApprovedIsolatedOriginal,
            add_in: "range-editor",
            add_in_version: "1.0",
            package_sha256: Digest([4; 32]),
            host,
            target,
            sample_id: "edit-selection",
            input_sha256: Digest([5; 32]),
            steps_sha256: Digest([6; 32]),
            role: "editor",
            language: "en",
            region: "US",
            settings_sha256: Digest([7; 32]),
        },
        build: "reference",
        file: File {
            tenant_id: 1,
            space: SpaceId::new(2).expect("space"),
            node: NodeId::new(3).expect("reference copy"),
        },
        actor: ActorId::new(4).expect("editor"),
        operation: OperationId([1; 16]),
        base_revision: 7,
        permission_epoch: 3,
    };
    let candidate = Run {
        build: "candidate",
        file: File {
            node: NodeId::new(5).expect("candidate copy"),
            ..reference.file
        },
        operation: OperationId([2; 16]),
        base_revision: 19,
        ..reference
    };
    (reference, candidate)
}

fn assert_invalid(host: Host, target: Target) {
    let (reference, candidate) = copies(host, target);
    assert_eq!(
        Comparison::new(reference, candidate).err(),
        Some(Error::InvalidRun),
        "{host:?} {target:?}"
    );
}

#[test]
fn word_rejects_empty_reversed_and_out_of_body_offsets() {
    for target in [
        word(0, 0),
        word(1_000_000, 1_000_000),
        word(10, 9),
        word(0, 1_000_001),
        word(1_000_000, 1_000_001),
        area(1, (1, 1), (1, 1)),
    ] {
        assert_invalid(Host::Word, target);
    }
}

#[test]
fn excel_requires_a_sheet_and_an_ordered_inclusive_area_within_budget() {
    for target in [
        area(0, (2, 3), (2, 3)),
        area(1, (3, 3), (2, 3)),
        area(1, (2, 4), (2, 3)),
        area(1, (2, 3), (18, 243)), // 17 * 241 = 4,097 cells
        area(1, (1, 1), (CellAddr::MAX_ROW, CellAddr::MAX_COLUMN)),
        word(0, 1),
    ] {
        assert_invalid(Host::Excel, target);
    }
}

fn save_and_replay(comparison: &mut Comparison<'_>, run: &Run<'_>, other: Target) {
    let mut live = Live {
        run,
        permission_epoch: run.permission_epoch,
        can_read_write: true,
        head: Snapshot {
            revision: run.base_revision,
            file_sha256: run.sample.input_sha256,
        },
    };
    let events = |target| {
        [
            Event::Selected(target),
            Event::Read(CALLS.read),
            Event::Edited(CALLS.edited),
            Event::Triggered(run.sample.host, CALLS.callbacks),
        ]
    };
    let wrong = Trace {
        run,
        events: &events(other),
    };
    assert_eq!(comparison.prepare(&live, &wrong), Err(Error::InvalidTrace));

    let trace = Trace {
        run,
        events: &events(run.sample.target),
    };
    assert_eq!(comparison.prepare(&live, &trace), Ok(Action::PlanOnce));
    assert_eq!(
        comparison.settle(&live, &trace, Receipt::Unknown),
        Ok(State::Reserved(CALLS))
    );
    assert_eq!(comparison.prepare(&live, &trace), Ok(Action::AwaitReceipt));

    let saved = Snapshot {
        revision: run.base_revision + 1,
        file_sha256: Digest([8; 32]),
    };
    live.head = saved;
    let receipt = |target| Receipt::Committed {
        operation: run.operation,
        saved,
        reopened: saved,
        target,
        value: CALLS.edited,
    };
    assert_eq!(
        comparison.settle(&live, &trace, receipt(other)),
        Err(Error::InvalidReceipt)
    );
    assert_eq!(comparison.review().local, LocalResult::Pending);
    assert_eq!(
        comparison.settle(&live, &trace, receipt(run.sample.target)),
        Ok(State::Saved(CALLS, saved))
    );
    assert_eq!(comparison.prepare(&live, &trace), Ok(Action::Replay(saved)));
}

fn compare_copies(host: Host, target: Target, other: Target) -> Result<(), Error> {
    let (reference, candidate) = copies(host, target);
    let (_, different_selection) = copies(host, other);
    assert_eq!(
        Comparison::new(reference, different_selection).err(),
        Some(Error::ScopeMismatch)
    );
    let mut comparison = Comparison::new(reference, candidate)?;
    save_and_replay(&mut comparison, &reference, other);
    assert_eq!(comparison.review().candidate.state, State::Fresh);
    assert_eq!(comparison.review().local, LocalResult::Pending);
    save_and_replay(&mut comparison, &candidate, other);
    assert_eq!(comparison.review().local, LocalResult::SyntheticMatch);
    Ok(())
}

#[test]
fn word_accepts_the_full_body_and_its_final_utf16_unit() -> Result<(), Error> {
    let full = word(0, 1_000_000);
    let last = word(999_999, 1_000_000);
    compare_copies(Host::Word, full, word(0, 999_999))?;
    compare_copies(Host::Word, last, full)
}

#[test]
fn excel_binds_the_exact_rectangle_and_sheet_at_the_limits() -> Result<(), Error> {
    let corner = (CellAddr::MAX_ROW, CellAddr::MAX_COLUMN);
    let first = (corner.0 - 15, corner.1 - 255); // 16 * 256 = 4,096 cells
    let block = area(2, first, corner);
    compare_copies(Host::Excel, block, area(3, first, corner))?;
    compare_copies(Host::Excel, block, area(2, first, first))?;
    compare_copies(Host::Excel, area(2, corner, corner), block)
}
