//! Offline, synthetic PDF captures. The runner reports Incomplete as Pending.
//! Blocked interactions retain their specific viewport error. Live engine and
//! screen-reader qualification remain pending.

use serde_json::json;
use setjoin_contracts::ids::Digest;
use setjoin_mime::pdf::{inspect_pdf_package, PdfAdmissionLimits, PdfAdmissionOutcome};
use setjoin_office::{
    office_a11y_keymap::{Binding, Command, FocusScope, Keymap, Shortcut},
    pdf_oracle_harness::{
        evaluate, FixtureCategory, OracleEngine, OracleEntry, OracleOutput, PageGeometry,
        Scorecard, Verdict,
    },
    pdf_wasm_viewport::{
        parity::{self, Comparison, Corpus},
        validate_dependencies, Document, Error, Message, Point, Rect, Render, Tile, Usage,
        ViewportFlag, WorkerFailure,
    },
    pdf_wasm_viewport_host::{HostConfig, PolicyError},
    sidecar_admin_policy::ResolvedDependency,
    token_hash_bytes,
};

const PDF: &[u8] = b"%PDF-1.7\n/ObjStm\n%%EOF";

fn captures<'a>(digest: &'a str, output: OracleOutput<'a>) -> [OracleEntry<'a>; 4] {
    [
        OracleEngine::Pdf24,
        OracleEngine::StirlingPdf,
        OracleEngine::AcrobatPro,
        OracleEngine::Pdfcraft,
    ]
    .map(|engine| OracleEntry {
        engine,
        oracle_version: "synthetic-1",
        fixture_sha256: digest,
        executed_at_unix: 1_800_000_000,
        output: Some(output),
    })
}

#[test]
fn geometry_tolerance_is_centered_on_pdfcraft_for_every_reference() {
    let digest = token_hash_bytes(PDF);
    let page = PageGeometry {
        width_millipoints: 612_000,
        height_millipoints: 792_000,
        rotation_degrees: 0,
    };
    let pages = [
        page,
        PageGeometry {
            rotation_degrees: 90,
            ..page
        },
    ];
    let mut runs = captures(&digest, OracleOutput::PageGeometry(&pages));
    let exact = FixtureCategory::PageGeometry {
        tolerance_millipoints: 0,
    };
    let bounded = FixtureCategory::PageGeometry {
        tolerance_millipoints: 5,
    };
    assert_eq!(evaluate(PDF, exact, &runs), Verdict::Pass);

    // Opposite edges are both in bounds even though the references differ by ten.
    let mut lower = pages;
    lower[1].width_millipoints -= 5;
    lower[1].height_millipoints += 5;
    let mut upper = pages;
    upper[1].width_millipoints += 5;
    upper[1].height_millipoints -= 5;
    runs[0].output = Some(OracleOutput::PageGeometry(&lower));
    runs[1].output = Some(OracleOutput::PageGeometry(&upper));
    assert_eq!(evaluate(PDF, exact, &runs), Verdict::Fail);
    assert_eq!(evaluate(PDF, bounded, &runs), Verdict::Pass);

    lower[1].width_millipoints -= 1;
    upper[1].height_millipoints -= 1;
    let rotated = [page, page];
    let mut invalid = pages;
    invalid[1].rotation_degrees = 45;
    for (reference, expected) in [
        (&lower[..], Verdict::Fail),
        (&upper[..], Verdict::Fail),
        (&rotated[..], Verdict::Fail),
        (&pages[..1], Verdict::Fail),
        (&invalid[..], Verdict::Incomplete),
        (&pages[..0], Verdict::Incomplete),
    ] {
        for index in 0..3 {
            let mut runs = captures(&digest, OracleOutput::PageGeometry(&pages));
            runs[index].output = Some(OracleOutput::PageGeometry(reference));
            assert_eq!(
                evaluate(PDF, bounded, &runs),
                expected,
                "{:?}: {reference:?}",
                runs[index].engine
            );
        }
    }
}

#[test]
fn missing_captures_and_provenance_stay_pending_but_a_wrong_input_fails() {
    let digest = token_hash_bytes(PDF);
    let runs = captures(&digest, OracleOutput::TextExtraction(""));
    let grade =
        |entries: &[OracleEntry<'_>]| evaluate(PDF, FixtureCategory::TextExtraction, entries);
    assert_eq!(grade(&runs), Verdict::Pass);
    assert_eq!(grade(&runs[..3]), Verdict::Incomplete);
    let other = token_hash_bytes(b"%PDF-1.7\n%%EOF");
    for (index, &entry) in runs.iter().enumerate() {
        let mut changed = runs;
        for pending in [
            OracleEntry {
                output: None,
                ..entry
            },
            OracleEntry {
                oracle_version: " ",
                ..entry
            },
            OracleEntry {
                executed_at_unix: 0,
                ..entry
            },
            OracleEntry {
                fixture_sha256: "",
                ..entry
            },
            runs[(index + 1) % runs.len()],
        ] {
            changed[index] = pending;
            assert_eq!(grade(&changed), Verdict::Incomplete, "{:?}", entry.engine);
        }
        changed[index] = OracleEntry {
            fixture_sha256: &other,
            ..entry
        };
        assert_eq!(grade(&changed), Verdict::Fail, "{:?}", entry.engine);
    }
}

#[test]
fn scorecard_distinguishes_missing_evidence_from_a_proven_redaction_leak() {
    let digest = token_hash_bytes(PDF);
    let category = FixtureCategory::TrueRedaction {
        tokens: &[b"marker"],
    };
    let mut runs = captures(
        &digest,
        OracleOutput::TrueRedaction {
            extracted_text: Some(""),
            object_stream_bytes: Some(b""),
        },
    );
    let clean = evaluate(PDF, category, &runs);
    assert_eq!(clean, Verdict::Pass);
    let leak = OracleOutput::TrueRedaction {
        extracted_text: Some(""),
        object_stream_bytes: Some(b"\xffmarker\0"),
    };
    runs[0].output = Some(leak);
    let reference_failure = evaluate(PDF, category, &runs);
    assert_eq!(reference_failure, Verdict::Fail);
    runs[0].output = None;
    runs[3].output = Some(leak);
    let critical = evaluate(PDF, category, &runs);
    assert_eq!(critical, Verdict::FailCriticalFauxRedaction);
    runs[0].output = runs[1].output;
    runs[3].output = Some(OracleOutput::TrueRedaction {
        extracted_text: Some(""),
        object_stream_bytes: None,
    });
    let pending = evaluate(PDF, category, &runs);
    assert_eq!(pending, Verdict::Incomplete);

    let mut card = Scorecard::default();
    for (verdict, counter) in [
        (pending, "incomplete"),
        (critical, "critical_fail"),
        (reference_failure, "fail"),
        (clean, "pass"),
    ] {
        assert_eq!(card.record(verdict), Ok(()));
        assert_eq!(card.to_json()[counter], 1);
    }
    assert_eq!(
        card.to_json(),
        json!({"pass": 1, "fail": 1, "critical_fail": 1, "incomplete": 1})
    );
}

const TILE: Tile = Tile {
    width: 100,
    height: 100,
    sha256: Digest([1; 32]),
};

#[test]
fn host_enforces_pixel_bounds_per_tile_even_when_the_corpus_average_passes() {
    let exact = Comparison {
        phase_a: TILE,
        phase_b: TILE,
        differing_pixels: 0,
    };
    let changed = Comparison {
        phase_b: Tile {
            sha256: Digest([2; 32]),
            ..TILE
        },
        differing_pixels: 10,
        ..exact
    };
    let corpus = Corpus {
        cjk: &[exact],
        rotated_pages: &[exact, changed],
        annotations: &[exact],
        vector_paths: &[exact],
    };
    let policy = |tolerance_ppm| {
        HostConfig {
            tolerance_ppm,
            ..HostConfig::default()
        }
        .validate()
    };
    let default_config = HostConfig::default();
    assert_eq!(default_config.tolerance_ppm, 0);
    let strict = default_config.validate().expect("default host policy");
    let matching = Corpus {
        rotated_pages: &[exact],
        ..corpus
    };
    assert_eq!(strict.evaluate(&matching), parity::Verdict::Pass);
    assert_eq!(strict.evaluate(&corpus), parity::Verdict::Fail);
    assert_eq!(
        policy(999).expect("within bounds").evaluate(&corpus),
        parity::Verdict::Fail
    );
    let maximum = policy(1_000).expect("inclusive upper bound");
    assert_eq!(maximum.evaluate(&corpus), parity::Verdict::Pass);
    for invalid in [
        Comparison {
            differing_pixels: 11,
            ..changed
        },
        Comparison {
            differing_pixels: 0,
            ..changed
        },
        Comparison {
            differing_pixels: 1,
            ..exact
        },
    ] {
        let bad = Corpus {
            rotated_pages: &[exact, invalid],
            ..corpus
        };
        assert_eq!(maximum.evaluate(&bad), parity::Verdict::Fail, "{invalid:?}");
    }
    let missing = Corpus {
        annotations: &[],
        ..corpus
    };
    assert_eq!(maximum.evaluate(&missing), parity::Verdict::Fail);
    for ppm in [1_001, u32::MAX] {
        assert_eq!(policy(ppm).err(), Some(PolicyError::CorpusTolerance));
        assert_eq!(parity::evaluate(&matching, ppm), parity::Verdict::Fail);
    }
}

fn focus_bindings() -> [Binding<'static>; 8] {
    use Command::{DismissModal, FocusNext, FocusPrevious, LeaveToolbar};
    use FocusScope::{Editor, Modal, Toolbar};

    let tab = Shortcut {
        key: "Tab",
        ..Shortcut::default()
    };
    let back = Shortcut { shift: true, ..tab };
    let escape = Shortcut {
        key: "Escape",
        ..tab
    };
    let bind = |scope, shortcut, command, announcement| Binding {
        scope,
        shortcut,
        command,
        announcement,
    };
    [
        bind(Editor, tab, FocusNext, "Next page region"),
        bind(Editor, back, FocusPrevious, "Previous page region"),
        bind(Toolbar, tab, FocusNext, "Next tool"),
        bind(Toolbar, back, FocusPrevious, "Previous tool"),
        bind(Toolbar, escape, LeaveToolbar, "Return to page"),
        bind(Modal, tab, FocusNext, "Next field"),
        bind(Modal, back, FocusPrevious, "Previous field"),
        bind(Modal, escape, DismissModal, "Close dialog"),
    ]
}

#[test]
fn editor_focus_requires_a_ready_frame_and_read_only_edits_stay_blocked() -> Result<(), Error> {
    use FocusScope::{Editor, Modal, Toolbar};

    let bindings = focus_bindings();
    let keymap = Keymap::new(&bindings).expect("complete scope bindings");
    let tab = Shortcut {
        key: "Tab",
        ..Shortcut::default()
    };
    let editor = *keymap.resolve(Editor, tab).expect("editor Tab");
    assert_eq!(editor.announcement, "Next page region");
    let extent = Point { x: 612.0, y: 792.0 };
    let focus = Rect {
        start: Point { x: 600.0, y: 780.0 },
        end: extent,
    };
    let mirror = |binding| Message::AccessibilityMirror { focus, binding };
    let admission = inspect_pdf_package(PDF, PdfAdmissionLimits::default()).outcome;
    assert!(matches!(admission, PdfAdmissionOutcome::ReadOnly(_)));
    let document = Document {
        admission: &admission,
        page_count: 1,
        signed: false,
        delete_protected: false,
        legal_hold: false,
        worm: false,
    };
    let dependency = ResolvedDependency {
        name: "pdf-core",
        spdx: "MIT OR Apache-2.0",
        classes: &[],
    };
    let build = validate_dependencies(&["pdf-core"], &[dependency]).expect("reviewed build");
    let policy = HostConfig::default()
        .validate()
        .expect("default host policy");
    let mut view = policy.open(ViewportFlag::WasmQualification, build, document)?;
    let render = Render {
        page: 1,
        zoom: 2.0,
        dpi: 96.0,
    };
    let frame = view.begin(render, extent)?;
    assert_eq!(
        view.validate(frame, mirror(editor), None),
        Err(Error::NotReady)
    );
    let usage = Usage {
        peak_pages: 1,
        elapsed_ms: 1,
    };
    view.finish(frame, usage, Ok(TILE))?;
    view.validate(frame, mirror(editor), None)?;
    let outside = Message::AccessibilityMirror {
        focus: Rect {
            end: Point { x: 613.0, ..extent },
            ..focus
        },
        binding: editor,
    };
    assert_eq!(
        view.validate(frame, outside, None),
        Err(Error::InvalidGeometry)
    );
    for binding in [
        *keymap.resolve(Modal, tab).expect("modal Tab"),
        *keymap.resolve(Toolbar, tab).expect("toolbar Tab"),
        Binding {
            announcement: " ",
            ..editor
        },
        Binding {
            shortcut: Shortcut { ctrl: true, ..tab },
            ..editor
        },
    ] {
        assert_eq!(
            view.validate(frame, mirror(binding), None),
            Err(Error::InvalidMirror)
        );
    }
    assert_eq!(
        view.validate(frame, Message::AnnotationOverlay(focus), None),
        Err(Error::ReadOnly)
    );

    let next = view.begin(
        Render {
            zoom: 1.0,
            ..render
        },
        extent,
    )?;
    assert_eq!(
        view.validate(frame, mirror(editor), None),
        Err(Error::Stale)
    );
    let late = Usage {
        elapsed_ms: u64::from(policy.budget().timeout_ms),
        ..usage
    };
    assert_eq!(
        view.finish(next, late, Ok(TILE)),
        Err(Error::Worker(WorkerFailure::Timeout))
    );
    assert_eq!(view.finish(next, usage, Ok(TILE)), Err(Error::Stale));
    assert_eq!(view.validate(next, mirror(editor), None), Err(Error::Stale));
    Ok(())
}
