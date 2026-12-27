use super::*;
use crate::craft_sidecar_catalog::{
    EXCLUDED_AGPL_APPS, EXCLUDED_NON_APP_REPOS, FORBIDDEN_DEP_CLASSES,
};
use crate::office_a11y_keymap::{Command, Shortcut};
use crate::sidecar_admin_policy::ResolvedDependency;
use parity::{evaluate, Comparison, Corpus, Verdict};
use setjoin_mime::pdf::{inspect_pdf_package, PdfAdmissionLimits};

const DEP: ResolvedDependency<'static> = ResolvedDependency {
    name: "pdf-core",
    spdx: "MIT OR Apache-2.0",
    classes: &[],
};

fn build() -> Result<ApprovedBuild, DependencyError> {
    validate_dependencies(&["pdf-core"], &[DEP])
}

fn assert_rejected_label(name: &str, error: DependencyError) {
    let dep = ResolvedDependency { name, ..DEP };
    let classified = ResolvedDependency {
        classes: &["render", name],
        ..DEP
    };
    assert_eq!(
        validate_dependencies(&["pdf-core"], &[classified]),
        Err(error),
        "class {name:?}"
    );
    assert_eq!(
        validate_dependencies(&["pdf-core"], &[DEP, dep.clone()]),
        Err(error),
        "graph name {name:?}"
    );
    assert_eq!(
        validate_dependencies(&["pdf-core", name], &[DEP]),
        Err(error),
        "allowlist entry {name:?}"
    );
    assert_eq!(
        validate_dependencies(&[name], &[dep]),
        Err(error),
        "allowlisted package {name:?}"
    );
}

#[test]
fn invalid_segments_are_rejected_before_forbidden_names() {
    for name in [
        "",
        " ",
        "e gui",
        "cloud - api",
        "pdf.core",
        "pdf-\u{e9}",
        &"x".repeat(129),
        "-egui",
        "_cloud_sync",
        "winit-",
        "eframe_",
        "http--server",
        "artcraft__account",
        "suite-_account",
        "cloud_-sync",
        "---",
        "___",
        "-_",
    ] {
        assert_rejected_label(name, DependencyError::InvalidInventory);
    }
}

#[test]
fn catalog_exclusions_apply_to_names_and_classes() {
    for &name in FORBIDDEN_DEP_CLASSES
        .iter()
        .chain(EXCLUDED_AGPL_APPS)
        .chain(EXCLUDED_NON_APP_REPOS)
    {
        assert_rejected_label(name, DependencyError::Forbidden);
    }
    for name in [
        " TokenCraft ",
        "CRAFT_LIBS",
        "ArtCraft_Services",
        " EFRAME ",
        "Winit",
        "suite_account",
        "HTTP_SERVER",
    ] {
        assert_rejected_label(name, DependencyError::Forbidden);
    }
}

#[test]
fn forbidden_families_match_whole_segments_anywhere() -> Result<(), DependencyError> {
    for name in [
        "egui-winit",
        "egui-wgpu",
        "pdf-egui",
        "eframe-web",
        "pdf_EFRAME_core",
        "winit-core",
        "pdf-winit",
        "artcraft-account-client",
        "pdf-artcraft-account",
        "suite-account-client",
        "pdf_suite-ACCOUNT_core",
        "cloud-sync",
        " CLOUD_storage ",
        "craft-cloud",
        "artcraft-cloud",
        "pdf-cloud-sync",
        "tiny-http-server",
        "http-server-core",
        "tiny_HTTP_server_core",
    ] {
        assert_rejected_label(name, DependencyError::Forbidden);
    }
    for name in [
        "pdf2_cloudless",
        "egui2-eframe2-winit2",
        "http-client-server",
        "suite-local-account",
        "artcraft-accounting",
        "craft-libs-extra",
    ] {
        let dep = ResolvedDependency {
            name,
            classes: &[name],
            ..DEP
        };
        validate_dependencies(&[name], &[dep])?;
    }
    Ok(())
}

#[test]
fn build_requires_reviewed_names_and_bounded_inventories() -> Result<(), DependencyError> {
    use DependencyError::*;
    assert_eq!(validate_dependencies(&["other"], &[DEP]), Err(Unlisted));
    assert_eq!(validate_dependencies(&[], &[DEP]), Err(InvalidInventory));
    assert_eq!(
        validate_dependencies(&["pdf-core"], &[]),
        Err(InvalidInventory)
    );
    assert_eq!(
        validate_dependencies(&["pdf-core"; 513], &[DEP]),
        Err(InvalidInventory)
    );
    assert_eq!(
        validate_dependencies(&["pdf-core"], &vec![DEP; 513]),
        Err(InvalidInventory)
    );
    let many = ResolvedDependency {
        classes: &["alias"; 17],
        ..DEP
    };
    assert_eq!(
        validate_dependencies(&["pdf-core"], &[many]),
        Err(InvalidInventory)
    );
    validate_dependencies(&[" PDF_CORE "], &[DEP])?;
    Ok(())
}

#[test]
fn only_complete_reviewed_license_expressions_pass() -> Result<(), DependencyError> {
    for spdx in ["MIT", " miT\tOr  Apache-2.0 ", "APACHE-2.0 or mit"] {
        validate_dependencies(&["pdf-core"], &[ResolvedDependency { spdx, ..DEP }])?;
    }
    for spdx in [
        "",
        "AGPL-3.0",
        "AGPL-3.0+",
        "agpl-3.0-ONLY",
        " AGPL-3.0-or-later ",
        "MIT OR (aGpL-3.0-only AND MIT)",
        "MIT OR Apache-2.0 OR AGPL-3.0",
        "MIT OR AGPL - 3.0+",
        "Apache-2.0",
        &" ".repeat(257),
    ] {
        let dep = ResolvedDependency { spdx, ..DEP };
        assert_eq!(
            validate_dependencies(&["pdf-core"], &[dep]),
            Err(DependencyError::License)
        );
    }
    Ok(())
}

const BUDGET: Budget = Budget {
    memory_pages: MAX_MEMORY_PAGES,
    timeout_ms: MAX_TIMEOUT_MS,
};
const USAGE: Usage = Usage {
    peak_pages: 4,
    elapsed_ms: 4999,
};
const TILE: Tile = Tile {
    width: 256,
    height: 256,
    sha256: Digest([1; 32]),
};
const RENDER: Render = Render {
    page: 1,
    zoom: 1.0,
    dpi: 96.0,
};
const EXTENT: Point = Point { x: 612.0, y: 792.0 };
const RECT: Rect = Rect {
    start: Point { x: 0.0, y: 0.0 },
    end: EXTENT,
};

fn document<'a>() -> Document<'a> {
    static EDITABLE: PdfAdmissionOutcome = PdfAdmissionOutcome::SafeEditable;
    Document {
        admission: &EDITABLE,
        page_count: 2,
        signed: false,
        delete_protected: false,
        legal_hold: false,
        worm: false,
    }
}

fn open(doc: Document<'_>, budget: Budget) -> Result<Viewport<'_>, Error> {
    let approved = build().map_err(|_| Error::ServerOnly)?;
    Viewport::open(ViewportFlag::WasmQualification, approved, doc, budget)
}

fn ready(doc: Document<'_>) -> Result<(Viewport<'_>, Sequence), Error> {
    let mut view = open(doc, BUDGET)?;
    let token = view.begin(RENDER, EXTENT)?;
    assert_eq!(view.finish(token, USAGE, Ok(TILE)), Ok(TILE));
    Ok((view, token))
}

#[test]
fn default_stays_on_phase_a_even_for_an_approved_build() -> Result<(), DependencyError> {
    assert_eq!(ViewportFlag::default(), ViewportFlag::PhaseASidecar);
    let result = Viewport::open(ViewportFlag::default(), build()?, document(), BUDGET);
    assert_eq!(result.err(), Some(Error::Disabled));
    Ok(())
}

#[test]
fn invalid_budgets_fail_before_dispatch() {
    for budget in [
        Budget {
            memory_pages: 0,
            ..BUDGET
        },
        Budget {
            memory_pages: 4097,
            ..BUDGET
        },
        Budget {
            timeout_ms: 0,
            ..BUDGET
        },
        Budget {
            timeout_ms: 5001,
            ..BUDGET
        },
    ] {
        assert_eq!(open(document(), budget).err(), Some(Error::InvalidBudget));
    }
}

#[test]
fn page_zoom_cancel_and_replay_cannot_publish_stale_tiles() -> Result<(), Error> {
    let mut view = open(document(), BUDGET)?;
    let first = view.begin(RENDER, EXTENT)?;
    let second = view.begin(Render { page: 2, ..RENDER }, EXTENT)?;
    let zoom = view.begin(
        Render {
            page: 2,
            zoom: 2.0,
            ..RENDER
        },
        EXTENT,
    )?;
    assert!(first.0 > 0 && first.0 < second.0 && second.0 < zoom.0);
    for stale in [first, second] {
        assert_eq!(view.finish(stale, USAGE, Ok(TILE)), Err(Error::Stale));
        assert_eq!(view.cancel(stale), Err(Error::Stale));
    }
    let hit = Message::SelectionHitTest(EXTENT);
    assert_eq!(view.validate(zoom, hit, None), Err(Error::NotReady));
    view.finish(zoom, USAGE, Ok(TILE))?;
    assert_eq!(view.finish(zoom, USAGE, Ok(TILE)), Err(Error::Stale));
    view.validate(zoom, hit, None)?;
    let next = view.begin(RENDER, EXTENT)?;
    assert_eq!(view.validate(zoom, hit, None), Err(Error::Stale));
    view.cancel(next)?;
    assert_eq!(view.validate(next, hit, None), Err(Error::Stale));
    assert_eq!(view.finish(next, USAGE, Ok(TILE)), Err(Error::Stale));
    view.sequence = Sequence(u32::MAX);
    assert_eq!(view.begin(RENDER, EXTENT), Err(Error::SequenceExhausted));
    Ok(())
}

#[test]
fn failures_consume_the_request_even_if_success_follows() -> Result<(), Error> {
    use WorkerFailure::*;
    let mut view = open(
        document(),
        Budget {
            memory_pages: 4,
            timeout_ms: 5000,
        },
    )?;
    for failure in [
        Timeout,
        OutOfMemory,
        Cancelled,
        MalformedDocument,
        Trap,
        InvalidTile,
    ] {
        let token = view.begin(RENDER, EXTENT)?;
        assert_eq!(
            view.finish(token, USAGE, Err(failure)),
            Err(Error::Worker(failure))
        );
        assert_eq!(view.finish(token, USAGE, Ok(TILE)), Err(Error::Stale));
    }
    for (usage, tile, failure) in [
        (
            Usage {
                elapsed_ms: 5000,
                ..USAGE
            },
            TILE,
            Timeout,
        ),
        (
            Usage {
                elapsed_ms: u64::MAX,
                ..USAGE
            },
            TILE,
            Timeout,
        ),
        (
            Usage {
                peak_pages: 5,
                ..USAGE
            },
            TILE,
            OutOfMemory,
        ),
        (
            Usage {
                peak_pages: 3,
                ..USAGE
            },
            TILE,
            InvalidTile,
        ),
        (USAGE, Tile { width: 0, ..TILE }, InvalidTile),
        (
            USAGE,
            Tile {
                height: u32::MAX,
                ..TILE
            },
            InvalidTile,
        ),
    ] {
        let token = view.begin(RENDER, EXTENT)?;
        assert_eq!(
            view.finish(token, usage, Ok(tile)),
            Err(Error::Worker(failure))
        );
        assert_eq!(view.finish(token, USAGE, Ok(TILE)), Err(Error::Stale));
    }
    Ok(())
}

#[test]
fn render_bounds_reject_nonfinite_and_invalid_values() -> Result<(), Error> {
    let mut empty = document();
    empty.page_count = 0;
    assert_eq!(open(empty, BUDGET).err(), Some(Error::InvalidPage));
    let mut view = open(document(), BUDGET)?;
    for page in [0, 3, u32::MAX] {
        assert_eq!(
            view.begin(Render { page, ..RENDER }, EXTENT),
            Err(Error::InvalidPage)
        );
    }
    for value in [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        0.0,
        -1.0,
        14401.0,
    ] {
        for request in [
            Render {
                zoom: value,
                ..RENDER
            },
            Render {
                dpi: value,
                ..RENDER
            },
        ] {
            assert_eq!(view.begin(request, EXTENT), Err(Error::InvalidScale));
        }
        for extent in [Point { x: value, ..EXTENT }, Point { y: value, ..EXTENT }] {
            assert_eq!(view.begin(RENDER, extent), Err(Error::InvalidGeometry));
        }
    }
    for (zoom, dpi) in [(0.09, 96.0), (8.01, 96.0), (1.0, 35.0), (1.0, 601.0)] {
        assert_eq!(
            view.begin(
                Render {
                    zoom,
                    dpi,
                    ..RENDER
                },
                EXTENT
            ),
            Err(Error::InvalidScale)
        );
    }
    view.begin(
        Render {
            page: 1,
            zoom: 0.1,
            dpi: 36.0,
        },
        EXTENT,
    )?;
    view.begin(
        Render {
            page: 2,
            zoom: 8.0,
            dpi: 600.0,
        },
        EXTENT,
    )?;
    Ok(())
}

fn binding<'a>() -> Binding<'a> {
    Binding {
        scope: FocusScope::Editor,
        shortcut: Shortcut {
            key: "Tab",
            ..Shortcut::default()
        },
        command: Command::FocusNext,
        announcement: "下一页",
    }
}

#[test]
fn selection_overlays_caret_and_focus_share_the_displayed_page_bounds() -> Result<(), Error> {
    let (view, id) = ready(document())?;
    let mirror = |focus| Message::AccessibilityMirror {
        focus,
        binding: binding(),
    };
    for message in [
        Message::SelectionHitTest(RECT.start),
        Message::SelectionHitTest(EXTENT),
        Message::AnnotationOverlay(RECT),
        Message::ImeCaret(RECT),
        mirror(RECT),
    ] {
        view.validate(id, message, None)?;
    }
    for value in [-0.01, 793.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        for point in [Point { x: value, y: 1.0 }, Point { x: 1.0, y: value }] {
            assert_eq!(
                view.validate(id, Message::SelectionHitTest(point), None),
                Err(Error::InvalidGeometry)
            );
            let rect = Rect { end: point, ..RECT };
            for message in [
                Message::AnnotationOverlay(rect),
                Message::ImeCaret(rect),
                mirror(rect),
            ] {
                assert_eq!(
                    view.validate(id, message, None),
                    Err(Error::InvalidGeometry)
                );
            }
        }
    }
    for start in [
        EXTENT,
        Point {
            x: f64::NAN,
            y: 1.0,
        },
        Point { x: -1.0, y: 0.0 },
    ] {
        assert_eq!(
            view.validate(id, mirror(Rect { start, ..RECT }), None),
            Err(Error::InvalidGeometry)
        );
    }
    let backwards = Rect {
        start: EXTENT,
        end: RECT.start,
    };
    assert_eq!(
        view.validate(id, Message::ImeCaret(backwards), None),
        Err(Error::InvalidGeometry)
    );
    Ok(())
}

#[test]
fn mirror_requires_a_valid_editor_key_and_screen_reader_label() -> Result<(), Error> {
    let (view, id) = ready(document())?;
    let invalid = |binding| {
        let message = Message::AccessibilityMirror {
            focus: RECT,
            binding,
        };
        assert_eq!(view.validate(id, message, None), Err(Error::InvalidMirror));
    };
    invalid(Binding {
        scope: FocusScope::Toolbar,
        ..binding()
    });
    invalid(Binding {
        command: Command::FocusPrevious,
        ..binding()
    });
    let shortcut = Shortcut {
        ctrl: true,
        ..binding().shortcut
    };
    invalid(Binding {
        shortcut,
        ..binding()
    });
    for announcement in [" ", "bad\nlabel", "\u{202e}hidden", &"x".repeat(257)] {
        invalid(Binding {
            announcement,
            ..binding()
        });
    }
    Ok(())
}

fn clean_audit() -> CopyAudit {
    CopyAudit {
        copy_sha256: Digest([7; 32]),
        true_burn: true,
        audit: PdfAuditResponse {
            faux_redaction_count: 0,
        },
        recoverable_text_count: 0,
    }
}

#[test]
fn p01_is_server_authoritative_and_signed_bytes_stay_immutable() -> Result<(), Error> {
    use Message::*;
    let inspect = |bytes: &[u8]| inspect_pdf_package(bytes, PdfAdmissionLimits::default()).outcome;
    let rejected = inspect(b"invalid");
    let blocked = Document {
        admission: &rejected,
        ..document()
    };
    assert_eq!(open(blocked, BUDGET).err(), Some(Error::Rejected));

    let read_only = inspect(b"%PDF-1.7\n/ObjStm\n%%EOF");
    let audit = clean_audit();
    for (doc, error) in [
        (
            Document {
                admission: &read_only,
                ..document()
            },
            Error::ReadOnly,
        ),
        (
            Document {
                signed: true,
                ..document()
            },
            Error::SignedBytes,
        ),
    ] {
        let (view, id) = ready(doc)?;
        view.validate(id, SelectionHitTest(EXTENT), None)?;
        assert_eq!(
            view.validate(id, OverrideAdmission, None),
            Err(Error::ServerOnly)
        );
        for message in [
            AnnotationOverlay(RECT),
            ImeCaret(RECT),
            ReplaceOriginal,
            SaveRedactedCopy {
                copy_sha256: audit.copy_sha256,
            },
        ] {
            assert_eq!(view.validate(id, message, Some(&audit)), Err(error));
        }
    }
    Ok(())
}

#[test]
fn network_and_version_mutations_are_never_client_capabilities() -> Result<(), Error> {
    let (view, id) = ready(document())?;
    assert_eq!(
        view.validate(id, Message::NetworkEgress, None),
        Err(Error::NetworkEgress)
    );
    for msg in [
        Message::DeleteVersion,
        Message::ReplaceOriginal,
        Message::OverrideAdmission,
    ] {
        assert_eq!(view.validate(id, msg, None), Err(Error::ServerOnly));
    }
    for doc in [
        Document {
            delete_protected: true,
            ..document()
        },
        Document {
            legal_hold: true,
            ..document()
        },
        Document {
            worm: true,
            ..document()
        },
    ] {
        let (view, id) = ready(doc)?;
        for msg in [Message::DeleteVersion, Message::ReplaceOriginal] {
            assert_eq!(view.validate(id, msg, None), Err(Error::ProtectedVersion));
        }
    }
    Ok(())
}

#[test]
fn redaction_needs_a_clean_server_audit_of_the_exact_burned_copy() -> Result<(), Error> {
    let (view, id) = ready(document())?;
    let save = Message::SaveRedactedCopy {
        copy_sha256: clean_audit().copy_sha256,
    };
    view.validate(id, Message::AnnotationOverlay(RECT), None)?;
    assert_eq!(view.validate(id, save, None), Err(Error::AuditRequired));
    for audit in [
        CopyAudit {
            true_burn: false,
            ..clean_audit()
        },
        CopyAudit {
            copy_sha256: Digest([8; 32]),
            ..clean_audit()
        },
        CopyAudit {
            audit: PdfAuditResponse {
                faux_redaction_count: 1,
            },
            ..clean_audit()
        },
        CopyAudit {
            recoverable_text_count: 1,
            ..clean_audit()
        },
    ] {
        assert_eq!(
            view.validate(id, save, Some(&audit)),
            Err(Error::AuditRequired)
        );
    }
    view.validate(id, save, Some(&clean_audit()))
}

const EXACT: Comparison = Comparison {
    phase_a: TILE,
    phase_b: TILE,
    differing_pixels: 0,
};

fn corpus<'a>() -> Corpus<'a> {
    Corpus {
        cjk: &[EXACT],
        rotated_pages: &[EXACT],
        annotations: &[EXACT],
        vector_paths: &[EXACT],
    }
}

#[test]
fn all_four_p01_groups_are_required_and_every_tile_must_pass() {
    assert_eq!(evaluate(&corpus(), 0), Verdict::Pass);
    let oversized = vec![EXACT; 4097];
    for partial in [
        Corpus {
            rotated_pages: &oversized,
            ..corpus()
        },
        Corpus {
            cjk: &[],
            ..corpus()
        },
        Corpus {
            rotated_pages: &[],
            ..corpus()
        },
        Corpus {
            annotations: &[],
            ..corpus()
        },
        Corpus {
            vector_paths: &[],
            ..corpus()
        },
    ] {
        assert_eq!(evaluate(&partial, 0), Verdict::Fail);
    }
    let missing_digest_match = Comparison {
        phase_b: Tile {
            sha256: Digest([2; 32]),
            ..TILE
        },
        ..EXACT
    };
    for bad in [
        missing_digest_match,
        Comparison {
            differing_pixels: 1,
            ..EXACT
        },
        Comparison {
            differing_pixels: u32::MAX,
            ..missing_digest_match
        },
        Comparison {
            phase_b: Tile {
                height: 255,
                ..TILE
            },
            ..EXACT
        },
        Comparison {
            phase_b: Tile { width: 257, ..TILE },
            ..EXACT
        },
    ] {
        let evidence = Corpus {
            annotations: &[EXACT, bad],
            ..corpus()
        };
        assert_eq!(evaluate(&evidence, 1000), Verdict::Fail);
    }
    for size in [0, 4097, u32::MAX] {
        for tile in [
            Tile {
                width: size,
                ..TILE
            },
            Tile {
                height: size,
                ..TILE
            },
        ] {
            let invalid = Comparison {
                phase_a: tile,
                phase_b: tile,
                ..EXACT
            };
            let evidence = Corpus {
                cjk: &[invalid],
                ..corpus()
            };
            assert_eq!(evaluate(&evidence, 0), Verdict::Fail);
        }
    }
}

#[test]
fn integer_tolerance_is_inclusive_and_capped_per_tile() {
    let phase_a = Tile {
        width: 1000,
        height: 1000,
        ..TILE
    };
    let phase_b = Tile {
        sha256: Digest([2; 32]),
        ..phase_a
    };
    let pair = Comparison {
        phase_a,
        phase_b,
        differing_pixels: 25,
    };
    let evidence = Corpus {
        vector_paths: &[pair],
        ..corpus()
    };
    assert_eq!(evaluate(&evidence, 25), Verdict::Pass);
    assert_eq!(evaluate(&evidence, 24), Verdict::Fail);
    assert_eq!(evaluate(&evidence, 0), Verdict::Fail);
    assert_eq!(evaluate(&evidence, 1001), Verdict::Fail);
    assert_eq!(evaluate(&evidence, u32::MAX), Verdict::Fail);
}
