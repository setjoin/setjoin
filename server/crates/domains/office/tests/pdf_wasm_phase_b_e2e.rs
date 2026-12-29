//! Offline Phase B qualification (#1521). The host supplies the signature
//! verdict, usage observations and synthetic RGBA8 captures.

use setjoin_contracts::ids::Digest;
use setjoin_mime::pdf::{
    inspect_pdf_package, PdfAdmissionLimits, PdfAdmissionOutcome, PdfReadOnlyReason,
    PdfRejectionReason,
};
use setjoin_office::{
    pdf_sidecar::PdfAuditResponse,
    pdf_wasm_viewport::{
        parity::{self, Comparison, Corpus, Verdict},
        validate_dependencies, ApprovedBuild, Budget, CopyAudit, DependencyError, Document, Error,
        Message, Point, Rect, Render, Sequence, Tile, Usage, Viewport, ViewportFlag, WorkerFailure,
        MAX_MEMORY_PAGES, MAX_TIMEOUT_MS,
    },
    pdf_wasm_viewport_host::{HostConfig, HostPolicy, PolicyError},
    sidecar_admin_policy::ResolvedDependency,
};
use sha2::{Digest as _, Sha256};

const CORE: ResolvedDependency<'static> = ResolvedDependency {
    name: "pdf-core",
    spdx: "MIT OR Apache-2.0",
    classes: &["render"],
};
const FLAG: ViewportFlag = ViewportFlag::WasmQualification;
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
const TILE: Tile = Tile {
    width: 128,
    height: 128,
    sha256: Digest([1; 32]),
};
const USAGE: Usage = Usage {
    peak_pages: 1,
    elapsed_ms: 0,
};

fn build() -> ApprovedBuild {
    validate_dependencies(&["pdf-core"], &[CORE]).expect("reviewed renderer")
}

fn inspect(bytes: &[u8]) -> PdfAdmissionOutcome {
    inspect_pdf_package(bytes, PdfAdmissionLimits::default()).outcome
}

fn document(admission: &PdfAdmissionOutcome) -> Document<'_> {
    Document {
        admission,
        page_count: 1,
        signed: false,
        delete_protected: false,
        legal_hold: false,
        worm: false,
    }
}

fn ready(doc: Document<'_>) -> Result<(Viewport<'_>, Sequence), Error> {
    let policy = HostConfig::default().validate().expect("offline policy");
    let mut view = policy.open(FLAG, build(), doc)?;
    let token = view.begin(RENDER, EXTENT)?;
    assert_eq!(view.finish(token, USAGE, Ok(TILE)), Ok(TILE));
    Ok((view, token))
}

#[test]
fn forbidden_packages_and_classes_cannot_enter_a_reviewed_build() {
    for label in [
        "egui",
        "eframe",
        "winit",
        "artcraft-account",
        "suite-account",
        "cloud",
        "http-server",
        "tokencraft",
        "pdf_EFRAME_core",
        "egui-wgpu",
        "pdf-winit",
        "artcraft-account-client",
        "pdf_suite-ACCOUNT_core",
        " CLOUD_storage ",
        "tiny_HTTP_server_core",
    ] {
        let forbidden = Err(DependencyError::Forbidden);
        let transitive = ResolvedDependency {
            name: label,
            ..CORE
        };
        assert_eq!(
            validate_dependencies(&["pdf-core"], &[CORE, transitive]),
            forbidden,
            "transitive package {label}"
        );
        assert_eq!(
            validate_dependencies(&["pdf-core", label], &[CORE]),
            forbidden,
            "allowlist {label}"
        );
        let classified = ResolvedDependency {
            classes: &["render", label],
            ..CORE
        };
        assert_eq!(
            validate_dependencies(&["pdf-core"], &[classified]),
            forbidden,
            "class {label}"
        );
    }
}

#[test]
fn transitive_licenses_are_checked_even_for_allowlisted_packages() {
    let reviewed = ["pdf-core", "pdf2_cloudless"];
    let helper = ResolvedDependency {
        name: "pdf2-cloudless",
        spdx: "MIT",
        ..CORE
    };
    assert_eq!(
        validate_dependencies(&["pdf-core"], &[CORE, helper.clone()]),
        Err(DependencyError::Unlisted)
    );
    for spdx in [
        "AGPL-3.0",
        "agpl-3.0-ONLY",
        "AGPL-3.0-or-later",
        "MIT OR Apache-2.0 OR AGPL-3.0",
    ] {
        let dep = ResolvedDependency { spdx, ..helper };
        assert_eq!(
            validate_dependencies(&reviewed, &[CORE, dep]),
            Err(DependencyError::License),
            "{spdx}"
        );
    }
    validate_dependencies(&reviewed, &[CORE, helper]).expect("reviewed graph");
}

#[test]
fn office_inventory_and_ticket_1521_apache_only_diagnostic_are_distinct() {
    // OFFICE.md § PdfSet Phase B documents the current MIT-compatible guard.
    // #1521's literal Apache-2.0-only reading is a diagnostic pending a decision.
    // The Python guard exercises these same rows in --self-test. Each row
    // includes two resolutions of the same normalized transitive package.
    let cases: Vec<(&str, [String; 3])> =
        serde_json::from_str(include_str!("pdf_wasm_license_cases.json")).expect("license cases");
    let mut outcomes = std::collections::BTreeSet::new();
    let names = [CORE.name, "pdf-font", "PDF_FONT"];
    for (outcome, licenses) in cases {
        outcomes.insert(outcome);
        let graph = [0, 1, 2].map(|i| ResolvedDependency {
            name: names[i],
            spdx: &licenses[i],
            ..CORE
        });
        let expected = if outcome == "office_only" {
            Ok(())
        } else {
            Err(DependencyError::License)
        };
        assert_eq!(
            validate_dependencies(&names[..2], &graph).map(|_| ()),
            expected,
            "{licenses:?}"
        );
        let apache_only = graph.iter().all(|dep| dep.spdx == "Apache-2.0");
        assert_eq!(apache_only, outcome == "ticket_only", "{licenses:?}");
    }
    assert_eq!(
        outcomes,
        std::collections::BTreeSet::from(["office_only", "ticket_only", "neither"])
    );
}

#[test]
fn even_an_approved_build_requires_explicit_phase_b_opt_in() {
    let policy = HostConfig::default().validate().expect("offline policy");
    let editable = PdfAdmissionOutcome::SafeEditable;
    assert_eq!(ViewportFlag::default(), ViewportFlag::PhaseASidecar);
    let result = policy.open(ViewportFlag::default(), build(), document(&editable));
    assert_eq!(result.err(), Some(Error::Disabled));
    policy
        .open(FLAG, build(), document(&editable))
        .expect("explicit opt-in");
    let enabled = HostConfig {
        default_enabled: true,
        ..HostConfig::default()
    };
    assert_eq!(enabled.validate().unwrap_err(), PolicyError::MustDefaultOff);
}

#[test]
fn host_and_viewport_independently_bound_linear_memory_and_deadlines() {
    let config = HostConfig::default();
    let budget = config.validate().expect("maximum budget").budget();
    assert_eq!((MAX_MEMORY_PAGES, MAX_TIMEOUT_MS), (4096, 5000));
    assert_eq!(budget.memory_pages, MAX_MEMORY_PAGES);
    assert_eq!(budget.timeout_ms, MAX_TIMEOUT_MS);
    let editable = PdfAdmissionOutcome::SafeEditable;
    for (memory_pages, timeout_ms, expected) in [
        (0, 1, PolicyError::MemoryPages),
        (4097, 1, PolicyError::MemoryPages),
        (u32::MAX, 1, PolicyError::MemoryPages),
        (1, 0, PolicyError::Timeout),
        (1, 5001, PolicyError::Timeout),
        (1, u32::MAX, PolicyError::Timeout),
    ] {
        let budget = Budget {
            memory_pages,
            timeout_ms,
        };
        let invalid = HostConfig { budget, ..config };
        assert_eq!(invalid.validate().unwrap_err(), expected);
        let direct = Viewport::open(FLAG, build(), document(&editable), budget);
        assert_eq!(direct.err(), Some(Error::InvalidBudget));
    }
}

#[test]
fn one_page_fits_exactly_and_failed_renders_cannot_publish_late() -> Result<(), Error> {
    let policy = HostConfig {
        budget: Budget {
            memory_pages: 1,
            timeout_ms: 1,
        },
        ..HostConfig::default()
    }
    .validate()
    .expect("minimum budget");
    let editable = PdfAdmissionOutcome::SafeEditable;
    let mut view = policy.open(FLAG, build(), document(&editable))?;
    let hit = Message::SelectionHitTest(EXTENT);
    // 128 x 128 RGBA8 pixels occupy exactly one 64 KiB page.
    for (peak_pages, elapsed_ms, width, failure) in [
        (2, 0, 128, WorkerFailure::OutOfMemory),
        (1, 1, 128, WorkerFailure::Timeout),
        (1, u64::MAX, 128, WorkerFailure::Timeout),
        (0, 0, 128, WorkerFailure::InvalidTile),
        (1, 0, 129, WorkerFailure::InvalidTile),
    ] {
        let token = view.begin(RENDER, EXTENT)?;
        assert_eq!(view.validate(token, hit, None), Err(Error::NotReady));
        let usage = Usage {
            peak_pages,
            elapsed_ms,
        };
        let tile = Tile { width, ..TILE };
        assert_eq!(
            view.finish(token, usage, Ok(tile)),
            Err(Error::Worker(failure))
        );
        assert_eq!(view.finish(token, USAGE, Ok(TILE)), Err(Error::Stale));
        assert_eq!(view.validate(token, hit, None), Err(Error::Stale));
    }
    let token = view.begin(RENDER, EXTENT)?;
    assert_eq!(view.finish(token, USAGE, Ok(TILE)), Ok(TILE));
    assert_eq!(view.finish(token, USAGE, Ok(TILE)), Err(Error::Stale));
    view.validate(token, hit, None)
}

#[test]
fn network_egress_is_denied_by_configuration_header_and_ready_viewport() -> Result<(), Error> {
    let config = HostConfig::default();
    let online = HostConfig {
        allow_network: true,
        ..config
    };
    assert_eq!(online.validate().unwrap_err(), PolicyError::NetworkEgress);
    let policy = config.validate().expect("offline policy");
    let (name, csp) = policy.csp_header();
    assert_eq!(name, "Content-Security-Policy");
    assert_eq!(
        csp,
        "default-src 'none'; connect-src 'none'; script-src 'none'; worker-src 'none'; \
         object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
    for header in [
        csp.replace("connect-src 'none'", "connect-src 'self'"),
        csp.replace("worker-src 'none'", "worker-src blob:"),
        format!("{csp}; report-uri /report"),
    ] {
        let changed = HostConfig {
            worker_csp: &header,
            ..config
        };
        assert_eq!(
            changed.validate().unwrap_err(),
            PolicyError::ContentSecurityPolicy
        );
    }
    let editable = PdfAdmissionOutcome::SafeEditable;
    let mut view = policy.open(FLAG, build(), document(&editable))?;
    let token = view.begin(RENDER, EXTENT)?;
    view.finish(token, USAGE, Ok(TILE))?;
    view.validate(token, Message::AnnotationOverlay(RECT), None)?;
    assert_eq!(
        view.validate(token, Message::NetworkEgress, None),
        Err(Error::NetworkEgress)
    );
    view.cancel(token)?;
    assert_eq!(
        view.validate(token, Message::AnnotationOverlay(RECT), None),
        Err(Error::Stale)
    );
    let pending = view.begin(RENDER, EXTENT)?;
    view.cancel(pending)?;
    assert_eq!(view.finish(pending, USAGE, Ok(TILE)), Err(Error::Stale));
    Ok(())
}

fn parity_policy(tolerance_ppm: u32) -> HostPolicy {
    HostConfig {
        tolerance_ppm,
        ..HostConfig::default()
    }
    .validate()
    .expect("bounded tolerance")
}

fn capture(view: &mut Viewport<'_>, differing_pixels: u32) -> Result<Comparison, Error> {
    let mut pixels = vec![[255_u8; 4]; 100 * 100];
    let tile = |rgba: &[[u8; 4]]| Tile {
        width: 100,
        height: 100,
        sha256: Digest(Sha256::digest(rgba.as_flattened()).into()),
    };
    let phase_a = tile(&pixels);
    pixels[..differing_pixels as usize].fill([0, 0, 0, 255]);
    let token = view.begin(RENDER, EXTENT)?;
    let phase_b = view.finish(token, USAGE, Ok(tile(&pixels)))?;
    Ok(Comparison {
        phase_a,
        phase_b,
        differing_pixels,
    })
}

#[test]
fn phase_a_and_b_parity_is_exact_by_default_and_bounded_per_tile() -> Result<(), Error> {
    let strict = HostConfig::default().validate().expect("offline policy");
    let editable = PdfAdmissionOutcome::SafeEditable;
    let mut view = strict.open(FLAG, build(), document(&editable))?;
    let exact = capture(&mut view, 0)?;
    let corpus = Corpus {
        cjk: &[exact],
        rotated_pages: &[exact],
        annotations: &[exact],
        vector_paths: &[exact],
    };
    assert_eq!(strict.evaluate(&corpus), Verdict::Pass);
    let one = capture(&mut view, 1)?;
    let changed = Corpus {
        rotated_pages: &[one],
        ..corpus
    };
    assert_eq!(strict.evaluate(&changed), Verdict::Fail);
    assert_eq!(parity_policy(99).evaluate(&changed), Verdict::Fail);
    assert_eq!(parity_policy(100).evaluate(&changed), Verdict::Pass);

    let limit = parity_policy(1000);
    let boundary = capture(&mut view, 10)?;
    let excess = capture(&mut view, 11)?;
    for (pair, expected) in [(boundary, Verdict::Pass), (excess, Verdict::Fail)] {
        let mixed = Corpus {
            annotations: &[exact, pair],
            ..corpus
        };
        assert_eq!(limit.evaluate(&mixed), expected);
    }
    let invalid = HostConfig {
        tolerance_ppm: 1001,
        ..HostConfig::default()
    };
    assert_eq!(
        invalid.validate().unwrap_err(),
        PolicyError::CorpusTolerance
    );
    assert_eq!(parity::evaluate(&corpus, 1001), Verdict::Fail);
    Ok(())
}

#[test]
fn tolerance_never_excuses_missing_groups_or_inconsistent_evidence() -> Result<(), Error> {
    let policy = parity_policy(1000);
    let editable = PdfAdmissionOutcome::SafeEditable;
    let mut view = policy.open(FLAG, build(), document(&editable))?;
    let exact = capture(&mut view, 0)?;
    let changed = capture(&mut view, 1)?;
    let corpus = Corpus {
        cjk: &[exact],
        rotated_pages: &[exact],
        annotations: &[exact],
        vector_paths: &[exact],
    };
    for missing in [
        Corpus { cjk: &[], ..corpus },
        Corpus {
            rotated_pages: &[],
            ..corpus
        },
        Corpus {
            annotations: &[],
            ..corpus
        },
        Corpus {
            vector_paths: &[],
            ..corpus
        },
    ] {
        assert_eq!(policy.evaluate(&missing), Verdict::Fail);
    }
    for bad in [
        Comparison {
            differing_pixels: 0,
            ..changed
        },
        Comparison {
            differing_pixels: 1,
            ..exact
        },
        Comparison {
            phase_b: Tile {
                width: 99,
                ..changed.phase_b
            },
            ..changed
        },
    ] {
        let inconsistent = Corpus {
            vector_paths: &[bad],
            ..corpus
        };
        assert_eq!(policy.evaluate(&inconsistent), Verdict::Fail);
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

fn assert_view_only(doc: Document<'_>, expected: Error) -> Result<(), Error> {
    let (view, token) = ready(doc)?;
    let audit = clean_audit();
    view.validate(token, Message::SelectionHitTest(EXTENT), None)?;
    assert_eq!(
        view.validate(token, Message::OverrideAdmission, None),
        Err(Error::ServerOnly)
    );
    assert_eq!(
        view.validate(token, Message::NetworkEgress, None),
        Err(Error::NetworkEgress)
    );
    let save = Message::SaveRedactedCopy {
        copy_sha256: audit.copy_sha256,
    };
    for message in [
        Message::AnnotationOverlay(RECT),
        Message::ImeCaret(RECT),
        Message::ReplaceOriginal,
        Message::DeleteVersion,
        save,
    ] {
        assert_eq!(
            view.validate(token, message, None),
            Err(expected),
            "{message:?}"
        );
    }
    assert_eq!(view.validate(token, save, Some(&audit)), Err(expected));
    Ok(())
}

#[test]
fn p01_rejection_and_read_only_reasons_survive_host_open() -> Result<(), Error> {
    let rejected = inspect(b"%PDF-1.7\n/JS");
    assert_eq!(
        rejected,
        PdfAdmissionOutcome::Rejected(PdfRejectionReason::MissingEof)
    );
    let policy = HostConfig::default().validate().expect("offline policy");
    assert_eq!(
        policy.open(FLAG, build(), document(&rejected)).err(),
        Some(Error::Rejected)
    );

    for read_only in [
        inspect(b"%PDF-1.7\n/ObjStm\n%%EOF"),
        inspect(b"%PDF-1.7\n/Obj#53tm\n%%EOF"),
    ] {
        assert_eq!(
            read_only,
            PdfAdmissionOutcome::ReadOnly(vec![PdfReadOnlyReason::CompressedObjectStream])
        );
        assert_view_only(document(&read_only), Error::ReadOnly)?;
    }
    Ok(())
}

#[test]
fn signed_bytes_stay_immutable_even_when_p01_allows_edits() -> Result<(), Error> {
    // The signature verdict is a separate trusted fact, independent of the P01 scan.
    let admission = inspect(b"%PDF-1.7\n4 0 obj << /Type /Sig /Contents <ba01> >> endobj\n%%EOF");
    assert_eq!(admission, PdfAdmissionOutcome::SafeEditable);
    let signed = Document {
        signed: true,
        ..document(&admission)
    };
    assert_view_only(signed, Error::SignedBytes)
}

#[test]
fn editable_input_allows_an_audited_copy_but_never_original_mutation() -> Result<(), Error> {
    let admission = inspect(b"%PDF-1.7\n%%EOF");
    let (view, token) = ready(document(&admission))?;
    let audit = clean_audit();
    let save = Message::SaveRedactedCopy {
        copy_sha256: audit.copy_sha256,
    };
    view.validate(token, Message::AnnotationOverlay(RECT), None)?;
    view.validate(token, Message::ImeCaret(RECT), None)?;
    assert_eq!(view.validate(token, save, None), Err(Error::AuditRequired));
    let other = CopyAudit {
        copy_sha256: Digest([8; 32]),
        ..clean_audit()
    };
    assert_eq!(
        view.validate(token, save, Some(&other)),
        Err(Error::AuditRequired)
    );
    view.validate(token, save, Some(&audit))?;
    for message in [Message::ReplaceOriginal, Message::DeleteVersion] {
        assert_eq!(view.validate(token, message, None), Err(Error::ServerOnly));
    }
    Ok(())
}
