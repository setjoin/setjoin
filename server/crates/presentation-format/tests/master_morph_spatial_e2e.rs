//! SlideSet package edits, placeholder inheritance and transition rendering.

use fixture::{Fixture, LAYOUT_PART, MASTER_PART, THEME_PART};
use setjoin_presentation_format::{
    evaluate_transition_frame,
    master_layout_bind::{resolve_bindings, Part},
    master_theme::{
        Geometry, PlaceholderId, ResolutionSource, ResolvedColor, RgbColor, ThemeColorSlot,
    },
    morph::{FadeReason, MatchReason, MorphMode, MorphPlan},
    open,
    theme_color_resolve::{resolve_theme_color, ColorMap, ColorTransform},
    CardinalDirection, ComplexTransition, EditError, FocusTarget, InvalidTransitionCanvas,
    ObjectId, PaperPreset, PlaceholderKind, PlaceholderRef, PrismKind, ReadOnlyCode, SlideId,
    SlideTransition, SlideshowController, SlideshowDeck, SlideshowError, SpatialRenderError,
    SpatialSlideSurface, SpatialTransition, TransitionCapabilities, TransitionCapability,
    TransitionEffect, MAX_ADVANCE_AFTER_MS, MAX_TRANSITION_DURATION_MS, MAX_TRANSITION_SIDE,
};

#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// Store repetitive XML padding verbatim so archive ratio checks do not mask XML limits.
mod archive {
    use std::io::{Cursor, Write};
    use zip::{write::SimpleFileOptions, CompressionMethod, ZipWriter};

    pub type Entries = std::collections::BTreeMap<String, Vec<u8>>;

    pub fn write_archive(entries: &Entries) -> zip::result::ZipResult<Vec<u8>> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for (name, bytes) in entries {
            zip.start_file(name.as_str(), options)?;
            zip.write_all(bytes)?;
        }
        Ok(zip.finish()?.into_inner())
    }
}

const FIRST: SlideId = SlideId(256);
const SECOND: SlideId = SlideId(257);
const FIRST_PART: &str = "ppt/slides/slide1.xml";
const SECOND_PART: &str = "ppt/slides/slide2.xml";
const BODY: ObjectId = ObjectId(3);

#[test]
fn hidden_placeholder_inherits_edited_layout_and_remapped_master_color_on_reopen() {
    let mut package = Fixture::placeholders();
    package.replace(MASTER_PART, r#"tx1="dk1""#, r#"tx1="accent2""#);
    package.replace(
        MASTER_PART,
        "</p:spTree>",
        r#"<p:sp><p:nvSpPr><p:cNvPr id="3" name="Body"/><p:cNvSpPr/>
           <p:nvPr><p:ph type="body" idx="1"/></p:nvPr></p:nvSpPr><p:spPr/>
           <p:txBody><a:bodyPr/><a:lstStyle><a:lvl1pPr><a:defRPr><a:solidFill>
           <a:schemeClr val="tx1"><a:alpha val="50000"/></a:schemeClr>
           </a:solidFill></a:defRPr></a:lvl1pPr></a:lstStyle><a:p/></p:txBody>
           </p:sp></p:spTree>"#,
    );
    let mut doc = open(package.bytes()).into_editable().unwrap();
    let geometry = Geometry::new(120_000, 240_000, 4_000_000, 2_000_000);
    doc.set_placeholder_geometry(LAYOUT_PART, PlaceholderRef::by_idx(1), geometry)
        .unwrap();
    let accent = RgbColor::new(24, 80, 160);
    doc.set_theme_color(THEME_PART, ThemeColorSlot::Accent2, accent)
        .unwrap();

    let reopened = open(doc.to_bytes().unwrap()).into_editable().unwrap();
    let engine = reopened.inheritance_engine().unwrap();
    let slide = engine.slide(SECOND).unwrap();
    let layout = engine.layout(slide.layout).unwrap();
    let master = engine.master(layout.master).unwrap();
    let bindings = resolve_bindings(&[
        (
            SECOND_PART,
            Part::Slide {
                slide,
                layout: LAYOUT_PART,
                show_master_sp: None,
            },
        ),
        (
            LAYOUT_PART,
            Part::Layout {
                layout,
                master: MASTER_PART,
                show_master_sp: None,
            },
        ),
        (MASTER_PART, Part::Master(master)),
    ])
    .unwrap();
    let body = &bindings[0].placeholders[1];
    assert_eq!(body.element.id, BODY);
    assert_eq!(body.layout.kind, PlaceholderKind::Body);
    assert_eq!(body.master.id, PlaceholderId(1));
    assert_eq!(body.geometry, geometry);
    assert!(!body.visible);

    let effective = engine.resolve_element(SECOND, BODY).unwrap();
    assert_eq!(effective.placeholder, Some(body.layout.id));
    assert_eq!(effective.visible, body.visible);
    assert_eq!(effective.geometry, body.geometry);
    assert_eq!(
        effective.geometry_source,
        ResolutionSource::LayoutPlaceholder
    );
    assert_eq!(effective.color_source, ResolutionSource::MasterPlaceholder);
    assert_eq!(effective.color, ResolvedColor::new(24, 80, 160, 128));
    let scheme = &engine.theme(master.theme).unwrap().color_scheme;
    let map = ColorMap::from([("tx1", "accent2")]);
    assert_eq!(
        resolve_theme_color(scheme, &map, "tx1", &[ColorTransform::Alpha(50_000)]),
        Some(effective.color)
    );
    // The first slide's own run uses the remapped color without the master's alpha.
    let local = engine.resolve_element(FIRST, BODY).unwrap();
    assert_eq!(local.color_source, ResolutionSource::SlideElement);
    assert_eq!(local.color, ResolvedColor::opaque(accent));
}

#[test]
fn morph_moves_explicit_titles_but_fades_bodies_with_inherited_bounds() {
    let mut package = Fixture::placeholders();
    for (part, x) in [(FIRST_PART, 100), (SECOND_PART, 500)] {
        package.replace(
            part,
            "<p:spPr/>",
            &format!(
                r#"<p:spPr><a:xfrm><a:off x="{x}" y="20"/><a:ext cx="600" cy="80"/></a:xfrm></p:spPr>"#
            ),
        );
    }
    let mut doc = open(package.bytes()).into_editable().unwrap();
    doc.set_slide_transition(SECOND, MorphMode::Objects.transition())
        .unwrap();
    let bytes = doc.to_bytes().unwrap();
    let plan = MorphPlan::from_pptx(&bytes, SECOND).unwrap();
    assert_eq!((plan.source_slide, plan.target_slide), (FIRST, SECOND));
    let reopened = open(bytes).into_editable().unwrap();
    let snapshot = reopened.snapshot();
    let inventory = snapshot.transition_inventory();
    assert!(inventory.blocks_group_pass());
    assert_eq!(inventory.gaps().len(), 1);
    assert_eq!(inventory.gaps()[0].slide_id, SECOND);
    for id in [FIRST, SECOND] {
        let body = reopened.resolve_slide_element(id, BODY).unwrap();
        assert_eq!(body.geometry_source, ResolutionSource::LayoutPlaceholder);
    }

    let mid = plan.snapshot(0.5);
    assert_eq!(mid.objects.len(), 3);
    let title = &mid.objects[0];
    assert_eq!(title.track.reason, MatchReason::StableId);
    assert_eq!(title.track.source.as_ref().unwrap().id, ObjectId(2));
    assert_eq!(title.bounds.unwrap().x, 300.0);
    for (frame, reason) in mid.objects[1..].iter().zip([
        MatchReason::FadeOut(FadeReason::MissingGeometry),
        MatchReason::FadeIn(FadeReason::MissingGeometry),
    ]) {
        assert_eq!(frame.track.reason, reason);
        assert_eq!(frame.bounds, None);
        assert_eq!(frame.opacity, 0.5);
    }
}

fn check_xml_limit(limit: usize, block: impl Fn(usize) -> String) {
    let load = |xml: &str| {
        let mut package = Fixture::standard();
        package.replace(FIRST_PART, "</p:sld>", &format!("{xml}</p:sld>"));
        package.bytes()
    };
    let allowed = block(limit);
    let mut doc = open(load(&allowed)).into_editable().unwrap();
    let oversized = block(limit + 1);
    let bytes = load(&oversized);
    let refused = open(bytes.clone()).into_read_only().unwrap();
    assert_eq!(refused.original_bytes(), bytes);
    assert!(refused.reasons().iter().any(|reason| {
        reason.code == ReadOnlyCode::LimitExceeded && reason.detail.contains("transition XML")
    }));

    // Explicit replacement may overwrite opaque effects, but must enforce the same limits.
    let replacement = SlideTransition::new(TransitionEffect::Unknown {
        raw_xml: oversized,
        namespace_hints: Vec::new(),
    });
    let revision = doc.revision();
    assert!(matches!(
        doc.replace_slide_transition(FIRST, replacement),
        Err(EditError::InvalidEdit(_))
    ));
    assert_eq!(doc.revision(), revision);
    let snapshot = doc.snapshot();
    assert_eq!(snapshot.transition_inventory().gaps()[0].raw_xml, allowed);
}

#[test]
fn opaque_transition_limits_are_inclusive_and_preserve_the_original_on_refusal() {
    check_xml_limit(128 * 1024, |bytes| {
        let start = "<p:transition><p:future/>";
        let end = "</p:transition>";
        let padding = " ".repeat(bytes - start.len() - end.len());
        format!("{start}{padding}{end}")
    });
    check_xml_limit(256, |elements| {
        format!(
            "<p:transition>{}</p:transition>",
            "<p:future/>".repeat(elements - 1)
        )
    });
    check_xml_limit(32, |count| {
        let attrs = (0..count).map(|i| format!(" a{i}='1'")).collect::<String>();
        format!("<p:transition><p:future{attrs}/></p:transition>")
    });
    check_xml_limit(4096, |bytes| {
        let tail = "x".repeat(bytes - "é".len());
        format!("<p:transition><p:future data='é{tail}'/></p:transition>")
    });
}

#[test]
fn invalid_timing_cannot_replace_a_saved_complex_transition() {
    let mut doc = open(Fixture::standard().bytes()).into_editable().unwrap();
    let wind = SlideTransition::new(TransitionEffect::Complex(ComplexTransition::Wind))
        .with_duration_ms(MAX_TRANSITION_DURATION_MS)
        .with_advance_after_ms(MAX_ADVANCE_AFTER_MS);
    doc.set_slide_transition(FIRST, wind.clone()).unwrap();
    let before = doc.to_bytes().unwrap();
    let revision = doc.revision();
    for invalid in [
        wind.clone().with_duration_ms(0),
        wind.clone()
            .with_duration_ms(MAX_TRANSITION_DURATION_MS + 1),
        wind.clone().with_advance_after_ms(MAX_ADVANCE_AFTER_MS + 1),
    ] {
        assert!(matches!(
            doc.set_slide_transition(FIRST, invalid),
            Err(EditError::InvalidEdit(_))
        ));
        assert_eq!(doc.revision(), revision);
        assert_eq!(doc.to_bytes().unwrap(), before);
    }
    let reopened = open(before).into_editable().unwrap();
    assert_eq!(reopened.slide_transition(FIRST).unwrap(), Some(wind));
}

#[test]
fn wind_presets_reopen_with_distinct_rgb_and_spatial_canvas_limits() {
    let mut doc = open(Fixture::standard().bytes()).into_editable().unwrap();
    // The spatial preset writes both inversion axes, even when both are zero.
    let complex = TransitionEffect::Complex(ComplexTransition::Wind);
    let spatial = TransitionEffect::Spatial(SpatialTransition::Preset {
        preset: PaperPreset::Wind,
        inv_x: false,
        inv_y: false,
    });
    doc.set_slide_transition(FIRST, SlideTransition::new(complex))
        .unwrap();
    doc.set_slide_transition(SECOND, SlideTransition::new(spatial))
        .unwrap();
    let reopened = open(doc.to_bytes().unwrap()).into_editable().unwrap();
    let frame = |id| {
        let transition = reopened.slide_transition(id).unwrap().unwrap();
        evaluate_transition_frame(&transition.effect, 0.5)
    };
    let rgb = frame(FIRST);
    assert_eq!(rgb.effect_label, "wind");
    assert_eq!(
        rgb.project_spatial(1, 1),
        Err(SpatialRenderError::NotSpatial)
    );
    let sampler = rgb.complex_frame().unwrap();
    for width in [MAX_TRANSITION_SIDE, MAX_TRANSITION_SIDE + 1] {
        let input = vec![[16, 32, 64]; width];
        let mut output = vec![[0; 3]; width];
        let result = sampler.render_rgb(width, 1, &input, &input, &mut output);
        if width == MAX_TRANSITION_SIDE {
            result.unwrap();
        } else {
            assert_eq!(result, Err(InvalidTransitionCanvas));
            assert_eq!(output, vec![[0; 3]; width]);
        }
    }

    let paper = frame(SECOND);
    assert_eq!(paper.effect_label, "wind");
    assert!(paper.complex_frame().is_none());
    for (w, h) in [(8192, 1), (1, 8192), (4096, 2160)] {
        let projection = paper.project_spatial(w, h).unwrap();
        let layers = projection.layers();
        assert_eq!(layers.len(), 2);
        assert_eq!(
            layers.iter().map(|layer| layer.facets.len()).sum::<usize>(),
            193
        );
        for vertex in layers
            .iter()
            .flat_map(|layer| layer.facets.iter().flatten())
        {
            assert!(vertex.x.is_finite() && vertex.y.is_finite());
            assert!((2.0 / 3.0..=2.0).contains(&vertex.inv_w));
            assert!((0.0..=1.0).contains(&vertex.u) && (0.0..=1.0).contains(&vertex.v));
        }
    }
    for (w, h) in [
        (0, 1),
        (1, 0),
        (8193, 1),
        (1, 8193),
        (4096, 2161),
        (usize::MAX, 2),
    ] {
        assert_eq!(
            paper.project_spatial(w, h),
            Err(SpatialRenderError::InvalidCanvas)
        );
    }
}

#[test]
fn orbit_preview_requires_separate_surfaces_and_keeps_the_outgoing_background() {
    let mut doc = open(Fixture::standard().bytes()).into_editable().unwrap();
    let orbit = TransitionEffect::Spatial(SpatialTransition::Prism {
        kind: PrismKind::Orbit,
        dir: CardinalDirection::Left,
    });
    doc.set_slide_transition(FIRST, SlideTransition::new(orbit).with_duration_ms(1000))
        .unwrap();
    let snapshot = open(doc.to_bytes().unwrap())
        .into_editable()
        .unwrap()
        .snapshot();
    let controller = |separate_background| {
        SlideshowController::with_transition_capabilities(
            SlideshowDeck::from_snapshot(&snapshot),
            FocusTarget::new("slides"),
            TransitionCapabilities {
                perspective_3d: true,
                separate_background,
            },
        )
    };
    assert_eq!(
        controller(false).preflight_transitions(),
        Err(SlideshowError::UnsupportedCapability {
            index: 0,
            effect: "orbit",
            required: TransitionCapability::DynamicContent,
        })
    );
    let mut preview = controller(true).preview_transition(0).unwrap();
    let effect = &snapshot.slides[0].transition.as_ref().unwrap().effect;
    let outgoing = SpatialSlideSurface {
        background: &[[10, 20, 30], [40, 50, 60]],
        foreground: &[[0; 4]; 2],
    };
    let incoming = SpatialSlideSurface {
        background: &[[200; 3]; 2],
        ..outgoing
    };
    preview.advance_ms(500);
    let mid = preview
        .frame_descriptor(effect)
        .project_spatial(2, 1)
        .unwrap();
    assert!(mid.fixed_background());
    assert_eq!(mid.render(outgoing, incoming).unwrap(), outgoing.background);
    let short = SpatialSlideSurface {
        foreground: &[[0; 4]],
        ..incoming
    };
    assert_eq!(
        mid.render(outgoing, short),
        Err(SpatialRenderError::InvalidSurface)
    );
    preview.advance_ms(500);
    let end = preview
        .frame_descriptor(effect)
        .project_spatial(2, 1)
        .unwrap();
    assert!(!end.fixed_background());
    assert_eq!(end.render(outgoing, incoming).unwrap(), incoming.background);
}
