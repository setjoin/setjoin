//! #997 D14 automated inventory and playback checks. Native LTSC parity remains unverified.

use std::collections::BTreeSet;
use std::time::Duration;

use setjoin_presentation_format::{
    anim_timing_guard::{validate_slide_timing, PlaybackMode, TimingError, TimingReport},
    animation_timeline::MAX_TOTAL_DURATION_MS,
    basic_transition_variant_catalog, complex_transition_variant_catalog,
    ltsc_2024_transitions::{preflight_pptx, POWERPOINT_BUILD, PP_ENTRY_EFFECTS},
    open, pattern_transition_variant_catalog, spatial_transition_variant_catalog, FocusTarget,
    SlideId, SlideTransition, SlideshowController, SlideshowDeck, SlideshowError, SlideshowPhase,
    SlideshowSlide, TransitionCapabilities, TransitionCapability, TransitionEffect,
    TransitionError, TransitionEvent, MAX_ADVANCE_AFTER_MS, MAX_TRANSITION_DURATION_MS,
};

// Reuse this crate's synthetic presentation with an in-memory ZIP writer.
#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

mod archive {
    use std::io::{Cursor, Write};

    pub type Entries = std::collections::BTreeMap<String, Vec<u8>>;

    pub fn write_archive(entries: &Entries) -> zip::result::ZipResult<Vec<u8>> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in entries {
            zip.start_file(name.as_str(), zip::write::SimpleFileOptions::default())?;
            zip.write_all(data)?;
        }
        Ok(zip.finish()?.into_inner())
    }
}

#[test]
fn ltsc_entry_effects_preserve_every_signed_value_and_name() {
    assert_eq!(POWERPOINT_BUILD, "16.0.17932");
    assert_eq!(PP_ENTRY_EFFECTS.len(), 189);

    // Each run starts at its signed COM value. Keep gaps and directional order explicit.
    let runs = [
        (-2, "Mixed"),
        (0, "None"),
        (257, "Cut CutThroughBlack"),
        (513, "Random"),
        (769, "BlindsHorizontal BlindsVertical"),
        (1025, "CheckerboardAcross CheckerboardDown"),
        (1281, "CoverLeft CoverUp CoverRight CoverDown"),
        (
            1285,
            "CoverLeftUp CoverRightUp CoverLeftDown CoverRightDown",
        ),
        (1537, "Dissolve"),
        (1793, "Fade"),
        (2049, "UncoverLeft UncoverUp UncoverRight UncoverDown"),
        (
            2053,
            "UncoverLeftUp UncoverRightUp UncoverLeftDown UncoverRightDown",
        ),
        (2305, "RandomBarsHorizontal RandomBarsVertical"),
        (
            2561,
            "StripsUpLeft StripsUpRight StripsDownLeft StripsDownRight",
        ),
        (
            2565,
            "StripsLeftUp StripsRightUp StripsLeftDown StripsRightDown",
        ),
        (2817, "WipeLeft WipeUp WipeRight WipeDown"),
        (3073, "BoxOut BoxIn"),
        (3329, "FlyFromLeft FlyFromTop FlyFromRight FlyFromBottom"),
        (
            3333,
            "FlyFromTopLeft FlyFromTopRight FlyFromBottomLeft FlyFromBottomRight",
        ),
        (3337, "PeekFromLeft PeekFromDown PeekFromRight PeekFromUp"),
        (
            3341,
            "CrawlFromLeft CrawlFromUp CrawlFromRight CrawlFromDown",
        ),
        (
            3345,
            "ZoomIn ZoomInSlightly ZoomOut ZoomOutSlightly ZoomCenter ZoomBottom",
        ),
        (
            3351,
            "StretchAcross StretchLeft StretchUp StretchRight StretchDown Swivel Spiral",
        ),
        (
            3585,
            "SplitHorizontalOut SplitHorizontalIn SplitVerticalOut SplitVerticalIn",
        ),
        (3841, "FlashOnceFast FlashOnceMedium FlashOnceSlow Appear"),
        (
            3845,
            "CircleOut DiamondOut CombHorizontal CombVertical FadeSmoothly Newsflash PlusOut",
        ),
        (3852, "PushDown PushLeft PushRight PushUp Wedge"),
        (
            3857,
            "Wheel1Spoke Wheel2Spokes Wheel3Spokes Wheel4Spokes Wheel8Spokes WheelReverse1Spoke",
        ),
        (3863, "VortexLeft VortexUp VortexRight VortexDown"),
        (
            3867,
            "RippleCenter RippleRightUp RippleLeftUp RippleLeftDown RippleRightDown",
        ),
        (
            3872,
            "GlitterDiamondLeft GlitterDiamondUp GlitterDiamondRight GlitterDiamondDown",
        ),
        (
            3876,
            "GlitterHexagonLeft GlitterHexagonUp GlitterHexagonRight GlitterHexagonDown",
        ),
        (3880, "GalleryLeft GalleryRight ConveyorLeft ConveyorRight"),
        (
            3884,
            "DoorsVertical DoorsHorizontal WindowVertical WindowHorizontal",
        ),
        (
            3888,
            "WarpIn WarpOut FlyThroughIn FlyThroughOut FlyThroughInBounce FlyThroughOutBounce",
        ),
        (
            3894,
            "RevealSmoothLeft RevealSmoothRight RevealBlackLeft RevealBlackRight",
        ),
        (3898, "Honeycomb FerrisWheelLeft FerrisWheelRight"),
        (3901, "SwitchLeft SwitchUp SwitchRight SwitchDown"),
        (3905, "FlipLeft FlipUp FlipRight FlipDown Flashbulb"),
        (
            3910,
            "ShredStripsIn ShredStripsOut ShredRectangleIn ShredRectangleOut",
        ),
        (3914, "CubeLeft CubeUp CubeRight CubeDown"),
        (3918, "RotateLeft RotateUp RotateRight RotateDown"),
        (3922, "BoxLeft BoxUp BoxRight BoxDown"),
        (3926, "OrbitLeft OrbitUp OrbitRight OrbitDown"),
        (3930, "PanLeft PanUp PanRight PanDown"),
        (
            3934,
            "FallOverLeft FallOverRight DrapeLeft DrapeRight Curtains",
        ),
        (
            3939,
            "WindLeft WindRight Prestige Fracture Crush PeelOffLeft PeelOffRight",
        ),
        (
            3946,
            "PageCurlSingleLeft PageCurlSingleRight PageCurlDoubleLeft PageCurlDoubleRight",
        ),
        (3950, "AirplaneLeft AirplaneRight OrigamiLeft OrigamiRight"),
    ];
    let mut entries = PP_ENTRY_EFFECTS.into_iter();
    let mut names = BTreeSet::new();
    for (start, run) in runs {
        for (expected, suffix) in (start..).zip(run.split_whitespace()) {
            let (name, value) = entries.next().expect("missing LTSC entry");
            assert_eq!(value, expected, "{name}");
            assert_eq!(name, format!("ppEffect{suffix}"), "COM value {value}");
            assert!(names.insert(name), "duplicate {name}");
        }
    }
    assert_eq!(entries.next(), None);
}

const FULL: TransitionCapabilities = TransitionCapabilities {
    perspective_3d: true,
    separate_background: true,
};

#[test]
fn every_editor_variant_requires_its_declared_rendering_capabilities() {
    use TransitionCapability::{Basic, DynamicContent, Perspective3d};

    // Catalogs share some OOXML choices, so keys are unique within each catalog.
    for (catalog, count, baseline) in [
        (basic_transition_variant_catalog(), 50, Basic),
        (pattern_transition_variant_catalog(), 59, Basic),
        (spatial_transition_variant_catalog(), 86, Perspective3d),
        (complex_transition_variant_catalog(), 32, Basic),
    ] {
        assert_eq!(catalog.len(), count);
        let mut keys = BTreeSet::new();
        for variant in catalog {
            let key = (variant.family, variant.variant_key);
            assert!(keys.insert(key), "{key:?}");
            let transition = SlideTransition::new(variant.effect);
            assert_eq!(transition.effect.label(), variant.family, "{key:?}");
            let required = match variant.family {
                "rotate" | "orbit" | "pan" | "ferris" | "conveyor" | "window" | "flythrough" => {
                    DynamicContent
                }
                _ => baseline,
            };
            assert_eq!(transition.effect.required_capability(), required, "{key:?}");
            let slide =
                SlideshowSlide::new(SlideId(256), false, vec![], "").with_transition(transition);
            let deck = SlideshowDeck::new(vec![slide]);
            for (perspective_3d, separate_background, admitted) in [
                (false, false, required == Basic),
                (false, true, required == Basic),
                (true, false, required != DynamicContent),
                (true, true, true),
            ] {
                let caps = TransitionCapabilities {
                    perspective_3d,
                    separate_background,
                };
                let mut show = SlideshowController::with_transition_capabilities(
                    deck.clone(),
                    FocusTarget::new("editor"),
                    caps,
                );
                let expected = if admitted {
                    Ok(())
                } else {
                    Err(SlideshowError::UnsupportedCapability {
                        index: 0,
                        effect: variant.family,
                        required,
                    })
                };
                assert_eq!(show.preflight_transitions(), expected, "{key:?} {caps:?}");
                assert_eq!(
                    show.preview_transition(0).map(|_| ()),
                    expected,
                    "{key:?} {caps:?}"
                );
                assert_eq!(
                    show.enter_fullscreen().map(|_| ()),
                    expected,
                    "{key:?} {caps:?}"
                );
            }
        }
    }
}

#[test]
fn opaque_choice_survives_reopen_and_never_plays_its_fade_fallback() {
    let morph_ns = "http://schemas.microsoft.com/office/powerpoint/2015/09/main";
    let xml = format!(
        r#"<mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:p159="{morph_ns}">
<mc:Choice Requires="p159"><p:transition><p159:morph option="byObject"/></p:transition></mc:Choice>
<mc:Fallback><p:transition><p:fade/></p:transition></mc:Fallback>
</mc:AlternateContent>"#
    );
    let mut package = fixture::Fixture::without_sections();
    package.replace(
        "ppt/slides/slide2.xml",
        "</p:sld>",
        &format!("{xml}</p:sld>"),
    );
    let bytes = package.bytes();
    assert_eq!(preflight_pptx(&bytes), Ok(()));
    let mut doc = open(bytes).into_editable().unwrap();
    let refusal = SlideshowError::UnsupportedCapability {
        index: 1,
        effect: "unknown",
        required: TransitionCapability::Unsupported,
    };

    // Hidden slides count toward the inventory even when fullscreen skips them.
    let hidden = doc.snapshot();
    assert!(hidden.slides[1].hidden);
    let mut show = SlideshowController::from_snapshot(&hidden, FocusTarget::new("editor"));
    assert!(hidden.transition_inventory().blocks_group_pass());
    assert_eq!(show.preflight_transitions(), Ok(()));
    assert_eq!(show.preview_transition(1), Err(refusal.clone()));
    assert_eq!(show.enter_fullscreen().unwrap().current_slide, Some(0));
    assert_eq!(show.next_slide().unwrap().current_slide, Some(2));

    doc.set_slide_hidden(SlideId(257), false).unwrap();
    let saved = doc.to_bytes().unwrap();
    assert_eq!(preflight_pptx(&saved), Ok(()));
    let visible = open(saved).into_editable().unwrap().snapshot();
    assert!(!visible.slides[1].hidden);
    let deck = SlideshowDeck::from_snapshot(&visible);
    let inventory = deck.transition_inventory();
    assert_eq!(inventory, visible.transition_inventory());
    assert!(inventory.blocks_group_pass());
    assert_eq!(inventory.gaps().len(), 1);
    let gap = &inventory.gaps()[0];
    assert_eq!((gap.slide_index, gap.slide_id), (1, SlideId(257)));
    assert_eq!(gap.raw_xml, xml);
    assert!(gap.namespace_hints.iter().any(|ns| ns == morph_ns));
    let opaque = visible.slides[1].transition.as_ref().unwrap();
    for mode in [PlaybackMode::Interactive, PlaybackMode::AutomatedExport] {
        assert_eq!(
            validate_slide_timing(opaque, None, &[], mode),
            Err(TimingError::InvalidTransition)
        );
    }

    let mut show =
        SlideshowController::with_transition_capabilities(deck, FocusTarget::new("editor"), FULL);
    assert_eq!(show.preflight_transitions(), Err(refusal.clone()));
    assert_eq!(show.preview_transition(1), Err(refusal.clone()));
    assert_eq!(show.enter_fullscreen(), Err(refusal));
    assert_eq!(show.phase(), SlideshowPhase::Idle);
    assert_eq!(show.current_index(), None);
    assert_eq!(show.focus_restoration().captured, None);
    assert!(!show.timer().is_running());
    assert!(show.transition_state().is_clean());
    assert!(show.current_transition_frame().is_none());
}

fn fade(duration: u32, delay: u32) -> SlideTransition {
    SlideTransition::new(TransitionEffect::Fade { thru_blk: false })
        .with_duration_ms(duration)
        .with_advance_after_ms(delay)
}

#[test]
fn finite_budget_matches_the_exact_auto_advance_tick() {
    assert_eq!(MAX_TRANSITION_DURATION_MS, 600_000);
    assert_eq!(MAX_TOTAL_DURATION_MS, 3_600_000);
    for (transition, total) in [
        (fade(1, 0), 1),
        (
            fade(MAX_TRANSITION_DURATION_MS, 3_000_000),
            MAX_TOTAL_DURATION_MS,
        ),
    ] {
        let report = validate_slide_timing(&transition, None, &[], PlaybackMode::AutomatedExport);
        assert_eq!(
            report,
            Ok(TimingReport {
                finite_duration_ms: total,
                has_indefinite: false,
            })
        );
        let deck = SlideshowDeck::new(vec![
            SlideshowSlide::new(SlideId(256), false, vec![], "").with_transition(transition),
            SlideshowSlide::new(SlideId(257), false, vec![], ""),
        ]);
        let mut show = SlideshowController::new(deck, FocusTarget::new("editor"));
        assert_eq!(show.enter_fullscreen().unwrap().current_slide, Some(0));
        let trigger = TransitionEvent::AutoAdvanceTriggered {
            from_slide: SlideId(256),
        };
        let before = show.tick(Duration::from_millis(total - 1));
        assert_eq!(before.current_slide, Some(0));
        assert!(!before.transition_events.contains(&trigger));
        let due = show.tick(Duration::from_millis(1));
        assert_eq!(due.current_slide, Some(1));
        assert!(due.transition_events.contains(&trigger));
    }
}

#[test]
fn timing_guard_distinguishes_excess_total_from_invalid_fields() {
    assert_eq!(MAX_ADVANCE_AFTER_MS, 86_400_000);
    for delay in [3_000_001, MAX_ADVANCE_AFTER_MS] {
        let transition = fade(MAX_TRANSITION_DURATION_MS, delay);
        assert_eq!(transition.validate(), Ok(()));
        for mode in [PlaybackMode::Interactive, PlaybackMode::AutomatedExport] {
            assert_eq!(
                validate_slide_timing(&transition, None, &[], mode),
                Err(TimingError::DurationLimit)
            );
        }
    }
    for (transition, error) in [
        (fade(0, 0), TransitionError::InvalidDurationMs(0)),
        (
            fade(MAX_TRANSITION_DURATION_MS + 1, 0),
            TransitionError::InvalidDurationMs(MAX_TRANSITION_DURATION_MS + 1),
        ),
        (
            fade(1, MAX_ADVANCE_AFTER_MS + 1),
            TransitionError::InvalidAdvanceAfterMs(MAX_ADVANCE_AFTER_MS + 1),
        ),
    ] {
        assert_eq!(transition.validate(), Err(error.clone()));
        assert_eq!(transition.to_xml(), Err(error));
        assert_eq!(
            validate_slide_timing(&transition, None, &[], PlaybackMode::AutomatedExport),
            Err(TimingError::InvalidTransition)
        );
    }
}
