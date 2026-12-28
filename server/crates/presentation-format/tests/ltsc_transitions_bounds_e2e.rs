//! Synthetic LTSC package, playback and timing checks. Native playback is a separate gate.

use std::collections::BTreeSet;
use std::time::Duration;

use fixture::{Fixture, PRESENTATION_PART};
use setjoin_presentation_format::{
    anim_timing_guard::{
        validate_slide_timing, validate_timing,
        PlaybackMode::{AutomatedExport, Interactive},
        TimingError, TimingReport,
    },
    animation::{
        MAX_DELAY_MS, MAX_DURATION_MS, MAX_REPEAT_COUNT, MAX_TIMING_BYTES, MAX_TIMING_DEPTH,
        MAX_TIMING_NODES,
    },
    animation_timeline::MAX_TOTAL_DURATION_MS,
    evaluate_transition_frame,
    ltsc_2024_transitions::{
        preflight_pptx, verify_dual_screen, PlaybackError, PreflightError, POWERPOINT_BUILD,
        PP_ENTRY_EFFECTS,
    },
    open, pattern_transition_variant_catalog,
    slide_diff::MAX_ELEMENTS_PER_SLIDE,
    AnimationEffect, AnimationStartMode, AnimationStep, AnimationTimeline, DisplayEvent, DisplayId,
    FocusTarget, ObjectId, SlideId, SlideSurface, SlideTransition, SlideshowController,
    SlideshowDeck, SlideshowError, TextureEffect, TransitionCapability, TransitionEffect,
    TransitionError, TransitionFrameDescriptor, TransitionPatternParam, MAX_ADVANCE_AFTER_MS,
    MAX_TRANSITION_DURATION_MS,
};

// The shared synthetic PPTX fixture expects a crate-local archive writer.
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

const FIRST: SlideId = SlideId(256);
const PRESENTER: DisplayId = DisplayId(1);
const AUDIENCE: DisplayId = DisplayId(2);

#[test]
fn ltsc_inventory_keeps_signed_sentinels_and_native_wheel_choices() {
    assert_eq!(POWERPOINT_BUILD, "16.0.17932");
    assert_eq!(PP_ENTRY_EFFECTS.len(), 189);
    assert_eq!(
        &PP_ENTRY_EFFECTS[..2],
        &[("ppEffectMixed", -2), ("ppEffectNone", 0)]
    );
    assert_eq!(
        PP_ENTRY_EFFECTS.last(),
        Some(&("ppEffectOrigamiRight", 3953))
    );
    let mut names = BTreeSet::new();
    assert!(PP_ENTRY_EFFECTS.iter().all(|&(name, _)| names.insert(name)));
    assert!(PP_ENTRY_EFFECTS
        .windows(2)
        .all(|pair| pair[0].1 < pair[1].1));

    // The renderer also accepts spoke counts absent from the COM enumeration.
    let wheels: Vec<_> = PP_ENTRY_EFFECTS
        .into_iter()
        .filter(|(name, _)| name.starts_with("ppEffectWheel"))
        .collect();
    assert_eq!(
        wheels,
        [
            ("ppEffectWheel1Spoke", 3857),
            ("ppEffectWheel2Spokes", 3858),
            ("ppEffectWheel3Spokes", 3859),
            ("ppEffectWheel4Spokes", 3860),
            ("ppEffectWheel8Spokes", 3861),
            ("ppEffectWheelReverse1Spoke", 3862),
        ]
    );
}

const OLD: [u8; 4] = [10, 20, 30, 255];
const NEW: [u8; 4] = [128, 127, 0, 255];

fn render(frame: TransitionFrameDescriptor) -> Vec<[u8; 4]> {
    let (w, h) = (64, 36);
    let old = vec![[255, 255, 255, 0]; w * h];
    let new = vec![[255, 0, 0, 128]; w * h];
    let mut pixels = vec![[0; 4]; w * h];
    assert!(frame.composite_pattern(
        w,
        h,
        SlideSurface {
            pixels: &old,
            background: [10, 20, 30]
        },
        SlideSurface {
            pixels: &new,
            background: [0, 255, 0]
        },
        &mut pixels,
    ));
    pixels
}

#[test]
fn every_saved_mask_renders_and_advances_on_time_in_dual_screen_playback() {
    let variants = pattern_transition_variant_catalog();
    assert_eq!(variants.len(), 59);
    let mut keys = BTreeSet::new();
    let mut samples = BTreeSet::new();
    let mut doc = open(Fixture::without_sections().bytes())
        .into_editable()
        .unwrap();
    for variant in variants {
        let key = (variant.family, variant.variant_key);
        assert!(keys.insert(key), "{key:?}");
        let expected = SlideTransition::new(variant.effect)
            .with_duration_ms(1000)
            .with_advance_after_ms(25);
        doc.set_slide_transition(FIRST, expected.clone()).unwrap();
        let saved = doc.to_bytes().unwrap();
        assert_eq!(preflight_pptx(&saved), Ok(()), "{key:?}");
        let snapshot = open(saved).into_editable().unwrap().snapshot();
        let transition = snapshot.slides[0].transition.as_ref().unwrap();
        assert_eq!(transition, &expected, "{key:?}");
        let report = validate_slide_timing(transition, None, &[], AutomatedExport).unwrap();
        assert_eq!(
            report,
            TimingReport {
                finite_duration_ms: 1025,
                has_indefinite: false
            }
        );

        let mut deck = SlideshowDeck::from_snapshot(&snapshot);
        deck.set_speaker_notes(0, "Presenter cue").unwrap();
        let mut show = SlideshowController::new(deck.clone(), FocusTarget::new("editor"));
        for display in [PRESENTER, AUDIENCE] {
            show.handle_display_event(DisplayEvent::DisplayAttached {
                display,
                primary: display == PRESENTER,
            });
        }
        let mut trace = vec![show.enter_fullscreen().unwrap()];
        let frame = show.current_transition_frame().unwrap();
        assert_eq!(frame, evaluate_transition_frame(&expected.effect, f64::NAN));
        assert!(render(frame).iter().all(|&p| p == OLD), "{key:?}");

        trace.push(show.tick(Duration::from_millis(375)));
        let frame = show.current_transition_frame().unwrap();
        assert_eq!(frame, evaluate_transition_frame(&expected.effect, 0.375));
        let pixels = render(frame);
        assert!(pixels.contains(&OLD) && pixels.contains(&NEW), "{key:?}");
        assert!(pixels.iter().all(|&p| p == OLD || p == NEW), "{key:?}");
        assert!(samples.insert(pixels), "duplicate mask {key:?}");

        let until_last_ms = report.finite_duration_ms - 375 - 1;
        trace.push(show.tick(Duration::from_millis(until_last_ms)));
        assert_eq!(trace.last().unwrap().current_slide, Some(0), "{key:?}");
        let frame = show.current_transition_frame().unwrap();
        assert_eq!(
            frame,
            evaluate_transition_frame(&expected.effect, f64::INFINITY)
        );
        assert!(render(frame).iter().all(|&p| p == NEW), "{key:?}");

        trace.push(show.tick(Duration::from_millis(1)));
        // The second slide is hidden.
        assert_eq!(trace.last().unwrap().current_slide, Some(2), "{key:?}");
        assert_eq!(
            verify_dual_screen(&deck, PRESENTER, AUDIENCE, &trace),
            Ok(()),
            "{key:?}"
        );
        trace.remove(1);
        assert_eq!(
            verify_dual_screen(&deck, PRESENTER, AUDIENCE, &trace),
            Err(PlaybackError::Sequence)
        );
    }
}

#[test]
fn oversized_wheel_token_survives_package_preflight_but_blocks_playback() {
    for len in [32, 33] {
        let spokes = format!("{:0len$}", 8);
        let xml = format!(r#"<p:transition><p:wheel spokes="{spokes}"/></p:transition>"#);
        let mut deck = Fixture::standard();
        deck.replace(
            "ppt/slides/slide1.xml",
            "</p:sld>",
            &format!("{xml}</p:sld>"),
        );
        let bytes = deck.bytes();
        assert_eq!(preflight_pptx(&bytes), Ok(()));
        let doc = open(bytes).into_editable().unwrap();
        let transition = doc.slide_transition(FIRST).unwrap().unwrap();
        let show = SlideshowController::from_snapshot(&doc.snapshot(), FocusTarget::new("editor"));
        if len == 32 {
            assert_eq!(transition.effect, TransitionEffect::Wheel { spokes: 8 });
            assert_eq!(show.preflight_transitions(), Ok(()));
        } else {
            assert!(transition.is_unknown());
            assert_eq!(transition.to_xml().unwrap(), xml);
            assert_eq!(
                validate_slide_timing(&transition, None, &[], Interactive),
                Err(TimingError::InvalidTransition)
            );
            assert!(matches!(
                show.preflight_transitions(),
                Err(SlideshowError::UnsupportedCapability {
                    index: 0,
                    required: TransitionCapability::Unsupported,
                    ..
                })
            ));
        }
    }
}

#[test]
fn package_preflight_rejects_invalid_archives_and_zero_notes_width() {
    let mut deck = Fixture::standard();
    deck.replace(PRESENTATION_PART, r#"cx="6858000""#, r#"cx="0""#);
    assert_eq!(preflight_pptx(&deck.bytes()), Err(PreflightError::Size));
    assert_eq!(preflight_pptx(b"invalid"), Err(PreflightError::Archive));
}

#[test]
fn mask_axis_and_buffer_limits_never_partially_write() {
    let frame = evaluate_transition_frame(&TransitionEffect::Circle, 0.5);
    let fade = evaluate_transition_frame(&TransitionEffect::Fade { thru_blk: false }, 0.5);
    let input = vec![OLD; 8193];
    let page = |len| SlideSurface {
        pixels: &input[..len],
        background: [0; 3],
    };
    let sentinel = [7; 4];
    let mut output = vec![sentinel; 8193];
    for (w, h) in [(8192, 1), (1, 8192)] {
        output.fill(sentinel);
        assert!(frame.composite_pattern(w, h, page(8192), page(8192), &mut output[..8192]));
        assert!(output[..8192].iter().all(|&p| p == OLD));
        assert_eq!(output[8192], sentinel);
    }
    output.fill(sentinel);
    for (w, h, len) in [
        (0, 1, 0),
        (1, 0, 0),
        (8193, 1, 8193),
        (1, 8193, 8193),
        (usize::MAX, 2, 2),
        (8192, 2049, 2),
    ] {
        assert!(!frame.composite_pattern(w, h, page(len), page(len), &mut output[..len]));
        assert!(output.iter().all(|&p| p == sentinel));
    }
    for (old, new, out) in [(3, 4, 4), (4, 3, 4), (4, 4, 3), (4, 4, 5)] {
        assert!(!frame.composite_pattern(2, 2, page(old), page(new), &mut output[..out]));
        assert!(output.iter().all(|&p| p == sentinel));
    }
    assert!(!fade.composite_pattern(2, 2, page(4), page(4), &mut output[..4]));
    assert!(output.iter().all(|&p| p == sentinel));
}

#[test]
fn rendering_clamps_spokes_while_authoring_and_timing_reject_them() {
    for (spokes, clamped) in [(0, 1), (9, 8), (u8::MAX, 8)] {
        for effect in [
            TransitionEffect::Wheel { spokes },
            TransitionEffect::WheelReverse { spokes },
        ] {
            let frame = evaluate_transition_frame(&effect, 0.5);
            assert_eq!(
                frame.pattern_param,
                Some(TransitionPatternParam::WheelSpokes(clamped))
            );
            let transition = SlideTransition::new(effect);
            assert_eq!(
                transition.to_xml(),
                Err(TransitionError::InvalidWheelSpokes(spokes))
            );
            assert_eq!(
                validate_slide_timing(&transition, None, &[], AutomatedExport),
                Err(TimingError::InvalidTransition)
            );
        }
    }
}

#[test]
fn saved_shape_trigger_and_mask_share_the_last_millisecond() {
    let mut doc = open(Fixture::standard().bytes()).into_editable().unwrap();
    let animation = AnimationTimeline::new(vec![AnimationStep {
        target: ObjectId(2),
        start: AnimationStartMode::OnShapeClick(ObjectId(3)),
        effect: AnimationEffect::Fade,
        duration_ms: MAX_DURATION_MS,
        repeat_count: 4,
        delay_ms: 1,
    }])
    .unwrap();
    // Four ten-minute cycles, one ten-minute mask and ten minutes split
    // between the start delay and automatic advance.
    let mask = SlideTransition::new(TransitionEffect::Texture(TextureEffect::Curtains))
        .with_duration_ms(MAX_TRANSITION_DURATION_MS)
        .with_advance_after_ms(599_999);
    doc.set_slide_animations(FIRST, animation.clone()).unwrap();
    doc.set_slide_transition(FIRST, mask.clone()).unwrap();
    let saved = doc.to_bytes().unwrap();
    assert_eq!(preflight_pptx(&saved), Ok(()));
    let snapshot = open(saved).into_editable().unwrap().snapshot();
    let slide = &snapshot.slides[0];
    assert_eq!(slide.animations, animation);
    let transition = slide.transition.as_ref().unwrap();
    assert_eq!(transition, &mask);
    let ids: Vec<_> = slide.shapes.iter().map(|shape| shape.id).collect();
    let xml = slide.animations.to_xml();
    let check = |tr: &SlideTransition, shapes: &[ObjectId], mode| {
        validate_slide_timing(tr, Some(&xml), shapes, mode)
    };
    assert_eq!(
        check(transition, &ids, Interactive),
        Ok(TimingReport {
            finite_duration_ms: MAX_TOTAL_DURATION_MS,
            has_indefinite: true,
        })
    );
    assert_eq!(
        check(transition, &ids, AutomatedExport),
        Err(TimingError::Indefinite)
    );
    for missing in [ObjectId(2), ObjectId(3)] {
        let remaining: Vec<_> = ids.iter().copied().filter(|&id| id != missing).collect();
        assert_eq!(
            check(transition, &remaining, Interactive),
            Err(TimingError::MissingShape)
        );
    }
    for advance in [600_000, MAX_ADVANCE_AFTER_MS] {
        let over = mask.clone().with_advance_after_ms(advance);
        assert_eq!(over.validate(), Ok(()));
        assert_eq!(
            check(&over, &ids, Interactive),
            Err(TimingError::DurationLimit)
        );
    }
    for invalid in [
        mask.clone().with_duration_ms(0),
        mask.clone()
            .with_duration_ms(MAX_TRANSITION_DURATION_MS + 1),
        mask.with_advance_after_ms(MAX_ADVANCE_AFTER_MS + 1),
    ] {
        assert_eq!(
            check(&invalid, &ids, Interactive),
            Err(TimingError::InvalidTransition)
        );
    }
}

fn timing(body: &str) -> String {
    format!(
        r#"<p:timing xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:tnLst>{body}</p:tnLst></p:timing>"#
    )
}

#[test]
fn nested_repeats_multiply_but_start_delay_is_charged_once() {
    let export = |cycles, delay| {
        let xml = timing(&format!(
            r#"<p:par><p:cTn id="1" repeatCount="10000">
            <p:stCondLst><p:cond delay="{delay}"/></p:stCondLst>
            <p:childTnLst><p:seq><p:cTn id="2" dur="1" autoRev="1" repeatCount="{cycles}"/></p:seq></p:childTnLst>
            </p:cTn></p:par>"#
        ));
        validate_timing(&xml, &[], AutomatedExport)
    };
    let cycles = MAX_REPEAT_COUNT / 10 * 1000;
    let delay = MAX_DELAY_MS - 2 * MAX_REPEAT_COUNT;
    assert_eq!(
        export(cycles, delay),
        Ok(TimingReport {
            finite_duration_ms: MAX_TOTAL_DURATION_MS,
            has_indefinite: false,
        })
    );
    assert_eq!(export(cycles, delay + 1), Err(TimingError::DurationLimit));
    assert_eq!(
        export(cycles, MAX_DELAY_MS + 1),
        Err(TimingError::InvalidDuration)
    );
    for bad in [0, cycles + 1, cycles + 1000] {
        assert_eq!(export(bad, 0), Err(TimingError::InvalidRepeat));
    }
}

#[test]
fn timing_xml_and_shape_inventory_accept_exact_limits_and_reject_one_more() {
    let leaf = r#"<p:par><p:cTn id="1" dur="1"/></p:par>"#;
    let mut ids: Vec<_> = (1..=MAX_ELEMENTS_PER_SLIDE as u32).map(ObjectId).collect();
    let xml = timing(leaf);
    let one_ms = Ok(TimingReport {
        finite_duration_ms: 1,
        has_indefinite: false,
    });
    assert_eq!(validate_timing(&xml, &ids, AutomatedExport), one_ms);
    ids.push(ObjectId(u32::MAX));
    assert_eq!(
        validate_timing(&xml, &ids, AutomatedExport),
        Err(TimingError::InvalidShapeInventory)
    );
    let export = |xml: &str| validate_timing(xml, &[ObjectId(1)], AutomatedExport);
    let mut padded = xml.clone();
    padded.push_str(&" ".repeat(MAX_TIMING_BYTES - xml.len()));
    assert_eq!(export(&padded), one_ms);
    padded.push(' ');
    assert_eq!(export(&padded), Err(TimingError::XmlLimit));

    // Four elements in the original tree and one build list container.
    for extra in [0, 1] {
        let builds = r#"<p:bldP spid="1"/>"#.repeat(MAX_TIMING_NODES - 5 + extra);
        let built = xml.replace(
            "</p:timing>",
            &format!("<p:bldLst>{builds}</p:bldLst></p:timing>"),
        );
        assert_eq!(
            export(&built),
            if extra == 0 {
                one_ms
            } else {
                Err(TimingError::XmlLimit)
            }
        );
    }

    // The slide target is eight levels deep, including the timing root.
    // Each enclosing group adds three levels. A text child adds just one.
    let mut nested = concat!(
        r#"<p:par><p:cTn id="1" dur="1"><p:stCondLst><p:cond>"#,
        "<p:tgtEl><p:sldTgt/></p:tgtEl>",
        "</p:cond></p:stCondLst></p:cTn></p:par>"
    )
    .to_owned();
    for id in 2..=1 + (MAX_TIMING_DEPTH - 8) / 3 {
        nested = format!(
            r#"<p:par><p:cTn id="{id}"><p:childTnLst>{nested}</p:childTnLst></p:cTn></p:par>"#
        );
    }
    let at_limit = timing(&nested);
    assert_eq!(export(&at_limit), one_ms);
    let deeper = at_limit.replace("<p:sldTgt/>", "<p:sldTgt> </p:sldTgt>");
    assert_eq!(export(&deeper), Err(TimingError::XmlLimit));
}
