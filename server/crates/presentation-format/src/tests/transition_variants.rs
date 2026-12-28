//! D06 (#1141) basic transition variant catalog, ECMA-376/p14 OOXML
//! round-trip, `<mc:AlternateContent>` compatibility, and deterministic
//! keyframe/occlusion/black-frame compositing tests.

use std::collections::BTreeSet;
use std::time::Duration;

use crate::ooxml::{MC_NS, P14_NS, PM_NS};
use crate::tests::fixture::Fixture;
use crate::tests::{editable, entries_of, standard_deck};
use crate::{
    basic_transition_variant_catalog, clamp_progress, evaluate_transition_frame,
    evaluate_transition_keyframes, CardinalDirection, DisplayEvent, DisplayId, EightDirection,
    FocusTarget, NormalizedRect, ObjectId, OrdinalDirection, RevealDirection, SlideId,
    SlideTransition, SlideshowController, SlideshowDeck, SlideshowSlide, SoundAction,
    SplitDirection, TransitionEffect, TransitionLayerKind, TransitionOrientation,
    TransitionPatternParam, TransitionPlaybackMode, TransitionSpeed, TransitionTimeline,
};

const CANARY: &str = "SECRET-CANARY-NOTES-D06";
const EPS: f64 = 1e-9;

fn assert_approx(actual: f64, expected: f64, label: &str) {
    assert!(
        (actual - expected).abs() <= EPS,
        "{label}: expected {expected}, got {actual}"
    );
}

fn deck_with_transition_xml(slide_part: &str, transition_xml: &str) -> Vec<u8> {
    let mut fixture = Fixture::standard();
    fixture.replace(slide_part, "</p:sld>", &format!("{transition_xml}</p:sld>"));
    fixture.bytes()
}

fn cardinal_vec(dir: CardinalDirection) -> (f64, f64) {
    match dir {
        CardinalDirection::Left => (-1.0, 0.0),
        CardinalDirection::Right => (1.0, 0.0),
        CardinalDirection::Up => (0.0, -1.0),
        CardinalDirection::Down => (0.0, 1.0),
    }
}

fn eight_vec(dir: EightDirection) -> (f64, f64) {
    match dir {
        EightDirection::Left => (-1.0, 0.0),
        EightDirection::Right => (1.0, 0.0),
        EightDirection::Up => (0.0, -1.0),
        EightDirection::Down => (0.0, 1.0),
        EightDirection::LeftUp => (-1.0, -1.0),
        EightDirection::RightUp => (1.0, -1.0),
        EightDirection::LeftDown => (-1.0, 1.0),
        EightDirection::RightDown => (1.0, 1.0),
    }
}

#[test]
fn basic_catalog_is_complete_unique_and_distinguishes_cover_pull_and_reveal() {
    let catalog = basic_transition_variant_catalog();
    assert_eq!(catalog.len(), 50);

    let mut keys = BTreeSet::new();
    let mut default_counts = std::collections::BTreeMap::<&'static str, usize>::new();
    let mut family_counts = std::collections::BTreeMap::<&'static str, usize>::new();
    let mut seen_effects = Vec::new();

    for entry in &catalog {
        assert_eq!(entry.family, entry.effect.label());
        assert!(
            keys.insert((entry.family, entry.variant_key)),
            "duplicate catalog key ({}, {})",
            entry.family,
            entry.variant_key
        );
        assert!(
            !seen_effects.contains(&entry.effect),
            "duplicate effect in catalog: {:?}",
            entry.effect
        );
        seen_effects.push(entry.effect.clone());
        *family_counts.entry(entry.family).or_default() += 1;
        if entry.is_default {
            *default_counts.entry(entry.family).or_default() += 1;
        }
        match entry.family {
            "cover" => {
                assert_eq!(entry.ooxml_element, "p:cover");
                assert_eq!(entry.namespace_uri, PM_NS);
            }
            "uncover" => {
                assert_eq!(entry.ooxml_element, "p:pull");
                assert_eq!(entry.namespace_uri, PM_NS);
            }
            "reveal" => {
                assert_eq!(entry.ooxml_element, "p14:reveal");
                assert_eq!(entry.namespace_uri, P14_NS);
            }
            _ => {
                assert_eq!(entry.namespace_uri, PM_NS);
            }
        }
    }

    assert_eq!(family_counts.get("none"), Some(&1));
    assert_eq!(family_counts.get("cut"), Some(&2));
    assert_eq!(family_counts.get("fade"), Some(&2));
    assert_eq!(family_counts.get("push"), Some(&4));
    assert_eq!(family_counts.get("wipe"), Some(&4));
    assert_eq!(family_counts.get("split"), Some(&4));
    assert_eq!(family_counts.get("reveal"), Some(&4));
    assert_eq!(family_counts.get("cover"), Some(&8));
    assert_eq!(family_counts.get("uncover"), Some(&8));
    assert_eq!(family_counts.get("dissolve"), Some(&1));
    assert_eq!(family_counts.get("blinds"), Some(&2));
    assert_eq!(family_counts.get("checker"), Some(&2));
    assert_eq!(family_counts.get("comb"), Some(&2));
    assert_eq!(family_counts.get("strips"), Some(&4));
    assert_eq!(family_counts.get("randomBar"), Some(&2));

    for (family, count) in default_counts {
        assert_eq!(count, 1, "family {family} must have exactly one default");
    }
    assert_eq!(
        CardinalDirection::ALL.len() * 2
            + EightDirection::ALL.len() * 2
            + OrdinalDirection::ALL.len()
            + TransitionOrientation::ALL.len() * 4
            + SplitDirection::ALL.len() * TransitionOrientation::ALL.len()
            + RevealDirection::ALL.len() * 2
            + 6, // none + dissolve + cut*2 + fade*2
        catalog.len()
    );
}

#[test]
fn every_catalog_variant_round_trips_save_reopen_and_edit_verbatim() {
    for entry in basic_transition_variant_catalog() {
        let initial = SlideTransition::new(entry.effect.clone())
            .with_speed(TransitionSpeed::Slow)
            .with_duration_ms(1_250)
            .with_advance_on_click(false)
            .with_advance_after_ms(3_000)
            .with_sound(SoundAction::StopPreviousSound);

        let xml = initial.to_xml().expect("to_xml");
        assert!(
            xml.contains(&format!("<{}", entry.ooxml_element)),
            "variant {entry:?} XML missing element <{}: {xml}",
            entry.ooxml_element
        );
        if entry.namespace_uri == P14_NS {
            assert!(xml.contains(&format!("xmlns:p14=\"{P14_NS}\"")));
        }

        // Save -> reopen -> verify exact preservation (no collapse to default).
        let mut doc = standard_deck();
        doc.set_slide_transition(SlideId(256), initial.clone())
            .expect("set initial");
        let saved = doc.to_bytes().expect("save initial");
        let mut reopened = editable(saved);
        assert_eq!(
            reopened.slide_transition(SlideId(256)).expect("read"),
            Some(initial.clone()),
            "round-trip mismatch for {entry:?}"
        );

        // Edit unrelated content AND update timing while preserving exact variant.
        reopened
            .set_paragraph_text(SlideId(256), ObjectId(2), 0, "Edited 2024-06-15")
            .expect("edit text");
        let updated = initial
            .clone()
            .with_speed(TransitionSpeed::Medium)
            .with_duration_ms(650)
            .with_advance_on_click(true)
            .with_advance_after_ms(1_500);
        reopened
            .set_slide_transition(SlideId(256), updated.clone())
            .expect("update timing");
        let reopened2 = editable(reopened.to_bytes().expect("save edited"));
        assert_eq!(
            reopened2.slide_transition(SlideId(256)).expect("read2"),
            Some(updated),
            "post-edit round-trip mismatch for {entry:?}"
        );
    }
}

#[test]
fn omitted_ooxml_attributes_parse_to_catalog_defaults() {
    let minimal_xml = [
        ("none", "<p:transition/>"),
        ("cut", "<p:transition><p:cut/></p:transition>"),
        ("fade", "<p:transition><p:fade/></p:transition>"),
        ("push", "<p:transition><p:push/></p:transition>"),
        ("wipe", "<p:transition><p:wipe/></p:transition>"),
        ("split", "<p:transition><p:split/></p:transition>"),
        (
            "reveal",
            "<p:transition xmlns:p14=\"http://schemas.microsoft.com/office/powerpoint/2010/main\"><p14:reveal/></p:transition>",
        ),
        ("cover", "<p:transition><p:cover/></p:transition>"),
        ("uncover", "<p:transition><p:pull/></p:transition>"),
        ("dissolve", "<p:transition><p:dissolve/></p:transition>"),
        ("blinds", "<p:transition><p:blinds/></p:transition>"),
        ("checker", "<p:transition><p:checker/></p:transition>"),
        ("comb", "<p:transition><p:comb/></p:transition>"),
        ("strips", "<p:transition><p:strips/></p:transition>"),
        ("randomBar", "<p:transition><p:randomBar/></p:transition>"),
    ];

    let catalog = basic_transition_variant_catalog();
    for (family, raw) in minimal_xml {
        let default_entry = catalog
            .iter()
            .find(|entry| entry.family == family && entry.is_default)
            .expect("default catalog entry");
        let doc = editable(deck_with_transition_xml("ppt/slides/slide1.xml", raw));
        let parsed = doc
            .slide_transition(SlideId(256))
            .expect("read")
            .expect("present");
        assert_eq!(
            parsed.effect, default_entry.effect,
            "default mismatch for {family}"
        );
    }
}

#[test]
fn reveal_alternate_content_compatibility_emits_and_reopens_verbatim() {
    for dir in RevealDirection::ALL {
        for thru_blk in [false, true] {
            let reveal = SlideTransition::new(TransitionEffect::Reveal { dir, thru_blk })
                .with_speed(TransitionSpeed::Slow)
                .with_duration_ms(900)
                .with_advance_on_click(false)
                .with_advance_after_ms(2_000)
                .with_sound(SoundAction::StopPreviousSound);

            let alt_xml = reveal
                .to_alternate_content_xml()
                .expect("alternate content xml");
            assert!(alt_xml.contains(&format!("xmlns:mc=\"{MC_NS}\"")));
            assert!(alt_xml.contains(&format!("xmlns:p14=\"{P14_NS}\"")));
            assert!(alt_xml.contains("Requires=\"p14\""));
            assert!(alt_xml.contains(&format!(
                "<p14:reveal dir=\"{}\" thruBlk=\"{}\"/>",
                dir.as_str(),
                if thru_blk { "1" } else { "0" }
            )));
            if thru_blk {
                assert!(alt_xml.contains("<p:fade thruBlk=\"1\"/>"));
            } else {
                assert!(alt_xml.contains("<p:fade/>"));
            }

            // Reopen inside a real PPTX package -> canonical p14:reveal
            // AlternateContent parses back into structured Reveal so direction,
            // thruBlk, timing and sound remain editable and playable.
            let mut reopened =
                editable(deck_with_transition_xml("ppt/slides/slide1.xml", &alt_xml));
            let parsed = reopened
                .slide_transition(SlideId(256))
                .expect("read")
                .expect("present");
            assert!(!parsed.is_unknown());
            assert_eq!(parsed, reveal);
            assert_eq!(parsed.effect, TransitionEffect::Reveal { dir, thru_blk });
            assert_eq!(parsed.speed, Some(TransitionSpeed::Slow));
            assert_eq!(parsed.duration_ms, Some(900));
            assert!(!parsed.advance_on_click);
            assert_eq!(parsed.advance_after_ms, Some(2_000));
            assert_eq!(parsed.sound, SoundAction::StopPreviousSound);

            // Structured editing succeeds (not blocked as Unknown) AND retains
            // the `<mc:AlternateContent>` compatibility wrapper on save.
            let flipped = reveal.clone().with_advance_on_click(true);
            reopened
                .set_slide_transition(SlideId(256), flipped.clone())
                .expect("edit canonical alternate-content reveal");
            let saved_edited = reopened.to_bytes().expect("save");
            let reopened2 = editable(saved_edited);
            assert_eq!(
                reopened2.slide_transition(SlideId(256)).expect("read2"),
                Some(flipped)
            );
            let saved_slide_xml = String::from_utf8(
                entries_of(&reopened2)
                    .remove("ppt/slides/slide1.xml")
                    .expect("slide1 present"),
            )
            .expect("utf8");
            assert!(saved_slide_xml.contains("<mc:AlternateContent"));
            assert!(saved_slide_xml.contains("Requires=\"p14\""));
            assert!(saved_slide_xml.contains("<mc:Fallback>"));
            if thru_blk {
                assert!(saved_slide_xml.contains("<p:fade thruBlk=\"1\"/>"));
            } else {
                assert!(saved_slide_xml.contains("<p:fade/>"));
            }
        }
    }

    // A standard fade needs no compatibility wrapper.
    let fade = SlideTransition::new(TransitionEffect::Fade { thru_blk: true });
    assert_eq!(
        fade.to_alternate_content_xml().expect("alt"),
        fade.to_xml().expect("plain")
    );
}

#[test]
fn alternate_content_plays_supported_choices_and_preserves_opaque_wrappers() {
    // A supported choice wins even when the fallback is absent or differs.
    let left = r#"<p14:reveal dir="l" thruBlk="0"/>"#;
    let reveal_left = TransitionEffect::Reveal {
        dir: RevealDirection::Left,
        thru_blk: false,
    };
    let fade = "<mc:Fallback><p:transition><p:fade/></p:transition></mc:Fallback>";
    let circle = "<mc:Fallback><p:transition><p:circle/></p:transition></mc:Fallback>";
    for (choice, fallback, expected) in [
        (left, "", reveal_left.clone()),
        ("<p:circle/>", fade, TransitionEffect::Circle),
        (left, circle, reveal_left),
        (
            r#"<p14:reveal dir="r" thruBlk="1"/>"#,
            fade,
            TransitionEffect::Reveal {
                dir: RevealDirection::Right,
                thru_blk: true,
            },
        ),
    ] {
        let raw = format!(
            r#"<mc:AlternateContent xmlns:mc="{MC_NS}"><mc:Choice xmlns:p14="{P14_NS}" Requires="p14"><p:transition>{choice}</p:transition></mc:Choice>{fallback}</mc:AlternateContent>"#
        );
        let mut reopened = editable(deck_with_transition_xml("ppt/slides/slide1.xml", &raw));
        assert_eq!(
            reopened.slide_transition(SlideId(256)).expect("read"),
            Some(SlideTransition::new(expected)),
            "{raw}"
        );
        // Clearing would discard a wrapper the writer cannot reproduce.
        assert!(matches!(
            reopened.clear_slide_transition(SlideId(256)),
            Err(crate::EditError::InvalidEdit(_))
        ));
    }

    // Unknown wrapper attributes and unresolved or unsupported requirements
    // preserve the complete XML, including the fallback.
    let opaque = [
        format!(
            "<mc:AlternateContent xmlns:mc=\"{MC_NS}\" foo=\"1\"><mc:Choice xmlns:p14=\"{P14_NS}\" Requires=\"p14\"><p:transition><p14:reveal dir=\"l\" thruBlk=\"0\"/></p:transition></mc:Choice><mc:Fallback><p:transition><p:fade/></p:transition></mc:Fallback></mc:AlternateContent>"
        ),
        format!(
            "<mc:AlternateContent xmlns:mc=\"{MC_NS}\"><mc:Choice xmlns:p14=\"{P14_NS}\" Requires=\"p15\"><p:transition><p14:reveal dir=\"l\" thruBlk=\"0\"/></p:transition></mc:Choice><mc:Fallback><p:transition><p:fade/></p:transition></mc:Fallback></mc:AlternateContent>"
        ),
        format!(
            "<mc:AlternateContent xmlns:mc=\"{MC_NS}\"><mc:Choice xmlns:p14=\"{P14_NS}\" Requires=\"p14\"><p:transition><p14:reveal dir=\"l\" thruBlk=\"0\"/></p:transition></mc:Choice><mc:Fallback foo=\"1\"><p:transition><p:fade/></p:transition></mc:Fallback></mc:AlternateContent>"
        ),
        format!(
            "<mc:AlternateContent xmlns:mc=\"{MC_NS}\"><mc:Choice xmlns:p14=\"urn:other\" Requires=\"p14\"><p:transition><p14:reveal xmlns:p14=\"{P14_NS}\" dir=\"l\" thruBlk=\"0\"/></p:transition></mc:Choice><mc:Fallback><p:transition><p:fade/></p:transition></mc:Fallback></mc:AlternateContent>"
        ),
    ];
    for raw in opaque {
        let reopened = editable(deck_with_transition_xml("ppt/slides/slide1.xml", &raw));
        let parsed = reopened
            .slide_transition(SlideId(256))
            .expect("read")
            .expect("present");
        assert!(parsed.is_unknown(), "expected Unknown for {raw}");
        assert_eq!(parsed.to_xml().expect("verbatim"), raw);
    }
}

#[test]
fn clamp_progress_and_normalized_rect_helpers_are_safe() {
    assert_eq!(clamp_progress(f64::NAN).to_bits(), 0.0_f64.to_bits());
    assert_eq!(clamp_progress(-0.0).to_bits(), 0.0_f64.to_bits());
    assert_eq!(clamp_progress(f64::NEG_INFINITY), 0.0);
    assert_eq!(clamp_progress(-2.5), 0.0);
    assert_eq!(clamp_progress(0.35), 0.35);
    assert_eq!(clamp_progress(1.5), 1.0);
    assert_eq!(clamp_progress(f64::INFINITY), 1.0);

    assert!(NormalizedRect::FULL.is_full());
    assert!(!NormalizedRect::FULL.is_empty());
    assert!(NormalizedRect::EMPTY.is_empty());
    assert!(!NormalizedRect::EMPTY.is_full());

    // Arbitrary NaN/out-of-range inputs never panic across every effect.
    for entry in basic_transition_variant_catalog() {
        let frame_nan = evaluate_transition_frame(&entry.effect, f64::NAN);
        let frame_neg = evaluate_transition_frame(&entry.effect, -10.0);
        let frame_over = evaluate_transition_frame(&entry.effect, 10.0);
        assert_eq!(frame_nan.progress, 0.0);
        assert_eq!(frame_neg.progress, 0.0);
        assert_eq!(frame_over.progress, 1.0);
        assert_eq!(frame_nan.layer, TransitionLayerKind::SlideTransition);
    }
}

#[test]
fn keyframes_verify_occlusion_seam_clip_and_black_frame_invariants() {
    // 1. Cover: incoming slides OVER stationary outgoing (all 8 directions).
    for dir in EightDirection::ALL {
        let (dx, dy) = eight_vec(dir);
        let [start, mid, end] = evaluate_transition_keyframes(&TransitionEffect::Cover { dir });
        assert!(start.incoming.z_index > start.outgoing.z_index);
        assert!(mid.incoming.z_index > mid.outgoing.z_index);
        assert!(end.incoming.z_index > end.outgoing.z_index);

        for frame in [start, mid, end] {
            assert_eq!(frame.outgoing.offset_x, 0.0);
            assert_eq!(frame.outgoing.offset_y, 0.0);
            assert_eq!(frame.black_backdrop_opacity, 0.0);
        }
        assert_approx(start.incoming.offset_x, -dx, "cover start x");
        assert_approx(start.incoming.offset_y, -dy, "cover start y");
        assert_approx(mid.incoming.offset_x, -0.5 * dx, "cover mid x");
        assert_approx(mid.incoming.offset_y, -0.5 * dy, "cover mid y");
        assert_approx(end.incoming.offset_x, 0.0, "cover end x");
        assert_approx(end.incoming.offset_y, 0.0, "cover end y");
        assert!(!start.incoming.visible);
        assert!(mid.outgoing.visible && mid.incoming.visible);
        assert!(!end.outgoing.visible && end.incoming.visible);
    }

    // 2. Uncover (p:pull): outgoing slides OFF revealing stationary incoming (all 8 directions).
    for dir in EightDirection::ALL {
        let (dx, dy) = eight_vec(dir);
        let [start, mid, end] = evaluate_transition_keyframes(&TransitionEffect::Uncover { dir });
        assert!(start.outgoing.z_index > start.incoming.z_index);
        assert!(mid.outgoing.z_index > mid.incoming.z_index);
        assert!(end.outgoing.z_index > end.incoming.z_index);

        for frame in [start, mid, end] {
            assert_eq!(frame.incoming.offset_x, 0.0);
            assert_eq!(frame.incoming.offset_y, 0.0);
            assert_eq!(frame.black_backdrop_opacity, 0.0);
        }
        assert_approx(start.outgoing.offset_x, 0.0, "uncover start x");
        assert_approx(start.outgoing.offset_y, 0.0, "uncover start y");
        assert_approx(mid.outgoing.offset_x, 0.5 * dx, "uncover mid x");
        assert_approx(mid.outgoing.offset_y, 0.5 * dy, "uncover mid y");
        assert_approx(end.outgoing.offset_x, dx, "uncover end x");
        assert_approx(end.outgoing.offset_y, dy, "uncover end y");
    }

    // 3. Push: both slides translate with exact non-overlapping unit seam.
    for dir in CardinalDirection::ALL {
        let (dx, dy) = cardinal_vec(dir);
        let effect = TransitionEffect::Push { dir };
        for t in [0.0, 0.25, 0.5, 0.75, 1.0] {
            let f = evaluate_transition_frame(&effect, t);
            assert_approx(f.outgoing.offset_x - f.incoming.offset_x, dx, "push seam x");
            assert_approx(f.outgoing.offset_y - f.incoming.offset_y, dy, "push seam y");
            assert_eq!(f.black_backdrop_opacity, 0.0);
        }
        let [start, _, end] = evaluate_transition_keyframes(&effect);
        assert_eq!(start.outgoing.offset_x, 0.0);
        assert_eq!(start.outgoing.offset_y, 0.0);
        assert_eq!(end.incoming.offset_x, 0.0);
        assert_eq!(end.incoming.offset_y, 0.0);
    }

    // 4. Wipe: stationary slides with animated incoming clip_rect.
    for dir in CardinalDirection::ALL {
        let [start, mid, end] = evaluate_transition_keyframes(&TransitionEffect::Wipe { dir });
        assert!(start.incoming.clip_rect.is_empty());
        assert!(end.incoming.clip_rect.is_full());
        assert_eq!(mid.outgoing.offset_x, 0.0);
        assert_eq!(mid.incoming.offset_x, 0.0);
        match dir {
            CardinalDirection::Left => assert_eq!(
                mid.incoming.clip_rect,
                NormalizedRect {
                    x: 0.5,
                    y: 0.0,
                    width: 0.5,
                    height: 1.0
                }
            ),
            CardinalDirection::Right => assert_eq!(
                mid.incoming.clip_rect,
                NormalizedRect {
                    x: 0.0,
                    y: 0.0,
                    width: 0.5,
                    height: 1.0
                }
            ),
            CardinalDirection::Up => assert_eq!(
                mid.incoming.clip_rect,
                NormalizedRect {
                    x: 0.0,
                    y: 0.5,
                    width: 1.0,
                    height: 0.5
                }
            ),
            CardinalDirection::Down => assert_eq!(
                mid.incoming.clip_rect,
                NormalizedRect {
                    x: 0.0,
                    y: 0.0,
                    width: 1.0,
                    height: 0.5
                }
            ),
        }
    }

    // 5. Split: Out expands incoming from center; In shrinks outgoing toward center.
    let [_, mid_ho, _] = evaluate_transition_keyframes(&TransitionEffect::Split {
        orient: TransitionOrientation::Horizontal,
        dir: SplitDirection::Out,
    });
    assert!(mid_ho.incoming.z_index > mid_ho.outgoing.z_index);
    assert_eq!(
        mid_ho.incoming.clip_rect,
        NormalizedRect {
            x: 0.0,
            y: 0.25,
            width: 1.0,
            height: 0.5
        }
    );
    let [s_vo, mid_vo, e_vo] = evaluate_transition_keyframes(&TransitionEffect::Split {
        orient: TransitionOrientation::Vertical,
        dir: SplitDirection::Out,
    });
    assert!(s_vo.incoming.clip_rect.is_empty());
    assert!(e_vo.incoming.clip_rect.is_full());
    assert_eq!(
        mid_vo.incoming.clip_rect,
        NormalizedRect {
            x: 0.25,
            y: 0.0,
            width: 0.5,
            height: 1.0
        }
    );

    let [s_hi, mid_hi, e_hi] = evaluate_transition_keyframes(&TransitionEffect::Split {
        orient: TransitionOrientation::Horizontal,
        dir: SplitDirection::In,
    });
    assert!(mid_hi.outgoing.z_index > mid_hi.incoming.z_index);
    assert!(s_hi.outgoing.clip_rect.is_full());
    assert!(e_hi.outgoing.clip_rect.is_empty());
    assert_eq!(
        mid_hi.outgoing.clip_rect,
        NormalizedRect {
            x: 0.0,
            y: 0.25,
            width: 1.0,
            height: 0.5
        }
    );
    let [s_vi, mid_vi, e_vi] = evaluate_transition_keyframes(&TransitionEffect::Split {
        orient: TransitionOrientation::Vertical,
        dir: SplitDirection::In,
    });
    assert!(mid_vi.outgoing.z_index > mid_vi.incoming.z_index);
    assert!(s_vi.outgoing.clip_rect.is_full());
    assert!(e_vi.outgoing.clip_rect.is_empty());
    assert_eq!(
        mid_vi.outgoing.clip_rect,
        NormalizedRect {
            x: 0.25,
            y: 0.0,
            width: 0.5,
            height: 1.0
        }
    );

    // 6. Black-frame transitions: Fade, Cut, Reveal.
    let [f_s, f_m, f_e] =
        evaluate_transition_keyframes(&TransitionEffect::Fade { thru_blk: false });
    assert_approx(f_s.outgoing.opacity, 1.0, "fade smooth start out");
    assert_approx(f_s.incoming.opacity, 0.0, "fade smooth start in");
    assert!(f_s.outgoing.visible && !f_s.incoming.visible);
    // Source-over compositing keeps outgoing fully opaque underneath at midpoint
    // so there is zero backdrop darkening (0.5 * in + 0.5 * out).
    assert_approx(f_m.outgoing.opacity, 1.0, "fade smooth mid out");
    assert_approx(f_m.incoming.opacity, 0.5, "fade smooth mid in");
    assert!(f_m.outgoing.visible && f_m.incoming.visible);
    assert_approx(f_e.incoming.opacity, 1.0, "fade smooth end in");
    assert!(!f_e.outgoing.visible && f_e.incoming.visible);
    assert_eq!(f_m.black_backdrop_opacity, 0.0);

    let [fb_s, fb_m, fb_e] =
        evaluate_transition_keyframes(&TransitionEffect::Fade { thru_blk: true });
    assert_approx(fb_s.outgoing.opacity, 1.0, "fade blk start out");
    assert_approx(fb_s.black_backdrop_opacity, 1.0, "fade blk start black");
    let fb_q1 = evaluate_transition_frame(&TransitionEffect::Fade { thru_blk: true }, 0.25);
    assert_approx(fb_q1.outgoing.opacity, 0.5, "fade blk q1 out");
    assert_approx(fb_q1.incoming.opacity, 0.0, "fade blk q1 in");
    assert_approx(fb_q1.black_backdrop_opacity, 1.0, "fade blk q1 black");
    assert_approx(fb_m.outgoing.opacity, 0.0, "fade blk mid out");
    assert_approx(fb_m.incoming.opacity, 0.0, "fade blk mid in");
    assert!(!fb_m.outgoing.visible && !fb_m.incoming.visible);
    assert_approx(fb_m.black_backdrop_opacity, 1.0, "fade blk mid black");
    let fb_q3 = evaluate_transition_frame(&TransitionEffect::Fade { thru_blk: true }, 0.75);
    assert_approx(fb_q3.outgoing.opacity, 0.0, "fade blk q3 out");
    assert_approx(fb_q3.incoming.opacity, 0.5, "fade blk q3 in");
    assert_approx(fb_q3.black_backdrop_opacity, 1.0, "fade blk q3 black");
    assert_approx(fb_e.incoming.opacity, 1.0, "fade blk end in");
    assert_approx(fb_e.black_backdrop_opacity, 1.0, "fade blk end black");

    let [c_s, c_m, c_e] = evaluate_transition_keyframes(&TransitionEffect::Cut { thru_blk: false });
    assert!(c_s.outgoing.visible && !c_s.incoming.visible);
    assert!(!c_m.outgoing.visible && c_m.incoming.visible);
    assert!(!c_e.outgoing.visible && c_e.incoming.visible);
    assert_eq!(c_m.black_backdrop_opacity, 0.0);

    let [cb_s, cb_m, cb_e] =
        evaluate_transition_keyframes(&TransitionEffect::Cut { thru_blk: true });
    assert!(cb_s.outgoing.visible && !cb_s.incoming.visible && cb_s.black_backdrop_opacity == 0.0);
    assert!(!cb_m.outgoing.visible && !cb_m.incoming.visible && cb_m.black_backdrop_opacity == 1.0);
    assert!(!cb_e.outgoing.visible && cb_e.incoming.visible && cb_e.black_backdrop_opacity == 0.0);

    for dir in RevealDirection::ALL {
        let reveal_smooth = TransitionEffect::Reveal {
            dir,
            thru_blk: false,
        };
        for t in [0.0, 0.25, 0.5, 0.75, 1.0] {
            let f = evaluate_transition_frame(&reveal_smooth, t);
            assert_eq!(f.black_backdrop_opacity, 0.0);
            assert_approx(f.incoming.offset_x, 0.0, "reveal incoming stationary x");
            assert_approx(f.incoming.offset_y, 0.0, "reveal incoming stationary y");
            assert_approx(f.incoming.opacity, 1.0, "reveal incoming opaque");
            assert!(
                f.incoming.z_index < f.outgoing.z_index,
                "reveal incoming must sit strictly below outgoing"
            );
            if t == 0.0 {
                assert!(f.outgoing.visible && !f.incoming.visible);
                assert_approx(f.outgoing.opacity, 1.0, "reveal start out opaque");
                assert_approx(f.outgoing.offset_x, 0.0, "reveal start out offset");
            } else if t == 1.0 {
                assert!(!f.outgoing.visible && f.incoming.visible);
            } else {
                assert!(f.outgoing.visible && f.incoming.visible);
                assert_approx(f.outgoing.opacity, 1.0 - t, "reveal mid out opacity");
                assert!(f.outgoing.offset_x != 0.0, "reveal outgoing drifts");
            }
        }

        let [rb_s, rb_m, rb_e] = evaluate_transition_keyframes(&TransitionEffect::Reveal {
            dir,
            thru_blk: true,
        });
        assert_approx(rb_s.black_backdrop_opacity, 1.0, "reveal blk start black");
        assert_approx(rb_m.black_backdrop_opacity, 1.0, "reveal blk mid");
        assert_approx(rb_m.outgoing.opacity, 0.0, "reveal blk mid out");
        assert_approx(rb_m.incoming.opacity, 0.0, "reveal blk mid in");
        assert_approx(rb_e.black_backdrop_opacity, 1.0, "reveal blk end black");
        assert_approx(rb_e.incoming.opacity, 1.0, "reveal blk end in");
        let q1 = evaluate_transition_frame(
            &TransitionEffect::Reveal {
                dir,
                thru_blk: true,
            },
            0.25,
        );
        let q3 = evaluate_transition_frame(
            &TransitionEffect::Reveal {
                dir,
                thru_blk: true,
            },
            0.75,
        );
        assert_approx(q1.outgoing.opacity, 0.5, "reveal blk q1 out");
        assert_approx(q1.incoming.opacity, 0.0, "reveal blk q1 in");
        assert_approx(q1.black_backdrop_opacity, 1.0, "reveal blk q1 black");
        assert_approx(q3.outgoing.opacity, 0.0, "reveal blk q3 out");
        assert_approx(q3.incoming.opacity, 0.5, "reveal blk q3 in");
        assert_approx(q3.black_backdrop_opacity, 1.0, "reveal blk q3 black");
        assert!(q1.outgoing.offset_x != 0.0);
        assert!(q3.incoming.offset_x != 0.0);
    }

    // 7. Patterned & radial effects + direction/orientation discriminators + Unknown fallback.
    for effect in [
        TransitionEffect::Dissolve,
        TransitionEffect::Blinds {
            orient: TransitionOrientation::Horizontal,
        },
        TransitionEffect::Checker {
            orient: TransitionOrientation::Vertical,
        },
        TransitionEffect::Comb {
            orient: TransitionOrientation::Horizontal,
        },
        TransitionEffect::Strips {
            dir: OrdinalDirection::RightDown,
        },
        TransitionEffect::RandomBar {
            orient: TransitionOrientation::Vertical,
        },
        TransitionEffect::Circle,
        TransitionEffect::Diamond,
        TransitionEffect::Plus,
        TransitionEffect::Wheel { spokes: 4 },
    ] {
        let mid = evaluate_transition_frame(&effect, 0.5);
        assert!(
            mid.uses_pattern_mask,
            "expected pattern mask for {effect:?}"
        );
        assert_approx(mid.incoming.opacity, 0.5, "pattern mid opacity");
    }

    assert_eq!(
        evaluate_transition_frame(&TransitionEffect::Dissolve, 0.5).pattern_param,
        None
    );
    for (h, v) in [
        (
            TransitionEffect::Blinds {
                orient: TransitionOrientation::Horizontal,
            },
            TransitionEffect::Blinds {
                orient: TransitionOrientation::Vertical,
            },
        ),
        (
            TransitionEffect::Checker {
                orient: TransitionOrientation::Horizontal,
            },
            TransitionEffect::Checker {
                orient: TransitionOrientation::Vertical,
            },
        ),
        (
            TransitionEffect::Comb {
                orient: TransitionOrientation::Horizontal,
            },
            TransitionEffect::Comb {
                orient: TransitionOrientation::Vertical,
            },
        ),
        (
            TransitionEffect::RandomBar {
                orient: TransitionOrientation::Horizontal,
            },
            TransitionEffect::RandomBar {
                orient: TransitionOrientation::Vertical,
            },
        ),
    ] {
        let fh = evaluate_transition_frame(&h, 0.5);
        let fv = evaluate_transition_frame(&v, 0.5);
        assert_ne!(fh, fv, "expected distinct descriptors for {h:?} vs {v:?}");
        assert_eq!(
            fh.pattern_param,
            Some(TransitionPatternParam::Orientation(
                TransitionOrientation::Horizontal
            ))
        );
        assert_eq!(
            fv.pattern_param,
            Some(TransitionPatternParam::Orientation(
                TransitionOrientation::Vertical
            ))
        );
    }

    let strip_frames: Vec<_> = OrdinalDirection::ALL
        .iter()
        .map(|&dir| evaluate_transition_frame(&TransitionEffect::Strips { dir }, 0.5))
        .collect();
    for (i, a) in strip_frames.iter().enumerate() {
        assert_eq!(
            a.pattern_param,
            Some(TransitionPatternParam::Corner(OrdinalDirection::ALL[i]))
        );
        for (j, b) in strip_frames.iter().enumerate() {
            if i != j {
                assert_ne!(a, b);
            }
        }
    }
    let wheel3 = evaluate_transition_frame(&TransitionEffect::Wheel { spokes: 3 }, 0.5);
    let wheel6 = evaluate_transition_frame(&TransitionEffect::Wheel { spokes: 6 }, 0.5);
    assert_ne!(wheel3, wheel6);
    assert_eq!(
        wheel3.pattern_param,
        Some(TransitionPatternParam::WheelSpokes(3))
    );
    assert_eq!(
        wheel6.pattern_param,
        Some(TransitionPatternParam::WheelSpokes(6))
    );

    let unknown = TransitionEffect::Unknown {
        raw_xml: "<p:transition/>".to_owned(),
        namespace_hints: Vec::new(),
    };
    let u_mid = evaluate_transition_frame(&unknown, 0.5);
    assert_eq!(u_mid.effect_label, "unknown");
    assert_approx(u_mid.outgoing.opacity, 1.0, "unknown fallback out");
    assert_approx(u_mid.incoming.opacity, 0.5, "unknown fallback in");
    assert!(!u_mid.uses_pattern_mask);
    assert_eq!(u_mid.pattern_param, None);
}

#[test]
fn timeline_and_controller_expose_read_only_frame_descriptors_without_notes_leak() {
    let fade_blk =
        SlideTransition::new(TransitionEffect::Fade { thru_blk: true }).with_duration_ms(1_000);
    let deck = SlideshowDeck::new(vec![
        SlideshowSlide::new(
            SlideId(256),
            false,
            vec!["Cover Slide 2024-06-15".into()],
            format!("{CANARY}-0"),
        )
        .with_transition(fade_blk.clone()),
        SlideshowSlide::new(
            SlideId(257),
            false,
            vec!["Next Slide".into()],
            format!("{CANARY}-1"),
        ),
    ]);

    let mut ctrl = SlideshowController::new(deck, FocusTarget::new("launcher"));
    let _ = ctrl.handle_display_event(DisplayEvent::DisplayAttached {
        display: DisplayId(1),
        primary: true,
    });
    let _ = ctrl.handle_display_event(DisplayEvent::DisplayAttached {
        display: DisplayId(2),
        primary: false,
    });

    // Idle state returns None and 0.0.
    assert!(ctrl.current_transition_frame().is_none());
    let idle_tl = TransitionTimeline::new();
    assert_eq!(idle_tl.progress_fraction(), 0.0);

    let entered = ctrl.enter_fullscreen().expect("enter");
    for frame in &entered.audience_frames {
        assert!(!format!("{frame:?}").contains(CANARY));
    }

    let start_frame = ctrl.current_transition_frame().expect("start frame");
    assert_eq!(start_frame.progress, 0.0);
    assert_approx(start_frame.outgoing.opacity, 1.0, "ctrl start out");
    assert_approx(start_frame.black_backdrop_opacity, 1.0, "ctrl start blk");

    // Advance 500ms -> exact midpoint through black.
    let mid_tick = ctrl.tick(Duration::from_millis(500));
    assert!(mid_tick.audience_frames.is_empty());
    let mid_frame = ctrl.current_transition_frame().expect("mid frame");
    assert_approx(mid_frame.progress, 0.5, "ctrl mid progress");
    assert_approx(mid_frame.black_backdrop_opacity, 1.0, "ctrl mid blk");
    assert_approx(mid_frame.outgoing.opacity, 0.0, "ctrl mid out");
    assert_approx(mid_frame.incoming.opacity, 0.0, "ctrl mid in");

    // Preview timeline produces the exact same frame descriptor.
    let mut preview = TransitionTimeline::start_preview(SlideId(256), Some(&fade_blk)).0;
    let _ = preview.advance_ms(500);
    assert_eq!(preview.frame_descriptor(&fade_blk.effect), mid_frame);
    assert_eq!(preview.state().mode, TransitionPlaybackMode::Preview);

    // Complete -> progress 1.0, incoming fully visible.
    let _ = ctrl.tick(Duration::from_millis(500));
    let end_frame = ctrl.current_transition_frame().expect("end frame");
    assert_approx(end_frame.progress, 1.0, "ctrl end progress");
    assert_approx(end_frame.incoming.opacity, 1.0, "ctrl end in");
    assert_approx(end_frame.black_backdrop_opacity, 1.0, "ctrl end blk");

    // Cancelling an active transition returns timeline to Idle ->
    // `current_transition_frame()` MUST return `None` (never stale t=0.0).
    let _ = ctrl.exit_fullscreen().expect("exit");
    assert!(ctrl.current_transition_frame().is_none());
    let _ = ctrl.enter_fullscreen().expect("re-enter");
    let _ = ctrl.tick(Duration::from_millis(500));
    assert!(ctrl.current_transition_frame().is_some());
    let _ = ctrl.cancel_transition().expect("cancel transition");
    assert!(ctrl.current_transition_frame().is_none());
}
