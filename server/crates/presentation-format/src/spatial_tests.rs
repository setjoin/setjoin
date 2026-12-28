//! D08 synthetic package, projection and playback regressions.
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::ooxml::{parse_xml, MC_NS, P14_NS, P159_NS, P15_NS, PM_NS};
use crate::tests::{editable, entries_of, fixture::Fixture, stable, standard_deck};
use crate::transition::{parse_alternate_content_transition, parse_transition_element};
use crate::SpatialSlideSurface as SlideSurface;
use crate::*;

const FULL: TransitionCapabilities = TransitionCapabilities {
    perspective_3d: true,
    separate_background: true,
};
const PART: &str = "ppt/slides/slide1.xml";
const NOTES: &str = "NOTES-PRIVATE-2024-06-15";
const PAN: SpatialTransition = SpatialTransition::Pan(CardinalDirection::Left);
const FLIP: SpatialTransition = SpatialTransition::Flip(RevealDirection::Right);

fn transition(item: SpatialTransition) -> SlideTransition {
    SlideTransition::new(TransitionEffect::Spatial(item))
        .with_speed(TransitionSpeed::Medium)
        .with_duration_ms(1000)
        .with_advance_after_ms(1250)
        .with_advance_on_click(false)
        .with_sound(SoundAction::StartSound {
            rel_id: "rId7".into(),
            name: Some("A & B".into()),
            loop_sound: true,
        })
}

fn parse(markup: &str) -> SlideTransition {
    let xml = format!(
        r#"<p:sld xmlns:p="{PM_NS}" xmlns:p14="{P14_NS}" xmlns:p15="{P15_NS}" xmlns:p159="{P159_NS}" xmlns:mc="{MC_NS}">{markup}</p:sld>"#
    );
    let doc = parse_xml(PART, &xml).expect("fixture");
    let child = doc
        .root_element()
        .first_element_child()
        .expect("transition");
    if child.tag_name().name() == "AlternateContent" {
        parse_alternate_content_transition(child, &xml, PART).expect("branches")
    } else {
        parse_transition_element(child, &xml, PART).expect("direct")
    }
}

fn spatial(effect: &TransitionEffect) -> SpatialTransition {
    let TransitionEffect::Spatial(item) = effect else {
        panic!("expected spatial effect")
    };
    *item
}

#[test]
fn catalog_round_trips_direct_and_compatible_markup_and_full_packages() {
    let mut keys = BTreeSet::new();
    let mut xml_set = BTreeSet::new();
    let mut counts = BTreeMap::new();
    let mut defaults = BTreeSet::new();
    let mut dynamic = 0;
    for entry in spatial_transition_variant_catalog() {
        let item = spatial(&entry.effect);
        assert_eq!(entry.family, item.label());
        assert!(keys.insert((entry.family, entry.variant_key)));
        *counts.entry(entry.family).or_insert(0) += 1;
        if entry.is_default {
            assert!(defaults.insert(entry.family));
        }
        let content_only = matches!(
            entry.family,
            "pan" | "ferris" | "conveyor" | "rotate" | "orbit" | "window" | "flythrough"
        );
        assert_eq!(item.fixed_background(), content_only, "{}", entry.family);
        if content_only {
            dynamic += 1;
        }
        let config = transition(item);
        let direct = config.to_xml().expect("direct");
        assert!(xml_set.insert(direct.clone()));
        assert!(direct.contains(&format!("<{}", entry.ooxml_element)));
        assert_eq!(parse(&direct), config);
        let wrapped = config.to_alternate_content_xml().expect("compat");
        let prefix = if entry.namespace_uri == P14_NS {
            "p14"
        } else {
            "p15"
        };
        assert!(wrapped.contains(&format!(
            r#"xmlns:{prefix}="{}" Requires="{prefix}""#,
            entry.namespace_uri
        )));
        assert!(wrapped.contains("<mc:Fallback>"));
        assert_eq!(wrapped.matches("p14:dur=").count(), 1);
        assert_eq!(parse(&wrapped), config);

        let mut doc = standard_deck();
        doc.set_slide_transition(SlideId(256), config.clone())
            .expect("pick");
        let expected = stable(doc.snapshot());
        let mut reopened = editable(doc.to_bytes().expect("save"));
        assert_eq!(stable(reopened.snapshot()), expected);
        assert!(std::str::from_utf8(&entries_of(&reopened)[PART])
            .expect("UTF-8")
            .contains(&wrapped));
        let read = reopened
            .slide_transition(SlideId(256))
            .expect("read")
            .expect("configured");
        assert_eq!(read, config);
        let mut controller = SlideshowController::with_transition_capabilities(
            SlideshowDeck::from_snapshot(&reopened.snapshot()),
            FocusTarget::new("slides"),
            FULL,
        );
        let mut preview = controller.preview_transition(0).expect("preview");
        controller.enter_fullscreen().expect("present");
        for ms in [0, 250, 500, 750, 1000] {
            let expected = evaluate_transition_frame(&entry.effect, f64::from(ms) / 1000.0);
            if ms != 0 {
                preview.advance_ms(250);
                controller.tick(Duration::from_millis(250));
            }
            let actual = controller.current_transition_frame().expect("frame");
            assert_eq!(actual, expected);
            assert_eq!(preview.frame_descriptor(&read.effect), actual);
            assert_eq!(
                actual.project_spatial(32, 18),
                expected.project_spatial(32, 18)
            );
        }
        let edited = read.with_duration_ms(650);
        reopened
            .set_slide_transition(SlideId(256), edited.clone())
            .expect("edit");
        let again = editable(reopened.to_bytes().expect("save again"));
        assert_eq!(
            again.slide_transition(SlideId(256)).expect("read edited"),
            Some(edited)
        );
    }
    assert_eq!(keys.len(), 86);
    assert_eq!(dynamic, 22);
    assert_eq!(keys.len() - dynamic, 64);
    assert_eq!(defaults.len(), counts.len());
    for name in [
        "flip", "switch", "ferris", "conveyor", "gallery", "doors", "window",
    ] {
        assert_eq!(counts[name], 2);
    }
    for name in [
        "pan",
        "cube",
        "box",
        "rotate",
        "orbit",
        "flythrough",
        "fallOver",
        "curtains",
        "fracture",
        "crush",
        "pageCurlSingle",
        "pageCurlDouble",
        "origami",
        "airplane",
        "peelOff",
        "drape",
        "wind",
        "prestige",
    ] {
        assert_eq!(counts[name], 4);
    }
}

#[test]
fn external_defaults_flag_mapping_and_unknown_preservation() {
    for (xml, label) in [
        ("<p14:flip/>", "flip"),
        ("<p14:doors/>", "doors"),
        ("<p14:flythrough/>", "flythrough"),
        ("<p14:prism/>", "cube"),
        (r#"<p14:prism dir="u" isContent="true"/>"#, "rotate"),
        (r#"<p14:prism dir="d" isInverted="1"/>"#, "box"),
        (r#"<p14:prism isContent="1" isInverted="true"/>"#, "orbit"),
        (
            r#"<p15:prstTrans prst="pageCurlDouble"/>"#,
            "pageCurlDouble",
        ),
    ] {
        let config = parse(&format!("<p:transition>{xml}</p:transition>"));
        assert_eq!(config.effect.label(), label);
        assert_eq!(
            parse(&config.to_alternate_content_xml().expect("wrapper")),
            config
        );
    }
    let too_long = "x".repeat(4097);
    let max_attr = "x".repeat(4096);
    let invalid = [
        r#"<p14:flip dir="u"/>"#,
        r#"<p14:pan dir="lu"/>"#,
        r#"<p14:doors dir="horiz"/>"#,
        r#"<p14:prism isInverted="2"/>"#,
        r#"<p14:flythrough hasBounce="maybe"/>"#,
        r#"<p14:pan dir="r" other="1"/>"#,
        r#"<p14:pan p15:dir="l"/>"#,
        r#"<p15:prstTrans prst="new"/>"#,
        r#"<p15:prstTrans prst="wind" invY="2"/>"#,
        r#"<p15:prstTrans/>"#,
        r#"<p14:prstTrans prst="fallOver"/>"#,
        r#"<p15:flip/>"#,
        r#"<p14:rotate/>"#,
        r#"<p14:cube/>"#,
        r#"<p14:pan><p159:morph/></p14:pan>"#,
        r#"<p159:morph/>"#,
        &format!(r#"<p15:prstTrans prst="{max_attr}"/>"#),
    ];
    for child in invalid {
        let raw = format!("<p:transition>{child}</p:transition>");
        let unknown = parse(&raw);
        assert!(unknown.is_unknown(), "{child}");
        assert_eq!(unknown.to_xml().expect("verbatim"), raw);
    }
    for (id, name) in [
        (too_long.clone(), None),
        ("rId1".into(), Some(too_long.clone())),
    ] {
        let sound = SoundAction::StartSound {
            rel_id: id,
            name,
            loop_sound: false,
        };
        assert!(transition(PAN).with_sound(sound).to_xml().is_err());
    }
    assert!(parse(&format!(
        r#"<p:transition advTm="{max_attr}"><p14:pan/></p:transition>"#
    ))
    .is_unknown());

    // Above the opaque-token boundary the package itself is read-only.
    for raw in [
        format!(
            r#"<p:transition><p15:prstTrans xmlns:p15="{P15_NS}" prst="{too_long}"/></p:transition>"#
        ),
        format!(
            r#"<p:transition advTm="{too_long}"><p14:pan xmlns:p14="{P14_NS}"/></p:transition>"#
        ),
    ] {
        let mut fixture = Fixture::standard();
        fixture.replace(PART, "</p:sld>", &format!("{raw}</p:sld>"));
        let bytes = fixture.bytes();
        let OpenOutcome::ReadOnly(ro) = open(bytes.clone()) else {
            panic!("oversized spatial attribute")
        };
        assert_eq!(ro.original_bytes(), bytes);
        assert!(ro
            .reasons()
            .iter()
            .any(|r| r.code == ReadOnlyCode::LimitExceeded));
    }

    let wind = transition(SpatialTransition::Preset {
        preset: PaperPreset::Wind,
        inv_x: true,
        inv_y: false,
    });
    let wrapped = wind.to_alternate_content_xml().expect("canonical");
    for raw in [
        wrapped.replace("<p:fade/>", "<p:fade thruBlk=\"1\"/>"),
        wrapped.replace("<p:fade/>", "<p159:morph/>"),
    ] {
        assert_eq!(parse(&raw), wind);
    }
    for raw in [
        wrapped.replace("Requires=\"p15\"", "Requires=\"p159\""),
        wrapped.replace(P15_NS, P159_NS),
        wrapped.replace("<mc:Fallback>", "<mc:Fallback p159:custom=\"1\">"),
        wrapped.replace("wind", "unknown"),
    ] {
        let unknown = parse(&raw);
        assert!(unknown.is_unknown());
        assert_eq!(unknown.to_xml().expect("preserve"), raw);
    }
    let mut fixture = Fixture::standard();
    let raw = format!(
        r#"<mc:AlternateContent xmlns:mc="{MC_NS}"><mc:Choice xmlns:p159="{P159_NS}" Requires="p159"><p:transition><p159:morph/></p:transition></mc:Choice><mc:Fallback><p:transition><p:fade/></p:transition></mc:Fallback></mc:AlternateContent>"#
    );
    fixture.replace(PART, "</p:sld>", &format!("{raw}</p:sld>"));
    let mut doc = editable(fixture.bytes());
    assert!(doc
        .set_slide_transition(SlideId(256), transition(PAN))
        .is_err());
    assert!(std::str::from_utf8(&entries_of(&doc)[PART])
        .expect("xml")
        .contains(&raw));
    doc.replace_slide_transition(SlideId(256), transition(PAN))
        .expect("explicit");
    assert!(doc.undo());
    assert!(std::str::from_utf8(&entries_of(&doc)[PART])
        .expect("xml")
        .contains(&raw));
}

fn slide(id: u32) -> SlideshowSlide {
    SlideshowSlide::new(
        SlideId(id),
        false,
        vec![format!("title {id}"), "details".into()],
        NOTES,
    )
}

fn controller(slides: Vec<SlideshowSlide>, caps: TransitionCapabilities) -> SlideshowController {
    SlideshowController::with_transition_capabilities(
        SlideshowDeck::new(slides),
        FocusTarget::new("slides"),
        caps,
    )
}

#[test]
fn preset_tokens_round_trip_and_fabricated_names_never_select_a_fallback() {
    for (name, preset) in [
        ("fallOver", PaperPreset::FallOver),
        ("curtains", PaperPreset::Curtains),
        ("fracture", PaperPreset::Fracture),
        ("crush", PaperPreset::Crush),
    ] {
        let direct =
            format!(r#"<p:transition><p15:prstTrans prst="{name}" invX="1"/></p:transition>"#);
        let parsed = parse(&direct);
        assert_eq!(
            parsed.effect,
            TransitionEffect::Spatial(SpatialTransition::Preset {
                preset,
                inv_x: true,
                inv_y: false,
            })
        );
        let wrapped = parsed.to_alternate_content_xml().expect("serialize");
        assert!(wrapped.contains(&format!(r#"prst="{name}""#)));
        assert_eq!(parse(&wrapped), parsed);
    }
    for name in ["fold", "paper"] {
        let direct = format!(r#"<p:transition><p15:prstTrans prst="{name}"/></p:transition>"#);
        let wrapped = format!(
            r#"<mc:AlternateContent><mc:Choice Requires="p15">{direct}</mc:Choice><mc:Fallback><p:transition><p:fade/></p:transition></mc:Fallback></mc:AlternateContent>"#
        );
        for xml in [direct, wrapped] {
            let parsed = parse(&xml);
            assert!(parsed.is_unknown());
            assert_eq!(parsed.to_xml().expect("verbatim"), xml);
            let mut ctrl = controller(vec![slide(1).with_transition(parsed)], FULL);
            let error = SlideshowError::UnsupportedCapability {
                index: 0,
                effect: "unknown",
                required: TransitionCapability::Unsupported,
            };
            assert_eq!(ctrl.preview_transition(0), Err(error.clone()));
            assert_eq!(ctrl.enter_fullscreen(), Err(error));
            assert!(ctrl.current_transition_frame().is_none());
        }
    }
}

#[test]
fn gallery_projects_both_whole_slides_onto_black_with_only_perspective_support() {
    let caps = TransitionCapabilities {
        perspective_3d: true,
        separate_background: false,
    };
    let red = [255, 0, 0];
    let blue = [0, 0, 255];
    let yellow = [255, 255, 0];
    let cyan = [0, 255, 255];
    // Upper half exposes each background. Lower half has opaque objects.
    // Different left/right colors make source-coordinate sampling observable.
    let background: Vec<_> = (0..64 * 32)
        .map(|i| if i % 64 < 32 { red } else { blue })
        .collect();
    let foreground: Vec<_> = (0..64 * 32)
        .map(|i| {
            let [r, g, b] = if i % 64 < 32 { yellow } else { cyan };
            [r, g, b, if i < 64 * 16 { 0 } else { 255 }]
        })
        .collect();
    let outgoing = SlideSurface {
        background: &background,
        foreground: &foreground,
    };
    let green = [0, 255, 0];
    let magenta = [255, 0, 255];
    let incoming_background = vec![green; 64 * 32];
    let incoming_foreground: Vec<_> = foreground.iter().map(|p| [255, 0, 255, p[3]]).collect();
    let incoming = SlideSurface {
        background: &incoming_background,
        foreground: &incoming_foreground,
    };
    for dir in RevealDirection::ALL {
        let gallery = SpatialTransition::Gallery(dir);
        let config = transition(gallery);
        assert_eq!(
            config.effect.required_capability(),
            TransitionCapability::Perspective3d
        );
        let mut ctrl = controller(vec![slide(1), slide(2).with_transition(config)], caps);
        ctrl.preview_transition(1).expect("gallery preview");
        ctrl.enter_fullscreen().expect("gallery preflight");
        ctrl.next_slide().expect("gallery playback");
        ctrl.tick(Duration::from_millis(500));
        let descriptor = ctrl.current_transition_frame().expect("midpoint");
        assert_eq!(descriptor.black_backdrop_opacity, 1.0);
        let frame = descriptor.project_spatial(64, 32).expect("gallery");
        assert!(!frame.fixed_background());
        let pixels = frame.render(outgoing, incoming).expect("whole slides");
        let (old_x, new_x, old_bg, old_fg) = match dir {
            RevealDirection::Left => (6, 57, blue, cyan),
            RevealDirection::Right => (57, 6, red, yellow),
        };
        for (row, old, new) in [(8, old_bg, green), (24, old_fg, magenta)] {
            assert_eq!(pixels[row * 64 + old_x], old);
            assert_eq!(pixels[row * 64 + 32], [0; 3]);
            assert_eq!(pixels[row * 64 + new_x], new);
        }
    }
}

#[test]
fn capability_refusal_precedes_all_side_effects_and_never_plays_the_fallback() {
    let basic = TransitionCapabilities::default();
    let perspective = TransitionCapabilities {
        perspective_3d: true,
        separate_background: false,
    };
    assert!(basic.supports(TransitionEffect::None.required_capability()));
    for entry in spatial_transition_variant_catalog() {
        let item = spatial(&entry.effect);
        let required = entry.effect.required_capability();
        assert_eq!(perspective.supports(required), !item.fixed_background());
        assert!(FULL.supports(required));
        assert!(!basic.supports(required));
        let caps = if item.fixed_background() {
            perspective
        } else {
            basic
        };
        let mut ctrl = controller(
            vec![slide(1), slide(2).with_transition(transition(item))],
            caps,
        );
        let error = SlideshowError::UnsupportedCapability {
            index: 1,
            effect: entry.family,
            required,
        };
        assert_eq!(ctrl.preflight_transitions(), Err(error.clone()));
        assert_eq!(ctrl.preview_transition(1), Err(error.clone()));
        assert_eq!(ctrl.enter_fullscreen().expect_err("refuse"), error);
        assert!(error.to_string().contains(entry.family));
        assert!(!ctrl.is_presenting());
        assert!(ctrl.current_index().is_none());
        assert!(ctrl.transition_state().is_clean());
        assert!(ctrl.current_transition_frame().is_none());
        assert!(ctrl.focus_restoration().captured.is_none());
    }
    let unknown = parse("<p:transition><p159:morph/></p:transition>");
    let mut hidden = slide(2).with_transition(unknown);
    hidden.hidden = true;
    let mut ctrl = controller(vec![slide(1), hidden], FULL);
    ctrl.enter_fullscreen().expect("hidden slide unreachable");
    assert!(matches!(
        ctrl.preview_transition(1),
        Err(SlideshowError::UnsupportedCapability {
            required: TransitionCapability::Unsupported,
            ..
        })
    ));
}

#[test]
fn jump_cancel_seek_and_replay_drop_transforms_audio_and_notes() {
    for entry in spatial_transition_variant_catalog() {
        let item = spatial(&entry.effect);
        let mut ctrl = controller(
            vec![
                slide(1),
                slide(2).with_transition(transition(item)),
                slide(3).with_transition(transition(FLIP).with_advance_after_ms(0)),
                slide(4),
            ],
            FULL,
        );
        for n in [1, 2] {
            ctrl.handle_display_event(DisplayEvent::DisplayAttached {
                display: DisplayId(n),
                primary: n == 1,
            });
        }
        ctrl.enter_fullscreen().expect("start");
        let jumped = ctrl.jump_to(1).expect("dynamic");
        assert_eq!(ctrl.outgoing_slide_id(), Some(SlideId(1)));
        assert!(!jumped.audience_frames.is_empty());
        assert!(!format!("{:?}", jumped.audience_frames).contains(NOTES));
        assert_eq!(ctrl.current_notes().expect("notes").as_str(), NOTES);
        ctrl.tick(Duration::from_micros(600_900));
        let seek = ctrl.seek_transition(250).expect("seek back");
        assert!(seek.transition_state.active_sound.is_none());
        assert!(seek.transition_events.iter().any(|e| matches!(
            e,
            TransitionEvent::SoundStopped {
                reason: TransitionCancelReason::Seek,
                ..
            }
        )));
        ctrl.tick(Duration::from_micros(200));
        let frame = ctrl.current_transition_frame().expect("seeked");
        assert_eq!(frame, evaluate_transition_frame(&entry.effect, 0.25));
        assert!(!format!("{frame:?}").contains(NOTES));
        ctrl.jump_to(2).expect("jump to flip");
        assert_eq!(ctrl.outgoing_slide_id(), Some(SlideId(2)));
        assert_eq!(
            ctrl.current_transition_frame(),
            Some(evaluate_transition_frame(
                &TransitionEffect::Spatial(FLIP),
                0.0
            ))
        );
        ctrl.tick(Duration::from_millis(400));
        ctrl.jump_to(3).expect("plain");
        assert_eq!(ctrl.outgoing_slide_id(), None);
        assert_eq!(
            ctrl.current_transition_frame(),
            Some(evaluate_transition_frame(&TransitionEffect::None, 1.0))
        );
        assert!(ctrl.transition_state().active_sound.is_none());
        ctrl.jump_to(1).expect("return");
        assert_eq!(ctrl.outgoing_slide_id(), Some(SlideId(4)));
        ctrl.tick(Duration::from_millis(400));
        let same = ctrl.jump_to(1).expect("same slide");
        assert!(same
            .transition_events
            .contains(&TransitionEvent::TransitionCancelled {
                slide_id: SlideId(2),
                reason: TransitionCancelReason::JumpToSlide,
            }));
        assert!(same
            .transition_events
            .contains(&TransitionEvent::SoundStopped {
                slide_id: Some(SlideId(2)),
                reason: TransitionCancelReason::JumpToSlide,
            }));
        assert!(ctrl.transition_state().is_clean());
        assert!(ctrl.current_transition_frame().is_none());
        assert!(ctrl.outgoing_slide_id().is_none());
        assert!(ctrl
            .seek_transition(20)
            .expect("idle")
            .transition_events
            .is_empty());
        ctrl.jump_to(2).expect("again");
        ctrl.seek_transition(u32::MAX).expect("seek to end");
        assert_eq!(
            ctrl.current_transition_frame().expect("completed").progress,
            1.0
        );
        assert_eq!(ctrl.outgoing_slide_id(), None);
        ctrl.tick(Duration::ZERO);
        assert_eq!(ctrl.current_index(), Some(3));
        ctrl.jump_to(1).expect("return");
        ctrl.tick(Duration::from_millis(100));
        ctrl.cancel_transition().expect("cancel");
        assert!(ctrl.current_transition_frame().is_none());
        assert!(ctrl.transition_state().is_clean());
        ctrl.exit_fullscreen().expect("exit");
        ctrl.enter_fullscreen().expect("replay");
        assert!(ctrl
            .current_transition_frame()
            .expect("plain")
            .spatial
            .is_none());
    }
}

#[test]
fn manual_completion_starts_auto_advance_with_no_fractional_carry() {
    let mut ctrl = controller(
        vec![
            slide(1).with_transition(transition(PAN).with_advance_after_ms(1)),
            slide(2),
        ],
        FULL,
    );
    ctrl.enter_fullscreen().expect("start");
    ctrl.tick(Duration::from_micros(900));
    ctrl.manual_click().expect("complete");
    ctrl.tick(Duration::from_micros(200));
    assert_eq!(ctrl.current_index(), Some(0));
    ctrl.tick(Duration::from_micros(800));
    assert_eq!(ctrl.current_index(), Some(1));
}

fn projected(item: SpatialTransition, t: f64, w: usize, h: usize) -> SpatialFrame {
    evaluate_transition_frame(&TransitionEffect::Spatial(item), t)
        .project_spatial(w, h)
        .expect("valid projection")
}

#[test]
fn all_projections_are_bounded_ordered_and_have_identity_endpoints() {
    for (w, h) in [(32, 18), (24, 18), (12, 21), (1, 1), (1, 8192), (8192, 1)] {
        let len = w * h;
        let a: Vec<_> = (0..len).map(|i| [(i % 251) as u8, 30, 70]).collect();
        let b: Vec<_> = (0..len).map(|i| [23, (i % 253) as u8, 255]).collect();
        let clear = vec![[42, 43, 44, 0]; len];
        let mut objects = clear.clone();
        for pixel in objects.iter_mut().step_by(3) {
            *pixel = [12, 34, 56, 255];
        }
        let old = SlideSurface {
            background: &a,
            foreground: &objects,
        };
        let new = SlideSurface {
            background: &b,
            foreground: &objects,
        };
        for entry in spatial_transition_variant_catalog() {
            let item = spatial(&entry.effect);
            let start = projected(item, f64::NAN, w, h);
            let end = projected(item, f64::INFINITY, w, h);
            assert_eq!(start, projected(item, 0.0, w, h));
            assert_eq!(end, projected(item, 1.0, w, h));
            for (frame, background, incoming) in [(&start, &a, false), (&end, &b, true)] {
                assert!(!frame.fixed_background());
                assert_eq!(frame.layers().len(), 1);
                let layer = &frame.layers()[0];
                assert_eq!(layer.incoming, incoming);
                assert_eq!(layer.facets.len(), 1);
                for p in layer.facets[0] {
                    assert_eq!((p.x, p.y, p.inv_w), (p.u, p.v, 1.0));
                }
                let pixels = frame.render(old, new).expect("endpoint");
                for (i, p) in pixels.iter().enumerate() {
                    assert_eq!(
                        *p,
                        if i % 3 == 0 {
                            [12, 34, 56]
                        } else {
                            background[i]
                        }
                    );
                }
            }
            for t in [0.0001, 0.125, 0.37, 0.5, 0.625, 0.875, 0.9999] {
                let descriptor = evaluate_transition_frame(&entry.effect, t);
                assert_eq!(descriptor.effect_label, entry.family);
                assert!(!descriptor.uses_pattern_mask);
                let frame = descriptor.project_spatial(w, h).expect("canvas");
                assert_eq!(frame.fixed_background(), item.fixed_background());
                assert_ne!(descriptor.incoming.z_index, descriptor.outgoing.z_index);
                let mut z = -1;
                let mut count = 0;
                for layer in frame.layers() {
                    let info = if layer.incoming {
                        descriptor.incoming
                    } else {
                        descriptor.outgoing
                    };
                    assert!(info.visible && info.z_index > z);
                    z = info.z_index;
                    count += layer.facets.len();
                    assert_eq!(layer.opacity, info.opacity);
                    assert!((0.0..=1.0).contains(&layer.opacity));
                    for p in layer.facets.iter().flatten() {
                        assert!((-5.0..=5.0).contains(&p.x));
                        assert!((-5.0..=5.0).contains(&p.y));
                        assert!((2.0 / 3.0..=2.0).contains(&p.inv_w));
                        assert!((0.0..=1.0).contains(&p.u) && (0.0..=1.0).contains(&p.v));
                    }
                }
                assert!((1..=193).contains(&count));
                if w <= 32 && h <= 32 {
                    let pixels = frame.render(old, new).expect("raster");
                    assert_eq!(
                        pixels,
                        projected(item, t, w, h).render(old, new).expect("repeat")
                    );
                    if item.fixed_background() {
                        // Distinct nonuniform source backgrounds reveal any
                        // resampling, black clearing, or incoming slide bleed.
                        let transparent = frame
                            .render(
                                SlideSurface {
                                    foreground: &clear,
                                    ..old
                                },
                                SlideSurface {
                                    foreground: &clear,
                                    ..new
                                },
                            )
                            .expect("fixed backdrop");
                        assert_eq!(transparent, a, "{item:?} {t}");
                    }
                }
            }
        }
    }
}

#[test]
fn pan_directions_stationary_background_and_alpha_are_pixel_exact() {
    let bg: [[u8; 3]; 16] = std::array::from_fn(|i| [i as u8, 4, 0]);
    let mut front = [[0; 4]; 16];
    front[5] = [255, 0, 0, 255];
    let mut next = [[0; 4]; 16];
    next[5] = [0, 0, 255, 128];
    let a = SlideSurface {
        background: &bg,
        foreground: &front,
    };
    let b = SlideSurface {
        background: &[[255; 3]; 16],
        foreground: &next,
    };
    for (dir, red, blue, source) in [
        (CardinalDirection::Left, 4, 7, 4),
        (CardinalDirection::Right, 6, 4, 7),
        (CardinalDirection::Up, 1, 13, 1),
        (CardinalDirection::Down, 9, 1, 13),
    ] {
        let mut incoming = next;
        incoming[5] = [0; 4];
        // Incoming source lives at the opposite edge of the moving seam.
        incoming[source] = [0, 0, 255, 128];
        let pixels = projected(SpatialTransition::Pan(dir), 0.25, 4, 4)
            .render(
                a,
                SlideSurface {
                    foreground: &incoming,
                    ..b
                },
            )
            .expect("pan");
        assert_eq!(pixels[red], [255, 0, 0]);
        assert_eq!(pixels[blue], [blue as u8 / 2, 2, 128]);
        for i in 0..16 {
            if i != red && i != blue {
                assert_eq!(pixels[i], bg[i]);
            }
        }
    }
}

#[test]
fn hinge_seams_and_foreground_order_are_geometrically_consistent() {
    for kind in [
        PrismKind::Cube,
        PrismKind::Box,
        PrismKind::Rotate,
        PrismKind::Orbit,
    ] {
        for (dir, out_edge, in_edge) in [
            (CardinalDirection::Left, [1, 2], [0, 3]),
            (CardinalDirection::Right, [0, 3], [1, 2]),
            (CardinalDirection::Up, [3, 2], [0, 1]),
            (CardinalDirection::Down, [0, 1], [3, 2]),
        ] {
            for t in [0.15, 0.5, 0.87] {
                let frame = projected(SpatialTransition::Prism { kind, dir }, t, 90, 160);
                let face = |incoming| {
                    frame
                        .layers()
                        .iter()
                        .find(|l| l.incoming == incoming)
                        .expect("face")
                        .facets[0]
                };
                for (i, j) in out_edge.into_iter().zip(in_edge) {
                    let (a, b) = (face(false)[i], face(true)[j]);
                    assert!(
                        (a.x - b.x).abs() < 1e-12
                            && (a.y - b.y).abs() < 1e-12
                            && (a.inv_w - b.inv_w).abs() < 1e-12
                    );
                }
            }
        }
    }
    let red = [240, 0, 0];
    let blue = [0, 0, 248];
    let a = SlideSurface {
        background: &[red; 256],
        foreground: &[[0; 4]; 256],
    };
    let b = SlideSurface {
        background: &[blue; 256],
        foreground: &[[0; 4]; 256],
    };
    let switch = SpatialTransition::Switch(RevealDirection::Left);
    for (t, expected) in [(0.125, red), (0.875, blue)] {
        let frame = projected(switch, t, 16, 16);
        assert_eq!(frame.layers()[1].incoming, t > 0.5);
        assert_eq!(frame.render(a, b).expect("switch")[136], expected);
    }
    for dir in TransitionOrientation::ALL {
        let frame = projected(SpatialTransition::Doors(dir), 0.5, 16, 16);
        assert!(frame.layers()[0].incoming);
        let pixels = frame.render(a, b).expect("doors");
        assert_eq!(pixels[0], red);
        assert_eq!(pixels[136], blue);
        assert!(pixels.iter().all(|p| *p == red || *p == blue));
    }
    for dir in RevealDirection::ALL {
        let frame = projected(SpatialTransition::Flip(dir), 0.25, 16, 9);
        let vertices = frame.layers()[0].facets[0];
        assert_eq!(
            vertices[0].inv_w > vertices[1].inv_w,
            dir == RevealDirection::Right
        );
    }
}

#[test]
fn dimensions_and_surface_lengths_fail_closed_before_allocation() {
    let frame = evaluate_transition_frame(&TransitionEffect::Spatial(PAN), 0.5);
    for (w, h) in [
        (0, 1),
        (1, 0),
        (usize::MAX, usize::MAX),
        (8193, 1),
        (1, 8193),
        (4096, 2161),
    ] {
        assert_eq!(
            frame.project_spatial(w, h),
            Err(SpatialRenderError::InvalidCanvas)
        );
    }
    let max = frame.project_spatial(4096, 2160).expect("4K");
    let empty = SlideSurface {
        background: &[],
        foreground: &[],
    };
    assert_eq!(
        max.render(empty, empty),
        Err(SpatialRenderError::InvalidSurface)
    );
    let unit = SlideSurface {
        background: &[[0; 3]],
        foreground: &[[0; 4]],
    };
    assert_eq!(
        projected(PAN, 0.1, 1, 1).render(
            unit,
            SlideSurface {
                foreground: &[],
                ..unit
            }
        ),
        Err(SpatialRenderError::InvalidSurface)
    );
    assert_eq!(
        evaluate_transition_frame(&TransitionEffect::None, 0.0).project_spatial(16, 9),
        Err(SpatialRenderError::NotSpatial)
    );
}

#[test]
fn extension_bindings_survive_conflicting_slide_prefixes_and_family_changes() {
    let xml = format!(
        r#"<s:sld xmlns:s="{PM_NS}" xmlns:p="urn:wrong" xmlns:p14="urn:wrong" xmlns:p15="urn:wrong" xmlns:mc="urn:wrong" xmlns:r="urn:wrong"><s:cSld/></s:sld>"#
    );
    let mut slide = xml;
    for item in [
        PAN,
        SpatialTransition::Preset {
            preset: PaperPreset::Curtains,
            inv_x: true,
            inv_y: true,
        },
        FLIP,
    ] {
        let config = transition(item);
        let standalone = config.to_alternate_content_xml().expect("serialize");
        let doc = parse_xml(PART, &standalone).expect("complete bindings");
        assert_eq!(
            parse_alternate_content_transition(doc.root_element(), &standalone, PART)
                .expect("choice"),
            config
        );
        slide = crate::transition::splice_slide_transition(&slide, &config, false).expect("splice");
        assert!(slide.contains(&standalone));
        let doc = parse_xml(PART, &slide).expect("slide");
        let wrapper = doc.root_element().last_element_child().expect("wrapper");
        assert_eq!(wrapper.tag_name().namespace(), Some(MC_NS));
        assert_eq!(
            parse_alternate_content_transition(wrapper, &slide, PART).expect("read"),
            config
        );
        assert_eq!(
            slide,
            crate::transition::splice_slide_transition(&slide, &config, false).expect("idempotent")
        );
    }
}

#[test]
fn directional_options_change_projection_and_folded_faces_resolve_nearest_texels() {
    let mut by_family = BTreeMap::<_, Vec<_>>::new();
    for entry in spatial_transition_variant_catalog() {
        let frame = projected(spatial(&entry.effect), 0.375, 160, 90);
        let siblings = by_family.entry(entry.family).or_default();
        assert!(!siblings.contains(&frame), "duplicate pose {entry:?}");
        siblings.push(frame);
    }
    for dir in SplitDirection::ALL {
        let depth = |bounce| {
            let scene = projected(SpatialTransition::Flythrough { dir, bounce }, 0.75, 32, 18);
            scene
                .layers()
                .iter()
                .find(|l| l.incoming)
                .expect("incoming")
                .facets[0][0]
                .inv_w
        };
        assert_ne!(depth(true) > 1.0, depth(false) > 1.0);
    }

    // At a quarter turn the right edge curls above the flat part of the
    // page. Mirroring reverses facet traversal but preserves occlusion.
    let width = 128;
    let height = 64;
    let colored: Vec<_> = (0..width * height)
        .map(|i| {
            if i % width >= width / 2 {
                [220, 0, 0]
            } else {
                [0, 220, 0]
            }
        })
        .collect();
    let clear = vec![[0; 4]; width * height];
    let ink = SlideSurface {
        background: &colored,
        foreground: &clear,
    };
    let blank = vec![[0; 3]; width * height];
    let black = SlideSurface {
        background: &blank,
        foreground: &clear,
    };
    for inv_x in [false, true] {
        let frame = projected(
            SpatialTransition::Preset {
                preset: PaperPreset::PageCurlSingle,
                inv_x,
                inv_y: false,
            },
            0.25,
            width,
            height,
        );
        let pixels = frame.render(ink, black).expect("curl");
        let row = &pixels[32 * width..33 * width];
        // The rolled tip reaches x ≈ 53, and the lower leaf continues
        // beyond x = 60. Sample inside that overlap and its mirror.
        let (flat, overlap, uncovered) = if inv_x { (123, 67, 10) } else { (4, 60, 117) };
        assert_eq!(row[flat], colored[flat]);
        assert_eq!(row[overlap], colored[width - 1 - overlap]);
        assert_eq!(row[uncovered], [0; 3]);
    }

    let empty = SlideSurface {
        background: &[],
        foreground: &[],
    };
    assert_eq!(
        projected(PAN, 0.0, width, height).render(ink, empty),
        Ok(colored.clone())
    );
    assert_eq!(
        projected(PAN, 1.0, width, height).render(empty, ink),
        Ok(colored)
    );
}
