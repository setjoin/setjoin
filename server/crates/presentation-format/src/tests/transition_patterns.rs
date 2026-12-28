use super::{editable, entries_of, fixture::Fixture, standard_deck};
use crate::ooxml::{P14_NS, P15_NS};
use crate::*;
use std::collections::BTreeSet;
use std::time::Duration;

const OLD: [u8; 4] = [12, 34, 56, 255];
const NEW: [u8; 4] = [128, 0, 127, 255];
const PART: &str = "ppt/slides/slide1.xml";

fn render(frame: TransitionFrameDescriptor, w: usize, h: usize) -> Vec<[u8; 4]> {
    let old = vec![[99, 88, 77, 0]; w * h];
    let new = vec![[255, 0, 0, 128]; w * h];
    let mut output = vec![[11; 4]; w * h];
    assert!(frame.composite_pattern(
        w,
        h,
        SlideSurface {
            pixels: &old,
            background: [12, 34, 56]
        },
        SlideSurface {
            pixels: &new,
            background: [0, 0, 255]
        },
        &mut output
    ));
    output
}

#[test]
fn every_mask_is_distinct_monotonic_opaque_and_scale_invariant() {
    let catalog = pattern_transition_variant_catalog();
    assert_eq!(catalog.len(), 59);
    let mut keys = BTreeSet::new();
    let mut samples = BTreeSet::new();
    for entry in catalog {
        assert!(keys.insert((entry.family, entry.variant_key)));
        let frame = |t| evaluate_transition_frame(&entry.effect, t);
        let sample = render(frame(0.375), 64, 36);
        assert!(
            samples.insert(sample.clone()),
            "duplicate geometry {entry:?}"
        );
        let large = render(frame(0.375), 192, 108);
        for (i, p) in sample.iter().enumerate() {
            assert_eq!(
                *p,
                large[(i / 64 * 3 + 1) * 192 + (i % 64 * 3 + 1)],
                "{entry:?}"
            );
        }
        for (w, h) in [(64, 36), (48, 36), (27, 51), (1, 1), (1, 41), (41, 1)] {
            let mut previous = render(frame(f64::NAN), w, h);
            assert_eq!(previous, vec![OLD; w * h]);
            for tick in 1..=16 {
                let pixels = render(frame(f64::from(tick) / 16.0), w, h);
                for (&before, &after) in previous.iter().zip(&pixels) {
                    assert!(after == NEW || (before == OLD && after == OLD), "{entry:?}");
                }
                if tick == 8 && w > 1 && h > 1 {
                    assert!(pixels.contains(&OLD) && pixels.contains(&NEW), "{entry:?}");
                }
                previous = pixels;
            }
            assert_eq!(previous, vec![NEW; w * h]);
        }
    }
}

#[test]
fn preview_matches_playback_from_saved_package_without_notes() {
    let id = SlideId(256);
    for entry in pattern_transition_variant_catalog() {
        let tr = SlideTransition::new(entry.effect.clone())
            .with_speed(TransitionSpeed::Slow)
            .with_duration_ms(1000)
            .with_advance_on_click(false)
            .with_advance_after_ms(4000)
            .with_sound(SoundAction::StopPreviousSound);
        let mut doc = standard_deck();
        doc.set_slide_transition(id, tr.clone()).expect("insert");
        let mut reopened = editable(doc.to_bytes().expect("save"));
        assert_eq!(
            reopened.slide_transition(id).expect("read"),
            Some(tr.clone())
        );
        let xml =
            String::from_utf8(entries_of(&reopened).remove(PART).expect("slide")).expect("xml");
        assert!(xml.contains(&format!("<{}", entry.ooxml_element)));
        if matches!(entry.namespace_uri, P14_NS | P15_NS) {
            let prefix = if entry.namespace_uri == P15_NS {
                "p15"
            } else {
                "p14"
            };
            assert!(xml.contains(&tr.to_alternate_content_xml().expect("alternate")));
            assert!(xml.contains(&format!(
                "xmlns:{prefix}=\"{}\" Requires=\"{prefix}\"",
                entry.namespace_uri
            )));
            assert!(xml.contains("<mc:Fallback>"));
            assert!(xml.contains("<p:fade"));
        }
        let mut deck = SlideshowDeck::from_snapshot(&reopened.snapshot());
        deck.set_speaker_notes(0, "NOTES-CANARY").expect("notes");
        let mut ctrl = SlideshowController::new(deck, FocusTarget::new("launcher"));
        let _ = ctrl.handle_display_event(DisplayEvent::DisplayAttached {
            display: DisplayId(1),
            primary: true,
        });
        let entered = ctrl.enter_fullscreen().expect("enter");
        assert!(!entered.audience_frames.is_empty());
        assert!(!format!("{:?}", entered.audience_frames).contains("NOTES-CANARY"));
        assert!(format!("{:?}", ctrl.current_notes()).contains("NOTES-CANARY"));
        let mut preview = TransitionTimeline::start_preview(id, Some(&tr)).0;
        for tick in 0..=4 {
            if tick > 0 {
                let _ = preview.advance_ms(250);
                let update = ctrl.tick(Duration::from_millis(250));
                assert!(!format!("{:?}", update.audience_frames).contains("NOTES-CANARY"));
            }
            let played = ctrl.current_transition_frame().expect("playback");
            let predicted = preview.frame_descriptor(&tr.effect);
            assert_eq!(played, predicted);
            assert_eq!(played.progress, f64::from(tick) / 4.0);
            assert_eq!(render(played, 32, 18), render(predicted, 32, 18));
        }
        let edited = tr.with_duration_ms(750);
        reopened
            .set_slide_transition(id, edited.clone())
            .expect("edit");
        let saved = editable(reopened.to_bytes().expect("save edit"));
        assert_eq!(saved.slide_transition(id).expect("read edit"), Some(edited));
    }
}

fn parse(xml: &str) -> SlideTransition {
    let mut fixture = Fixture::standard();
    fixture.replace(PART, "</p:sld>", &format!("{xml}</p:sld>"));
    editable(fixture.bytes())
        .slide_transition(SlideId(256))
        .expect("read")
        .expect("transition")
}

#[test]
fn defaults_and_unknown_extensions() {
    for item in pattern_transition_variant_catalog()
        .into_iter()
        .filter(|v| v.is_default)
    {
        if item.namespace_uri == P15_NS {
            assert_eq!(item.ooxml_element, "p15:prstTrans");
            let xml = format!(
                "<p:transition xmlns:p15=\"{P15_NS}\"><p15:prstTrans prst=\"{}\"/></p:transition>",
                item.family
            );
            assert_eq!(parse(&xml).effect, item.effect);
            continue;
        }
        let xml = format!(
            "<p:transition xmlns:p14=\"{P14_NS}\"><{}/></p:transition>",
            item.ooxml_element
        );
        assert_eq!(parse(&xml).effect, item.effect);
    }
    for child in [
        "p:wheel spokes=\"0\"",
        "p:wheel spokes=\"255\"",
        "p14:shred pattern=\"dot\"",
        "p14:glitter pattern=\"unknown\"",
        "p14:ripple dir=\"down\"",
        "p14:vortex dir=\"ru\"",
        "p14:crush",
        "p14:fracture",
        "p14:curtains",
        "p14:honeycomb p14:dir=\"l\"",
        "p14:future",
        "p14:shred dir=\"out\" pattern=\"strip\" extra=\"1\"",
        &format!("p:wheel spokes=\"{}1\"", "0".repeat(4096)),
    ] {
        let xml = format!("<p:transition xmlns:p14=\"{P14_NS}\"><{child}/></p:transition>");
        let tr = parse(&xml);
        assert!(tr.is_unknown());
        assert_eq!(tr.to_xml().expect("preserved"), xml);
    }
    let crush = SlideTransition::new(TransitionEffect::Texture(TextureEffect::Crush));
    let alt = crush.to_alternate_content_xml().expect("alt");
    assert_eq!(parse(&alt.replace("p:fade", "p:circle")), crush);
    for xml in [
        alt.replace(P15_NS, "urn:other"),
        alt.replace("Requires=\"p15\"", "Requires=\"p14\""),
        alt.replace(P15_NS, "urn:other").replace(
            "<p15:prstTrans",
            &format!("<p15:prstTrans xmlns:p15=\"{P15_NS}\""),
        ),
    ] {
        let unknown = parse(&xml);
        assert!(unknown.is_unknown());
        assert_eq!(unknown.to_xml().expect("verbatim"), xml);
    }
}

#[test]
fn invalid_sizes_leave_destination_untouched_and_spokes_are_bounded() {
    let page = SlideSurface {
        pixels: &[OLD],
        background: [0; 3],
    };
    let mut out = [[1; 4]];
    for (w, h) in [
        (0, 1),
        (1, 0),
        (usize::MAX, 1),
        (8192, 8192),
        (1, 2),
        (2, 1),
    ] {
        let f = evaluate_transition_frame(&TransitionEffect::Circle, 0.5);
        assert!(!f.composite_pattern(w, h, page, page, &mut out));
    }
    assert!(!evaluate_transition_frame(&TransitionEffect::None, 0.5)
        .composite_pattern(1, 1, page, page, &mut out));
    assert_eq!(out, [[1; 4]]);
    for (spokes, limit) in [(0, 1), (255, 8)] {
        let effect = TransitionEffect::Wheel { spokes };
        assert!(SlideTransition::new(effect.clone()).to_xml().is_err());
        assert_eq!(
            evaluate_transition_frame(&effect, 0.5).pattern_param,
            Some(TransitionPatternParam::WheelSpokes(limit))
        );
    }
}

#[test]
fn horizontal_spelling_and_direction_landmarks() {
    for tag in ["blinds", "checker", "comb", "randomBar"] {
        let tr = parse(&format!(
            "<p:transition><p:{tag} dir=\"horiz\"/></p:transition>"
        ));
        assert_eq!(
            evaluate_transition_frame(&tr.effect, 0.5).pattern_param,
            Some(TransitionPatternParam::Orientation(
                TransitionOrientation::Horizontal
            ))
        );
        assert!(tr.to_xml().expect("canonical").contains("dir=\"horz\""));
    }
    let sample = |effect| render(evaluate_transition_frame(&effect, 0.25), 32, 32);
    for (dir, index) in [
        (OrdinalDirection::LeftUp, 1023),
        (OrdinalDirection::RightUp, 992),
        (OrdinalDirection::LeftDown, 31),
        (OrdinalDirection::RightDown, 0),
    ] {
        let strips = sample(TransitionEffect::Strips { dir });
        assert_eq!(strips[index], NEW);
        assert_eq!(strips[1023 - index], OLD);
        let ripple = sample(TransitionEffect::Texture(TextureEffect::Ripple {
            origin: Some(dir),
        }));
        assert_eq!(ripple[1023 - index], NEW);
        assert_eq!(ripple[index], OLD);
    }
    let wheel = sample(TransitionEffect::Wheel { spokes: 1 });
    let reverse = sample(TransitionEffect::WheelReverse { spokes: 1 });
    assert_eq!((wheel[0], wheel[31]), (OLD, NEW));
    assert_eq!((reverse[0], reverse[31]), (NEW, OLD));
    let blinds = sample(TransitionEffect::Blinds {
        orient: TransitionOrientation::Horizontal,
    });
    assert_eq!((blinds[0], blinds[31], blinds[32]), (NEW, NEW, OLD));
    for pattern in [ShredPattern::Strip, ShredPattern::Rectangle] {
        let mask = |dir| {
            render(
                evaluate_transition_frame(
                    &TransitionEffect::Texture(TextureEffect::Shred { pattern, dir }),
                    0.5,
                ),
                32,
                32,
            )
        };
        assert!(mask(SplitDirection::In)
            .iter()
            .zip(mask(SplitDirection::Out))
            .all(|(a, b)| *a != b));
    }
}

#[test]
fn opaque_pages_keep_exact_endpoint_pixels_and_never_reuse_output() {
    let old: Vec<_> = (0..=255).map(|n| [n, 11, 99, 255]).collect();
    let new: Vec<_> = (0..=255).map(|n| [n, 55, 77, 255]).collect();
    let from = SlideSurface {
        pixels: &old,
        background: [0; 3],
    };
    let to = SlideSurface {
        pixels: &new,
        background: [0; 3],
    };
    let mut output = vec![[0; 4]; 256];
    for entry in pattern_transition_variant_catalog() {
        for t in [1.0, 0.1875, 0.0] {
            let frame = evaluate_transition_frame(&entry.effect, t);
            assert!(frame.composite_pattern(16, 16, from, to, &mut output));
            if t == 0.0 {
                assert_eq!(output, old);
            } else if t == 1.0 {
                assert_eq!(output, new);
            } else {
                for (i, &p) in output.iter().enumerate() {
                    assert!(
                        p == old[i]
                            || p == new[i]
                            || (entry.family == "newsflash" && new.contains(&p))
                    );
                }
            }
        }
    }
}

#[test]
fn preset_namespaces_duration_and_unknown_options() {
    for (name, effect, preset) in [
        ("fracture", TextureEffect::Fracture, PaperPreset::Fracture),
        ("crush", TextureEffect::Crush, PaperPreset::Crush),
        ("curtains", TextureEffect::Curtains, PaperPreset::Curtains),
    ] {
        let tr = SlideTransition::new(TransitionEffect::Texture(effect));
        let direct = tr.to_xml().expect("direct preset");
        assert!(direct.contains(&format!("xmlns:p15=\"{P15_NS}\"")));
        assert!(direct.contains(&format!("<p15:prstTrans prst=\"{name}\"/>")));
        assert!(!direct.contains("p14:"));
        assert_eq!(parse(&direct), tr);
        assert_eq!(parse(&direct.replace("/>", " invX=\"0\"/>")), tr);
        let timed = tr.with_duration_ms(850);
        let wrapped = timed.to_alternate_content_xml().expect("timed choice");
        assert!(wrapped.contains(&format!(
            "<mc:Choice xmlns:p15=\"{P15_NS}\" Requires=\"p15\">"
        )));
        assert!(wrapped.contains(&format!("<p:transition xmlns:p14=\"{P14_NS}\"")));
        assert!(wrapped.contains("p14:dur=\"850\""));
        assert_eq!(parse(&wrapped), timed);
        // These are supported by the spatial renderer, never as D07 masks.
        let explicit_axes = format!("prst=\"{name}\" invX=\"0\" invY=\"false\"");
        for (attrs, preset, inv_x, inv_y) in [
            (explicit_axes.as_str(), preset, false, false),
            ("prst=\"origami\"", PaperPreset::Origami, false, false),
            ("prst=\"crush\" invX=\"1\"", PaperPreset::Crush, true, false),
            ("prst=\"crush\" invY=\"1\"", PaperPreset::Crush, false, true),
        ] {
            for xml in [&direct, &wrapped] {
                let raw = xml.replace(&format!("prst=\"{name}\""), attrs);
                let spatial = parse(&raw);
                assert_eq!(
                    spatial.effect,
                    TransitionEffect::Spatial(SpatialTransition::Preset {
                        preset,
                        inv_x,
                        inv_y
                    })
                );
                assert_eq!(
                    spatial.effect.required_capability(),
                    TransitionCapability::Perspective3d
                );
                assert_eq!(
                    parse(&spatial.to_alternate_content_xml().expect("spatial")),
                    spatial
                );
            }
        }
        for attrs in [
            "prst=\"futurePreset\"",
            "prst=\"crush\" invX=\"2\"",
            "prst=\"crush\" invY=\"invalid\"",
            "prst=\"crush\" extra=\"0\"",
        ] {
            for xml in [&direct, &wrapped] {
                let raw = xml.replace(&format!("prst=\"{name}\""), attrs);
                let unknown = parse(&raw);
                assert!(unknown.is_unknown());
                assert_eq!(unknown.to_xml().expect("verbatim"), raw);
            }
        }
    }
}

#[test]
fn omitted_shred_and_glitter_options_use_schema_defaults() {
    for (child, expected) in [
        (
            "shred",
            TextureEffect::Shred {
                pattern: ShredPattern::Strip,
                dir: SplitDirection::In,
            },
        ),
        (
            "shred pattern=\"rectangle\"",
            TextureEffect::Shred {
                pattern: ShredPattern::Rectangle,
                dir: SplitDirection::In,
            },
        ),
        (
            "glitter",
            TextureEffect::Glitter {
                pattern: GlitterPattern::Diamond,
                dir: CardinalDirection::Left,
            },
        ),
        (
            "glitter dir=\"r\"",
            TextureEffect::Glitter {
                pattern: GlitterPattern::Diamond,
                dir: CardinalDirection::Right,
            },
        ),
    ] {
        let xml = format!("<p:transition xmlns:p14=\"{P14_NS}\"><p14:{child}/></p:transition>");
        assert_eq!(parse(&xml).effect, TransitionEffect::Texture(expected));
    }
}
