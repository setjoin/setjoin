//! Synthetic D09 package, frame and lifecycle checks.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::complex_transition::{MAX_ATTRIBUTE_BYTES, MAX_TRANSITION_BYTES};
use crate::ooxml::{P14_NS, P159_NS, P15_NS, PM_NS};
use crate::tests::{editable, entries_of, fixture::Fixture, standard_deck};
use crate::*;

const PART: &str = "ppt/slides/slide1.xml";
const ID: SlideId = SlideId(256);

fn fixture(block: &str) -> Vec<u8> {
    let mut deck = Fixture::standard();
    deck.replace(PART, &format!("xmlns:p=\"{PM_NS}\""),
        &format!("xmlns:p=\"{PM_NS}\" xmlns:p14=\"{P14_NS}\" xmlns:p15=\"{P15_NS}\" xmlns:p159=\"{P159_NS}\" xmlns:vendor=\"urn:custom\""));
    deck.replace(PART, "</p:sld>", &format!("{block}</p:sld>"));
    deck.bytes()
}

fn configured(effect: TransitionEffect) -> SlideTransition {
    SlideTransition::new(effect)
        .with_duration_ms(840)
        .with_advance_after_ms(230)
        .with_speed(TransitionSpeed::Medium)
        .with_sound(SoundAction::StartSound {
            rel_id: "rId42".into(),
            name: Some("Bell & \"chime\"\t\r\n.wav".into()),
            loop_sound: true,
        })
}

#[test]
fn complete_catalog_round_trips_direct_and_compatibility_forms() {
    let mut variants = BTreeSet::new();
    let mut families = BTreeMap::new();
    let mut defaults = BTreeSet::new();
    for item in complex_transition_variant_catalog() {
        assert!(variants.insert((item.family, item.variant_key)));
        *families.entry(item.family).or_insert(0) += 1;
        if item.is_default {
            assert!(defaults.insert(item.family));
            match item.family {
                "shred" => assert_eq!(item.variant_key, "strip-in"),
                "warp" => assert_eq!(item.variant_key, "out"),
                _ => {}
            }
        }
        assert_eq!(item.family, item.effect.label());
        let transition = configured(item.effect).with_advance_on_click(false);
        let xml = transition.to_xml().unwrap();
        assert!(xml.contains(&format!("<{}", item.ooxml_element)));
        assert!(xml.contains("p14:dur=\"840\""));
        let mut doc = standard_deck();
        doc.set_slide_transition(ID, transition.clone()).unwrap();
        let reopened = editable(doc.to_bytes().unwrap());
        assert_eq!(
            reopened.slide_transition(ID).unwrap().as_ref(),
            Some(&transition)
        );
        assert!(!reopened
            .snapshot()
            .transition_inventory()
            .blocks_group_pass());
        let alt = transition.to_alternate_content_xml().unwrap();
        if item.namespace_uri == PM_NS {
            assert_eq!(xml, alt);
            continue;
        }
        let prefix = if item.namespace_uri == P14_NS {
            "p14"
        } else {
            "p15"
        };
        assert!(alt.contains(&format!("Requires=\"{prefix}\"")));
        assert!(alt.contains("<p:fade/>"));
        if prefix == "p15" {
            assert!(xml.contains(&format!("<p15:prstTrans prst=\"{}\"/>", item.family)));
        }
        let mut doc = editable(fixture(&alt));
        assert_eq!(doc.slide_transition(ID).unwrap(), Some(transition.clone()));
        let changed = transition.with_duration_ms(960);
        doc.set_slide_transition(ID, changed.clone()).unwrap();
        let saved = String::from_utf8(entries_of(&doc).remove(PART).unwrap()).unwrap();
        assert!(saved.contains(&changed.to_alternate_content_xml().unwrap()));
        assert_eq!(
            editable(doc.to_bytes().unwrap())
                .slide_transition(ID)
                .unwrap(),
            Some(changed)
        );
    }
    assert_eq!(
        families,
        BTreeMap::from([
            ("ripple", 5),
            ("vortex", 4),
            ("shred", 4),
            ("glitter", 8),
            ("fracture", 1),
            ("crush", 1),
            ("fallOver", 1),
            ("curtains", 1),
            ("honeycomb", 1),
            ("wind", 1),
            ("flash", 1),
            ("newsflash", 1),
            ("random", 1),
            ("warp", 2),
        ])
    );
    assert_eq!(defaults.len(), families.len());
}

#[test]
fn shared_variants_reopen_with_both_compositors() {
    let patterns = pattern_transition_variant_catalog();
    let mut shared = 0;
    for item in complex_transition_variant_catalog() {
        let authored = SlideTransition {
            effect: item.effect.clone(),
            ..SlideTransition::none()
        };
        let raw = authored.to_xml().unwrap();
        let doc = editable(fixture(&raw));
        let parsed = doc.slide_transition(ID).unwrap().unwrap();
        let expected = item.effect.as_complex().unwrap();
        assert_eq!(parsed.effect.as_complex(), Some(expected));
        assert_eq!(parsed.to_xml().unwrap(), raw);
        let mid = evaluate_transition_frame(&parsed.effect, 0.375);
        assert_eq!(mid.complex_frame(), Some(expected.frame(0.375)));
        let mask = |frame: TransitionFrameDescriptor| {
            let old = SlideSurface {
                pixels: &[[255, 0, 0, 255]; 256],
                background: [0; 3],
            };
            let new = SlideSurface {
                pixels: &[[0, 0, 255, 255]; 256],
                background: [0; 3],
            };
            let mut pixels = [[0; 4]; 256];
            frame
                .composite_pattern(16, 16, old, new, &mut pixels)
                .then_some(pixels)
        };
        let direct = evaluate_transition_frame(&item.effect, 0.375);
        if let Some(pattern) = patterns
            .iter()
            .find(|p| p.family == item.family && p.variant_key == item.variant_key)
        {
            shared += 1;
            assert_eq!(parsed.effect, pattern.effect);
            assert_eq!(pattern.is_default, item.is_default);
            assert_eq!(pattern.namespace_uri, item.namespace_uri);
            assert_eq!(mask(direct).unwrap(), mask(mid).unwrap());
        } else {
            assert_eq!(parsed.effect, item.effect);
            assert!(mask(mid).is_none());
        }
    }
    assert_eq!(shared, 26);
}

#[test]
fn omitted_parameters_follow_ms_pptx_defaults() {
    use ComplexTransition::*;
    use SplitDirection::{In, Out};

    // [MS-PPTX] CT_ShredTransition and CT_WarpTransition use opposite defaults.
    for (xml, expected) in [
        (
            "<p14:shred/>",
            Shred {
                pattern: ShredPattern::Strip,
                dir: In,
            },
        ),
        (
            r#"<p14:shred pattern="rectangle"/>"#,
            Shred {
                pattern: ShredPattern::Rectangle,
                dir: In,
            },
        ),
        ("<p14:warp/>", Warp { dir: Out }),
        (
            "<p14:ripple/>",
            Ripple {
                origin: RippleOrigin::Center,
            },
        ),
        (
            "<p14:vortex/>",
            Vortex {
                dir: CardinalDirection::Left,
            },
        ),
        (
            "<p14:glitter/>",
            Glitter {
                pattern: GlitterPattern::Diamond,
                dir: CardinalDirection::Left,
            },
        ),
        ("<p14:honeycomb/>", Honeycomb),
        ("<p14:flash/>", Flash),
    ] {
        let block = format!("<p:transition>{xml}</p:transition>");
        let doc = editable(fixture(&block));
        assert_eq!(
            doc.slide_transition(ID)
                .unwrap()
                .unwrap()
                .effect
                .as_complex(),
            Some(expected),
            "{xml}"
        );
    }
}

#[test]
fn aliases_and_inherited_namespaces() {
    let transition = configured(TransitionEffect::Complex(ComplexTransition::FallOver));
    let alias = transition
        .to_alternate_content_xml()
        .unwrap()
        .replace("p15", "preset");
    let mut doc = editable(fixture(&alias));
    assert_eq!(doc.slide_transition(ID).unwrap(), Some(transition.clone()));
    doc.clear_slide_transition(ID).unwrap();
    doc.set_slide_transition(ID, transition.clone()).unwrap();
    let saved = String::from_utf8(entries_of(&doc).remove(PART).unwrap()).unwrap();
    assert_eq!(saved.matches("xmlns:p15=").count(), 1);
    assert_eq!(saved.matches("xmlns:p14=").count(), 1);
    assert_eq!(
        editable(doc.to_bytes().unwrap())
            .slide_transition(ID)
            .unwrap(),
        Some(transition)
    );
}

#[test]
fn unrecognized_variants_and_noncanonical_branches_block_group_pass_verbatim() {
    // A valid inverted preset is covered by D08 and leaves no inventory gap.
    let spatial = editable(fixture(
        "<p:transition p14:dur='720'> <p15:prstTrans prst='crush' invX='1'/> </p:transition>",
    ));
    assert!(!spatial
        .snapshot()
        .transition_inventory()
        .blocks_group_pass());
    assert_eq!(
        spatial.slide_transition(ID).unwrap().unwrap().effect,
        TransitionEffect::Spatial(SpatialTransition::Preset {
            preset: PaperPreset::Crush,
            inv_x: true,
            inv_y: false,
        })
    );
    let mut blocks: Vec<_> = [
        "<p:future/>",
        "<p14:shred pattern='strips'/>",
        "<p14:glitter pattern='square'/>",
        "<p14:ripple dir='l'/>",
        "<p14:vortex dir='lu'/>",
        "<p14:warp dir='r'/>",
        "<p14:glitter dir='future'/>",
        "<p14:shred dir='up'/>",
        "<p14:honeycomb extra='&amp;'/>",
        "<p14:ripple vendor:dir='center'/>",
        "<p14:glitter><vendor:extra/></p14:glitter>",
        "<p14:fracture/>",
        "<p15:prstTrans prst='unknown'/>",
        "<p15:prstTrans prst='crush' invX='2'/>",
        "<p15:prstTrans/>",
        "<p15:ripple/>",
        "<p159:morph option='byChar'/>",
        "<vendor:honeycomb/>",
        "<p14:ripple/><p14:glitter/>",
        "<p14:flash/><p:extLst/>",
    ]
    .iter()
    .map(|child| format!("<p:transition p14:dur='720'> {child} </p:transition>"))
    .collect();
    let crush = configured(TransitionEffect::Complex(ComplexTransition::Crush));
    let alt = crush.to_alternate_content_xml().unwrap();
    // The slide binds p14, so both choices play but neither wrapper is safe to rewrite.
    for raw in [
        alt.replace("<p:fade/>", "<p159:morph/>"),
        alt.replace("Requires=\"p15\"", "Requires=\"p14\""),
    ] {
        let mut doc = editable(fixture(&raw));
        assert_eq!(doc.slide_transition(ID).unwrap().as_ref(), Some(&crush));
        assert!(!doc.snapshot().transition_inventory().blocks_group_pass());
        assert!(doc.clear_slide_transition(ID).is_err());
        assert!(doc
            .apply_transition_to_all(SlideTransition::none())
            .is_err());
        assert_eq!(doc.revision(), 0);
        assert!(std::str::from_utf8(&entries_of(&doc)[PART])
            .unwrap()
            .contains(&raw));
    }
    blocks.push(alt.replace("Requires=\"p15\"", "Requires=\"p159\""));
    blocks.push(alt.replace("prst=\"crush\"", "prst=\"unlisted\""));
    for raw in blocks {
        let mut doc = editable(fixture(&raw));
        let snapshot = doc.snapshot();
        let inventory = snapshot.transition_inventory();
        assert!(inventory.blocks_group_pass(), "{raw}");
        assert_eq!(inventory.gaps().len(), 1);
        let gap = &inventory.gaps()[0];
        assert_eq!(
            (gap.slide_index, gap.slide_id, gap.raw_xml),
            (0, ID, raw.as_str())
        );
        assert!(gap.namespace_hints.iter().any(|ns| ns == P14_NS));
        assert_eq!(
            SlideshowDeck::from_snapshot(&snapshot).transition_inventory(),
            inventory
        );
        let transition = doc.slide_transition(ID).unwrap().unwrap();
        let mid = evaluate_transition_frame(&transition.effect, 0.5);
        assert_eq!((mid.effect_label, mid.incoming.opacity), ("unknown", 0.5));
        assert!(mid.complex_frame().is_none());
        assert!(doc.clear_slide_transition(ID).is_err());
        assert!(doc
            .apply_transition_to_all(SlideTransition::none())
            .is_err());
        assert_eq!(doc.revision(), 0);
        doc.set_slide_hidden(ID, true).unwrap();
        let reopened = editable(doc.to_bytes().unwrap());
        let hidden = reopened.snapshot();
        assert!(hidden.slides[0].hidden);
        assert_eq!(hidden.transition_inventory(), inventory);
        assert_eq!(
            SlideshowDeck::from_snapshot(&hidden).transition_inventory(),
            inventory
        );
        assert!(
            String::from_utf8(entries_of(&reopened).remove(PART).unwrap())
                .unwrap()
                .contains(&raw)
        );
    }
}

#[test]
fn inventory_tracks_multiple_slides_undo_and_explicit_replacement() {
    let mut doc = editable(fixture("<p:transition><p159:morph/></p:transition>"));
    assert_eq!(
        doc.snapshot().transition_inventory().gaps()[0].namespace_hints,
        &[P159_NS]
    );
    let copy = doc.duplicate_slide(ID).unwrap();
    let replacement = configured(TransitionEffect::Complex(ComplexTransition::Honeycomb));
    assert!(doc.set_slide_transition(ID, replacement.clone()).is_err());
    doc.replace_slide_transition(ID, replacement.clone())
        .unwrap();
    assert_eq!(
        doc.snapshot().transition_inventory().gaps()[0].slide_id,
        copy
    );
    assert!(doc.undo());
    assert_eq!(doc.snapshot().transition_inventory().gaps().len(), 2);
    assert!(doc.redo());
    doc.replace_slide_transition(copy, replacement).unwrap();
    assert!(!doc.snapshot().transition_inventory().blocks_group_pass());
}

#[test]
fn oversized_transition_is_read_only_and_authoring_rejects_oversized_attributes() {
    let long = "x".repeat(MAX_ATTRIBUTE_BYTES + 1);
    let many = (0..33).map(|n| format!(" a{n}='1'")).collect::<String>();
    for raw in [
        format!("<p:transition><p14:ripple dir='{long}'/></p:transition>"),
        format!("<p:transition{many}/>"),
        format!("<p:transition>{}</p:transition>", "<p:future/>".repeat(256)),
        format!(
            "<p:transition>{}</p:transition>",
            " ".repeat(MAX_TRANSITION_BYTES)
        ),
    ] {
        let bytes = fixture(&raw);
        let OpenOutcome::ReadOnly(ro) = open(bytes.clone()) else {
            panic!("oversized input")
        };
        assert_eq!(ro.original_bytes(), bytes);
        assert!(ro
            .reasons()
            .iter()
            .any(|r| r.code == ReadOnlyCode::LimitExceeded));
        let unknown = SlideTransition::new(TransitionEffect::Unknown {
            raw_xml: raw,
            namespace_hints: vec![],
        });
        assert!(matches!(
            unknown.validate(),
            Err(TransitionError::InvalidUnknownXml(_))
        ));
    }
    for (rel_id, name) in [(long.clone(), None), ("rId1".into(), Some(long))] {
        assert!(SlideTransition::none()
            .with_sound(SoundAction::StartSound {
                rel_id,
                name,
                loop_sound: false
            })
            .to_xml()
            .is_err());
    }
}

const W: usize = 96;
const H: usize = 54;
const RED: [u8; 3] = [255, 0, 0];
const BLUE: [u8; 3] = [0, 0, 255];

fn render(frame: ComplexTransitionFrame) -> Vec<[u8; 3]> {
    let mut pixels = vec![[0, 255, 0]; W * H];
    frame
        .render_rgb(W, H, &[RED; W * H], &[BLUE; W * H], &mut pixels)
        .unwrap();
    pixels
}

#[test]
fn opaque_reproducible_sampling_and_exact_endpoints() {
    for item in complex_transition_variant_catalog() {
        let TransitionEffect::Complex(effect) = item.effect else {
            panic!()
        };
        let [start, mid, end] = evaluate_transition_keyframes(&item.effect);
        assert!(!start.incoming.visible && !end.outgoing.visible);
        assert!(start.complex_frame().is_none() && end.complex_frame().is_none());
        assert_eq!(end.incoming.opacity, 1.0);
        assert!(end.incoming.clip_rect.is_full());
        assert!(mid.uses_pattern_mask);
        assert_eq!(
            (
                mid.incoming.opacity,
                mid.outgoing.opacity,
                mid.black_backdrop_opacity
            ),
            (1.0, 1.0, 0.0)
        );
        assert_eq!(mid.complex_frame(), Some(effect.frame(0.5)));
        let pixels = render(mid.complex_frame().unwrap());
        assert_eq!(pixels, render(effect.frame(0.5)));
        assert!(pixels.iter().all(|[r, _, b]| *r != 0 || *b != 0));
        if effect == ComplexTransition::Flash {
            assert!(pixels.iter().all(|p| *p == [255; 3]));
        } else {
            let count = pixels.iter().filter(|[r, _, b]| b > r).count();
            assert!(
                (W * H / 10..W * H * 9 / 10).contains(&count),
                "{effect:?} {count}"
            );
        }
        let original: Vec<_> = (0..W * H).map(|i| [i as u8, (i / W) as u8, 77]).collect();
        let mut result = pixels;
        let outgoing = vec![RED; W * H];
        for (t, expected) in [
            (f64::NAN, &outgoing),
            (f64::NEG_INFINITY, &outgoing),
            (1.0, &original),
            (f64::INFINITY, &original),
        ] {
            effect
                .frame(t)
                .render_rgb(W, H, &outgoing, &original, &mut result)
                .unwrap();
            assert_eq!(&result, expected);
        }
    }
}

#[test]
fn distortion_moves_texture_even_when_the_slides_are_identical() {
    let gradient: Vec<_> = (0..W * H)
        .map(|i| [(i % W) as u8, (i / W) as u8, 77])
        .collect();
    for effect in [
        ComplexTransition::Ripple {
            origin: RippleOrigin::Center,
        },
        ComplexTransition::Vortex {
            dir: CardinalDirection::Up,
        },
        ComplexTransition::Warp {
            dir: SplitDirection::In,
        },
        ComplexTransition::Warp {
            dir: SplitDirection::Out,
        },
    ] {
        let frame = effect.frame(0.4);
        let mut output = vec![[0; 3]; W * H];
        frame
            .render_rgb(W, H, &gradient, &gradient, &mut output)
            .unwrap();
        let displaced = output.iter().zip(&gradient).filter(|(a, b)| a != b).count();
        assert!(displaced > W * H / 20, "{effect:?} {displaced}");
        assert!(output
            .iter()
            .all(|[u, v, b]| usize::from(*u) < W && usize::from(*v) < H && *b == 77));
    }
}

#[test]
fn directional_front_and_seeded_particle_coverage() {
    for item in complex_transition_variant_catalog() {
        let TransitionEffect::Complex(effect) = item.effect else {
            panic!()
        };
        // A corner wave crosses the exact center at 0.5. Probe earlier
        // so rounding the center to a pixel cannot change the result.
        let t = if matches!(effect, ComplexTransition::Ripple { .. }) {
            0.35
        } else {
            0.5
        };
        let pixels = render(effect.frame(t).with_seed(37));
        let blue = |x: usize, y: usize| pixels[y * W + x][2] > pixels[y * W + x][0];
        match effect {
            ComplexTransition::Glitter { dir, .. } | ComplexTransition::Vortex { dir } => {
                let (start, end) = match dir {
                    CardinalDirection::Left => ((W - 1, H / 2), (0, H / 2)),
                    CardinalDirection::Right => ((0, H / 2), (W - 1, H / 2)),
                    CardinalDirection::Up => ((W / 2, H - 1), (W / 2, 0)),
                    CardinalDirection::Down => ((W / 2, 0), (W / 2, H - 1)),
                };
                assert!(blue(start.0, start.1) && !blue(end.0, end.1));
            }
            ComplexTransition::Ripple { origin } => {
                let center = origin == RippleOrigin::Center;
                assert_eq!(blue(W / 2, H / 2), center);
                for (dir, x, y) in [
                    (OrdinalDirection::LeftUp, 0, 0),
                    (OrdinalDirection::RightUp, W - 1, 0),
                    (OrdinalDirection::LeftDown, 0, H - 1),
                    (OrdinalDirection::RightDown, W - 1, H - 1),
                ] {
                    assert_eq!(blue(x, y), origin == RippleOrigin::Corner(dir));
                }
            }
            ComplexTransition::Shred { dir, .. } | ComplexTransition::Warp { dir } => {
                assert_eq!(blue(W / 2, H / 2), dir == SplitDirection::Out);
                assert_eq!(blue(0, H / 2), dir == SplitDirection::In);
            }
            _ => {}
        }
        if matches!(
            effect,
            ComplexTransition::Glitter { .. }
                | ComplexTransition::Shred { .. }
                | ComplexTransition::Honeycomb
                | ComplexTransition::Fracture
                | ComplexTransition::Wind
        ) {
            assert_eq!(pixels, render(effect.frame(0.5).with_seed(37)));
            assert_ne!(pixels, render(effect.frame(0.5).with_seed(38)));
            let mut prior = 0;
            for step in 1..=4 {
                let image = render(effect.frame(f64::from(step) / 4.0).with_seed(37));
                let count = image.iter().filter(|[r, _, b]| b > r).count();
                assert!(count > prior, "{effect:?} {step}");
                prior = count;
            }
            assert_eq!(prior, W * H);
        }
    }
    for (seed, selected) in [
        ComplexTransition::Honeycomb,
        ComplexTransition::Fracture,
        ComplexTransition::Curtains,
        ComplexTransition::Ripple {
            origin: RippleOrigin::Center,
        },
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            render(ComplexTransition::Random.frame(0.4).with_seed(seed as u32)),
            render(selected.frame(0.4).with_seed(seed as u32))
        );
    }
}

#[test]
fn invalid_rasters_never_write_and_one_pixel_is_safe() {
    let frame = ComplexTransition::Curtains.frame(0.25);
    let mut out = [[42; 3]];
    for (w, h) in [
        (0, 1),
        (1, 0),
        (1, 2),
        (usize::MAX, usize::MAX),
        (1, MAX_TRANSITION_SIDE + 1),
    ] {
        assert_eq!(
            frame.render_rgb(w, h, &[RED], &[BLUE], &mut out),
            Err(InvalidTransitionCanvas)
        );
    }
    assert!(frame.render_rgb(1, 1, &[], &[BLUE], &mut out).is_err());
    assert_eq!(out, [[42; 3]]);
    assert!(InvalidTransitionCanvas.to_string().contains("RGB"));
    frame.render_rgb(1, 1, &[RED], &[BLUE], &mut out).unwrap();
    assert_eq!(out, [BLUE]);
}

#[test]
fn preview_and_playback_cancel_jump_exit_and_replay_do_not_retain_frames() {
    const SECRET: &str = "private-notes-d09";
    for item in complex_transition_variant_catalog() {
        let transition = configured(item.effect);
        let deck = SlideshowDeck::new(vec![
            SlideshowSlide::new(ID, false, vec!["A".into()], SECRET)
                .with_transition(transition.clone()),
            SlideshowSlide::new(SlideId(257), false, vec!["B".into()], SECRET),
        ]);
        let mut ctrl = SlideshowController::new(deck, FocusTarget::new("deck"));
        ctrl.handle_display_event(DisplayEvent::DisplayAttached {
            display: DisplayId(1),
            primary: true,
        });
        let mut preview = ctrl.preview_transition(0).unwrap();
        preview.advance_ms(420);
        let entered = ctrl.enter_fullscreen().unwrap();
        assert!(!entered.audience_frames.is_empty());
        assert!(!format!("{:?}", entered.audience_frames).contains(SECRET));
        ctrl.tick(Duration::from_millis(420));
        let mid = ctrl.current_transition_frame().unwrap();
        assert_eq!(preview.frame_descriptor(&transition.effect), mid);
        assert!(mid.complex_frame().is_some());
        assert_eq!(
            ctrl.transition_state().active_sound.unwrap().rel_id,
            "rId42"
        );
        preview.cancel(TransitionCancelReason::ExplicitCancel);
        assert!(preview.state().is_clean());
        assert!(preview
            .frame_descriptor(&transition.effect)
            .complex_frame()
            .is_none());
        assert!(ctrl
            .cancel_transition()
            .unwrap()
            .transition_state
            .is_clean());
        assert!(ctrl.current_transition_frame().is_none());
        assert_eq!(ctrl.tick(Duration::from_secs(10)).current_slide, Some(0));
        ctrl.jump_to(1).unwrap();
        ctrl.jump_to(0).unwrap();
        ctrl.tick(Duration::from_millis(420));
        assert_eq!(ctrl.current_transition_frame(), Some(mid));
        let jumped = ctrl.jump_to(1).unwrap();
        assert!(jumped.transition_state.active_sound.is_none());
        assert!(jumped.transition_state.advance_after_ms.is_none());
        assert!(!format!("{:?}", jumped.audience_frames).contains(SECRET));
        assert!(ctrl
            .current_transition_frame()
            .unwrap()
            .complex_frame()
            .is_none());
        ctrl.jump_to(0).unwrap();
        ctrl.tick(Duration::from_millis(420));
        assert!(ctrl.exit_fullscreen().unwrap().transition_state.is_clean());
        assert!(ctrl.current_transition_frame().is_none());
        ctrl.enter_fullscreen().unwrap();
        ctrl.tick(Duration::from_millis(420));
        let clicked = ctrl.manual_click().unwrap();
        assert!(clicked.transition_state.active_sound.is_none());
        assert_eq!(ctrl.current_transition_frame().unwrap().progress, 1.0);
        assert_eq!(ctrl.tick(Duration::from_secs(1)).current_slide, Some(0));
        ctrl.exit_fullscreen().unwrap();
        ctrl.enter_fullscreen().unwrap();
        ctrl.tick(Duration::from_millis(839));
        assert!(ctrl
            .current_transition_frame()
            .unwrap()
            .complex_frame()
            .is_some());
        ctrl.tick(Duration::from_millis(1));
        let end = ctrl.current_transition_frame().unwrap();
        assert_eq!(end.progress, 1.0);
        assert!(end.complex_frame().is_none());
        assert!(ctrl.cancel().unwrap().transition_state.is_clean());
    }
}
