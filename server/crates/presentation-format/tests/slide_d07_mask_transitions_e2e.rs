//! D07 (#1142) mask sampling, seeking and renderer selection in saved decks.

use fixture::{Fixture, SLIDE_IDS};
use setjoin_presentation_format::{
    evaluate_transition_frame, open, pattern_transition_variant_catalog, CardinalDirection,
    FocusTarget, GlitterPattern, PaperPreset, SlideId, SlideSurface, SlideTransition,
    SlideshowController, SlideshowError, SpatialTransition, TextureEffect, TransitionCancelReason,
    TransitionCapability, TransitionEffect, TransitionEvent, TransitionFrameDescriptor,
    TransitionPatternParam, TransitionTimeline,
};
use std::time::Duration;

#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// The shared fixture expects an in-memory archive writer, private in the library.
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

type Pixel = [u8; 4];

fn index(x: usize, y: usize) -> usize {
    16 * y + x
}

// Each page covers all 256 alpha values. After flattening, red identifies the
// source pixel and blue identifies the page, even at fully transparent pixels.
fn outgoing(i: usize) -> Pixel {
    [i as u8, 255 - i as u8, 0, 255]
}

fn incoming(i: usize) -> Pixel {
    [i as u8, 255 - i as u8, 255, 255]
}

fn render(frame: TransitionFrameDescriptor) -> [Pixel; 256] {
    let old: [Pixel; 256] = std::array::from_fn(|i| [255, 0, 0, i as u8]);
    let new: [Pixel; 256] = std::array::from_fn(|i| [0, 255, 255, 255 - i as u8]);
    let mut pixels = [[7; 4]; 256];
    assert!(frame.composite_pattern(
        16,
        16,
        SlideSurface {
            pixels: &old,
            background: [0, 255, 0],
        },
        SlideSurface {
            pixels: &new,
            background: [255, 0, 255],
        },
        &mut pixels,
    ));
    pixels
}

#[test]
fn seeking_every_mask_reconstructs_opaque_pixels_from_the_selected_page() {
    let catalog = pattern_transition_variant_catalog();
    assert_eq!(catalog.len(), 59);
    let mut keys = std::collections::BTreeSet::new();
    for variant in catalog {
        let key = (variant.family, variant.variant_key);
        assert!(keys.insert(key), "duplicate {key:?}");
        let transition = SlideTransition::new(variant.effect).with_duration_ms(1000);
        let (mut preview, _) = TransitionTimeline::start_preview(SlideId(256), Some(&transition));
        let mut sample = |ms: u32| {
            let _ = preview.seek_ms(ms);
            let frame = preview.frame_descriptor(&transition.effect);
            assert_eq!(frame.effect_label, variant.family);
            assert_eq!(frame.progress, f64::from(ms) / 1000.0, "{key:?}");
            assert!(frame.uses_pattern_mask, "{key:?}");
            render(frame)
        };
        assert_eq!(sample(0), std::array::from_fn(outgoing), "{key:?}");
        let mid = sample(500);
        let early = sample(125);
        let late = sample(875);
        assert_eq!(sample(500), mid, "{key:?}");
        assert_eq!(sample(1000), std::array::from_fn(incoming), "{key:?}");

        assert!(mid.iter().any(|p| p[2] == 0), "{key:?}");
        assert!(mid.iter().any(|p| p[2] == 255), "{key:?}");
        for i in 0..256 {
            assert!(
                early[i][2] <= mid[i][2] && mid[i][2] <= late[i][2],
                "{key:?} at {i}"
            );
            for pixel in [early[i], mid[i], late[i]] {
                let source = if transition.effect == TransitionEffect::Newsflash {
                    usize::from(pixel[0])
                } else {
                    i
                };
                assert!(
                    pixel == outgoing(i) || pixel == incoming(source),
                    "{key:?} at {i}"
                );
            }
        }
    }
}

#[test]
fn newsflash_quarter_turn_samples_the_zoomed_page_inside_the_disk() {
    let pixels = render(evaluate_transition_frame(
        &TransitionEffect::Newsflash,
        0.375,
    ));
    // The disk is centered at (8, 8) with radius 3. The four off-axis
    // pixel centers map back through a quarter turn at 3/8 scale.
    for (x, y, sx, sy) in [(10, 8, 9, 1), (5, 8, 9, 14), (8, 5, 1, 6), (8, 10, 14, 6)] {
        assert_eq!(pixels[index(x, y)], incoming(index(sx, sy)));
    }
    for (x, y) in [(5, 5), (10, 5), (5, 10), (10, 10)] {
        assert_eq!(pixels[index(x, y)], outgoing(index(x, y)));
    }
}

#[test]
fn interrupting_saved_glitter_starts_curtains_from_the_last_visible_slide() {
    let [first, _, third, fourth] = SLIDE_IDS.map(SlideId);
    let glitter = TextureEffect::Glitter {
        pattern: GlitterPattern::Hexagon,
        dir: CardinalDirection::Right,
    };
    let mut doc = open(Fixture::standard().bytes()).into_editable().unwrap();
    for (id, texture) in [(third, glitter), (fourth, TextureEffect::Curtains)] {
        let transition =
            SlideTransition::new(TransitionEffect::Texture(texture)).with_duration_ms(800);
        doc.set_slide_transition(id, transition).unwrap();
    }
    let saved = open(doc.to_bytes().unwrap()).into_editable().unwrap();
    let mut show =
        SlideshowController::from_snapshot(&saved.snapshot(), FocusTarget::new("editor"));
    show.enter_fullscreen().unwrap();
    show.next_slide().unwrap();
    assert_eq!(show.outgoing_slide_id(), Some(first));
    assert_eq!(show.current_slide_id(), Some(third));
    show.tick(Duration::from_millis(400));
    let frame = show.current_transition_frame().unwrap();
    assert_eq!(
        frame.pattern_param,
        Some(TransitionPatternParam::Texture(glitter))
    );
    assert_eq!(frame.progress, 0.5);
    let pixels = render(frame);
    for row in 0..16 {
        assert_eq!(pixels[index(0, row)], incoming(index(0, row)));
        assert_eq!(pixels[index(15, row)], outgoing(index(15, row)));
    }

    let change = show.next_slide().unwrap();
    assert_eq!(
        change.transition_events.first(),
        Some(&TransitionEvent::TransitionCancelled {
            slide_id: third,
            reason: TransitionCancelReason::SlideChanged,
        })
    );
    assert_eq!(show.outgoing_slide_id(), Some(third));
    assert_eq!(show.current_slide_id(), Some(fourth));
    let start = show.current_transition_frame().unwrap();
    assert_eq!(
        start.pattern_param,
        Some(TransitionPatternParam::Texture(TextureEffect::Curtains))
    );
    assert_eq!(render(start), std::array::from_fn(outgoing));
    show.seek_transition(400).unwrap();
    let curtains = render(show.current_transition_frame().unwrap());
    // The opening is wider at the top of the curtain.
    assert_eq!(curtains[index(4, 0)], incoming(index(4, 0)));
    assert_eq!(curtains[index(4, 15)], outgoing(index(4, 15)));
    assert_eq!(curtains[index(7, 15)], incoming(index(7, 15)));
    show.tick(Duration::from_millis(400));
    assert_eq!(show.outgoing_slide_id(), None);
    assert_eq!(
        render(show.current_transition_frame().unwrap()),
        std::array::from_fn(incoming)
    );
}

#[test]
fn explicit_zero_axes_keep_spatial_presets_out_of_the_mask_compositor() {
    for (name, texture, preset) in [
        ("fracture", TextureEffect::Fracture, PaperPreset::Fracture),
        ("crush", TextureEffect::Crush, PaperPreset::Crush),
        ("curtains", TextureEffect::Curtains, PaperPreset::Curtains),
    ] {
        let mut deck = Fixture::standard();
        for (number, axes) in [(1, ""), (3, r#" invX="0" invY="0""#)] {
            let xml = format!(
                r#"<p:transition xmlns:p15="http://schemas.microsoft.com/office/powerpoint/2012/main"><p15:prstTrans prst="{name}"{axes}/></p:transition></p:sld>"#
            );
            deck.replace(&format!("ppt/slides/slide{number}.xml"), "</p:sld>", &xml);
        }
        let doc = open(deck.bytes()).into_editable().unwrap();
        let snapshot = doc.snapshot();
        let mask = &snapshot.slides[0].transition.as_ref().unwrap().effect;
        let spatial = &snapshot.slides[2].transition.as_ref().unwrap().effect;
        assert_eq!(mask, &TransitionEffect::Texture(texture));
        assert_eq!(
            spatial,
            &TransitionEffect::Spatial(SpatialTransition::Preset {
                preset,
                inv_x: false,
                inv_y: false,
            })
        );
        let mut show = SlideshowController::from_snapshot(&snapshot, FocusTarget::new("editor"));
        assert_eq!(
            show.enter_fullscreen().unwrap_err(),
            SlideshowError::UnsupportedCapability {
                index: 2,
                effect: name,
                required: TransitionCapability::Perspective3d,
            }
        );
        assert!(!show.is_presenting());
        let page = SlideSurface {
            pixels: &[[255; 4]; 4],
            background: [0; 3],
        };
        let mut output = [[11; 4]; 4];
        let frame = evaluate_transition_frame(spatial, 0.5);
        assert!(!frame.composite_pattern(2, 2, page, page, &mut output));
        assert_eq!(output, [[11; 4]; 4]);
    }
}
