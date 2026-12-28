//! D09 (#1144) package admission and RGB playback on synthetic slides.

use std::time::Duration;

use setjoin_presentation_format::{
    open, CardinalDirection, ComplexTransition, ComplexTransitionFrame, FocusTarget,
    GlitterPattern, InvalidTransitionCanvas, OpenOutcome, ReadOnlyCode, ShredPattern, SlideId,
    SlideTransition, SlideshowController, SplitDirection, TransitionEffect, MAX_TRANSITION_SIDE,
};

#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// Store the padded XML verbatim so the archive compression ratio cannot mask
// the transition parser's byte limit.
mod archive {
    use std::io::{Cursor, Write};

    pub type Entries = std::collections::BTreeMap<String, Vec<u8>>;

    pub fn write_archive(entries: &Entries) -> zip::result::ZipResult<Vec<u8>> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, data) in entries {
            zip.start_file(name.as_str(), options)?;
            zip.write_all(data)?;
        }
        Ok(zip.finish()?.into_inner())
    }
}

const FIRST: SlideId = SlideId(fixture::SLIDE_IDS[0]);
const PART: &str = "ppt/slides/slide1.xml";
const RED: [u8; 3] = [255, 0, 0];
const BLUE: [u8; 3] = [0, 0, 255];
const UNTOUCHED: [u8; 3] = [0, 255, 0];

fn playback_midpoint(effect: ComplexTransition) -> ComplexTransitionFrame {
    let mut doc = open(fixture::Fixture::standard().bytes())
        .into_editable()
        .unwrap();
    let transition = SlideTransition::new(TransitionEffect::Complex(effect)).with_duration_ms(800);
    doc.set_slide_transition(FIRST, transition).unwrap();
    let reopened = open(doc.to_bytes().unwrap()).into_editable().unwrap();
    let mut show =
        SlideshowController::from_snapshot(&reopened.snapshot(), FocusTarget::new("deck"));
    show.enter_fullscreen().unwrap();
    show.tick(Duration::from_millis(400));
    let frame = show
        .current_transition_frame()
        .unwrap()
        .complex_frame()
        .unwrap();
    assert_eq!(frame, effect.frame(0.5));
    frame
}

fn render(frame: ComplexTransitionFrame, width: usize, height: usize) -> Vec<[u8; 3]> {
    let len = width * height;
    let mut pixels = vec![UNTOUCHED; len];
    frame
        .render_rgb(
            width,
            height,
            &vec![RED; len],
            &vec![BLUE; len],
            &mut pixels,
        )
        .unwrap();
    assert!(!pixels.contains(&UNTOUCHED));
    pixels
}

#[test]
fn seeded_particles_align_at_shared_pixel_centers_across_resolutions() {
    const W: usize = 48;
    const H: usize = 28;
    for effect in [
        ComplexTransition::Shred {
            pattern: ShredPattern::Strip,
            dir: SplitDirection::In,
        },
        ComplexTransition::Shred {
            pattern: ShredPattern::Rectangle,
            dir: SplitDirection::Out,
        },
        ComplexTransition::Glitter {
            pattern: GlitterPattern::Diamond,
            dir: CardinalDirection::Left,
        },
        ComplexTransition::Glitter {
            pattern: GlitterPattern::Hexagon,
            dir: CardinalDirection::Down,
        },
        ComplexTransition::Honeycomb,
        ComplexTransition::Fracture,
        ComplexTransition::Wind,
    ] {
        let frame = playback_midpoint(effect);
        let preview = render(frame.with_seed(u32::MAX), W, H);
        assert!(preview.iter().any(|[r, _, b]| r > b), "{effect:?}");
        assert!(preview.iter().any(|[r, _, b]| b > r), "{effect:?}");
        assert_ne!(preview, render(frame.with_seed(0), W, H), "{effect:?}");

        // At 3x scale, the middle pixel of each 3x3 patch samples the same
        // slide coordinate. Solid sources isolate particle coverage and light.
        let full = render(frame.with_seed(u32::MAX), 3 * W, 3 * H);
        for (i, pixel) in preview.iter().enumerate() {
            let x = 3 * (i % W) + 1;
            let y = 3 * (i / W) + 1;
            assert_eq!(*pixel, full[y * 3 * W + x], "{effect:?} at {x},{y}");
        }
    }
}

#[test]
fn warp_direction_controls_both_reveal_and_source_coordinates() {
    const SIDE: usize = 17;
    // Encode column, row and slide separately to detect a plain reveal mask.
    let grid = |slide| {
        (0..SIDE * SIDE)
            .map(|i| [(i % SIDE) as u8, (i / SIDE) as u8, slide])
            .collect::<Vec<_>>()
    };
    let outgoing = grid(1);
    let incoming = grid(2);
    let warp = |dir| {
        let mut pixels = vec![UNTOUCHED; SIDE * SIDE];
        playback_midpoint(ComplexTransition::Warp { dir })
            .render_rgb(SIDE, SIDE, &outgoing, &incoming, &mut pixels)
            .unwrap();
        pixels
    };
    let outward = warp(SplitDirection::Out);
    let inward = warp(SplitDirection::In);
    // The midpoint front falls between four and five pixels from the center.
    for (x, y, out_pixel, in_pixel) in [
        (8, 8, [8, 8, 2], [8, 8, 1]),
        (12, 8, [11, 8, 2], [13, 8, 1]),
        (8, 3, [8, 4, 1], [8, 2, 2]),
        (4, 12, [5, 11, 2], [3, 13, 1]),
        (16, 0, [16, 0, 1], [16, 0, 2]),
    ] {
        assert_eq!(outward[y * SIDE + x], out_pixel, "out at {x},{y}");
        assert_eq!(inward[y * SIDE + x], in_pixel, "in at {x},{y}");
    }
}

#[test]
fn side_limit_applies_independently_with_exact_length_buffers() {
    let frame = ComplexTransition::Warp {
        dir: SplitDirection::Out,
    }
    .frame(0.5);
    assert_eq!(MAX_TRANSITION_SIDE, 4096);
    for (w, h) in [(MAX_TRANSITION_SIDE, 1), (1, MAX_TRANSITION_SIDE)] {
        let pixels = render(frame, w, h);
        assert_eq!(&pixels[..1024], &[RED; 1024]);
        assert_eq!(&pixels[1024..3072], &[BLUE; 2048]);
        assert_eq!(&pixels[3072..], &[RED; 1024]);
    }
    let over = MAX_TRANSITION_SIDE + 1;
    for (w, h) in [(over, 1), (1, over), (0, 1), (1, 0)] {
        let source = vec![RED; w * h];
        let mut output = vec![UNTOUCHED; w * h];
        assert_eq!(
            frame.render_rgb(w, h, &source, &source, &mut output),
            Err(InvalidTransitionCanvas)
        );
        assert_eq!(output, vec![UNTOUCHED; w * h]);
    }
    // Reject impossible sides before computing the pixel count.
    let mut pixel = [UNTOUCHED];
    assert_eq!(
        frame.render_rgb(usize::MAX, 2, &[RED], &[BLUE], &mut pixel),
        Err(InvalidTransitionCanvas)
    );
    assert_eq!(pixel, [UNTOUCHED]);
}

#[test]
fn every_buffer_is_checked_before_sampling_or_copying_an_endpoint() {
    for progress in [0.0, 0.5, 1.0] {
        let frame = ComplexTransition::Fracture.frame(progress);
        for n in [5, 7] {
            for (old, new, dest) in [(n, 6, 6), (6, n, 6), (6, 6, n)] {
                let mut output = [UNTOUCHED; 7];
                assert_eq!(
                    frame.render_rgb(
                        3,
                        2,
                        &[RED; 7][..old],
                        &[BLUE; 7][..new],
                        &mut output[..dest]
                    ),
                    Err(InvalidTransitionCanvas),
                    "progress {progress}, lengths {old}/{new}/{dest}"
                );
                assert_eq!(output, [UNTOUCHED; 7]);
            }
        }
    }
}

fn package(block: &str) -> Vec<u8> {
    let mut deck = fixture::Fixture::standard();
    deck.replace(PART, "</p:sld>", &format!("{block}</p:sld>"));
    deck.bytes()
}

fn assert_transition_limit(block: &str, limit: &str) {
    let bytes = package(block);
    let OpenOutcome::ReadOnly(ro) = open(bytes.clone()) else {
        panic!("transition exceeded {limit} but was admitted");
    };
    assert_eq!(ro.original_bytes(), bytes);
    assert!(
        ro.reasons().iter().any(|reason| {
            reason.code == ReadOnlyCode::LimitExceeded && reason.detail.contains("transition XML")
        }),
        "{limit} produced unexpected reasons {:?}",
        ro.reasons()
    );
}

#[test]
fn warp_at_the_block_byte_limit_keeps_its_default_direction() {
    let start =
        r#"<p:transition xmlns:p14="http://schemas.microsoft.com/office/powerpoint/2010/main">"#;
    let end = "<p14:warp/></p:transition>";
    let padding = " ".repeat(128 * 1024 - start.len() - end.len());
    let block = format!("{start}{padding}{end}");
    let doc = open(package(&block)).into_editable().unwrap();
    assert_eq!(
        doc.slide_transition(FIRST).unwrap().unwrap().effect,
        TransitionEffect::Complex(ComplexTransition::Warp {
            dir: SplitDirection::Out
        })
    );
    assert_transition_limit(&format!("{start}{padding} {end}"), "block bytes");
}

#[test]
fn opaque_effects_survive_at_xml_limits_and_fail_closed_one_over() {
    let slide = fixture::Fixture::standard().text(PART);
    let tree = roxmltree::Document::parse(&slide).unwrap();
    let inherited = tree.root_element().namespaces().count();
    for extra in [0, 1] {
        let attributes = (0..32 + extra)
            .map(|i| format!(" a{i}='1'"))
            .collect::<String>();
        let namespaces = (0..64 - inherited + extra)
            .map(|i| format!(" xmlns:n{i}='urn:n{i}'"))
            .collect::<String>();
        let value = "é".repeat(2048) + &"x".repeat(extra);
        for (limit, children) in [
            ("elements", "<p:future/>".repeat(255 + extra)),
            ("attributes", format!("<p:future{attributes}/>")),
            ("namespaces", format!("<p:future{namespaces}/>")),
            (
                "attribute name",
                format!("<p:future {}='1'/>", "a".repeat(4096 + extra)),
            ),
            ("attribute value", format!("<p:future value='{value}'/>")),
            (
                "namespace URI",
                format!("<p:future xmlns:n='urn:{}'/>", "x".repeat(4092 + extra)),
            ),
        ] {
            let block = format!("<p:transition>{children}</p:transition>");
            if extra == 1 {
                assert_transition_limit(&block, limit);
                continue;
            }
            let mut doc = open(package(&block)).into_editable().expect(limit);
            doc.set_slide_hidden(FIRST, true).unwrap();
            let saved = open(doc.to_bytes().unwrap())
                .into_editable()
                .unwrap()
                .snapshot();
            let inventory = saved.transition_inventory();
            assert!(inventory.blocks_group_pass());
            let [gap] = inventory.gaps() else {
                panic!("expected one opaque transition");
            };
            assert_eq!(gap.slide_id, FIRST);
            assert_eq!(gap.raw_xml, block, "{limit}");
        }
    }
}
