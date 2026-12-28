//! D06 (#1141) follows PresentationML direction tokens through a timing edit,
//! save, reopen, preview and playback between two visible slides.

use std::time::Duration;

use fixture::{Fixture, SLIDE_IDS};
use setjoin_presentation_format::{
    basic_transition_variant_catalog, evaluate_transition_keyframes, open, FocusTarget,
    OrdinalDirection, PresentationDocument, SlideId, SlideLayerFrame, SlideshowController,
    SlideshowError, TransitionCapability, TransitionEffect, TransitionFrameDescriptor,
    TransitionLayerKind, TransitionOrientation, TransitionPatternParam,
};

#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// The shared fixture uses the library's private archive writer in unit tests.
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

const TARGET: SlideId = SlideId(SLIDE_IDS[2]);

fn import(effect_xml: &str) -> PresentationDocument {
    let mut deck = Fixture::standard();
    deck.replace(
        "ppt/slides/slide3.xml",
        "</p:sld>",
        &format!(
            r#"<p:transition xmlns:p14="http://schemas.microsoft.com/office/powerpoint/2010/main">{effect_xml}</p:transition></p:sld>"#
        ),
    );
    open(deck.bytes()).into_editable().expect("editable deck")
}

fn frames(family: &str, key: &str, xml: &str) -> [TransitionFrameDescriptor; 5] {
    let mut doc = import(xml);
    let transition = doc.slide_transition(TARGET).unwrap().expect("transition");
    let variant = basic_transition_variant_catalog()
        .into_iter()
        .find(|v| (v.family, v.variant_key) == (family, key))
        .unwrap_or_else(|| panic!("missing {family}/{key}"));
    assert_eq!(transition.effect, variant.effect, "{xml}");
    assert_eq!(variant.thru_blk, key.ends_with("thruBlk"), "{xml}");

    // An explicit duration also makes both sides of a cut observable.
    let edited = transition.with_duration_ms(800);
    doc.set_slide_transition(TARGET, edited.clone()).unwrap();
    let saved = open(doc.to_bytes().unwrap())
        .into_editable()
        .unwrap()
        .snapshot();
    assert_eq!(saved.slides[2].transition.as_ref(), Some(&edited));

    let mut show = SlideshowController::from_snapshot(&saved, FocusTarget::new("deck"));
    let mut preview = show.preview_transition(2).unwrap();
    assert!(show.current_transition_frame().is_none());
    show.enter_fullscreen().unwrap();
    show.next_slide().unwrap();
    // Slide two is hidden, so the first slide supplies the outgoing surface.
    assert_eq!(show.outgoing_slide_id(), Some(SlideId(SLIDE_IDS[0])));
    assert_eq!(show.current_slide_id(), Some(TARGET));

    let samples = [0.0, 0.25, 0.5, 0.75, 1.0].map(|progress| {
        if progress > 0.0 {
            show.tick(Duration::from_millis(200));
            preview.advance_ms(200);
        }
        let frame = show.current_transition_frame().expect("playback frame");
        assert_eq!(frame.progress, progress, "{xml}");
        assert_eq!(frame.layer, TransitionLayerKind::SlideTransition);
        assert_eq!(frame.effect_label, family);
        assert_eq!(frame, preview.frame_descriptor(&edited.effect), "{xml}");
        if !variant.thru_blk {
            assert_eq!(frame.black_backdrop_opacity, 0.0, "{xml}");
            if family != "none" && family != "cut" {
                assert_eq!(frame.outgoing.visible, progress < 1.0, "{xml}");
                assert_eq!(frame.incoming.visible, progress > 0.0, "{xml}");
            }
        }
        frame
    });
    assert_eq!(
        [samples[0], samples[2], samples[4]],
        evaluate_transition_keyframes(&edited.effect)
    );
    assert_eq!(show.outgoing_slide_id(), None);
    assert!(!samples[4].outgoing.visible);
    assert!(samples[4].incoming.visible);
    assert_eq!(samples[4].incoming.opacity, 1.0);
    samples
}

fn offset(layer: SlideLayerFrame) -> (f64, f64) {
    (layer.offset_x, layer.offset_y)
}

fn clip(layer: SlideLayerFrame) -> [f64; 4] {
    let r = layer.clip_rect;
    [r.x, r.y, r.width, r.height]
}

#[test]
fn push_and_wipe_share_a_leading_edge_but_only_push_moves_the_slides() {
    for (dir, dx, dy, quarter_clip) in [
        ("l", -1.0, 0.0, [0.75, 0.0, 0.25, 1.0]),
        ("r", 1.0, 0.0, [0.0, 0.0, 0.25, 1.0]),
        ("u", 0.0, -1.0, [0.0, 0.75, 1.0, 0.25]),
        ("d", 0.0, 1.0, [0.0, 0.0, 1.0, 0.25]),
    ] {
        let push = frames("push", dir, &format!(r#"<p:push dir="{dir}"/>"#));
        let wipe = frames("wipe", dir, &format!(r#"<p:wipe dir="{dir}"/>"#));
        assert_eq!(clip(wipe[1].incoming), quarter_clip, "{dir}");
        for (p, w) in push.into_iter().zip(wipe) {
            let t = p.progress;
            assert_eq!(offset(p.outgoing), (dx * t, dy * t));
            assert_eq!(offset(p.incoming), (dx * (t - 1.0), dy * (t - 1.0)));
            assert!(p.outgoing.clip_rect.is_full() && p.incoming.clip_rect.is_full());
            assert_eq!(offset(w.outgoing), (0.0, 0.0));
            assert_eq!(offset(w.incoming), (0.0, 0.0));
            assert!(w.incoming.z_index > w.outgoing.z_index);
            let rect = w.incoming.clip_rect;
            assert_eq!(rect.width * rect.height, t);
        }
    }
}

#[test]
fn cover_and_pull_move_opposite_layers_in_all_eight_directions() {
    for (dir, dx, dy) in [
        ("l", -1.0, 0.0),
        ("r", 1.0, 0.0),
        ("u", 0.0, -1.0),
        ("d", 0.0, 1.0),
        ("lu", -1.0, -1.0),
        ("ru", 1.0, -1.0),
        ("ld", -1.0, 1.0),
        ("rd", 1.0, 1.0),
    ] {
        let cover = frames("cover", dir, &format!(r#"<p:cover dir="{dir}"/>"#));
        let pull = frames("uncover", dir, &format!(r#"<p:pull dir="{dir}"/>"#));
        for (c, p) in cover.into_iter().zip(pull) {
            assert!(c.incoming.z_index > c.outgoing.z_index);
            assert!(p.outgoing.z_index > p.incoming.z_index);
            assert_eq!(offset(c.outgoing), (0.0, 0.0));
            assert_eq!(offset(p.incoming), (0.0, 0.0));
            let t = c.progress;
            assert_eq!(
                offset(c.incoming),
                (dx * (t - 1.0), dy * (t - 1.0)),
                "{dir}"
            );
            assert_eq!(offset(p.outgoing), (dx * t, dy * t), "{dir}");
        }
    }
}

#[test]
fn split_in_reverses_the_centered_clip_on_the_other_layer() {
    for (axis, quarter_clip) in [
        ("horz", [0.0, 0.375, 1.0, 0.25]),
        ("vert", [0.375, 0.0, 0.25, 1.0]),
    ] {
        let split = |dir: &str| {
            frames(
                "split",
                &format!("{axis}-{dir}"),
                &format!(r#"<p:split orient="{axis}" dir="{dir}"/>"#),
            )
        };
        let expanding = split("out");
        assert_eq!(clip(expanding[1].incoming), quarter_clip);
        for (outward, inward) in expanding.into_iter().zip(split("in").into_iter().rev()) {
            assert!(outward.incoming.z_index > outward.outgoing.z_index);
            assert!(inward.outgoing.z_index > inward.incoming.z_index);
            assert!(outward.outgoing.clip_rect.is_full());
            assert!(inward.incoming.clip_rect.is_full());
            assert_eq!(outward.incoming.clip_rect, inward.outgoing.clip_rect);
        }
    }
}

#[test]
fn none_switches_immediately_cut_switches_at_midpoint_and_fade_blends() {
    let none = frames("none", "none", "");
    assert!(none
        .iter()
        .all(|f| !f.outgoing.visible && f.incoming.visible));
    let cut = frames("cut", "default", "<p:cut/>");
    assert!(cut[1].outgoing.visible && !cut[1].incoming.visible);
    assert!(!cut[2].outgoing.visible && cut[2].incoming.visible);
    let black = frames("cut", "thruBlk", r#"<p:cut thruBlk="1"/>"#);
    assert_eq!(black[2].black_backdrop_opacity, 1.0);
    assert!(!black[2].outgoing.visible && !black[2].incoming.visible);
    for f in frames("fade", "smooth", "<p:fade/>") {
        assert_eq!(f.outgoing.opacity, 1.0);
        assert_eq!(f.incoming.opacity, f.progress);
        assert!(f.incoming.z_index > f.outgoing.z_index);
    }
    assert_fade_through_black(frames("fade", "thruBlk", r#"<p:fade thruBlk="1"/>"#));
}

fn assert_fade_through_black(sequence: [TransitionFrameDescriptor; 5]) {
    assert!(sequence.iter().all(|f| f.black_backdrop_opacity == 1.0));
    assert_eq!(sequence[1].outgoing.opacity, 0.5);
    assert!(!sequence[1].incoming.visible);
    assert!(!sequence[2].outgoing.visible && !sequence[2].incoming.visible);
    assert!(!sequence[3].outgoing.visible);
    assert_eq!(sequence[3].incoming.opacity, 0.5);
}

#[test]
fn reveal_drift_survives_both_directions_and_the_black_interval() {
    for (dir, sign) in [("l", -1.0), ("r", 1.0)] {
        let reveal = frames("reveal", dir, &format!(r#"<p14:reveal dir="{dir}"/>"#));
        let mid = reveal[2];
        assert!(mid.outgoing.offset_x * sign > 0.0);
        assert_eq!(mid.outgoing.opacity, 0.5);
        assert!(mid.outgoing.z_index > mid.incoming.z_index);
        assert_eq!(offset(mid.incoming), (0.0, 0.0));
        assert_eq!(mid.incoming.opacity, 1.0);

        let black = frames(
            "reveal",
            &format!("{dir}-thruBlk"),
            &format!(r#"<p14:reveal dir="{dir}" thruBlk="1"/>"#),
        );
        assert!(black[1].outgoing.offset_x * sign > 0.0);
        assert!(black[3].incoming.offset_x * sign < 0.0);
        assert_fade_through_black(black);
    }
}

#[test]
fn pattern_frames_keep_the_imported_axis_or_corner() {
    let dissolve = frames("dissolve", "default", "<p:dissolve/>");
    assert!(dissolve[2].uses_pattern_mask);
    assert_eq!(dissolve[2].pattern_param, None);
    for family in ["blinds", "checker", "comb", "randomBar"] {
        for (dir, axis) in [
            ("horz", TransitionOrientation::Horizontal),
            ("vert", TransitionOrientation::Vertical),
        ] {
            let xml = format!(r#"<p:{family} dir="{dir}"/>"#);
            let mid = frames(family, dir, &xml)[2];
            assert!(mid.uses_pattern_mask);
            assert_eq!(
                mid.pattern_param,
                Some(TransitionPatternParam::Orientation(axis))
            );
        }
    }
    for (dir, corner) in [
        ("lu", OrdinalDirection::LeftUp),
        ("ru", OrdinalDirection::RightUp),
        ("ld", OrdinalDirection::LeftDown),
        ("rd", OrdinalDirection::RightDown),
    ] {
        let mid = frames("strips", dir, &format!(r#"<p:strips dir="{dir}"/>"#))[2];
        assert!(mid.uses_pattern_mask);
        assert_eq!(
            mid.pattern_param,
            Some(TransitionPatternParam::Corner(corner))
        );
    }
}

#[test]
fn directions_from_the_wrong_family_are_preserved_and_block_playback() {
    for xml in [
        r#"<p:push dir="lu"/>"#,
        r#"<p:strips dir="l"/>"#,
        r#"<p:split dir="u"/>"#,
        r#"<p14:reveal dir="d"/>"#,
    ] {
        let doc = import(xml);
        let transition = doc.slide_transition(TARGET).unwrap().unwrap();
        assert!(
            matches!(transition.effect, TransitionEffect::Unknown { raw_xml, .. } if raw_xml.contains(xml))
        );
        let mut show =
            SlideshowController::from_snapshot(&doc.snapshot(), FocusTarget::new("deck"));
        let error = SlideshowError::UnsupportedCapability {
            index: 2,
            effect: "unknown",
            required: TransitionCapability::Unsupported,
        };
        assert_eq!(show.preview_transition(2).unwrap_err(), error);
        assert_eq!(show.enter_fullscreen().unwrap_err(), error);
        assert!(!show.is_presenting());
        assert!(show.current_transition_frame().is_none());
    }
}
