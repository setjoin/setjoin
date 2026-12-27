//! Package tests reuse the crate's in-memory synthetic PPTX.
use super::*;
use crate::tests::{editable, entries_of, fixture::Fixture, standard_deck};
use crate::{
    open, FocusTarget, ReadOnlyCode, SlideId, SlideTransition, SlideshowController,
    TransitionEffect,
};
use std::time::Duration;

const PART: &str = "ppt/slides/slide1.xml";
const FIRST: SlideId = SlideId(256);

fn sequence(trigger: u32) -> AnimationTimeline {
    let first = AnimationStep {
        target: ObjectId(2),
        effect: AnimationEffect::MotionPath(MotionPath::parse("M 0 0 L .1 .9 L 1 1").unwrap()),
        start: AnimationStartMode::OnShapeClick(ObjectId(trigger)),
        delay_ms: 30,
        duration_ms: 200,
        repeat_count: 2,
    };
    let second = AnimationStep {
        target: ObjectId(3),
        effect: AnimationEffect::FadeOut,
        start: AnimationStartMode::OnClick,
        ..first.clone()
    };
    AnimationTimeline::new(vec![first, second]).unwrap()
}

#[test]
fn package_edits_keep_slide_and_shape_identity_history_and_transition_order() {
    let mut doc = standard_deck();
    let animations = sequence(4);
    let original = entries_of(&doc);
    assert!(doc.slide_animations(SlideId(99)).is_err());
    assert!(doc
        .set_slide_animations(SlideId(99), animations.clone())
        .is_err());
    assert!(doc.set_slide_animations(FIRST, sequence(99)).is_err());
    assert_eq!(entries_of(&doc), original);
    assert_eq!(doc.revision(), 0);
    doc.set_slide_animations(FIRST, animations.clone()).unwrap();
    doc.set_slide_animations(FIRST, animations.clone()).unwrap();
    assert_eq!(doc.revision(), 1);
    let transition =
        SlideTransition::new(TransitionEffect::Fade { thru_blk: false }).with_duration_ms(50);
    doc.set_slide_transition(FIRST, transition.clone()).unwrap();
    let edited = entries_of(&doc);
    let slide = std::str::from_utf8(&edited[PART]).unwrap();
    assert!(slide.find("<p:transition").unwrap() < slide.find("<p:timing").unwrap());
    assert!(slide.contains(&animations.to_xml()));
    assert_eq!(doc.slide_animations(FIRST).unwrap(), animations);
    assert!(doc.undo());
    assert_eq!(doc.slide_transition(FIRST).unwrap(), None);
    assert!(doc.undo());
    assert_eq!(entries_of(&doc), original);
    assert!(doc.redo());
    assert!(doc.redo());
    assert_eq!(entries_of(&doc), edited);
    doc.clear_slide_transition(FIRST).unwrap();
    assert_eq!(doc.apply_transition_to_all(transition).unwrap(), 4);
    doc.set_paragraph_text(FIRST, ObjectId(2), 0, "edited")
        .unwrap();
    let copy = doc.duplicate_slide(FIRST).unwrap();
    doc.set_slide_animations(copy, AnimationTimeline::default())
        .unwrap();
    assert!(doc.slide_animations(copy).unwrap().steps().is_empty());
    assert!(doc.undo());
    assert_eq!(doc.slide_animations(copy).unwrap(), animations);
    let bytes = doc.to_bytes().unwrap();
    let reopened = editable(bytes.clone());
    assert_eq!(reopened.to_bytes().unwrap(), bytes);
    let snapshot = reopened.snapshot();
    assert_eq!(snapshot.slides[0].animations, animations);
    assert_eq!(snapshot.slides[1].animations, animations);
    let mut show = SlideshowController::from_snapshot(&snapshot, FocusTarget::new("test"));
    show.enter_fullscreen().unwrap();
    assert!(show.fire_trigger(ObjectId(4)));
    show.tick(Duration::from_millis(30));
    assert_eq!(show.animations().starts()[0].slide, FIRST);
    show.next_slide().unwrap();
    assert!(show.fire_trigger(ObjectId(4)));
    show.tick(Duration::from_millis(30));
    assert_eq!(show.animations().starts()[0].slide, copy);
    show.previous_slide().unwrap();
    assert!(show.animations().trigger_armed(ObjectId(4)));
    assert!(show.animations().starts().is_empty());
}

#[test]
fn update_splices_only_managed_xml_and_bad_targets_are_read_only() {
    let mut fixture = Fixture::standard();
    let extension = r#"<p:extLst><p:ext uri="urn:unknown"><v:data xmlns:v="urn:test" n="&#49;"/></p:ext></p:extLst>"#;
    let timeline = sequence(4);
    let timing = timeline
        .to_xml()
        .replace("</p:timing>", &format!("{extension}</p:timing>"));
    fixture.replace(PART, "</p:sld>", &format!("{timing}</p:sld>"));
    let mut doc = editable(fixture.bytes());
    let mut changed = timeline.clone();
    changed.reorder(0, 1).unwrap();
    doc.set_slide_animations(FIRST, changed.clone()).unwrap();
    let saved = entries_of(&doc);
    let slide = std::str::from_utf8(&saved[PART]).unwrap();
    assert!(slide.contains(extension));
    assert_eq!(doc.slide_animations(FIRST).unwrap(), changed);
    doc.set_slide_animations(FIRST, AnimationTimeline::default())
        .unwrap();
    assert!(std::str::from_utf8(&entries_of(&doc)[PART])
        .unwrap()
        .contains(extension));
    for bad in [
        sequence(999).to_xml(),
        timing.replace("spid=\"2\"", "spid=\"1\""),
        timing.repeat(2),
    ] {
        let mut broken = Fixture::standard();
        broken.replace(PART, "</p:sld>", &format!("{bad}</p:sld>"));
        let bytes = broken.bytes();
        let ro = open(bytes.clone()).into_read_only().unwrap();
        assert!(ro.has_code(ReadOnlyCode::UnsupportedSlide));
        assert_eq!(ro.original_bytes(), bytes);
    }
}

#[test]
fn spatial_and_complex_transitions_keep_trigger_groups_on_reopen() {
    use crate::{
        CardinalDirection, ComplexTransition, SlideshowDeck, SpatialTransition, SplitDirection,
        TransitionCapabilities,
    };
    let mut doc = standard_deck();
    let timeline = sequence(4);
    doc.set_slide_animations(FIRST, timeline.clone()).unwrap();
    let pan = SlideTransition::new(TransitionEffect::Spatial(SpatialTransition::Pan(
        CardinalDirection::Left,
    )))
    .with_duration_ms(100);
    doc.set_slide_transition(FIRST, pan.clone()).unwrap();
    let copy = doc.duplicate_slide(FIRST).unwrap();
    let warp = SlideTransition::new(TransitionEffect::Complex(ComplexTransition::Warp {
        dir: SplitDirection::Out,
    }))
    .with_duration_ms(100);
    doc.set_slide_transition(copy, warp.clone()).unwrap();
    let reopened = editable(doc.to_bytes().unwrap());
    let snapshot = reopened.snapshot();
    let entries = entries_of(&reopened);
    for (slide, expected) in snapshot.slides.iter().zip([pan, warp]) {
        assert_eq!(slide.animations, timeline);
        assert_eq!(slide.transition.as_ref(), Some(&expected));
        let xml = std::str::from_utf8(&entries[&slide.part]).unwrap();
        assert!(xml.find("<p:transition").unwrap() < xml.find("<p:timing").unwrap());
    }
    let mut show = SlideshowController::with_transition_capabilities(
        SlideshowDeck::from_snapshot(&snapshot),
        FocusTarget::new("slides"),
        TransitionCapabilities {
            perspective_3d: true,
            separate_background: true,
        },
    );
    show.enter_fullscreen().unwrap();
    for id in [FIRST, copy] {
        assert_eq!(show.current_slide_id(), Some(id));
        assert!(show.fire_trigger(ObjectId(4)));
        show.tick(Duration::from_micros(29_500));
        assert!(!show.manual_click().unwrap().transition_events.is_empty());
        show.tick(Duration::from_micros(500));
        assert_eq!(show.animations().starts().len(), 1);
        assert_eq!(show.animations().starts()[0].slide, id);
        assert!(!show.fire_trigger(ObjectId(4)));
        assert!(show.manual_click().unwrap().transition_events.is_empty());
        show.tick(Duration::from_millis(30));
        assert_eq!(show.animations().starts().len(), 2);
        show.manual_click().unwrap();
    }
    show.exit_fullscreen().unwrap();
    assert!(show.animations().current_index().is_none());
    assert!(show.outgoing_slide_id().is_none());
}
