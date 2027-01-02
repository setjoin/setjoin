//! D12 synthetic animation, XML and deterministic session checks.
#![forbid(unsafe_code)]

use proptest::{prelude::*, test_runner::RngSeed};
use setjoin_presentation_format::animation::*;
use setjoin_presentation_format::{
    open, Bounds, DisplayEvent, DisplayId, FocusTarget, ObjectId, ObjectMeta, ObjectRegistry,
    ReadOnlyCode, ShapeFill, ShapeGeometry, ShapeObject, SlideId, SlideObject, SlideTransition,
    SlideshowController, SlideshowDeck, SlideshowSlide, TransitionEffect, TransitionEvent,
};
use std::time::Duration;

use AnimationEffect as Effect;
use AnimationStartMode::*;

const TRIGGER: ObjectId = ObjectId(4);
const FIRST: SlideId = SlideId(256);
const SECRET: &str = "SYNTHETIC-PRIVATE-NOTES";
const PM: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";

// Reuse the synthetic slide and part graph from the unit tests. The integration
// target supplies its own ZIP writer because the library archive module is private.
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

fn package_with_timing(xml: &str) -> Vec<u8> {
    let mut deck = fixture::Fixture::standard();
    deck.replace(
        "ppt/slides/slide1.xml",
        "</p:sld>",
        &format!("{xml}</p:sld>"),
    );
    deck.bytes()
}

fn assert_refused(xml: &str, expected: AnimationError) {
    assert_eq!(TimingXml::parse(xml).unwrap_err(), expected, "{xml}");
    let original = package_with_timing(xml);
    let read_only = open(original.clone())
        .into_read_only()
        .expect("unsupported timing must be read-only");
    assert!(read_only.has_code(ReadOnlyCode::UnsupportedSlide));
    assert!(read_only
        .reasons()
        .iter()
        .any(|reason| reason.detail.contains(&expected.to_string())));
    assert_eq!(read_only.original_bytes(), original);
}

fn step(target: u32, effect: Effect, start: AnimationStartMode, delay_ms: u32) -> AnimationStep {
    AnimationStep {
        target: ObjectId(target),
        effect,
        start,
        delay_ms,
        duration_ms: 200,
        repeat_count: 1,
    }
}

fn path() -> Effect {
    Effect::MotionPath(MotionPath::parse("M0,0 C0 1 1 1 1 0 E").unwrap())
}

fn timeline() -> AnimationTimeline {
    AnimationTimeline::new(vec![
        step(2, Effect::Fade, OnClick, 20),
        AnimationStep {
            repeat_count: 3,
            ..step(3, path(), WithPrevious, 10)
        },
        step(2, Effect::FadeOut, AfterPrevious, 50),
        step(3, Effect::Spin, OnShapeClick(TRIGGER), 15),
        step(2, Effect::Pulse, WithPrevious, 0),
        step(3, Effect::Disappear, OnClick, 0),
    ])
    .unwrap()
}

#[test]
fn edits_validate_targets_and_are_atomic() {
    let mut registry = ObjectRegistry::new(FIRST);
    let mut seq = AnimationTimeline::default();
    let a = step(2, Effect::Zoom, OnShapeClick(TRIGGER), 1);
    assert!(seq.insert(1, a.clone()).is_err());
    seq.insert(0, a.clone()).unwrap();
    for id in [2, 4] {
        assert_eq!(
            seq.validate_objects(&registry),
            Err(AnimationError::UnknownObject(ObjectId(id)))
        );
        registry
            .insert_object(SlideObject::Shape(ShapeObject::new(
                ObjectMeta::new(ObjectId(id), "slide object").with_orders(id, id),
                ShapeGeometry::Rectangle,
                Bounds::new(0, 0, 100, 100).unwrap(),
                ShapeFill::None,
                "public",
            )))
            .unwrap();
    }
    seq.validate_objects(&registry).unwrap();
    let b = step(4, Effect::FlyIn, OnClick, 0);
    seq.insert(0, b.clone()).unwrap();
    seq.reorder(1, 0).unwrap();
    assert_eq!(seq.steps(), [a.clone(), b.clone()]);
    let before = seq.clone();
    assert!(seq.reorder(0, 2).is_err());
    assert!(seq.reorder(2, 0).is_err());
    assert!(seq.remove(2).is_err());
    assert!(seq.replace(2, b.clone()).is_err());
    for bad in [
        AnimationStep {
            target: ObjectId(0),
            ..a.clone()
        },
        AnimationStep {
            start: OnShapeClick(ObjectId(0)),
            ..a.clone()
        },
        AnimationStep {
            delay_ms: MAX_DELAY_MS + 1,
            ..a.clone()
        },
        AnimationStep {
            duration_ms: MAX_DURATION_MS + 1,
            ..a.clone()
        },
        AnimationStep {
            duration_ms: 0,
            ..a.clone()
        },
        AnimationStep {
            repeat_count: 0,
            ..a.clone()
        },
        AnimationStep {
            repeat_count: MAX_REPEAT_COUNT + 1,
            ..a.clone()
        },
    ] {
        assert!(seq.replace(0, bad.clone()).is_err());
        assert!(seq.insert(0, bad).is_err());
    }
    assert_eq!(before, seq);
    assert_eq!(seq.remove(0).unwrap(), a);
    seq.replace(0, a.clone()).unwrap();
    assert_eq!(seq.steps(), std::slice::from_ref(&a));
    let mut full = AnimationTimeline::new(vec![a.clone(); MAX_ANIMATION_STEPS]).unwrap();
    assert!(full.insert(0, a.clone()).is_err());
    assert!(AnimationTimeline::new(vec![a; MAX_ANIMATION_STEPS + 1]).is_err());
    assert_eq!(TimingXml::parse(&full.to_xml()).unwrap().timeline, full);
}

#[test]
fn split_build_keeps_cloned_trigger_and_target_after_ungrouping() {
    let mut registry = ObjectRegistry::new(FIRST);
    let mut add_shape = |name: &str| {
        let shape = ShapeObject::new(
            registry.mint_meta(name).unwrap(),
            ShapeGeometry::Rectangle,
            Bounds::new(0, 0, 100, 100).unwrap(),
            ShapeFill::None,
            name,
        );
        registry.insert_object(SlideObject::Shape(shape)).unwrap()
    };
    let button = add_shape("Button");
    let label = add_shape("Label");
    let group = registry.group_objects(&[button, label]).unwrap();
    let copy = setjoin_presentation_format::duplicate_slide_objects(&mut registry, &[group])
        .unwrap()
        .id_map;
    let copied_button = copy[&button];
    let copied_label = copy[&label];
    let mut timeline = AnimationTimeline::new(vec![
        step(label.0, Effect::Appear, OnShapeClick(button), 0),
        step(copied_label.0, Effect::Fade, WithPrevious, 5),
        step(copied_label.0, Effect::Spin, AfterPrevious, 7),
        step(button.0, Effect::Pulse, OnClick, 0),
    ])
    .unwrap();
    registry.ungroup_object(copy[&group]).unwrap();
    let mut head = timeline.steps()[1].clone();
    head.start = OnShapeClick(copied_button);
    timeline.replace(1, head).unwrap();

    let reopened = TimingXml::parse(&timeline.to_xml()).unwrap().timeline;
    assert_eq!(reopened, timeline);
    reopened.validate_objects(&registry).unwrap();
    let mut player = AnimationPlayer::new(vec![(FIRST, reopened)]);
    assert!(player.fire_trigger(button));
    player.tick(500);
    assert_eq!(player.starts().len(), 1);
    assert!(player.awaiting_entrance(copied_label));
    assert!(player.fire_trigger(copied_button));
    player.tick(212);
    assert!(player.advance_click());
    let starts: Vec<_> = player
        .starts()
        .iter()
        .map(|event| (event.target, event.started_ms))
        .collect();
    assert_eq!(
        starts,
        [
            (label, 0),
            (copied_label, 505),
            (copied_label, 712),
            (button, 712)
        ]
    );
}

#[test]
fn normalized_path_interpolation_and_strict_grammar() {
    let p = MotionPath::parse("M 0 0 L1,0 L1 1 Z E").unwrap();
    assert_eq!(p.sample(0.5), MotionPoint { x: 1., y: 0.5 });
    assert_eq!(p.sample(f64::NAN), p.sample(0.));
    assert_eq!(p.sample(0.), p.sample(2.));
    let curve = MotionPath::parse("M0 0 C0 1, 1 1,1 0").unwrap();
    assert_eq!(curve.sample(0.5), MotionPoint { x: 0.5, y: 0.75 });
    assert_eq!(curve.sample(1.), MotionPoint { x: 1., y: 0. });
    for invalid in [
        "",
        "M0 0",
        "L0 0",
        "M0 0 Z",
        "M0 0 L1",
        "M0 0L1 1ZZ",
        "M0 0L1 1ZL0 0",
        "M0 0 M1 1",
        "M0 0C0 1 0 1",
        "M0 0 L1.0001 0",
        "M-1 0L1 1",
        "M0 0LNaN 0",
        "M0 0L1e3 1",
        "M0 0Q1 1",
        "M0 0L1 1 E !",
        "M0 0L1 1\"/>",
        "M0 0L1 1🦀",
        "M0 0L1,,1",
        "M0 0L1 1\u{c}",
        "M0 0L1.0.1 0",
    ] {
        assert!(MotionPath::parse(invalid).is_err(), "{invalid:?}");
    }
    let max = format!("M0 0{}", " L.2 .4".repeat(MAX_PATH_SEGMENTS));
    assert!(MotionPath::parse(&max).is_ok());
    assert!(MotionPath::parse(&(max + "Z")).is_err());
    assert!(MotionPath::parse(&" ".repeat(MAX_PATH_BYTES + 1)).is_err());
}

#[test]
fn coarse_ticks_dispatch_exact_boundaries_with_repeats_and_independent_inputs() {
    let mut player = AnimationPlayer::new(vec![(FIRST, timeline())]);
    player.tick(1000);
    assert!(player.starts().is_empty());
    assert!(!player.fire_trigger(ObjectId(3)));
    assert!(player.advance_click());
    player.tick(19);
    assert!(player.awaiting_entrance(ObjectId(2)));
    assert!(!player.awaiting_entrance(ObjectId(3)));
    assert!(player.starts().is_empty());
    player.tick(1);
    assert!(!player.awaiting_entrance(ObjectId(2)));
    assert_eq!(player.starts().len(), 1);
    assert!(player.fire_trigger(TRIGGER));
    assert!(!player.trigger_armed(TRIGGER));
    assert!(!player.fire_trigger(TRIGGER));
    player.tick(10);
    assert_eq!(player.active_frames().len(), 2);
    player.tick(300);
    let frames = player.active_frames();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].iteration, 2);
    assert_eq!(
        frames[0].value,
        AnimationValue::Position(MotionPoint { x: 0.5, y: 0.75 })
    );
    player.tick(350);
    assert!(player.advance_click());
    assert!(!player.advance_click());
    let expected = [
        (0, 2, 1020),
        (1, 3, 1030),
        (3, 3, 1035),
        (4, 2, 1035),
        (2, 2, 1680),
        (5, 3, 1680),
    ];
    assert_eq!(player.starts().len(), expected.len());
    for (event, (index, target, at)) in player.starts().iter().zip(expected) {
        assert_eq!(
            (event.slide, event.step, event.target),
            (FIRST, index, ObjectId(target))
        );
        assert_eq!((event.scheduled_ms, event.started_ms), (at, at));
        assert!(event.within_tolerance(at + 100));
        assert!(event.within_tolerance(at - 100));
        assert!(!event.within_tolerance(at + 101));
        assert!(!event.within_tolerance(at - 101));
    }
    player.tick(u64::MAX);
    assert!(player.active_frames().is_empty());
    assert_eq!(
        player.render_frames()[5].value,
        AnimationValue::Opacity(0.0)
    );
    assert_eq!(player.starts().len(), 6);
    player.jump_to_slide(0).unwrap();
    player.tick(u64::MAX - 30);
    assert!(!player.advance_click());
    player.tick(30);
    assert!(!player.fire_trigger(TRIGGER));
    assert!(player.trigger_armed(TRIGGER));
    assert!(player.starts().is_empty());
}

#[test]
fn pause_resume_and_replay_do_not_leak_consumed_or_pending_groups() {
    let automatic = AnimationTimeline::new(vec![
        step(2, Effect::Appear, AfterPrevious, 0),
        step(3, Effect::Spin, WithPrevious, 0),
        step(2, Effect::FlyOut, AfterPrevious, 5),
    ])
    .unwrap();
    let mut p = AnimationPlayer::new(vec![(FIRST, timeline()), (SlideId(257), automatic)]);
    assert!(p.advance_click());
    p.tick(25);
    assert!(p.fire_trigger(TRIGGER));
    p.pause();
    p.tick(3000);
    assert!(p.is_paused());
    assert_eq!(p.elapsed_ms(), 25);
    assert!(p.active_frames().is_empty());
    assert!(!p.advance_click());
    assert!(!p.fire_trigger(TRIGGER));
    p.resume();
    assert_eq!(p.active_frames().len(), 1);
    p.tick(15);
    assert_eq!(p.starts().len(), 4);
    assert!(p.jump_to_slide(2).is_err());
    assert_eq!(p.elapsed_ms(), 40);
    p.jump_to_slide(1).unwrap();
    assert_eq!(p.active_frames().len(), 2);
    assert!(!p.trigger_armed(TRIGGER));
    p.tick(1000);
    assert_eq!(p.starts()[2].started_ms, 205);
    p.pause();
    p.jump_to_slide(0).unwrap();
    assert!(!p.is_paused());
    assert!(p.trigger_armed(TRIGGER));
    assert!(p.starts().is_empty());
    p.tick(1000);
    assert!(p.starts().is_empty());
    assert!(p.fire_trigger(TRIGGER));
    p.cancel();
    assert!(!p.awaiting_entrance(ObjectId(2)));
    p.resume();
    p.pause();
    p.tick(u64::MAX);
    assert_eq!(p.current_index(), None);
    assert!(!p.fire_trigger(TRIGGER));
    assert!(p.starts().is_empty());
    assert!(p.active_frames().is_empty());
    p.jump_to_slide(0).unwrap();
    assert!(p.trigger_armed(TRIGGER));
    assert!(AnimationPlayer::new(vec![]).jump_to_slide(0).is_err());
}

#[test]
fn all_classes_and_interleaved_triggers_round_trip_as_presentationml() {
    let effects = [
        Effect::Appear,
        Effect::Fade,
        Effect::FlyIn,
        Effect::Zoom,
        Effect::Spin,
        Effect::GrowShrink,
        Effect::Pulse,
        Effect::ColorChange([0x03, 0xBF, 0xA1]),
        Effect::Disappear,
        Effect::FadeOut,
        Effect::FlyOut,
        path(),
    ];
    let mut steps = vec![];
    for (i, effect) in effects.into_iter().enumerate() {
        let class = match i {
            0..=3 => AnimationClass::Entrance,
            4..=7 => AnimationClass::Emphasis,
            8..=10 => AnimationClass::Exit,
            _ => AnimationClass::MotionPath,
        };
        assert_eq!(effect.class(), class);
        steps.push(step(
            2 + i as u32 % 2,
            effect,
            [OnClick, WithPrevious, AfterPrevious, OnShapeClick(TRIGGER)][i % 4],
            i as u32,
        ));
    }
    steps[3].repeat_count = MAX_REPEAT_COUNT;
    steps[3].delay_ms = MAX_DELAY_MS;
    steps[3].duration_ms = MAX_DURATION_MS;
    let mut timeline = AnimationTimeline::new(steps).unwrap();
    let xml = timeline.to_xml();
    assert_eq!(xml, timeline.to_xml());
    for token in [
        "<p:tnLst>",
        "<p:seq ",
        "presetClass=\"entr\"",
        "presetClass=\"emph\"",
        "presetClass=\"exit\"",
        "presetClass=\"path\"",
        "<p:animMotion origin=\"layout\" path=\"M0,0 C0 1 1 1 1 0 E\"",
        "evt=\"onClick\" delay=\"0\"><p:tgtEl><p:spTgt spid=\"4\"",
        "repeatCount=\"100000\"",
        "val=\"03BFA1\"",
    ] {
        assert!(xml.contains(token), "{token}");
    }
    let parsed = TimingXml::parse(&xml).unwrap();
    assert_eq!(parsed.timeline, timeline);
    assert_eq!(parsed.with_timeline(&timeline).unwrap(), xml);
    timeline.reorder(0, 10).unwrap();
    let edited = parsed.with_timeline(&timeline).unwrap();
    assert_eq!(TimingXml::parse(&edited).unwrap().timeline, timeline);
}

#[test]
fn foreign_nodes_are_inert_and_unknown_behavior_is_never_overwritten() {
    let ext = r#"<p:extLst><p:ext uri="urn:vendor"><v:data xmlns:v="urn:test" keep="&#38;"><p:cTn id="5" presetClass="entr"/></v:data></p:ext></p:extLst>"#;
    let base = timeline().to_xml();
    let xml = base
        .replace("</p:tnLst>", &format!("{ext}</p:tnLst>"))
        .replace("</p:timing>", &format!("{ext}</p:timing>"));
    let parsed = TimingXml::parse(&xml).unwrap();
    assert_eq!(parsed.timeline, timeline());
    let edited = parsed.with_timeline(&AnimationTimeline::default()).unwrap();
    assert_eq!(edited.matches(ext).count(), 2);
    let between = base.replacen("</p:seq>", &format!("</p:seq>{ext}"), 1);
    let source = TimingXml::parse(&between).unwrap();
    let mut reordered = source.timeline.clone();
    reordered.reorder(1, 3).unwrap();
    let preserved = source.with_timeline(&reordered).unwrap();
    assert!(preserved.contains(ext));
    assert_eq!(TimingXml::parse(&preserved).unwrap().timeline, reordered);
    let nested = base.replacen("<p:animRot ", "<p:animRot extra=\"keep\" ", 1);
    let parsed = TimingXml::parse(&nested).unwrap();
    assert_eq!(parsed.with_timeline(&timeline()).unwrap(), nested);
    assert_eq!(
        parsed.with_timeline(&AnimationTimeline::default()),
        Err(AnimationError::UnsupportedTiming)
    );
    let aliased = base
        .replace("xmlns:p=", "xmlns:x=")
        .replace("<p:", "<x:")
        .replace("</p:", "</x:");
    let original = TimingXml::parse(&aliased).unwrap();
    assert_eq!(original.timeline, timeline());
    assert!(original
        .with_timeline(&AnimationTimeline::default())
        .is_ok());
}

#[test]
fn malformed_and_excessive_trees_fail_closed() {
    let xml = timeline().to_xml();
    for bad in [
        "<broken".to_string(),
        "<other/>".to_string(),
        format!(r#"<p:timing xmlns:p="{PM}"/>"#),
        format!(r#"<p:timing xmlns:p="{PM}"><p:tnLst/></p:timing>"#),
        xml.replace("repeatCount=\"1000\"", "repeatCount=\"1500\""),
        xml.replace("repeatCount=\"1000\"", "repeatCount=\"indefinite\""),
        xml.replace("delay=\"20\"", "delay=\"-1\""),
        xml.replace("id=\"5\"", "id=\"2\""),
        xml.replace("spid=\"3\"", "spid=\"0\""),
        xml.replace("dur=\"200\"", "dur=\"0\""),
        xml.replace("evt=\"onClick\"", "evt=\"onMouseOver\""),
        xml.replace("nodeType=\"afterEffect\"", "nodeType=\"bogus\""),
        xml.replace("filter=\"fade\"", "filter=\"unknown\""),
        xml.replace("M0,0", "M2,2"),
        xml.replace("p:cBhvr", "p:unknown"),
        format!("<!DOCTYPE x [<!ENTITY y 'x'>]>{xml}"),
    ] {
        assert!(TimingXml::parse(&bad).is_err());
    }
    for payload in [
        " ".repeat(MAX_TIMING_BYTES),
        "<n/>".repeat(MAX_TIMING_NODES),
        format!(
            "{}{}",
            "<n>".repeat(MAX_TIMING_DEPTH),
            "</n>".repeat(MAX_TIMING_DEPTH)
        ),
    ] {
        assert_eq!(
            TimingXml::parse(&xml.replace("</p:timing>", &format!("{payload}</p:timing>")))
                .unwrap_err(),
            AnimationError::TimingLimit
        );
    }
}

#[test]
fn controller_keeps_transition_events_and_private_notes_separate() {
    let mut first = SlideshowSlide::new(FIRST, false, vec!["public".into()], SECRET)
        .with_transition(
            SlideTransition::new(TransitionEffect::Fade { thru_blk: false }).with_duration_ms(200),
        );
    first.animations = timeline();
    let second = SlideshowSlide::new(SlideId(257), false, vec![], SECRET);
    let mut c = SlideshowController::new(
        SlideshowDeck::new(vec![first, second]),
        FocusTarget::new("launch"),
    );
    for (display, primary) in [(DisplayId(1), true), (DisplayId(2), false)] {
        c.handle_display_event(DisplayEvent::DisplayAttached { display, primary });
    }
    assert!(!c.fire_trigger(TRIGGER));
    let enter = c.enter_fullscreen().unwrap();
    assert_eq!(
        enter
            .transition_events
            .iter()
            .filter(|e| matches!(e, TransitionEvent::TransitionStarted { .. }))
            .count(),
        1
    );
    assert_eq!(enter.presenter_frames[0].speaker_notes().as_str(), SECRET);
    assert!(!format!("{:?}", enter.audience_frames).contains(SECRET));
    assert!(c.fire_trigger(TRIGGER));
    assert!(!c.manual_click().unwrap().transition_events.is_empty());
    assert!(c.manual_click().unwrap().transition_events.is_empty());
    assert_eq!(c.current_index(), Some(0));
    c.tick(Duration::from_micros(14_500));
    c.pause_animations();
    c.tick(Duration::from_micros(2_000_500));
    assert!(c.animations().starts().is_empty());
    c.manual_click().unwrap();
    c.resume_animations();
    c.tick(Duration::from_micros(500));
    assert_eq!(c.animations().starts().len(), 2);
    assert!(!format!("{:?}", c.animations()).contains(SECRET));
    c.tick(Duration::from_millis(5));
    assert_eq!(c.animations().starts().len(), 3);
    c.manual_click().unwrap();
    assert_eq!(c.current_index(), Some(0));
    let forward = c.manual_click().unwrap();
    assert_eq!(forward.current_slide, Some(1));
    assert!(!format!("{:?}", forward.audience_frames).contains(SECRET));
    assert!(c.animations().starts().is_empty());
    let back = c.jump_to(0).unwrap();
    assert!(!format!("{:?}", back.audience_frames).contains(SECRET));
    assert!(c.fire_trigger(TRIGGER));
    c.tick(Duration::from_millis(50));
    let exit = c.exit_fullscreen().unwrap();
    assert!(exit.presenter_frames.is_empty());
    assert!(exit.audience_frames.iter().all(|f| f.is_blank()));
    assert!(c.animations().active_frames().is_empty());
    assert_eq!(c.animations().current_index(), None);
    c.enter_fullscreen().unwrap();
    assert!(c.fire_trigger(TRIGGER));
    c.cancel().unwrap();
    assert!(!c.animations().trigger_armed(TRIGGER));
    assert!(c.current_notes().is_none());
}

#[test]
fn second_interactive_click_group_cannot_become_a_main_click() {
    let interactive = |second: &str| {
        format!(
            r#"<p:timing xmlns:p="{PM}"><p:tnLst>
      <p:seq><p:cTn id="1" nodeType="interactiveSeq">
        <p:stCondLst><p:cond evt="onClick"><p:tgtEl><p:spTgt spid="4"/></p:tgtEl></p:cond></p:stCondLst>
        <p:childTnLst>
          <p:par><p:cTn id="2"><p:childTnLst>
            <p:par><p:cTn id="3" presetClass="entr" nodeType="clickEffect"><p:childTnLst>
              <p:animEffect filter="fade"><p:cBhvr><p:cTn id="4" dur="200"/><p:tgtEl><p:spTgt spid="2"/></p:tgtEl></p:cBhvr></p:animEffect>
            </p:childTnLst></p:cTn></p:par>
          </p:childTnLst></p:cTn></p:par>
          <p:par><p:cTn id="5"><p:childTnLst>
            <p:par><p:cTn id="6" presetClass="emph" {second}><p:childTnLst>
              <p:animRot><p:cBhvr><p:cTn id="7" dur="200"/><p:tgtEl><p:spTgt spid="3"/></p:tgtEl></p:cBhvr></p:animRot>
            </p:childTnLst></p:cTn></p:par>
          </p:childTnLst></p:cTn></p:par>
        </p:childTnLst>
      </p:cTn></p:seq>
    </p:tnLst></p:timing>"#
        )
    };
    for second in [r#"nodeType="clickEffect""#, ""] {
        let xml = interactive(second);
        assert_refused(&xml, AnimationError::UnsupportedTiming);
        let marked_seq = xml.replace(
            r#"<p:seq><p:cTn id="1" nodeType="interactiveSeq">"#,
            r#"<p:seq nodeType="interactiveSeq"><p:cTn id="1">"#,
        );
        assert_refused(&marked_seq, AnimationError::UnsupportedTiming);
    }
    for (kind, start) in [("withEffect", WithPrevious), ("afterEffect", AfterPrevious)] {
        let xml = interactive(&format!(r#"nodeType="{kind}""#));
        let parsed = TimingXml::parse(&xml).unwrap();
        assert_eq!(
            parsed.timeline.steps(),
            [
                step(2, Effect::Fade, OnShapeClick(TRIGGER), 0),
                step(3, Effect::Spin, start, 0)
            ]
        );
        assert!(open(package_with_timing(&xml)).is_editable());
    }
}

#[test]
fn unsupported_timing_children_never_disappear_during_admission() {
    let valid = timeline().to_xml();
    for unsupported in [
        "<p:bogus/>",
        "<p:excl><p:cTn id=\"500\"/></p:excl>",
        "<p:audio/>",
        "<p:video/>",
        "<p:cmd/>",
        "<p:animMotion/>",
        "<p:set/>",
        r#"<p:par><p:cTn id="501"><p:childTnLst><p:animEffect filter="fade"><p:cBhvr>
        <p:cTn id="502" dur="200"/><p:tgtEl><p:spTgt spid="2"/></p:tgtEl>
        </p:cBhvr></p:animEffect></p:childTnLst></p:cTn></p:par>"#,
    ] {
        // A valid sibling must not mask an unsupported time node at any level.
        for marker in ["</p:tnLst>", "<p:seq ", "<p:animEffect ", "</p:animEffect>"] {
            assert!(valid.contains(marker));
            let replacement = if marker == "</p:animEffect>" {
                format!("{marker}{unsupported}")
            } else {
                format!("{unsupported}{marker}")
            };
            assert_refused(
                &valid.replacen(marker, &replacement, 1),
                AnimationError::UnsupportedTiming,
            );
        }
    }
    let extension = r#"<p:extLst><p:ext uri="urn:test"><p:audio/></p:ext></p:extLst><v:data xmlns:v="urn:vendor"><p:bogus/></v:data>"#;
    let only = format!(r#"<p:timing xmlns:p="{PM}"><p:tnLst>{extension}</p:tnLst></p:timing>"#);
    assert_refused(&only, AnimationError::InvalidTiming);
    let inert = valid.replace("</p:animEffect>", &format!("</p:animEffect>{extension}"));
    let parsed = TimingXml::parse(&inert).unwrap();
    assert_eq!(parsed.timeline, timeline());
    assert_eq!(parsed.with_timeline(&parsed.timeline).unwrap(), inert);
    assert!(open(package_with_timing(&inert)).is_editable());
}

#[test]
fn additional_lists_cannot_hide_unsupported_children() {
    let xml = timeline().to_xml();
    let hidden = "<p:childTnLst><p:audio/></p:childTnLst>";
    let duplicate = xml.replacen("</p:childTnLst>", &format!("</p:childTnLst>{hidden}"), 1);
    assert_refused(&duplicate, AnimationError::InvalidTiming);
    let duplicate_timing = xml.replacen(
        "<p:cBhvr>",
        &format!(r#"<p:cBhvr><p:cTn id="501">{hidden}</p:cTn>"#),
        1,
    );
    assert_refused(&duplicate_timing, AnimationError::InvalidTiming);
    let nested = xml.replacen(
        "<p:cBhvr><p:cTn id=\"6\" dur=\"200\" fill=\"hold\"/>",
        &format!(r#"<p:cBhvr><p:cTn id="6" dur="200">{hidden}</p:cTn>"#),
        1,
    );
    assert_refused(&nested, AnimationError::UnsupportedTiming);
}

#[test]
fn independent_sequence_import_scopes_triggers_and_visibility_preroll() {
    // A hand-authored tree without the writer's numbering, prefixes or wrappers.
    let xml = format!(
        r#"<timing xmlns="{PM}"><tnLst>
        <seq><cTn id="91" nodeType="interactiveSeq">
          <stCondLst><cond evt="onClick" delay="8"><tgtEl><spTgt spid="4"/></tgtEl></cond></stCondLst>
          <childTnLst><par><cTn id="61" presetClass="entr" nodeType="clickEffect">
            <stCondLst><cond delay="12"/></stCondLst><childTnLst>
            <set><cBhvr><cTn id="7" dur="1"/><tgtEl><spTgt spid="2"/></tgtEl></cBhvr>
              <to><strVal val="visible"/></to></set>
            <animEffect transition="in" filter="fade"><cBhvr><cTn id="12" dur="200" repeatCount="2000"/>
              <tgtEl><spTgt spid="2"/></tgtEl></cBhvr></animEffect>
          </childTnLst></cTn></par></childTnLst>
        </cTn></seq>
        <seq><cTn id="5" nodeType="mainSeq"><childTnLst>
          <par><cTn id="6" presetClass="path" nodeType="clickEffect"><stCondLst>
            <cond evt="onClick" delay="0"><tgtEl><sldTgt/></tgtEl></cond></stCondLst>
            <childTnLst><animMotion path="M0,0 C0 1 1 1 1 0 E"><cBhvr>
              <cTn id="8" dur="200"/><tgtEl><spTgt spid="3"/></tgtEl>
            </cBhvr></animMotion></childTnLst>
          </cTn></par>
        </childTnLst></cTn></seq>
    </tnLst></timing>"#
    );
    let parsed = TimingXml::parse(&xml).unwrap();
    assert_eq!(
        parsed.timeline.steps(),
        [
            AnimationStep {
                repeat_count: 2,
                ..step(2, Effect::Fade, OnShapeClick(TRIGGER), 20)
            },
            step(3, path(), OnClick, 0),
        ]
    );
    assert_eq!(parsed.with_timeline(&parsed.timeline).unwrap(), xml);
    assert!(TimingXml::parse(&xml.replacen("spid=\"2\"", "spid=\"99\"", 1)).is_err());
    assert!(TimingXml::parse(&xml.replace("delay=\"8\"", "delay=\"4294967295\"")).is_err());
    let empty_trigger = format!(
        r#"<seq><cTn id="93" nodeType="interactiveSeq"><stCondLst><cond evt="onClick"><tgtEl><spTgt spid="4"/></tgtEl></cond></stCondLst></cTn></seq>{}"#,
        "<seq><cTn id=\"5\""
    );
    assert!(TimingXml::parse(&xml.replace("<seq><cTn id=\"5\"", &empty_trigger)).is_err());
}

#[test]
fn deterministic_keyframes_and_auto_advance_remainder() {
    use AnimationValue::*;
    for (effect, value) in [
        (Effect::Appear, Opacity(1.)),
        (Effect::Fade, Opacity(0.5)),
        (Effect::FadeOut, Opacity(0.5)),
        (Effect::Disappear, Opacity(0.)),
        (Effect::FlyIn, Fly(-0.5)),
        (Effect::FlyOut, Fly(0.5)),
        (Effect::Pulse, Scale(1.1)),
        (Effect::Zoom, Scale(0.5)),
        (Effect::Spin, RotationDegrees(180.)),
        (Effect::GrowShrink, Scale(1.25)),
        (
            Effect::ColorChange([10, 25, 40]),
            Fill {
                rgb: [10, 25, 40],
                mix: 0.5,
            },
        ),
    ] {
        assert_eq!(effect.sample(0.5), value);
    }
    assert_eq!(Effect::Pulse.sample(1.), Scale(1.));
    assert_eq!(Effect::Fade.sample(f64::NAN), Opacity(0.));
    let mut first = SlideshowSlide::new(FIRST, false, vec![], SECRET).with_transition(
        SlideTransition::new(TransitionEffect::Fade { thru_blk: false })
            .with_duration_ms(50)
            .with_advance_after_ms(30),
    );
    first.animations = timeline();
    let mut second = SlideshowSlide::new(SlideId(257), false, vec![], SECRET);
    second.animations =
        AnimationTimeline::new(vec![step(3, Effect::Spin, WithPrevious, 10)]).unwrap();
    let mut c = SlideshowController::new(
        SlideshowDeck::new(vec![first, second]),
        FocusTarget::new("launch"),
    );
    c.enter_fullscreen().unwrap();
    assert!(c.fire_trigger(TRIGGER));
    c.tick(Duration::from_micros(89_500));
    assert_eq!(c.current_index(), Some(1));
    assert_eq!(c.animations().elapsed_ms(), 9);
    assert!(c.animations().starts().is_empty());
    c.tick(Duration::from_micros(500));
    assert_eq!(c.animations().starts()[0].started_ms, 10);
    assert_eq!(c.animations().starts()[0].slide, SlideId(257));
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases:256, max_shrink_iters:1024, failure_persistence:None,
        rng_seed:RngSeed::Fixed(1106), ..ProptestConfig::default()
    })]
    #[test]
    fn tick_partition_does_not_change_starts(a in 0..1000u64, b in 0..1000u64, raw in ".{0,120}") {
        let mut once = AnimationPlayer::new(vec![(FIRST,timeline())]);
        once.fire_trigger(TRIGGER);
        once.advance_click();
        let mut split = once.clone();
        once.tick(a+b);
        split.tick(a);
        split.tick(b);
        prop_assert_eq!(once.starts(),split.starts());
        prop_assert_eq!(once.active_frames(),split.active_frames());
        let _ = MotionPath::parse(&raw);
        let _ = TimingXml::parse(&raw);
    }
}
