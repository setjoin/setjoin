//! D12 (#1106) object timing from in-memory PPTX edits through slideshow playback.

use std::time::Duration;

use setjoin_presentation_format::{
    open, AnimationEffect as Effect, AnimationError, AnimationStart,
    AnimationStartMode::{self, AfterPrevious, OnClick, OnShapeClick, WithPrevious},
    AnimationStep, AnimationTimeline, AnimationValue, EditError, FocusTarget, MotionPath,
    MotionPoint, ObjectId, PresentationDocument, ReadOnlyCode, SlideId, SlideshowController,
};

// The shared deck has a callout on the first slide but none on the hidden second slide.
#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// The fixture needs a ZIP writer and the library's archive module is private.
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
const TITLE: ObjectId = ObjectId(2);
const BODY: ObjectId = ObjectId(3);
const CALLOUT: ObjectId = ObjectId(4);
const RGB: [u8; 3] = [0x05, 0xac, 0x70];

fn step(
    target: ObjectId,
    effect: Effect,
    start: AnimationStartMode,
    delay_ms: u32,
) -> AnimationStep {
    AnimationStep {
        target,
        effect,
        start,
        delay_ms,
        duration_ms: 100,
        repeat_count: 1,
    }
}

fn authored_deck() -> PresentationDocument {
    let path = MotionPath::parse("M0 0 L1 0 C1 1 0 1 0 1 Z E").unwrap();
    let trigger = OnShapeClick(CALLOUT);
    let timeline = AnimationTimeline::new(vec![
        step(TITLE, Effect::Fade, trigger, 20),
        AnimationStep {
            duration_ms: 300,
            repeat_count: 2,
            ..step(TITLE, Effect::MotionPath(path), WithPrevious, 0)
        },
        step(TITLE, Effect::FadeOut, AfterPrevious, 10),
        step(BODY, Effect::Spin, OnClick, 0),
        step(BODY, Effect::ColorChange(RGB), trigger, 20),
    ])
    .unwrap();
    let mut doc = open(fixture::Fixture::standard().bytes())
        .into_editable()
        .unwrap();
    doc.set_slide_animations(FIRST, timeline.clone()).unwrap();
    assert_eq!(doc.slide_animations(FIRST).unwrap(), timeline);
    doc
}

fn reopen(doc: &PresentationDocument) -> PresentationDocument {
    let saved = open(doc.to_bytes().unwrap()).into_editable().unwrap();
    assert_eq!(
        saved.slide_animations(FIRST).unwrap(),
        doc.slide_animations(FIRST).unwrap()
    );
    saved
}

fn present(doc: &PresentationDocument) -> SlideshowController {
    let mut show = SlideshowController::from_snapshot(&doc.snapshot(), FocusTarget::new("slides"));
    show.enter_fullscreen().unwrap();
    assert_eq!(show.current_slide_id(), Some(FIRST));
    show
}

fn start(step: usize, target: ObjectId, at: u64) -> AnimationStart {
    AnimationStart {
        slide: FIRST,
        step,
        target,
        scheduled_ms: at,
        started_ms: at,
    }
}

#[test]
fn one_shape_click_starts_both_groups_and_leaves_the_main_click_available() {
    let mut show = present(&reopen(&authored_deck()));
    assert!(show.animations().awaiting_entrance(TITLE));
    assert!(!show.fire_trigger(TITLE));
    assert!(show.fire_trigger(CALLOUT));
    assert!(!show.fire_trigger(CALLOUT));
    show.tick(Duration::from_micros(19_500));
    show.pause_animations();
    show.tick(Duration::from_millis(500));
    show.manual_click().unwrap();
    assert_eq!(show.animations().elapsed_ms(), 19);
    assert!(show.animations().starts().is_empty());
    assert!(show.animations().awaiting_entrance(TITLE));
    show.resume_animations();
    show.tick(Duration::from_micros(500));
    assert!(!show.animations().awaiting_entrance(TITLE));
    assert_eq!(
        show.animations().starts(),
        [start(0, TITLE, 20), start(1, TITLE, 20), start(4, BODY, 20)]
    );

    assert!(show.manual_click().unwrap().transition_events.is_empty());
    show.tick(Duration::from_millis(50));
    let frames = show.animations().active_frames();
    assert_eq!(frames.len(), 4);
    assert_eq!(frames[0].value, AnimationValue::Opacity(0.5));
    assert_eq!(
        frames[1].value,
        AnimationValue::Position(MotionPoint { x: 0.5, y: 0.0 })
    );
    assert_eq!(frames[2].value, AnimationValue::Fill { rgb: RGB, mix: 0.5 });
    assert_eq!(frames[3].start, start(3, BODY, 20));
    assert_eq!(frames[3].value, AnimationValue::RotationDegrees(180.0));

    show.manual_click().unwrap();
    assert_eq!(show.current_slide_id(), Some(SlideId(258)));
    show.tick(Duration::from_secs(1));
    assert!(show.animations().starts().is_empty());
    show.previous_slide().unwrap();
    assert_eq!(show.current_slide_id(), Some(FIRST));
    assert!(show.animations().awaiting_entrance(TITLE));
    assert!(show.fire_trigger(CALLOUT));
}

#[test]
fn closed_path_restarts_and_the_exit_waits_for_both_iterations() {
    let mut show = present(&reopen(&authored_deck()));
    assert!(show.fire_trigger(CALLOUT));
    // Each 300 ms traversal spends 100 ms on the line, cubic and closing line.
    let mut previous_ms = 0;
    for (at, iteration, x, y) in [
        (170, 1, 0.5, 0.875),
        (270, 1, 0.0, 0.5),
        (320, 2, 0.0, 0.0),
        (470, 2, 0.5, 0.875),
    ] {
        show.tick(Duration::from_millis(at - previous_ms));
        previous_ms = at;
        let frames = show.animations().active_frames();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].start, start(1, TITLE, 20));
        assert_eq!(frames[0].iteration, iteration);
        assert_eq!(
            frames[0].value,
            AnimationValue::Position(MotionPoint { x, y })
        );
    }
    show.tick(Duration::from_millis(159));
    assert_eq!(show.animations().elapsed_ms(), 629);
    assert!(show.animations().active_frames().is_empty());
    assert_eq!(show.animations().starts().len(), 3);
    show.tick(Duration::from_millis(51));
    let frames = show.animations().active_frames();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].start, start(2, TITLE, 630));
    assert_eq!(frames[0].value, AnimationValue::Opacity(0.5));
    show.tick(Duration::from_millis(50));
    assert!(show.animations().active_frames().is_empty());
    let held = show.animations().render_frames();
    assert_eq!(held.len(), 4);
    assert_eq!(held[1].iteration, 2);
    assert_eq!(
        held[1].value,
        AnimationValue::Position(MotionPoint { x: 0.0, y: 0.0 })
    );
    assert_eq!(held[3].value, AnimationValue::Opacity(0.0));
}

#[test]
fn moving_the_click_before_the_exit_changes_only_future_shows() {
    let mut doc = authored_deck();
    let mut running = present(&doc);
    let original = doc.slide_animations(FIRST).unwrap();
    let mut edited = original.clone();
    edited.reorder(3, 2).unwrap();
    doc.set_slide_animations(FIRST, edited.clone()).unwrap();
    assert!(doc.undo());
    assert_eq!(doc.slide_animations(FIRST).unwrap(), original);

    // A rejected cross-slide trigger must leave the pending redo intact.
    assert_eq!(
        doc.set_slide_animations(SlideId(257), edited.clone()),
        Err(EditError::InvalidEdit(
            AnimationError::UnknownObject(CALLOUT).to_string()
        ))
    );
    assert_eq!(doc.revision(), 1);
    assert!(doc.redo());
    assert_eq!(doc.slide_animations(FIRST).unwrap(), edited);

    let mut updated = present(&reopen(&doc));
    for show in [&mut running, &mut updated] {
        assert!(show.fire_trigger(CALLOUT));
        show.tick(Duration::from_millis(630));
    }
    assert_eq!(
        updated.animations().starts(),
        [start(0, TITLE, 20), start(1, TITLE, 20), start(4, BODY, 20)]
    );
    assert_eq!(&running.animations().starts()[3..], [start(2, TITLE, 630)]);
    updated.manual_click().unwrap();
    updated.tick(Duration::from_millis(110));
    assert_eq!(
        &updated.animations().starts()[3..],
        [start(2, BODY, 630), start(3, TITLE, 740)]
    );
}

// Use independent timing markup so a matching writer and reader mistake cannot
// swap the click source and motion target unnoticed.
fn imported_deck(trigger: u32, target: u32, path: &str) -> Vec<u8> {
    let mut deck = fixture::Fixture::standard();
    let timing = format!(
        r#"<p:timing><p:tnLst>
          <p:seq><p:cTn id="70" nodeType="interactiveSeq">
            <p:stCondLst><p:cond evt="onClick" delay="15">
              <p:tgtEl><p:spTgt spid="{trigger}"/></p:tgtEl>
            </p:cond></p:stCondLst>
            <p:childTnLst><p:par><p:cTn id="30" presetClass="path" nodeType="clickEffect">
              <p:stCondLst><p:cond delay="5"/></p:stCondLst>
              <p:childTnLst><p:animMotion origin="layout" path="{path}">
                <p:cBhvr><p:cTn id="31" dur="200"/>
                  <p:tgtEl><p:spTgt spid="{target}"/></p:tgtEl>
                </p:cBhvr>
              </p:animMotion></p:childTnLst>
            </p:cTn></p:par></p:childTnLst>
          </p:cTn></p:seq>
        </p:tnLst></p:timing>"#
    );
    deck.replace(
        "ppt/slides/slide1.xml",
        "</p:sld>",
        &format!("{timing}</p:sld>"),
    );
    deck.bytes()
}

#[test]
fn noncanonical_motion_sequence_plays_and_refuses_destructive_edits() {
    let mut doc = open(imported_deck(4, 3, "M0 1 L1 0 E"))
        .into_editable()
        .unwrap();
    let mut show = present(&doc);
    assert!(!show.fire_trigger(BODY));
    assert!(show.fire_trigger(CALLOUT));
    show.tick(Duration::from_millis(70));
    let frames = show.animations().active_frames();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].start, start(0, BODY, 20));
    assert_eq!(
        frames[0].value,
        AnimationValue::Position(MotionPoint { x: 0.25, y: 0.75 })
    );

    let before = doc.to_bytes().unwrap();
    assert_eq!(
        doc.set_slide_animations(FIRST, AnimationTimeline::default()),
        Err(EditError::InvalidEdit(
            AnimationError::UnsupportedTiming.to_string()
        ))
    );
    assert!(!doc.can_undo());
    assert_eq!(doc.to_bytes().unwrap(), before);
}

#[test]
fn broken_motion_or_shape_references_keep_the_original_package_read_only() {
    for (bytes, error) in [
        (
            imported_deck(4, 3, "M0 1 L1.01 0 E"),
            AnimationError::InvalidPath,
        ),
        (
            imported_deck(99, 3, "M0 1 L1 0 E"),
            AnimationError::UnknownObject(ObjectId(99)),
        ),
        (
            imported_deck(4, 98, "M0 1 L1 0 E"),
            AnimationError::UnknownObject(ObjectId(98)),
        ),
    ] {
        let refused = open(bytes.clone()).into_read_only().unwrap();
        assert!(refused.has_code(ReadOnlyCode::UnsupportedSlide));
        assert!(refused
            .reasons()
            .iter()
            .any(|reason| reason.detail.contains(&error.to_string())));
        assert_eq!(refused.original_bytes(), bytes);
    }
}
