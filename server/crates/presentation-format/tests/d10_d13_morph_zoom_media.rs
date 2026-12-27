#![forbid(unsafe_code)]

use std::time::Duration;

use setjoin_presentation_format::{
    media::{inspect, MediaError, MediaId, PlaybackError},
    morph::{MorphMode, MorphPlan},
    open,
    zoom::{SummaryZoom, ZoomError, ZoomLink, ZoomNavigator, ZoomTarget},
    AnimationEffect, AnimationStartMode, AnimationStep, AnimationTimeline, FocusTarget, ObjectId,
    PresentationSnapshot, SlideId, SlideshowController, SlideshowError,
};

#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// Supply the shared fixture's archive writer using the public ZIP API.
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

const HUB: SlideId = SlideId(256);
const AGENDA: SlideId = SlideId(257);
const BUDGET: SlideId = SlideId(258);
const TRIGGER: ObjectId = ObjectId(4);

fn start(snapshot: &PresentationSnapshot) -> SlideshowController {
    let mut show = SlideshowController::from_snapshot(snapshot, FocusTarget::new("editor"));
    show.enter_fullscreen().unwrap();
    show
}

fn link(slide: SlideId) -> ZoomLink {
    ZoomLink {
        target: ZoomTarget::Slide(slide),
        return_to_zoom: true,
    }
}

#[test]
fn hidden_morph_keeps_its_package_pair_but_is_unreachable_in_the_show() {
    let mut deck = open(fixture::Fixture::standard().bytes())
        .into_editable()
        .unwrap();
    deck.set_slide_transition(AGENDA, MorphMode::Words.transition())
        .unwrap();
    let bytes = deck.to_bytes().unwrap();
    let plan = MorphPlan::from_pptx(&bytes, AGENDA).unwrap();
    assert_eq!((plan.source_slide, plan.target_slide), (HUB, AGENDA));
    assert_eq!(plan.mode, MorphMode::Words);
    let snapshot = open(bytes).into_editable().unwrap().snapshot();
    let mut show = start(&snapshot);
    let mut nav = ZoomNavigator::default();
    assert_eq!(
        nav.follow(&mut show, &snapshot.sections, &link(AGENDA)),
        Err(ZoomError::HiddenSlide(AGENDA))
    );
    assert_eq!(show.current_slide_id(), Some(HUB));
    assert!(nav.return_stack().is_empty());
    nav.advance(&mut show, &snapshot.sections).unwrap();
    assert_eq!(show.current_slide_id(), Some(BUDGET));

    // The hidden slide is also the physical predecessor of the next Morph.
    deck.set_slide_transition(BUDGET, MorphMode::Objects.transition())
        .unwrap();
    let next = MorphPlan::from_pptx(&deck.to_bytes().unwrap(), BUDGET).unwrap();
    assert_eq!((next.source_slide, next.target_slide), (AGENDA, BUDGET));
}

fn animated_snapshot() -> PresentationSnapshot {
    use AnimationStartMode::{AfterPrevious, OnShapeClick, WithPrevious};
    let step = |target, start, delay_ms, repeat_count| AnimationStep {
        target: ObjectId(target),
        effect: AnimationEffect::Pulse,
        start,
        delay_ms,
        duration_ms: 20,
        repeat_count,
    };
    let timeline = AnimationTimeline::new(vec![
        step(2, OnShapeClick(TRIGGER), 10, 1),
        step(3, WithPrevious, 0, 2),
        step(2, AfterPrevious, 5, 1),
        step(3, OnShapeClick(ObjectId(2)), 5, 1),
    ])
    .unwrap();
    let mut deck = open(fixture::Fixture::standard().bytes())
        .into_editable()
        .unwrap();
    deck.set_slide_animations(BUDGET, timeline).unwrap();
    open(deck.to_bytes().unwrap())
        .into_editable()
        .unwrap()
        .snapshot()
}

#[test]
fn revoked_tile_and_out_of_range_jumps_preserve_zoom_and_pending_trigger() {
    let mut snapshot = animated_snapshot();
    snapshot.slides[1].hidden = false;
    let summary = SummaryZoom::new(BUDGET, vec![link(AGENDA), link(HUB)]).unwrap();
    let old = start(&snapshot);
    let tiles = summary.project(old.deck(), &snapshot.sections).unwrap();
    assert_eq!(tiles[0].destination, Ok(AGENDA));
    snapshot.slides[1].hidden = true;
    let mut show = start(&snapshot);
    let mut nav = ZoomNavigator::default();
    nav.follow(&mut show, &snapshot.sections, &link(BUDGET))
        .unwrap();
    let before = nav.clone();
    assert!(show.fire_trigger(TRIGGER));
    assert_eq!(
        nav.select(&mut show, &snapshot.sections, &summary, tiles[0].target),
        Err(ZoomError::HiddenSlide(AGENDA))
    );
    let revised = SummaryZoom::new(BUDGET, vec![link(AGENDA)]).unwrap();
    assert_eq!(
        nav.select(&mut show, &snapshot.sections, &revised, tiles[1].target),
        Err(ZoomError::UnlistedTarget)
    );
    let slides = snapshot.slides.len();
    for index in [slides, usize::MAX] {
        assert_eq!(
            show.jump_to(index),
            Err(SlideshowError::SlideIndexOutOfRange { index, slides })
        );
    }
    assert_eq!(nav, before);
    assert_eq!(show.current_slide_id(), Some(BUDGET));
    show.tick(Duration::from_millis(10));
    assert_eq!(show.animations().starts().len(), 2);
    nav.back(&mut show).unwrap();
    assert_eq!(show.current_slide_id(), Some(HUB));
}

#[test]
fn zoom_reentry_resets_triggers_and_orders_equal_starts_by_step() {
    let snapshot = animated_snapshot();
    let mut show = start(&snapshot);
    let mut nav = ZoomNavigator::default();
    nav.follow(&mut show, &snapshot.sections, &link(BUDGET))
        .unwrap();
    assert!(show.fire_trigger(TRIGGER));
    show.tick(Duration::from_millis(9));
    assert!(show.animations().starts().is_empty());
    nav.back(&mut show).unwrap();
    show.tick(Duration::from_millis(100));
    assert!(show.animations().starts().is_empty());

    nav.follow(&mut show, &snapshot.sections, &link(BUDGET))
        .unwrap();
    assert!(show.fire_trigger(TRIGGER));
    assert!(!show.fire_trigger(TRIGGER));
    assert!(show.fire_trigger(ObjectId(2)));
    show.tick(Duration::from_millis(55));
    let starts: Vec<_> = show
        .animations()
        .starts()
        .iter()
        .map(|event| (event.slide, event.step, event.started_ms))
        .collect();
    // Step 2 waits for both 20 ms iterations of step 1, then another 5 ms.
    assert_eq!(
        starts,
        [
            (BUDGET, 3, 5),
            (BUDGET, 0, 10),
            (BUDGET, 1, 10),
            (BUDGET, 2, 55)
        ]
    );
}

fn add_audio(deck: &mut fixture::Fixture) {
    // One second of unsigned 8-bit mono PCM at 8 kHz.
    let mut wav = b"RIFF".to_vec();
    wav.extend(8036u32.to_le_bytes());
    wav.extend(b"WAVEfmt \x10\0\0\0\x01\0\x01\0");
    wav.extend(8000u32.to_le_bytes());
    wav.extend(8000u32.to_le_bytes());
    wav.extend(b"\x01\0\x08\0data");
    wav.extend(8000u32.to_le_bytes());
    wav.resize(8044, 128);
    deck.set("ppt/media/cue.wav", wav);
    deck.replace(
        fixture::CONTENT_TYPES_PART,
        "</Types>",
        r#"<Default Extension="wav" ContentType="audio/wav"/></Types>"#,
    );
    deck.replace("ppt/slides/_rels/slide3.xml.rels", "</Relationships>",
        r#"<Relationship Id="cue" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/audio" Target="../media/cue.wav"/></Relationships>"#);
    deck.replace(
        "ppt/slides/slide3.xml",
        "</p:spTree>",
        r#"<p:pic><p:nvPicPr><p:cNvPr id="5" name="Cue"/><p:cNvPicPr/>
        <p:nvPr><a:wavAudioFile r:embed="cue"/></p:nvPr></p:nvPicPr></p:pic></p:spTree>"#,
    );
}

#[test]
fn final_millisecond_is_playable_only_on_the_zoom_destination() {
    let mut fixture = fixture::Fixture::standard();
    let snapshot = open(fixture.bytes()).into_editable().unwrap().snapshot();
    let mut show = start(&snapshot);
    let mut nav = ZoomNavigator::default();
    add_audio(&mut fixture);
    let bytes = fixture.bytes();
    let mut media = inspect(&bytes);
    assert!(media.diagnostics().is_empty(), "{:?}", media.diagnostics());
    let cue = MediaId {
        slide: BUDGET,
        object: ObjectId(5),
    };
    assert_eq!(media.clips()[&cue].duration_ms, 1000);
    media.set_trim(cue, 0, 1000).unwrap();
    media.set_trim(cue, 999, 1000).unwrap();
    for (start, end) in [
        (0, 0),
        (1000, 1000),
        (1000, 999),
        (999, 1001),
        (0, u64::MAX),
    ] {
        assert_eq!(
            media.set_trim(cue, start, end),
            Err(MediaError::InvalidTrim)
        );
        let clip = &media.clips()[&cue];
        assert_eq!((clip.start_ms, clip.end_ms), (999, 1000));
    }
    let mut player = media.controller();
    nav.follow(&mut show, &snapshot.sections, &link(BUDGET))
        .unwrap();
    player
        .enter_slide(show.current_slide_id().unwrap())
        .unwrap();
    player.click(Some(cue.object));
    assert_eq!(player.positions()[&cue], 999);
    player.seek(cue, 999).unwrap();
    for outside in [998, 1000] {
        assert_eq!(player.seek(cue, outside), Err(PlaybackError::OutsideTrim));
        assert_eq!(player.positions()[&cue], 999);
    }
    player.advance(1);
    assert!(player.positions().is_empty());
    player.click(Some(cue.object));
    assert_eq!(player.positions()[&cue], 999);
    nav.back(&mut show).unwrap();
    player
        .enter_slide(show.current_slide_id().unwrap())
        .unwrap();
    player.click(Some(cue.object));
    assert!(player.positions().is_empty());
}
