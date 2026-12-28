//! Exercise SlideSet playback, audience preflight and review on the same saved revisions.

use std::collections::BTreeMap;

use fixture::{Fixture, LAYOUT_PART, MASTER_PART};
use setjoin_presentation_format::{
    anim_timing_guard::{
        validate_slide_timing, validate_timing, PlaybackMode, TimingError, TimingReport,
    },
    animation::MAX_DURATION_MS,
    animation_timeline::{TimelinePlan, MAX_TOTAL_DURATION_MS},
    deck_playback_facade::{DeckError, DeckPlayback, MAX_DECK_DURATION_MS},
    master_layout_bind::Part,
    master_theme::LayoutId,
    open,
    playback_guard::{DeckScope, Grant, GuardError, Playback, Scoped},
    presenter_notes_isolator::ProjectionRole,
    slide_diff::{
        detect_conflicts, diff_decks, Change, Conflict, ConflictKind, Deck, DeckDiff, Reorder,
        Target,
    },
    AnimationEffect, AnimationError, AnimationStartMode, AnimationStep, AnimationTimeline,
    AudienceSlide, ObjectId, SlideId, SlideTransition, SlideshowDeck, TransitionEffect,
};

// Only the four-slide deck is needed from the shared fixture module.
#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// Supply the fixture's in-memory ZIP writer here because the library's is private.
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
const HIDDEN: SlideId = SlideId(257);
const TITLE: ObjectId = ObjectId(2);
const BODY: ObjectId = ObjectId(3);
const SCOPE: DeckScope = DeckScope {
    tenant_id: 1,
    owner_id: 2,
    deck_id: 3,
    generation: 4,
};

fn scoped<T>(value: T) -> Scoped<T> {
    Scoped {
        scope: SCOPE,
        value,
    }
}

// This fixture has one master and one blank layout. Load every slide's actual
// shape inventory, including hidden slides, from the reopened package.
fn project(bytes: &[u8]) -> Result<Vec<AudienceSlide>, GuardError> {
    let doc = open(bytes.to_vec()).into_editable().unwrap();
    let snapshot = doc.snapshot();
    let engine = doc.inheritance_engine().unwrap();
    let layout = engine.layout(LayoutId(1)).unwrap();
    let master = engine.master(layout.master).unwrap();
    let mut parts = vec![
        scoped((MASTER_PART, Part::Master(master))),
        scoped((
            LAYOUT_PART,
            Part::Layout {
                layout,
                master: MASTER_PART,
                show_master_sp: None,
            },
        )),
    ];
    for slide in &snapshot.slides {
        parts.push(scoped((
            slide.part.as_str(),
            Part::Slide {
                slide: engine.slide(slide.id).unwrap(),
                layout: LAYOUT_PART,
                show_master_sp: None,
            },
        )));
    }
    Playback {
        scope: SCOPE,
        deck: &SlideshowDeck::from_snapshot(&snapshot),
        parts: &parts,
        sections: &snapshot.sections,
        summaries: &[],
        media: &[],
        threads: scoped(&BTreeMap::new()),
    }
    .validate_and_project(Some(Grant {
        scope: SCOPE,
        actor_id: SCOPE.owner_id,
        destination: ProjectionRole::Audience,
    }))
}

fn entrance(duration_ms: u32) -> AnimationStep {
    AnimationStep {
        target: TITLE,
        effect: AnimationEffect::Fade,
        start: AnimationStartMode::OnClick,
        delay_ms: 0,
        duration_ms,
        repeat_count: 1,
    }
}

fn fade(duration_ms: u32, advance_ms: u32) -> SlideTransition {
    SlideTransition::new(TransitionEffect::Fade { thru_blk: false })
        .with_duration_ms(duration_ms)
        .with_advance_after_ms(advance_ms)
}

#[test]
fn reordered_deck_keeps_click_boundaries_and_reviews_edits_by_slide_id() {
    let base = Fixture::without_sections().bytes();
    let mut doc = open(base.clone()).into_editable().unwrap();
    let timeline = AnimationTimeline::new(vec![
        AnimationStep {
            delay_ms: 10,
            repeat_count: 2,
            ..entrance(30)
        },
        AnimationStep {
            effect: AnimationEffect::FadeOut,
            ..entrance(20)
        },
    ])
    .unwrap();
    doc.set_slide_animations(FIRST, timeline.clone()).unwrap();
    doc.set_slide_transition(FIRST, fade(30, 40)).unwrap();
    doc.move_slide(2, 0).unwrap();
    let saved = doc.to_bytes().unwrap();
    let playback = DeckPlayback::from_pptx(&saved).unwrap();
    assert_eq!(
        playback.visible_slides(),
        &[SlideId(258), FIRST, SlideId(259)]
    );
    let audience = project(&saved).unwrap();
    assert_eq!(
        audience
            .iter()
            .map(|s| (s.index, s.slide_id))
            .collect::<Vec<_>>(),
        [(0, SlideId(258)), (1, FIRST), (2, SlideId(259))]
    );
    assert_eq!(audience[1].lines[0], "Quarterly Plan");

    let plan = playback.timeline(FIRST).unwrap();
    assert_eq!(plan, &TimelinePlan::from_timeline(&timeline).unwrap());
    assert_eq!(plan.click_count(), 2);
    assert_eq!(plan.total_duration_ms(), 90);
    let frame = |step, elapsed| playback.frame_at(FIRST, step, elapsed).unwrap();
    assert!(!frame(0, u64::MAX).is_visible(TITLE));
    assert!(!frame(1, 9).is_visible(TITLE));
    assert!(frame(1, 10).is_visible(TITLE));
    assert_eq!(frame(1, u64::MAX).time_ms, 70);
    assert!(frame(2, 19).is_visible(TITLE));
    assert!(!frame(2, 20).is_visible(TITLE));
    assert!(frame(1, u64::MAX).is_visible(TITLE));
    assert_eq!(playback.frame_at(FIRST, 3, 0), None);

    let expected = DeckDiff {
        changes: BTreeMap::from([
            (Target::Slide(FIRST), Change::Modified),
            (Target::Transition(FIRST), Change::Added),
        ]),
        reordered: BTreeMap::from([
            (Target::Slide(SlideId(258)), Reorder { from: 2, to: 0 }),
            (Target::Slide(FIRST), Reorder { from: 0, to: 1 }),
            (Target::Slide(HIDDEN), Reorder { from: 1, to: 2 }),
        ]),
    };
    let before = Deck::from_pptx(&base).unwrap();
    let after = Deck::from_pptx(&saved).unwrap();
    assert_eq!(diff_decks(&before, &after), expected);
    assert_eq!(
        playback.review(Some(&base), &[]).unwrap().diff,
        Some(expected)
    );
    assert_eq!(
        playback.review(Some(&saved), &[]).unwrap().diff,
        Some(DeckDiff::default())
    );
}

#[test]
fn hidden_transition_and_auto_advance_share_the_last_millisecond_with_repeats() {
    let mut doc = open(Fixture::without_sections().bytes())
        .into_editable()
        .unwrap();
    let timeline = AnimationTimeline::new(vec![AnimationStep {
        delay_ms: 7,
        repeat_count: 5,
        ..entrance(MAX_DURATION_MS)
    }])
    .unwrap();
    doc.set_slide_animations(HIDDEN, timeline.clone()).unwrap();
    let xml = timeline.to_xml();
    // Five ten-minute repeats leave ten minutes for the delay, fade and advance.
    let advance_ms = MAX_DURATION_MS - 7 - 500;
    let transition = fade(500, advance_ms);
    doc.set_slide_transition(HIDDEN, transition.clone())
        .unwrap();
    let exact = doc.to_bytes().unwrap();
    let check = |transition: &SlideTransition| {
        validate_slide_timing(
            transition,
            Some(&xml),
            &[TITLE, BODY],
            PlaybackMode::Interactive,
        )
    };
    assert_eq!(
        check(&transition),
        Ok(TimingReport {
            finite_duration_ms: MAX_DECK_DURATION_MS,
            has_indefinite: true,
        })
    );
    // The writer's main sequence has an indefinite gate even with finite effects.
    assert_eq!(
        validate_slide_timing(
            &transition,
            Some(&xml),
            &[TITLE, BODY],
            PlaybackMode::AutomatedExport
        ),
        Err(TimingError::Indefinite)
    );
    let playback = DeckPlayback::from_pptx(&exact).unwrap();
    assert_eq!(
        playback.timeline(HIDDEN).unwrap().total_duration_ms(),
        3_000_007
    );
    assert!(!playback.visible_slides().contains(&HIDDEN));
    assert_eq!(project(&exact).unwrap().len(), 3);

    let longer = transition.with_advance_after_ms(advance_ms + 1);
    assert_eq!(check(&longer), Err(TimingError::DurationLimit));
    doc.set_slide_transition(HIDDEN, longer).unwrap();
    let over = doc.to_bytes().unwrap();
    assert_eq!(project(&over), Err(GuardError::InvalidTiming));
    let revised = DeckPlayback::from_pptx(&over).unwrap();
    assert_eq!(revised.timeline(HIDDEN), playback.timeline(HIDDEN));
    assert_eq!(
        revised.review(Some(&exact), &[]).unwrap().diff,
        Some(DeckDiff {
            changes: BTreeMap::from([(Target::Transition(HIDDEN), Change::Modified)]),
            reordered: BTreeMap::new(),
        })
    );
}

#[test]
fn opaque_hidden_transition_blocks_projection_until_explicit_replacement() {
    let mut fixture = Fixture::without_sections();
    fixture.replace(
        "ppt/slides/slide2.xml",
        "</p:sld>",
        r#"<p:transition xmlns:x="urn:example:future"><x:spin/></p:transition></p:sld>"#,
    );
    let original = fixture.bytes();
    let mut doc = open(original.clone()).into_editable().unwrap();
    let opaque = doc.slide_transition(HIDDEN).unwrap().unwrap();
    assert!(opaque.is_unknown());
    assert_eq!(
        validate_slide_timing(&opaque, None, &[TITLE, BODY], PlaybackMode::AutomatedExport),
        Err(TimingError::InvalidTransition)
    );
    assert_eq!(project(&original), Err(GuardError::InvalidTiming));

    doc.replace_slide_transition(HIDDEN, fade(100, 0)).unwrap();
    let repaired = doc.to_bytes().unwrap();
    let playback = DeckPlayback::from_pptx(&repaired).unwrap();
    assert_eq!(project(&repaired).unwrap().len(), 3);
    assert_eq!(
        playback.review(Some(&original), &[]).unwrap().diff,
        Some(DeckDiff {
            changes: BTreeMap::from([(Target::Transition(HIDDEN), Change::Modified)]),
            reordered: BTreeMap::new(),
        })
    );
}

#[test]
fn parallel_work_can_exceed_preflight_even_when_the_recording_fits() {
    let mut doc = open(Fixture::without_sections().bytes())
        .into_editable()
        .unwrap();
    let full = AnimationStep {
        repeat_count: 6,
        ..entrance(MAX_DURATION_MS)
    };
    let extra = AnimationStep {
        target: BODY,
        start: AnimationStartMode::WithPrevious,
        ..entrance(1)
    };
    let parallel = AnimationTimeline::new(vec![full.clone(), extra.clone()]).unwrap();
    doc.set_slide_animations(FIRST, parallel.clone()).unwrap();
    let saved = doc.to_bytes().unwrap();
    let playback = DeckPlayback::from_pptx(&saved).unwrap();
    assert_eq!(
        playback.timeline(FIRST).unwrap().total_duration_ms(),
        MAX_TOTAL_DURATION_MS
    );
    assert!(!playback
        .frame_at(FIRST, 0, u64::MAX)
        .unwrap()
        .is_visible(BODY));
    assert!(playback.frame_at(FIRST, 1, 0).unwrap().is_visible(BODY));
    assert_eq!(
        validate_timing(
            &parallel.to_xml(),
            &[TITLE, BODY, ObjectId(4)],
            PlaybackMode::Interactive
        ),
        Err(TimingError::DurationLimit)
    );
    assert_eq!(project(&saved), Err(GuardError::InvalidTiming));

    let serial = AnimationTimeline::new(vec![
        full,
        AnimationStep {
            start: AnimationStartMode::AfterPrevious,
            ..extra
        },
    ])
    .unwrap();
    assert_eq!(
        TimelinePlan::from_timeline(&serial),
        Err(AnimationError::TimingLimit)
    );
    doc.set_slide_animations(FIRST, serial).unwrap();
    assert_eq!(
        DeckPlayback::from_pptx(&doc.to_bytes().unwrap()).err(),
        Some(DeckError::Timing(FIRST, AnimationError::TimingLimit))
    );
}

#[test]
fn individually_valid_slides_can_exhaust_the_deck_budget() {
    let mut doc = open(Fixture::without_sections().bytes())
        .into_editable()
        .unwrap();
    let full = AnimationTimeline::new(vec![AnimationStep {
        repeat_count: 6,
        ..entrance(MAX_DURATION_MS)
    }])
    .unwrap();
    doc.set_slide_animations(FIRST, full).unwrap();
    let exact = doc.to_bytes().unwrap();
    let playback = DeckPlayback::from_pptx(&exact).unwrap();
    assert_eq!(
        playback.timeline(FIRST).unwrap().total_duration_ms(),
        MAX_DECK_DURATION_MS
    );
    assert_eq!(project(&exact).unwrap().len(), 3);

    let extra = AnimationTimeline::new(vec![entrance(1)]).unwrap();
    assert_eq!(
        validate_timing(&extra.to_xml(), &[TITLE, BODY], PlaybackMode::Interactive)
            .unwrap()
            .finite_duration_ms,
        1
    );
    doc.set_slide_animations(HIDDEN, extra).unwrap();
    let over = doc.to_bytes().unwrap();
    assert_eq!(
        DeckPlayback::from_pptx(&over).err(),
        Some(DeckError::AnimationLimit)
    );
    assert_eq!(project(&over), Err(GuardError::InvalidTiming));
    assert_eq!(
        diff_decks(
            &Deck::from_pptx(&exact).unwrap(),
            &Deck::from_pptx(&over).unwrap()
        ),
        DeckDiff {
            changes: BTreeMap::from([(Target::Slide(HIDDEN), Change::Modified)]),
            reordered: BTreeMap::new(),
        }
    );
}

#[test]
fn timing_and_transition_edits_are_independent_but_divergent_fades_conflict() {
    let mut doc = open(Fixture::without_sections().bytes())
        .into_editable()
        .unwrap();
    doc.set_slide_transition(FIRST, fade(100, 0)).unwrap();
    let base = doc.to_bytes().unwrap();
    let original = Deck::from_pptx(&base).unwrap();
    doc.set_slide_transition(FIRST, fade(200, 0)).unwrap();
    let ours = Deck::from_pptx(&doc.to_bytes().unwrap()).unwrap();
    let mut other = open(base.clone()).into_editable().unwrap();
    other
        .set_slide_animations(FIRST, AnimationTimeline::new(vec![entrance(50)]).unwrap())
        .unwrap();
    let timed = Deck::from_pptx(&other.to_bytes().unwrap()).unwrap();
    assert!(detect_conflicts(&original, &ours, &timed).is_empty());

    other.set_slide_transition(FIRST, fade(300, 0)).unwrap();
    let saved = other.to_bytes().unwrap();
    let theirs = Deck::from_pptx(&saved).unwrap();
    let playback = DeckPlayback::from_pptx(&saved).unwrap();
    assert_eq!(playback.timeline(FIRST).unwrap().total_duration_ms(), 50);
    assert_eq!(
        playback.review(Some(&base), &[]).unwrap().diff,
        Some(diff_decks(&original, &theirs))
    );
    let conflict = [Conflict {
        target: Target::Transition(FIRST),
        kind: ConflictKind::ModifyModify,
    }];
    assert_eq!(detect_conflicts(&original, &ours, &theirs), conflict);
    assert_eq!(detect_conflicts(&original, &theirs, &ours), conflict);
    assert!(detect_conflicts(&original, &theirs, &theirs).is_empty());
}
