//! Follow stable slide identities from a sectioned PPTX through review, Zoom and export.

use setjoin_presentation_format::{
    courseware::{
        CaptionError, CaptionFormat, CaptionTrack, Check, Courseware, ExportOptions, Issue,
        RecordingError,
        RecordingPermission::{Denied, Granted, Revoked},
        Rehearsal, TrackKind,
    },
    open,
    presenter_notes_isolator::{project_audience, project_presenter, ProjectionRole},
    review::{
        compare_versions, select_copy, Anchor, Change, DeckVersion, Member, ReviewError,
        ReviewShape, ReviewSlide, Role, Selection, Source,
    },
    slide_sorter_ops::{SlideJump, SlideSorter, SorterError},
    zoom::{SummaryZoom, ZoomError, ZoomLink, ZoomNavigator, ZoomTarget},
    DisplayEvent, DisplayId, FocusTarget, ObjectId, PresentationDocument, SlideId, SlideSnapshot,
    SlideshowController, SlideshowDeck,
};
use sha2::{Digest, Sha256};

// Only the standard sectioned deck is needed from the shared PPTX fixtures.
#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// The shared fixture expects a crate-local ZIP writer.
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
const NEXT_STEPS: SlideId = SlideId(259);
const OWNER: Member<'_> = Member {
    actor: "Instructor",
    role: Role::Owner,
};
const EDITOR: Member<'_> = Member {
    actor: "Reviewer",
    role: Role::Editor,
};
const ANCHOR: Anchor = Anchor {
    slide: BUDGET,
    object: Some(ObjectId(4)),
    position: Some((2500, 7500)),
};
const DATE: &str = "2026-03-12";
const QUESTION: &str = "Confirm the budget figures";
const REPLY: &str = "Checked against the ledger";
const NOTES: &str = "Pause for discussion";
const AUDIO: &[u8] = b"budget narration";
const OPTIONS: ExportOptions = ExportOptions {
    include_speaker_notes: false,
    media_budget_bytes: Some(AUDIO.len()),
};

fn lesson() -> PresentationDocument {
    open(fixture::Fixture::standard().bytes())
        .into_editable()
        .unwrap()
}

fn review_slides(slides: &[SlideSnapshot]) -> Vec<ReviewSlide> {
    slides
        .iter()
        .map(|slide| ReviewSlide {
            id: slide.id,
            hidden: slide.hidden,
            shapes: slide
                .shapes
                .iter()
                .map(|shape| ReviewShape {
                    id: shape.id,
                    text: shape
                        .paragraphs
                        .iter()
                        .map(|p| p.text.as_str())
                        .collect::<Vec<_>>()
                        .join("\n"),
                })
                .collect(),
        })
        .collect()
}

fn returning(target: ZoomTarget) -> ZoomLink {
    ZoomLink {
        target,
        return_to_zoom: true,
    }
}

fn start(deck: SlideshowDeck) -> SlideshowController {
    let mut show = SlideshowController::new(deck, FocusTarget::new("lesson"));
    show.handle_display_event(DisplayEvent::DisplayAttached {
        display: DisplayId(1),
        primary: true,
    });
    show.enter_fullscreen().unwrap();
    assert_eq!(show.current_slide_id(), Some(HUB));
    show
}

fn timing(slide: SlideId, duration_ms: u32) -> Rehearsal {
    Rehearsal {
        slide,
        duration_ms,
        tracks: vec![],
    }
}

fn rehearsals() -> [Rehearsal; 3] {
    let mut budget = timing(BUDGET, 2500);
    budget.tracks.push(CaptionTrack {
        kind: TrackKind::ClosedCaptions,
        language: "en".into(),
        cues: CaptionFormat::WebVtt
            .parse("WEBVTT\n\n00:00.000 --> 00:01.000\nPlan &amp; actual\n")
            .unwrap(),
    });
    [timing(HUB, 1000), budget, timing(NEXT_STEPS, 1500)]
}

fn narrated<'a>(deck: &'a SlideshowDeck, bytes: &'a [u8]) -> Courseware<'a> {
    let mut course = Courseware::new(bytes, deck);
    course.start_recording(BUDGET, Granted).unwrap();
    course
        .attach_recording(BUDGET, Granted, AUDIO, 1000)
        .unwrap();
    course
}

fn sorted_review(draft: &DeckVersion, sorter: &SlideSorter) -> DeckVersion {
    let mut reviewed = DeckVersion::reopen(OWNER, 1, &draft.export(OWNER).unwrap()).unwrap();
    assert_eq!(reviewed.reply(OWNER, 7, 0, REPLY, DATE), Ok(1));
    reviewed.resolve(EDITOR, 7, DATE).unwrap();

    // Review snapshots are independent of the package. Pick the reviewed budget
    // and the other original slides in the sorter's display order.
    let picks = sorter.slides().iter().map(|s| {
        let source = if s.id == BUDGET { Source::B } else { Source::A };
        (s.id, source)
    });
    let (copy, receipt) = select_copy(
        OWNER,
        draft,
        &reviewed,
        Selection::Slides(picks.collect()),
        DATE,
    )
    .unwrap();
    assert_eq!(receipt.revision, 4);
    let bytes = copy.export(EDITOR).unwrap();
    assert_eq!(receipt.copy_sha256, format!("{:x}", Sha256::digest(&bytes)));
    let reopened = DeckVersion::reopen(EDITOR, 4, &bytes).unwrap();
    let diff = compare_versions(EDITOR, draft, &reopened).unwrap();
    assert!(diff.slides.is_empty());
    assert_eq!(
        diff.reordered
            .iter()
            .map(|r| (r.slide, r.from, r.to))
            .collect::<Vec<_>>(),
        [(BUDGET, 2, 3), (NEXT_STEPS, 3, 2)]
    );
    assert_eq!(diff.threads.get(&7), Some(&Change::Modified));
    reopened
}

#[test]
fn sorted_section_plays_and_exports_the_reviewed_slide_in_its_new_position() {
    let mut document = lesson();
    let before = document.snapshot();
    let section = ZoomTarget::Section(before.sections[1].id.clone().unwrap());
    let summary = SummaryZoom::new(HUB, vec![returning(section)]).unwrap();
    let original = SlideshowDeck::from_snapshot(&before);
    let tiles = summary.project(&original, &before.sections).unwrap();
    assert_eq!(tiles[0].destination, Ok(BUDGET));
    let mut draft = DeckVersion::new(OWNER, 0, review_slides(&before.slides)).unwrap();
    draft
        .add_comment(EDITOR, 7, ANCHOR, QUESTION, DATE)
        .unwrap();

    let mut sorter = SlideSorter::new(before).unwrap();
    sorter.reorder(&[HUB, AGENDA, NEXT_STEPS, BUDGET]).unwrap();
    document.move_slide(2, 3).unwrap();
    let saved = open(document.to_bytes().unwrap()).into_editable().unwrap();
    let after = saved.snapshot();
    assert_eq!(after.slides, sorter.slides());
    assert_eq!(after.sections, sorter.sections());
    assert_eq!(after.sections[1].slide_ids, [NEXT_STEPS, BUDGET]);

    let reopened = sorted_review(&draft, &sorter);
    let view = reopened.read(EDITOR).unwrap();
    assert_eq!(view.slides, review_slides(&after.slides));
    let thread = &view.threads[&7];
    assert_eq!(thread.anchor, ANCHOR);
    assert_eq!(thread.messages[1].parent, Some(0));
    assert_eq!(thread.messages[1].author.actor, OWNER.actor);
    assert_eq!(thread.resolved_by.as_ref().unwrap().actor, EDITOR.actor);

    let mut deck = SlideshowDeck::from_snapshot(&after);
    deck.set_speaker_notes(3, NOTES).unwrap();
    let private = project_presenter(ProjectionRole::Presenter, &deck, view.threads, 4096).unwrap();
    assert_eq!(private[3].comments, [QUESTION, REPLY]);
    assert!(private[2].comments.is_empty());
    let public = project_audience(ProjectionRole::Audience, &deck, view.threads, 4096).unwrap();
    let audience_text: String = public
        .iter()
        .flat_map(|slide| &slide.lines)
        .map(String::as_str)
        .collect();
    assert!(!audience_text.contains(QUESTION));
    assert!(!audience_text.contains(REPLY));

    let mut show = start(deck);
    let mut nav = ZoomNavigator::default();
    // Selecting the old tile must resolve the current first member again.
    let first = nav
        .select(&mut show, &after.sections, &summary, tiles[0].target)
        .unwrap();
    assert_eq!(nav.return_stack().len(), 1);
    assert_eq!(nav.return_stack()[0].source, HUB);
    let second = nav.advance(&mut show, &after.sections).unwrap();
    assert_eq!(nav.return_stack()[0].current, BUDGET);
    let back = nav.advance(&mut show, &after.sections).unwrap();
    for (frame, index, id) in [(first, 1, NEXT_STEPS), (second, 2, BUDGET), (back, 0, HUB)] {
        let slide = frame.audience_frames[0].slide().unwrap();
        assert_eq!(slide.slide_id, id);
        assert_eq!(slide.lines, public[index].lines);
    }
    assert!(nav.return_stack().is_empty());

    let course = narrated(show.deck(), saved.original_bytes());
    let bundle = course.export(&rehearsals(), OPTIONS).unwrap();
    assert_eq!(
        bundle.plan.original_sha256,
        format!("{:x}", Sha256::digest(saved.original_bytes()))
    );
    let scenes = &bundle.plan.scenes;
    assert_eq!(scenes.len(), 3);
    assert_eq!(bundle.plan.duration_ms, 5000);
    for (scene, (id, start)) in scenes
        .iter()
        .zip([(HUB, 0), (NEXT_STEPS, 1000), (BUDGET, 2500)])
    {
        assert_eq!((scene.slide, scene.start_ms), (id, start));
        assert_eq!(scene.narration.is_some(), id == BUDGET);
    }
    assert_eq!(
        scenes[2].narration.as_ref().unwrap().sha256,
        format!("{:x}", Sha256::digest(AUDIO))
    );
    assert_eq!(bundle.pdf.pages.len(), 3);
    assert!(bundle.pdf.pages[2].starts_with("Slide 258\nBudget\n"));
    assert!(bundle.pdf.pages[2].contains("Plan & actual"));
    for text in [
        &bundle.video_manifest,
        &bundle.handouts,
        &bundle.pdf.manifest,
    ]
    .into_iter()
    .chain(&bundle.pdf.pages)
    {
        for excluded in ["Agenda", NOTES] {
            assert!(!text.contains(excluded));
        }
    }
}

#[test]
fn replacing_a_copy_does_not_redirect_jumps_zoom_tiles_or_rehearsals() {
    let document = lesson();
    let mut snapshot = document.snapshot();
    let mut sorter = SlideSorter::new(snapshot.clone()).unwrap();
    let removed = sorter.duplicate(BUDGET).unwrap();
    let summary = SummaryZoom::new(
        HUB,
        vec![
            returning(ZoomTarget::Slide(removed)),
            returning(ZoomTarget::Slide(AGENDA)),
            returning(ZoomTarget::Slide(BUDGET)),
        ],
    )
    .unwrap();
    sorter.remove(removed).unwrap();
    let replacement = sorter.duplicate(BUDGET).unwrap();
    assert!(replacement > removed);
    sorter.set_hidden(replacement, true).unwrap();
    assert_eq!(
        sorter.sections()[1].slide_ids,
        [BUDGET, replacement, NEXT_STEPS]
    );
    assert_eq!(sorter.slides()[3].shapes, sorter.slides()[2].shapes);
    assert_ne!(sorter.slides()[3].part, sorter.slides()[2].part);
    assert_eq!(
        sorter.remap_hyperlinks(&[removed, AGENDA, replacement, NEXT_STEPS]),
        [
            SlideJump::BrokenLink { target: removed },
            SlideJump::Resolved {
                target: AGENDA,
                index: 1
            },
            SlideJump::Resolved {
                target: replacement,
                index: 3
            },
            SlideJump::Resolved {
                target: NEXT_STEPS,
                index: 4
            },
        ]
    );
    let unchanged = sorter.clone();
    assert_eq!(
        sorter.reorder(&[HUB, AGENDA, BUDGET, BUDGET, NEXT_STEPS]),
        Err(SorterError::InvalidPermutation)
    );
    assert_eq!(
        sorter.set_sections(snapshot.sections),
        Err(SorterError::InvalidPartition)
    );
    assert_eq!(sorter, unchanged);

    snapshot.slides = sorter.slides().to_vec();
    snapshot.sections = sorter.sections().to_vec();
    let mut show = start(SlideshowDeck::from_snapshot(&snapshot));
    let sections = sorter.sections();
    let tiles = summary.project(show.deck(), sections).unwrap();
    let mut nav = ZoomNavigator::default();
    for (tile, error) in [
        (&tiles[0], ZoomError::MissingSlide(removed)),
        (&tiles[1], ZoomError::HiddenSlide(AGENDA)),
    ] {
        assert_eq!(tile.destination, Err(error.clone()));
        assert_eq!(
            nav.select(&mut show, sections, &summary, tile.target),
            Err(error)
        );
        assert_eq!(show.current_slide_id(), Some(HUB));
        assert!(nav.return_stack().is_empty());
    }
    nav.select(&mut show, sections, &summary, tiles[2].target)
        .unwrap();
    assert_eq!(show.current_slide_id(), Some(BUDGET));
    nav.advance(&mut show, sections).unwrap();
    assert_eq!(show.current_slide_id(), Some(HUB));

    let mut course = Courseware::new(document.original_bytes(), show.deck());
    for id in [removed, replacement] {
        assert_eq!(
            course.start_recording(id, Granted),
            Err(RecordingError::UnavailableSlide(id))
        );
        let mut times = rehearsals().to_vec();
        times.push(timing(id, 500));
        let failed = course.export(&times, OPTIONS).unwrap_err();
        assert_eq!(failed.rehearsal, Check::Failed(Issue::InvalidRehearsal(id)));
        assert_eq!(failed.video_manifest, Check::NotRun);
    }
}

#[test]
fn invalid_anchors_and_denied_replies_leave_the_authorized_revision_intact() {
    let slides = review_slides(&lesson().snapshot().slides);
    let mut draft = DeckVersion::new(OWNER, 0, slides).unwrap();
    // Next Steps has no callout with the budget object's ID.
    let wrong_slide = Anchor {
        slide: NEXT_STEPS,
        ..ANCHOR
    };
    assert_eq!(
        draft.add_comment(EDITOR, 7, wrong_slide, QUESTION, DATE),
        Err(ReviewError::InvalidAnchor)
    );
    draft
        .add_comment(EDITOR, 7, ANCHOR, QUESTION, DATE)
        .unwrap();
    let reader = Member {
        actor: "Observer",
        role: Role::ReadOnly,
    };
    let first = draft.export(reader).unwrap();
    assert_eq!(
        draft.reply(reader, 7, 0, REPLY, DATE),
        Err(ReviewError::Denied)
    );
    assert_eq!(
        draft.reply(OWNER, 7, 1, REPLY, DATE),
        Err(ReviewError::InvalidMessage)
    );
    assert_eq!(draft.export(reader).unwrap(), first);

    let removed = Member {
        actor: reader.actor,
        role: Role::Removed {
            revoked_at_revision: 2,
        },
    };
    let prior = DeckVersion::reopen(removed, 1, &first).unwrap();
    assert_eq!(draft.reply(OWNER, 7, 0, REPLY, DATE), Ok(1));
    assert_eq!(draft.read(removed), Err(ReviewError::Denied));
    assert_eq!(
        compare_versions(removed, &prior, &draft),
        Err(ReviewError::Denied)
    );
    let second = draft.export(reader).unwrap();
    assert!(matches!(
        DeckVersion::reopen(removed, 1, &second),
        Err(ReviewError::Denied)
    ));
    assert_eq!(prior.export(removed).unwrap(), first);
}

#[test]
fn revoked_retake_preserves_the_captioned_export_until_a_new_take_is_accepted() {
    let document = lesson();
    let deck = SlideshowDeck::from_snapshot(&document.snapshot());
    let mut course = narrated(&deck, document.original_bytes());
    let times = rehearsals();
    let original = course.export(&times, OPTIONS).unwrap();
    assert_eq!(
        course.start_recording(BUDGET, Denied),
        Err(RecordingError::Refused(Denied))
    );
    course.start_recording(BUDGET, Granted).unwrap();
    let recording = course.recordings().clone();
    assert_eq!(
        course.attach_recording(BUDGET, Revoked, b"new", 999),
        Err(RecordingError::Refused(Revoked))
    );
    assert_eq!(course.recordings(), &recording);
    let blocked = course.export(&times, OPTIONS).unwrap_err();
    assert_eq!(blocked.narration, Check::Failed(Issue::RecordingInProgress));
    course.cancel_recording();
    assert_eq!(course.export(&times, OPTIONS).unwrap(), original);

    course.start_recording(BUDGET, Granted).unwrap();
    course
        .attach_recording(BUDGET, Granted, b"new", 999)
        .unwrap();
    let failed = course.export(&times, OPTIONS).unwrap_err();
    assert_eq!(
        failed.captions,
        Check::Failed(Issue::Captions(BUDGET, CaptionError::InvalidTime(1)))
    );
    assert_eq!(
        [failed.video_manifest, failed.handouts, failed.pdf],
        [Check::NotRun; 3]
    );
}
