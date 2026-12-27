#![forbid(unsafe_code)]

use setjoin_presentation_format::{
    courseware::{
        CaptionError, CaptionTrack, Check, Courseware, Cue, ExportOptions, Issue,
        RecordingPermission::Granted, Rehearsal, TrackKind,
    },
    presenter_notes_isolator::{
        project_audience, project_presenter, ProjectionError, ProjectionRole,
    },
    review::{Anchor, DeckVersion, Member, ReviewShape, ReviewSlide, Role},
    DisplayEvent, DisplayId, FocusTarget, ObjectId, SlideId, SlideshowController, SlideshowDeck,
    SlideshowSlide,
};
use sha2::{Digest, Sha256};

const OWNER: Member<'_> = Member {
    actor: "Ada",
    role: Role::Owner,
};
const EDITOR: Member<'_> = Member {
    actor: "Bo",
    role: Role::Editor,
};
const INTRO: SlideId = SlideId(300);
const END: SlideId = SlideId(256);
const SOURCE: &[u8] = b"lesson source";
const TAKE: &[u8] = b"closing narration";

fn reviewed() -> DeckVersion {
    let slide = |id, hidden, text: &str| ReviewSlide {
        id,
        hidden,
        shapes: vec![ReviewShape {
            id: ObjectId(2),
            text: text.into(),
        }],
    };
    let mut version = DeckVersion::new(
        OWNER,
        10,
        vec![
            slide(INTRO, false, "Superseded draft"),
            slide(SlideId(270), true, "Answer key"),
            slide(END, false, "Summary"),
        ],
    )
    .unwrap();
    let anchor = Anchor {
        slide: INTRO,
        object: Some(ObjectId(2)),
        position: None,
    };
    version
        .add_comment(EDITOR, 1, anchor, "Replace draft", "2026-01-01")
        .unwrap();
    version
        .edit_slide_text(OWNER, INTRO, ObjectId(2), "Lesson")
        .unwrap();
    version
        .reply(OWNER, 1, 0, "Private reply", "2026-01-02")
        .unwrap();
    version.resolve(EDITOR, 1, "2026-01-03").unwrap();
    DeckVersion::reopen(OWNER, 14, &version.export(OWNER).unwrap()).unwrap()
}

// The host supplies the slideshow and threads from the same revision.
fn slideshow(version: &DeckVersion) -> SlideshowDeck {
    let view = version.read(OWNER).unwrap();
    SlideshowDeck::new(
        view.slides
            .iter()
            .map(|slide| {
                let lines = slide
                    .shapes
                    .iter()
                    .map(|shape| shape.text.clone())
                    .collect();
                SlideshowSlide::new(slide.id, slide.hidden, lines, "Instructor reminder")
            })
            .collect(),
    )
}

#[test]
fn resolved_discussion_stays_private_during_playback_and_blocks_later_leaks() {
    let mut version = reviewed();
    let deck = slideshow(&version);
    let threads = version.read(OWNER).unwrap().threads;
    let private = project_presenter(ProjectionRole::Presenter, &deck, threads, 1024).unwrap();
    assert_eq!(private[0].comments, ["Replace draft", "Private reply"]);
    let public = project_audience(ProjectionRole::Audience, &deck, threads, 1024).unwrap();
    assert_eq!(public.len(), 2);
    let mut show = SlideshowController::new(deck, FocusTarget::new("editor"));
    show.handle_display_event(DisplayEvent::DisplayAttached {
        display: DisplayId(1),
        primary: true,
    });
    let first = show.enter_fullscreen().unwrap();
    let last = show.next_slide().unwrap();
    for (output, projected, id, text) in [
        (first, &public[0], INTRO, "Lesson"),
        (last, &public[1], END, "Summary"),
    ] {
        assert_eq!(output.audience_frames.len(), 1);
        let actual = output.audience_frames[0].slide().unwrap();
        assert_eq!(actual.slide_id, id);
        assert_eq!(actual.lines, [text]);
        assert_eq!(projected.slide_id, id);
        assert_eq!(projected.lines, actual.lines);
    }

    version
        .edit_slide_text(EDITOR, END, ObjectId(2), "Private reply")
        .unwrap();
    assert_eq!(
        project_audience(
            ProjectionRole::Audience,
            &slideshow(&version),
            version.read(OWNER).unwrap().threads,
            1024
        ),
        Err(ProjectionError::PrivateTextCollision)
    );
}

fn rehearsals() -> [Rehearsal; 2] {
    [
        Rehearsal {
            slide: INTRO,
            duration_ms: 1750,
            tracks: vec![],
        },
        Rehearsal {
            slide: END,
            duration_ms: 1200,
            tracks: vec![CaptionTrack {
                kind: TrackKind::ClosedCaptions,
                language: "en".into(),
                cues: vec![Cue {
                    start_ms: 100,
                    end_ms: 900,
                    text: "Résumé".into(),
                }],
            }],
        },
    ]
}

fn narrated(deck: &SlideshowDeck) -> (Courseware<'_>, ExportOptions) {
    let mut course = Courseware::new(SOURCE, deck);
    course.start_recording(END, Granted).unwrap();
    course.attach_recording(END, Granted, TAKE, 900).unwrap();
    (
        course,
        ExportOptions {
            media_budget_bytes: Some(TAKE.len()),
            ..ExportOptions::default()
        },
    )
}

#[test]
fn replacing_a_take_revalidates_slide_local_cues_before_releasing_artifacts() {
    let deck = slideshow(&reviewed());
    let (mut course, options) = narrated(&deck);
    let mut times = rehearsals();
    assert!(course.export(&times, options).is_ok());
    course.start_recording(END, Granted).unwrap();
    course
        .attach_recording(END, Granted, b"shorter", 899)
        .unwrap();
    let failure = course.export(&times, options).unwrap_err();
    assert_eq!(
        failure.captions,
        Check::Failed(Issue::Captions(END, CaptionError::InvalidTime(1)))
    );
    assert_eq!(
        [failure.video_manifest, failure.handouts, failure.pdf],
        [Check::NotRun; 3]
    );
    times[1].tracks[0].cues[0].end_ms = 899;
    let fixed = course.export(&times, options).unwrap();
    assert!(fixed
        .video_manifest
        .contains(&format!("audio {:x} 7 899\n", Sha256::digest(b"shorter"))));
    assert!(fixed.video_manifest.contains("cue 100 899 8\nRésumé\n"));
}

#[test]
fn discussion_only_revision_and_reordered_rehearsals_preserve_export_bytes() {
    let mut version = reviewed();
    let deck = slideshow(&version);
    let (course, options) = narrated(&deck);
    let mut times = rehearsals();
    let bundle = course.export(&times, options).unwrap();
    version
        .add_comment(
            EDITOR,
            2,
            Anchor {
                slide: END,
                object: None,
                position: None,
            },
            "Unresolved question",
            "2026-01-04",
        )
        .unwrap();
    let revised = slideshow(&version);
    let (again, options) = narrated(&revised);
    times.reverse();
    assert_eq!(again.export(&times, options).unwrap(), bundle);
    assert_eq!(
        bundle.plan.original_sha256,
        format!("{:x}", Sha256::digest(SOURCE))
    );
    assert_eq!(bundle.plan.duration_ms, 2950);
    assert_eq!(bundle.plan.scenes.len(), 2);
    assert_eq!(bundle.plan.scenes[1].start_ms, 1750);
    let audio = Sha256::digest(TAKE);
    assert_eq!(
        bundle.video_manifest,
        format!(
            concat!(
                "STORYBOARD 1 ms\nscene 300 0 1750\npage 17\nSlide 300\nLesson\n\n",
                "scene 256 1750 1200\naudio {:x} {} 900\npage 18\nSlide 256\nSummary\n\n",
                "track ClosedCaptions en\ncue 100 900 8\nRésumé\n"
            ),
            audio,
            TAKE.len()
        )
    );
    let intro = "Slide 300\nLesson\n";
    let end = "Slide 256\nSummary\n\nClosedCaptions (en)\nRésumé\n";
    assert_eq!(bundle.pdf.pages, [intro, end]);
    assert_eq!(
        bundle.handouts,
        format!("Rehearsal 1750 ms\n{intro}\nRehearsal 1200 ms\n{end}\n")
    );
    assert_eq!(
        bundle.pdf.manifest,
        format!(
            "PDF-PAGES 1 UTF-8\npage 1 300 {} {:x}\npage 2 256 {} {:x}\n",
            intro.len(),
            Sha256::digest(intro.as_bytes()),
            end.len(),
            Sha256::digest(end.as_bytes())
        )
    );
}
