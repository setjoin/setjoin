//! D17 (#1147) recording, caption interchange and offline export boundaries.

use setjoin_presentation_format::{
    courseware::{
        CaptionError,
        CaptionFormat::{Srt, WebVtt},
        CaptionTrack, Check, Courseware, Cue, ExportChecks, ExportOptions, Issue, RecordingError,
        RecordingPermission::{Granted, Revoked},
        Rehearsal, TrackKind, MAX_ARTIFACT_BYTES, MAX_CUES, MAX_SLIDE_MS, MAX_TEXT_BYTES,
        MAX_TOTAL_CUES, MAX_TRACKS_PER_SLIDE, MAX_TRACK_BYTES,
    },
    SlideId, SlideshowDeck, SlideshowSlide,
};
use sha2::{Digest, Sha256};

const SOURCE: &[u8] = b"synthetic lesson";
const INTRO: SlideId = SlideId(300);
const END: SlideId = SlideId(256);
const TAKE: &[u8] = b"chime";

fn slide(id: SlideId) -> SlideshowSlide {
    SlideshowSlide::new(id, false, vec!["Lesson".into()], "")
}

fn timing(slide: SlideId, duration_ms: u32) -> Rehearsal {
    Rehearsal {
        slide,
        duration_ms,
        tracks: vec![CaptionTrack {
            kind: TrackKind::ClosedCaptions,
            language: "en".into(),
            cues: Srt
                .parse("1\n00:00:00,000 --> 00:00:00,500\n[bell]\n")
                .unwrap(),
        }],
    }
}

fn budget(bytes: usize) -> ExportOptions {
    ExportOptions {
        media_budget_bytes: Some(bytes),
        ..ExportOptions::default()
    }
}

fn record(course: &mut Courseware<'_>, slide: SlideId, audio: &[u8], ms: u32) {
    course.start_recording(slide, Granted).unwrap();
    course.attach_recording(slide, Granted, audio, ms).unwrap();
}

#[test]
fn retake_replaces_one_reference_and_identical_audio_is_budgeted_per_slide() {
    let deck = SlideshowDeck::new(vec![slide(INTRO), slide(END)]);
    let mut course = Courseware::new(SOURCE, &deck);
    let times = [timing(END, 800), timing(INTRO, 1200)];
    record(&mut course, INTRO, TAKE, 500);
    record(&mut course, END, b"old", 800);
    let original = course
        .export(&times, budget(TAKE.len() + b"old".len()))
        .unwrap();

    course.start_recording(END, Granted).unwrap();
    let pending = course.recordings().clone();
    assert_eq!(
        course.attach_recording(END, Revoked, TAKE, 500),
        Err(RecordingError::Refused(Revoked))
    );
    for ms in [0, MAX_SLIDE_MS + 1] {
        assert_eq!(
            course.attach_recording(END, Granted, TAKE, ms),
            Err(RecordingError::InvalidMedia)
        );
    }
    assert_eq!(course.recordings(), &pending);
    let two = Check::Ready { items: 2 };
    let blocked = ExportChecks {
        narration: Check::Failed(Issue::RecordingInProgress),
        rehearsal: two,
        captions: two,
        ..ExportChecks::default()
    };
    assert_eq!(*course.export(&times, budget(0)).unwrap_err(), blocked);

    course.attach_recording(END, Granted, TAKE, 500).unwrap();
    assert_eq!(course.recordings().active(), None);
    let total = TAKE.len() * 2;
    for (options, issue) in [
        (ExportOptions::default(), Issue::MissingMediaBudget),
        (budget(total - 1), Issue::MediaOverBudget),
    ] {
        assert_eq!(
            *course.export(&times, options).unwrap_err(),
            ExportChecks {
                narration: Check::Failed(issue),
                ..blocked
            }
        );
    }
    let out = course.export(&times, budget(total)).unwrap();
    assert_eq!(out.plan.media_bytes, total);
    assert_eq!(out.plan.duration_ms, 2000);
    assert_eq!(out.plan.scenes.len(), 2);
    assert_eq!(out.plan.scenes[0], original.plan.scenes[0]);
    assert_eq!(out.plan.scenes[1].slide, END);
    assert_eq!(out.plan.scenes[1].start_ms, 1200);
    let audio = format!("audio {:x} {} 500\n", Sha256::digest(TAKE), TAKE.len());
    assert_eq!(out.video_manifest.matches(audio.as_str()).count(), 2);
    assert_eq!(out.handouts, original.handouts);
    assert_eq!(out.pdf, original.pdf);
}

#[test]
fn translation_uses_audio_end_and_unicode_rate_even_with_rehearsal_time_left() {
    let deck = SlideshowDeck::new(vec![slide(INTRO)]);
    let mut course = Courseware::new(SOURCE, &deck);
    record(&mut course, INTRO, TAKE, 600);
    let mut times = [timing(INTRO, 900)];
    let translation = WebVtt
        .parse(concat!(
            "WEBVTT\n\n00:00.000 --> 00:00.500\nA &amp; B\n\n",
            "last\n00:00.500 --> 00:00.600\né\n猫\n",
        ))
        .unwrap();
    times[0].tracks.push(CaptionTrack {
        kind: TrackKind::Subtitles,
        language: "fr-CA".into(),
        cues: translation,
    });
    let options = budget(TAKE.len());
    let out = course.export(&times, options).unwrap();
    assert_eq!(out.checks.captions, Check::Ready { items: 3 });
    assert!(out
        .video_manifest
        .ends_with("track Subtitles fr-CA\ncue 0 500 5\nA & B\ncue 500 600 6\né\n猫\n"));
    let page =
        "Slide 300\nLesson\n\nClosedCaptions (en)\n[bell]\n\nSubtitles (fr-CA)\nA & B\né\n猫\n";
    assert_eq!(out.pdf.pages, [page]);
    assert_eq!(out.handouts, format!("Rehearsal 900 ms\n{page}\n"));

    // Two Unicode scalars in 100 ms, with the line break excluded.
    for (end_ms, error) in [
        (599, CaptionError::ReadingRate(2)),
        (601, CaptionError::InvalidTime(2)),
    ] {
        times[0].tracks[1].cues[1].end_ms = end_ms;
        let failed = course.export(&times, options).unwrap_err();
        assert_eq!(
            *failed,
            ExportChecks {
                narration: Check::Ready { items: 1 },
                rehearsal: Check::Ready { items: 1 },
                captions: Check::Failed(Issue::Captions(INTRO, error)),
                ..ExportChecks::default()
            }
        );
    }
    times[0].tracks[1].cues[1].end_ms = 600;
    times[0].tracks.remove(0);
    let short = budget(TAKE.len() - 1);
    let failed = course.export(&times, short).unwrap_err();
    assert_eq!(
        *failed,
        ExportChecks {
            narration: Check::Failed(Issue::MediaOverBudget),
            rehearsal: Check::Ready { items: 1 },
            captions: Check::Failed(Issue::Captions(INTRO, CaptionError::Missing)),
            ..ExportChecks::default()
        }
    );

    // A rehearsal shorter than the take prevents even the caption check.
    times[0].duration_ms = 599;
    assert_eq!(
        *course.export(&times, short).unwrap_err(),
        ExportChecks {
            narration: Check::Failed(Issue::MediaOverBudget),
            rehearsal: Check::Failed(Issue::InvalidRehearsal(INTRO)),
            ..ExportChecks::default()
        }
    );
}

#[test]
fn webvtt_file_limit_counts_escaped_bytes_independently_of_transcript_size() {
    // Each 4,000-character cue expands to 20,000 bytes in WebVTT.
    let mut cues: Vec<_> = (0..14)
        .map(|i| Cue {
            start_ms: i * 200_000,
            end_ms: (i + 1) * 200_000,
            text: if i == 13 {
                "x".into()
            } else {
                "&".repeat(4000)
            },
        })
        .collect();
    let remaining = MAX_TRACK_BYTES - WebVtt.format(&cues).unwrap().len();
    cues[13].text.push_str(&"x".repeat(remaining));
    let encoded = WebVtt.format(&cues).unwrap();
    assert_eq!(encoded.len(), MAX_TRACK_BYTES);
    assert_eq!(WebVtt.parse(&encoded).unwrap(), cues);
    assert_eq!(WebVtt.parse(&(encoded + "\n")), Err(CaptionError::TooLarge));

    cues[13].text.push('x');
    assert_eq!(WebVtt.format(&cues), Err(CaptionError::TooLarge));
    let srt = Srt.format(&cues).unwrap();
    let mut times = [timing(INTRO, 2_800_000)];
    times[0].tracks[0].cues = Srt.parse(&srt).unwrap();
    assert_eq!(times[0].tracks[0].cues, cues);
    let deck = SlideshowDeck::new(vec![slide(INTRO)]);
    let out = Courseware::new(SOURCE, &deck)
        .export(&times, ExportOptions::default())
        .unwrap();
    assert_eq!(out.checks.captions, Check::Ready { items: 14 });
    assert!(out.pdf.pages[0].ends_with(&format!("{}\n", cues[13].text)));
}

fn full_rehearsal() -> Rehearsal {
    // Each cue fits the rate limit at 32 scalars in two seconds.
    let text = "🌍".repeat(32);
    let cues: Vec<_> = (0..MAX_CUES as u32)
        .map(|i| Cue {
            start_ms: i * 2000,
            end_ms: (i + 1) * 2000,
            text: text.clone(),
        })
        .collect();
    assert_eq!(
        text.len() * cues.len() * MAX_TRACKS_PER_SLIDE,
        MAX_TEXT_BYTES
    );
    Rehearsal {
        slide: INTRO,
        duration_ms: MAX_SLIDE_MS,
        tracks: (0..MAX_TRACKS_PER_SLIDE)
            .map(|i| CaptionTrack {
                kind: TrackKind::ClosedCaptions,
                language: format!("x-track{i}"),
                cues: cues.clone(),
            })
            .collect(),
    }
}

#[test]
fn aggregate_cue_and_text_limits_are_independent_of_per_slide_track_count() {
    let deck = SlideshowDeck::new(vec![slide(INTRO), slide(END)]);
    let mut course = Courseware::new(SOURCE, &deck);
    record(&mut course, INTRO, TAKE, MAX_SLIDE_MS);
    let options = budget(TAKE.len());
    let mut times = [full_rehearsal(), timing(END, 500)];
    let extra = times[1].tracks.pop().unwrap();
    let out = course.export(&times, options).unwrap();
    assert_eq!(
        out.checks.captions,
        Check::Ready {
            items: MAX_TOTAL_CUES
        }
    );
    assert_eq!(out.pdf.pages[0].matches('🌍').count(), 32 * MAX_TOTAL_CUES);

    let rejected = |times: &[Rehearsal], issue| {
        assert_eq!(
            *course.export(times, options).unwrap_err(),
            ExportChecks {
                narration: Check::Ready { items: 1 },
                rehearsal: Check::Ready { items: 2 },
                captions: Check::Failed(issue),
                ..ExportChecks::default()
            }
        );
    };
    times[0].tracks[0].cues[0].text.push('x');
    rejected(&times, Issue::TextLimit);

    // Leave ample byte headroom and add exactly one cue on the next slide.
    times[0].tracks[0].cues[0].text = "a".into();
    times[1].tracks.push(extra);
    rejected(&times, Issue::TextLimit);

    // Split a track without changing the total cue count or text size.
    times[1].tracks.clear();
    let last = times[0].tracks[0].cues.pop().unwrap();
    times[0].tracks.push(CaptionTrack {
        kind: TrackKind::Subtitles,
        language: "de".into(),
        cues: vec![last],
    });
    rejected(&times, Issue::Captions(INTRO, CaptionError::TooLarge));
}

#[test]
fn storyboard_counts_framing_bytes_and_releases_nothing_one_byte_over() {
    let times = [full_rehearsal()];
    let export = |line_bytes| {
        let mut first = slide(INTRO);
        first.lines[0] = "a".repeat(line_bytes);
        let deck = SlideshowDeck::new(vec![first]);
        Courseware::new(SOURCE, &deck).export(&times, ExportOptions::default())
    };
    // Keep the page length prefix at six digits while filling the storyboard.
    let seed = 100_000;
    let overhead = export(seed).unwrap().video_manifest.len() - seed;
    let line_bytes = MAX_ARTIFACT_BYTES - overhead;
    let out = export(line_bytes).unwrap();
    assert_eq!(out.video_manifest.len(), MAX_ARTIFACT_BYTES);
    assert_eq!(out.checks.pdf, Check::Ready { items: 1 });
    assert_eq!(
        *export(line_bytes + 1).unwrap_err(),
        ExportChecks {
            video_manifest: Check::Failed(Issue::ArtifactLimit),
            handouts: Check::NotRun,
            pdf: Check::NotRun,
            ..out.checks
        }
    );
}

#[test]
fn hidden_notes_can_block_a_new_audio_digest_even_with_notes_enabled() {
    let hidden = SlideshowSlide::new(
        SlideId(301),
        true,
        vec![],
        format!("  {:x}  ", Sha256::digest(TAKE)),
    );
    let deck = SlideshowDeck::new(vec![slide(INTRO), hidden]);
    let mut course = Courseware::new(SOURCE, &deck);
    let times = [timing(INTRO, 500)];
    let options = ExportOptions {
        include_speaker_notes: true,
        ..budget(TAKE.len())
    };
    record(&mut course, INTRO, b"voice", 500);
    let before = course.export(&times, options).unwrap();
    assert_eq!(before.plan.scenes.len(), 1);
    record(&mut course, INTRO, TAKE, 500);
    assert_eq!(
        *course.export(&times, options).unwrap_err(),
        ExportChecks {
            video_manifest: Check::Failed(Issue::NotesCollision),
            handouts: Check::NotRun,
            pdf: Check::NotRun,
            ..before.checks
        }
    );
    record(&mut course, INTRO, b"voice", 500);
    assert_eq!(course.export(&times, options).unwrap(), before);
}
