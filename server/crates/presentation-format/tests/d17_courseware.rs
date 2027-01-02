//! Synthetic, in-memory D17 contracts. No host media, files or credentials.
#![forbid(unsafe_code)]

use setjoin_presentation_format::{
    courseware::{CaptionFormat::*, RecordingPermission::*, *},
    SlideId, SlideshowDeck, SlideshowSlide,
};
use sha2::{Digest, Sha256};

const ORIGINAL: &[u8] = b"synthetic deck 2024-06-15";
const A: SlideId = SlideId(256);
const B: SlideId = SlideId(257);
const HIDDEN: SlideId = SlideId(258);
const SECRET: &str = "仅讲师可见 (private)";
const OMIT: &str = "hidden-only";
const AUDIO: &[u8] = b"synthetic take";

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn slide(id: SlideId, text: &str, notes: &str) -> SlideshowSlide {
    SlideshowSlide::new(id, id == HIDDEN, vec![text.into()], notes)
}

fn deck() -> SlideshowDeck {
    SlideshowDeck::new(vec![
        slide(A, "Introduction", SECRET),
        slide(HIDDEN, "Invisible slide", OMIT),
        slide(B, "总结", ""),
    ])
}

fn cue(start_ms: u32, end_ms: u32, text: &str) -> Cue {
    Cue {
        start_ms,
        end_ms,
        text: text.into(),
    }
}

fn track() -> CaptionTrack {
    CaptionTrack {
        kind: TrackKind::ClosedCaptions,
        language: "en-US".into(),
        cues: vec![cue(0, 500, "Hello"), cue(500, 1000, "[bell]")],
    }
}

fn timing(slide: SlideId) -> Rehearsal {
    Rehearsal {
        slide,
        duration_ms: 1500,
        tracks: Vec::new(),
    }
}

fn timings() -> [Rehearsal; 2] {
    let mut first = timing(A);
    first.tracks.push(track());
    [first, timing(B)]
}

fn budget(bytes: usize) -> ExportOptions {
    ExportOptions {
        media_budget_bytes: Some(bytes),
        ..ExportOptions::default()
    }
}

fn record(course: &mut Courseware<'_>, id: SlideId) {
    course.start_recording(id, Granted).unwrap();
    course.attach_recording(id, Granted, AUDIO, 1000).unwrap();
}

fn failure(deck: &SlideshowDeck, timings: &[Rehearsal], options: ExportOptions) -> ExportChecks {
    let source = ORIGINAL.to_vec();
    let before = digest(&source);
    let snapshot = deck.clone();
    let course = Courseware::new(&source, deck);
    let report = course.export(timings, options).unwrap_err();
    assert_eq!(digest(&source), before);
    assert_eq!(*deck, snapshot);
    assert_eq!(course.recordings(), &Recordings::default());
    *report
}

#[test]
fn permission_is_checked_at_both_boundaries_even_for_replacement() {
    let deck = deck();
    let snapshot = deck.clone();
    let source = ORIGINAL.to_vec();
    let before = digest(&source);
    let mut course = Courseware::new(&source, &deck);
    assert_eq!(RecordingPermission::default(), Missing);
    for permission in [Missing, Denied, Revoked] {
        let refusal = Err(RecordingError::Refused(permission));
        let idle = course.recordings().clone();
        assert_eq!(course.start_recording(A, permission), refusal);
        assert_eq!(course.attach_recording(A, permission, AUDIO, 1000), refusal);
        assert_eq!(course.recordings(), &idle);

        record(&mut course, A);
        course.start_recording(A, Granted).unwrap();
        let active = course.recordings().clone();
        assert_eq!(active.active(), Some(A));
        assert_eq!(
            course.attach_recording(A, permission, b"replacement", 1),
            refusal
        );
        assert_eq!(course.recordings(), &active);
        let checks = course.export(&timings(), budget(AUDIO.len())).unwrap_err();
        assert_eq!(checks.narration, Check::Failed(Issue::RecordingInProgress));
        assert_eq!(checks.video_manifest, Check::NotRun);
        assert_eq!(course.recordings(), &active);
        course.cancel_recording();
        assert_eq!(course.recordings().track(A).unwrap().sha256, digest(AUDIO));
    }
    assert_eq!(deck, snapshot);
    assert_eq!(digest(&source), before);
}

#[test]
fn recording_requires_an_unambiguous_visible_slide_and_matching_session() {
    let deck = deck();
    let mut course = Courseware::new(ORIGINAL, &deck);
    for id in [HIDDEN, SlideId(999)] {
        assert_eq!(
            course.start_recording(id, Granted),
            Err(RecordingError::UnavailableSlide(id))
        );
    }
    course.start_recording(A, Granted).unwrap();
    assert_eq!(
        course.start_recording(B, Granted),
        Err(RecordingError::AlreadyRecording)
    );
    assert_eq!(
        course.attach_recording(B, Granted, AUDIO, 1),
        Err(RecordingError::NoMatchingSession)
    );
    for (bytes, ms) in [
        (&[][..], 1),
        (AUDIO, 0),
        (AUDIO, u32::MAX),
        (&vec![0; MAX_RECORDING_BYTES + 1], 1),
    ] {
        assert_eq!(
            course.attach_recording(A, Granted, bytes, ms),
            Err(RecordingError::InvalidMedia)
        );
        assert_eq!(course.recordings().active(), Some(A));
        assert_eq!(course.recordings().track(A), None);
    }
    course
        .attach_recording(A, Granted, AUDIO, MAX_SLIDE_MS)
        .unwrap();
    assert_eq!(course.recordings().active(), None);
    assert_eq!(
        course.attach_recording(A, Granted, AUDIO, 1),
        Err(RecordingError::NoMatchingSession)
    );
}

#[test]
fn deterministic_storyboard_handouts_and_pdf_pages_follow_visible_deck_order() {
    let deck = deck();
    let snapshot = deck.clone();
    let source = ORIGINAL.to_vec();
    let before = digest(&source);
    let mut course = Courseware::new(&source, &deck);
    record(&mut course, A);
    let mut times = timings();
    times[0].tracks.push(CaptionTrack {
        kind: TrackKind::Subtitles,
        language: "zh-Hans".into(),
        cues: vec![cue(0, 1000, "你好\n[铃声]")],
    });
    let options = budget(AUDIO.len());
    assert!(!options.include_speaker_notes);
    let result = course.export(&times, options).unwrap();
    times.reverse();
    assert_eq!(course.export(&times, options).unwrap(), result);
    let two = Check::Ready { items: 2 };
    assert_eq!(
        result.checks,
        ExportChecks {
            narration: Check::Ready { items: 1 },
            captions: Check::Ready { items: 3 },
            rehearsal: two,
            video_manifest: two,
            handouts: two,
            pdf: two,
        }
    );
    assert_eq!(result.plan.original_sha256, before);
    assert_eq!(result.plan.media_bytes, AUDIO.len());
    assert_eq!(result.plan.duration_ms, 3000);
    assert_eq!(
        result.plan.scenes[0].narration.as_ref().unwrap().sha256,
        digest(AUDIO)
    );
    assert_eq!(
        result.plan.scenes[1],
        Scene {
            slide: B,
            start_ms: 1500,
            duration_ms: 1500,
            narration: None
        }
    );
    assert!(result.video_manifest.contains(&format!(
        "scene 256 0 1500\naudio {} {} 1000",
        digest(AUDIO),
        AUDIO.len()
    )));
    assert!(result
        .video_manifest
        .contains("track ClosedCaptions en-US\ncue 0 500 5\nHello\ncue 500 1000 6\n[bell]"));
    assert!(result.video_manifest.contains("scene 257 1500 1500"));
    assert!(result
        .handouts
        .contains("Rehearsal 1500 ms\nSlide 257\n总结"));
    assert_eq!(result.pdf.pages.len(), 2);
    let mut manifest = String::from("PDF-PAGES 1 UTF-8\n");
    for (i, page) in result.pdf.pages.iter().enumerate() {
        manifest.push_str(&format!(
            "page {} {} {} {}\n",
            i + 1,
            256 + i,
            page.len(),
            digest(page.as_bytes())
        ));
    }
    assert_eq!(result.pdf.manifest, manifest);
    for output in [
        &result.handouts,
        &result.video_manifest,
        &result.pdf.pages[0],
    ] {
        assert!(output.contains("你好\n[铃声]"));
        assert!(output.contains("Introduction"));
        assert!(!output.contains('\r'));
    }
    let all = format!("{result:?}");
    for excluded in [SECRET, OMIT, "Invisible slide", "synthetic take"] {
        assert!(!all.contains(excluded));
    }
    let selected = course
        .export(
            &times,
            ExportOptions {
                include_speaker_notes: true,
                ..options
            },
        )
        .unwrap();
    for output in [
        &selected.handouts,
        &selected.video_manifest,
        &selected.pdf.pages[0],
    ] {
        assert!(output.contains(SECRET));
    }
    assert!(!format!("{selected:?}").contains(OMIT));
    assert_eq!(digest(&source), before);
    assert_eq!(deck, snapshot);
}

#[test]
fn collisions_in_generated_metadata_fail_the_respective_artifact() {
    let single = |note: &str| {
        let deck = SlideshowDeck::new(vec![slide(A, "public", note)]);
        failure(&deck, &[timing(A)], ExportOptions::default())
    };
    let failed = Check::Failed(Issue::NotesCollision);
    for note in ["STORYBOARD", "secret\r\n public \nextra", &digest(ORIGINAL)] {
        let report = single(note);
        assert_eq!(report.video_manifest, failed);
        assert_eq!(report.handouts, Check::NotRun);
        assert!(!format!("{report:?}").contains(note));
    }
    let report = single("Rehearsal 1500");
    assert_eq!(report.handouts, failed);
    assert_eq!(report.pdf, Check::NotRun);
    assert_eq!(single("PDF-PAGES").pdf, failed);
    assert_eq!(single(&digest(b"Slide 256\npublic\n")).pdf, failed);
}

#[test]
fn excluded_note_boundaries_match_the_line_budget_and_pdf_scan() {
    for separator in ["\r\n", "\r", "\n", "\u{2028}", "\u{2029}"] {
        let note = format!("prefix{separator}  PDF-PAGES  {separator}suffix");
        for include_speaker_notes in [false, true] {
            let hidden =
                SlideshowDeck::new(vec![slide(A, "public", ""), slide(HIDDEN, "draft", &note)]);
            let options = ExportOptions {
                include_speaker_notes,
                ..ExportOptions::default()
            };
            let report = failure(&hidden, &[timing(A)], options);
            assert_eq!(report.video_manifest, Check::Ready { items: 1 });
            assert_eq!(report.handouts, Check::Ready { items: 1 });
            assert_eq!(report.pdf, Check::Failed(Issue::NotesCollision));
            assert!(!format!("{report:?}").contains("PDF-PAGES"));
        }
        let options = ExportOptions::default();
        let collision = format!("prefix{separator} public {separator}suffix");
        let visible = SlideshowDeck::new(vec![slide(A, "public", &collision)]);
        assert_eq!(
            failure(&visible, &[timing(A)], options).video_manifest,
            Check::Failed(Issue::NotesCollision)
        );

        // One public line and 8191 blank note lines fit exactly.
        let bounded = |n| SlideshowDeck::new(vec![slide(A, "public", &separator.repeat(n))]);
        let exact = bounded(8191);
        assert!(Courseware::new(ORIGINAL, &exact)
            .export(&[timing(A)], options)
            .is_ok());
        let over = failure(&bounded(8192), &[timing(A)], options);
        assert_eq!(over.rehearsal, Check::Failed(Issue::TextLimit));
        assert_eq!(over.pdf, Check::NotRun);
    }
}

#[test]
fn notes_cannot_escape_via_another_slide_or_caption_or_hidden_slide_opt_in() {
    let mut times = timings();
    times[0].tracks[0].cues = vec![cue(0, 1500, OMIT)];
    for include_speaker_notes in [false, true] {
        let options = ExportOptions {
            include_speaker_notes,
            ..ExportOptions::default()
        };
        let report = failure(&deck(), &times, options);
        assert_eq!(report.video_manifest, Check::Failed(Issue::NotesCollision));
        assert!(!format!("{report:?}").contains(OMIT));
    }
    let cross = SlideshowDeck::new(vec![slide(A, "public", SECRET), slide(B, SECRET, "")]);
    assert_eq!(
        failure(&cross, &timings(), ExportOptions::default()).video_manifest,
        Check::Failed(Issue::NotesCollision)
    );
}

#[test]
fn media_budgets_are_aggregate_and_rehearsal_must_cover_audio() {
    let deck = deck();
    let mut course = Courseware::new(ORIGINAL, &deck);
    let before = digest(ORIGINAL);
    record(&mut course, A);
    record(&mut course, B);
    let snapshot = course.recordings().clone();
    let mut times = timings();
    times[1].tracks.push(track());
    let bytes = AUDIO.len() * 2;
    for (options, issue) in [
        (ExportOptions::default(), Issue::MissingMediaBudget),
        (budget(bytes - 1), Issue::MediaOverBudget),
    ] {
        let checks = course.export(&times, options).unwrap_err();
        assert_eq!(checks.narration, Check::Failed(issue));
        assert_eq!(checks.captions, Check::Ready { items: 4 });
        assert_eq!(checks.video_manifest, Check::NotRun);
    }
    assert_eq!(
        course
            .export(&times, budget(bytes))
            .unwrap()
            .plan
            .media_bytes,
        bytes
    );
    times[1].duration_ms = 999;
    assert_eq!(
        course.export(&times, budget(bytes)).unwrap_err().rehearsal,
        Check::Failed(Issue::InvalidRehearsal(B))
    );
    assert_eq!(course.recordings(), &snapshot);
    assert_eq!(digest(ORIGINAL), before);
}

#[test]
fn caption_formats_accept_bom_crlf_multiline_and_adjacent_cues() {
    let cues = [cue(0, 1000, "line 1\n字幕"), cue(1000, MAX_SLIDE_MS, "end")];
    let canonical = "WEBVTT\n\n00:00:00.000 --> 00:00:01.000\nline 1\n字幕\n\n00:00:01.000 --> 01:00:00.000\nend\n\n";
    assert_eq!(WebVtt.format(&cues).unwrap(), canonical);
    let short = canonical.replace("00:00:00.000", "first\n00:00.000");
    assert_eq!(WebVtt.parse(&short).unwrap(), cues);
    assert_eq!(Srt.format(&cues).unwrap(), "1\n00:00:00,000 --> 00:00:01,000\nline 1\n字幕\n\n2\n00:00:01,000 --> 01:00:00,000\nend\n\n");
    for format in [WebVtt, Srt] {
        let text = format.format(&cues).unwrap();
        let crlf = format!("\u{feff}{}", text.trim_end().replace('\n', "\r\n"));
        assert_eq!(format.parse(&crlf).unwrap(), cues);
        assert_eq!(format.parse(&text).unwrap(), cues);
    }
}

#[test]
fn reject_bad_timestamps_markup_boundaries_and_malformed_tracks() {
    use CaptionError::*;
    assert_eq!(WebVtt.parse("WEBVTT\n"), Err(InvalidHeader));
    assert_eq!(WebVtt.parse("WEBVTT\n\n\n"), Err(Missing));
    assert_eq!(Srt.parse("2\n"), Err(Syntax(1)));
    assert_eq!(Srt.parse("1\n00:00,000 --> 00:01,000\nHi"), Err(Syntax(1)));
    assert_eq!(WebVtt.parse("WEBVTT\n\nid\nbad"), Err(Syntax(1)));
    for prefix in ["NOTE comment\n", "STYLE\n", "REGION\n", "id\0\n"] {
        let input = format!("WEBVTT\n\n{prefix}00:00.000 --> 00:01.000\nhidden");
        assert_eq!(WebVtt.parse(&input), Err(Syntax(1)));
    }
    assert_eq!(
        WebVtt.parse("WEBVTT\n\n00:00.000-->00:01.000\nx"),
        Err(Syntax(1))
    );
    assert_eq!(
        WebVtt.parse("WEBVTT\n\n00:00.000 --> 00:01.000\n\n"),
        Err(Empty(1))
    );
    for time in [
        "60:00.000",
        "00:60.000",
        "00:01.1",
        "00:01,000",
        "01:00:00:00.000",
        "+0:00.000",
        "0:00.000",
        "00:00.000 align:left",
        "99:99:99.999",
        "🕐",
    ] {
        let input = format!("WEBVTT\n\n00:00.000 --> {time}\ncaption");
        assert_eq!(WebVtt.parse(&input), Err(Syntax(1)), "{time}");
    }
    for format in [WebVtt, Srt] {
        for bad in ["line\n\nline", "a\n \nb", "a\n", "xx\0", "a\rb", "a --> b"] {
            assert_eq!(format.format(&[cue(0, 100, bad)]), Err(Syntax(1)));
        }
        for (start, end) in [(0, 0), (500, 300), (0, MAX_SLIDE_MS + 1), (1, u32::MAX)] {
            assert_eq!(format.format(&[cue(start, end, "a")]), Err(InvalidTime(1)));
        }
        for bad in [cue(900, 1500, "b"), cue(0, 200, "b")] {
            assert_eq!(format.format(&[cue(500, 1000, "a"), bad]), Err(Overlap(2)));
        }
    }
}

#[test]
fn caption_caps_cover_input_output_cue_count_and_aggregate_text() {
    let valid = (0..MAX_CUES as u32)
        .map(|i| cue(i, i + 1, "x"))
        .collect::<Vec<_>>();
    let text = WebVtt.format(&valid).unwrap();
    assert_eq!(WebVtt.parse(&text).unwrap(), valid);
    assert_eq!(
        WebVtt.parse(&format!("{text}00:02.000 --> 00:03.000\nextra")),
        Err(CaptionError::TooLarge)
    );
    assert_eq!(
        WebVtt.parse(&"x".repeat(MAX_TRACK_BYTES + 1)),
        Err(CaptionError::TooLarge)
    );
    assert_eq!(
        Srt.format(&vec![cue(0, 1, "x"); MAX_CUES + 1]),
        Err(CaptionError::TooLarge)
    );
    assert_eq!(
        Srt.format(&[cue(0, 1, &"x".repeat(MAX_CUE_BYTES + 1))]),
        Err(CaptionError::TooLarge)
    );
    let mut large = (0..(MAX_TRACK_BYTES / MAX_CUE_BYTES) as u32)
        .map(|i| cue(i, i + 1, &"a".repeat(MAX_CUE_BYTES)))
        .collect::<Vec<_>>();
    assert_eq!(WebVtt.format(&large), Err(CaptionError::TooLarge));
    large.push(cue(1000, 2000, "x"));
    assert_eq!(Srt.format(&large), Err(CaptionError::TooLarge));
}

#[test]
fn webvtt_escapes_cue_text_decodes_named_refs_and_rejects_raw_markup() {
    use CaptionError::*;
    let cues = [
        cue(0, 1000, "p < 0.05 & y > 0"),
        cue(1000, 2000, "Vec<u8> and <v Fake>text</v>"),
    ];
    let formatted = WebVtt.format(&cues).unwrap();
    assert!(formatted.contains("p &lt; 0.05 &amp; y &gt; 0"));
    assert!(formatted.contains("Vec&lt;u8&gt; and &lt;v Fake&gt;text&lt;/v&gt;"));
    assert_eq!(WebVtt.parse(&formatted).unwrap(), cues);

    let with_refs = "WEBVTT\n\n00:00.000 --> 00:01.000\nA&nbsp;&amp;&lrm;B&rlm;&lt;C&gt;\n\n";
    let parsed = WebVtt.parse(with_refs).unwrap();
    assert_eq!(parsed[0].text, "A\u{00a0}&\u{200e}B\u{200f}<C>");

    for bad in [
        "<b>bold</b>",
        "<c.yellow>hi</c>",
        "a > b",
        "a & b",
        "&bogus;",
        "--&gt;",
        "&#60;",
        "&amp",
    ] {
        let input = format!("WEBVTT\n\n00:00.000 --> 00:01.000\n{bad}\n\n");
        assert_eq!(WebVtt.parse(&input), Err(Syntax(1)), "{bad}");
    }
}

#[test]
fn crlf_notes_count_once_per_line_and_bcp47_primary_subtag_is_checked() {
    let notes = "crlf_note_line\r\n".repeat(4097);
    let d = SlideshowDeck::new(vec![slide(A, "title", &notes), slide(B, "body", "")]);
    let course = Courseware::new(ORIGINAL, &d);
    let out = course.export(&timings(), budget(0));
    assert!(
        out.is_ok(),
        "4097 CRLF lines must fit MAX_LINES=8192: {out:?}"
    );

    for bad_lang in ["123", "a", "x", "1a-US", "toolonglang"] {
        let mut times = timings();
        let mut t = track();
        t.language = bad_lang.to_string();
        times[0].tracks.push(t);
        let checks = course.export(&times, budget(0)).unwrap_err();
        assert_eq!(
            checks.captions,
            Check::Failed(Issue::Captions(A, CaptionError::InvalidLanguage)),
            "{bad_lang}"
        );
    }

    let mut times = timings();
    let mut t = track();
    t.language = "x-course".to_string();
    times[0].tracks.push(t);
    assert!(course.export(&times, budget(0)).is_ok());

    let over_cap = course.export(&times, budget(MAX_MEDIA_BYTES + 1));
    assert!(over_cap.is_ok());
}

#[test]
fn accessibility_is_checked_against_recording_end_and_unicode_reading_rate() {
    use CaptionError::*;
    let deck = deck();
    let mut course = Courseware::new(ORIGINAL, &deck);
    record(&mut course, A);
    let before = course.recordings().clone();
    let mut subtitles = track();
    subtitles.kind = TrackKind::Subtitles;
    let mut bad_language = track();
    bad_language.language = "en\ncue".into();
    let options = budget(AUDIO.len());
    let check = |tracks, error| {
        let mut times = timings();
        times[0].tracks = tracks;
        let report = course.export(&times, options).unwrap_err();
        assert_eq!(report.captions, Check::Failed(Issue::Captions(A, error)));
        assert_eq!(report.video_manifest, Check::NotRun);
    };
    check(vec![], Missing);
    check(vec![subtitles], Missing);
    check(vec![bad_language], InvalidLanguage);
    check(vec![track(); MAX_TRACKS_PER_SLIDE + 1], TooLarge);
    for (cues, error) in [
        (vec![], Missing),
        (vec![cue(0, 1000, "  ")], Empty(1)),
        (vec![cue(0, 1001, "too late")], InvalidTime(1)),
        (vec![cue(0, 1000, &"字".repeat(21))], ReadingRate(1)),
        (vec![cue(0, 600, "a"), cue(599, 1000, "b")], Overlap(2)),
    ] {
        check(vec![CaptionTrack { cues, ..track() }], error);
    }
    let mut times = timings();
    times[0].tracks[0].cues = vec![cue(0, 1000, &"字".repeat(20))];
    assert!(course.export(&times, options).is_ok());
    assert_eq!(course.recordings(), &before);
}

#[test]
fn invalid_rehearsals_sources_and_ambiguous_slide_ids_are_rejected() {
    let single = SlideshowDeck::new(vec![slide(A, "a", "")]);
    let options = ExportOptions::default();
    let invalid = Check::Failed(Issue::InvalidRehearsal(A));
    for duration_ms in [0, MAX_SLIDE_MS + 1, u32::MAX] {
        let bad = Rehearsal {
            duration_ms,
            ..timing(A)
        };
        assert_eq!(failure(&single, &[bad], options).rehearsal, invalid);
    }
    assert_eq!(
        failure(&single, &[timing(A), timing(A)], options).rehearsal,
        invalid
    );
    assert_eq!(
        failure(&single, &[], options).rehearsal,
        Check::Failed(Issue::MissingRehearsal(A))
    );
    assert_eq!(
        failure(&deck(), &[timing(A), timing(B), timing(HIDDEN)], options).rehearsal,
        Check::Failed(Issue::InvalidRehearsal(HIDDEN))
    );
    let duplicate = SlideshowDeck::new(vec![slide(A, "a", ""), slide(A, "b", "")]);
    assert_eq!(
        failure(&duplicate, &[timing(A)], options).rehearsal,
        Check::Failed(Issue::DuplicateSlide(A))
    );
    assert_eq!(
        Courseware::new(ORIGINAL, &duplicate).start_recording(A, Granted),
        Err(RecordingError::UnavailableSlide(A))
    );
    assert_eq!(
        Courseware::new(&[], &single)
            .export(&[timing(A)], options)
            .unwrap_err()
            .rehearsal,
        Check::Failed(Issue::InvalidSource)
    );
    let empty = SlideshowDeck::new(vec![slide(HIDDEN, "a", "")]);
    assert_eq!(
        failure(&empty, &[], options).rehearsal,
        Check::Failed(Issue::SlideCount)
    );
}

#[test]
fn exact_slide_and_total_duration_limits_then_one_over_are_atomic() {
    let options = ExportOptions::default();
    let make = |count: usize| {
        let ids = (1..=count as u32).map(SlideId);
        (
            SlideshowDeck::new(ids.clone().map(|id| slide(id, "x", "")).collect()),
            ids.map(timing).collect::<Vec<_>>(),
        )
    };
    let (deck, times) = make(MAX_SLIDES);
    assert_eq!(
        Courseware::new(ORIGINAL, &deck)
            .export(&times, options)
            .unwrap()
            .pdf
            .pages
            .len(),
        MAX_SLIDES
    );
    let (over, _) = make(MAX_SLIDES + 1);
    assert_eq!(
        failure(&over, &times, options).rehearsal,
        Check::Failed(Issue::SlideCount)
    );
    assert_eq!(
        Courseware::new(ORIGINAL, &over).start_recording(A, Granted),
        Err(RecordingError::InvalidDeck)
    );
    let (deck, mut times) = make((MAX_COURSE_MS / MAX_SLIDE_MS + 1) as usize);
    for t in &mut times {
        t.duration_ms = MAX_SLIDE_MS;
    }
    times[0].duration_ms -= 1;
    times[1].duration_ms = 1;
    assert_eq!(
        Courseware::new(ORIGINAL, &deck)
            .export(&times, options)
            .unwrap()
            .plan
            .duration_ms,
        MAX_COURSE_MS
    );
    times[0].duration_ms += 1;
    assert_eq!(
        failure(&deck, &times, options).rehearsal,
        Check::Failed(Issue::DurationExceeded)
    );
}

#[test]
fn bound_text_artifact_scan_work_and_total_cues_before_release() {
    let options = ExportOptions::default();
    let one = |text: &str, notes: &str| SlideshowDeck::new(vec![slide(A, text, notes)]);
    let times = [timing(A)];
    let huge = "x".repeat(MAX_TEXT_BYTES);
    let deck = one(&huge, "");
    assert!(Courseware::new(ORIGINAL, &deck)
        .export(&times, options)
        .is_ok());
    assert_eq!(
        failure(&one(&huge, "a"), &times, options).rehearsal,
        Check::Failed(Issue::TextLimit)
    );
    let notes = (0..600)
        .map(|i| format!("secret {i}\n"))
        .collect::<String>();
    assert_eq!(
        failure(&one(&huge[notes.len()..], &notes), &times, options).video_manifest,
        Check::Failed(Issue::ScanLimit)
    );
    let malformed = Check::Failed(Issue::InvalidText(A));
    assert_eq!(
        failure(&one("a\0b", ""), &times, options).rehearsal,
        malformed
    );
    assert_eq!(
        failure(
            &one("x", "a\0b"),
            &times,
            ExportOptions {
                include_speaker_notes: true,
                ..options
            }
        )
        .video_manifest,
        malformed
    );
    let mut first = timing(A);
    first.duration_ms = MAX_SLIDE_MS;
    let packed = CaptionTrack {
        cues: (0..MAX_CUES as u32)
            .map(|i| cue(i * 3500, (i + 1) * 3500, &"字".repeat(42)))
            .collect(),
        ..track()
    };
    first.tracks = vec![packed; MAX_TRACKS_PER_SLIDE];
    assert_eq!(
        failure(&deck, &[first.clone()], options).video_manifest,
        Check::Failed(Issue::ArtifactLimit)
    );
    let two = SlideshowDeck::new(vec![slide(A, "a", ""), slide(B, "b", "")]);
    let mut second = timing(B);
    second.tracks.push(track());
    assert_eq!(
        failure(&two, &[first, second], options).captions,
        Check::Failed(Issue::TextLimit)
    );
}

#[test]
fn aggregate_page_manifest_overhead_and_line_count_are_bounded() {
    let options = ExportOptions::default();
    let mut ids = (1000..1000 + MAX_SLIDES as u32).map(SlideId);
    let deck = SlideshowDeck::new(
        ids.clone()
            .map(|id| slide(id, &"x".repeat(4096), ""))
            .collect(),
    );
    let times = ids
        .by_ref()
        .map(|id| Rehearsal {
            slide: id,
            duration_ms: 210_000,
            tracks: vec![CaptionTrack {
                cues: vec![cue(0, 210_000, &"c".repeat(4000))],
                ..track()
            }],
        })
        .collect::<Vec<_>>();
    let report = failure(&deck, &times, options);
    assert_eq!(report.pdf, Check::Failed(Issue::ArtifactLimit));
    let many_notes = SlideshowDeck::new(vec![slide(A, "", &"note\r".repeat(8193))]);
    assert_eq!(
        failure(&many_notes, &[timing(A)], options).rehearsal,
        Check::Failed(Issue::TextLimit)
    );
}
