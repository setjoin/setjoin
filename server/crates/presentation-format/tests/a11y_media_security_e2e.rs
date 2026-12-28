//! SlideSet preflight and destination-specific text projections on synthetic PPTX revisions.

use fixture::{Fixture, CONTENT_TYPES_PART, PRESENTATION_PART};
use setjoin_presentation_format::{
    a11y_deck_audit::{audit_deck, AuditReport, Finding, Issue},
    courseware::MAX_TEXT_BYTES,
    embedded_media_guard::{inspect, Diagnostic, Report},
    media::{self, MediaId, Start},
    notes_handout::MAX_NOTES_BYTES,
    open,
    presenter_notes_isolator::{
        project_audience, project_presenter, ProjectionError,
        ProjectionRole::{Audience, Denied, Presenter},
    },
    review::{Anchor, DeckVersion, Member, ReviewSlide, Role},
    AudienceSlide, ObjectId, ReadOnlyCode, SlideId, SlideshowDeck,
};

#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// The shared fixture takes its ZIP writer from the test crate.
mod archive {
    use std::io::{Cursor, Write};
    use zip::{write::SimpleFileOptions, CompressionMethod, ZipWriter};

    pub type Entries = std::collections::BTreeMap<String, Vec<u8>>;

    pub fn write_archive(entries: &Entries) -> zip::result::ZipResult<Vec<u8>> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for (name, bytes) in entries {
            zip.start_file(name.as_str(), options)?;
            zip.write_all(bytes)?;
        }
        Ok(zip.finish()?.into_inner())
    }
}

const FIRST: &str = "ppt/slides/slide1.xml";
const HIDDEN: &str = "ppt/slides/slide2.xml";
const LAST: &str = "ppt/slides/slide3.xml";
const HIDDEN_RELS: &str = "ppt/slides/_rels/slide2.xml.rels";
const SOUND: &str = "ppt/media/cue.wav";
const CLEAN: AuditReport = AuditReport {
    slides: 3,
    findings: Vec::new(),
};

fn text_package() -> Fixture {
    let mut package = Fixture::placeholders();
    // The second slide supplies two empty placeholders and the hidden flag.
    let template = package.text(HIDDEN);
    for (part, title, body) in [
        (FIRST, "Opening", "Part one"),
        (HIDDEN, "Private draft", "Private figures"),
        (LAST, "Next steps", "Résumé"),
    ] {
        package.set(part, template.as_bytes());
        if part != HIDDEN {
            package.replace(part, r#" show="0""#, "");
        }
        for (text, y) in [(title, 100_000), (body, 900_000)] {
            package.replace(
                part,
                "<p:spPr/>",
                &format!(
                    r#"<p:spPr><a:xfrm><a:off x="0" y="{y}"/><a:ext cx="3000000" cy="500000"/></a:xfrm></p:spPr>"#
                ),
            );
            package.replace(
                part,
                "<a:p><a:endParaRPr",
                &format!(
                    r#"<a:p><a:r><a:rPr sz="1800"><a:solidFill><a:schemeClr val="tx1"/></a:solidFill></a:rPr><a:t>{text}</a:t></a:r><a:endParaRPr"#
                ),
            );
        }
    }
    package
}

fn media_package() -> Fixture {
    let mut package = text_package();
    // One millisecond of silent 8-bit mono PCM at 8 kHz.
    let mut wav = b"RIFF\x2c\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0".to_vec();
    wav.extend_from_slice(b"\x40\x1f\0\0\x40\x1f\0\0\x01\0\x08\0data\x08\0\0\0");
    wav.extend([128; 8]);
    package.set(SOUND, wav);
    package.replace(
        CONTENT_TYPES_PART,
        "</Types>",
        r#"<Default Extension="wav" ContentType="audio/wav"/></Types>"#,
    );
    // Both slides deliberately reuse the same local shape and relationship IDs.
    for (slide, rels) in [
        (FIRST, "ppt/slides/_rels/slide1.xml.rels"),
        (HIDDEN, HIDDEN_RELS),
    ] {
        package.replace(
            rels,
            "</Relationships>",
            r#"<Relationship Id="cue" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/audio" Target="../media/cue.wav"/></Relationships>"#,
        );
        package.replace(
            slide,
            "</p:spTree>",
            r#"<p:pic><p:nvPicPr><p:cNvPr id="4" name="Cue" descr="Start narration"/>
               <p:cNvPicPr/><p:nvPr><a:wavAudioFile r:embed="cue"/></p:nvPr></p:nvPicPr>
               <p:spPr><a:xfrm><a:off x="0" y="1700000"/><a:ext cx="100000" cy="100000"/></a:xfrm></p:spPr>
               </p:pic></p:spTree>"#,
        );
        package.replace(
            slide,
            "</p:sld>",
            r#"<p:timing><p:tnLst><p:audio><p:cMediaNode>
               <p:cTn id="1"><p:stCondLst><p:cond delay="indefinite"/></p:stCondLst></p:cTn>
               <p:tgtEl><p:spTgt spid="4"/></p:tgtEl>
               </p:cMediaNode></p:audio></p:tnLst></p:timing></p:sld>"#,
        );
    }
    package
}

#[test]
fn shared_audio_is_counted_once_but_clicks_are_scoped_to_the_current_slide() {
    let bytes = media_package().bytes();
    assert_eq!(audit_deck(&bytes), Ok(CLEAN));
    assert_eq!(
        inspect(&bytes),
        Ok(Report {
            media_parts: 1,
            media_bytes: 52,
            clips: 2,
            relationships: 18,
        })
    );
    let deck = media::inspect(&bytes);
    assert!(deck.diagnostics().is_empty());
    let mut player = deck.controller();
    for slide in [SlideId(256), SlideId(257)] {
        let id = MediaId {
            slide,
            object: ObjectId(4),
        };
        assert_eq!(deck.clips()[&id].start, Start::OnClick(Some(id.object)));
        player.enter_slide(slide).unwrap();
        assert!(player.positions().is_empty());
        player.click(None);
        player.click(Some(ObjectId(2)));
        assert!(player.positions().is_empty());
        player.click(Some(id.object));
        assert_eq!(player.positions().len(), 1);
        assert_eq!(player.positions()[&id], 0);
        player.advance(1);
        assert!(player.positions().is_empty());
    }
    let original = open(bytes.clone()).into_read_only().unwrap();
    assert_eq!(original.original_bytes(), bytes.as_slice());
}

#[test]
fn hidden_slide_findings_follow_shape_order_even_when_media_passes() {
    let mut package = media_package();
    package.replace(HIDDEN, "Private draft", "  OPENING  ");
    package.replace(HIDDEN, r#"val="tx1""#, r#"val="bg1""#);
    package.replace(HIDDEN, "Start narration", "  ");
    package.replace(HIDDEN, r#"y="1700000""#, r#"y="800000""#);
    let bytes = package.bytes();
    assert_eq!(inspect(&bytes).unwrap().clips, 2);
    let finding = |id, issue| Finding {
        slide: SlideId(257),
        object: Some(ObjectId(id)),
        issue,
    };
    let audit = audit_deck(&bytes).unwrap();
    assert_eq!(audit.slides, 3);
    assert_eq!(
        audit.findings,
        [
            finding(
                2,
                Issue::LowContrast {
                    run: 0,
                    ratio: 1.0,
                    required: 3.0
                }
            ),
            finding(4, Issue::MissingAltText),
            finding(4, Issue::AmbiguousReadingOrder),
            finding(
                2,
                Issue::DuplicateTitle {
                    first_slide: SlideId(256)
                }
            ),
        ]
    );
    assert!(!format!("{audit:?}").contains("Private figures"));

    package.replace(PRESENTATION_PART, r#"id="258""#, r#"id="257""#);
    assert_eq!(
        audit_deck(&package.bytes()),
        Err(ReadOnlyCode::InconsistentPresentation)
    );
}

#[test]
fn clean_audit_cannot_admit_a_bad_second_binding_or_an_automatic_start() {
    for (part, before, after, error) in [
        (
            HIDDEN_RELS,
            r#"Id="cue""#,
            r#"Id="cue" TargetMode="External""#,
            Diagnostic::ExternalOrUnsafeTarget,
        ),
        (
            HIDDEN_RELS,
            "../media/cue.wav",
            "../media/missing.wav",
            Diagnostic::InvalidRelationship,
        ),
        (
            HIDDEN,
            r#"r:embed="cue""#,
            r#"r:embed="other""#,
            Diagnostic::UnboundMedia,
        ),
        (
            HIDDEN,
            "</p:stCondLst>",
            r#"<p:cond delay="0"/></p:stCondLst>"#,
            Diagnostic::AutoplayRisk,
        ),
        (
            CONTENT_TYPES_PART,
            "audio/wav",
            "application/octet-stream",
            Diagnostic::UnsupportedMediaType,
        ),
    ] {
        let mut package = media_package();
        package.replace(part, before, after);
        let bytes = package.bytes();
        assert_eq!(audit_deck(&bytes), Ok(CLEAN));
        assert_eq!(inspect(&bytes), Err(error), "{part} with {after}");
    }
}

#[test]
fn guard_rejects_the_whole_deck_even_when_the_reader_can_play_the_first_clip() {
    let mut package = media_package();
    package.replace(HIDDEN, r#"delay="indefinite""#, r#"delay="0""#);
    let bytes = package.bytes();
    let deck = media::inspect(&bytes);
    assert!(deck.diagnostics().is_empty());
    let cue = |slide| MediaId {
        slide: SlideId(slide),
        object: ObjectId(4),
    };
    assert_eq!(
        deck.clips()[&cue(256)].start,
        Start::OnClick(Some(ObjectId(4)))
    );
    assert_eq!(deck.clips()[&cue(257)].start, Start::OnEnter);
    assert_eq!(inspect(&bytes), Err(Diagnostic::AutoplayRisk));

    // Removing just the second relationship leaves a valid first clip.
    // The second shape cannot borrow the first slide's identically named binding.
    let mut package = media_package();
    package.set(HIDDEN_RELS, text_package().text(HIDDEN_RELS));
    let bytes = package.bytes();
    let deck = media::inspect(&bytes);
    assert_eq!(deck.clips().len(), 1);
    assert!(deck.clips().contains_key(&cue(256)));
    assert_eq!(deck.diagnostics()[0].id, Some(cue(257)));
    assert_eq!(inspect(&bytes), Err(Diagnostic::UnboundMedia));
}

const EDITOR: Member<'static> = Member {
    actor: "Private reviewer",
    role: Role::Editor,
};

fn reviewed_deck(reply: &str) -> (SlideshowDeck, DeckVersion) {
    let bytes = text_package().bytes();
    assert_eq!(audit_deck(&bytes), Ok(CLEAN));
    assert_eq!(inspect(&bytes).unwrap().clips, 0);
    let doc = open(bytes).into_editable().unwrap();
    let mut deck = SlideshowDeck::from_snapshot(&doc.snapshot());
    deck.set_speaker_notes(0, "Private cue\r\nPause").unwrap();
    deck.set_speaker_notes(1, "Private rehearsal").unwrap();
    let slides = deck
        .slides()
        .iter()
        .map(|slide| ReviewSlide {
            id: slide.id,
            hidden: slide.hidden,
            shapes: Vec::new(),
        })
        .collect();
    let mut review = DeckVersion::new(EDITOR, 1, slides).unwrap();
    let anchor = Anchor {
        slide: SlideId(258),
        object: None,
        position: None,
    };
    let date = "2026-01-12";
    review
        .add_comment(EDITOR, 7, anchor, "Private question", date)
        .unwrap();
    review.reply(EDITOR, 7, 0, reply, date).unwrap();
    review.resolve(EDITOR, 7, date).unwrap();
    let saved = review.export(EDITOR).unwrap();
    (deck, DeckVersion::reopen(EDITOR, 4, &saved).unwrap())
}

#[test]
fn resolved_replies_and_hidden_content_stay_on_the_private_display() {
    let (deck, review) = reviewed_deck("Private \u{200b}answer");
    let threads = review.read(EDITOR).unwrap().threads;
    let budget = "OpeningPart oneNext stepsRésumé".len();
    let audience = project_audience(Audience, &deck, threads, budget).unwrap();
    assert_eq!(
        audience,
        [
            AudienceSlide {
                index: 0,
                slide_id: SlideId(256),
                lines: vec!["Opening".into(), "Part one".into()],
            },
            AudienceSlide {
                index: 1,
                slide_id: SlideId(258),
                lines: vec!["Next steps".into(), "Résumé".into()],
            },
        ]
    );
    assert_eq!(
        project_audience(Audience, &deck, threads, budget - 1),
        Err(ProjectionError::OutputLimit)
    );
    assert_eq!(
        project_presenter(Presenter, &deck, threads, budget),
        Err(ProjectionError::OutputLimit)
    );
    let presenter = project_presenter(Presenter, &deck, threads, MAX_TEXT_BYTES).unwrap();
    let [first, hidden, last] = presenter.as_slice() else {
        panic!("expected the full presenter deck");
    };
    assert_eq!(first.notes.as_str(), "Private cue\nPause");
    assert!(first.comments.is_empty());
    assert!(hidden.hidden);
    assert_eq!(hidden.lines, ["Private draft", "Private figures"]);
    assert_eq!(hidden.notes.as_str(), "Private rehearsal");
    assert!(hidden.comments.is_empty());
    assert_eq!(last.slide_id, SlideId(258));
    assert_eq!(last.comments, ["Private question", "Private answer"]);
    assert!(!format!("{audience:?}{presenter:#?}").contains("Private"));
}

#[test]
fn hidden_notes_can_veto_public_output_but_never_change_its_text() {
    let (mut deck, review) = reviewed_deck("Private reply");
    let threads = review.read(EDITOR).unwrap().threads;
    let public = project_audience(Audience, &deck, threads, MAX_TEXT_BYTES).unwrap();
    deck.set_speaker_notes(1, "Private replacement").unwrap();
    assert_eq!(
        project_audience(Audience, &deck, threads, MAX_TEXT_BYTES),
        Ok(public)
    );

    deck.set_speaker_notes(1, "Private cue\r\nRé\u{200b}sumé")
        .unwrap();
    assert_eq!(
        project_audience(Audience, &deck, threads, MAX_TEXT_BYTES),
        Err(ProjectionError::PrivateTextCollision)
    );
    let private = project_presenter(Presenter, &deck, threads, MAX_TEXT_BYTES).unwrap();
    assert_eq!(private[1].notes.as_str(), "Private cue\nRésumé");

    deck.set_speaker_notes(1, "x".repeat(MAX_NOTES_BYTES + 1))
        .unwrap();
    assert_eq!(
        project_audience(Audience, &deck, threads, MAX_TEXT_BYTES),
        Err(ProjectionError::InputLimit)
    );
    assert_eq!(
        project_presenter(Presenter, &deck, threads, MAX_TEXT_BYTES),
        Err(ProjectionError::InputLimit)
    );
}

#[test]
fn a_resolved_reply_spanning_visible_slides_blocks_the_entire_audience_projection() {
    // "one" ends slide 256 and "Next" starts slide 258 after skipping the draft.
    let (deck, review) = reviewed_deck("Private answer\u{2028}one\u{2060}Next");
    let threads = review.read(EDITOR).unwrap().threads;
    assert_eq!(
        project_audience(Audience, &deck, threads, MAX_TEXT_BYTES),
        Err(ProjectionError::PrivateTextCollision)
    );
    let presenter = project_presenter(Presenter, &deck, threads, MAX_TEXT_BYTES).unwrap();
    assert_eq!(presenter[2].comments[1], "Private answeroneNext");
    for role in [Denied, Presenter] {
        assert_eq!(
            project_audience(role, &deck, threads, MAX_TEXT_BYTES),
            Err(ProjectionError::Denied)
        );
    }
    for role in [Denied, Audience] {
        assert_eq!(
            project_presenter(role, &deck, threads, MAX_TEXT_BYTES),
            Err(ProjectionError::Denied)
        );
    }
}
