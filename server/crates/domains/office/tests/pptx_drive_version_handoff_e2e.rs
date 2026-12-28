//! P11 (#1068) covers native PPTX exports, the in-memory Drive head and recovery.

#[path = "support/deck.rs"]
mod fixture;

use std::io::{Cursor, Read, Write};

use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use setjoin_office::{
    pptx_coauthor_policy::DeckScope,
    pptx_drive_handoff_guard::{validate, DriveHead, Error, File, Handoff, WriteGrant},
    pptx_handoff::CONTENT_TYPE,
    pptx_roundtrip::{plan, Edit, Outcome, Pin},
    token_hash_bytes,
};
use setjoin_presentation_format::{media, open, ObjectId, ReadOnlyCode, SlideId};
use zip::{write::SimpleFileOptions, ZipArchive, ZipWriter};

fn version(id: i64) -> VersionId {
    VersionId::new(id).unwrap()
}

fn head_at(id: i64) -> DriveHead<'static> {
    DriveHead {
        file: File {
            tenant_id: 1,
            space_id: SpaceId::new(2).unwrap(),
            file_id: NodeId::new(3).unwrap(),
            name: "Briefing.pptx",
            content_type: CONTENT_TYPE,
        },
        version_id: version(id),
        write_grant: Some(WriteGrant {
            actor_id: ActorId::new(4).unwrap(),
            grant_epoch: 5,
        }),
    }
}

fn handoff<'a>(head: &DriveHead<'a>, export: &[u8], sha256: &'a str) -> Handoff<'a> {
    Handoff {
        file: head.file,
        base_version_id: head.version_id,
        grant: head.write_grant.unwrap(),
        byte_len: export.len() as u64,
        sha256,
    }
}

fn retitle(source: &[u8], slide: SlideId, title: &str) -> Vec<u8> {
    let mut doc = open(source.to_vec()).into_editable().unwrap();
    doc.set_paragraph_text(slide, ObjectId(2), 0, title)
        .unwrap();
    doc.to_bytes().unwrap()
}

#[test]
fn stale_writer_must_reapply_its_edit_on_the_winning_version() {
    let mut head = head_at(7);
    let source = fixture::deck(None);
    let first = retitle(&source, SlideId(256), "Agenda");
    let second = retitle(&source, SlideId(257), "Decisions");
    let first_sha = token_hash_bytes(&first);
    let second_sha = token_hash_bytes(&second);
    let first_pin = handoff(&head, &first, &first_sha);
    let second_pin = handoff(&head, &second, &second_sha);
    let winner = validate(&head, first_pin, version(11), &first).unwrap();
    let stale = validate(&head, second_pin, version(12), &second).unwrap();
    assert_eq!(head, head_at(7));

    winner.compare_and_swap(&mut head).unwrap();
    assert_eq!(head, head_at(11));
    assert_eq!(winner.bytes(), first);
    assert_eq!(
        stale.compare_and_swap(&mut head),
        Err(Error::VersionConflict)
    );
    assert_eq!(head, head_at(11));
    assert_eq!(
        validate(&head, second_pin, version(13), &second).err(),
        Some(Error::VersionConflict)
    );
    assert_eq!(head, head_at(11));
    let draft = open(stale.bytes().to_vec())
        .into_editable()
        .unwrap()
        .snapshot();
    assert_eq!(draft.slides[0].shapes[0].paragraphs[0].text, "Slide 1");
    let edited_slide = &draft.slides[1];
    let title = &edited_slide.shapes[0].paragraphs[0].text;
    assert_eq!(title, "Decisions");

    // Replay the second edit on the accepted bytes so it cannot erase the first.
    let merged = retitle(winner.bytes(), edited_slide.id, title);
    let merged_sha = token_hash_bytes(&merged);
    let fresh_pin = handoff(&head, &merged, &merged_sha);
    assert_eq!(fresh_pin.base_version_id, winner.version_id());
    let fresh = validate(&head, fresh_pin, version(14), &merged).unwrap();
    fresh.compare_and_swap(&mut head).unwrap();
    assert_eq!(head, head_at(14));
    let saved = open(fresh.bytes().to_vec()).into_editable().unwrap();
    assert_eq!(saved.original_sha256(), merged_sha);
    let snapshot = saved.snapshot();
    assert_eq!(snapshot.slides[0].shapes[0].paragraphs[0].text, "Agenda");
    assert_eq!(snapshot.slides[1].shapes[0].paragraphs[0].text, "Decisions");
    assert!(snapshot.slides[1].hidden);
    let original = open(source).into_editable().unwrap().snapshot();
    assert_eq!(snapshot.sections, original.sections);
    assert_eq!(snapshot.theme_sha256, original.theme_sha256);
}

#[test]
fn handoff_checks_the_export_digest_and_rechecks_the_grant_epoch() {
    let mut head = head_at(7);
    let source = fixture::deck(None);
    let export = retitle(&source, SlideId(256), "Approved");
    let digest = token_hash_bytes(&export);
    let pin = handoff(&head, &export, &digest);
    let old_digest = token_hash_bytes(&source);
    let mismatched = Handoff {
        sha256: &old_digest,
        ..pin
    };
    assert_eq!(
        validate(&head, mismatched, version(9), &export).err(),
        Some(Error::DigestMismatch)
    );
    let candidate = validate(&head, pin, version(9), &export).unwrap();
    assert_eq!(candidate.handoff(), pin);
    head.write_grant.as_mut().unwrap().grant_epoch += 1;
    assert_eq!(
        candidate.compare_and_swap(&mut head),
        Err(Error::GrantDenied)
    );
    assert_eq!(
        validate(&head, pin, version(10), &export).err(),
        Some(Error::GrantDenied)
    );
    assert_eq!(head.version_id, version(7));
    assert_eq!(head.write_grant.unwrap().grant_epoch, 6);
}

// One millisecond of silent 8 kHz mono PCM.
const WAV: &[u8] = b"RIFF\x2c\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0\
    \x40\x1f\0\0\x40\x1f\0\0\x01\0\x08\0data\x08\0\0\0\
    \x80\x80\x80\x80\x80\x80\x80\x80";

fn deck_with_audio() -> Vec<u8> {
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let mut input = ZipArchive::new(Cursor::new(fixture::deck(None))).unwrap();
    let mut output = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for i in 0..input.len() {
        let mut part = input.by_index(i).unwrap();
        let name = part.name().unwrap().into_owned();
        let mut xml = String::new();
        part.read_to_string(&mut xml).unwrap();
        let xml = match name.as_str() {
            "[Content_Types].xml" => xml.replace(
                "</Types>",
                r#"<Default Extension="wav" ContentType="audio/wav"/></Types>"#,
            ),
            "ppt/slides/_rels/slide1.xml.rels" => xml.replace(
                "</Relationships>",
                &format!(
                    r#"<Relationship Id="cue" Type="{R}/audio" Target="../media/cue.wav"/>
                    </Relationships>"#
                ),
            ),
            "ppt/slides/slide1.xml" => xml.replace(
                "</p:spTree>",
                &format!(
                    r#"<p:pic xmlns:r="{R}"><p:nvPicPr><p:cNvPr id="3" name="Cue"/>
                    <p:cNvPicPr/><p:nvPr><a:wavAudioFile r:embed="cue"/></p:nvPr>
                    </p:nvPicPr></p:pic></p:spTree>"#
                ),
            ),
            _ => xml,
        };
        output.start_file(name.as_str(), options).unwrap();
        output.write_all(xml.as_bytes()).unwrap();
    }
    output.start_file("ppt/media/cue.wav", options).unwrap();
    output.write_all(WAV).unwrap();
    output.finish().unwrap().into_inner()
}

#[test]
fn read_only_deck_retains_the_embedded_audio_and_binding_after_handoff_refusal() {
    let head = head_at(7);
    let source = deck_with_audio();
    let sha = token_hash_bytes(&source);
    let pin = handoff(&head, &source, &sha);
    let base = Pin {
        scope: DeckScope {
            tenant_id: pin.file.tenant_id,
            deck_id: pin.file.file_id,
            source_version: pin.base_version_id,
        },
        space: pin.file.space_id,
        source_sha256: Digest::from_hex(&sha).unwrap(),
    };
    let edit = Edit::SetHidden {
        slide: SlideId(256),
        hidden: true,
    };
    let Outcome::ReadOnly(recovery) = plan(base, &source, base, &[edit]).unwrap() else {
        panic!("embedded audio must keep the deck read-only")
    };
    assert!(recovery.has_code(ReadOnlyCode::UnsupportedPart));
    assert_eq!(recovery.original_sha256(), sha);
    assert_eq!(
        validate(&head, pin, version(9), recovery.original_bytes()).err(),
        Some(Error::InvalidPackage)
    );
    assert_eq!(head, head_at(7));

    let recovered = recovery.into_original_bytes();
    assert_eq!(recovered, source);
    let deck = media::inspect(&recovered);
    assert_eq!(deck.diagnostics(), &[]);
    let cue = media::MediaId {
        slide: SlideId(256),
        object: ObjectId(3),
    };
    let clip = &deck.clips()[&cue];
    assert_eq!(clip.relationship_id, "cue");
    assert_eq!(clip.part, "ppt/media/cue.wav");
    assert_eq!(clip.codec, media::Codec::PcmWav);
    assert_eq!(deck.payload(cue), Some(WAV));
}
