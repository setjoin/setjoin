//! P09 (#1066) checks prepared DOCX bytes against a shared in-memory Drive head.

mod support;

use setjoin_contracts::ids::{NodeId, SpaceId, VersionId};
use setjoin_mime::office::{
    assess_office_open, AdmissionOutcome, Integrity, OfficePreflightRequest, OriginalLocator,
    PermissionFacts, PermissionState,
};
use setjoin_office::docx_drive_handoff_guard::{DriveHead, Handoff, Refusal, VersionScope};
use setjoin_office_docx::{Document, EditError, SaveError};
use sha2::{Digest, Sha256};

const NAME: &str = "Board.minutes.DoCx";
const EPOCH: u64 = 17;

fn version(id: i64) -> VersionId {
    VersionId::new(id).unwrap()
}

fn drive() -> DriveHead<'static> {
    DriveHead {
        current: VersionScope {
            tenant_id: 3,
            space_id: SpaceId::new(5).unwrap(),
            file_id: NodeId::new(7).unwrap(),
            version_id: version(11),
        },
        file_name: NAME,
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn handoff<'a>(base: VersionScope, bytes: &'a [u8], sha256: &'a str) -> Handoff<'a> {
    Handoff {
        base,
        grant_epoch: EPOCH,
        mime: support::MIME,
        sha256,
        byte_length: bytes.len() as u64,
        bytes,
        review_metadata_retained: true,
    }
}

fn refused(
    head: &mut DriveHead<'_>,
    edit: &Handoff<'_>,
    live: Option<u64>,
    next: i64,
    reason: Refusal,
) {
    let before = head.current;
    assert_eq!(
        head.validate_and_advance(edit, live, version(next)),
        Err(reason)
    );
    assert_eq!(head.current, before);
}

fn advance(head: &mut DriveHead<'_>, edit: &Handoff<'_>, next: i64) {
    let expected = VersionScope {
        version_id: version(next),
        ..head.current
    };
    assert_eq!(
        head.validate_and_advance(edit, Some(EPOCH), expected.version_id),
        Ok(expected)
    );
    assert_eq!(head.current, expected);
}

#[test]
fn restoring_identical_bytes_does_not_revive_an_old_edit_or_its_replay() {
    let source = support::package(
        concat!(
            "<w:p><w:r><w:rPr><w:b/></w:rPr><w:t>Motion</w:t></w:r>",
            "<w:r><w:rPr><w:i/></w:rPr><w:t>: pending</w:t></w:r></w:p>"
        ),
        None,
    );
    let mut head = drive();
    let original = head.current;
    let mut doc = Document::open(&source).unwrap();
    assert_eq!(
        doc.set_paragraph_text(0, "Approved"),
        Err(EditError::MixedRunStyles { paragraph: 0 })
    );
    assert!(!doc.is_modified());
    doc.set_run_text(0, 1, " A & B\t<approved>\n").unwrap();
    let first = doc.save().unwrap();
    let first_sha = digest(&first);
    let winner = handoff(original, &first, &first_sha);
    doc.set_run_text(0, 1, ": deferred").unwrap();
    let second = doc.save().unwrap();
    let second_sha = digest(&second);
    let pending = handoff(original, &second, &second_sha);
    assert_ne!(first_sha, second_sha);
    let swapped = handoff(original, &second, &first_sha);
    refused(
        &mut head,
        &swapped,
        Some(EPOCH),
        23,
        Refusal::DigestMismatch,
    );
    advance(&mut head, &winner, 23);

    // Restore the exact original package as a new version of the same file.
    let source_sha = digest(&source);
    let restore = handoff(head.current, &source, &source_sha);
    advance(&mut head, &restore, 37);
    for stale in [&winner, &pending] {
        refused(
            &mut head,
            stale,
            Some(EPOCH),
            41,
            Refusal::BaseVersionConflict,
        );
        assert_eq!(stale.base, original);
    }

    let restored = Document::open(restore.bytes).unwrap();
    assert_eq!(restored.paragraphs().unwrap()[0].text(), "Motion: pending");
    let saved = Document::open(winner.bytes).unwrap();
    let runs = saved.paragraphs().unwrap()[0].runs();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].text(), "Motion");
    assert!(runs[0].style().bold);
    assert_eq!(runs[1].text(), " A & B\t<approved>\n");
    assert!(runs[1].style().italic);
}

#[test]
fn editable_preflight_still_requires_canonical_drive_metadata() {
    let mut head = drive();
    let mut doc = Document::open(&support::package(support::BODY, None)).unwrap();
    doc.set_run_text(0, 0, "Approved").unwrap();
    let bytes = doc.save().unwrap();
    let sha = digest(&bytes);
    let uppercase = sha.to_ascii_uppercase();
    assert_ne!(uppercase, sha);
    let mime = format!("{}; charset=utf-8", support::MIME);
    let report = assess_office_open(&OfficePreflightRequest {
        original: &OriginalLocator {
            space_id: head.current.space_id.get(),
            node_id: head.current.file_id.get(),
            version_id: head.current.version_id.get(),
            content_sha256: uppercase.clone(),
        },
        display_name: head.file_name,
        declared_mime: Some(&mime),
        declared_size: Some(bytes.len() as u64),
        bytes: &bytes,
        permissions: PermissionFacts {
            read: PermissionState::Allowed,
            edit: PermissionState::Allowed,
            download: PermissionState::Unknown,
        },
    });
    assert_eq!(report.outcome, AdmissionOutcome::Editable);
    assert_eq!(report.integrity, Integrity::Verified);
    assert!(report.writeback.permitted);
    assert!(!report.writeback.overwrite_original);
    assert_eq!(
        report.writeback.base_version_id,
        head.current.version_id.get()
    );
    assert_eq!(report.actual_sha256.as_deref(), Some(sha.as_str()));

    let mut edit = handoff(head.current, &bytes, &uppercase);
    refused(&mut head, &edit, Some(EPOCH), 29, Refusal::DigestMismatch);
    edit.sha256 = &sha;
    edit.mime = &mime;
    refused(&mut head, &edit, Some(EPOCH), 29, Refusal::WrongFormat);
    edit.mime = support::MIME;
    for name in [
        "  .docx",
        "minutes.docx ",
        "notes:minutes.docx",
        "folder\\minutes.docx",
    ] {
        head.file_name = name;
        refused(&mut head, &edit, Some(EPOCH), 29, Refusal::WrongFormat);
    }
    head.file_name = NAME;
    edit.byte_length = report.actual_bytes + 1;
    refused(&mut head, &edit, Some(EPOCH), 29, Refusal::LengthMismatch);
    edit.byte_length = report.actual_bytes;
    advance(&mut head, &edit, 29);
}

#[test]
fn scope_and_live_grant_must_match_before_the_last_version_is_allocated() {
    let mut head = drive();
    let bytes = support::package(support::BODY, None);
    let sha = digest(&bytes);
    let base = head.current;
    let mut edit = handoff(base, &bytes, &sha);
    // Each foreign coordinate has the same low 32 bits as its pinned counterpart.
    let offset = 1_i64 << 32;
    for other in [
        VersionScope {
            tenant_id: base.tenant_id + offset,
            ..base
        },
        VersionScope {
            space_id: SpaceId::new(base.space_id.get() + offset).unwrap(),
            ..base
        },
        VersionScope {
            file_id: NodeId::new(base.file_id.get() + offset).unwrap(),
            ..base
        },
    ] {
        edit.base = other;
        refused(&mut head, &edit, Some(EPOCH), i64::MAX, Refusal::WrongScope);
    }
    edit.base = VersionScope {
        version_id: version(base.version_id.get() + offset),
        ..base
    };
    refused(
        &mut head,
        &edit,
        Some(EPOCH),
        i64::MAX,
        Refusal::BaseVersionConflict,
    );
    edit.base = base;
    for live in [None, Some(EPOCH + (1_u64 << 32))] {
        refused(&mut head, &edit, live, i64::MAX, Refusal::GrantDenied);
    }
    edit.grant_epoch = 0;
    refused(&mut head, &edit, Some(0), i64::MAX, Refusal::GrantDenied);
    edit.grant_epoch = EPOCH;
    advance(&mut head, &edit, i64::MAX);
    let last = handoff(head.current, &bytes, &sha);
    for next in [1, i64::MAX] {
        refused(
            &mut head,
            &last,
            Some(EPOCH),
            next,
            Refusal::NonMonotonicVersion,
        );
    }
}

#[test]
fn stripping_comments_or_tracked_changes_cannot_make_a_reviewed_version_writable() {
    let comments = format!(
        concat!(
            r#"<w:comments xmlns:w="{}"><w:comment w:id="1" w:author="Reviewer">"#,
            "<w:p><w:r><w:t>Check date</w:t></w:r></w:p></w:comment></w:comments>"
        ),
        support::WML
    );
    let run = "<w:r><w:t>Draft</w:t></w:r>";
    let annotated = format!(
        concat!(
            r#"<w:p><w:commentRangeStart w:id="1"/>{}<w:commentRangeEnd w:id="1"/>"#,
            r#"<w:r><w:commentReference w:id="1"/></w:r></w:p>"#
        ),
        run
    );
    let tracked = format!(r#"<w:p><w:ins w:id="2" w:author="Reviewer">{run}</w:ins></w:p>"#);
    for (reviewed, code) in [
        (
            support::package(&annotated, Some(("word/comments.xml", &comments))),
            "unsupported_part",
        ),
        (support::package(&tracked, None), "tracked_changes"),
    ] {
        let doc = Document::open(&reviewed).unwrap();
        let reasons = doc.read_only_reasons().to_vec();
        assert!(reasons.iter().any(|reason| reason.code() == code));
        assert_eq!(doc.save(), Err(SaveError::ReadOnly { reasons }));
    }

    // The same visible text passes B01 once flattened. P09 still needs the
    // exporter's independent confirmation that the review data survived.
    let stripped = support::package(&format!("<w:p>{run}</w:p>"), None);
    assert!(Document::open(&stripped).unwrap().is_editable());
    let sha = digest(&stripped);
    let mut head = drive();
    let mut edit = handoff(head.current, &stripped, &sha);
    edit.review_metadata_retained = false;
    refused(
        &mut head,
        &edit,
        Some(EPOCH),
        31,
        Refusal::ReviewMetadataLost,
    );
}
