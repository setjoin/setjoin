//! P09 (#1066) exercises native DOCX exports against one in-memory Drive head.
//! The database-backed save and conflict branches are covered in docx_handoff.rs.

mod support;

use setjoin_contracts::ids::{NodeId, SpaceId, VersionId};
use setjoin_mime::office::{
    assess_office_open, AdmissionOutcome, AdmissionReason, Integrity, OfficePreflightRequest,
    OriginalLocator, PermissionFacts, PermissionState,
};
use setjoin_office::docx_drive_handoff_guard::{DriveHead, Handoff, Refusal, VersionScope};
use setjoin_office_docx::Document;
use sha2::{Digest, Sha256};

fn version(id: i64) -> VersionId {
    VersionId::new(id).unwrap()
}

fn drive() -> DriveHead<'static> {
    DriveHead {
        current: VersionScope {
            tenant_id: 11,
            space_id: SpaceId::new(23).unwrap(),
            file_id: NodeId::new(37).unwrap(),
            version_id: version(41),
        },
        file_name: "Proposal.v2.DOCX",
    }
}

struct Export {
    base: VersionScope,
    grant_epoch: u64,
    bytes: Vec<u8>,
    sha256: String,
}

impl Export {
    fn edit(
        base: VersionScope,
        grant_epoch: u64,
        source: &[u8],
        paragraph: usize,
        text: &str,
    ) -> Self {
        let mut doc = Document::open(source).unwrap();
        doc.set_run_text(paragraph, 0, text).unwrap();
        let bytes = doc.save().unwrap();
        Self {
            base,
            grant_epoch,
            sha256: format!("{:x}", Sha256::digest(&bytes)),
            bytes,
        }
    }

    fn handoff(&self) -> Handoff<'_> {
        Handoff {
            base: self.base,
            grant_epoch: self.grant_epoch,
            mime: support::MIME,
            sha256: &self.sha256,
            byte_length: self.bytes.len() as u64,
            bytes: &self.bytes,
            // The synthetic source contains no comments or tracked changes.
            review_metadata_retained: true,
        }
    }
}

fn refused(
    head: &mut DriveHead<'_>,
    edit: &Handoff<'_>,
    live_epoch: Option<u64>,
    next: i64,
    reason: Refusal,
) {
    let before = head.current;
    assert_eq!(
        head.validate_and_advance(edit, live_epoch, version(next)),
        Err(reason)
    );
    assert_eq!(head.current, before);
}

fn advance(
    head: &mut DriveHead<'_>,
    edit: &Handoff<'_>,
    live_epoch: u64,
    next: i64,
) -> VersionScope {
    let expected = VersionScope {
        version_id: version(next),
        ..head.current
    };
    let saved = head
        .validate_and_advance(edit, Some(live_epoch), expected.version_id)
        .unwrap();
    assert_eq!(saved, expected);
    assert_eq!(head.current, expected);
    saved
}

fn assert_document(bytes: &[u8], first: &str, second: &str) {
    let doc = Document::open(bytes).unwrap();
    let paragraphs = doc.paragraphs().unwrap();
    assert_eq!(paragraphs.len(), 2);
    assert_eq!(paragraphs[0].text(), first);
    assert!(paragraphs[0].runs()[0].style().bold);
    assert_eq!(paragraphs[1].text(), second);
}

#[test]
fn competing_paragraph_edits_require_reopening_the_winning_version() {
    let mut head = drive();
    let original = head.current;
    let source = support::package(support::BODY, None);
    let first = Export::edit(original, 5, &source, 0, "Terms & conditions");
    let second = Export::edit(original, 7, &source, 1, "Approved");
    let winner = advance(&mut head, &first.handoff(), 5, 53);
    for edit in [second.handoff(), first.handoff()] {
        refused(
            &mut head,
            &edit,
            Some(edit.grant_epoch),
            61,
            Refusal::BaseVersionConflict,
        );
        assert_eq!(edit.base, original);
    }

    // The second writer reapplies the edit to the accepted bytes.
    let retry = Export::edit(head.current, 7, &first.bytes, 1, "Approved");
    advance(&mut head, &retry.handoff(), 7, 61);
    assert_eq!(retry.base, winner);
    assert_document(&source, "original", "untouched");
    assert_document(&first.bytes, "Terms & conditions", "untouched");
    assert_document(&second.bytes, "original", "Approved");
    assert_document(&retry.bytes, "Terms & conditions", "Approved");
}

#[test]
fn live_version_preflight_rejects_old_bytes_and_pins_the_next_writeback() {
    let mut head = drive();
    let source = support::package(support::BODY, None);
    let edit = Export::edit(head.current, 5, &source, 0, "Revised");
    let saved = advance(&mut head, &edit.handoff(), 5, 57);
    let locator = OriginalLocator {
        space_id: saved.space_id.get(),
        node_id: saved.file_id.get(),
        version_id: saved.version_id.get(),
        content_sha256: edit.sha256.clone(),
    };
    let inspect = |bytes: &[u8]| {
        assess_office_open(&OfficePreflightRequest {
            original: &locator,
            display_name: head.file_name,
            declared_mime: Some(support::MIME),
            declared_size: None,
            bytes,
            permissions: PermissionFacts {
                read: PermissionState::Allowed,
                edit: PermissionState::Allowed,
                download: PermissionState::Unknown,
            },
        })
    };
    let stale = inspect(&source);
    assert_eq!(stale.outcome, AdmissionOutcome::Blocked);
    assert_eq!(stale.integrity, Integrity::IdentityMismatch);
    assert_eq!(stale.reasons, [AdmissionReason::ContentDigestMismatch]);
    assert!(!stale.writeback.permitted);

    let live = inspect(&edit.bytes);
    assert_eq!(live.outcome, AdmissionOutcome::Editable);
    assert_eq!(live.integrity, Integrity::Verified);
    assert_eq!(live.original, locator);
    assert!(live.writeback.permitted);
    assert!(!live.writeback.overwrite_original);
    assert_eq!(live.writeback.base_version_id, saved.version_id.get());
}

#[test]
fn grant_renewal_requires_a_fresh_pin_and_still_refuses_replay() {
    let mut head = drive();
    let source = support::package(support::BODY, None);
    let export = Export::edit(head.current, 5, &source, 0, "Revised");
    let old = export.handoff();
    for live in [None, Some(6)] {
        refused(&mut head, &old, live, 47, Refusal::GrantDenied);
    }
    let reopened = Export::edit(head.current, 6, &source, 0, "Revised");
    let renewed = reopened.handoff();
    for next in [40, 41] {
        refused(
            &mut head,
            &renewed,
            Some(6),
            next,
            Refusal::NonMonotonicVersion,
        );
    }
    advance(&mut head, &renewed, 6, 47);
    refused(&mut head, &old, Some(6), 51, Refusal::GrantDenied);
    refused(
        &mut head,
        &renewed,
        Some(6),
        51,
        Refusal::BaseVersionConflict,
    );
}

#[test]
fn equal_version_and_grant_do_not_authorize_a_different_drive_target() {
    let mut head = drive();
    let source = support::package(support::BODY, None);
    let base = head.current;
    let export = Export::edit(base, 5, &source, 1, "Approved");
    for other in [
        VersionScope {
            tenant_id: 12,
            ..base
        },
        VersionScope {
            space_id: SpaceId::new(24).unwrap(),
            ..base
        },
        VersionScope {
            file_id: NodeId::new(38).unwrap(),
            ..base
        },
    ] {
        let misplaced = Handoff {
            base: other,
            ..export.handoff()
        };
        refused(&mut head, &misplaced, Some(5), 53, Refusal::WrongScope);
    }
    let future = Handoff {
        base: VersionScope {
            version_id: version(49),
            ..base
        },
        ..export.handoff()
    };
    refused(
        &mut head,
        &future,
        Some(5),
        53,
        Refusal::BaseVersionConflict,
    );
    advance(&mut head, &export.handoff(), 5, 53);
}

#[test]
fn invalid_export_evidence_does_not_consume_the_pinned_base() {
    let mut head = drive();
    let source = support::package(support::BODY, None);
    let export = Export::edit(head.current, 5, &source, 1, "Approved");
    let mut altered = export.bytes.clone();
    altered[0] ^= 1;
    let mut edit = export.handoff();
    edit.bytes = &altered;
    refused(&mut head, &edit, Some(5), 53, Refusal::DigestMismatch);

    let mut edit = export.handoff();
    edit.byte_length -= 1;
    refused(&mut head, &edit, Some(5), 53, Refusal::LengthMismatch);

    let mut edit = export.handoff();
    edit.review_metadata_retained = false;
    refused(&mut head, &edit, Some(5), 53, Refusal::ReviewMetadataLost);

    let mut edit = export.handoff();
    edit.mime = "application/zip";
    refused(&mut head, &edit, Some(5), 53, Refusal::WrongFormat);
    advance(&mut head, &export.handoff(), 5, 53);
}
