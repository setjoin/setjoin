use super::{
    Binding, CopyPlan, Destination, Error, FileId, PreparedCopy, Source, MAX_REPLACEMENT_BYTES,
    MAX_RUNS,
};
use crate::{docx_handoff::DocxError, offline::Owner, Launch};
use serde_json::json;
use setjoin_contracts::ids::{ActorId, Digest, MailboxId, NodeId, SpaceId, VersionId};
use setjoin_mime::office::AdmissionReason;
use setjoin_office_docx::{Document, EditError};
use sha2::{Digest as _, Sha256};
use std::io::{Cursor, Read};

#[path = "../tests/support/mod.rs"]
mod support;
use support::{package, BODY, MIME};

const CONTRACT: &str = r#"<w:p><w:r><w:t>合同 Contract</w:t></w:r></w:p>
<w:p><w:pPr><w:pStyle w:val="Clause"/></w:pPr>
<w:r><w:rPr><w:b/><w:lang w:val="zh-CN"/></w:rPr><w:t>甲方</w:t><w:cr/></w:r>
<w:r><w:rPr><w:rStyle w:val="Term"/><w:i/></w:rPr><w:t xml:space="preserve"> Party A </w:t></w:r></w:p>
<w:p/>"#;

struct Fixture {
    owner: Owner,
    binding: Binding,
    launch: Launch,
    bytes: Vec<u8>,
}

impl Fixture {
    fn new(body: &str) -> Self {
        let bytes = package(body, None);
        let owner = Owner {
            account_id: MailboxId::new(2).unwrap(),
            user_id: ActorId::new(5).unwrap(),
        };
        let file = FileId {
            account: owner.account_id,
            space: SpaceId::new(7).unwrap(),
            node: NodeId::new(11).unwrap(),
        };
        let binding = Binding {
            source: Source {
                actor: owner.user_id,
                file,
                version: VersionId::new(13).unwrap(),
                sha256: Digest(Sha256::digest(&bytes).into()),
            },
            target: FileId {
                node: NodeId::new(17).unwrap(),
                ..file
            },
        };
        let launch = Launch(json!({
            "actorUserId": 5, "spaceId": 7, "fileNodeId": 11, "versionId": 13,
            "launchId": "c5ad031d-ee76-47f7-b2cd-2499f6309bc5",
            "aclMode": "legacy", "aclEpoch": 0, "canWrite": true,
            "name": "合同.docx", "contentType": MIME, "size": bytes.len(),
            "contentSha256": crate::token_hash_bytes(&bytes)
        }));
        Self {
            owner,
            binding,
            launch,
            bytes,
        }
    }

    fn open(&self) -> Result<CopyPlan<'_>, Error> {
        CopyPlan::open(self.owner, self.binding.source, &self.launch, &self.bytes)
    }

    fn prepare(&self, paragraph: usize, texts: &[&str]) -> Result<PreparedCopy, Error> {
        self.open()?.prepare(
            paragraph,
            texts,
            Destination::Vacant(self.binding.target),
            Some(self.binding),
        )
    }
}

#[test]
fn bilingual_copy_preserves_runs_breaks_and_styles_and_can_be_edited_again() {
    let f = Fixture::new(CONTRACT);
    let original = f.bytes.clone();
    let plan = f.open().unwrap();
    let clause = plan.paragraphs().unwrap().get(1).unwrap();
    assert_eq!(clause.text(), "甲方\n Party A ");
    let copy = plan
        .prepare(
            1,
            &["甲方\r\n", "  公司\u{3000}A & B\t<中文>\r\nLtd.\u{a0} "],
            Destination::Vacant(f.binding.target),
            Some(f.binding),
        )
        .unwrap();
    assert_eq!(copy.binding(), f.binding);
    assert_eq!(copy.sha256(), Digest(Sha256::digest(copy.bytes()).into()));
    assert_ne!(copy.sha256(), f.binding.source.sha256);
    assert_eq!(
        copy.verify_readback(f.binding, &f.bytes, copy.bytes()),
        Ok(())
    );
    let mut archive = zip::ZipArchive::new(Cursor::new(copy.bytes())).unwrap();
    let mut xml = String::new();
    archive
        .by_name("word/document.xml")
        .unwrap()
        .read_to_string(&mut xml)
        .unwrap();
    assert!(xml.contains(r#"<w:lang w:val="zh-CN"/>"#));
    assert!(xml.contains("<w:t>甲方</w:t><w:cr/>"));

    let mut reopened = Document::open(copy.bytes()).unwrap();
    let paragraphs = reopened.paragraphs().unwrap();
    assert_eq!(paragraphs.len(), 3);
    assert_eq!(paragraphs.first().unwrap().text(), "合同 Contract");
    let clause = paragraphs.get(1).unwrap();
    assert_eq!(clause.style_id(), Some("Clause"));
    assert_eq!(clause.runs().len(), 2);
    assert!(clause.runs().first().unwrap().style().bold);
    let term = clause.runs().last().unwrap();
    assert!(term.style().italic);
    assert_eq!(term.style().run_style.as_deref(), Some("Term"));
    assert_eq!(term.text(), "  公司\u{3000}A & B\t<中文>\nLtd.\u{a0} ");
    assert!(paragraphs.last().unwrap().runs().is_empty());
    reopened.set_run_text(1, 1, " 同事修订 ").unwrap();
    let next = Document::open(&reopened.save().unwrap()).unwrap();
    assert_eq!(
        next.paragraphs().unwrap().get(1).unwrap().text(),
        "甲方\n 同事修订 "
    );
    assert_eq!(f.bytes, original);
}

#[test]
fn empty_paragraph_gains_one_editable_run() {
    let f = Fixture::new(CONTRACT);
    let copy = f.prepare(2, &[" 签字\tSignature "]).unwrap();
    let reopened = Document::open(copy.bytes()).unwrap();
    let last = reopened.paragraphs().unwrap().last().unwrap();
    assert_eq!(last.runs().len(), 1);
    assert_eq!(last.text(), " 签字\tSignature ");
}

#[test]
fn unsupported_or_ambiguous_source_never_yields_a_plan() {
    for body in [
        "<w:p/><w:tbl/>",
        "<w:p><w:r><w:t> lost space </w:t></w:r></w:p>",
    ] {
        let f = Fixture::new(body);
        let original = f.bytes.clone();
        assert!(matches!(
            f.open(),
            Err(Error::Document(DocxError::ReadOnly(reasons))) if !reasons.is_empty()
        ));
        assert_eq!(f.bytes, original);
    }
}

#[test]
fn open_requires_active_owner_selected_version_and_exact_source_bytes() {
    let mut f = Fixture::new(BODY);
    f.owner.account_id = MailboxId::new(3).unwrap();
    assert!(matches!(f.open(), Err(Error::ScopeMismatch)));
    f.owner.account_id = f.binding.source.file.account;
    for key in ["actorUserId", "spaceId", "fileNodeId", "versionId"] {
        let mut other = Fixture::new(BODY);
        other.launch.0[key] = json!(19);
        assert!(matches!(other.open(), Err(Error::ScopeMismatch)));
    }
    f.binding.source.sha256 = Digest([0; 32]);
    assert!(matches!(
        f.open(),
        Err(Error::Document(DocxError::SourceMismatch))
    ));
    let mut f = Fixture::new(BODY);
    *f.bytes.last_mut().unwrap() ^= 1;
    assert!(matches!(
        f.open(),
        Err(Error::Document(DocxError::SourceMismatch))
    ));
}

#[test]
fn invalid_projection_metadata_cannot_start_an_edit() {
    for (field, value) in [
        ("launchId", json!("00000000-0000-0000-0000-000000000000")),
        ("name", json!("../contract.docx")),
        ("name", json!(format!("{}.docx", "中".repeat(84)))),
        ("canWrite", json!(false)),
    ] {
        let mut f = Fixture::new(BODY);
        f.launch.0[field] = value;
        assert!(matches!(
            f.open(),
            Err(Error::Document(DocxError::InvalidLaunch))
        ));
    }
}

#[test]
fn save_requires_vacant_distinct_target_and_current_pair_specific_grant() {
    let f = Fixture::new(BODY);
    let original = f.bytes.clone();
    let b = f.binding;
    let attempt = |target, grant| {
        f.open()
            .unwrap()
            .prepare(0, &["new"], target, grant)
            .map(|_| ())
    };
    for target in [
        Destination::Unknown,
        Destination::Occupied,
        Destination::Vacant(b.source.file),
    ] {
        assert_eq!(attempt(target, Some(b)), Err(Error::TargetUnavailable));
    }
    for target in [
        FileId {
            account: MailboxId::new(3).unwrap(),
            ..b.target
        },
        FileId {
            space: SpaceId::new(8).unwrap(),
            ..b.target
        },
    ] {
        assert_eq!(
            attempt(Destination::Vacant(target), Some(Binding { target, ..b })),
            Err(Error::ScopeMismatch)
        );
    }
    let vacant = Destination::Vacant(b.target);
    let mut stale = b;
    stale.source.version = VersionId::new(14).unwrap();
    let mut redirected = b;
    redirected.target.node = NodeId::new(21).unwrap();
    for grant in [None, Some(stale), Some(redirected)] {
        assert_eq!(attempt(vacant, grant), Err(Error::CopyDenied));
    }
    assert_eq!(f.bytes, original);
}

#[test]
fn malformed_late_edit_and_excessive_batches_leave_no_partial_copy() {
    let f = Fixture::new(CONTRACT);
    let original = f.bytes.clone();
    assert!(matches!(
        f.prepare(1, &["flatten"]),
        Err(Error::RunCountMismatch)
    ));
    assert!(matches!(
        f.prepare(1, &["changed", "invalid\0"]),
        Err(Error::Document(DocxError::Edit(
            EditError::InvalidXmlCharacter { .. }
        )))
    ));
    assert!(matches!(
        f.prepare(1, &["甲方\r\n", " Party A "]),
        Err(Error::Document(DocxError::Unmodified))
    ));
    assert!(matches!(
        f.prepare(usize::MAX, &["new"]),
        Err(Error::Document(DocxError::Edit(
            EditError::ParagraphOutOfRange { .. }
        )))
    ));
    let excessive = vec![""; MAX_RUNS + 1];
    assert!(matches!(f.prepare(1, &excessive), Err(Error::Limit)));
    let long = "a".repeat(MAX_REPLACEMENT_BYTES);
    assert!(matches!(f.prepare(1, &["甲", &long]), Err(Error::Limit)));
    assert!(matches!(
        f.prepare(0, &[&long]),
        Err(Error::Document(DocxError::Preflight(reasons))) if reasons.contains(&AdmissionReason::ZipCompressionRatioExceeded)
    ));
    assert_eq!(f.bytes, original);
    assert!(f.prepare(1, &["甲", " B "]).is_ok());
}

#[test]
fn readback_rejects_a_changed_source_redirect_or_different_valid_docx() {
    let f = Fixture::new(BODY);
    let copy = f.prepare(0, &["first"]).unwrap();
    let other = f.prepare(0, &["other"]).unwrap();
    let mut wrong = f.binding;
    wrong.target.node = NodeId::new(23).unwrap();
    assert_eq!(
        copy.verify_readback(wrong, &f.bytes, copy.bytes()),
        Err(Error::ScopeMismatch)
    );
    assert_eq!(
        copy.verify_readback(f.binding, other.bytes(), copy.bytes()),
        Err(Error::SourceChanged)
    );
    for substituted in [f.bytes.as_slice(), other.bytes(), &[]] {
        assert_eq!(
            copy.verify_readback(f.binding, &f.bytes, substituted),
            Err(Error::CopyMismatch)
        );
    }
}
