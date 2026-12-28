//! WordSet mail merge, review and package admission using in-memory DOCX copies.

mod support;

use std::collections::BTreeMap;

use setjoin_office_docx::macro_activex_guard as manifest;
use setjoin_office_docx::mail_merge_eval;
use setjoin_office_docx::mail_merge_sanitizer::{self as sanitizer, MailMergePlan};
use setjoin_office_docx::redline_review_gate::{self as gate, Access, Blocker};
use setjoin_office_docx::review::{Attribution, RevisionKind};
use setjoin_office_docx::review_pipeline::{self as pipeline, MailMerge, ReviewRequest};
use setjoin_office_docx::three_way_merge::{
    plan_merge, Comment, ConflictHunk, ConflictKind, ConflictTarget, MergeLimits, Paragraph, Run,
    Versions,
};
use setjoin_office_docx::tracked_changes::TrackedChanges;
use setjoin_office_docx::tracked_changes_guard as tracked;
use setjoin_office_docx::{parse_csv, CsvOptions, Document, SaveError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TEMPLATE: &str = r#"<w:p>
    <w:r><w:t xml:space="preserve">Draft Hello </w:t></w:r>
    <w:fldSimple w:instr="MERGEFIELD Name"><w:r><w:t>stale</w:t></w:r></w:fldSimple>
    <w:r><w:t>, due Monday</w:t></w:r>
</w:p>"#;

fn expand(csv: &str) -> Result<Vec<String>, sanitizer::Error> {
    let table = parse_csv(csv.as_bytes(), &CsvOptions::default()).expect("fixture CSV");
    MailMergePlan::parse(&support::wrap_document(TEMPLATE))?.expand(&table)
}

fn by(id: u32, author: &str) -> Attribution {
    Attribution::parse(id, author, "2026-01-02T03:04:05Z").expect("fixture attribution")
}

// All three snapshots refer to the same paragraph and single static run.
fn paragraph(text: &str) -> Paragraph {
    Paragraph {
        id: 7,
        style_id: None,
        runs: vec![Run {
            id: 3,
            style_id: None,
            text: text.into(),
        }],
        comments: vec![],
    }
}

fn request<'a>(
    base: &'a [Paragraph],
    left: &'a [Paragraph],
    right: &'a [Paragraph],
) -> ReviewRequest<'a> {
    ReviewRequest {
        versions: Versions { base, left, right },
        limits: MergeLimits::default(),
        styles_xml: r#"<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>"#,
        mail: None,
        last_revision_ids: Versions::default(),
        edits: &[],
    }
}

#[test]
fn sanitized_letters_survive_merge_review_and_independent_copy_save() -> TestResult {
    let letters = expand("Name\n\u{202e}=1+2\n李 & <w:ins/>\n")?;
    assert_eq!(letters.len(), 2);
    for (xml, name) in letters.iter().zip(["'=1+2", "李 & <w:ins/>"]) {
        assert!(!xml.contains("fldSimple"));
        assert_eq!(tracked::validate(xml)?, tracked::Report::default());
        let bytes = support::package_with_parts("", &[("word/document.xml", xml.as_bytes())]);
        manifest::inspect(&bytes)?;
        let mut copy = Document::open(&bytes)?;
        let access = Access::from(&copy);
        let texts = support::paragraph_texts(&copy);
        assert_eq!(texts, [format!("Draft Hello {name}, due Monday")]);

        let base = [paragraph(&texts[0])];
        let left = [paragraph(&texts[0].replace("Hello", "Dear"))];
        let mut right = [paragraph(&texts[0].replace("Monday", "Friday"))];
        right[0].comments.push(Comment {
            attribution: by(8, "Reviewer"),
            body: "Confirm deadline".into(),
            resolved: false,
        });
        let mut review = pipeline::process(request(&base, &left, &right))
            .expect("independent greeting and deadline edits")
            .review;
        let merged = format!("Draft Dear {name}, due Friday");
        assert_eq!(review.document().comment_anchor_text(8)?, merged);
        review.track_deletion(0, 0, "Draft ".chars().count(), by(10, "Editor"))?;
        review.track_insertion(0, merged.chars().count(), ".", by(11, "Editor"))?;

        let parts = review.to_ooxml_fragments()?;
        let report = tracked::validate_submission(&parts.document_xml, "Editor")?;
        assert_eq!(report.revisions, 2);
        assert_eq!(report.last_revision_id, Some(11));
        let mut reopened = TrackedChanges::resume(&parts, report.last_revision_id)?;
        let pending = gate::evaluate(reopened.document(), access)?;
        assert!(!pending.is_clear());
        assert_eq!(
            pending.blockers().collect::<Vec<_>>(),
            [
                (Blocker::Revision(RevisionKind::Insert), 1),
                (Blocker::Revision(RevisionKind::Delete), 1),
                (Blocker::UnresolvedComments, 1),
            ]
        );
        reopened.accept_revision(10)?;
        reopened.accept_revision(11)?;
        let remaining = gate::evaluate(reopened.document(), access)?;
        assert_eq!(
            remaining.blockers().collect::<Vec<_>>(),
            [(Blocker::UnresolvedComments, 1)]
        );
        reopened.resolve_thread(8)?;
        assert!(gate::evaluate(reopened.document(), access)?.is_clear());

        copy.set_paragraph_text(0, &reopened.document().raw_text())?;
        let saved = copy.save()?;
        manifest::inspect(&saved)?;
        assert_eq!(
            support::paragraph_texts(&Document::open(&saved)?),
            [format!("Dear {name}, due Friday.")]
        );
        assert_eq!(support::document_text(&bytes), xml.as_str());
    }
    Ok(())
}

#[test]
fn conflicting_field_edits_stop_review_before_recipient_lookup() {
    let base = [paragraph("cached")];
    let left = [paragraph("Alice")];
    let right = [paragraph("Bob")];
    let plan = plan_merge(&base, &left, &right, MergeLimits::default()).expect("valid IDs");
    assert_eq!(plan.preview(), base);
    let conflicts = plan.into_merged().expect_err("overlapping replacements");
    assert_eq!(
        conflicts,
        [ConflictHunk {
            kind: ConflictKind::Text,
            target: ConflictTarget::Runs {
                paragraph_id: 7,
                base_index: 0,
                versions: Versions {
                    base: &base[0].runs,
                    left: &left[0].runs,
                    right: &right[0].runs,
                },
            },
        }]
    );

    let instructions = BTreeMap::from([((7, 3), "MERGEFIELD Name")]);
    let mail = Some(MailMerge {
        instructions: &instructions,
        records: &[],
        start: 0,
    });
    let mut input = request(&base, &left, &right);
    input.mail = mail;
    assert_eq!(
        pipeline::process(input).unwrap_err(),
        pipeline::Error::Conflicts(conflicts)
    );

    let mut resolved = request(&base, &left, &left);
    resolved.mail = mail;
    assert_eq!(
        pipeline::process(resolved).unwrap_err(),
        pipeline::Error::Mail(mail_merge_eval::Error::NoRecord)
    );
}

#[test]
fn pending_decisions_do_not_prove_actor_identity_or_xml_order() -> TestResult {
    let mut review = TrackedChanges::from_text("Dear Lee")?;
    review.track_deletion(0, 0, 4, by(1, "Ari"))?;
    review.track_insertion(0, 8, ".", by(2, "Sam"))?;
    let xml = review.to_ooxml_fragments()?.document_xml;
    assert_eq!(tracked::validate(&xml)?.revisions, 2);
    assert_eq!(
        tracked::validate_submission(&xml, "Ari"),
        Err(tracked::Error::ActorMismatch)
    );
    let mixed = gate::evaluate(review.document(), Access::Editable)?;
    assert_eq!(mixed.by_author.len(), 2);

    // The newest edit is first in document order even though the edit IDs increased.
    review.reject_revision(1)?;
    review.track_insertion(0, 0, "To ", by(3, "Sam"))?;
    let xml = review.to_ooxml_fragments()?.document_xml;
    assert_eq!(
        tracked::validate_submission(&xml, "Sam"),
        Err(tracked::Error::NonIncreasingId)
    );
    let reordered = gate::evaluate(review.document(), Access::Editable)?;
    assert_eq!(reordered.totals.insertions, 2);
    Ok(())
}

#[test]
fn clean_recipient_text_cannot_clear_a_macro_or_activex_package() -> TestResult {
    let letters = expand("Name\nactiveX & vbaProject.bin\n")?;
    let body = ("word/document.xml", letters[0].as_bytes());
    let clean = support::package_with_parts("", &[body]);
    manifest::inspect(&clean)?;
    let document = Document::open(&clean)?;
    let review = TrackedChanges::from_paragraphs(support::paragraph_texts(&document))?;
    assert!(gate::evaluate(review.document(), Access::from(&document))?.is_clear());

    let macro_types = support::content_types().replace(
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        "application/vnd.ms-word.document.macroEnabled.main+xml",
    );
    for (part, data, expected) in [
        ("word/vbaProject.bin", &[][..], manifest::Error::Vba),
        (
            "word/activeX/control.xml",
            &[][..],
            manifest::Error::ActiveX,
        ),
        (
            "[Content_Types].xml",
            macro_types.as_bytes(),
            manifest::Error::MacroEnabled,
        ),
    ] {
        let bytes = support::package_with_parts("", &[body, (part, data)]);
        assert_eq!(manifest::inspect(&bytes), Err(expected), "{part}");
        let blocked = Document::open(&bytes)?;
        assert_eq!(
            gate::evaluate(review.document(), Access::from(&blocked)),
            Err(gate::Error::ReadOnly)
        );
        assert!(matches!(blocked.save(), Err(SaveError::ReadOnly { .. })));
    }
    Ok(())
}

#[test]
fn manifest_and_attribution_checks_do_not_admit_invalid_fields_or_ragged_batches() -> TestResult {
    let body = format!(r#"{TEMPLATE}<w:p><w:fldSimple w:instr="INCLUDETEXT Name"/></w:p>"#);
    let bytes = support::package_with_body(&body);
    manifest::inspect(&bytes)?;
    let xml = support::document_text(&bytes);
    assert_eq!(tracked::validate(&xml)?, tracked::Report::default());
    assert_eq!(
        MailMergePlan::parse(&xml).unwrap_err(),
        sanitizer::Error::InvalidField
    );
    assert_eq!(
        expand("Name\nLee\nPat,extra\n"),
        Err(sanitizer::Error::InvalidTable)
    );
    Ok(())
}
