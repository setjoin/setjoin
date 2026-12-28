//! Numbered DOCX chapters and two independent reviews of the saved body (#1073, #1074).

mod support;

use std::fmt::Write;

use setjoin_office_docx::branch_merge::{
    BranchMerge, BranchReadAuthority, MergeError, Resolution, Source, Versions,
};
use setjoin_office_docx::review::{Attribution, FormatChangeScope, ReviewDocument, RevisionKind};
use setjoin_office_docx::templates::{Change, Error, Kind, TemplateDocument};
use support::{document_text, package_with_parts, unzip, WML};

const STYLES: &str = "word/styles.xml";
const NUMBERING: &str = "word/numbering.xml";
const ORIGINAL: &str = r#"
<w:style w:type="paragraph" w:styleId="Chapter"/>
<w:style w:type="paragraph" w:styleId="Clause"/>
<w:style w:type="character" w:styleId="Term"/>"#;

const TEMPLATE: &str = r#"
<w:docDefaults><w:rPrDefault><w:rPr><w:sz w:val="22"/></w:rPr></w:rPrDefault></w:docDefaults>
<w:style w:type="paragraph" w:styleId="Body" w:default="1">
  <w:pPr><w:spacing w:after="120"/></w:pPr><w:rPr><w:b/></w:rPr>
</w:style>
<w:style w:type="paragraph" w:styleId="Chapter">
  <w:basedOn w:val="Body"/><w:next w:val="Clause"/>
  <w:pPr><w:numPr><w:numId w:val="7"/></w:numPr></w:pPr>
</w:style>
<w:style w:type="paragraph" w:styleId="Clause">
  <w:basedOn w:val="Chapter"/><w:link w:val="Term"/><w:rPr><w:b/></w:rPr>
</w:style>
<w:style w:type="character" w:styleId="Emphasis"><w:rPr><w:i/></w:rPr></w:style>
<w:style w:type="character" w:styleId="Term">
  <w:basedOn w:val="Emphasis"/><w:link w:val="Clause"/><w:rPr><w:color w:val="254768"/></w:rPr>
</w:style>"#;

fn package(body: &str, styles: &str, kind: &str) -> Vec<u8> {
    let types = support::content_types()
        .replace("document.main+xml", &format!("{kind}.main+xml"))
        .replace(
            "</Types>",
            r#"<Override PartName="/word/numbering.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/></Types>"#,
        );
    let rels = support::document_rels().replace(
        "</Relationships>",
        r#"<Relationship Id="list" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" Target="numbering.xml"/></Relationships>"#,
    );
    let sheet = format!(r#"<w:styles xmlns:w="{WML}">{styles}</w:styles>"#);
    let numbering = format!(
        r#"<w:numbering xmlns:w="{WML}" xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml">
          <w:abstractNum w:abstractNumId="3" w15:restartNumberingAfterBreak="1">
            <w:lvl w:ilvl="0"><w:start w:val="1"/><w:pStyle w:val="Chapter"/></w:lvl>
            <w:lvl w:ilvl="1"><w:start w:val="1"/><w:pStyle w:val="Clause"/>
              <w:pPr><w:ind w:left="720"/></w:pPr>
            </w:lvl>
          </w:abstractNum>
          <w:num w:numId="7"><w:abstractNumId w:val="3"/></w:num>
        </w:numbering>"#
    );
    package_with_parts(
        body,
        &[
            ("[Content_Types].xml", types.as_bytes()),
            ("word/_rels/document.xml.rels", rels.as_bytes()),
            (STYLES, sheet.as_bytes()),
            (NUMBERING, numbering.as_bytes()),
        ],
    )
}

fn donor() -> Vec<u8> {
    package("<w:p/>", TEMPLATE, "template")
}

// Two chapters per section, each with 63 clauses. The last section is implicit
// so the complete body also fits the paragraph-only review fragment contract.
fn report(sections: usize) -> TemplateDocument {
    let mut body = String::new();
    for i in 0..sections * 128 {
        let (style, label) = if i.is_multiple_of(64) {
            ("Chapter", "章")
        } else {
            ("Clause", "条款")
        };
        let section = if (i + 1).is_multiple_of(128) && i + 1 < sections * 128 {
            r#"<w:sectPr><w:type w:val="nextPage"/><w:cols w:num="2" w:space="360"/></w:sectPr>"#
        } else {
            ""
        };
        write!(
            body,
            r#"<w:p><w:pPr><w:pStyle w:val="{style}"/>{section}</w:pPr>
              <w:r><w:rPr><w:rStyle w:val="Term"/><w:sz w:val="26"/></w:rPr><w:t>{label}</w:t></w:r>
              <w:r><w:t>{i}</w:t></w:r></w:p>"#
        )
        .unwrap();
    }
    TemplateDocument::open(&package(&body, ORIGINAL, "document")).unwrap()
}

#[test]
fn imported_styles_activate_lists_and_recompute_counters_across_sections() {
    let mut doc = report(2);
    let original = doc.save();
    let template = donor();
    let preview = doc.preview(Change::Template(&template)).unwrap();
    assert_eq!(doc.save(), original);
    assert!(doc.structure().paragraphs[1].list.is_none());
    assert_eq!(
        preview
            .styles()
            .chain(Kind::Paragraph, Some("Clause"))
            .unwrap(),
        ["Body", "Chapter", "Clause"]
    );
    let label = preview.effective(1, Some(0)).unwrap();
    assert_eq!(label["pPr.ind.left"], "720");
    assert_eq!(label["pPr.spacing.after"], "120");
    assert_eq!(label["rPr.b"], "0");
    assert_eq!(label["rPr.i"], "1");
    assert_eq!(label["rPr.color"], "254768");
    assert_eq!(label["rPr.sz"], "26");
    let suffix = preview.effective(1, Some(1)).unwrap();
    assert_eq!(suffix["rPr.sz"], "22");
    assert!(!suffix.contains_key("rPr.i"));
    assert_eq!(preview.effective(0, Some(0)).unwrap()["rPr.b"], "1");

    doc.apply(Change::Template(&template)).unwrap();
    let switched = doc.save();
    assert_eq!(doc.structure(), preview.structure());
    let first_clause = doc.structure().paragraphs[1].list.as_ref().unwrap();
    assert_eq!(&first_clause.counters[..2], &[Some(1), Some(1)]);
    let mut expected = unzip(&original);
    expected.insert(STYLES.into(), unzip(&template)[STYLES].clone());
    assert_eq!(unzip(&switched), expected);
    doc.apply(Change::ListStart {
        num_id: 7,
        level: 1,
        start: 4,
    })
    .unwrap();
    let edited = doc.save();
    let reopened = TemplateDocument::open(&edited).unwrap();
    let structure = reopened.structure();
    assert_eq!(structure.sections.len(), 2);
    assert_eq!(structure.sections[0].paragraphs, 0..128);
    assert_eq!(structure.sections[1].paragraphs, 128..256);
    assert_eq!(structure.sections[0].columns.as_ref().unwrap().count, 2);
    assert_eq!(structure.paragraphs.len(), 256);
    for (index, p) in structure.paragraphs.iter().enumerate() {
        let item = p.list.as_ref().unwrap();
        let chapter = 1 + (index / 64) % 2;
        let clause = index % 64;
        assert_eq!(p.section, index / 128);
        assert_eq!(item.num_id, 7);
        assert_eq!(item.level, u8::from(clause != 0));
        assert_eq!(item.counters[0], Some(chapter as u32));
        assert_eq!(item.counters[1], (clause != 0).then_some(clause as u32 + 3));
    }

    // The donor now refers to a different numbering definition.
    assert_eq!(
        doc.apply(Change::Template(&template)),
        Err(Error::Invalid("numbering mismatch"))
    );
    assert_eq!(doc.save(), edited);
    assert!(doc.undo().unwrap());
    assert_eq!(doc.save(), switched);
    assert!(doc.undo().unwrap());
    assert_eq!(doc.save(), original);
}

fn review(doc: &TemplateDocument) -> ReviewDocument {
    let xml = document_text(&doc.save());
    let (_, body) = xml.split_once("<w:body>").unwrap();
    let (paragraphs, _) = body.split_once("</w:body>").unwrap();
    // Restore the namespace inherited from the package's document root.
    ReviewDocument::from_ooxml(
        &format!(r#"<w:body xmlns:w="{WML}">{paragraphs}</w:body>"#),
        &format!(r#"<w:comments xmlns:w="{WML}"/>"#),
    )
    .unwrap()
}

const INPUTS: Versions = Versions {
    base: 40,
    left: 41,
    right: 42,
};

struct Access;

impl BranchReadAuthority for Access {
    fn can_read_all(&self, versions: Versions) -> bool {
        versions == INPUTS
    }
}

fn by(id: u32, name: &str) -> Attribution {
    Attribution::parse(id, name, "2025-04-03T12:00:00Z").unwrap()
}

#[test]
fn identical_insertions_keep_both_review_threads_at_the_paragraph_limit() {
    let mut doc = report(8);
    doc.apply(Change::Template(&donor())).unwrap();
    let mut base = review(&doc);
    assert_eq!(base.paragraph_count(), 1024);
    base.add_comment(by(1, "Editor"), "Check reference", 1022, 2, 6)
        .unwrap();
    let mut left = base.clone();
    let mut right = base.clone();
    left.track_run_format_change(0, 0, 1, "<w:b/>", by(2, "Lin"))
        .unwrap();
    right.track_deletion(1023, 2, 6, by(2, "Kai")).unwrap();
    for (branch, author, reply) in [
        (&mut left, "Lin", "Use appendix"),
        (&mut right, "Kai", "Use index"),
    ] {
        branch
            .track_insertion(1022, 0, "新", by(3, author))
            .unwrap();
        branch.reply_to_comment(1, by(4, author), reply).unwrap();
        let fragments = branch.to_ooxml_fragments().unwrap();
        *branch = ReviewDocument::from_ooxml_fragments(&fragments).unwrap();
    }

    let mut draft = BranchMerge::compare(&Access, INPUTS, &base, &left, &right).unwrap();
    assert_eq!(draft.confirm(43), Err(MergeError::UnresolvedConflicts));
    draft.resolve(1022, Resolution::KeepBoth).unwrap();
    let merged = draft.confirm(43).unwrap();
    assert_eq!(merged.inputs, INPUTS);
    assert_eq!(merged.paragraphs.len(), 1025);
    let first = &merged.paragraphs[0];
    assert_eq!(first.source, Some(Source::Left));
    assert_eq!(first.content.runs[0].properties, "<w:b/>");
    let original_style = r#"<w:rStyle w:val="Term"/><w:sz w:val="26"/>"#;
    assert_eq!(
        first.content.revisions[0].value.previous_format_xml(),
        Some(original_style)
    );
    for (index, row) in merged.paragraphs[1..1022].iter().enumerate() {
        assert_eq!(row.source, Some(Source::Base));
        assert_eq!(row.base_index, index + 1);
        assert_eq!(
            row.content.paragraph_properties,
            base.paragraph_properties(index + 1).unwrap()
        );
    }
    for (index, source, author, reply) in [
        (1022, Source::Left, "Lin", "Use appendix"),
        (1023, Source::Right, "Kai", "Use index"),
    ] {
        let row = &merged.paragraphs[index];
        assert_eq!(row.base_index, 1022);
        assert_eq!(row.source, Some(source));
        let text = &row.content;
        assert_eq!(text.accepted_text, "新条款1022");
        assert_eq!(text.runs[0].properties, original_style);
        assert_eq!(text.runs[0].range, 0..3);
        assert_eq!(text.revisions.len(), 1);
        assert_eq!(text.revisions[0].source, source);
        assert_eq!(text.revisions[0].range, 0..1);
        assert_eq!(text.revisions[0].value.attribution(), &by(3, author));
        assert_eq!(text.comments.len(), 2);
        assert_eq!(text.comments[0].source, Source::Base);
        assert_eq!(text.comments[0].range, 3..7);
        assert_eq!(text.comments[1].source, source);
        assert_eq!(text.comments[1].range, 3..7);
        assert_eq!(text.comments[1].value.parent_id(), Some(1));
        assert_eq!(text.comments[1].value.body(), reply);
        assert_eq!(text.comments[1].value.attribution(), &by(4, author));
    }
    let last = &merged.paragraphs[1024];
    assert_eq!(last.base_index, 1023);
    assert_eq!(last.source, Some(Source::Right));
    assert_eq!(last.content.raw_text, "条款1023");
    assert_eq!(last.content.accepted_text, "条款");
    assert_eq!(last.content.revisions[0].value.kind(), RevisionKind::Delete);
    assert_eq!(base.comment_anchor_text(1).unwrap(), "1022");
}

#[test]
fn competing_section_previews_require_tracked_format_changes_and_a_choice() {
    let mut doc = report(2);
    doc.apply(Change::Template(&donor())).unwrap();
    let base = review(&doc);
    let columns = doc
        .preview(Change::EqualColumns {
            section: 0,
            count: 3,
            space: 240,
        })
        .unwrap();
    let page = doc
        .preview(Change::SectionBreak {
            section: 0,
            kind: "oddPage",
        })
        .unwrap();
    let three_columns = review(&columns);
    let odd_page = review(&page);
    assert_eq!(three_columns.raw_text(), base.raw_text());
    assert!(matches!(
        BranchMerge::compare(&Access, INPUTS, &base, &three_columns, &base),
        Err(MergeError::DifferentBase)
    ));

    let mut left = base.clone();
    let mut right = base.clone();
    for (branch, candidate, author) in [
        (&mut left, &three_columns, "Lin"),
        (&mut right, &odd_page, "Kai"),
    ] {
        branch
            .track_paragraph_format_change(
                127,
                candidate.paragraph_properties(127).unwrap(),
                by(1, author),
            )
            .unwrap();
    }
    let mut draft = BranchMerge::compare(&Access, INPUTS, &base, &left, &right).unwrap();
    let rows = draft.read().unwrap();
    let boundary = &rows[127];
    assert_eq!(boundary.automatic, None);
    assert!(boundary
        .right
        .paragraph_properties
        .contains(r#"<w:type w:val="oddPage"/>"#));
    draft.resolve(127, Resolution::KeepRight).unwrap();
    assert_eq!(
        draft.read().unwrap()[127].resolution,
        Some(Resolution::KeepRight)
    );
    draft.undo(127).unwrap();
    assert_eq!(draft.confirm(43), Err(MergeError::UnresolvedConflicts));
    draft.resolve(127, Resolution::KeepLeft).unwrap();
    let merged = draft.confirm(43).unwrap();
    let chosen = &merged.paragraphs[127];
    assert_eq!(chosen.source, Some(Source::Left));
    assert_eq!(
        chosen.content.paragraph_properties,
        concat!(
            r#"<w:pStyle w:val="Clause"/><w:sectPr><w:type w:val="nextPage"/>"#,
            r#"<w:cols w:num="3" w:space="240"/></w:sectPr>"#
        )
    );
    let revision = &chosen.content.revisions[0];
    assert_eq!(
        revision.value.format_change_scope(),
        Some(FormatChangeScope::Paragraph)
    );
    assert_eq!(
        revision.value.previous_format_xml(),
        Some(base.paragraph_properties(127).unwrap())
    );
    assert_eq!(merged.paragraphs[128].content.accepted_text, "章128");
}
