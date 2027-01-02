//! Read-only, malformed-package, resource-limit and unsafe-entry boundaries
//! for the B01 (#993) slice. Synthetic inputs only.

mod support;

use setjoin_office_docx::{
    Document, EditError, Limits, OpenError, ParagraphFormat, ReadOnlyReason, RunDraft, RunStyle,
    SaveError,
};
use support::{
    base_parts, build_parts, content_types, contract_body, document_rels, package_from_parts,
    package_with_body, package_with_parts, raw_stored_zip, raw_stored_zip_with_uncompressed_sizes,
    settings_xml, unzip, wrap_document, WML,
};

fn assert_read_only(package: &[u8], expected_code: &str, detail_fragment: &str) -> Document {
    assert_read_only_case(detail_fragment, package, expected_code, detail_fragment)
}

fn assert_read_only_case(
    case: &str,
    package: &[u8],
    expected_code: &str,
    detail_fragment: &str,
) -> Document {
    let before = package.to_vec();
    let mut document = match Document::open(package) {
        Ok(document) => document,
        Err(error) => {
            panic!("{case}: expected a valid DOCX to open read-only, got open error: {error}")
        }
    };
    assert!(!document.is_editable(), "{case}: package remained editable");
    assert!(
        document.paragraphs().is_none(),
        "read-only documents expose no partial model"
    );
    let reasons = document.read_only_reasons().to_vec();
    assert!(
        reasons
            .iter()
            .any(|reason| reason.code() == expected_code
                && reason.detail().contains(detail_fragment)),
        "{case}: expected {expected_code} containing {detail_fragment:?}, got {reasons:?}"
    );
    assert!(!reasons.is_empty());

    let paragraph_edit = document.set_paragraph_text(0, "must not apply");
    assert!(
        matches!(paragraph_edit, Err(EditError::ReadOnly { ref reasons }) if !reasons.is_empty()),
        "read-only paragraph edit must fail before modifying anything, got {paragraph_edit:?}"
    );
    let run_edit = document.set_run_text(0, 0, "must not apply");
    assert!(
        matches!(run_edit, Err(EditError::ReadOnly { ref reasons }) if !reasons.is_empty()),
        "read-only run edit must fail before modifying anything, got {run_edit:?}"
    );
    let plain = RunDraft::plain("must not apply");
    let styled = RunDraft::styled(
        "must not apply",
        RunStyle {
            bold: true,
            ..RunStyle::default()
        },
    );
    let structural_edits = [
        document.insert_paragraph(0, std::slice::from_ref(&plain), &ParagraphFormat::default()),
        document.insert_paragraph(
            0,
            std::slice::from_ref(&styled),
            &ParagraphFormat::styled("ContractBody"),
        ),
        document.delete_paragraph(0),
        document.insert_run(0, 0, &plain),
        document.insert_run(0, 0, &styled),
        document.delete_run(0, 0),
        document.set_paragraph_runs(0, std::slice::from_ref(&plain)),
        document.set_paragraph_runs(0, &[styled]),
    ];
    for structural_edit in structural_edits {
        assert!(
            matches!(structural_edit, Err(EditError::ReadOnly { ref reasons }) if !reasons.is_empty()),
            "read-only structural edit must fail before modifying anything, got {structural_edit:?}"
        );
    }
    let save = document.save();
    assert!(
        matches!(save, Err(SaveError::ReadOnly { ref reasons }) if !reasons.is_empty()),
        "read-only save must be rejected, got {save:?}"
    );
    assert!(!document.is_modified());
    assert_eq!(
        package,
        before.as_slice(),
        "read-only operations must not touch input bytes"
    );
    document
}

#[test]
fn unsupported_body_content_is_read_only_before_modification() {
    let cases: &[(&str, &str, &str)] = &[
        (
            r#"<w:p><w:r><w:t>before</w:t></w:r></w:p><w:tbl><w:tblPr/><w:tblGrid/><w:tr><w:tc><w:p><w:r><w:t>cell</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"#,
            "unsupported_element",
            "w:tbl",
        ),
        (
            r#"<w:p><w:r><w:t>before</w:t></w:r><w:r><w:drawing/></w:r></w:p>"#,
            "unsupported_element",
            "w:drawing",
        ),
        (
            r#"<w:p><w:hyperlink w:anchor="x"><w:r><w:t>link</w:t></w:r></w:hyperlink></w:p>"#,
            "unsupported_element",
            "w:hyperlink",
        ),
        (
            r#"<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r></w:p>"#,
            "unsupported_element",
            "w:fldChar",
        ),
        (
            r#"<w:p><w:r><w:instrText xml:space="preserve"> PAGE </w:instrText></w:r></w:p>"#,
            "unsupported_element",
            "w:instrText",
        ),
        (
            r#"<w:sdt><w:sdtContent><w:p><w:r><w:t>control</w:t></w:r></w:p></w:sdtContent></w:sdt>"#,
            "unsupported_element",
            "w:sdt",
        ),
        (
            r#"<w:p><w:bookmarkStart w:id="0" w:name="b"/><w:r><w:t>x</w:t></w:r><w:bookmarkEnd w:id="0"/></w:p>"#,
            "unsupported_element",
            "w:bookmarkStart",
        ),
        (
            r#"<w:p><w:r><w:t>x</w:t></w:r><w:r><w:footnoteReference w:id="1"/></w:r></w:p>"#,
            "unsupported_element",
            "w:footnoteReference",
        ),
        (
            r#"<w:p><w:commentRangeStart w:id="1"/><w:r><w:t>x</w:t></w:r><w:commentRangeEnd w:id="1"/></w:p>"#,
            "unsupported_element",
            "w:commentRangeStart",
        ),
        (
            r#"<w:p><w:r><w:t>x</w:t></w:r><m:oMath xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math"><m:r><m:t>y</m:t></m:r></m:oMath></w:p>"#,
            "unsupported_element",
            "m:oMath",
        ),
        (
            r#"<w:p><w:ins w:id="1" w:author="A"><w:r><w:t>新增</w:t></w:r></w:ins></w:p>"#,
            "tracked_changes",
            "w:ins",
        ),
        (
            r#"<w:p><w:del w:id="1" w:author="A"><w:r><w:delText>删除</w:delText></w:r></w:del></w:p>"#,
            "tracked_changes",
            "w:del",
        ),
        (
            r#"<w:p><w:pPr><w:pPrChange w:id="1" w:author="A"><w:pPr/></w:pPrChange></w:pPr><w:r><w:t>x</w:t></w:r></w:p>"#,
            "tracked_changes",
            "w:pPrChange",
        ),
        (
            r#"<w:p><w:r><w:rPr><w:rPrChange w:id="1" w:author="A"><w:rPr/></w:rPrChange></w:rPr><w:t>x</w:t></w:r></w:p>"#,
            "tracked_changes",
            "w:rPrChange",
        ),
        (
            r#"<w:p><w:r><w:rPr><mc:AlternateContent>
                <mc:Choice Requires="w14"><w:rPrChange w:id="1" w:author="A"><w:rPr/></w:rPrChange></mc:Choice>
                <mc:Fallback/></mc:AlternateContent></w:rPr><w:t>x</w:t></w:r></w:p>"#,
            "tracked_changes",
            "w:rPrChange",
        ),
        (
            r#"<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t>item</w:t></w:r></w:p>"#,
            "unsupported_property",
            "w:numPr",
        ),
        (
            r#"<w:p><w:pPr><w:framePr w:w="100"/></w:pPr><w:r><w:t>frame</w:t></w:r></w:p>"#,
            "unsupported_property",
            "w:framePr",
        ),
        (
            r#"<w:p><w:pPr><w:sectPr><w:pgSz w:w="11906" w:h="16838"/></w:sectPr></w:pPr><w:r><w:t>x</w:t></w:r></w:p>"#,
            "unsupported_property",
            "w:sectPr",
        ),
        (
            r#"<w:p><w:r><w:t>a</w:t><w:br w:type="page"/></w:r></w:p>"#,
            "unsupported_property",
            "w:br",
        ),
        (
            r#"<w:p><w:r><w:t>a</w:t><w:tab w:val="left"/></w:r></w:p>"#,
            "unsupported_property",
            "w:tab",
        ),
        (
            r#"<w:p><w:r><w:t> trailing </w:t></w:r></w:p>"#,
            "ambiguous_whitespace",
            "xml:space",
        ),
        (
            "<w:p><w:r><w:t xml:space=\"preserve\">line1\nline2</w:t></w:r></w:p>",
            "ambiguous_whitespace",
            "literal tab/newline",
        ),
        (
            r#"<w:p><w:r><w:t>body</w:t></w:r></w:p><w:sectPr><w:headerReference w:type="default" r:id="rId9"/></w:sectPr>"#,
            "unsupported_element",
            "w:headerReference",
        ),
        (
            r#"<w:sectPr><w:pgSz w:w="11906" w:h="16838"/></w:sectPr><w:p><w:r><w:t>after</w:t></w:r></w:p>"#,
            "unsupported_structure",
            "w:sectPr must be the final",
        ),
        (
            r#"<w:p><w:r><w:t>x</w:t></w:r></w:p>stray text"#,
            "unsupported_structure",
            "non-whitespace text",
        ),
        (
            "<w:p>\u{3000}<w:r><w:t>甲</w:t></w:r></w:p>",
            "unsupported_structure",
            "not inside w:r/w:t",
        ),
        (
            "<w:p><w:r><w:t>乙</w:t>&#xA0;</w:r></w:p>",
            "unsupported_structure",
            "directly inside w:r",
        ),
        (
            r#"<w:p><!--not allowed--><w:r><w:t>x</w:t></w:r></w:p>"#,
            "unsupported_structure",
            "comments",
        ),
        (
            r#"<w:bookmarkStart w:id="0" w:name="b"/><w:p><w:r><w:t>x</w:t></w:r></w:p>"#,
            "unsupported_element",
            "w:bookmarkStart",
        ),
    ];
    for (body, code, fragment) in cases {
        let package = package_with_body(body);
        let _ = assert_read_only(&package, code, fragment);
    }

    // A valid w:document whose body is wrapped in unsupported markup stays
    // read-only instead of being rejected as a structurally invalid document.
    let wrapped = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><w:document xmlns:w=\"{WML}\" xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\"><mc:AlternateContent><mc:Choice Requires=\"w14\"><w:body><w:p><w:r><w:t>x</w:t></w:r></w:p></w:body></mc:Choice></mc:AlternateContent></w:document>"
    );
    let wrapped_package = package_with_parts(
        contract_body(),
        &[("word/document.xml", wrapped.as_bytes())],
    );
    let _ = assert_read_only(
        &wrapped_package,
        "unsupported_element",
        "mc:AlternateContent",
    );
}

#[test]
fn multiple_reasons_are_reported_and_no_partial_model_is_exposed() {
    let body = r#"<w:tbl><w:tblPr/><w:tblGrid/><w:tr><w:tc><w:p><w:r><w:t>cell</w:t></w:r></w:p></w:tc></w:tr></w:tbl>
<w:p><w:r><w:t> ambiguous </w:t></w:r></w:p>"#;
    let package = package_with_body(body);
    let mut document = Document::open(&package).expect("valid package opens read-only");
    assert!(!document.is_editable());
    assert!(document.paragraphs().is_none());
    let reasons = document.read_only_reasons().to_vec();
    assert!(
        reasons
            .iter()
            .any(|reason| reason.code() == "unsupported_element"
                && reason.detail().contains("w:tbl")),
        "{reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .any(|reason| reason.code() == "ambiguous_whitespace"
                && reason.detail().contains("xml:space")),
        "{reasons:?}"
    );
    assert_eq!(
        document.set_run_text(0, 0, "x"),
        Err(EditError::ReadOnly {
            reasons: reasons.to_vec()
        })
    );
    assert_eq!(
        document.save(),
        Err(SaveError::ReadOnly {
            reasons: reasons.to_vec()
        })
    );
}

#[test]
fn unsupported_package_content_marks_read_only() {
    let contract = contract_body();
    let macro_rels = document_rels();
    let external_rels = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>\
<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings\" Target=\"settings.xml\"/>\
<Relationship Id=\"rId9\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink\" Target=\"https://example.test/contract\" TargetMode=\"External\"/>\
</Relationships>"
        .to_string();
    let header_rels = macro_rels.replace(
        "</Relationships>",
        "<Relationship Id=\"rId9\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/header\" Target=\"header1.xml\"/></Relationships>",
    );
    let missing_target_rels = macro_rels.replace(
        "</Relationships>",
        "<Relationship Id=\"rId9\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering\" Target=\"numbering.xml\"/></Relationships>",
    );

    assert_read_only(
        &package_with_parts(contract, &[("word/media/image1.png", b"PNG")]),
        "unsupported_part",
        "word/media/image1.png",
    );
    assert_read_only(
        &package_with_parts(
            contract,
            &[(
                "word/header1.xml",
                format!("<w:hdr xmlns:w=\"{WML}\"><w:p><w:r><w:t>Header</w:t></w:r></w:p></w:hdr>")
                    .as_bytes(),
            )],
        ),
        "unsupported_part",
        "word/header1.xml",
    );
    assert_read_only(
        &package_with_parts(
            contract,
            &[(
                "word/comments.xml",
                format!("<w:comments xmlns:w=\"{WML}\"><w:comment w:id=\"1\"/></w:comments>")
                    .as_bytes(),
            )],
        ),
        "unsupported_part",
        "word/comments.xml",
    );
    assert_read_only(
        &package_with_parts(contract, &[("word/footnotes.xml", b"<w:footnotes/>")]),
        "unsupported_part",
        "word/footnotes.xml",
    );
    assert_read_only(
        &package_with_parts(contract, &[("customXml/item1.xml", b"<root/>")]),
        "unsupported_part",
        "customXml/item1.xml",
    );
    let unknown = "word/unknown.xml";
    let input = package_with_parts(contract, &[(unknown, b"<root/>")]);
    let doc = assert_read_only(&input, "unsupported_part", unknown);
    assert_eq!(
        doc.save(),
        Err(SaveError::ReadOnly {
            reasons: vec![ReadOnlyReason::UnsupportedPart(unknown.into())],
        })
    );
    assert_read_only(
        &package_with_parts(contract, &[("word/vbaProject.bin", b"macro bytes")]),
        "macro_enabled",
        "word/vbaProject.bin",
    );
    assert_read_only(
        &package_with_parts(contract, &[("word/activeX/activeX1.xml", b"<ax/>")]),
        "macro_enabled",
        "activeX",
    );
    assert_read_only(
        &package_with_parts(
            contract,
            &[("word/_rels/document.xml.rels", external_rels.as_bytes())],
        ),
        "external_relationship",
        "https://example.test/contract",
    );
    assert_read_only(
        &package_with_parts(
            contract,
            &[("word/_rels/document.xml.rels", header_rels.as_bytes())],
        ),
        "unsupported_relationship",
        "relationships/header",
    );
    assert_read_only(
        &package_with_parts(
            contract,
            &[(
                "word/_rels/document.xml.rels",
                missing_target_rels.as_bytes(),
            )],
        ),
        "unsupported_structure",
        "numbering.xml is missing",
    );
    assert_read_only(
        &package_with_parts(
            contract,
            &[(
                "word/settings.xml",
                settings_xml("<w:trackRevisions/>").as_bytes(),
            )],
        ),
        "tracked_changes",
        "trackRevisions",
    );
    assert_read_only(
        &package_with_parts(
            contract,
            &[(
                "word/settings.xml",
                settings_xml("<w:documentProtection w:edit=\"readOnly\" w:enforcement=\"1\"/>")
                    .as_bytes(),
            )],
        ),
        "editing_restriction",
        "documentProtection",
    );
    assert_read_only(
        &package_with_parts(
            contract,
            &[(
                "word/settings.xml",
                settings_xml("<w:writeProtection w:recommended=\"1\"/>").as_bytes(),
            )],
        ),
        "editing_restriction",
        "writeProtection",
    );
    assert_read_only(
        &package_with_parts(
            contract,
            &[(
                "word/settings.xml",
                settings_xml("<w:readOnlyRecommended/>").as_bytes(),
            )],
        ),
        "editing_restriction",
        "readOnlyRecommended",
    );

    let template_types = content_types().replace(
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml",
    );
    assert_read_only(
        &package_with_parts(
            contract,
            &[("[Content_Types].xml", template_types.as_bytes())],
        ),
        "unsupported_content_type",
        "template",
    );
    let macro_types = content_types().replace(
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        "application/vnd.ms-word.document.macroEnabled.main+xml",
    );
    assert_read_only(
        &package_with_parts(contract, &[("[Content_Types].xml", macro_types.as_bytes())]),
        "macro_enabled",
        "macroEnabled",
    );
}

const OFFICE_DOCUMENT: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument";

fn package_with_root_links(links: &str) -> Vec<u8> {
    let rels = format!(
        r#"<r:Relationships xmlns:r="http://schemas.openxmlformats.org/package/2006/relationships">
          <r:Relationship Id="props" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
          {links}
        </r:Relationships>"#
    );
    let types = content_types().replace(
        "<Override ",
        r#"<ct:Override xmlns:ct="http://schemas.openxmlformats.org/package/2006/content-types" "#,
    );
    package_with_parts(
        "<w:p/>",
        &[
            ("_rels/.rels", rels.as_bytes()),
            ("[Content_Types].xml", types.as_bytes()),
        ],
    )
}

#[test]
fn package_main_relationship_accepts_reordered_prefixed_and_absolute_bindings() {
    for target in [
        "word/document.xml",
        "/word/document.xml",
        "./word/document.xml",
    ] {
        let package = package_with_root_links(&format!(
            r#"<r:Relationship TargetMode="Internal" Target="{target}" Type="{OFFICE_DOCUMENT}" Id="main"/>"#
        ));
        let mut doc = Document::open(&package).unwrap();
        assert_eq!(doc.save().unwrap(), package);
        doc.set_paragraph_text(0, "Edited").unwrap();
        let saved = doc.save().unwrap();
        let before = unzip(&package);
        let after = unzip(&saved);
        for part in ["_rels/.rels", "[Content_Types].xml"] {
            assert_eq!(after[part], before[part]);
        }
        let reopened = Document::open(&saved).unwrap();
        assert_eq!(reopened.paragraphs().unwrap()[0].text(), "Edited");
        assert_eq!(reopened.save().unwrap(), saved);
    }
}

#[test]
fn package_main_relationship_requires_one_internal_binding_and_unique_ids() {
    let main = format!(
        r#"<r:Relationship Id="main" Type="{OFFICE_DOCUMENT}" Target="word/document.xml"/>"#
    );
    let second = main.replace(r#"Id="main""#, r#"Id="second""#);
    let wrong = main.replace("word/document.xml", "word/styles.xml");
    let valid = package_with_root_links(&main);
    let doc = Document::open(&valid).unwrap();
    assert!(
        doc.is_editable(),
        "unqualified attributes on a prefixed relationship"
    );
    assert_eq!(doc.save().unwrap(), valid);
    for (case, links) in [
        ("absent", String::new()),
        ("duplicate", format!("{main}{second}")),
        ("wrong part", wrong.clone()),
        ("conflicting parts", format!("{wrong}{second}")),
        (
            "network path",
            main.replace("word/document.xml", "//word/document.xml"),
        ),
        (
            "empty path segment",
            main.replace("word/document.xml", "word//document.xml"),
        ),
        (
            "directory target",
            main.replace("word/document.xml", "word/document.xml/"),
        ),
        (
            "terminal dot",
            main.replace("word/document.xml", "word/document.xml/."),
        ),
        (
            "terminal parent",
            main.replace("word/document.xml", "word/document.xml/child/.."),
        ),
        (
            "UNC path",
            main.replace("word/document.xml", r"\\word\document.xml"),
        ),
        (
            "absolute URL",
            main.replace(
                "word/document.xml",
                "https://example.test/word/document.xml",
            ),
        ),
        (
            "wrong element namespace",
            main.replace("r:Relationship", "Relationship"),
        ),
        ("missing Id", main.replace(r#"Id="main""#, "")),
        ("qualified Id", main.replace("Id=", "r:Id=")),
        ("qualified Type", main.replace("Type=", "r:Type=")),
        ("qualified Target", main.replace("Target=", "r:Target=")),
        (
            "qualified TargetMode",
            main.replace("/>", r#" r:TargetMode="Internal"/>"#),
        ),
        (
            "shadowed TargetMode",
            main.replace("/>", r#" r:TargetMode="Internal" TargetMode="External"/>"#),
        ),
        (
            "foreign Id next to Id",
            main.replace("Id=", r#"xmlns:x="urn:other" x:Id="other" Id="#),
        ),
        ("blank Id", main.replace(r#"Id="main""#, r#"Id=" ""#)),
        (
            "duplicate Id",
            main.replace(r#"Id="main""#, r#"Id="props""#),
        ),
        (
            "unknown mode",
            main.replace("/>", r#" TargetMode="unknown"/>"#),
        ),
    ] {
        let bytes = package_with_root_links(&links);
        assert_read_only_case(case, &bytes, "unsupported_structure", "_rels/.rels");
        assert!(
            matches!(
                setjoin_office_docx::flow::FlowDocument::open(&bytes),
                Err(setjoin_office_docx::flow::FlowError::ReadOnly(_))
            ),
            "{case}: flow admission"
        );
        assert!(
            matches!(
                setjoin_office_docx::toc::Engine::default().refresh(&bytes),
                Err(setjoin_office_docx::toc::Error::ReadOnly(_))
            ),
            "{case}: TOC admission"
        );
    }
    let external = main.replace("/>", r#" TargetMode="External"/>"#);
    for (case, links) in [
        ("external", external.clone()),
        ("internal and external", format!("{second}{external}")),
    ] {
        assert_read_only_case(
            case,
            &package_with_root_links(&links),
            "external_relationship",
            "officeDocument",
        );
    }
    let impostor = main.replace(OFFICE_DOCUMENT, "urn:other/officeDocument");
    assert_read_only(
        &package_with_root_links(&impostor),
        "unsupported_relationship",
        "urn:other/officeDocument",
    );
}

#[test]
fn document_relationship_ids_must_be_present_distinct_and_whitespace_free() {
    for replacement in ["", r#"Id="""#, r#"Id="rId1""#, r#"Id="r Id2""#] {
        let links = document_rels().replace(r#"Id="rId2""#, replacement);
        let bytes = package_with_parts(
            "<w:p/>",
            &[("word/_rels/document.xml.rels", links.as_bytes())],
        );
        assert_read_only(
            &bytes,
            "unsupported_structure",
            "word/_rels/document.xml.rels",
        );
        assert!(matches!(
            setjoin_office_docx::flow::FlowDocument::open(&bytes),
            Err(setjoin_office_docx::flow::FlowError::Open(
                OpenError::InvalidDocument(_)
            ))
        ));
    }
}

#[test]
fn document_relationships_must_bind_the_parts_used_by_editors() {
    for (kind, target, xml) in [
        ("styles", "stylesWithEffects.xml", support::styles_xml()),
        (
            "settings",
            "webSettings.xml",
            settings_xml("<w:writeProtection/>"),
        ),
        (
            "numbering",
            "fontTable.xml",
            format!("<w:numbering xmlns:w='{WML}'/>"),
        ),
    ] {
        let links = format!(
            r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
            <Relationship Id="part" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/{kind}" Target="{target}"/>
            </Relationships>"#
        );
        let bytes = package_with_parts(
            "<w:p><w:r><w:t>text</w:t></w:r></w:p>",
            &[
                ("word/_rels/document.xml.rels", links.as_bytes()),
                (&format!("word/{target}"), xml.as_bytes()),
            ],
        );
        assert_read_only(&bytes, "unsupported_structure", target);
    }
}

#[test]
fn package_requires_manifest_attributes_on_their_declaring_elements() {
    for link in [
        r#"<r:Relationship Id="main" Target="word/document.xml"/>"#.to_owned(),
        format!(r#"<r:Relationship Id="main" Type="{OFFICE_DOCUMENT}"/>"#),
    ] {
        let bytes = package_with_root_links(&link);
        assert!(matches!(
            Document::open(&bytes),
            Err(OpenError::InvalidXml { part, .. }) if part == "_rels/.rels"
        ));
    }
    for extra in [
        r#"<Default ContentType="application/xml"/>"#,
        r#"<Default Extension="png"/>"#,
        r#"<Default Extension="xml" ContentType="application/xml"/>"#,
        r#"<Default Extension="RELS" ContentType="text/plain"/>"#,
        r#"<Override ContentType="application/xml"/>"#,
        r#"<Override PartName="/word/document.xml"/>"#,
        r#"<Override PartName="//word/document.xml" ContentType="application/xml"/>"#,
        r#"<Override PartName="/word/../word/document.xml" ContentType="application/xml"/>"#,
    ] {
        let types = content_types().replace("</Types>", &format!("{extra}</Types>"));
        let bytes = package_with_parts("<w:p/>", &[("[Content_Types].xml", types.as_bytes())]);
        assert!(matches!(
            Document::open(&bytes),
            Err(OpenError::InvalidXml { part, .. }) if part == "[Content_Types].xml"
        ));
    }
}

#[test]
fn package_main_override_requires_unqualified_attributes() {
    let binding = r#"PartName="/word/document.xml" ContentType="#;
    let build = |attrs: &str| {
        let types = content_types().replace(
            binding,
            &format!(
                r#"xmlns:c="http://schemas.openxmlformats.org/package/2006/content-types" {attrs}"#
            ),
        );
        package_with_parts("<w:p/>", &[("[Content_Types].xml", types.as_bytes())])
    };
    let valid = build(binding);
    assert!(Document::open(&valid).unwrap().is_editable());
    for (case, attrs) in [
        ("qualified PartName", format!("c:{binding}")),
        (
            "qualified ContentType",
            binding.replace("ContentType=", "c:ContentType="),
        ),
        (
            "shadowed PartName",
            format!(r#"c:PartName="/word/styles.xml" {binding}"#),
        ),
    ] {
        let bytes = build(&attrs);
        assert!(
            matches!(
                Document::open(&bytes),
                Err(OpenError::InvalidXml { part, detail })
                    if part == "[Content_Types].xml" && detail.contains("unqualified")
            ),
            "{case}"
        );
    }
}

#[test]
fn package_rejects_identical_and_conflicting_overrides_in_either_order() {
    let normal = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml";
    let template =
        "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml";
    let declaration = |part: &str, mime: &str| {
        format!(
            r#"<ct:Override xmlns:ct="http://schemas.openxmlformats.org/package/2006/content-types" ContentType="{mime}" PartName="/{part}"/>"#
        )
    };
    for extra in [
        declaration("word/document.xml", normal),
        declaration("word/document.xml", template),
        declaration("Word/Document.xml", normal),
        declaration("word/styles.xml", "application/xml"),
    ] {
        for types in [
            content_types().replacen("<Override ", &format!("{extra}<Override "), 1),
            content_types().replace("</Types>", &format!("{extra}</Types>")),
        ] {
            let bytes = package_with_parts("<w:p/>", &[("[Content_Types].xml", types.as_bytes())]);
            let before = bytes.clone();
            assert!(matches!(
                Document::open(&bytes),
                Err(OpenError::InvalidXml { part, detail })
                    if part == "[Content_Types].xml" && detail.contains("duplicate Override")
            ));
            assert_eq!(bytes, before);
        }
    }
}

#[test]
fn settings_restrictions_in_either_compatibility_branch_block_edits() {
    let package = |choice: &str, fallback: &str| {
        let settings = settings_xml(&format!(
            r#"<mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"
                xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml">
                <mc:Choice Requires="w14">{choice}</mc:Choice>
                <mc:Fallback>{fallback}</mc:Fallback>
            </mc:AlternateContent>"#
        ));
        package_with_parts(
            contract_body(),
            &[("word/settings.xml", settings.as_bytes())],
        )
    };
    let disabled = r#"<w:trackRevisions w:val="0"/>"#;
    assert_read_only(
        &package(
            r#"<w:documentProtection w:edit="readOnly" w:enforcement="1"/>"#,
            r#"<w:documentProtection w:edit="readOnly" w:enforcement="0"/>"#,
        ),
        "editing_restriction",
        "documentProtection",
    );
    assert_read_only(
        &package(disabled, "<w:trackRevisions/>"),
        "tracked_changes",
        "trackRevisions",
    );
    assert!(Document::open(&package(disabled, disabled)).is_ok_and(|doc| doc.is_editable()));
}

#[test]
fn explicitly_disabled_tracking_and_protection_remain_editable() {
    let contract = contract_body();
    let disabled_tracking = package_with_parts(
        contract,
        &[(
            "word/settings.xml",
            settings_xml("<w:trackRevisions w:val=\"0\"/>").as_bytes(),
        )],
    );
    let document = Document::open(&disabled_tracking).expect("disabled tracking is editable");
    assert!(
        document.is_editable(),
        "reasons: {:?}",
        document.read_only_reasons()
    );

    let disabled_protection = package_with_parts(
        contract,
        &[(
            "word/settings.xml",
            settings_xml("<w:documentProtection w:edit=\"readOnly\" w:enforcement=\"0\"/>")
                .as_bytes(),
        )],
    );
    let document = Document::open(&disabled_protection).expect("unenforced protection is editable");
    assert!(
        document.is_editable(),
        "reasons: {:?}",
        document.read_only_reasons()
    );

    let disabled_read_only_recommended = package_with_parts(
        contract,
        &[(
            "word/settings.xml",
            settings_xml("<w:readOnlyRecommended w:val=\"0\"/>").as_bytes(),
        )],
    );
    let document = Document::open(&disabled_read_only_recommended)
        .expect("disabled readOnlyRecommended is editable");
    assert!(
        document.is_editable(),
        "reasons: {:?}",
        document.read_only_reasons()
    );
}

#[test]
fn malformed_and_non_word_packages_fail_to_open() {
    let contract = package_with_body(contract_body());

    assert!(matches!(
        Document::open(b"not a zip at all"),
        Err(OpenError::InvalidZip(_))
    ));
    assert!(matches!(Document::open(&[]), Err(OpenError::InvalidZip(_))));

    let without_document = package_from_parts(&base_parts());
    assert!(matches!(
        Document::open(&without_document),
        Err(OpenError::MissingPart(ref part)) if part == "word/document.xml"
    ));

    let mut without_content_types = base_parts();
    without_content_types.retain(|(name, _)| name != "[Content_Types].xml");
    without_content_types.push((
        "word/document.xml".to_string(),
        wrap_document(contract_body()).into_bytes(),
    ));
    assert!(matches!(
        Document::open(&build_parts(&without_content_types)),
        Err(OpenError::MissingPart(ref part)) if part == "[Content_Types].xml"
    ));

    let mut without_package_rels = base_parts();
    without_package_rels.retain(|(name, _)| name != "_rels/.rels");
    without_package_rels.push((
        "word/document.xml".to_string(),
        wrap_document(contract_body()).into_bytes(),
    ));
    assert!(matches!(
        Document::open(&build_parts(&without_package_rels)),
        Err(OpenError::MissingPart(ref part)) if part == "_rels/.rels"
    ));

    let malformed = package_with_body("<w:p><w:r><w:t>unclosed");
    assert!(matches!(
        Document::open(&malformed),
        Err(OpenError::InvalidXml { ref part, .. }) if part == "word/document.xml"
    ));

    let mut dtd_parts = base_parts();
    let dtd_document = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE w:document [<!ENTITY slang \"ignored\">]><w:document xmlns:w=\"{WML}\"><w:body><w:p><w:r><w:t>&slang;</w:t></w:r></w:p></w:body></w:document>"
    );
    dtd_parts.push(("word/document.xml".to_string(), dtd_document.into_bytes()));
    assert!(matches!(
        Document::open(&build_parts(&dtd_parts)),
        Err(OpenError::InvalidXml { ref part, .. }) if part == "word/document.xml"
    ));

    let spreadsheet_types = content_types().replace(
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
    );
    let spreadsheet = package_with_parts(
        contract_body(),
        &[("[Content_Types].xml", spreadsheet_types.as_bytes())],
    );
    assert!(matches!(
        Document::open(&spreadsheet),
        Err(OpenError::NotWordDocument(_))
    ));

    let missing_main_type = content_types().replace(
        "<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>",
        "",
    );
    let missing_main = package_with_parts(
        contract_body(),
        &[("[Content_Types].xml", missing_main_type.as_bytes())],
    );
    assert!(matches!(
        Document::open(&missing_main),
        Err(OpenError::NotWordDocument(_))
    ));

    let mut non_utf8_parts = base_parts();
    non_utf8_parts.push((
        "word/document.xml".to_string(),
        vec![0xFF, 0xFE, 0x00, 0x80],
    ));
    assert!(matches!(
        Document::open(&build_parts(&non_utf8_parts)),
        Err(OpenError::DocumentXmlNotUtf8)
    ));

    // Required XML parts with malformed content are open errors, not read-only guesses.
    let malformed_settings = package_with_parts(
        contract_body(),
        &[(
            "word/settings.xml",
            b"<w:settings xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">",
        )],
    );
    assert!(matches!(
        Document::open(&malformed_settings),
        Err(OpenError::InvalidXml { ref part, .. }) if part == "word/settings.xml"
    ));
    let malformed_rels = package_with_parts(
        contract_body(),
        &[(
            "word/_rels/document.xml.rels",
            b"<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">",
        )],
    );
    assert!(matches!(
        Document::open(&malformed_rels),
        Err(OpenError::InvalidXml { ref part, .. }) if part == "word/_rels/document.xml.rels"
    ));
    let malformed_types = package_with_parts(
        contract_body(),
        &[(
            "[Content_Types].xml",
            b"<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">",
        )],
    );
    assert!(matches!(
        Document::open(&malformed_types),
        Err(OpenError::InvalidXml { ref part, .. }) if part == "[Content_Types].xml"
    ));

    let no_body =
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><w:document xmlns:w=\"{WML}\"/>");
    let no_body_package = package_with_parts(
        contract_body(),
        &[("word/document.xml", no_body.as_bytes())],
    );
    assert!(matches!(
        Document::open(&no_body_package),
        Err(OpenError::InvalidDocument(_))
    ));

    let wrong_root = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><w:notDocument xmlns:w=\"{WML}\"><w:body><w:p/></w:body></w:notDocument>"
    );
    let wrong_root_package = package_with_parts(
        contract_body(),
        &[("word/document.xml", wrong_root.as_bytes())],
    );
    assert!(matches!(
        Document::open(&wrong_root_package),
        Err(OpenError::NotWordDocument(_))
    ));

    // Keep this assertion so the positive fixture itself is known to open.
    assert!(Document::open(&contract)
        .expect("contract fixture is valid")
        .is_editable());
}

#[test]
fn resource_limits_fail_closed_before_editing_and_without_output() {
    let input = package_with_body(contract_body());
    let entry_count = unzip(&input).len();
    let document_len = unzip(&input)
        .get("word/document.xml")
        .expect("document part")
        .len();

    let too_small_package = Limits {
        max_package_bytes: input.len() - 1,
        ..Limits::default()
    };
    assert!(matches!(
        Document::open_with_limits(&input, &too_small_package),
        Err(OpenError::PackageTooLarge { .. })
    ));

    let too_few_entries = Limits {
        max_entries: entry_count - 1,
        ..Limits::default()
    };
    assert!(matches!(
        Document::open_with_limits(&input, &too_few_entries),
        Err(OpenError::TooManyEntries { declared, limit }) if declared > limit
    ));

    let too_small_total = Limits {
        max_total_uncompressed_bytes: 64,
        ..Limits::default()
    };
    assert!(matches!(
        Document::open_with_limits(&input, &too_small_total),
        Err(OpenError::TotalUncompressedTooLarge { .. })
    ));

    let too_small_document = Limits {
        max_document_xml_bytes: document_len - 1,
        ..Limits::default()
    };
    assert!(matches!(
        Document::open_with_limits(&input, &too_small_document),
        Err(OpenError::PartTooLarge { ref part, .. }) if part == "word/document.xml"
    ));

    // A limit just above the real size opens normally.
    let exact = Limits {
        max_document_xml_bytes: document_len,
        max_entries: entry_count,
        max_total_uncompressed_bytes: u64::from(u32::MAX) as usize,
        ..Limits::default()
    };
    let document = Document::open_with_limits(&input, &exact).expect("exact limits allow opening");
    assert!(document.is_editable());
}

#[test]
fn drive_prefixed_entries_are_rejected_before_part_lookup() {
    use setjoin_office_docx::mail_merge::{parse_xlsx, MailMergeError, XlsxOptions};

    for path in ["X:/item.xml", "x:item.xml"] {
        let package = raw_stored_zip(&[(path.to_owned(), b"<x/>".to_vec())]);
        assert!(matches!(
            Document::open(&package),
            Err(OpenError::UnsafeEntryName(name)) if name == path
        ));
        assert!(matches!(
            parse_xlsx(&package, &XlsxOptions::new("Sheet1")),
            Err(MailMergeError::UnsafeEntryName(name)) if name == path
        ));
    }
}

#[test]
fn duplicate_unsafe_and_zip_container_details_are_rejected() {
    // Duplicate entry names: the normal writer refuses them, so craft a
    // stored-entry ZIP; the reader must reject the ambiguity instead of picking one.
    let mut duplicate_parts = base_parts();
    duplicate_parts.push((
        "word/document.xml".to_string(),
        wrap_document(contract_body()).into_bytes(),
    ));
    duplicate_parts.push((
        "word/document.xml".to_string(),
        wrap_document("<w:p/>").into_bytes(),
    ));
    let duplicate = raw_stored_zip(&duplicate_parts);
    assert!(matches!(
        Document::open(&duplicate),
        Err(OpenError::DuplicateEntry(ref detail)) if detail.contains("duplicate")
    ));

    // Path traversal, absolute and backslash entries are refused even when unknown.
    let mut traversal_parts = base_parts();
    traversal_parts.push((
        "word/document.xml".to_string(),
        wrap_document(contract_body()).into_bytes(),
    ));
    traversal_parts.push(("../escape.xml".to_string(), b"<x/>".to_vec()));
    let traversal = raw_stored_zip(&traversal_parts);
    assert!(
        matches!(Document::open(&traversal), Err(OpenError::UnsafeEntryName(ref name)) if name == "../escape.xml")
    );

    let mut absolute_parts = base_parts();
    absolute_parts.push((
        "word/document.xml".to_string(),
        wrap_document(contract_body()).into_bytes(),
    ));
    absolute_parts.push(("/etc/passwd".to_string(), b"x".to_vec()));
    let absolute = raw_stored_zip(&absolute_parts);
    assert!(
        matches!(Document::open(&absolute), Err(OpenError::UnsafeEntryName(ref name)) if name == "/etc/passwd")
    );

    let mut backslash_parts = base_parts();
    backslash_parts.push((
        "word/document.xml".to_string(),
        wrap_document(contract_body()).into_bytes(),
    ));
    backslash_parts.push(("word\\evil.xml".to_string(), b"x".to_vec()));
    let backslash = raw_stored_zip(&backslash_parts);
    assert!(matches!(
        Document::open(&backslash),
        Err(OpenError::UnsafeEntryName(_))
    ));

    // A non-UTF-8 content-types part is an open error rather than a guessed encoding.
    let mut bad_ct = base_parts();
    bad_ct.retain(|(name, _)| name != "[Content_Types].xml");
    bad_ct.push(("[Content_Types].xml".to_string(), vec![0xFF, 0xFE]));
    bad_ct.push((
        "word/document.xml".to_string(),
        wrap_document(contract_body()).into_bytes(),
    ));
    assert!(matches!(
        Document::open(&build_parts(&bad_ct)),
        Err(OpenError::InvalidXml { ref part, .. }) if part == "[Content_Types].xml"
    ));
}

#[test]
fn directory_entries_are_allowed_and_preserved() {
    let mut parts = base_parts();
    parts.push(("word/".to_string(), Vec::new()));
    parts.push((
        "word/document.xml".to_string(),
        wrap_document(contract_body()).into_bytes(),
    ));
    let package = raw_stored_zip(&parts);
    let mut document = Document::open(&package).expect("directory entry is inert and allowed");
    assert!(
        document.is_editable(),
        "reasons: {:?}",
        document.read_only_reasons()
    );
    document
        .set_paragraph_text(4, "Edited with directory entry.")
        .expect("edit after opening directory-bearing package");
    let saved = document.save().expect("save keeps inert directory entry");
    let entries = unzip(&saved);
    assert_eq!(entries.get("word/").map(Vec::len), Some(0));
    assert_eq!(
        Document::open(&saved)
            .expect("saved package reopens")
            .paragraphs()
            .expect("editable")[4]
            .text(),
        "Edited with directory entry."
    );
}

#[test]
fn default_namespace_only_root_without_a_wml_prefix_is_read_only() {
    // WML attributes such as w:val are namespace-qualified even when the
    // elements use the default namespace. Without any non-empty prefix bound
    // to WordprocessingML, attribute-bearing formatting cannot be read or
    // written faithfully, so the document stays read-only.
    let document_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><document xmlns=\"{WML}\"><body>\
         <p><r><t>base</t></r></p></body></document>"
    );
    let package = package_with_parts(
        contract_body(),
        &[("word/document.xml", document_xml.as_bytes())],
    );
    let _ = assert_read_only(&package, "unsupported_structure", "no XML prefix");
}

#[test]
fn shadowed_wml_prefix_on_body_paragraph_and_run_is_read_only() {
    let body_shadow = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><w:document xmlns:w=\"{WML}\">\
         <body xmlns=\"{WML}\" xmlns:w=\"urn:shadow\"><p><r><t>base</t></r></p></body></w:document>"
    );
    let body_package = package_with_parts(
        contract_body(),
        &[("word/document.xml", body_shadow.as_bytes())],
    );
    let _ = assert_read_only(&body_package, "unsupported_structure", "w:body");

    let paragraph_shadow = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><w:document xmlns:w=\"{WML}\">\
         <w:body><p xmlns=\"{WML}\" xmlns:w=\"urn:shadow\"><r><t>base</t></r></p></w:body></w:document>"
    );
    let paragraph_package = package_with_parts(
        contract_body(),
        &[("word/document.xml", paragraph_shadow.as_bytes())],
    );
    let _ = assert_read_only(&paragraph_package, "unsupported_structure", "w:p[0]");

    let run_shadow = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><w:document xmlns:w=\"{WML}\">\
         <w:body><w:p><r xmlns=\"{WML}\" xmlns:w=\"urn:shadow\"><t>base</t></r></w:p></w:body></w:document>"
    );
    let run_package = package_with_parts(
        contract_body(),
        &[("word/document.xml", run_shadow.as_bytes())],
    );
    let _ = assert_read_only(&run_package, "unsupported_structure", "w:r[0]");
}

#[test]
fn forged_declared_uncompressed_size_fails_closed() {
    let mut parts = base_parts();
    parts.push((
        "word/document.xml".to_string(),
        wrap_document(contract_body()).into_bytes(),
    ));
    let forged_entries = parts
        .into_iter()
        .map(|(name, bytes)| {
            let declared = if name == "word/settings.xml" {
                8
            } else {
                bytes.len() as u32
            };
            (name, bytes, declared)
        })
        .collect::<Vec<_>>();
    let forged = raw_stored_zip_with_uncompressed_sizes(&forged_entries);
    let opened = Document::open(&forged);
    assert!(
        matches!(
            opened,
            Err(OpenError::InvalidZip(ref detail))
                if detail.contains("declared uncompressed size")
        ),
        "a forged declared uncompressed size must fail closed, got {opened:?}"
    );
}

#[test]
fn open_error_and_reason_displays_are_stable_for_diagnostics() {
    let reason = ReadOnlyReason::UnsupportedElement("w:body/w:tbl".to_string());
    assert_eq!(reason.code(), "unsupported_element");
    assert_eq!(reason.detail(), "w:body/w:tbl");
    assert_eq!(reason.to_string(), "unsupported_element: w:body/w:tbl");
    let error = OpenError::MissingPart("word/document.xml".to_string());
    assert!(error.to_string().contains("word/document.xml"));
}
