//! Exercise the public guards on complete parts from synthetic DOCX archives.
//! The picture profile excludes review markup and external relationships.

mod support;

use std::collections::BTreeMap;

use setjoin_office_docx::{
    comment_anchor_guard as anchors, content_control_guard as controls,
    custom_xml_part_guard as custom, drawing_rel_guard as drawings,
    hyperlink_scheme_guard as links, macro_activex_guard as manifest,
    revision_id_guard as revisions, Document, SaveError,
};
use support::WML;

type Parts = BTreeMap<String, Vec<u8>>;

const DOC: &str = "word/document.xml";
const RELS: &str = "word/_rels/document.xml.rels";
const COMMENTS: &str = "word/comments.xml";
const ITEM: &str = "customXml/item1.xml";
const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

fn checked_parts(bytes: &[u8]) -> Parts {
    manifest::inspect(bytes).expect("fixture must pass manifest inspection before unpacking");
    support::unzip(bytes)
}

fn xml<'a>(parts: &'a Parts, name: &str) -> &'a str {
    std::str::from_utf8(&parts[name]).expect("UTF-8 fixture part")
}

fn with_part(parts: &Parts, name: &str, data: &[u8]) -> Vec<u8> {
    let mut copy = parts.clone();
    copy.insert(name.to_owned(), data.to_vec());
    support::build_parts(&copy.into_iter().collect::<Vec<_>>())
}

fn relationships(extra: &str) -> String {
    support::document_rels().replace("</Relationships>", &format!("{extra}</Relationships>"))
}

// The comment, control and insertion deliberately reuse the same numeric ID.
const REVIEW: &str = r#"
    <w:p>
      <w:commentRangeStart w:id="7"/>
      <w:sdt>
        <w:sdtPr>
          <w:id w:val="7"/><w:lock w:val="contentLocked"/>
          <w:dataBinding w:storeItemID="{00000000-0000-4000-8000-000000000001}"
            w:prefixMappings="xmlns:d='urn:example:review'" w:xpath="/d:review/d:title"/>
        </w:sdtPr>
        <w:sdtContent><w:r><w:t>Draft</w:t></w:r></w:sdtContent>
      </w:sdt>
      <w:ins w:id="7" w:author="Editor" w:date="2024-06-15T09:30:00Z">
        <w:r><w:t> updated</w:t></w:r>
      </w:ins>
      <w:commentRangeEnd w:id="7"/>
      <w:r><w:commentReference w:id="7"/></w:r>
      <w:hyperlink r:id="source"><w:r><w:t>Source</w:t></w:r></w:hyperlink>
    </w:p>"#;
const DATA: &str = "<review xmlns='urn:example:review'><title>Draft</title></review>";
const SOURCE: &str = "https&#58;//example.invalid/review?a=1&amp;b=2";

fn review_package(body: &str, data: &str, target: &str) -> Vec<u8> {
    let comments = format!(
        "<w:comments xmlns:w='{WML}'><w:comment w:id='7' w:author='Reviewer'>
         <w:p><w:r><w:t>Check title</w:t></w:r></w:p></w:comment></w:comments>"
    );
    let rels = relationships(&format!(
        "<Relationship Id='notes' Type='{R}/comments' Target='comments.xml'/>
         <Relationship Id='data' Type='{R}/customXml' Target='../{ITEM}'/>
         <Relationship Id='source' Type='{R}/hyperlink' TargetMode='External' Target='{target}'/>"
    ));
    support::package_with_parts(
        body,
        &[
            (RELS, rels.as_bytes()),
            (COMMENTS, comments.as_bytes()),
            (ITEM, data.as_bytes()),
        ],
    )
}

fn review_target(parts: &Parts) -> String {
    let doc = roxmltree::Document::parse(xml(parts, DOC)).expect("review document");
    let id = doc
        .descendants()
        .find(|n| n.has_tag_name((WML, "hyperlink")))
        .and_then(|n| n.attribute((R, "id")))
        .expect("linked source");
    let rels = roxmltree::Document::parse(xml(parts, RELS)).expect("document relationships");
    let edge = rels
        .root_element()
        .children()
        .find(|n| n.attribute("Id") == Some(id))
        .expect("matching relationship");
    assert_eq!(edge.attribute("TargetMode"), Some("External"));
    edge.attribute("Target").expect("decoded target").to_owned()
}

const CUSTOM_DATA: custom::Report = custom::Report {
    parts: 1,
    total_bytes: DATA.len(),
    elements: 2,
    attributes: 0,
    max_depth: 2,
};
const BOUND: controls::Report = controls::Report {
    controls: 1,
    max_depth: 1,
    bindings: 1,
};
const INSERTION: revisions::Report = revisions::Report {
    revisions: 1,
    max_depth: 1,
};
const COMMENT: anchors::Counts = anchors::Counts { comments: 1 };

#[test]
fn independent_review_ids_and_valid_bindings_do_not_grant_edit_rights() {
    let bytes = review_package(REVIEW, DATA, SOURCE);
    let parts = checked_parts(&bytes);
    let doc = xml(&parts, DOC);
    assert_eq!(
        custom::validate(&[(ITEM, xml(&parts, ITEM))]),
        Ok(CUSTOM_DATA)
    );
    assert_eq!(controls::validate(doc), Ok(BOUND));
    assert_eq!(
        anchors::validate(doc, Some(xml(&parts, COMMENTS))),
        Ok(COMMENT)
    );
    assert_eq!(revisions::validate(doc), Ok(INSERTION));
    let target = review_target(&parts);
    assert_eq!(target, "https://example.invalid/review?a=1&b=2");
    assert_eq!(
        links::validate_hyperlink_target(&target),
        Ok(links::HyperlinkScheme::Https)
    );

    assert_eq!(
        controls::validate_edit(doc, 7, controls::Edit::ReplaceContent),
        Err(controls::Error::Locked)
    );
    let document = Document::open(&bytes).expect("read-only review");
    assert!(matches!(document.save(), Err(SaveError::ReadOnly { .. })));
}

#[test]
fn a_document_doctype_is_refused_even_when_the_manifest_and_other_parts_pass() {
    let clean = checked_parts(&review_package(REVIEW, DATA, SOURCE));
    let changed = xml(&clean, DOC).replacen("<w:document", "<!DOCTYPE w:document><w:document", 1);
    let parts = checked_parts(&with_part(&clean, DOC, changed.as_bytes()));
    let doc = xml(&parts, DOC);
    let rels = xml(&parts, RELS);
    // Resolve the link from the clean body only. The relationship part is unchanged.
    assert_eq!(rels, xml(&clean, RELS));
    assert_eq!(
        links::validate_hyperlink_target(&review_target(&clean)),
        Ok(links::HyperlinkScheme::Https)
    );
    assert_eq!(
        custom::validate(&[(ITEM, xml(&parts, ITEM))]),
        Ok(CUSTOM_DATA)
    );
    assert_eq!(
        drawings::validate(doc, Some(rels), &[]),
        Err(drawings::Error::InvalidXml)
    );
    assert_eq!(
        anchors::validate(doc, Some(xml(&parts, COMMENTS))),
        Err(anchors::Error::InvalidXml)
    );
    assert_eq!(controls::validate(doc), Err(controls::Error::InvalidXml));
    assert_eq!(revisions::validate(doc), Err(revisions::Error::InvalidXml));
}

#[test]
fn binding_syntax_and_custom_data_require_independent_checks() {
    for (data, expected) in [
        ("<!DOCTYPE review><review/>", custom::Error::InvalidXml),
        (
            "<review xmlns='urn:example:review'><title xmlns='urn:other'/></review>",
            custom::Error::InvalidNamespace,
        ),
    ] {
        let parts = checked_parts(&review_package(REVIEW, data, SOURCE));
        assert_eq!(controls::validate(xml(&parts, DOC)), Ok(BOUND));
        assert_eq!(
            custom::validate(&[(ITEM, xml(&parts, ITEM))]),
            Err(expected)
        );
    }

    let body = REVIEW.replace("/d:review/d:title", "/d:review//d:title");
    let parts = checked_parts(&review_package(&body, DATA, SOURCE));
    assert_eq!(
        custom::validate(&[(ITEM, xml(&parts, ITEM))]),
        Ok(CUSTOM_DATA)
    );
    assert_eq!(
        controls::validate(xml(&parts, DOC)),
        Err(controls::Error::InvalidXPath)
    );
}

#[test]
fn comment_references_and_revision_ids_are_checked_in_their_own_scopes() {
    let body = REVIEW.replace(
        r#"commentReference w:id="7""#,
        r#"commentReference w:id="8""#,
    );
    let parts = checked_parts(&review_package(&body, DATA, SOURCE));
    let doc = xml(&parts, DOC);
    assert_eq!(revisions::validate(doc), Ok(INSERTION));
    assert_eq!(controls::validate(doc), Ok(BOUND));
    assert_eq!(
        anchors::validate(doc, Some(xml(&parts, COMMENTS))),
        Err(anchors::Error::MissingDefinition)
    );

    let body = format!(
        "{REVIEW}<w:p><w:del w:id='007' w:author='Editor' w:date='2024-06-15T09:31:00Z'/></w:p>"
    );
    let parts = checked_parts(&review_package(&body, DATA, SOURCE));
    let doc = xml(&parts, DOC);
    assert_eq!(
        anchors::validate(doc, Some(xml(&parts, COMMENTS))),
        Ok(COMMENT)
    );
    assert_eq!(controls::validate(doc), Ok(BOUND));
    assert_eq!(revisions::validate(doc), Err(revisions::Error::DuplicateId));
}

#[test]
fn external_hyperlink_permission_still_requires_decoded_target_validation() {
    for (target, expected) in [
        ("java&#x73;cript:example", links::Error::UnsupportedScheme),
        ("https://example.invalid/%2520", links::Error::InvalidEscape),
    ] {
        let parts = checked_parts(&review_package(REVIEW, DATA, target));
        assert_eq!(
            links::validate_hyperlink_target(&review_target(&parts)),
            Err(expected)
        );
    }
}

const MEDIA: &str = "word/media/logo.png";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

fn picture_package(target: &str, mode: &str) -> Vec<u8> {
    let pic = "http://schemas.openxmlformats.org/drawingml/2006/picture";
    let picture = format!(
        "<w:p><w:r><w:drawing><wp:inline><a:graphic><a:graphicData uri='{pic}'>
         <pic:pic><pic:blipFill><a:blip r:embed='logo'/></pic:blipFill></pic:pic>
         </a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"
    );
    let doc = format!(
        "<w:document xmlns:w='{WML}' xmlns:r='{R}' xmlns:pic='{pic}'
           xmlns:wp='http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing'
           xmlns:a='http://schemas.openxmlformats.org/drawingml/2006/main'>
         <w:body>{picture}{picture}</w:body></w:document>"
    );
    let types = support::content_types().replace(
        "</Types>",
        "<Default Extension='png' ContentType='image/png'/></Types>",
    );
    let rels = relationships(&format!(
        "<Relationship Id='logo' Type='{R}/image' Target='{target}' TargetMode='{mode}'/>"
    ));
    support::package_with_parts(
        "",
        &[
            ("[Content_Types].xml", types.as_bytes()),
            (DOC, doc.as_bytes()),
            (RELS, rels.as_bytes()),
            (MEDIA, PNG),
        ],
    )
}

#[test]
fn two_pictures_share_one_exact_media_target_after_manifest_resolution() {
    let check = |target| {
        let parts = checked_parts(&picture_package(target, "Internal"));
        drawings::validate(
            xml(&parts, DOC),
            Some(xml(&parts, RELS)),
            &[(MEDIA, parts[MEDIA].as_slice())],
        )
    };
    assert_eq!(
        check("media/logo.png"),
        Ok(drawings::Counts {
            drawings: 2,
            image_relationships: 1,
            media_parts: 1,
            media_bytes: PNG.len(),
        })
    );
    // The manifest resolves both aliases to the existing package member.
    assert_eq!(
        check("media/Logo.png"),
        Err(drawings::Error::UnmatchedMedia)
    );
    assert_eq!(
        check("media/../media/logo.png"),
        Err(drawings::Error::InvalidRelationship)
    );
}

#[test]
fn a_valid_https_link_cannot_be_used_as_an_external_image() {
    let url = "https://example.invalid/logo.png";
    assert_eq!(
        links::validate_hyperlink_target(url),
        Ok(links::HyperlinkScheme::Https)
    );
    assert_eq!(
        manifest::inspect(&picture_package(url, "External")),
        Err(manifest::Error::InvalidManifest)
    );
}

#[test]
fn unrelated_active_parts_block_an_otherwise_admitted_review() {
    let parts = checked_parts(&review_package(REVIEW, DATA, SOURCE));
    let doc = xml(&parts, DOC);
    assert_eq!(controls::validate(doc), Ok(BOUND));
    assert_eq!(revisions::validate(doc), Ok(INSERTION));
    assert_eq!(
        anchors::validate(doc, Some(xml(&parts, COMMENTS))),
        Ok(COMMENT)
    );

    let types = support::content_types().replace(
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        "application/vnd.ms-word.document.macroEnabled.main+xml",
    );
    assert_eq!(
        manifest::inspect(&with_part(&parts, "[Content_Types].xml", types.as_bytes())),
        Err(manifest::Error::MacroEnabled)
    );
    for (name, expected) in [
        ("word/vbaProject.bin", manifest::Error::Vba),
        ("word/ActiveX/control.xml", manifest::Error::ActiveX),
        ("word/embeddings/item.bin", manifest::Error::EmbeddedObject),
    ] {
        assert_eq!(
            manifest::inspect(&with_part(&parts, name, &[])),
            Err(expected)
        );
    }
}
