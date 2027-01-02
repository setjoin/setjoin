//! Coverage for `model.rs` admission gates, relationship graphs and helpers.
use std::ops::Range;

use crate::model::{parse_state, section_id_list_ranges, slide_id_list_children};
use crate::ooxml::{P14_NS, PM_NS, SECTION_EXT_URI};
use crate::tests::coverage::helpers::{assert_code, bytes_of, editable, error_detail, set_text};
use crate::tests::fixture::{
    Fixture, CONTENT_TYPES_PART, CORE_PART, PRESENTATION_PART, PRESENTATION_RELS_PART,
};
use crate::{ReadOnlyCode, ReadOnlyPresentation};

const REL_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const CT_NS: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
const SLIDE_REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide";
const LAYOUT_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout";
const MASTER_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster";
const THEME_REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme";
const SLIDE_CT: &str = "application/vnd.openxmlformats-officedocument.presentationml.slide+xml";
const MASTER_CT: &str =
    "application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml";
fn content_types_ro(
    mutate: impl FnOnce(String) -> String,
    code: ReadOnlyCode,
    needle: &str,
) -> ReadOnlyPresentation {
    let mut fixture = Fixture::standard();
    set_text(&mut fixture, CONTENT_TYPES_PART, mutate);
    let read_only = assert_code(bytes_of(&fixture), code);
    assert!(
        error_detail(&read_only).contains(needle),
        "expected {needle:?} in {:?}",
        read_only.reasons()
    );
    read_only
}

fn part_ro(
    part: &str,
    mutate: impl FnOnce(String) -> String,
    code: ReadOnlyCode,
    needle: &str,
) -> ReadOnlyPresentation {
    let mut fixture = Fixture::standard();
    set_text(&mut fixture, part, mutate);
    let read_only = assert_code(bytes_of(&fixture), code);
    assert!(
        error_detail(&read_only).contains(needle),
        "expected {needle:?} in {:?}",
        read_only.reasons()
    );
    read_only
}

fn presentation_ro(
    mutate: impl FnOnce(String) -> String,
    code: ReadOnlyCode,
    needle: &str,
) -> ReadOnlyPresentation {
    part_ro(PRESENTATION_PART, mutate, code, needle)
}

fn presentation_rels_ro(
    mutate: impl FnOnce(String) -> String,
    code: ReadOnlyCode,
    needle: &str,
) -> ReadOnlyPresentation {
    part_ro(PRESENTATION_RELS_PART, mutate, code, needle)
}

fn root_rels_ro(
    mutate: impl FnOnce(String) -> String,
    code: ReadOnlyCode,
    needle: &str,
) -> ReadOnlyPresentation {
    part_ro("_rels/.rels", mutate, code, needle)
}

#[test]
fn content_types_root_and_children_validation_errors() {
    let mut fixture = Fixture::standard();
    fixture.entries.remove(CONTENT_TYPES_PART);
    let read_only = assert_code(bytes_of(&fixture), ReadOnlyCode::NotPresentation);
    assert!(error_detail(&read_only).contains("no [Content_Types].xml"));

    content_types_ro(
        |xml| xml.replace(CT_NS, "urn:wrong"),
        ReadOnlyCode::NotPresentation,
        "root is not a content-types Types element",
    );
    content_types_ro(
        |xml| xml.replace("</Types>", "loose</Types>"),
        ReadOnlyCode::InconsistentPresentation,
        "mixed text content",
    );
    content_types_ro(
        |xml| {
            xml.replace(
                "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>",
                "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"><x/></Default>",
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "Default element has children",
    );
    content_types_ro(
        |xml| {
            xml.replace(
                "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>",
                "<Default ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>",
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "Default has no Extension",
    );
    content_types_ro(
        |xml| {
            xml.replace(
                "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>",
                "<Default Extension=\"rels\"/>",
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "Default has no ContentType",
    );
    content_types_ro(
        |xml| {
            xml.replace(
                "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>",
                "<Default Extension=\"\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>",
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "empty or duplicate Default extension",
    );
    content_types_ro(
        |xml| {
            xml.replace(
                "</Types>",
                "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/></Types>",
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "empty or duplicate Default extension",
    );
    content_types_ro(
        |xml| {
            xml.replace(
                "<Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/>",
                "<Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"><x/></Override>",
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "Override element has children",
    );
    content_types_ro(
        |xml| {
            xml.replace(
                "<Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/>",
                "<Override ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/>",
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "Override has no PartName",
    );
    content_types_ro(
        |xml| {
            xml.replace(
                "<Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/>",
                "<Override PartName=\"/ppt/presentation.xml\"/>",
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "Override has no ContentType",
    );
    content_types_ro(
        |xml| {
            xml.replace(
                "<Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/>",
                "<Override PartName=\"ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/>",
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "is not absolute",
    );
    content_types_ro(
        |xml| {
            xml.replace(
                "</Types>",
                "<Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/></Types>",
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "empty or duplicate Override",
    );
    content_types_ro(
        |xml| {
            xml.replace(
                "</Types>",
                "<Override PartName=\"/\" ContentType=\"application/xml\"/></Types>",
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "empty or duplicate Override",
    );
    content_types_ro(
        |xml| xml.replace("</Types>", "<Foo/></Types>"),
        ReadOnlyCode::UnsupportedPresentation,
        "child",
    );
}

#[test]
fn root_relationships_reject_malformed_graphs_and_targets() {
    root_rels_ro(
        |xml| {
            xml.replace("<Relationships ", "<NotRelationships ")
                .replace("</Relationships>", "</NotRelationships>")
        },
        ReadOnlyCode::UnsupportedPresentation,
        "root is not a package Relationships element",
    );
    root_rels_ro(
        |xml| xml.replace("</Relationships>", "loose</Relationships>"),
        ReadOnlyCode::InconsistentPresentation,
        "mixed text content",
    );
    root_rels_ro(
        |xml| xml.replace("</Relationships>", "<Foo/></Relationships>"),
        ReadOnlyCode::UnsupportedPresentation,
        "outside the slice",
    );
    root_rels_ro(
        |xml| {
            xml.replace(
                "Target=\"ppt/presentation.xml\"/>",
                "Target=\"ppt/presentation.xml\"><x/></Relationship>",
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "Relationship element has children",
    );
    root_rels_ro(
        |xml| xml.replace("Id=\"rId1\" ", ""),
        ReadOnlyCode::InconsistentPresentation,
        "Relationship has no Id",
    );
    root_rels_ro(
        |xml| {
            xml.replace(
                "Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" ",
                "",
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "relationship rId1 has no Type",
    );
    root_rels_ro(
        |xml| xml.replace(" Target=\"ppt/presentation.xml\"", ""),
        ReadOnlyCode::InconsistentPresentation,
        "relationship rId1 has no Target",
    );
    root_rels_ro(
        |xml| xml.replace("Id=\"rId2\"", "Id=\"rId1\""),
        ReadOnlyCode::InconsistentPresentation,
        "duplicate relationship Id rId1",
    );
    root_rels_ro(
        |xml| {
            xml.replace(
                "Target=\"ppt/presentation.xml\"/>",
                "Target=\"ppt/presentation.xml\" TargetMode=\"Bogus\"/>",
            )
        },
        ReadOnlyCode::UnsupportedRelationship,
        "unsupported TargetMode",
    );

    for target in [
        "",
        "ppt\\presentation.xml",
        "ppt/%70resentation.xml",
        "ppt/presentation.xml?x=1",
        "ppt/presentation.xml#frag",
        "//ppt/presentation.xml",
        "/",
    ] {
        let escaped = target;
        root_rels_ro(
            |xml| {
                xml.replace(
                    "Target=\"ppt/presentation.xml\"",
                    &format!("Target=\"{escaped}\""),
                )
            },
            ReadOnlyCode::UnsupportedRelationship,
            "cannot be resolved inside the package",
        );
    }

    root_rels_ro(
        |xml| {
            xml.replace(
                "</Relationships>",
                "<Relationship Id=\"rId9\" Type=\"http://example.invalid/type\" Target=\"ppt/presentation.xml\"/></Relationships>",
            )
        },
        ReadOnlyCode::UnsupportedRelationship,
        "unsupported type",
    );

    let mut no_office = Fixture::standard();
    set_text(&mut no_office, "_rels/.rels", |xml| {
        xml.replace(
            "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"ppt/presentation.xml\"/>",
            "",
        )
    });
    let read_only = assert_code(bytes_of(&no_office), ReadOnlyCode::NotPresentation);
    assert!(error_detail(&read_only).contains("exactly one officeDocument"));

    let mut wrong_office = Fixture::standard();
    wrong_office.set("ppt/presentation2.xml", b"<x/>".to_vec());
    set_text(&mut wrong_office, "_rels/.rels", |xml| {
        xml.replace(
            "Target=\"ppt/presentation.xml\"",
            "Target=\"ppt/presentation2.xml\"",
        )
    });
    let read_only = assert_code(bytes_of(&wrong_office), ReadOnlyCode::NotPresentation);
    assert!(error_detail(&read_only).contains("not ppt/presentation.xml"));

    let mut missing_core = Fixture::standard();
    missing_core.entries.remove(CORE_PART);
    let read_only = assert_code(bytes_of(&missing_core), ReadOnlyCode::BrokenRelationship);
    assert!(error_detail(&read_only).contains("docProps/core.xml"));
}

#[test]
fn relationship_targets_normalize_dot_segments_and_absolute_paths() {
    for target in ["./ppt/./presentation.xml", "/ppt/presentation.xml"] {
        let mut fixture = Fixture::standard();
        set_text(&mut fixture, "_rels/.rels", |xml| {
            xml.replace(
                "Target=\"ppt/presentation.xml\"",
                &format!("Target=\"{target}\""),
            )
        });
        let deck = editable(bytes_of(&fixture));
        assert_eq!(deck.snapshot().slides.len(), 4);
        assert!(deck.validate().is_ok());
    }
}

#[test]
fn main_and_part_content_type_gates() {
    let mut missing_main = Fixture::standard();
    missing_main.replace(
        CONTENT_TYPES_PART,
        "<Default Extension=\"xml\" ContentType=\"application/xml\"/>",
        "",
    );
    missing_main.replace(
        CONTENT_TYPES_PART,
        "<Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/>",
        "",
    );
    let read_only = assert_code(bytes_of(&missing_main), ReadOnlyCode::NotPresentation);
    assert!(error_detail(&read_only).contains("has no content type"));

    content_types_ro(
        |xml| {
            xml.replace(
                "PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"",
                "PartName=\"/ppt/presentation.xml\" ContentType=\"application/xml\"",
            )
        },
        ReadOnlyCode::NotPresentation,
        "is not a macro-free PPTX main part",
    );

    let mut missing_part = Fixture::standard();
    missing_part.replace(
        CONTENT_TYPES_PART,
        "<Default Extension=\"xml\" ContentType=\"application/xml\"/>",
        "",
    );
    missing_part.replace(
        CONTENT_TYPES_PART,
        "<Override PartName=\"/docProps/core.xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/>",
        "",
    );
    let read_only = assert_code(bytes_of(&missing_part), ReadOnlyCode::MissingContentType);
    assert!(error_detail(&read_only).contains("docProps/core.xml has no content type"));
}

#[test]
fn conflicting_slide_sizes_are_read_only() {
    presentation_ro(
        |xml| {
            xml.replace(
                "<p:sldSz ",
                r#"<p:sldSz cx="914400" cy="914400"/><p:sldSz "#,
            )
        },
        ReadOnlyCode::UnsupportedPresentation,
        "duplicate p:sldSz",
    );
}

#[test]
fn presentation_root_and_child_structure_gates() {
    presentation_ro(
        |xml| {
            xml.replace("<p:presentation ", "<p:foo ")
                .replace("</p:presentation>", "</p:foo>")
        },
        ReadOnlyCode::UnsupportedPresentation,
        "root element p:foo is not p:presentation",
    );
    presentation_ro(
        |xml| xml.replace("</p:presentation>", "loose</p:presentation>"),
        ReadOnlyCode::UnsupportedPresentation,
        "mixed text content",
    );
    presentation_ro(
        |xml| xml.replace("<p:sldIdLst>", "<p:sldMasterIdLst/><p:sldIdLst>"),
        ReadOnlyCode::UnsupportedPresentation,
        "duplicate p:sldMasterIdLst",
    );
    presentation_ro(
        |xml| xml.replace("</p:sldIdLst>", "</p:sldIdLst><p:sldIdLst/>"),
        ReadOnlyCode::UnsupportedPresentation,
        "duplicate p:sldIdLst",
    );
    presentation_ro(
        |xml| {
            xml.replace(
                "<p:sldSz cx=\"12192000\" cy=\"6858000\"/>",
                "<p:sldSz cx=\"1\" cy=\"6858000\"/>",
            )
        },
        ReadOnlyCode::UnsupportedPresentation,
        "supported cx and cy",
    );
    presentation_ro(
        |xml| {
            xml.replace(
                "<p:sldSz cx=\"12192000\" cy=\"6858000\"/>",
                "<p:sldSz cx=\"12192000\"/>",
            )
        },
        ReadOnlyCode::UnsupportedPresentation,
        "supported cx and cy",
    );
    presentation_ro(
        |xml| xml.replace("</p:extLst>", "</p:extLst><p:extLst/>"),
        ReadOnlyCode::UnsupportedPresentation,
        "duplicate p:extLst",
    );
    presentation_ro(
        |xml| xml.replace("</p:presentation>", "<p:bogus/></p:presentation>"),
        ReadOnlyCode::UnsupportedPresentation,
        "p:presentation child p:bogus is outside the slice",
    );
    presentation_ro(
        |xml| {
            let start = xml.find("<p:sldMasterIdLst>").expect("master list");
            let end = xml.find("</p:sldMasterIdLst>").expect("master list close")
                + "</p:sldMasterIdLst>".len();
            format!("{}{}", &xml[..start], &xml[end..])
        },
        ReadOnlyCode::UnsupportedPresentation,
        "presentation has no p:sldMasterIdLst",
    );
    presentation_ro(
        |xml| xml.replace("</p:sldMasterIdLst>", "loose</p:sldMasterIdLst>"),
        ReadOnlyCode::UnsupportedPresentation,
        "p:sldMasterIdLst contains mixed text content",
    );
    presentation_ro(
        |xml| xml.replace("</p:sldMasterIdLst>", "<p:other/></p:sldMasterIdLst>"),
        ReadOnlyCode::UnsupportedPresentation,
        "p:sldMasterIdLst child",
    );
    presentation_ro(
        |xml| {
            xml.replace(
                "<p:sldMasterId id=\"2147483648\" r:id=\"rId1\"/>",
                "<p:sldMasterId id=\"2147483648\" r:id=\"rId1\"><x/></p:sldMasterId>",
            )
        },
        ReadOnlyCode::UnsupportedPresentation,
        "p:sldMasterIdLst child",
    );
    presentation_ro(
        |xml| {
            xml.replace(
                "<p:sldMasterId id=\"2147483648\" r:id=\"rId1\"/>",
                "<p:sldMasterId id=\"2147483648\"/>",
            )
        },
        ReadOnlyCode::UnsupportedPresentation,
        "p:sldMasterId has no r:id",
    );
    presentation_ro(
        |xml| {
            xml.replace(
                "<p:sldMasterId id=\"2147483648\" r:id=\"rId1\"/>",
                "<p:sldMasterId id=\"2147483648\" r:id=\"rId1\"/><p:sldMasterId id=\"2147483649\" r:id=\"rId1\"/>",
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "duplicate p:sldMasterId r:id rId1",
    );
    presentation_ro(
        |xml| {
            let start = xml.find("<p:sldMasterIdLst>").expect("master list");
            let end = xml.find("</p:sldMasterIdLst>").expect("master list close")
                + "</p:sldMasterIdLst>".len();
            format!("{}<p:sldMasterIdLst/>{}", &xml[..start], &xml[end..])
        },
        ReadOnlyCode::UnsupportedPresentation,
        "presentation has no slide master",
    );
}

#[test]
fn presentation_slide_ids_and_relationships_validation() {
    presentation_ro(
        |xml| xml.replace("<p:sldIdLst>", "<p:sldIdLst>loose"),
        ReadOnlyCode::UnsupportedPresentation,
        "p:sldIdLst contains mixed text content",
    );
    presentation_ro(
        |xml| xml.replace("<p:sldIdLst>", "<p:sldIdLst><p:other/>"),
        ReadOnlyCode::UnsupportedPresentation,
        "p:sldIdLst child",
    );
    presentation_ro(
        |xml| {
            xml.replace(
                "<p:sldId id=\"256\" r:id=\"rId2\"/>",
                "<p:sldId id=\"256\" r:id=\"rId2\"><x/></p:sldId>",
            )
        },
        ReadOnlyCode::UnsupportedPresentation,
        "p:sldIdLst child",
    );
    presentation_ro(
        |xml| xml.replace("<p:sldId id=\"256\" r:id=\"rId2\"/>", "<p:sldId/>"),
        ReadOnlyCode::UnsupportedPresentation,
        "p:sldId has no id",
    );
    presentation_ro(
        |xml| xml.replace("id=\"256\" r:id=\"rId2\"", "id=\"abc\" r:id=\"rId2\""),
        ReadOnlyCode::UnsupportedPresentation,
        "is not an integer",
    );
    presentation_ro(
        |xml| xml.replace("id=\"256\" r:id=\"rId2\"", "id=\"1\" r:id=\"rId2\""),
        ReadOnlyCode::UnsupportedPresentation,
        "outside the PowerPoint slide id range",
    );
    presentation_ro(
        |xml| xml.replace("id=\"257\" r:id=\"rId3\"", "id=\"256\" r:id=\"rId3\""),
        ReadOnlyCode::InconsistentPresentation,
        "duplicate p:sldId id 256",
    );
    presentation_ro(
        |xml| {
            xml.replace(
                "<p:sldId id=\"256\" r:id=\"rId2\"/>",
                "<p:sldId id=\"256\"/>",
            )
        },
        ReadOnlyCode::UnsupportedPresentation,
        "has no r:id",
    );
    presentation_ro(
        |xml| xml.replace("id=\"257\" r:id=\"rId3\"", "id=\"257\" r:id=\"rId2\""),
        ReadOnlyCode::InconsistentPresentation,
        "duplicate p:sldId r:id rId2",
    );
    presentation_ro(
        |xml| xml.replace("id=\"256\" r:id=\"rId2\"", "id=\"256\" r:id=\"rId99\""),
        ReadOnlyCode::InconsistentPresentation,
        "r:id rId99 has no relationship",
    );
    presentation_ro(
        |xml| {
            let start = xml.find("<p:sldIdLst>").expect("slide list");
            let end = xml.find("</p:sldIdLst>").expect("slide list close") + "</p:sldIdLst>".len();
            format!("{}<p:sldIdLst/>{}", &xml[..start], &xml[end..])
        },
        ReadOnlyCode::UnsupportedPresentation,
        "presentation has no slides",
    );

    presentation_rels_ro(
        |xml| {
            xml.replace(
                "</Relationships>",
                &format!(
                    "<Relationship Id=\"rId9\" Type=\"{SLIDE_REL}\" Target=\"slides/slide1.xml\"/></Relationships>"
                ),
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "slide relationships not referenced by p:sldIdLst",
    );
}

#[test]
fn presentation_requires_an_sld_id_list_and_only_known_relationship_types() {
    presentation_ro(
        |xml| {
            let start = xml.find("<p:sldIdLst>").expect("slide list");
            let end = xml.find("</p:sldIdLst>").expect("slide list close") + "</p:sldIdLst>".len();
            format!("{}{}", &xml[..start], &xml[end..])
        },
        ReadOnlyCode::UnsupportedPresentation,
        "presentation has no p:sldIdLst",
    );
    presentation_rels_ro(
        |xml| {
            xml.replace(
                "</Relationships>",
                "<Relationship Id=\"rId9\" Type=\"http://example.invalid/type\" Target=\"theme/theme1.xml\"/></Relationships>",
            )
        },
        ReadOnlyCode::UnsupportedRelationship,
        "unsupported type",
    );
}

#[test]
fn relationship_parts_must_belong_to_an_existing_source_part() {
    let mut fixture = Fixture::standard();
    fixture.entries.remove("ppt/slides/slide4.xml");
    let read_only = assert_code(bytes_of(&fixture), ReadOnlyCode::InconsistentPresentation);
    assert!(
        error_detail(&read_only).contains("has no source part ppt/slides/slide4.xml"),
        "orphan relationship part must be reported: {:?}",
        read_only.reasons()
    );
}

#[test]
fn theme_layout_and_master_roots_must_match_their_expected_elements() {
    part_ro(
        "ppt/theme/theme1.xml",
        |xml| {
            xml.replace("<a:theme ", "<a:thm ")
                .replace("</a:theme>", "</a:thm>")
        },
        ReadOnlyCode::UnsupportedPresentation,
        "root element a:thm is not",
    );
    part_ro(
        "ppt/slideLayouts/slideLayout1.xml",
        |xml| {
            xml.replace("<p:sldLayout ", "<p:otherLayout ")
                .replace("</p:sldLayout>", "</p:otherLayout>")
        },
        ReadOnlyCode::UnsupportedPresentation,
        "root element p:otherLayout is not",
    );
    part_ro(
        "ppt/slideMasters/slideMaster1.xml",
        |xml| {
            xml.replace("<p:sldMaster ", "<p:otherMaster ")
                .replace("</p:sldMaster>", "</p:otherMaster>")
        },
        ReadOnlyCode::UnsupportedPresentation,
        "root element p:otherMaster is not",
    );
}

#[test]
fn presentation_slide_relationship_errors() {
    // p:sldMasterId r:id with no relationship.
    let mut fixture = Fixture::standard();
    fixture.replace(
        PRESENTATION_RELS_PART,
        "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster\" Target=\"slideMasters/slideMaster1.xml\"/>",
        "",
    );
    fixture.replace(
        PRESENTATION_PART,
        "<p:sldMasterId id=\"2147483648\" r:id=\"rId1\"/>",
        "<p:sldMasterId id=\"2147483648\" r:id=\"rId99\"/>",
    );
    let read_only = assert_code(bytes_of(&fixture), ReadOnlyCode::InconsistentPresentation);
    assert!(error_detail(&read_only).contains("r:id rId99 has no relationship"));

    // p:sldMasterId points at a relationship of the wrong type.
    presentation_rels_ro(
        |xml| {
            xml.replace(
                &format!("Type=\"{MASTER_REL}\" Target=\"slideMasters/slideMaster1.xml\""),
                &format!("Type=\"{THEME_REL}\" Target=\"slideMasters/slideMaster1.xml\""),
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "points to a relationship of type",
    );

    // Slide relationship not listed in p:sldMasterIdLst.
    presentation_rels_ro(
        |xml| {
            xml.replace(
                "</Relationships>",
                &format!(
                    "<Relationship Id=\"rId9\" Type=\"{MASTER_REL}\" Target=\"slideMasters/slideMaster1.xml\"/></Relationships>"
                ),
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "slideMaster relationship rId9 is not in p:sldMasterIdLst",
    );

    // p:sldId points at a non-slide relationship.
    presentation_rels_ro(
        |xml| {
            xml.replace(
                &format!("Id=\"rId2\" Type=\"{SLIDE_REL}\" Target=\"slides/slide1.xml\""),
                &format!("Id=\"rId2\" Type=\"{THEME_REL}\" Target=\"theme/theme1.xml\""),
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "points to a relationship of type",
    );

    // Slide relationship targets a part that is not a numbered slide part.
    presentation_rels_ro(
        |xml| {
            xml.replace(
                "Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide\" Target=\"slides/slide1.xml\"",
                &format!("Id=\"rId2\" Type=\"{SLIDE_REL}\" Target=\"theme/theme1.xml\""),
            )
        },
        ReadOnlyCode::UnsupportedRelationship,
        "targets non-slide part",
    );

    // A slide part on disk that is not referenced by presentation.xml.
    let mut extra_disk_slide = Fixture::standard();
    extra_disk_slide.set("ppt/slides/slide5.xml", b"<p:sld/>".to_vec());
    extra_disk_slide.replace(
        CONTENT_TYPES_PART,
        "</Types>",
        &format!(
            "<Override PartName=\"/ppt/slides/slide5.xml\" ContentType=\"{SLIDE_CT}\"/></Types>"
        ),
    );
    let read_only = assert_code(
        bytes_of(&extra_disk_slide),
        ReadOnlyCode::InconsistentPresentation,
    );
    assert!(
        error_detail(&read_only).contains("slide parts in the package do not match"),
        "disk slide mismatch must be named: {:?}",
        read_only.reasons()
    );

    // A slide without its relationship part.
    let mut no_rels = Fixture::standard();
    no_rels.entries.remove("ppt/slides/_rels/slide4.xml.rels");
    let read_only = assert_code(bytes_of(&no_rels), ReadOnlyCode::MissingPart);
    assert!(error_detail(&read_only).contains("slide4.xml.rels"));
}

#[test]
fn malformed_layout_targets_cannot_alias_a_package_part() {
    for target in [
        "../slideLayouts//slideLayout1.xml",
        "../slideLayouts/slideLayout1.xml/",
        "../slideLayouts/slideLayout1.xml/.",
        "../slideLayouts/slideLayout1.xml/child/..",
        "file:ignored/../../slideLayouts/slideLayout1.xml",
    ] {
        part_ro(
            "ppt/slides/_rels/slide1.xml.rels",
            |xml| xml.replace("../slideLayouts/slideLayout1.xml", target),
            ReadOnlyCode::UnsupportedRelationship,
            "cannot be resolved inside the package",
        );
    }
}

#[test]
fn slide_relationship_graph_gates() {
    // Slide has more than one slideLayout relationship.
    part_ro(
        "ppt/slides/_rels/slide1.xml.rels",
        |xml| {
            xml.replace(
                "</Relationships>",
                &format!(
                    "<Relationship Id=\"rId2\" Type=\"{LAYOUT_REL}\" Target=\"../slideLayouts/slideLayout1.xml\"/></Relationships>"
                ),
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "more than one slideLayout relationship",
    );

    // Slide layout relationship targets a non-layout part.
    part_ro(
        "ppt/slides/_rels/slide1.xml.rels",
        |xml| xml.replace("../slideLayouts/slideLayout1.xml", "../theme/theme1.xml"),
        ReadOnlyCode::UnsupportedRelationship,
        "targets non-layout part",
    );

    // A slide master part on disk not in p:sldMasterIdLst.
    let mut extra_master = Fixture::standard();
    extra_master.set(
        "ppt/slideMasters/slideMaster2.xml",
        b"<p:sldMaster/>".to_vec(),
    );
    extra_master.replace(
        CONTENT_TYPES_PART,
        "</Types>",
        &format!(
            "<Override PartName=\"/ppt/slideMasters/slideMaster2.xml\" ContentType=\"{MASTER_CT}\"/></Types>"
        ),
    );
    let read_only = assert_code(
        bytes_of(&extra_master),
        ReadOnlyCode::InconsistentPresentation,
    );
    assert!(error_detail(&read_only).contains("slide master parts do not match"));

    // No theme part at all.
    let mut no_theme = Fixture::standard();
    no_theme.entries.remove("ppt/theme/theme1.xml");
    let read_only = assert_code(bytes_of(&no_theme), ReadOnlyCode::UnsupportedPresentation);
    assert!(error_detail(&read_only).contains("presentation has no theme part"));

    // Layout relationship target is missing.
    part_ro(
        "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
        |xml| {
            xml.replace(
                "../slideMasters/slideMaster1.xml",
                "../slideMasters/slideMaster9.xml",
            )
        },
        ReadOnlyCode::BrokenRelationship,
        "slideMaster9.xml",
    );

    // Layout relationship has an unsupported type.
    part_ro(
        "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
        |xml| {
            xml.replace(
                &format!("Type=\"{MASTER_REL}\" Target=\"../slideMasters/slideMaster1.xml\""),
                &format!("Type=\"{THEME_REL}\" Target=\"../slideMasters/slideMaster1.xml\""),
            )
        },
        ReadOnlyCode::UnsupportedRelationship,
        "of type",
    );

    // Layout has two slideMaster relationships.
    part_ro(
        "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
        |xml| {
            xml.replace(
                "</Relationships>",
                &format!(
                    "<Relationship Id=\"rId2\" Type=\"{MASTER_REL}\" Target=\"../slideMasters/slideMaster1.xml\"/></Relationships>"
                ),
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "more than one slideMaster relationship",
    );

    // Layout has no slideMaster relationship.
    part_ro(
        "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
        |xml| {
            let start = xml.find("<Relationship ").expect("relationship starts");
            let end = xml.find("/>").expect("relationship ends") + 2;
            format!("{}{}", &xml[..start], &xml[end..])
        },
        ReadOnlyCode::BrokenRelationship,
        "no slideMaster relationship",
    );
}

#[test]
fn master_cannot_claim_a_layout_bound_to_another_master() {
    let mut fixture = Fixture::standard();
    let second = "ppt/slideMasters/slideMaster2.xml";
    fixture.set(
        second,
        fixture
            .text("ppt/slideMasters/slideMaster1.xml")
            .replace("2147483649", "2147483651"),
    );
    fixture.set(
        "ppt/slideMasters/_rels/slideMaster2.xml.rels",
        fixture.text("ppt/slideMasters/_rels/slideMaster1.xml.rels"),
    );
    fixture.replace(
        CONTENT_TYPES_PART,
        "</Types>",
        &format!(r#"<Override PartName="/{second}" ContentType="{MASTER_CT}"/></Types>"#),
    );
    fixture.replace(
        PRESENTATION_PART,
        "</p:sldMasterIdLst>",
        r#"<p:sldMasterId id="2147483650" r:id="rId9"/></p:sldMasterIdLst>"#,
    );
    fixture.replace(
        PRESENTATION_RELS_PART,
        "</Relationships>",
        &format!(
            r#"<Relationship Id="rId9" Type="{MASTER_REL}" Target="/{second}"/></Relationships>"#
        ),
    );
    let refused = assert_code(bytes_of(&fixture), ReadOnlyCode::InconsistentPresentation);
    assert!(error_detail(&refused).contains("without a matching slideMaster relationship"));
}

#[test]
fn master_relationship_graph_gates() {
    // Master theme relationship target is missing.
    part_ro(
        "ppt/slideMasters/_rels/slideMaster1.xml.rels",
        |xml| xml.replace("../theme/theme1.xml", "../theme/theme9.xml"),
        ReadOnlyCode::BrokenRelationship,
        "theme9.xml",
    );

    // Master has two theme relationships.
    part_ro(
        "ppt/slideMasters/_rels/slideMaster1.xml.rels",
        |xml| {
            xml.replace(
                "</Relationships>",
                &format!(
                    "<Relationship Id=\"rId3\" Type=\"{THEME_REL}\" Target=\"../theme/theme1.xml\"/></Relationships>"
                ),
            )
        },
        ReadOnlyCode::InconsistentPresentation,
        "more than one theme relationship",
    );

    // Master slideLayout relationship targets an existing non-layout part.
    part_ro(
        "ppt/slideMasters/_rels/slideMaster1.xml.rels",
        |xml| xml.replace("../slideLayouts/slideLayout1.xml", "../theme/theme1.xml"),
        ReadOnlyCode::InconsistentPresentation,
        "master points at layout",
    );

    // Master has an unsupported relationship type.
    part_ro(
        "ppt/slideMasters/_rels/slideMaster1.xml.rels",
        |xml| {
            xml.replace(
                "</Relationships>",
                "<Relationship Id=\"rId3\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/image\" Target=\"../theme/theme1.xml\"/></Relationships>",
            )
        },
        ReadOnlyCode::UnsupportedRelationship,
        "of type",
    );

    // Master has no theme relationship.
    part_ro(
        "ppt/slideMasters/_rels/slideMaster1.xml.rels",
        |xml| {
            let start = xml
                .find("<Relationship Id=\"rId2\"")
                .expect("theme relationship");
            let end = xml[start..].find("/>").expect("relationship ends") + start + 2;
            format!("{}{}", &xml[..start], &xml[end..])
        },
        ReadOnlyCode::BrokenRelationship,
        "no theme relationship",
    );

    // Master theme relationship resolves to an existing non-theme part.
    part_ro(
        "ppt/slideMasters/_rels/slideMaster1.xml.rels",
        |xml| xml.replace("../theme/theme1.xml", "../slideLayouts/slideLayout1.xml"),
        ReadOnlyCode::InconsistentPresentation,
        "theme target",
    );

    // Master has no slideLayout relationship.
    part_ro(
        "ppt/slideMasters/_rels/slideMaster1.xml.rels",
        |xml| {
            let start = xml
                .find("<Relationship Id=\"rId1\"")
                .expect("layout relationship");
            let end = xml[start..].find("/>").expect("relationship ends") + start + 2;
            format!("{}{}", &xml[..start], &xml[end..])
        },
        ReadOnlyCode::InconsistentPresentation,
        "slide master has no slideLayout relationship",
    );
}

#[test]
fn section_slide_references_refuse_data_that_reordering_would_drop() {
    for entry in [
        r#"<p14:sldId id="257">extra</p14:sldId>"#,
        r#"<p14:sldId id="257">&#160;</p14:sldId>"#,
        r#"<p14:sldId id="257" label="extra"/>"#,
    ] {
        presentation_ro(
            |xml| xml.replace(r#"<p14:sldId id="257"/>"#, entry),
            ReadOnlyCode::InconsistentSections,
            "section edits cannot preserve",
        );
    }
}

#[test]
fn section_extension_validation_errors() {
    presentation_ro(
        |xml| xml.replace("</p:extLst>", "loose</p:extLst>"),
        ReadOnlyCode::UnsupportedExtension,
        "p:extLst contains mixed text content",
    );
    presentation_ro(
        |xml| xml.replace("</p:extLst>", "<p:bogus/></p:extLst>"),
        ReadOnlyCode::UnsupportedExtension,
        "p:extLst child",
    );
    presentation_ro(
        |xml| xml.replace("</p:ext>", "<p:other/></p:ext>"),
        ReadOnlyCode::UnsupportedExtension,
        "exactly one p14:sectionLst",
    );
    presentation_ro(
        |xml| {
            let extra = format!(
                "</p:ext><p:ext uri=\"{SECTION_EXT_URI}\"><p14:sectionLst xmlns:p14=\"{P14_NS}\"><p14:section name=\"Dup\"><p14:sldIdLst/></p14:section></p14:sectionLst></p:ext>"
            );
            xml.replace("</p:ext>", &extra)
        },
        ReadOnlyCode::InconsistentSections,
        "more than one p14:sectionLst",
    );
    presentation_ro(
        |xml| xml.replace("</p14:sectionLst>", "loose</p14:sectionLst>"),
        ReadOnlyCode::InconsistentSections,
        "p14:sectionLst contains mixed text content",
    );
    presentation_ro(
        |xml| xml.replace("</p14:sectionLst>", "<p14:bogus/></p14:sectionLst>"),
        ReadOnlyCode::InconsistentSections,
        "p14:sectionLst child",
    );
    presentation_ro(
        |xml| xml.replace("</p14:section>", "loose</p14:section>"),
        ReadOnlyCode::InconsistentSections,
        "p14:section contains mixed text content",
    );
    presentation_ro(
        |xml| {
            let start = xml.find("<p14:sldIdLst>").expect("sldIdLst starts");
            let end =
                xml.find("</p14:sldIdLst>").expect("sldIdLst closes") + "</p14:sldIdLst>".len();
            format!("{}{}", &xml[..start], &xml[end..])
        },
        ReadOnlyCode::InconsistentSections,
        "must contain exactly one p14:sldIdLst",
    );
    presentation_ro(
        |xml| {
            xml.replace(
                "<p14:sldId id=\"257\"/></p14:sldIdLst>",
                "<p14:sldId id=\"257\"/>loose</p14:sldIdLst>",
            )
        },
        ReadOnlyCode::InconsistentSections,
        "p14:sldIdLst contains mixed text content",
    );
    presentation_ro(
        |xml| {
            xml.replace(
                "<p14:sldId id=\"257\"/>",
                "<p14:sldId id=\"257\"><x/></p14:sldId>",
            )
        },
        ReadOnlyCode::InconsistentSections,
        "instead of p14:sldId",
    );
    presentation_ro(
        |xml| xml.replace("<p14:sldId id=\"259\"/>", "<p14:sldId/>"),
        ReadOnlyCode::InconsistentSections,
        "p14:sldId has no id",
    );
    presentation_ro(
        |xml| xml.replace("<p14:sldId id=\"259\"/>", "<p14:sldId id=\"abc\"/>"),
        ReadOnlyCode::InconsistentSections,
        "is not an integer",
    );
    presentation_ro(
        |xml| {
            xml.replace(
                "{22222222-2222-4222-8222-222222222222}",
                "{11111111-1111-4111-8111-111111111111}",
            )
        },
        ReadOnlyCode::InconsistentSections,
        "duplicate section id",
    );
}

#[test]
fn sections_without_id_are_admitted_and_preserved() {
    let mut missing_id = Fixture::standard();
    missing_id.replace(
        PRESENTATION_PART,
        " id=\"{11111111-1111-4111-8111-111111111111}\"",
        "",
    );
    let deck = editable(bytes_of(&missing_id));
    assert_eq!(deck.snapshot().sections[0].id, None);
    assert_eq!(deck.snapshot().sections[0].name, "Opening");
    assert!(deck.validate().is_ok());

    let mut empty_id = Fixture::standard();
    empty_id.replace(
        PRESENTATION_PART,
        "{11111111-1111-4111-8111-111111111111}",
        "",
    );
    let deck = editable(bytes_of(&empty_id));
    assert_eq!(deck.snapshot().sections[0].id.as_deref(), Some(""));
    assert!(deck.validate().is_ok());
}

#[test]
fn parse_state_rejects_more_than_one_thousand_slides() {
    let mut fixture = Fixture::without_sections();
    let mut slide_ids = String::new();
    let mut slide_rels = String::new();
    let mut overrides = String::new();
    for index in 0..1001u32 {
        let number = index + 1;
        let id = 256 + index;
        let rid = index + 2;
        if number > 4 {
            fixture.set(
                &format!("ppt/slides/slide{number}.xml"),
                b"<p:sld/>".to_vec(),
            );
            overrides.push_str(&format!(
                "<Override PartName=\"/ppt/slides/slide{number}.xml\" ContentType=\"{SLIDE_CT}\"/>"
            ));
        }
        slide_ids.push_str(&format!("<p:sldId id=\"{id}\" r:id=\"rId{rid}\"/>"));
        slide_rels.push_str(&format!(
            "<Relationship Id=\"rId{rid}\" Type=\"{SLIDE_REL}\" Target=\"slides/slide{number}.xml\"/>"
        ));
    }
    set_text(&mut fixture, PRESENTATION_RELS_PART, |_| {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"{REL_NS}\"><Relationship Id=\"rId1\" Type=\"{MASTER_REL}\" Target=\"slideMasters/slideMaster1.xml\"/>{slide_rels}</Relationships>\n"
        )
    });
    set_text(&mut fixture, PRESENTATION_PART, |xml| {
        let start = xml.find("<p:sldIdLst>").expect("slide list");
        let end = xml.find("</p:sldIdLst>").expect("slide list close") + "</p:sldIdLst>".len();
        format!(
            "{}<p:sldIdLst>{slide_ids}</p:sldIdLst>{}",
            &xml[..start],
            &xml[end..]
        )
    });
    set_text(&mut fixture, CONTENT_TYPES_PART, |xml| {
        xml.replace("</Types>", &format!("{overrides}</Types>"))
    });
    let reason = parse_state(&fixture.entries)
        .err()
        .expect("1001 slides must be refused");
    assert_eq!(reason.code, ReadOnlyCode::LimitExceeded);
    assert!(reason.detail.contains("1001 slides"));
    assert!(reason.detail.contains("limit is 1000"));
}

#[test]
fn slide_id_list_children_reports_missing_list_and_bad_ids() {
    let missing = format!("<p:presentation xmlns:p=\"{PM_NS}\"/>");
    let reason = slide_id_list_children(&missing)
        .err()
        .expect("missing list must fail");
    assert_eq!(reason.code, ReadOnlyCode::InconsistentPresentation);
    assert!(reason.detail.contains("p:sldIdLst is missing"));

    let bad = format!(
        "<p:presentation xmlns:p=\"{PM_NS}\"><p:sldIdLst><p:sldId id=\"abc\"/></p:sldIdLst></p:presentation>"
    );
    let reason = slide_id_list_children(&bad)
        .err()
        .expect("bad id must fail");
    assert_eq!(reason.code, ReadOnlyCode::InconsistentPresentation);
    assert!(reason.detail.contains("p:sldId id is not an integer"));
}

#[test]
fn section_id_list_ranges_skips_other_extensions_and_rejects_bad_sections() {
    let missing_ext = format!("<p:presentation xmlns:p=\"{PM_NS}\"/>");
    let reason = section_id_list_ranges(&missing_ext).expect_err("missing extLst must fail");
    assert_eq!(reason.code, ReadOnlyCode::InconsistentSections);
    assert!(reason.detail.contains("p:extLst disappeared"));

    let other_ext = format!(
        "<p:presentation xmlns:p=\"{PM_NS}\"><p:extLst><p:ext uri=\"urn:other\"/></p:extLst></p:presentation>"
    );
    let ranges: Vec<Range<usize>> =
        section_id_list_ranges(&other_ext).expect("non-section ext must be skipped");
    assert!(ranges.is_empty());

    let bad_section = format!(
        "<p:presentation xmlns:p=\"{PM_NS}\" xmlns:p14=\"{P14_NS}\"><p:extLst><p:ext uri=\"{SECTION_EXT_URI}\"><p14:sectionLst><p14:section name=\"S\"/></p14:sectionLst></p:ext></p:extLst></p:presentation>"
    );
    let reason = section_id_list_ranges(&bad_section).expect_err("missing sldIdLst must fail");
    assert_eq!(reason.code, ReadOnlyCode::InconsistentSections);
    assert!(reason.detail.contains("exactly one p14:sldIdLst"));

    let valid = format!(
        "<p:presentation xmlns:p=\"{PM_NS}\" xmlns:p14=\"{P14_NS}\"><p:extLst><p:ext uri=\"urn:other\"/><p:ext uri=\"{SECTION_EXT_URI}\"><p14:sectionLst><p14:section name=\"S\"><p14:sldIdLst><p14:sldId id=\"256\"/></p14:sldIdLst></p14:section></p14:sectionLst></p:ext></p:extLst></p:presentation>"
    );
    let ranges = section_id_list_ranges(&valid).expect("valid section ext must parse");
    assert_eq!(ranges.len(), 1);
}
