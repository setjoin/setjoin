//! Coverage for `slide.rs` admission gates, edit refusals and layout seeds.
use crate::ooxml::{A_NS, PM_NS};
use crate::slide::{
    layout_placeholders_for_new_slide, replace_paragraph_runs, replace_paragraph_text, set_hidden,
    TextEditFailure,
};
use crate::tests::coverage::helpers::{
    assert_code, bytes_of, editable, error_detail, set_text,
    strip_all_paragraphs_from_first_tx_body,
};
use crate::tests::entries_of;
use crate::tests::fixture::{Fixture, LAYOUT_PART};
use crate::{ObjectId, ReadOnlyCode, ReadOnlyPresentation, SlideId};

fn slide1_ro(mutate: impl FnOnce(String) -> String, needle: &str) -> ReadOnlyPresentation {
    let mut fixture = Fixture::standard();
    set_text(&mut fixture, "ppt/slides/slide1.xml", mutate);
    let read_only = assert_code(bytes_of(&fixture), ReadOnlyCode::UnsupportedSlide);
    assert!(
        error_detail(&read_only).contains(needle),
        "expected {needle:?} in {:?}",
        read_only.reasons()
    );
    read_only
}

fn placeholder_ro(
    part: &str,
    mutate: impl FnOnce(String) -> String,
    needle: &str,
) -> ReadOnlyPresentation {
    let mut fixture = Fixture::placeholders();
    set_text(&mut fixture, part, mutate);
    let read_only = assert_code(bytes_of(&fixture), ReadOnlyCode::UnsupportedSlide);
    assert!(
        error_detail(&read_only).contains(needle),
        "expected {needle:?} in {:?}",
        read_only.reasons()
    );
    read_only
}

#[test]
fn slide_root_and_c_sld_structure_gates() {
    slide1_ro(
        |xml| {
            xml.replace("<p:sld ", "<p:foo ")
                .replace("</p:sld>", "</p:foo>")
        },
        "is not p:sld",
    );
    slide1_ro(
        |xml| xml.replace("</p:cSld>", "</p:cSld><p:cSld/>"),
        "duplicate p:cSld",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "</p:sld>",
                "<p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sld>",
            )
        },
        "duplicate p:clrMapOvr",
    );
    slide1_ro(
        |xml| xml.replace("<p:sld ", "<p:sld show=\"maybe\" "),
        "not a boolean",
    );
    slide1_ro(
        |xml| xml.replace("<p:cSld>", "<p:cSld><p:bg/><p:bg/>"),
        "duplicate p:bg",
    );
    slide1_ro(
        |xml| xml.replace("</p:spTree>", "</p:spTree><p:spTree/>"),
        "duplicate p:spTree",
    );
    slide1_ro(
        |xml| xml.replace("<p:cSld>", "<p:cSld><p:unknown/>"),
        "p:cSld child p:unknown is outside the slice",
    );
}

#[test]
fn slide_content_background_and_transition_must_follow_schema_order() {
    slide1_ro(
        |xml| xml.replace("<p:cSld>", "<p:transition/><p:cSld>"),
        "p:cSld must come first",
    );
    slide1_ro(
        |xml| xml.replace("</p:cSld>", "</p:cSld><p:transition/>"),
        "p:clrMapOvr follows transition",
    );
    slide1_ro(
        |xml| xml.replace("</p:spTree>", "</p:spTree><p:bg/>"),
        "p:bg follows p:spTree",
    );
}

#[test]
fn slide_sp_tree_group_gates() {
    slide1_ro(
        |xml| xml.replace("<p:spTree>", "<p:spTree><p:placeholder/>"),
        "must begin with p:nvGrpSpPr and p:grpSpPr",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/>",
                "<p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvPr id=\"9\" name=\"\"/>",
            )
        },
        "duplicate p:cNvPr in p:nvGrpSpPr",
    );
    slide1_ro(
        |xml| xml.replace("<p:cNvGrpSpPr/>", "<p:cNvGrpSpPr/><p:cNvGrpSpPr/>"),
        "duplicate p:cNvGrpSpPr",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>",
                "<p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvGrpSpPr/><p:nvPr/><p:nvPr/></p:nvGrpSpPr>",
            )
        },
        "duplicate group p:nvPr",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>",
                "<p:cNvGrpSpPr/><p:nvPr><p:ph/></p:nvPr></p:nvGrpSpPr>",
            )
        },
        "group p:nvPr child p:ph is outside the slice",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvGrpSpPr/>",
                "<p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:bogus/><p:cNvGrpSpPr/>",
            )
        },
        "p:nvGrpSpPr child p:bogus is outside the slice",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>",
                "<p:nvGrpSpPr><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>",
            )
        },
        "p:nvGrpSpPr has no p:cNvPr",
    );
}

#[test]
fn slide_shape_structure_and_duplicate_gates() {
    slide1_ro(
        |xml| {
            xml.replace(
                "<p:nvSpPr><p:cNvPr id=\"2\"",
                "<p:nvSpPr/><p:nvSpPr><p:cNvPr id=\"2\"",
            )
        },
        "duplicate p:nvSpPr",
    );
    slide1_ro(
        |xml| xml.replace("<p:spPr>", "<p:spPr/><p:spPr>"),
        "duplicate p:spPr",
    );
    slide1_ro(
        |xml| xml.replace("<p:txBody>", "<p:style/><p:style/><p:txBody>"),
        "duplicate p:style",
    );
    slide1_ro(
        |xml| xml.replace("</p:txBody>", "</p:txBody><p:txBody/>"),
        "duplicate p:txBody",
    );
    slide1_ro(
        |xml| xml.replace("<p:spPr>", "<p:bogus/><p:spPr>"),
        "p:sp child p:bogus is outside the slice",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<p:nvSpPr><p:cNvPr id=\"2\" name=\"Title 1\"/>",
                "<p:nvSpPr><p:cNvPr id=\"2\" name=\"Title 1\"/><p:cNvPr id=\"9\" name=\"Dup\"/>",
            )
        },
        "duplicate p:cNvPr in p:nvSpPr",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<p:cNvSpPr txBox=\"1\"/>",
                "<p:cNvSpPr txBox=\"1\"/><p:cNvSpPr/>",
            )
        },
        "duplicate p:cNvSpPr",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<p:cNvSpPr txBox=\"1\"/><p:nvPr/></p:nvSpPr>",
                "<p:cNvSpPr txBox=\"1\"/><p:nvPr/><p:nvPr/></p:nvSpPr>",
            )
        },
        "duplicate p:nvPr",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<p:cNvSpPr txBox=\"1\"/><p:nvPr/></p:nvSpPr>",
                "<p:cNvSpPr txBox=\"1\"/><p:bogus/><p:nvPr/></p:nvSpPr>",
            )
        },
        "p:nvSpPr child p:bogus is outside the slice",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<p:nvSpPr><p:cNvPr id=\"2\" name=\"Title 1\"/>",
                "<p:nvSpPr>",
            )
        },
        "p:nvSpPr has no p:cNvPr",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<p:cNvPr id=\"4\" name=\"Note 1\"/>",
                "<p:cNvPr id=\"2\" name=\"Note 1\"/>",
            )
        },
        "duplicate p:cNvPr id 2 in slide",
    );
}

#[test]
fn slide_cnv_pr_attribute_gates() {
    slide1_ro(
        |xml| {
            xml.replace(
                "<p:cNvPr id=\"2\" name=\"Title 1\"/>",
                "<p:cNvPr name=\"Title 1\"/>",
            )
        },
        "p:cNvPr has no id",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<p:cNvPr id=\"2\" name=\"Title 1\"/>",
                "<p:cNvPr id=\"abc\" name=\"Title 1\"/>",
            )
        },
        "is not an unsigned integer",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<p:cNvPr id=\"2\" name=\"Title 1\"/>",
                "<p:cNvPr id=\"0\" name=\"Title 1\"/>",
            )
        },
        "p:cNvPr/@id must be positive",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<p:cNvPr id=\"2\" name=\"Title 1\"/>",
                "<p:cNvPr id=\"2\"/>",
            )
        },
        "has no name",
    );
}

#[test]
fn placeholder_binding_attribute_and_child_gates() {
    placeholder_ro(
        "ppt/slides/slide1.xml",
        |xml| {
            xml.replace(
                "<p:ph type=\"title\"/>",
                "<p:ph type=\"title\"><p:x/></p:ph>",
            )
        },
        "p:ph must not contain child elements",
    );
    placeholder_ro(
        "ppt/slides/slide1.xml",
        |xml| {
            xml.replace(
                "<p:ph type=\"title\"/>",
                "<p:ph type=\"title\" x:foo=\"1\" xmlns:x=\"urn:x\"/>",
            )
        },
        "namespaced p:ph attribute foo is outside",
    );
    placeholder_ro(
        "ppt/slides/slide1.xml",
        |xml| {
            xml.replace(
                "<p:ph type=\"title\"/>",
                "<p:ph type=\"title\" sz=\"huge\"/>",
            )
        },
        "is not full/half/quarter",
    );
    placeholder_ro(
        "ppt/slides/slide1.xml",
        |xml| {
            xml.replace(
                "<p:ph type=\"title\"/>",
                "<p:ph type=\"title\" hasCustomPrompt=\"yes\"/>",
            )
        },
        "is not a boolean",
    );

    // Namespace declarations on p:ph are not part of the binding and are
    // skipped rather than refused.
    let mut fixture = Fixture::placeholders();
    fixture.replace(
        "ppt/slides/slide1.xml",
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"title\" xmlns:extra=\"urn:extra\"/>",
    );
    let deck = editable(bytes_of(&fixture));
    assert_eq!(deck.snapshot().slides.len(), 3);
    assert!(deck.validate().is_ok());
}

#[test]
fn tx_body_and_paragraph_structure_gates() {
    slide1_ro(
        |xml| xml.replace("<a:lstStyle/>", "<a:bogus/><a:lstStyle/>"),
        "p:txBody child a:bogus is outside the slice",
    );
    slide1_ro(
        |xml| xml.replace("<a:lstStyle/>", "<a:lstStyle/><a:lstStyle/>"),
        "duplicate a:bodyPr or a:lstStyle",
    );
    slide1_ro(
        |xml| strip_all_paragraphs_from_first_tx_body(&xml),
        "p:txBody has no a:p",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<a:t>Quarterly Plan</a:t>",
                "<a:t>Quarterly</a:t><a:t> Plan</a:t>",
            )
        },
        "a:r has more than one a:t",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<a:t>Quarterly Plan</a:t>",
                "<a:bogus/><a:t>Quarterly Plan</a:t>",
            )
        },
        "a:r child a:bogus is outside the slice",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<a:r><a:rPr lang=\"en-US\" sz=\"3200\" b=\"1\" dirty=\"0\">",
                "<a:r><a:rPr lang=\"en-US\"/><a:rPr lang=\"en-US\" sz=\"3200\" b=\"1\" dirty=\"0\">",
            )
        },
        "a:r has duplicate a:rPr",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<a:t>Quarterly Plan</a:t>",
                "<a:t>Quarterly<a:x/> Plan</a:t>",
            )
        },
        "a:t must contain text only",
    );
    slide1_ro(
        |xml| xml.replace("<a:pPr algn=\"l\"/>", "<a:bogus/><a:pPr algn=\"l\"/>"),
        "a:p child a:bogus is outside the slice",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<a:pPr algn=\"l\"/>",
                "<a:pPr algn=\"l\"/><a:pPr algn=\"l\"/>",
            )
        },
        "duplicate a:pPr or a:endParaRPr",
    );
    slide1_ro(
        |xml| {
            xml.replace(
                "<a:endParaRPr lang=\"en-US\" sz=\"3200\" dirty=\"0\"/>",
                "<a:endParaRPr lang=\"en-US\"/><a:endParaRPr lang=\"en-US\" sz=\"3200\" dirty=\"0\"/>",
            )
        },
        "duplicate a:pPr or a:endParaRPr",
    );
}

#[test]
fn slide_hidden_rejects_non_slide_roots() {
    let xml = format!("<a:notSlide xmlns:a=\"{A_NS}\"/>");
    assert_eq!(
        set_hidden(&xml, true),
        Err("slide root is not p:sld".to_owned())
    );
}

#[test]
fn hidden_flag_rejects_invalid_show_attribute_values() {
    let xml = format!("<p:sld xmlns:p=\"{PM_NS}\" xmlns:a=\"{A_NS}\" show=\"maybe\"/>");
    assert_eq!(
        set_hidden(&xml, true),
        Err("p:sld/@show value \"maybe\" is not a boolean".to_owned())
    );
}

fn edit_slide_xml(paragraph_inner: &str) -> String {
    format!(
        "<p:sld xmlns:p=\"{PM_NS}\" xmlns:a=\"{A_NS}\"><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/><p:sp><p:nvSpPr><p:cNvPr id=\"2\" name=\"Test\"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p>{paragraph_inner}</a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
    )
}

#[test]
fn direct_paragraph_edits_refuse_malformed_or_unsupported_paragraphs() {
    let no_c_sld = format!("<p:sld xmlns:p=\"{PM_NS}\" xmlns:a=\"{A_NS}\"/>");
    assert!(matches!(
        replace_paragraph_text(&no_c_sld, 2, 0, "x"),
        Err(TextEditFailure::Malformed(detail)) if detail.contains("no p:cSld")
    ));
    let no_sp_tree = format!("<p:sld xmlns:p=\"{PM_NS}\" xmlns:a=\"{A_NS}\"><p:cSld/></p:sld>");
    assert!(matches!(
        replace_paragraph_text(&no_sp_tree, 2, 0, "x"),
        Err(TextEditFailure::Malformed(detail)) if detail.contains("no p:spTree")
    ));

    let duplicate_end = edit_slide_xml("<a:r><a:t>x</a:t></a:r><a:endParaRPr/><a:endParaRPr/>");
    assert!(matches!(
        replace_paragraph_text(&duplicate_end, 2, 0, "y"),
        Err(TextEditFailure::UnsupportedParagraph { detail, .. })
            if detail.contains("duplicate a:endParaRPr")
    ));

    let unknown_child = edit_slide_xml("<a:bogus/>");
    assert!(matches!(
        replace_paragraph_text(&unknown_child, 2, 0, "y"),
        Err(TextEditFailure::UnsupportedParagraph { detail, .. })
            if detail.contains("a:bogus")
    ));

    let duplicate_p_pr = edit_slide_xml("<a:pPr/><a:pPr/><a:r><a:t>x</a:t></a:r>");
    assert!(matches!(
        replace_paragraph_text(&duplicate_p_pr, 2, 0, "y"),
        Err(TextEditFailure::UnsupportedParagraph { detail, .. })
            if detail.contains("duplicate a:pPr")
    ));

    let duplicate_run_t = edit_slide_xml("<a:r><a:t>a</a:t><a:t>b</a:t></a:r>");
    assert!(matches!(
        replace_paragraph_runs(&duplicate_run_t, 2, 0, &["x"]),
        Err(TextEditFailure::UnsupportedParagraph { detail, .. })
            if detail.contains("more than one a:t")
    ));

    let run_unknown_child = edit_slide_xml("<a:r><a:bogus/><a:t>a</a:t></a:r>");
    assert!(matches!(
        replace_paragraph_runs(&run_unknown_child, 2, 0, &["x"]),
        Err(TextEditFailure::UnsupportedParagraph { detail, .. })
            if detail.contains("a:r contains a:bogus")
    ));

    let duplicate_run_r_pr = edit_slide_xml("<a:r><a:rPr/><a:rPr/><a:t>a</a:t></a:r>");
    assert!(matches!(
        replace_paragraph_runs(&duplicate_run_r_pr, 2, 0, &["x"]),
        Err(TextEditFailure::UnsupportedParagraph { detail, .. })
            if detail.contains("duplicate a:rPr")
    ));

    let text_with_child = edit_slide_xml("<a:r><a:t>a<a:x/>b</a:t></a:r>");
    assert!(matches!(
        replace_paragraph_runs(&text_with_child, 2, 0, &["x"]),
        Err(TextEditFailure::UnsupportedParagraph { detail, .. })
            if detail.contains("a:t contains child elements")
    ));
}

#[test]
fn layout_placeholder_seed_gates() {
    assert!(
        layout_placeholders_for_new_slide(&format!("<a:notLayout xmlns:a=\"{A_NS}\"/>")).is_none()
    );

    let fixture = Fixture::placeholders();
    let layout = fixture.text(LAYOUT_PART);

    // A non-text shape carrying p:ph makes the whole layout fall back.
    let with_picture = layout.replace(
        "</p:spTree>",
        "<p:pic><p:nvPicPr><p:cNvPr id=\"9\" name=\"Pic\"/><p:nvPr><p:ph type=\"pic\"/></p:nvPr></p:nvPicPr></p:pic></p:spTree>",
    );
    assert_ne!(with_picture, layout);
    assert!(layout_placeholders_for_new_slide(&with_picture).is_none());

    // Duplicate p:ph in one binding is refused.
    let duplicate_ph = layout.replace(
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"title\"/><p:ph type=\"title\"/>",
    );
    assert_ne!(duplicate_ph, layout);
    assert!(layout_placeholders_for_new_slide(&duplicate_ph).is_none());

    // Extra p:nvPr content alongside p:ph is refused.
    let extra_nv_pr = layout.replace(
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"title\"/><p:extLst/>",
    );
    assert_ne!(extra_nv_pr, layout);
    assert!(layout_placeholders_for_new_slide(&extra_nv_pr).is_none());

    // A p:sp without p:ph is skipped, preserving the remaining content seeds.
    let without_ph = layout.replace("<p:ph type=\"title\"/>", "");
    assert_ne!(without_ph, layout);
    assert_eq!(
        layout_placeholders_for_new_slide(&without_ph)
            .expect("other placeholders still parse")
            .iter()
            .map(|seed| seed.idx)
            .collect::<Vec<_>>(),
        [Some(1), Some(10), Some(11), Some(12)]
    );

    // A p:sp without p:nvPr is skipped.
    let without_nv_pr = layout.replace(
        "<p:cNvSpPr><a:spLocks noGrp=\"1\"/></p:cNvSpPr><p:nvPr><p:ph type=\"title\"/></p:nvPr>",
        "<p:cNvSpPr><a:spLocks noGrp=\"1\"/></p:cNvSpPr>",
    );
    assert_ne!(without_nv_pr, layout);
    assert_eq!(
        layout_placeholders_for_new_slide(&without_nv_pr)
            .expect("remaining body placeholder parses")
            .iter()
            .map(|seed| seed.idx)
            .collect::<Vec<_>>(),
        [Some(1), Some(10), Some(11), Some(12)]
    );

    // Slide-count limits do not apply to a layout's valid text bindings.
    let mut shapes = String::new();
    for idx in 0..1001 {
        shapes.push_str(&format!(
            r#"<p:sp><p:nvSpPr><p:nvPr><p:ph type="body" idx="{idx}"/></p:nvPr></p:nvSpPr></p:sp>"#
        ));
    }
    let many = format!(
        "<p:sldLayout xmlns:p=\"{PM_NS}\"><p:cSld><p:spTree>{shapes}</p:spTree></p:cSld></p:sldLayout>"
    );
    let seeds = layout_placeholders_for_new_slide(&many).expect("large layout");
    assert_eq!(seeds.len(), 1_001);
    assert_eq!(seeds[1_000].idx, Some(1_000));
}

#[test]
fn add_slide_refuses_ambiguous_layout_indices_without_losing_redo() {
    for replacement in [
        r#"<p:ph type="dt"/>"#,
        r#"<p:ph type="dt" idx="1"/>"#,
        r#"<p:ph type="dt" idx="11"/>"#,
    ] {
        let mut fixture = Fixture::placeholders();
        fixture.replace(
            LAYOUT_PART,
            r#"<p:ph type="dt" sz="half" idx="10"/>"#,
            replacement,
        );
        let mut deck = editable(bytes_of(&fixture));
        deck.set_paragraph_text(SlideId(256), ObjectId(2), 0, "Pending")
            .unwrap();
        assert!(deck.undo());
        let before = deck.snapshot();
        assert!(matches!(
            deck.add_slide(),
            Err(crate::EditError::InvalidEdit(detail)) if detail.contains("duplicate-placeholder-id")
        ));
        assert_eq!(deck.snapshot(), before);
        assert_eq!(entries_of(&deck), fixture.entries);
        assert!(deck.redo());
    }
}

#[test]
fn existing_preserve_space_attribute_is_left_untouched() {
    let mut fixture = Fixture::standard();
    fixture.replace(
        "ppt/slides/slide1.xml",
        "<a:t>Quarterly Plan</a:t>",
        "<a:t xml:space=\"preserve\">Quarterly Plan</a:t>",
    );
    let mut deck = editable(bytes_of(&fixture));
    deck.set_paragraph_text(SlideId(256), ObjectId(2), 0, " spaced ")
        .expect("existing preserve attribute is accepted");
    let xml = String::from_utf8(entries_of(&deck)["ppt/slides/slide1.xml"].clone()).expect("UTF-8");
    assert!(xml.contains("<a:t xml:space=\"preserve\"> spaced </a:t>"));
    assert_eq!(xml.matches("xml:space=\"preserve\"").count(), 1);
    assert_eq!(
        deck.snapshot().slides[0].shapes[0].paragraphs[0].text,
        " spaced "
    );
    assert!(deck.validate().is_ok());
}
