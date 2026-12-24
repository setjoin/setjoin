//! Deterministic synthetic PPTX fixture. Every byte is authored here from
//! scratch; no user file, credential or external corpus is read.
use std::collections::BTreeMap;

use crate::archive::{write_archive, Entries};

pub(crate) const SLIDE_IDS: [u32; 4] = [256, 257, 258, 259];
pub(crate) const PLACEHOLDER_SLIDE_IDS: [u32; 3] = [256, 257, 258];
pub(crate) const THEME_PART: &str = "ppt/theme/theme1.xml";
pub(crate) const CORE_PART: &str = "docProps/core.xml";
pub(crate) const APP_PART: &str = "docProps/app.xml";
pub(crate) const LAYOUT_PART: &str = "ppt/slideLayouts/slideLayout1.xml";
pub(crate) const MASTER_PART: &str = "ppt/slideMasters/slideMaster1.xml";
pub(crate) const PRESENTATION_PART: &str = "ppt/presentation.xml";
pub(crate) const PRESENTATION_RELS_PART: &str = "ppt/_rels/presentation.xml.rels";
pub(crate) const CONTENT_TYPES_PART: &str = "[Content_Types].xml";

const A_NS: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
const R_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const P_NS: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
const P14_NS: &str = "http://schemas.microsoft.com/office/powerpoint/2010/main";
const REL_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const CT_NS: &str = "http://schemas.openxmlformats.org/package/2006/content-types";

const TITLE_X: i64 = 838_200;
const TITLE_Y: i64 = 457_200;
const TITLE_CX: i64 = 10_515_600;
const TITLE_CY: i64 = 914_400;
const BODY_X: i64 = 838_200;
const BODY_Y: i64 = 1_600_200;
const BODY_CX: i64 = 10_515_600;
const BODY_CY: i64 = 3_000_600;
const CALLOUT_X: i64 = 838_200;
const CALLOUT_Y: i64 = 4_800_600;
const CALLOUT_CX: i64 = 10_515_600;
const CALLOUT_CY: i64 = 1_200_600;
const SLIDE_CX: i64 = 12_192_000;
const SLIDE_CY: i64 = 6_858_000;

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            other => out.push(other),
        }
    }
    out
}

fn run(text: &str, size: u32, bold: bool, color: &str) -> String {
    let bold_attr = if bold { " b=\"1\"" } else { "" };
    format!(
        "<a:r><a:rPr lang=\"en-US\" sz=\"{size}\"{bold_attr} dirty=\"0\"><a:solidFill><a:schemeClr val=\"{color}\"/></a:solidFill><a:latin typeface=\"+mn-lt\"/><a:ea typeface=\"+mn-ea\"/><a:cs typeface=\"+mn-cs\"/></a:rPr><a:t>{}</a:t></a:r>",
        escape(text)
    )
}

fn simple_paragraphs(texts: &[&str], size: u32, bold: bool, color: &str) -> String {
    texts
        .iter()
        .map(|text| {
            format!(
                "<a:p><a:pPr algn=\"l\"/>{}{}<a:endParaRPr lang=\"en-US\" sz=\"{size}\" dirty=\"0\"/></a:p>",
                run(text, size, bold, color),
                ""
            )
        })
        .collect::<Vec<_>>()
        .join("")
}

fn text_shape(id: u32, name: &str, x: i64, y: i64, cx: i64, cy: i64, paragraphs: &str) -> String {
    format!(
        "<p:sp><p:nvSpPr><p:cNvPr id=\"{id}\" name=\"{name}\"/><p:cNvSpPr txBox=\"1\"/><p:nvPr/></p:nvSpPr><p:spPr><a:xfrm><a:off x=\"{x}\" y=\"{y}\"/><a:ext cx=\"{cx}\" cy=\"{cy}\"/></a:xfrm><a:prstGeom prst=\"rect\"><a:avLst/></a:prstGeom><a:noFill/></p:spPr><p:txBody><a:bodyPr wrap=\"square\" rtlCol=\"0\"><a:spAutoFit/></a:bodyPr><a:lstStyle/>{paragraphs}</p:txBody></p:sp>"
    )
}

fn sp_tree(shapes: &[String]) -> String {
    format!(
        "<p:spTree><p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr><a:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"0\" cy=\"0\"/><a:chOff x=\"0\" y=\"0\"/><a:chExt cx=\"0\" cy=\"0\"/></a:xfrm></p:grpSpPr>{}</p:spTree>",
        shapes.join("")
    )
}

fn slide(shapes: &[String], hidden: bool) -> String {
    let show = if hidden { " show=\"0\"" } else { "" };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<p:sld xmlns:a=\"{A_NS}\" xmlns:r=\"{R_NS}\" xmlns:p=\"{P_NS}\"{show}><p:cSld>{}</p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sld>\n",
        sp_tree(shapes)
    )
}

fn title_shape(text: &str) -> String {
    text_shape(
        2,
        "Title 1",
        TITLE_X,
        TITLE_Y,
        TITLE_CX,
        TITLE_CY,
        &simple_paragraphs(&[text], 3_200, true, "tx1"),
    )
}

fn body_shape(texts: &[&str]) -> String {
    text_shape(
        3,
        "Body 1",
        BODY_X,
        BODY_Y,
        BODY_CX,
        BODY_CY,
        &simple_paragraphs(texts, 2_000, false, "tx1"),
    )
}

fn callout_shape(id: u32, name: &str, texts: &[&str]) -> String {
    text_shape(
        id,
        name,
        CALLOUT_X,
        CALLOUT_Y,
        CALLOUT_CX,
        CALLOUT_CY,
        &simple_paragraphs(texts, 1_800, false, "accent1"),
    )
}

fn mixed_paragraph() -> String {
    "<a:p><a:pPr algn=\"l\"/><a:r><a:rPr lang=\"en-US\" sz=\"1800\" i=\"1\" dirty=\"0\"/><a:t>Mixed </a:t></a:r><a:r><a:rPr lang=\"en-US\" sz=\"1800\" b=\"1\" dirty=\"0\"/><a:t>formatting</a:t></a:r><a:endParaRPr lang=\"en-US\" sz=\"1800\" dirty=\"0\"/></a:p>".to_owned()
}

fn slides() -> Vec<String> {
    vec![
        slide(
            &[
                title_shape("Quarterly Plan"),
                body_shape(&[
                    "Revenue grew 12% year over year.",
                    "Retention stayed above 90%.",
                ]),
                text_shape(
                    4,
                    "Note 1",
                    CALLOUT_X,
                    CALLOUT_Y,
                    CALLOUT_CX,
                    CALLOUT_CY,
                    &format!(
                        "{}{}",
                        mixed_paragraph(),
                        simple_paragraphs(&["Editable tail"], 1_800, false, "accent1")
                    ),
                ),
            ],
            false,
        ),
        slide(
            &[
                title_shape("Agenda"),
                body_shape(&["Opening", "Review", "Next steps"]),
            ],
            true,
        ),
        slide(
            &[
                title_shape("Budget"),
                body_shape(&["Plan: 1,200,000 EUR", "Actual: 1,150,000 EUR"]),
                callout_shape(4, "Callout 1", &["预算 <草案> & 复核 — Δ 12%"]),
            ],
            false,
        ),
        slide(
            &[
                title_shape("Next Steps"),
                body_shape(&["Owners confirm dates.", "Publish the final deck."]),
            ],
            false,
        ),
    ]
}

// ---------------------------------------------------------------------------
// Placeholder-bound deck: three slides on a "Title and Content" layout. It
// deliberately includes PowerPoint-style placeholder bindings (`p:ph`),
// empty placeholder paragraphs with no `a:r`, one mixed two-run paragraph,
// one line-break paragraph and one slide-number field.
// ---------------------------------------------------------------------------

fn placeholder_shape_slide(id: u32, name: &str, ph: &str, paragraphs: &str) -> String {
    format!(
        "<p:sp><p:nvSpPr><p:cNvPr id=\"{id}\" name=\"{name}\"/><p:cNvSpPr><a:spLocks noGrp=\"1\"/></p:cNvSpPr><p:nvPr>{ph}</p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/>{paragraphs}</p:txBody></p:sp>"
    )
}

fn placeholder_shape_layout(
    id: u32,
    name: &str,
    ph: &str,
    geometry: (i64, i64, i64, i64),
    prompt: &str,
) -> String {
    let (x, y, cx, cy) = geometry;
    format!(
        "<p:sp><p:nvSpPr><p:cNvPr id=\"{id}\" name=\"{name}\"/><p:cNvSpPr><a:spLocks noGrp=\"1\"/></p:cNvSpPr><p:nvPr>{ph}</p:nvPr></p:nvSpPr><p:spPr><a:xfrm><a:off x=\"{x}\" y=\"{y}\"/><a:ext cx=\"{cx}\" cy=\"{cy}\"/></a:xfrm><a:prstGeom prst=\"rect\"><a:avLst/></a:prstGeom></p:spPr><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang=\"en-US\" dirty=\"0\"/><a:t>{prompt}</a:t></a:r><a:endParaRPr lang=\"en-US\" dirty=\"0\"/></a:p></p:txBody></p:sp>"
    )
}

fn empty_placeholder_paragraph() -> &'static str {
    "<a:p><a:endParaRPr lang=\"en-US\"/></a:p>"
}

fn break_paragraph() -> &'static str {
    "<a:p><a:r><a:rPr lang=\"en-US\" sz=\"2000\" dirty=\"0\"/><a:t>Line one</a:t></a:r><a:br/><a:r><a:rPr lang=\"en-US\" sz=\"2000\" dirty=\"0\"/><a:t>Line two</a:t></a:r><a:endParaRPr lang=\"en-US\" sz=\"2000\" dirty=\"0\"/></a:p>"
}

fn slide_number_field_paragraph() -> &'static str {
    "<a:p><a:fld id=\"{B6F15528-21DE-4FAA-801E-634DDDAF4B2B}\" type=\"slidenum\"><a:rPr lang=\"en-US\" sz=\"1800\" dirty=\"0\"/><a:t>3</a:t></a:fld><a:endParaRPr lang=\"en-US\" sz=\"1800\" dirty=\"0\"/></a:p>"
}

fn placeholder_layout_xml() -> String {
    let shapes = vec![
        placeholder_shape_layout(
            2,
            "Title Placeholder 1",
            "<p:ph type=\"title\"/>",
            (TITLE_X, TITLE_Y, TITLE_CX, TITLE_CY),
            "Click to edit Master title style",
        ),
        placeholder_shape_layout(
            3,
            "Content Placeholder 2",
            "<p:ph type=\"body\" idx=\"1\"/>",
            (BODY_X, BODY_Y, BODY_CX, BODY_CY),
            "Click to edit Master text styles",
        ),
        placeholder_shape_layout(
            4,
            "Date Placeholder 3",
            "<p:ph type=\"dt\" sz=\"half\" idx=\"10\"/>",
            (CALLOUT_X, CALLOUT_Y, CALLOUT_CX, CALLOUT_CY / 2),
            "01/01/2026",
        ),
        placeholder_shape_layout(
            5,
            "Footer Placeholder 4",
            "<p:ph type=\"ftr\" sz=\"quarter\" idx=\"11\"/>",
            (CALLOUT_X, CALLOUT_Y, CALLOUT_CX / 2, CALLOUT_CY / 2),
            "Setjoin Synthetic",
        ),
        placeholder_shape_layout(
            6,
            "Slide Number Placeholder 5",
            "<p:ph type=\"sldNum\" sz=\"quarter\" idx=\"12\"/>",
            (
                CALLOUT_X + CALLOUT_CX / 2,
                CALLOUT_Y,
                CALLOUT_CX / 2,
                CALLOUT_CY / 2,
            ),
            "1",
        ),
    ];
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<p:sldLayout xmlns:a=\"{A_NS}\" xmlns:r=\"{R_NS}\" xmlns:p=\"{P_NS}\" type=\"obj\" preserve=\"1\"><p:cSld name=\"Title and Content\">{}</p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sldLayout>\n",
        sp_tree(&shapes)
    )
}

fn placeholder_slides() -> Vec<String> {
    vec![
        slide(
            &[
                placeholder_shape_slide(
                    2,
                    "Title 1",
                    "<p:ph type=\"title\"/>",
                    &simple_paragraphs(&["Quarterly Plan"], 3_200, true, "tx1"),
                ),
                placeholder_shape_slide(
                    3,
                    "Content Placeholder 2",
                    "<p:ph type=\"body\" idx=\"1\"/>",
                    &format!(
                        "{}{}",
                        simple_paragraphs(
                            &["Revenue grew 12% year over year."],
                            2_000,
                            false,
                            "tx1"
                        ),
                        mixed_paragraph()
                    ),
                ),
            ],
            false,
        ),
        slide(
            &[
                placeholder_shape_slide(
                    2,
                    "Title 1",
                    "<p:ph type=\"title\"/>",
                    empty_placeholder_paragraph(),
                ),
                placeholder_shape_slide(
                    3,
                    "Content Placeholder 2",
                    "<p:ph idx=\"1\"/>",
                    empty_placeholder_paragraph(),
                ),
            ],
            true,
        ),
        slide(
            &[
                placeholder_shape_slide(
                    2,
                    "Title 1",
                    "<p:ph type=\"title\"/>",
                    &simple_paragraphs(&["Next Steps"], 3_200, true, "tx1"),
                ),
                placeholder_shape_slide(
                    3,
                    "Content Placeholder 2",
                    "<p:ph type=\"body\" idx=\"1\"/>",
                    &format!(
                        "{}{}{}",
                        simple_paragraphs(&["Owners confirm dates."], 2_000, false, "tx1"),
                        break_paragraph(),
                        slide_number_field_paragraph()
                    ),
                ),
            ],
            false,
        ),
    ]
}

fn placeholder_presentation_xml() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<p:presentation xmlns:a=\"{A_NS}\" xmlns:r=\"{R_NS}\" xmlns:p=\"{P_NS}\" xmlns:p14=\"{P14_NS}\" saveSubsetFonts=\"1\"><p:sldMasterIdLst><p:sldMasterId id=\"2147483648\" r:id=\"rId1\"/></p:sldMasterIdLst><p:sldIdLst><p:sldId id=\"256\" r:id=\"rId2\"/><p:sldId id=\"257\" r:id=\"rId3\"/><p:sldId id=\"258\" r:id=\"rId4\"/></p:sldIdLst><p:sldSz cx=\"{SLIDE_CX}\" cy=\"{SLIDE_CY}\"/><p:notesSz cx=\"6858000\" cy=\"9144000\"/><p:defaultTextStyle><a:defPPr><a:defRPr lang=\"en-US\"/></a:defPPr></p:defaultTextStyle><p:extLst><p:ext uri=\"{{521415D9-36F7-43E2-AB2F-B90AF26B5E84}}\"><p14:sectionLst xmlns:p14=\"{P14_NS}\"><p14:section name=\"Opening\" id=\"{{11111111-1111-4111-8111-111111111111}}\"><p14:sldIdLst><p14:sldId id=\"256\"/><p14:sldId id=\"257\"/></p14:sldIdLst></p14:section><p14:section name=\"Closing\" id=\"{{22222222-2222-4222-8222-222222222222}}\"><p14:sldIdLst><p14:sldId id=\"258\"/></p14:sldIdLst></p14:section></p14:sectionLst></p:ext></p:extLst></p:presentation>\n"
    )
}

fn placeholder_presentation_rels_xml() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"{REL_NS}\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster\" Target=\"slideMasters/slideMaster1.xml\"/><Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide\" Target=\"slides/slide1.xml\"/><Relationship Id=\"rId3\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide\" Target=\"slides/slide2.xml\"/><Relationship Id=\"rId4\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide\" Target=\"slides/slide3.xml\"/><Relationship Id=\"rId5\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/presProps\" Target=\"presProps.xml\"/><Relationship Id=\"rId6\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/viewProps\" Target=\"viewProps.xml\"/><Relationship Id=\"rId7\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/tableStyles\" Target=\"tableStyles.xml\"/></Relationships>\n"
    )
}

fn placeholder_content_types_xml() -> String {
    content_types_xml().replace(
        "<Override PartName=\"/ppt/slides/slide4.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slide+xml\"/>",
        "",
    )
}

fn placeholder_app_xml() -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/extended-properties\" xmlns:vt=\"http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes\"><Application>Setjoin presentation-format tests</Application><PresentationFormat>Widescreen</PresentationFormat><Slides>3</Slides><Notes>0</Notes><HiddenSlides>1</HiddenSlides><MMClips>0</MMClips><AppVersion>16.0000</AppVersion></Properties>\n".to_owned()
}

fn presentation_xml(sections: bool) -> String {
    let ext = if sections {
        format!(
            "<p:extLst><p:ext uri=\"{{521415D9-36F7-43E2-AB2F-B90AF26B5E84}}\"><p14:sectionLst xmlns:p14=\"{P14_NS}\"><p14:section name=\"Opening\" id=\"{{11111111-1111-4111-8111-111111111111}}\"><p14:sldIdLst><p14:sldId id=\"256\"/><p14:sldId id=\"257\"/></p14:sldIdLst></p14:section><p14:section name=\"Review\" id=\"{{22222222-2222-4222-8222-222222222222}}\"><p14:sldIdLst><p14:sldId id=\"258\"/><p14:sldId id=\"259\"/></p14:sldIdLst></p14:section></p14:sectionLst></p:ext></p:extLst>"
        )
    } else {
        String::new()
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<p:presentation xmlns:a=\"{A_NS}\" xmlns:r=\"{R_NS}\" xmlns:p=\"{P_NS}\" xmlns:p14=\"{P14_NS}\" saveSubsetFonts=\"1\"><p:sldMasterIdLst><p:sldMasterId id=\"2147483648\" r:id=\"rId1\"/></p:sldMasterIdLst><p:sldIdLst><p:sldId id=\"256\" r:id=\"rId2\"/><p:sldId id=\"257\" r:id=\"rId3\"/><p:sldId id=\"258\" r:id=\"rId4\"/><p:sldId id=\"259\" r:id=\"rId5\"/></p:sldIdLst><p:sldSz cx=\"{SLIDE_CX}\" cy=\"{SLIDE_CY}\"/><p:notesSz cx=\"6858000\" cy=\"9144000\"/><p:defaultTextStyle><a:defPPr><a:defRPr lang=\"en-US\"/></a:defPPr></p:defaultTextStyle>{ext}</p:presentation>\n"
    )
}

fn presentation_rels_xml() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"{REL_NS}\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster\" Target=\"slideMasters/slideMaster1.xml\"/><Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide\" Target=\"slides/slide1.xml\"/><Relationship Id=\"rId3\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide\" Target=\"slides/slide2.xml\"/><Relationship Id=\"rId4\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide\" Target=\"slides/slide3.xml\"/><Relationship Id=\"rId5\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide\" Target=\"slides/slide4.xml\"/><Relationship Id=\"rId6\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/presProps\" Target=\"presProps.xml\"/><Relationship Id=\"rId7\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/viewProps\" Target=\"viewProps.xml\"/><Relationship Id=\"rId8\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/tableStyles\" Target=\"tableStyles.xml\"/></Relationships>\n"
    )
}

fn root_rels_xml() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"{REL_NS}\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"ppt/presentation.xml\"/><Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"docProps/core.xml\"/><Relationship Id=\"rId3\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties\" Target=\"docProps/app.xml\"/></Relationships>\n"
    )
}

fn content_types_xml() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Types xmlns=\"{CT_NS}\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/><Override PartName=\"/ppt/slides/slide1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slide+xml\"/><Override PartName=\"/ppt/slides/slide2.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slide+xml\"/><Override PartName=\"/ppt/slides/slide3.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slide+xml\"/><Override PartName=\"/ppt/slides/slide4.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slide+xml\"/><Override PartName=\"/ppt/slideLayouts/slideLayout1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml\"/><Override PartName=\"/ppt/slideMasters/slideMaster1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml\"/><Override PartName=\"/ppt/theme/theme1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.theme+xml\"/><Override PartName=\"/ppt/presProps.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presProps+xml\"/><Override PartName=\"/ppt/viewProps.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.viewProps+xml\"/><Override PartName=\"/ppt/tableStyles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.tableStyles+xml\"/><Override PartName=\"/docProps/core.xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/><Override PartName=\"/docProps/app.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.extended-properties+xml\"/></Types>\n"
    )
}

fn slide_rels_xml() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"{REL_NS}\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout\" Target=\"../slideLayouts/slideLayout1.xml\"/></Relationships>\n"
    )
}

fn layout_xml() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<p:sldLayout xmlns:a=\"{A_NS}\" xmlns:r=\"{R_NS}\" xmlns:p=\"{P_NS}\" type=\"blank\" preserve=\"1\"><p:cSld name=\"Blank\">{}</p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sldLayout>\n",
        sp_tree(&[])
    )
}

fn layout_rels_xml() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"{REL_NS}\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster\" Target=\"../slideMasters/slideMaster1.xml\"/></Relationships>\n"
    )
}

fn master_xml() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<p:sldMaster xmlns:a=\"{A_NS}\" xmlns:r=\"{R_NS}\" xmlns:p=\"{P_NS}\"><p:cSld><p:bg><p:bgRef idx=\"1001\"><a:schemeClr val=\"bg1\"/></p:bgRef></p:bg>{}</p:cSld><p:clrMap bg1=\"lt1\" tx1=\"dk1\" bg2=\"lt2\" tx2=\"dk2\" accent1=\"accent1\" accent2=\"accent2\" accent3=\"accent3\" accent4=\"accent4\" accent5=\"accent5\" accent6=\"accent6\" hlink=\"hlink\" folHlink=\"folHlink\"/><p:sldLayoutIdLst><p:sldLayoutId id=\"2147483649\" r:id=\"rId1\"/></p:sldLayoutIdLst></p:sldMaster>\n",
        sp_tree(&[])
    )
}

fn master_rels_xml() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"{REL_NS}\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout\" Target=\"../slideLayouts/slideLayout1.xml\"/><Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme\" Target=\"../theme/theme1.xml\"/></Relationships>\n"
    )
}

fn theme_xml() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<a:theme xmlns:a=\"{A_NS}\" name=\"Setjoin Synthetic\"><a:themeElements><a:clrScheme name=\"Setjoin Synthetic\"><a:dk1><a:sysClr val=\"windowText\" lastClr=\"000000\"/></a:dk1><a:lt1><a:sysClr val=\"window\" lastClr=\"FFFFFF\"/></a:lt1><a:dk2><a:srgbClr val=\"1F2937\"/></a:dk2><a:lt2><a:srgbClr val=\"F3F4F6\"/></a:lt2><a:accent1><a:srgbClr val=\"2563EB\"/></a:accent1><a:accent2><a:srgbClr val=\"DC2626\"/></a:accent2><a:accent3><a:srgbClr val=\"16A34A\"/></a:accent3><a:accent4><a:srgbClr val=\"D97706\"/></a:accent4><a:accent5><a:srgbClr val=\"7C3AED\"/></a:accent5><a:accent6><a:srgbClr val=\"0891B2\"/></a:accent6><a:hlink><a:srgbClr val=\"2563EB\"/></a:hlink><a:folHlink><a:srgbClr val=\"7C3AED\"/></a:folHlink></a:clrScheme><a:fontScheme name=\"Setjoin Synthetic\"><a:majorFont><a:latin typeface=\"Aptos Display\"/><a:ea typeface=\"Microsoft YaHei\"/><a:cs typeface=\"\"/></a:majorFont><a:minorFont><a:latin typeface=\"Aptos\"/><a:ea typeface=\"Microsoft YaHei\"/><a:cs typeface=\"\"/></a:minorFont></a:fontScheme><a:fmtScheme name=\"Setjoin Synthetic\"><a:fillStyleLst><a:solidFill><a:schemeClr val=\"phClr\"/></a:solidFill><a:solidFill><a:schemeClr val=\"phClr\"><a:tint val=\"50000\"/></a:schemeClr></a:solidFill><a:solidFill><a:schemeClr val=\"phClr\"><a:shade val=\"50000\"/></a:schemeClr></a:solidFill></a:fillStyleLst><a:lnStyleLst><a:ln w=\"6350\" cap=\"flat\" cmpd=\"sng\" algn=\"ctr\"><a:solidFill><a:schemeClr val=\"phClr\"/></a:solidFill><a:prstDash val=\"solid\"/></a:ln><a:ln w=\"12700\" cap=\"flat\" cmpd=\"sng\" algn=\"ctr\"><a:solidFill><a:schemeClr val=\"phClr\"/></a:solidFill><a:prstDash val=\"solid\"/></a:ln><a:ln w=\"19050\" cap=\"flat\" cmpd=\"sng\" algn=\"ctr\"><a:solidFill><a:schemeClr val=\"phClr\"/></a:solidFill><a:prstDash val=\"solid\"/></a:ln></a:lnStyleLst><a:effectStyleLst><a:effectStyle><a:effectLst/></a:effectStyle><a:effectStyle><a:effectLst/></a:effectStyle><a:effectStyle><a:effectLst/></a:effectStyle></a:effectStyleLst><a:bgFillStyleLst><a:solidFill><a:schemeClr val=\"phClr\"/></a:solidFill><a:solidFill><a:schemeClr val=\"phClr\"><a:tint val=\"50000\"/></a:schemeClr></a:solidFill><a:solidFill><a:schemeClr val=\"phClr\"><a:shade val=\"50000\"/></a:schemeClr></a:solidFill></a:bgFillStyleLst></a:fmtScheme></a:themeElements></a:theme>\n"
    )
}

fn pres_props_xml() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<p:presentationPr xmlns:a=\"{A_NS}\" xmlns:r=\"{R_NS}\" xmlns:p=\"{P_NS}\"/>\n"
    )
}

fn view_props_xml() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<p:viewPr xmlns:a=\"{A_NS}\" xmlns:r=\"{R_NS}\" xmlns:p=\"{P_NS}\"><p:normalViewPr><p:restoredLeft sz=\"15620\"/><p:restoredTop sz=\"94660\"/></p:normalViewPr><p:gridSpacing cx=\"72008\" cy=\"72008\"/></p:viewPr>\n"
    )
}

fn table_styles_xml() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<a:tblStyleLst xmlns:a=\"{A_NS}\" def=\"{{5C22544A-7EE6-4342-B048-85BDC9FD1C3A}}\"/>\n"
    )
}

fn core_xml() -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\"><dc:title>Setjoin Synthetic Deck</dc:title><dc:creator>Setjoin tests</dc:creator><cp:lastModifiedBy>Setjoin tests</cp:lastModifiedBy></cp:coreProperties>\n".to_owned()
}

fn app_xml() -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/extended-properties\" xmlns:vt=\"http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes\"><Application>Setjoin presentation-format tests</Application><PresentationFormat>Widescreen</PresentationFormat><Slides>4</Slides><Notes>0</Notes><HiddenSlides>1</HiddenSlides><MMClips>0</MMClips><AppVersion>16.0000</AppVersion></Properties>\n".to_owned()
}

/// Synthetic deck with four slides, two sections, one hidden slide, a theme,
/// stable object IDs and one deliberately rich (two-run) paragraph.
pub(crate) struct Fixture {
    pub entries: Entries,
}

impl Fixture {
    pub(crate) fn standard() -> Self {
        Self::build(true)
    }

    pub(crate) fn without_sections() -> Self {
        Self::build(false)
    }

    /// Three placeholder-bound slides on a "Title and Content" layout with a
    /// hidden slide, empty placeholders, a mixed-run paragraph, a line break
    /// and a slide-number field.
    pub(crate) fn placeholders() -> Self {
        let mut entries: Entries = BTreeMap::new();
        entries.insert(
            CONTENT_TYPES_PART.into(),
            placeholder_content_types_xml().into_bytes(),
        );
        entries.insert("_rels/.rels".into(), root_rels_xml().into_bytes());
        entries.insert("docProps/core.xml".into(), core_xml().into_bytes());
        entries.insert(
            "docProps/app.xml".into(),
            placeholder_app_xml().into_bytes(),
        );
        entries.insert(
            "ppt/presentation.xml".into(),
            placeholder_presentation_xml().into_bytes(),
        );
        entries.insert(
            PRESENTATION_RELS_PART.into(),
            placeholder_presentation_rels_xml().into_bytes(),
        );
        entries.insert("ppt/presProps.xml".into(), pres_props_xml().into_bytes());
        entries.insert("ppt/viewProps.xml".into(), view_props_xml().into_bytes());
        entries.insert(
            "ppt/tableStyles.xml".into(),
            table_styles_xml().into_bytes(),
        );
        entries.insert("ppt/theme/theme1.xml".into(), theme_xml().into_bytes());
        entries.insert(
            "ppt/slideMasters/slideMaster1.xml".into(),
            master_xml().into_bytes(),
        );
        entries.insert(
            "ppt/slideMasters/_rels/slideMaster1.xml.rels".into(),
            master_rels_xml().into_bytes(),
        );
        entries.insert(LAYOUT_PART.into(), placeholder_layout_xml().into_bytes());
        entries.insert(
            "ppt/slideLayouts/_rels/slideLayout1.xml.rels".into(),
            layout_rels_xml().into_bytes(),
        );
        for (index, xml) in placeholder_slides().into_iter().enumerate() {
            let number = index + 1;
            entries.insert(format!("ppt/slides/slide{number}.xml"), xml.into_bytes());
            entries.insert(
                format!("ppt/slides/_rels/slide{number}.xml.rels"),
                slide_rels_xml().into_bytes(),
            );
        }
        Self { entries }
    }

    fn build(sections: bool) -> Self {
        let mut entries: Entries = BTreeMap::new();
        entries.insert(CONTENT_TYPES_PART.into(), content_types_xml().into_bytes());
        entries.insert("_rels/.rels".into(), root_rels_xml().into_bytes());
        entries.insert("docProps/core.xml".into(), core_xml().into_bytes());
        entries.insert("docProps/app.xml".into(), app_xml().into_bytes());
        entries.insert(
            "ppt/presentation.xml".into(),
            presentation_xml(sections).into_bytes(),
        );
        entries.insert(
            PRESENTATION_RELS_PART.into(),
            presentation_rels_xml().into_bytes(),
        );
        entries.insert("ppt/presProps.xml".into(), pres_props_xml().into_bytes());
        entries.insert("ppt/viewProps.xml".into(), view_props_xml().into_bytes());
        entries.insert(
            "ppt/tableStyles.xml".into(),
            table_styles_xml().into_bytes(),
        );
        entries.insert("ppt/theme/theme1.xml".into(), theme_xml().into_bytes());
        entries.insert(
            "ppt/slideMasters/slideMaster1.xml".into(),
            master_xml().into_bytes(),
        );
        entries.insert(
            "ppt/slideMasters/_rels/slideMaster1.xml.rels".into(),
            master_rels_xml().into_bytes(),
        );
        entries.insert(
            "ppt/slideLayouts/slideLayout1.xml".into(),
            layout_xml().into_bytes(),
        );
        entries.insert(
            "ppt/slideLayouts/_rels/slideLayout1.xml.rels".into(),
            layout_rels_xml().into_bytes(),
        );
        for (index, xml) in slides().into_iter().enumerate() {
            let number = index + 1;
            entries.insert(format!("ppt/slides/slide{number}.xml"), xml.into_bytes());
            entries.insert(
                format!("ppt/slides/_rels/slide{number}.xml.rels"),
                slide_rels_xml().into_bytes(),
            );
        }
        Self { entries }
    }

    pub(crate) fn bytes(&self) -> Vec<u8> {
        write_archive(&self.entries).expect("synthetic fixture archive must write")
    }

    pub(crate) fn text(&self, part: &str) -> String {
        String::from_utf8(self.entries.get(part).cloned().expect("part exists"))
            .expect("fixture part is UTF-8")
    }

    pub(crate) fn set(&mut self, part: &str, bytes: impl Into<Vec<u8>>) {
        self.entries.insert(part.to_owned(), bytes.into());
    }

    pub(crate) fn replace(&mut self, part: &str, from: &str, to: &str) {
        let old = self.text(part);
        assert!(
            old.contains(from),
            "fixture part {part} does not contain expected marker {from:?}"
        );
        self.set(part, old.replacen(from, to, 1).into_bytes());
    }
}
