//! A synthetic two-section OPC package shared by offline and PostgreSQL tests.
use std::io::{Cursor, Write};
use zip::{write::SimpleFileOptions, ZipWriter};

const P: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

fn rels(items: &[(&str, &str)]) -> String {
    let mut xml = String::from(
        r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
    );
    for (i, (kind, target)) in items.iter().enumerate() {
        xml.push_str(&format!(
            r#"<Relationship Id="rId{}" Type="{R}/{kind}" Target="{target}"/>"#,
            i + 1
        ));
    }
    xml + "</Relationships>"
}

pub fn deck(extra: Option<&str>) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let mut part = |name: &str, xml: &str| {
        zip.start_file(
            name,
            SimpleFileOptions::default()
                .last_modified_time(
                    zip::DateTime::from_date_and_time(2024, 6, 15, 0, 0, 0).unwrap(),
                )
                .compression_method(zip::CompressionMethod::Stored),
        )
        .unwrap();
        zip.write_all(xml.as_bytes()).unwrap();
    };
    let mut types = String::from(
        r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
        <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
        <Default Extension="xml" ContentType="application/xml"/>
        <Override PartName="/ppt/theme/theme1.xml" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/>"#,
    );
    for (path, kind) in [
        ("presentation", "presentation.main"),
        ("slides/slide1", "slide"),
        ("slides/slide2", "slide"),
        ("slideLayouts/slideLayout1", "slideLayout"),
        ("slideMasters/slideMaster1", "slideMaster"),
    ] {
        types.push_str(&format!(r#"<Override PartName="/ppt/{path}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.{kind}+xml"/>"#));
    }
    part("[Content_Types].xml", &(types + "</Types>"));
    part(
        "_rels/.rels",
        &rels(&[("officeDocument", "ppt/presentation.xml")]),
    );
    part(
        "ppt/presentation.xml",
        &format!(
            r#"<p:presentation xmlns:p="{P}" xmlns:r="{R}" xmlns:p14="http://schemas.microsoft.com/office/powerpoint/2010/main">
      <p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rId1"/></p:sldMasterIdLst>
      <p:sldIdLst><p:sldId id="256" r:id="rId2"/><p:sldId id="257" r:id="rId3"/></p:sldIdLst>
      <p:sldSz cx="12192000" cy="6858000"/><p:notesSz cx="6858000" cy="9144000"/>
      <p:extLst><p:ext uri="{{521415D9-36F7-43E2-AB2F-B90AF26B5E84}}"><p14:sectionLst>
      <p14:section name="First" id="{{11111111-1111-4111-8111-111111111111}}"><p14:sldIdLst><p14:sldId id="256"/></p14:sldIdLst></p14:section>
      <p14:section name="Last" id="{{22222222-2222-4222-8222-222222222222}}"><p14:sldIdLst><p14:sldId id="257"/></p14:sldIdLst></p14:section>
      </p14:sectionLst></p:ext></p:extLst></p:presentation>"#
        ),
    );
    part(
        "ppt/_rels/presentation.xml.rels",
        &rels(&[
            ("slideMaster", "slideMasters/slideMaster1.xml"),
            ("slide", "slides/slide1.xml"),
            ("slide", "slides/slide2.xml"),
        ]),
    );
    part(
        "ppt/theme/theme1.xml",
        &format!(r#"<a:theme xmlns:a="{A}" name="Original"/>"#),
    );
    part(
        "ppt/slideMasters/slideMaster1.xml",
        &format!(r#"<p:sldMaster xmlns:p="{P}"/>"#),
    );
    part(
        "ppt/slideLayouts/slideLayout1.xml",
        &format!(r#"<p:sldLayout xmlns:p="{P}"/>"#),
    );
    let layout = ("slideLayout", "../slideLayouts/slideLayout1.xml");
    part(
        "ppt/slideMasters/_rels/slideMaster1.xml.rels",
        &rels(&[layout, ("theme", "../theme/theme1.xml")]),
    );
    part(
        "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
        &rels(&[("slideMaster", "../slideMasters/slideMaster1.xml")]),
    );
    for i in 1..=2 {
        part(
            &format!("ppt/slides/_rels/slide{i}.xml.rels"),
            &rels(&[layout]),
        );
        part(
            &format!("ppt/slides/slide{i}.xml"),
            &format!(
                r#"<p:sld xmlns:p="{P}" xmlns:a="{A}" show="{}">
          <p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>
          <p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/>
          <p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>Slide {i}</a:t></a:r></a:p></p:txBody>
          </p:sp></p:spTree></p:cSld></p:sld>"#,
                2 - i
            ),
        );
    }
    if let Some(name) = extra {
        part(name, "unsupported");
    }
    zip.finish().unwrap().into_inner()
}
