use super::*;
use setjoin_contracts::ids::{NodeId, VersionId};
use setjoin_presentation_format::master_theme::{DiagnosticCode, ResolutionSource, ThemeColorSlot};
use std::io::{Cursor, Write};
use zip::{write::SimpleFileOptions, ZipWriter};

const P: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const BOX: &str = r#"<a:xfrm><a:off x="100" y="200"/><a:ext cx="6000000" cy="1200000"/></a:xfrm>"#;
const FONTS: &[&str] = &["Arial", "Local", "Microsoft YaHei"];

fn rels(items: &[(&str, &str)]) -> String {
    let mut xml = String::from(
        r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
    );
    for (id, (kind, target)) in items.iter().enumerate() {
        xml.push_str(&format!(
            r#"<Relationship Id="r{id}" Type="{R}/{kind}" Target="{target}"/>"#
        ));
    }
    xml + "</Relationships>"
}

fn shape(id: u32, kind: &str, idx: u32, geometry: &str, paragraph: &str) -> String {
    format!(
        r#"<p:sp><p:nvSpPr><p:cNvPr id="{id}" name="{kind}"/><p:cNvSpPr/>
        <p:nvPr><p:ph type="{kind}" idx="{idx}"/></p:nvPr></p:nvSpPr><p:spPr>{geometry}</p:spPr>
        <p:txBody><a:bodyPr/><a:lstStyle/><a:p>{paragraph}</a:p></p:txBody></p:sp>"#
    )
}

fn part(root: &str, shapes: &str) -> String {
    format!(
        r#"<p:{root} xmlns:p="{P}" xmlns:a="{A}"><p:cSld><p:spTree>
        <p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>
        <p:grpSpPr/>{shapes}</p:spTree></p:cSld></p:{root}>"#
    )
}

// Slides 256 and 257 share a master. Slide 258 reuses the same placeholder
// and shape indices under another master and theme.
fn deck(first_slide_shapes: &str) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let mut types = String::from(
        r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
        <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
        <Default Extension="xml" ContentType="application/xml"/>"#,
    );
    let mut add = |path: &str, kind: &str, xml: &str| {
        if !kind.is_empty() {
            types.push_str(&format!(
                r#"<Override PartName="/{path}" ContentType="application/vnd.openxmlformats-officedocument.{kind}+xml"/>"#
            ));
        }
        zip.start_file(path, SimpleFileOptions::default()).unwrap();
        zip.write_all(xml.as_bytes()).unwrap();
    };
    add(
        "_rels/.rels",
        "",
        &rels(&[("officeDocument", "ppt/presentation.xml")]),
    );
    add(
        "ppt/presentation.xml",
        "presentationml.presentation.main",
        &format!(
            r#"<p:presentation xmlns:p="{P}" xmlns:r="{R}">
        <p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="r0"/><p:sldMasterId id="2147483649" r:id="r1"/></p:sldMasterIdLst>
        <p:sldIdLst><p:sldId id="256" r:id="r2"/><p:sldId id="257" r:id="r3"/><p:sldId id="258" r:id="r4"/></p:sldIdLst>
        <p:sldSz cx="12192000" cy="6858000"/><p:notesSz cx="6858000" cy="9144000"/></p:presentation>"#
        ),
    );
    add(
        "ppt/_rels/presentation.xml.rels",
        "",
        &rels(&[
            ("slideMaster", "slideMasters/slideMaster1.xml"),
            ("slideMaster", "slideMasters/slideMaster2.xml"),
            ("slide", "slides/slide1.xml"),
            ("slide", "slides/slide2.xml"),
            ("slide", "slides/slide3.xml"),
        ]),
    );
    let mut colors = String::new();
    for slot in ThemeColorSlot::ALL {
        let tag = slot.as_str();
        colors.push_str(&format!(r#"<a:{tag}><a:srgbClr val="224466"/></a:{tag}>"#));
    }
    let fonts =
        r#"<a:latin typeface="Arial"/><a:ea typeface="Microsoft YaHei"/><a:cs typeface="Arial"/>"#;
    for n in 1..=2 {
        add(
            &format!("ppt/theme/theme{n}.xml"),
            "theme",
            &format!(
                r#"<a:theme xmlns:a="{A}" name="Test {n}"><a:themeElements>
            <a:clrScheme name="Colors">{colors}</a:clrScheme>
            <a:fontScheme name="Fonts"><a:majorFont>{fonts}</a:majorFont><a:minorFont>{fonts}</a:minorFont></a:fontScheme>
            </a:themeElements></a:theme>"#
            ),
        );
        for (kind, root, geometry) in [
            ("slideMaster", "sldMaster", BOX),
            ("slideLayout", "sldLayout", ""),
        ] {
            let shapes = shape(2, "title", 0, geometry, "") + &shape(3, "body", 1, geometry, "");
            add(
                &format!("ppt/{kind}s/{kind}{n}.xml"),
                &format!("presentationml.{kind}"),
                &part(root, &shapes),
            );
        }
        add(
            &format!("ppt/slideMasters/_rels/slideMaster{n}.xml.rels"),
            "",
            &rels(&[
                (
                    "slideLayout",
                    &format!("../slideLayouts/slideLayout{n}.xml"),
                ),
                ("theme", &format!("../theme/theme{n}.xml")),
            ]),
        );
        add(
            &format!("ppt/slideLayouts/_rels/slideLayout{n}.xml.rels"),
            "",
            &rels(&[(
                "slideMaster",
                &format!("../slideMasters/slideMaster{n}.xml"),
            )]),
        );
    }
    let local = shape(
        2,
        "title",
        0,
        BOX,
        r#"<a:r><a:rPr><a:latin typeface="Local"/></a:rPr><a:t>Local 标题</a:t></a:r>"#,
    );
    let other = title("Other");
    for (n, layout, shapes) in [
        (1, 1, first_slide_shapes),
        (2, 1, local.as_str()),
        (3, 2, other.as_str()),
    ] {
        add(
            &format!("ppt/slides/slide{n}.xml"),
            "presentationml.slide",
            &part("sld", shapes),
        );
        add(
            &format!("ppt/slides/_rels/slide{n}.xml.rels"),
            "",
            &rels(&[(
                "slideLayout",
                &format!("../slideLayouts/slideLayout{layout}.xml"),
            )]),
        );
    }
    zip.start_file("[Content_Types].xml", SimpleFileOptions::default())
        .unwrap();
    zip.write_all((types + "</Types>").as_bytes()).unwrap();
    zip.finish().unwrap().into_inner()
}

fn title(text: &str) -> String {
    shape(2, "title", 0, "", &format!("<a:r><a:t>{text}</a:t></a:r>"))
}

fn pin(bytes: &[u8]) -> Pin {
    Pin {
        scope: DeckScope {
            tenant_id: 11,
            deck_id: NodeId::new(12).unwrap(),
            source_version: VersionId::new(13).unwrap(),
        },
        sha256: Digest::from_hex(&crate::token_hash_bytes(bytes)).unwrap(),
    }
}

fn request(pin: Pin) -> TitleEdit<'static> {
    TitleEdit {
        scope: pin.scope,
        slide: SlideId(256),
        title: PlaceholderId(0),
        geometry: Geometry::new(400, 500, 250_000, 200_000),
        script: FontScript::EastAsian,
        family: "Absent",
    }
}

#[test]
fn inherited_title_preserves_local_overrides_and_restores_only_missing_slots() {
    let bytes = deck(&title("Plan 计划"));
    let pin = pin(&bytes);
    let edit = request(pin);
    let result = plan(pin, &bytes, edit, FONTS).unwrap();
    assert_eq!(
        (result.master, result.theme, result.layout),
        (MasterId(1), ThemeId(1), LayoutId(1))
    );
    let [inherited, restored, local, other] = result.placeholders.as_slice() else {
        panic!("expected three titles and one restored body")
    };
    assert_eq!(inherited.after.slide, SlideId(256));
    assert_eq!(inherited.after.geometry, edit.geometry);
    assert_eq!(
        inherited.after.geometry_source,
        ResolutionSource::MasterPlaceholder
    );
    assert_eq!(inherited.after.fonts.east_asian, "Absent");
    assert_eq!(
        inherited.before.as_ref().unwrap().fonts.east_asian,
        "Microsoft YaHei"
    );
    assert_eq!(restored.before, None);
    assert_eq!(restored.after.slide, edit.slide);
    assert_eq!(restored.after.placeholder, Some(PlaceholderId(1)));
    assert_eq!(restored.after.fonts.east_asian, "Microsoft YaHei");
    assert!(restored.text.runs.is_empty());
    assert_eq!(local.after.slide, SlideId(257));
    assert_eq!(local.after.geometry_source, ResolutionSource::SlideElement);
    assert_eq!(
        local.after.geometry,
        local.before.as_ref().unwrap().geometry
    );
    assert_eq!(local.after.fonts.latin, "Local");
    assert_eq!(local.after.fonts.east_asian, "Absent");
    assert_eq!(other.after.slide, SlideId(258));
    assert_eq!(other.before.as_ref(), Some(&other.after));
    assert_eq!(plan(pin, &bytes, edit, FONTS), Ok(result));
}

#[test]
fn complete_layout_keeps_body_text_and_an_explicit_latin_face() {
    let body = shape(3, "body", 1, "", "<a:r><a:t>Keep me</a:t></a:r>");
    let bytes = deck(&(title("Header") + &body));
    let pin = pin(&bytes);
    let edit = TitleEdit {
        script: FontScript::Latin,
        family: "New Latin",
        ..request(pin)
    };
    let result = plan(
        pin,
        &bytes,
        edit,
        &["Arial", "Local", "Microsoft YaHei", "New Latin"],
    )
    .unwrap();
    let [title, body, local, other] = result.placeholders.as_slice() else {
        panic!("reapply must not duplicate existing slots")
    };
    assert_eq!(title.after.fonts.latin, "New Latin");
    assert_eq!(body.text.lines.first().unwrap().text, "Keep me");
    assert_eq!(body.before.as_ref(), Some(&body.after));
    assert_eq!(local.before.as_ref(), Some(&local.after));
    assert_eq!(other.before.as_ref(), Some(&other.after));
}

#[test]
fn mixed_script_wrap_and_fallback_are_reported_without_rewriting_the_theme() {
    let bytes = deck(&title("Plan 计划"));
    let pin = pin(&bytes);
    let result = plan(pin, &bytes, request(pin), FONTS).unwrap();
    let impact = result.placeholders.first().unwrap();
    let [latin, chinese] = impact.text.runs.as_slice() else {
        panic!("expected two scripts")
    };
    assert_eq!(
        (latin.text.as_str(), latin.family.as_str()),
        ("Plan ", "Arial")
    );
    assert_eq!(
        (chinese.text.as_str(), chinese.family.as_str()),
        ("计划", "Microsoft YaHei")
    );
    assert_eq!(impact.after.fonts.east_asian, "Absent");
    assert!(impact.text.lines.len() > 1);
    assert!(impact.text.overflow);
    for code in [DiagnosticCode::MissingFont, DiagnosticCode::TextOverflow] {
        assert!(impact.text.diagnostics.iter().any(|d| d.code == code));
    }
    assert!(result
        .placeholders
        .last()
        .unwrap()
        .text
        .diagnostics
        .is_empty());
}

#[test]
fn rejects_wrong_tenant_node_version_and_source_bytes() {
    let bytes = deck(&title("Title"));
    let pin = pin(&bytes);
    for scope in [
        DeckScope {
            tenant_id: 22,
            ..pin.scope
        },
        DeckScope {
            deck_id: NodeId::new(22).unwrap(),
            ..pin.scope
        },
        DeckScope {
            source_version: VersionId::new(22).unwrap(),
            ..pin.scope
        },
    ] {
        let edit = TitleEdit {
            scope,
            ..request(pin)
        };
        assert_eq!(plan(pin, &bytes, edit, FONTS), Err(Error::WrongScope));
    }
    assert_eq!(
        plan(pin, b"changed", request(pin), FONTS),
        Err(Error::SourceMismatch)
    );
}

#[test]
fn refuses_rasterization_broken_bindings_and_non_title_targets() {
    for invalid in [
        "<p:pic/>".to_owned(),
        shape(2, "title", 1, "", ""),
        title("Original") + &shape(3, "title", 0, "", ""),
    ] {
        let bytes = deck(&invalid);
        let pin = pin(&bytes);
        assert_eq!(
            plan(pin, &bytes, request(pin), FONTS),
            Err(Error::InvalidDeck)
        );
    }
    let bytes = deck(&title("Title"));
    let pin = pin(&bytes);
    let edit = TitleEdit {
        title: PlaceholderId(1),
        ..request(pin)
    };
    assert_eq!(plan(pin, &bytes, edit, FONTS), Err(Error::InvalidTitle));
}

#[test]
fn refuses_a_bound_title_with_no_editable_text_body() {
    let shapes = r#"<p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/>
        <p:nvPr><p:ph type="title" idx="0"/></p:nvPr></p:nvSpPr><p:spPr/></p:sp>"#;
    let bytes = deck(shapes);
    let pin = pin(&bytes);
    assert_eq!(
        plan(pin, &bytes, request(pin), FONTS),
        Err(Error::ReapplyFailed)
    );
}

#[test]
fn bounds_text_catalog_names_and_geometry_before_layout() {
    let bytes = deck(&title(&"中".repeat(MAX_TEXT_BYTES)));
    let pin = pin(&bytes);
    let edit = request(pin);
    assert_eq!(plan(pin, &bytes, edit, FONTS), Err(Error::Limit));
    assert_eq!(plan(pin, &bytes, edit, &["A"; 257]), Err(Error::Limit));
    assert_eq!(plan(pin, &bytes, edit, &[" A"]), Err(Error::InvalidFont));
    assert_eq!(plan(pin, &bytes, edit, &[]), Err(Error::InvalidFont));
    let long = "a".repeat(129);
    assert_eq!(
        plan(
            pin,
            &bytes,
            TitleEdit {
                family: &long,
                ..edit
            },
            FONTS
        ),
        Err(Error::Limit)
    );
    for geometry in [Geometry::default(), Geometry::new(i64::MAX, 0, 1, 1)] {
        assert_eq!(
            plan(pin, &bytes, TitleEdit { geometry, ..edit }, FONTS),
            Err(Error::InvalidGeometry)
        );
    }
}
