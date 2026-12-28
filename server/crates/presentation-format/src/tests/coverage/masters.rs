//! Targeted coverage for D02 master/theme/layout inheritance, layout
//! placeholder extraction, typography catalogs, OOXML bridge error paths, and
//! document-level D02 mutators/resolvers.

use crate::archive::Entries;
use crate::master_layout::{resolve_font_availability, segment_script_runs, FontCatalog};
use crate::master_package::{
    extract_engine, reapply_layout, set_placeholder_geometry, set_theme_color,
    set_theme_font_family,
};
use crate::master_theme::{
    Background, ColorRef, ColorScheme, ColorTransform, DefaultTextStyles, DiagnosticCode,
    FontChoice, FontOverride, FontRole, FontScheme, FontScript, FontSet, FontSources, Geometry,
    InheritanceEngine, LayoutId, LayoutPlaceholder, MasterId, MasterPlaceholder, PlaceholderId,
    ResolutionSource, ResolvedColor, ResolvedFontSet, RgbColor, Slide, SlideElement, SlideLayout,
    SlideMaster, TextStyle, TextStyleSlot, Theme, ThemeColorSlot, ThemeId,
};
use crate::model::{parse_state, EditError, ObjectId, PlaceholderKind, PlaceholderRef, SlideId};
use crate::slide::layout_text_placeholders;
use crate::tests::coverage::helpers::{bytes_of, editable, set_text};
use crate::tests::fixture::{Fixture, LAYOUT_PART, MASTER_PART, THEME_PART};

const A_NS: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
const P_NS: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
const R_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const REL_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const RT_SLIDE_LAYOUT: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout";
const RT_SLIDE_MASTER: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster";
const RT_THEME: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme";

const SLIDE1_PART: &str = "ppt/slides/slide1.xml";
const SLIDE1_RELS_PART: &str = "ppt/slides/_rels/slide1.xml.rels";
const LAYOUT1_RELS_PART: &str = "ppt/slideLayouts/_rels/slideLayout1.xml.rels";
const MASTER1_RELS_PART: &str = "ppt/slideMasters/_rels/slideMaster1.xml.rels";
const LAYOUT2_PART: &str = "ppt/slideLayouts/slideLayout2.xml";
const LAYOUT2_RELS_PART: &str = "ppt/slideLayouts/_rels/slideLayout2.xml.rels";
const PRESENTATION_RELS_PART: &str = "ppt/_rels/presentation.xml.rels";

fn sample_color_scheme() -> ColorScheme {
    ColorScheme::from_array([
        RgbColor::new(0x00, 0x00, 0x00),
        RgbColor::new(0xFF, 0xFF, 0xFF),
        RgbColor::new(0x11, 0x22, 0x33),
        RgbColor::new(0xEE, 0xEE, 0xDD),
        RgbColor::new(0x44, 0x72, 0xC4),
        RgbColor::new(0xED, 0x7D, 0x31),
        RgbColor::new(0xA5, 0xA5, 0xA5),
        RgbColor::new(0xFF, 0xC0, 0x00),
        RgbColor::new(0x5B, 0x9B, 0xD5),
        RgbColor::new(0x70, 0xAD, 0x47),
        RgbColor::new(0x05, 0x63, 0xC1),
        RgbColor::new(0x95, 0x4F, 0x72),
    ])
}

fn sample_theme(id: ThemeId, name: &str) -> Theme {
    Theme::new(
        id,
        name,
        sample_color_scheme(),
        FontScheme::new(
            FontSet::new("Calibri", "Microsoft YaHei", "Arial"),
            FontSet::new("Calibri", "SimSun", "Tahoma"),
        ),
    )
}

fn set_xml(entries: &mut Entries, part: &str, xml: impl Into<String>) {
    entries.insert(part.to_owned(), xml.into().into_bytes());
}

fn placeholder_sp(id: u32, name: &str, ph_attrs: &str, sp_pr: &str, tx_body: &str) -> String {
    let ph = if ph_attrs.is_empty() {
        "<p:ph/>".to_owned()
    } else {
        format!("<p:ph {ph_attrs}/>")
    };
    format!(
        "<p:sp><p:nvSpPr><p:cNvPr id=\"{id}\" name=\"{name}\"/><p:cNvSpPr/><p:nvPr>{ph}</p:nvPr></p:nvSpPr>{sp_pr}{tx_body}</p:sp>"
    )
}

fn empty_tx_body() -> &'static str {
    "<p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:endParaRPr lang=\"en-US\"/></a:p></p:txBody>"
}

fn wrap_layout(name: &str, shapes: &str, extra: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<p:sldLayout xmlns:a=\"{A_NS}\" xmlns:r=\"{R_NS}\" xmlns:p=\"{P_NS}\">\
<p:cSld name=\"{name}\">{extra}<p:spTree>\
<p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>\
<p:grpSpPr/>{shapes}</p:spTree></p:cSld></p:sldLayout>"
    )
}

fn wrap_master(name: &str, shapes: &str, extra_c_sld: &str, after_c_sld: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<p:sldMaster xmlns:a=\"{A_NS}\" xmlns:r=\"{R_NS}\" xmlns:p=\"{P_NS}\">\
<p:cSld name=\"{name}\">{extra_c_sld}<p:spTree>\
<p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>\
<p:grpSpPr/>{shapes}</p:spTree></p:cSld>{after_c_sld}</p:sldMaster>"
    )
}

fn wrap_slide(shapes: &str, extra_c_sld: &str, clr_map_ovr: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<p:sld xmlns:a=\"{A_NS}\" xmlns:r=\"{R_NS}\" xmlns:p=\"{P_NS}\">\
<p:cSld>{extra_c_sld}<p:spTree>\
<p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>\
<p:grpSpPr/>{shapes}</p:spTree></p:cSld>{clr_map_ovr}</p:sld>"
    )
}

fn wrap_rels(items: &[(&str, &str, &str, Option<&str>)]) -> String {
    let mut body = String::new();
    for (id, kind, target, mode) in items {
        let mode_attr = mode
            .map(|m| format!(" TargetMode=\"{m}\""))
            .unwrap_or_default();
        body.push_str(&format!(
            "<Relationship Id=\"{id}\" Type=\"{kind}\" Target=\"{target}\"{mode_attr}/>"
        ));
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<Relationships xmlns=\"{REL_NS}\">{body}</Relationships>"
    )
}

fn build_theme_xml(name_attr: &str, clr_inner: &str, major: &str, minor: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<a:theme xmlns:a=\"{A_NS}\"{name_attr}>\
<a:themeElements>\
<a:clrScheme name=\"Test\">{clr_inner}</a:clrScheme>\
<a:fontScheme name=\"Test\"><a:majorFont>{major}</a:majorFont><a:minorFont>{minor}</a:minorFont></a:fontScheme>\
<a:fmtScheme name=\"Test\"/>\
</a:themeElements></a:theme>"
    )
}

fn standard_clr_scheme_xml() -> String {
    let mut out = String::new();
    for slot in ThemeColorSlot::ALL {
        out.push_str(&format!(
            "<a:{0}><a:srgbClr val=\"112233\"/></a:{0}>",
            slot.as_str()
        ));
    }
    out
}

fn first_slide_state(entries: &Entries) -> crate::model::SlideState {
    parse_state(entries)
        .expect("state parses")
        .slides
        .into_iter()
        .next()
        .expect("slide 1 exists")
}

// ---------------------------------------------------------------------------
// document.rs
// ---------------------------------------------------------------------------

#[test]
fn document_resolve_slide_element_maps_errors_and_mutators_noop() {
    let mut fixture = Fixture::standard();
    let slide1 = SlideId(crate::tests::fixture::SLIDE_IDS[0]);
    let mut doc = editable(bytes_of(&fixture));

    assert_eq!(
        doc.resolve_slide_element(SlideId(9999), ObjectId(2)),
        Err(EditError::UnknownSlide(SlideId(9999)))
    );
    assert_eq!(
        doc.resolve_slide_element(slide1, ObjectId(9999)),
        Err(EditError::UnknownObject {
            slide: slide1,
            object: ObjectId(9999),
        })
    );

    // No-op calls leave the document revision unchanged.
    let accent1 = doc
        .inheritance_engine()
        .expect("engine")
        .theme(ThemeId(1))
        .expect("theme 1")
        .color_scheme
        .accent1;
    let rev_before = doc.revision();
    doc.set_theme_color(THEME_PART, ThemeColorSlot::Accent1, accent1)
        .expect("same color succeeds as no-op");
    assert_eq!(doc.revision(), rev_before);

    let minor_latin = doc
        .inheritance_engine()
        .expect("engine")
        .theme(ThemeId(1))
        .expect("theme 1")
        .font_scheme
        .family(FontRole::Minor, FontScript::Latin)
        .to_owned();
    doc.set_theme_font_family(THEME_PART, FontRole::Minor, FontScript::Latin, &minor_latin)
        .expect("same font succeeds as no-op");
    assert_eq!(doc.revision(), rev_before);

    // Ensure layout has a placeholder we can set to the exact same geometry.
    let geom = Geometry::new(100, 200, 300, 400);
    set_text(&mut fixture, LAYOUT_PART, |xml| {
        xml.replace(
            "</p:spTree>",
            &format!(
                "{}</p:spTree>",
                placeholder_sp(
                    10,
                    "Title Placeholder",
                    "type=\"title\"",
                    &format!(
                        "<p:spPr><a:xfrm><a:off x=\"{}\" y=\"{}\"/><a:ext cx=\"{}\" cy=\"{}\"/></a:xfrm></p:spPr>",
                        geom.x, geom.y, geom.width, geom.height
                    ),
                    empty_tx_body()
                )
            ),
        )
    });
    let mut doc2 = editable(bytes_of(&fixture));
    let rev2 = doc2.revision();
    doc2.set_placeholder_geometry(
        LAYOUT_PART,
        PlaceholderRef::by_kind(PlaceholderKind::Title),
        geom,
    )
    .expect("same geometry succeeds as no-op");
    assert_eq!(doc2.revision(), rev2);
    // Changing calls also commit a new revision on all three mutators.
    doc2.set_theme_color(
        THEME_PART,
        ThemeColorSlot::Accent1,
        RgbColor::new(0xAA, 0xBB, 0xCC),
    )
    .expect("color change commits");
    doc2.set_theme_font_family(THEME_PART, FontRole::Minor, FontScript::Latin, "Inter")
        .expect("font change commits");
    doc2.set_placeholder_geometry(
        LAYOUT_PART,
        PlaceholderRef::by_kind(PlaceholderKind::Title),
        Geometry::new(101, 200, 300, 400),
    )
    .expect("geometry change commits");
    assert_eq!(doc2.revision(), rev2 + 3);

    // Also verify missing geometry on a slide element maps to InvalidEdit via fallback arm.
    set_text(&mut fixture, SLIDE1_PART, |xml| {
        xml.replace(
            "<a:xfrm><a:off x=\"838200\" y=\"457200\"/><a:ext cx=\"10515600\" cy=\"914400\"/></a:xfrm>",
            "",
        )
    });
    let doc3 = editable(bytes_of(&fixture));
    let err = doc3
        .resolve_slide_element(slide1, ObjectId(2))
        .expect_err("shape without xfrm/placeholder has no geometry");
    assert!(matches!(err, EditError::InvalidEdit(_)));
    assert!(err.to_string().contains("missing-geometry"));
}

// ---------------------------------------------------------------------------
// slide.rs
// ---------------------------------------------------------------------------

#[test]
fn layout_text_placeholders_covers_errors_skips_and_large_layouts() {
    let wrong_root = format!("<p:sld xmlns:p=\"{P_NS}\"><p:cSld><p:spTree/></p:cSld></p:sld>");
    assert!(layout_text_placeholders(&wrong_root).is_err());

    let missing_csld = format!("<p:sldLayout xmlns:p=\"{P_NS}\"/>");
    assert!(layout_text_placeholders(&missing_csld).is_err());

    let missing_sptree = format!("<p:sldLayout xmlns:p=\"{P_NS}\"><p:cSld/></p:sldLayout>");
    assert!(layout_text_placeholders(&missing_sptree).is_err());

    let mut shapes = String::new();
    // Non-p:sp child, ordinary p:sp without p:ph, non-text placeholder.
    shapes.push_str("<p:cxnSp/>");
    shapes.push_str(
        "<p:sp><p:nvSpPr><p:cNvPr id=\"2\" name=\"Box\"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/></p:sp>",
    );
    shapes.push_str(&placeholder_sp(
        3,
        "Pic",
        "type=\"pic\" idx=\"2\"",
        "<p:spPr/>",
        "",
    ));
    // Keep every valid binding past the old truncation point.
    for i in 0..1002u32 {
        shapes.push_str(&placeholder_sp(
            10 + i,
            &format!("Body {i}"),
            &format!("type=\"body\" idx=\"{i}\""),
            "<p:spPr/>",
            "",
        ));
    }
    let seeds = layout_text_placeholders(&wrap_layout("Large", &shapes, "")).expect("valid layout");
    assert_eq!(seeds.len(), 1_002);
    for (i, seed) in seeds.iter().enumerate() {
        assert_eq!(seed.idx, Some(i as u32));
        assert_eq!(seed.kind, Some(PlaceholderKind::Body));
    }
}

fn large_layout(count: u32) -> Fixture {
    let mut fixture = Fixture::standard();
    let mut shapes = String::new();
    for idx in 0..count {
        let props = if idx + 1 == count {
            r#"<p:spPr><a:xfrm><a:off x="11" y="22"/><a:ext cx="333" cy="444"/></a:xfrm></p:spPr>"#
        } else {
            "<p:spPr/>"
        };
        shapes.push_str(&placeholder_sp(
            idx + 2,
            &format!("Body {idx}"),
            &format!(r#"type="body" idx="{idx}""#),
            props,
            "",
        ));
    }
    fixture.set(LAYOUT_PART, wrap_layout("Large", &shapes, ""));
    fixture
}

#[test]
fn add_and_reapply_keep_every_large_layout_binding_across_reopen() {
    let fixture = large_layout(1_002);
    let mut deck = editable(fixture.bytes());
    let first = SlideId(256);
    let added = deck.add_slide().expect("materialize layout");
    deck.reapply_layout(first, LAYOUT_PART)
        .expect("fill missing placeholders");
    let state = deck.snapshot();
    assert_eq!(state.slides[0].shapes.len(), 1_005);
    assert_eq!(state.slides[4].shapes.len(), 1_002);
    for (slide, offset, first_id) in [(&state.slides[0], 3, 5), (&state.slides[4], 0, 2)] {
        for (idx, shape) in slide.shapes[offset..].iter().enumerate() {
            assert_eq!(shape.id, ObjectId(first_id + idx as u32));
            assert_eq!(
                shape.placeholder,
                Some(PlaceholderRef::exact(PlaceholderKind::Body, idx as u32))
            );
            assert!(shape.paragraphs[0].editable);
            assert_eq!(shape.paragraphs[0].text, "");
        }
    }
    let last = [
        (first, ObjectId(1_006), "Reapplied"),
        (added, ObjectId(1_003), "Added"),
    ];
    for (slide, id, text) in last {
        deck.set_paragraph_text(slide, id, 0, text)
            .expect("last binding editable");
    }
    let saved = deck.to_bytes().expect("save");
    let entries = crate::tests::unzip(&saved);
    assert_eq!(entries[LAYOUT_PART], fixture.entries[LAYOUT_PART]);
    let mut reopened = editable(saved.clone());
    let snapshot = reopened.snapshot();
    assert_eq!(snapshot, crate::tests::stable(deck.snapshot()));
    assert_eq!(
        snapshot.slides[0].shapes[0].paragraphs[0].text,
        "Quarterly Plan"
    );
    let engine = reopened.inheritance_engine().expect("read back bindings");
    for (slide, id, text) in last {
        let shape = snapshot
            .slides
            .iter()
            .find(|s| s.id == slide)
            .unwrap()
            .shapes
            .last()
            .unwrap();
        assert_eq!(shape.id, id);
        assert_eq!(shape.paragraphs[0].text, text);
        let resolved = engine.resolve_element(slide, id).expect("last geometry");
        assert_eq!(resolved.placeholder, Some(PlaceholderId(1_001)));
        assert_eq!(resolved.geometry, Geometry::new(11, 22, 333, 444));
        reopened
            .reapply_layout(slide, LAYOUT_PART)
            .expect("idempotent reapply");
    }
    assert_eq!(reopened.revision(), 0);
    assert_eq!(reopened.to_bytes().unwrap(), saved);
}

#[test]
fn expanded_placeholder_xml_overflow_preserves_all_parts_and_redo() {
    // Seven input elements per binding fit the reader budget. Even the
    // smaller reapply template needs thirteen elements per output shape.
    let fixture = large_layout(crate::ooxml::MAX_XML_NODES / 13 + 1);
    let bytes = crate::archive::write_editable(&fixture.entries).expect("admissible layout");
    let mut deck = editable(bytes.clone());
    let first = SlideId(256);
    deck.set_paragraph_text(first, ObjectId(2), 0, "Pending")
        .expect("edit");
    assert!(deck.undo());
    let pending = deck.snapshot();
    assert!(pending.can_redo);
    assert!(
        matches!(deck.add_slide(), Err(EditError::Integrity(detail)) if detail.contains("ppt/slides/slide5.xml"))
    );
    assert_eq!(deck.snapshot(), pending);
    assert!(
        matches!(deck.reapply_layout(first, LAYOUT_PART), Err(EditError::Integrity(detail)) if detail.contains(SLIDE1_PART))
    );
    assert_eq!(deck.snapshot(), pending);
    assert_eq!(deck.to_bytes().expect("unchanged archive"), bytes);
    assert!(deck.redo());
    assert_eq!(
        deck.snapshot().slides[0].shapes[0].paragraphs[0].text,
        "Pending"
    );
}

#[test]
fn defaulted_and_aliased_bindings_cannot_occupy_the_same_slot() {
    for alias in [r#"<p:ph idx="0"/>"#, r#"<p:ph type="ctrTitle" idx="0"/>"#] {
        let mut fixture = Fixture::placeholders();
        fixture.replace(SLIDE1_PART, r#"<p:ph type="title"/>"#, "<p:ph/>");
        fixture.replace(SLIDE1_PART, r#"<p:ph type="body" idx="1"/>"#, alias);
        let mut deck = editable(fixture.bytes());
        let before = deck.snapshot();
        assert!(
            matches!(deck.inheritance_engine(), Err(EditError::InvalidEdit(detail)) if detail.contains("duplicate-placeholder-id"))
        );
        assert!(
            matches!(deck.reapply_layout(SlideId(256), LAYOUT_PART), Err(EditError::InvalidEdit(detail)) if detail.contains("duplicate-placeholder-id"))
        );
        assert_eq!(deck.snapshot(), before);
        assert_eq!(crate::tests::entries_of(&deck), fixture.entries);
    }
    let mut fixture = Fixture::placeholders();
    fixture.replace(
        LAYOUT_PART,
        r#"<p:ph type="body" idx="1"/>"#,
        r#"<p:ph type="ctrTitle" idx="0"/>"#,
    );
    let mut deck = editable(fixture.bytes());
    assert!(
        matches!(deck.add_slide(), Err(EditError::InvalidEdit(detail)) if detail.contains("duplicate-placeholder-id"))
    );
    assert_eq!(deck.revision(), 0);
    assert_eq!(crate::tests::entries_of(&deck), fixture.entries);
}

// ---------------------------------------------------------------------------
// master_layout.rs
// ---------------------------------------------------------------------------

#[test]
fn font_catalog_and_availability_edge_cases() {
    let mut catalog = FontCatalog::new();
    assert!(catalog.is_empty());
    catalog.insert("Noto Sans");
    catalog.insert("Alpha Font");
    assert!(!catalog.is_empty());
    assert_eq!(
        catalog.families().collect::<Vec<_>>(),
        vec!["Alpha Font", "Noto Sans"]
    );

    // Preferred fallback absent from non-empty catalog selects lexicographically first.
    let catalog = catalog.with_fallback(FontScript::Latin, "Missing Preferred");
    assert_eq!(catalog.fallback_family(FontScript::Latin), "Alpha Font");

    let fonts = ResolvedFontSet {
        latin: "MissingRequested".to_owned(),
        east_asian: "Alpha Font".to_owned(),
        complex_script: "Noto Sans".to_owned(),
    };
    let (resolved, diags) = resolve_font_availability(&fonts, &catalog).expect("valid fallback");
    assert_eq!(resolved.latin, "Alpha Font");
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].code, DiagnosticCode::MissingFont);

    // Empty catalog + invalid fallback produces InvalidFont diagnostic.
    let bad_catalog = FontCatalog::new().with_fallback(FontScript::Latin, "Bad\nFallback");
    let err = resolve_font_availability(&fonts, &bad_catalog).expect_err("invalid fallback");
    assert_eq!(err.code, DiagnosticCode::InvalidFont);
    assert!(err.detail.contains("fallback"));

    // Script segmentation edge cases: empty, neutral-only, multi-script.
    assert!(segment_script_runs("", &resolved).is_empty());
    let neutral = segment_script_runs("123 !?", &resolved);
    assert_eq!(neutral.len(), 1);
    assert_eq!(neutral[0].script, FontScript::Latin);
    let mixed = segment_script_runs("Hi 世界", &resolved);
    assert_eq!(mixed.len(), 2);
    assert_eq!(mixed[0].script, FontScript::Latin);
    assert_eq!(mixed[1].script, FontScript::EastAsian);
}

// ---------------------------------------------------------------------------
// master_theme.rs
// ---------------------------------------------------------------------------

#[test]
fn master_theme_ids_codes_colors_fonts_builders_and_validation() {
    assert_eq!(ThemeId(7).get(), 7);
    assert_eq!(MasterId(8).get(), 8);
    assert_eq!(LayoutId(9).get(), 9);
    assert_eq!(PlaceholderId(10).get(), 10);

    let all_codes = [
        DiagnosticCode::UnknownTheme,
        DiagnosticCode::UnknownMaster,
        DiagnosticCode::UnknownLayout,
        DiagnosticCode::UnknownSlide,
        DiagnosticCode::UnknownElement,
        DiagnosticCode::DuplicateTheme,
        DiagnosticCode::DuplicateMaster,
        DiagnosticCode::DuplicateLayout,
        DiagnosticCode::DuplicateSlide,
        DiagnosticCode::DuplicatePlaceholderId,
        DiagnosticCode::DuplicateElementId,
        DiagnosticCode::BrokenMasterTheme,
        DiagnosticCode::BrokenLayoutMaster,
        DiagnosticCode::BrokenSlideLayout,
        DiagnosticCode::UnresolvedLayoutPlaceholder,
        DiagnosticCode::UnresolvedPlaceholder,
        DiagnosticCode::AmbiguousPlaceholderBinding,
        DiagnosticCode::PlaceholderKindMismatch,
        DiagnosticCode::MissingGeometry,
        DiagnosticCode::InvalidGeometry,
        DiagnosticCode::InvalidColor,
        DiagnosticCode::InvalidFont,
        DiagnosticCode::MissingFont,
        DiagnosticCode::TextOverflow,
        DiagnosticCode::InvalidTextStyle,
        DiagnosticCode::InvalidTheme,
    ];
    for code in all_codes {
        assert!(!code.as_str().is_empty());
        assert_eq!(code.to_string(), code.as_str());
    }

    let rgb = RgbColor::new(0x12, 0xAB, 0xCD);
    let resolved: ResolvedColor = rgb.into();
    assert!(resolved.is_opaque());
    assert_eq!(resolved.to_hex_rgb(), "12ABCD");

    let mut scheme = sample_color_scheme();
    for (idx, slot) in ThemeColorSlot::ALL.iter().enumerate() {
        let name = slot.as_str();
        assert_eq!(ThemeColorSlot::parse(name), Some(*slot));
        assert_eq!(slot.to_string(), name);
        let c = RgbColor::new(idx as u8, 0x20, 0x30);
        scheme.set(*slot, c);
        assert_eq!(scheme.get(*slot), c);
    }
    assert_eq!(ThemeColorSlot::parse("not-a-slot"), None);

    let mut font_scheme = sample_theme(ThemeId(1), "T").font_scheme;
    for role in [FontRole::Major, FontRole::Minor] {
        font_scheme.font_set_mut(role).latin = format!("{}-Latin", role.as_str());
        assert_eq!(
            font_scheme.family(role, FontScript::Latin),
            format!("{}-Latin", role.as_str())
        );
    }

    let overrides = FontOverride::new()
        .with_latin(FontChoice::named("Inter"))
        .with_east_asian(FontChoice::named("Noto Sans CJK"))
        .with_complex_script(FontChoice::named("Tahoma"));
    assert_eq!(
        overrides.get(FontScript::Latin),
        Some(&FontChoice::named("Inter"))
    );
    assert_eq!(
        overrides.get(FontScript::EastAsian),
        Some(&FontChoice::named("Noto Sans CJK"))
    );
    assert_eq!(
        overrides.get(FontScript::ComplexScript),
        Some(&FontChoice::named("Tahoma"))
    );

    let valid_theme = sample_theme(ThemeId(1), "Valid");
    assert_eq!(
        valid_theme.font_family(FontRole::Major, FontScript::Latin),
        Ok("Calibri")
    );
    let mut bad_theme = sample_theme(ThemeId(1), "Bad");
    bad_theme.font_scheme.major.latin = " ".to_owned();
    let err = bad_theme
        .font_family(FontRole::Major, FontScript::Latin)
        .expect_err("whitespace-only family invalid");
    assert_eq!(err.code, DiagnosticCode::InvalidFont);

    let mut defaults = DefaultTextStyles::new();
    for slot in [
        TextStyleSlot::Title,
        TextStyleSlot::Body,
        TextStyleSlot::Other,
    ] {
        defaults.get_mut(slot).size_hundredths_pt = Some(2400);
        assert_eq!(defaults.get(slot).size_hundredths_pt, Some(2400));
    }

    let style = TextStyle::new()
        .with_font_overrides(overrides.clone())
        .with_color(ColorRef::rgb(1, 2, 3))
        .with_size_hundredths_pt(1800)
        .with_bold(true)
        .with_italic(false);
    assert_eq!(
        style.font_for_script(FontScript::EastAsian),
        Some(&FontChoice::named("Noto Sans CJK"))
    );

    let bg: Background = ColorRef::rgb(10, 20, 30).into();
    assert_eq!(bg, Background::solid(ColorRef::rgb(10, 20, 30)));

    let all_sources = [
        ResolutionSource::Slide,
        ResolutionSource::SlideElement,
        ResolutionSource::Layout,
        ResolutionSource::LayoutPlaceholder,
        ResolutionSource::Master,
        ResolutionSource::MasterPlaceholder,
        ResolutionSource::MasterDefaultStyle,
        ResolutionSource::ThemeDefault,
        ResolutionSource::Default,
    ];
    for source in all_sources {
        assert!(!source.as_str().is_empty());
        let uniform = FontSources::uniform(source);
        for script in FontScript::ALL {
            assert_eq!(uniform.get(script), source);
        }
    }

    let mp = MasterPlaceholder::new(
        PlaceholderId(0),
        PlaceholderKind::Title,
        Geometry::new(0, 0, 100, 100),
    )
    .with_hidden(true)
    .with_text_style(style.clone());
    assert_eq!(mp.hidden, Some(true));
    let lp = LayoutPlaceholder::new(PlaceholderId(0), PlaceholderKind::Title)
        .with_hidden(false)
        .with_text_style(style);
    assert_eq!(lp.hidden, Some(false));

    let el = SlideElement::new(ObjectId(5), "E")
        .with_font_overrides(overrides)
        .with_latin_font(FontChoice::named("A"))
        .with_east_asian_font(FontChoice::named("B"))
        .with_complex_script_font(FontChoice::named("C"))
        .with_hidden(true);
    assert_eq!(el.hidden, Some(true));
    assert_eq!(
        el.text_style.font_for_script(FontScript::Latin),
        Some(&FontChoice::named("A"))
    );
    assert_eq!(
        el.text_style.font_for_script(FontScript::EastAsian),
        Some(&FontChoice::named("B"))
    );
    assert_eq!(
        el.text_style.font_for_script(FontScript::ComplexScript),
        Some(&FontChoice::named("C"))
    );
}

#[test]
fn master_theme_engine_error_branches() {
    let mut engine = InheritanceEngine::new();
    let mut invalid_theme = sample_theme(ThemeId(1), "");
    let err = engine
        .insert_theme(invalid_theme.clone())
        .expect_err("empty theme name rejected");
    assert_eq!(err.code, DiagnosticCode::InvalidTheme);

    invalid_theme.font_scheme.major.latin = "\x07".to_owned();
    assert_eq!(
        engine
            .insert_theme(invalid_theme.clone())
            .expect_err("control char font rejected")
            .code,
        DiagnosticCode::InvalidFont
    );

    engine
        .insert_theme(sample_theme(ThemeId(1), "Good"))
        .expect("insert valid theme");
    let err = engine
        .replace_theme(sample_theme(ThemeId(1), ""))
        .expect_err("replace with invalid theme rejected");
    assert_eq!(err.code, DiagnosticCode::InvalidTheme);

    // Build valid hierarchy then mutate via slide_mut/layout_mut/master_mut to hit
    // resolve_geometry_chain and resolve_layout_placeholder_binding error paths.
    let master = SlideMaster::new(MasterId(1), "M", ThemeId(1))
        .with_placeholder(
            MasterPlaceholder::new(
                PlaceholderId(0),
                PlaceholderKind::Title,
                Geometry::new(0, 0, 1000, 1000),
            )
            .with_text_style(TextStyle::new().with_size_hundredths_pt(3000)),
        )
        .with_placeholder(MasterPlaceholder::new(
            PlaceholderId(1),
            PlaceholderKind::Body,
            Geometry::new(0, 1000, 1000, 1000),
        ));
    engine.insert_master(master).expect("insert master");
    let layout = SlideLayout::new(LayoutId(1), "L", MasterId(1))
        .with_placeholder(LayoutPlaceholder::new(
            PlaceholderId(0),
            PlaceholderKind::Title,
        ))
        .with_placeholder(LayoutPlaceholder::new(
            PlaceholderId(1),
            PlaceholderKind::Body,
        ));
    engine.insert_layout(layout).expect("insert layout");
    let slide = Slide::new(SlideId(1), "S", LayoutId(1))
        .with_element(
            SlideElement::new(ObjectId(2), "Title")
                .with_placeholder(PlaceholderRef::exact(PlaceholderKind::Title, 0)),
        )
        .with_element(
            SlideElement::new(ObjectId(3), "Body")
                .with_placeholder(PlaceholderRef::by_kind(PlaceholderKind::Body)),
        );
    engine.insert_slide(slide).expect("insert slide");

    // MasterPlaceholder size cascade path (3000pt/100).
    let title_resolved = engine
        .resolve_element(SlideId(1), ObjectId(2))
        .expect("title resolves");
    assert_eq!(title_resolved.size_hundredths_pt, Some(3000));
    assert_eq!(
        title_resolved.size_source,
        ResolutionSource::MasterPlaceholder
    );

    // Invalid named font on element triggers validate_named_font error path.
    engine.slide_mut(SlideId(1)).expect("slide").elements[0]
        .text_style
        .font_overrides
        .latin = Some(FontChoice::named("A".repeat(129)));
    assert_eq!(
        engine
            .resolve_element(SlideId(1), ObjectId(2))
            .expect_err("overlong font")
            .code,
        DiagnosticCode::InvalidFont
    );
    engine.slide_mut(SlideId(1)).expect("slide").elements[0]
        .text_style
        .font_overrides
        .latin = None;

    // Invalid element geometry.
    engine.slide_mut(SlideId(1)).expect("slide").elements[0].geometry =
        Some(Geometry::new(0, 0, -1, 10));
    assert_eq!(
        engine
            .resolve_element(SlideId(1), ObjectId(2))
            .expect_err("negative element width")
            .code,
        DiagnosticCode::InvalidGeometry
    );
    engine.slide_mut(SlideId(1)).expect("slide").elements[0].geometry = None;

    // Invalid layout placeholder geometry.
    engine.layout_mut(LayoutId(1)).expect("layout").placeholders[0].geometry =
        Some(Geometry::new(0, 0, 10, -5));
    assert_eq!(
        engine
            .resolve_element(SlideId(1), ObjectId(2))
            .expect_err("negative layout height")
            .code,
        DiagnosticCode::InvalidGeometry
    );
    engine.layout_mut(LayoutId(1)).expect("layout").placeholders[0].geometry = None;

    // Invalid master placeholder geometry.
    engine.master_mut(MasterId(1)).expect("master").placeholders[0].geometry =
        Geometry::new(0, 0, -2, 5);
    assert_eq!(
        engine
            .resolve_element(SlideId(1), ObjectId(2))
            .expect_err("negative master width")
            .code,
        DiagnosticCode::InvalidGeometry
    );
    engine.master_mut(MasterId(1)).expect("master").placeholders[0].geometry =
        Geometry::new(0, 0, 1000, 1000);

    // Duplicate placeholder id hit via by_kind binding.
    engine
        .layout_mut(LayoutId(1))
        .expect("layout")
        .placeholders
        .push(LayoutPlaceholder::new(
            PlaceholderId(1),
            PlaceholderKind::Body,
        ));
    assert_eq!(
        engine
            .resolve_element(SlideId(1), ObjectId(3))
            .expect_err("duplicate layout placeholder id")
            .code,
        DiagnosticCode::DuplicatePlaceholderId
    );

    // Empty placeholder binding (neither idx nor kind).
    engine.slide_mut(SlideId(1)).expect("slide").elements[1].placeholder = Some(PlaceholderRef {
        kind: None,
        idx: None,
    });
    assert_eq!(
        engine
            .resolve_element(SlideId(1), ObjectId(3))
            .expect_err("empty placeholder binding")
            .code,
        DiagnosticCode::UnresolvedPlaceholder
    );
    let _ = ColorTransform::Tint(100_000);
}

// ---------------------------------------------------------------------------
// master_package.rs
// ---------------------------------------------------------------------------

#[test]
fn master_package_rels_and_target_validation_errors() {
    let base = Fixture::standard().entries;

    // Bad relationship targets in presentation.xml.rels.
    for target in [
        "",
        "theme\\theme1.xml",
        "//theme1.xml",
        "../../../../escape.xml",
        ".",
    ] {
        let mut entries = base.clone();
        set_xml(
            &mut entries,
            PRESENTATION_RELS_PART,
            wrap_rels(&[("rId1", RT_THEME, target, None)]),
        );
        assert!(
            extract_engine(&entries).is_err(),
            "expected error for target {target:?}"
        );
    }

    // Wrong root element in rels part.
    let mut entries = base.clone();
    set_xml(&mut entries, PRESENTATION_RELS_PART, "<NotRels/>");
    assert!(extract_engine(&entries).is_err());

    // Ignored children, missing attrs, external target, and leading `/` absolute target.
    let mut entries = base.clone();
    let extra_rels = format!(
        "<Other/>\
<Relationship Type=\"{RT_THEME}\" Target=\"/ppt/theme/theme1.xml\"/>\
<Relationship Id=\"rExtra1\" Target=\"/ppt/theme/theme1.xml\"/>\
<Relationship Id=\"rExtra2\" Type=\"{RT_THEME}\"/>\
<Relationship Id=\"rExtra3\" Type=\"{RT_THEME}\" Target=\"https://example.invalid\" TargetMode=\"External\"/>\
<Relationship Id=\"rExtra4\" Type=\"{RT_THEME}\" Target=\"/ppt/theme/theme1.xml\"/>\
</Relationships>"
    );
    let orig_rels = String::from_utf8(entries[MASTER1_RELS_PART].clone()).expect("orig rels utf8");
    set_xml(
        &mut entries,
        MASTER1_RELS_PART,
        orig_rels.replace("</Relationships>", &extra_rels),
    );
    // Extra non-Relationship element is rejected by package admission.
    let err = extract_engine(&entries).expect_err("extra rels element rejected by admission");
    assert!(err.to_string().contains("outside the slice"));

    // Missing theme rel & unexpected theme target on master.
    let mut entries = base.clone();
    set_xml(&mut entries, MASTER1_RELS_PART, wrap_rels(&[]));
    assert!(extract_engine(&entries).is_err());
    let mut entries = base.clone();
    set_xml(
        &mut entries,
        MASTER1_RELS_PART,
        wrap_rels(&[("rId1", RT_THEME, "../theme/custom.xml", None)]),
    );
    assert!(extract_engine(&entries).is_err());

    // Missing master rel & unexpected master target on layout.
    let mut entries = base.clone();
    set_xml(&mut entries, LAYOUT1_RELS_PART, wrap_rels(&[]));
    assert!(extract_engine(&entries).is_err());
    let mut entries = base.clone();
    set_xml(
        &mut entries,
        LAYOUT1_RELS_PART,
        wrap_rels(&[("rId1", RT_SLIDE_MASTER, "../slideMasters/other.xml", None)]),
    );
    assert!(extract_engine(&entries).is_err());

    // Missing layout rel & unexpected layout target on slide.
    let mut entries = base.clone();
    set_xml(&mut entries, SLIDE1_RELS_PART, wrap_rels(&[]));
    assert!(extract_engine(&entries).is_err());
    let mut entries = base.clone();
    set_xml(
        &mut entries,
        SLIDE1_RELS_PART,
        wrap_rels(&[("rId1", RT_SLIDE_LAYOUT, "../slideLayouts/other.xml", None)]),
    );
    assert!(extract_engine(&entries).is_err());
}

#[test]
fn master_package_theme_parsing_and_mutator_errors() {
    let base = Fixture::standard().entries;
    let clr = standard_clr_scheme_xml();
    let fonts = "<a:latin typeface=\"Calibri\"/>";

    // Wrong root element.
    let mut entries = base.clone();
    set_xml(
        &mut entries,
        THEME_PART,
        format!("<a:other xmlns:a=\"{A_NS}\"/>"),
    );
    assert!(extract_engine(&entries).is_err());

    // Missing themeElements / clrScheme / slot / empty slot / schemeClr slot / transform slot.
    let bad_themes = [
        format!("<a:theme xmlns:a=\"{A_NS}\"/>"),
        format!("<a:theme xmlns:a=\"{A_NS}\"><a:themeElements/></a:theme>"),
        build_theme_xml("", "", fonts, fonts),
        build_theme_xml(
            "",
            &clr.replace("<a:dk1><a:srgbClr val=\"112233\"/></a:dk1>", "<a:dk1/>"),
            fonts,
            fonts,
        ),
        build_theme_xml(
            "",
            &clr.replace(
                "<a:dk1><a:srgbClr val=\"112233\"/></a:dk1>",
                "<a:dk1><a:schemeClr val=\"lt1\"/></a:dk1>",
            ),
            fonts,
            fonts,
        ),
        build_theme_xml(
            "",
            &clr.replace(
                "<a:dk1><a:srgbClr val=\"112233\"/></a:dk1>",
                "<a:dk1><a:srgbClr val=\"112233\"><a:tint val=\"50000\"/></a:srgbClr></a:dk1>",
            ),
            fonts,
            fonts,
        ),
        format!(
            "<a:theme xmlns:a=\"{A_NS}\"><a:themeElements><a:clrScheme>{clr}</a:clrScheme></a:themeElements></a:theme>"
        ),
        format!(
            "<a:theme xmlns:a=\"{A_NS}\"><a:themeElements><a:clrScheme>{clr}</a:clrScheme><a:fontScheme><a:minorFont>{fonts}</a:minorFont></a:fontScheme></a:themeElements></a:theme>"
        ),
        format!(
            "<a:theme xmlns:a=\"{A_NS}\"><a:themeElements><a:clrScheme>{clr}</a:clrScheme><a:fontScheme><a:majorFont>{fonts}</a:majorFont></a:fontScheme></a:themeElements></a:theme>"
        ),
    ];
    for xml in bad_themes {
        let mut entries = base.clone();
        set_xml(&mut entries, THEME_PART, xml);
        assert!(extract_engine(&entries).is_err());
    }

    // Invalid theme name falls back to "Theme 1"; missing ea/cs falls back to latin;
    // sysClr with lastClr parses as RGB.
    let mut entries = base.clone();
    set_xml(
        &mut entries,
        THEME_PART,
        build_theme_xml(
            " name=\" bad \"",
            &clr.replace(
                "<a:dk1><a:srgbClr val=\"112233\"/></a:dk1>",
                "<a:dk1><a:sysClr val=\"windowText\" lastClr=\"0A0B0C\"/></a:dk1>",
            ),
            "<a:latin typeface=\"Inter\"/>",
            "<a:latin typeface=\"\"/>",
        ),
    );
    let engine = extract_engine(&entries).expect("theme fallback parses");
    let theme = engine.theme(ThemeId(1)).expect("theme 1");
    assert_eq!(theme.name, "Theme 1");
    assert_eq!(theme.color_scheme.dk1, RgbColor::new(0x0A, 0x0B, 0x0C));
    assert_eq!(theme.font_scheme.major.east_asian, "Inter");
    assert_eq!(theme.font_scheme.minor.latin, "Calibri");

    // set_theme_color error branches.
    let mut entries = base.clone();
    assert!(set_theme_color(
        &mut entries,
        "ppt/slides/slide1.xml",
        ThemeColorSlot::Accent1,
        RgbColor::BLACK
    )
    .is_err());
    set_xml(
        &mut entries,
        THEME_PART,
        format!("<a:theme xmlns:a=\"{A_NS}\"/>"),
    );
    assert!(set_theme_color(
        &mut entries,
        THEME_PART,
        ThemeColorSlot::Accent1,
        RgbColor::BLACK
    )
    .is_err());
    set_xml(
        &mut entries,
        THEME_PART,
        format!("<a:theme xmlns:a=\"{A_NS}\"><a:themeElements/></a:theme>"),
    );
    assert!(set_theme_color(
        &mut entries,
        THEME_PART,
        ThemeColorSlot::Accent1,
        RgbColor::BLACK
    )
    .is_err());
    set_xml(
        &mut entries,
        THEME_PART,
        build_theme_xml("", "", fonts, fonts),
    );
    assert!(set_theme_color(
        &mut entries,
        THEME_PART,
        ThemeColorSlot::Accent1,
        RgbColor::BLACK
    )
    .is_err());

    // set_theme_font_family error & insert/append branches.
    let mut entries = base.clone();
    assert!(set_theme_font_family(
        &mut entries,
        "ppt/slides/slide1.xml",
        FontRole::Major,
        FontScript::Latin,
        "Inter"
    )
    .is_err());
    assert!(set_theme_font_family(
        &mut entries,
        THEME_PART,
        FontRole::Major,
        FontScript::Latin,
        ""
    )
    .is_err());
    // Missing typeface attribute inserts it.
    set_xml(
        &mut entries,
        THEME_PART,
        build_theme_xml("", &clr, "<a:latin/>", "<a:latin typeface=\"Calibri\"/>"),
    );
    assert!(set_theme_font_family(
        &mut entries,
        THEME_PART,
        FontRole::Major,
        FontScript::Latin,
        "Inter"
    )
    .expect("inserts typeface attr"));
    // Missing <a:ea> / <a:cs> appends child element.
    assert!(set_theme_font_family(
        &mut entries,
        THEME_PART,
        FontRole::Major,
        FontScript::EastAsian,
        "SimSun"
    )
    .expect("appends ea element"));
    assert!(set_theme_font_family(
        &mut entries,
        THEME_PART,
        FontRole::Minor,
        FontScript::ComplexScript,
        "Tahoma"
    )
    .expect("appends cs element"));
    let theme_after = extract_engine(&entries)
        .expect("engine")
        .theme(ThemeId(1))
        .expect("theme")
        .clone();
    assert_eq!(theme_after.font_scheme.major.latin, "Inter");
    assert_eq!(theme_after.font_scheme.major.east_asian, "SimSun");
    assert_eq!(theme_after.font_scheme.minor.complex_script, "Tahoma");
    // Missing themeElements / fontScheme / majorFont errors.
    for bad in [
        format!("<a:theme xmlns:a=\"{A_NS}\"/>"),
        format!("<a:theme xmlns:a=\"{A_NS}\"><a:themeElements/></a:theme>"),
        format!("<a:theme xmlns:a=\"{A_NS}\"><a:themeElements><a:fontScheme/></a:themeElements></a:theme>"),
    ] {
        set_xml(&mut entries, THEME_PART, bad);
        assert!(set_theme_font_family(
            &mut entries,
            THEME_PART,
            FontRole::Major,
            FontScript::Latin,
            "Inter"
        )
        .is_err());
    }
}

#[test]
fn master_package_colors_styles_geometry_and_backgrounds() {
    let base = Fixture::standard().entries;

    // Color map, transforms, sysClr, bool attrs, typefaces, lstStyle, bgRef/bgPr.
    let mut entries = base.clone();
    let master_clr_map = "<p:clrMap bg1=\"lt1\" tx1=\"dk1\" bg2=\"lt2\" tx2=\"dk2\" accent1=\"accent2\" accent2=\"accent1\" accent3=\"accent3\" accent4=\"accent4\" accent5=\"accent5\" accent6=\"accent6\" hlink=\"hlink\" folHlink=\"folHlink\"/>";
    let tx_styles = "<p:txStyles>\
<p:titleStyle><a:lvl1pPr><a:defRPr sz=\"2800\" b=\"true\" i=\"off\"><a:solidFill><a:schemeClr val=\"accent1\"><a:tint val=\"80000\"/><a:shade val=\"90000\"/><a:alpha val=\"50000\"/><a:alphaMod val=\"80000\"/></a:schemeClr></a:solidFill><a:latin typeface=\"+mj-lt\"/><a:ea typeface=\"+mj-ea\"/><a:cs typeface=\"+mj-cs\"/></a:defRPr></a:lvl1pPr></p:titleStyle>\
<p:bodyStyle><a:lvl1pPr/></p:bodyStyle>\
<p:otherStyle/>\
</p:txStyles>";
    let bg_ref = "<p:bg><p:bgRef idx=\"1001\"><a:schemeClr val=\"bg1\"/></p:bgRef></p:bg>";
    set_xml(
        &mut entries,
        MASTER_PART,
        wrap_master(
            "Styled Master",
            &placeholder_sp(
                2,
                "Title",
                "type=\"title\"",
                "<p:spPr><a:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"1000\" cy=\"500\"/></a:xfrm></p:spPr>",
                "<p:txBody><a:bodyPr/><a:lstStyle><a:lvl1pPr><a:defRPr sz=\"0\" b=\"on\" i=\"false\"><a:solidFill><a:sysClr lastClr=\"123456\"/></a:solidFill><a:latin typeface=\"CustomFace\"/></a:defRPr></a:lvl1pPr></a:lstStyle><a:p/></p:txBody>",
            ),
            bg_ref,
            &format!("{master_clr_map}{tx_styles}"),
        ),
    );
    let layout_bg_pr =
        "<p:bg><p:bgPr><a:solidFill><a:schemeClr val=\"tx2\"/></a:solidFill></p:bgPr></p:bg>";
    set_xml(
        &mut entries,
        LAYOUT_PART,
        wrap_layout(
            "Styled Layout",
            &format!(
                "<p:cxnSp/>{}{}",
                "<p:sp><p:nvSpPr><p:cNvPr id=\"99\" name=\"Plain\"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/></p:sp>",
                placeholder_sp(3, "NonText", "type=\"pic\"", "<p:spPr/>", empty_tx_body())
            ),
            layout_bg_pr,
        ),
    );
    let engine = extract_engine(&entries).expect("styled package parses");
    let master = engine.master(MasterId(1)).expect("master 1");
    assert!(master.background.is_some());
    assert_eq!(master.default_text_styles.title.bold, Some(true));
    assert_eq!(master.default_text_styles.title.italic, Some(false));
    assert_eq!(
        master.default_text_styles.title.size_hundredths_pt,
        Some(2800)
    );
    assert_eq!(
        master
            .default_text_styles
            .title
            .color
            .as_ref()
            .expect("color")
            .transforms
            .len(),
        4
    );
    let layout = engine.layout(LayoutId(1)).expect("layout 1");
    assert!(layout.background.is_some());

    // Invalid color transform cases (missing val, non-integer, > 100000) & bad hex.
    for bad_fill in [
        "<a:solidFill><a:srgbClr val=\"ZZZZZZ\"/></a:solidFill>",
        "<a:solidFill><a:sysClr lastClr=\"ZZZZZZ\"/></a:solidFill>",
        "<a:solidFill><a:srgbClr val=\"112233\"><a:tint/></a:srgbClr></a:solidFill>",
        "<a:solidFill><a:srgbClr val=\"112233\"><a:tint val=\"abc\"/></a:srgbClr></a:solidFill>",
        "<a:solidFill><a:srgbClr val=\"112233\"><a:tint val=\"100001\"/></a:srgbClr></a:solidFill>",
    ] {
        let mut bad = base.clone();
        set_xml(
            &mut bad,
            LAYOUT_PART,
            wrap_layout(
                "BadColor",
                "",
                &format!("<p:bg><p:bgPr>{bad_fill}</p:bgPr></p:bg>"),
            ),
        );
        assert!(
            extract_engine(&bad).is_err(),
            "expected error for {bad_fill}"
        );
    }

    // Harmless/empty color nodes (empty solidFill, non-a ns, unknown color, no val, unknown schemeClr, unknown transform).
    let mut benign = base.clone();
    set_xml(
        &mut benign,
        LAYOUT_PART,
        wrap_layout(
            "BenignColor",
            &placeholder_sp(
                2,
                "T",
                "type=\"title\"",
                "<p:spPr/>",
                "<p:txBody><a:bodyPr/><a:lstStyle><a:lvl1pPr><a:defRPr>\
<a:solidFill><a:prstClr val=\"red\"/></a:solidFill>\
<a:latin typeface=\"+mj-xx\"/></a:defRPr></a:lvl1pPr></a:lstStyle><a:p/></p:txBody>",
            ),
            "<p:bg><p:bgPr><a:solidFill><a:srgbClr val=\"112233\"><a:lumMod val=\"50000\"/><p:foo/></a:srgbClr></a:solidFill></p:bgPr></p:bg>",
        ),
    );
    assert!(extract_engine(&benign).is_ok());

    for benign_fill in [
        "<a:solidFill/>",
        "<a:solidFill><p:other/></a:solidFill>",
        "<a:solidFill><a:srgbClr/></a:solidFill>",
        "<a:solidFill><a:schemeClr/></a:solidFill>",
        "<a:solidFill><a:schemeClr val=\"bogus\"/></a:solidFill>",
        "<a:solidFill><a:sysClr/></a:solidFill>",
    ] {
        let mut entries = base.clone();
        set_xml(
            &mut entries,
            LAYOUT_PART,
            wrap_layout(
                "BenignFill",
                "",
                &format!("<p:bg><p:bgPr>{benign_fill}</p:bgPr></p:bg>"),
            ),
        );
        assert!(
            extract_engine(&entries).is_ok(),
            "unexpected err for {benign_fill}"
        );
    }

    // Partial/invalid geometry attributes on shape.
    let mut bad_geom = base.clone();
    set_xml(
        &mut bad_geom,
        LAYOUT_PART,
        wrap_layout(
            "BadGeom",
            &placeholder_sp(
                2,
                "T",
                "type=\"title\"",
                "<p:spPr><a:xfrm><a:off x=\"bad\" y=\"0\"/><a:ext cx=\"10\" cy=\"10\"/></a:xfrm></p:spPr>",
                empty_tx_body(),
            ),
            "",
        ),
    );
    assert!(extract_engine(&bad_geom).is_err());

    // Slide elements missing nvSpPr/cNvPr or bad cNvPr id are rejected cleanly.
    let mut bad_slide = base.clone();
    set_xml(
        &mut bad_slide,
        SLIDE1_PART,
        wrap_slide(
            "<p:sp><p:nvSpPr><p:cNvPr id=\"abc\" name=\"Bad\"/></p:nvSpPr><p:spPr/></p:sp>",
            "",
            "",
        ),
    );
    assert!(extract_engine(&bad_slide).is_err());

    let mut sparse_slide = base.clone();
    set_xml(
        &mut sparse_slide,
        SLIDE1_PART,
        wrap_slide("<p:cxnSp/><p:sp/><p:sp><p:nvSpPr/></p:sp>", "", ""),
    );
    assert!(extract_engine(&sparse_slide).is_err());

    // Empty <p:bg/> and master/layout missing spTree parse cleanly with None/empty defaults.
    let mut empty_bg = base.clone();
    set_xml(
        &mut empty_bg,
        LAYOUT_PART,
        wrap_layout("EmptyBg", "", "<p:bg><p:bgPr/></p:bg>"),
    );
    assert!(extract_engine(&empty_bg)
        .expect("empty bg parses")
        .layout(LayoutId(1))
        .expect("layout 1")
        .background
        .is_none());
    set_xml(
        &mut empty_bg,
        MASTER_PART,
        format!("<p:sldMaster xmlns:a=\"{A_NS}\" xmlns:r=\"{R_NS}\" xmlns:p=\"{P_NS}\"/>"),
    );
    assert!(extract_engine(&empty_bg).is_ok());

    // Duplicate placeholder ids on master and layout are rejected.
    let mut dup_master = base.clone();
    set_xml(
        &mut dup_master,
        MASTER_PART,
        wrap_master(
            "DupMaster",
            &format!(
                "{}{}",
                placeholder_sp(
                    2,
                    "T1",
                    "type=\"title\" idx=\"0\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
                placeholder_sp(
                    3,
                    "T2",
                    "type=\"title\" idx=\"0\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
            ),
            "",
            "",
        ),
    );
    assert!(extract_engine(&dup_master).is_err());

    let mut dup_layout = base.clone();
    set_xml(
        &mut dup_layout,
        LAYOUT_PART,
        wrap_layout(
            "DupLayout",
            &format!(
                "{}{}",
                placeholder_sp(
                    2,
                    "T1",
                    "type=\"title\" idx=\"0\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
                placeholder_sp(
                    3,
                    "T2",
                    "type=\"title\" idx=\"0\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
            ),
            "",
        ),
    );
    assert!(extract_engine(&dup_layout).is_err());
}

#[test]
fn master_package_chrome_rekey_and_allocate_wraparound() {
    let base = Fixture::standard().entries;

    // 1. Chrome placeholder in layout with NO matching master original, colliding with content idx 2.
    let mut entries = base.clone();
    set_xml(
        &mut entries,
        MASTER_PART,
        wrap_master(
            "M",
            &placeholder_sp(
                2,
                "Body",
                "type=\"body\" idx=\"2\"",
                "<p:spPr/>",
                empty_tx_body(),
            ),
            "",
            "",
        ),
    );
    set_xml(
        &mut entries,
        LAYOUT_PART,
        wrap_layout(
            "L",
            &placeholder_sp(
                2,
                "Footer",
                "type=\"ftr\" idx=\"2\"",
                "<p:spPr/>",
                empty_tx_body(),
            ),
            "",
        ),
    );
    set_xml(&mut entries, SLIDE1_PART, wrap_slide("", "", ""));
    let engine = extract_engine(&entries).expect("rekeys colliding chrome without master original");
    let layout = engine.layout(LayoutId(1)).expect("layout");
    assert!(layout
        .placeholders
        .iter()
        .any(|p| p.kind == PlaceholderKind::Footer && p.id.0 > 2));

    // 2. Master has chrome original at idx 2, NO layout uses it, collides with layout content at idx 2.
    let mut entries = base.clone();
    set_xml(
        &mut entries,
        MASTER_PART,
        wrap_master(
            "M",
            &placeholder_sp(
                2,
                "Footer",
                "type=\"ftr\" idx=\"2\"",
                "<p:spPr/>",
                empty_tx_body(),
            ),
            "",
            "",
        ),
    );
    set_xml(
        &mut entries,
        LAYOUT_PART,
        wrap_layout(
            "L",
            &placeholder_sp(
                2,
                "Body",
                "type=\"body\" idx=\"2\"",
                "<p:spPr/>",
                empty_tx_body(),
            ),
            "",
        ),
    );
    set_xml(&mut entries, SLIDE1_PART, wrap_slide("", "", ""));
    let engine = extract_engine(&entries).expect("moves unused colliding master chrome");
    let master = engine.master(MasterId(1)).expect("master");
    assert!(master
        .placeholders
        .iter()
        .any(|p| p.kind == PlaceholderKind::Footer && p.id.0 > 2));

    // 3. Master has TWO footers (one consumed by layout, one unconsumed colliding with content idx 2),
    // plus max_raw_id == u32::MAX forces allocate_placeholder_id wraparound scan.
    let mut entries = base.clone();
    set_xml(
        &mut entries,
        MASTER_PART,
        wrap_master(
            "M",
            &format!(
                "{}{}",
                placeholder_sp(
                    2,
                    "FooterA",
                    "type=\"ftr\" idx=\"2\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
                placeholder_sp(
                    3,
                    "FooterB",
                    "type=\"ftr\" idx=\"10\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
            ),
            "",
            "",
        ),
    );
    set_xml(
        &mut entries,
        LAYOUT_PART,
        wrap_layout(
            "L",
            &format!(
                "{}{}{}",
                placeholder_sp(
                    2,
                    "Body",
                    "type=\"body\" idx=\"2\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
                placeholder_sp(
                    3,
                    "Footer",
                    "type=\"ftr\" idx=\"10\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
                placeholder_sp(
                    4,
                    "Date",
                    "type=\"dt\" idx=\"4294967295\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
            ),
            "",
        ),
    );
    set_xml(&mut entries, SLIDE1_PART, wrap_slide("", "", ""));
    let engine = extract_engine(&entries).expect("wraparound allocation succeeds");
    assert!(engine
        .master(MasterId(1))
        .expect("master")
        .placeholders
        .iter()
        .any(|p| p.kind == PlaceholderKind::Footer && p.id.0 != 2 && p.id.0 != 10));

    // 4. Slide directly binding to synthetic id produced for colliding chrome fails closed.
    let mut entries = base.clone();
    set_xml(
        &mut entries,
        MASTER_PART,
        wrap_master(
            "M",
            &placeholder_sp(
                2,
                "Body",
                "type=\"body\" idx=\"2\"",
                "<p:spPr/>",
                empty_tx_body(),
            ),
            "",
            "",
        ),
    );
    set_xml(
        &mut entries,
        LAYOUT_PART,
        wrap_layout(
            "L",
            &placeholder_sp(
                2,
                "Footer",
                "type=\"ftr\" idx=\"2\"",
                "<p:spPr/>",
                empty_tx_body(),
            ),
            "",
        ),
    );
    set_xml(
        &mut entries,
        SLIDE1_PART,
        wrap_slide(
            &placeholder_sp(
                2,
                "BadSynth",
                "type=\"body\" idx=\"3\"",
                "<p:spPr/>",
                empty_tx_body(),
            ),
            "",
            "",
        ),
    );
    let err = extract_engine(&entries).expect_err("binding to synthetic id rejected");
    assert!(err.to_string().contains("unresolved-placeholder"));
}

#[test]
fn master_package_set_placeholder_geometry_variants() {
    let base = Fixture::standard().entries;
    let geom = Geometry::new(10, 20, 300, 400);

    // Negative geometry, wrong root, missing spTree, unmatched selector.
    let mut entries = base.clone();
    assert!(set_placeholder_geometry(
        &mut entries,
        LAYOUT_PART,
        PlaceholderRef::by_kind(PlaceholderKind::Title),
        Geometry::new(0, 0, -1, 10)
    )
    .is_err());
    assert!(set_placeholder_geometry(
        &mut entries,
        THEME_PART,
        PlaceholderRef::by_kind(PlaceholderKind::Title),
        geom
    )
    .is_err());
    set_xml(
        &mut entries,
        LAYOUT_PART,
        format!("<p:sldLayout xmlns:p=\"{P_NS}\"/>"),
    );
    assert!(set_placeholder_geometry(
        &mut entries,
        LAYOUT_PART,
        PlaceholderRef::by_kind(PlaceholderKind::Title),
        geom
    )
    .is_err());

    // Self-closing <p:spPr/> and empty selector (matches nothing).
    set_xml(
        &mut entries,
        LAYOUT_PART,
        wrap_layout(
            "L",
            &format!(
                "<p:cxnSp/><p:sp><p:nvSpPr><p:cNvPr id=\"1\" name=\"Plain\"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/></p:sp>{}{}",
                placeholder_sp(2, "Pic", "type=\"pic\" idx=\"2\"", "<p:spPr/>", empty_tx_body()),
                placeholder_sp(3, "Title", "type=\"title\"", "<p:spPr/>", empty_tx_body()),
            ),
            "",
        ),
    );
    assert!(set_placeholder_geometry(
        &mut entries,
        LAYOUT_PART,
        PlaceholderRef {
            kind: None,
            idx: None
        },
        geom
    )
    .is_err());
    assert!(set_placeholder_geometry(
        &mut entries,
        LAYOUT_PART,
        PlaceholderRef::by_kind(PlaceholderKind::Title),
        geom
    )
    .expect("inserts xfrm into self-closing spPr"));
    let updated = String::from_utf8(entries[LAYOUT_PART].clone()).expect("utf8");
    assert!(updated.contains("cx=\"300\" cy=\"400\""));

    // Non-self-closing <p:spPr><a:noFill/></p:spPr>.
    set_xml(
        &mut entries,
        LAYOUT_PART,
        wrap_layout(
            "L",
            &placeholder_sp(
                3,
                "Title",
                "type=\"title\"",
                "<p:spPr><a:noFill/></p:spPr>",
                empty_tx_body(),
            ),
            "",
        ),
    );
    assert!(set_placeholder_geometry(
        &mut entries,
        LAYOUT_PART,
        PlaceholderRef::by_kind(PlaceholderKind::Title),
        geom
    )
    .expect("inserts xfrm into non-self-closing spPr"));
    let updated = String::from_utf8(entries[LAYOUT_PART].clone()).expect("utf8");
    assert!(updated.contains("<a:noFill/>"));
    assert!(updated.contains("cx=\"300\" cy=\"400\""));

    // Shape with NO <p:spPr> inserts <p:spPr> before <p:txBody>.
    set_xml(
        &mut entries,
        LAYOUT_PART,
        wrap_layout(
            "L",
            &placeholder_sp(3, "Title", "type=\"title\"", "", empty_tx_body()),
            "",
        ),
    );
    assert!(set_placeholder_geometry(
        &mut entries,
        LAYOUT_PART,
        PlaceholderRef::by_kind(PlaceholderKind::Title),
        geom
    )
    .expect("inserts missing spPr before txBody"));

    // Shape with NO <p:spPr> and NO <p:txBody> fails closed.
    set_xml(
        &mut entries,
        LAYOUT_PART,
        wrap_layout(
            "L",
            &placeholder_sp(3, "Title", "type=\"title\"", "", ""),
            "",
        ),
    );
    assert!(set_placeholder_geometry(
        &mut entries,
        LAYOUT_PART,
        PlaceholderRef::by_kind(PlaceholderKind::Title),
        geom
    )
    .is_err());
}

#[test]
fn master_package_reapply_layout_edge_cases() {
    let mut base = Fixture::standard().entries;
    let ct = String::from_utf8(base["[Content_Types].xml"].clone()).expect("ct utf8");
    set_xml(
        &mut base,
        "[Content_Types].xml",
        ct.replace(
            "</Types>",
            "<Override PartName=\"/ppt/slideLayouts/slideLayout2.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml\"/></Types>",
        ),
    );
    let slide1 = first_slide_state(&base);

    // Invalid target layout part, missing target layout part, duplicate layout placeholder id.
    let mut entries = base.clone();
    assert!(reapply_layout(&mut entries, &slide1, THEME_PART).is_err());
    assert!(reapply_layout(&mut entries, &slide1, LAYOUT2_PART).is_err());
    set_xml(
        &mut entries,
        LAYOUT2_PART,
        wrap_layout(
            "Dup",
            &format!(
                "{}{}",
                placeholder_sp(
                    2,
                    "A",
                    "type=\"title\" idx=\"0\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
                placeholder_sp(
                    3,
                    "B",
                    "type=\"title\" idx=\"0\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
            ),
            "",
        ),
    );
    set_xml(
        &mut entries,
        LAYOUT2_RELS_PART,
        wrap_rels(&[(
            "rId1",
            RT_SLIDE_MASTER,
            "../slideMasters/slideMaster1.xml",
            None,
        )]),
    );
    assert!(reapply_layout(&mut entries, &slide1, LAYOUT2_PART).is_err());

    // Partial xfrm completions (missing off only, missing ext only, empty self-closing xfrm)
    // and chrome rebinding (adding missing idx attr) + unbinding from master geometry.
    let mut entries = base.clone();
    set_xml(
        &mut entries,
        MASTER_PART,
        wrap_master(
            "M",
            &format!(
                "{}{}",
                placeholder_sp(
                    2,
                    "Title",
                    "type=\"title\" idx=\"0\"",
                    "<p:spPr><a:xfrm><a:off x=\"10\" y=\"20\"/><a:ext cx=\"100\" cy=\"50\"/></a:xfrm></p:spPr>",
                    empty_tx_body()
                ),
                placeholder_sp(
                    3,
                    "Footer",
                    "type=\"ftr\" idx=\"3\"",
                    "<p:spPr><a:xfrm><a:off x=\"0\" y=\"400\"/><a:ext cx=\"500\" cy=\"40\"/></a:xfrm></p:spPr>",
                    empty_tx_body()
                ),
            ),
            "",
            "",
        ),
    );
    set_xml(
        &mut entries,
        LAYOUT_PART,
        wrap_layout(
            "L1",
            &placeholder_sp(
                2,
                "Title",
                "type=\"title\" idx=\"0\"",
                "<p:spPr/>",
                empty_tx_body(),
            ),
            "",
        ),
    );
    set_xml(
        &mut entries,
        LAYOUT2_PART,
        wrap_layout(
            "L2",
            &placeholder_sp(
                2,
                "Date",
                "type=\"dt\" idx=\"10\"",
                "<p:spPr/>",
                empty_tx_body(),
            ),
            "",
        ),
    );
    set_xml(
        &mut entries,
        LAYOUT2_RELS_PART,
        wrap_rels(&[(
            "rId1",
            RT_SLIDE_MASTER,
            "../slideMasters/slideMaster1.xml",
            None,
        )]),
    );
    // Slide shapes exercise:
    // - shape 2: omitted type, self-closing <a:xfrm/> -> unbind & complete both off+ext
    // - shape 3: body idx=5, <a:xfrm> missing off only -> unbind & insert off
    // - shape 4: ftr without idx, <a:xfrm> missing ext only -> unbind & insert ext
    // - shape 5: dt without idx -> rebind to idx="10" (inserts idx attr!)
    set_xml(
        &mut entries,
        SLIDE1_PART,
        wrap_slide(
            &format!(
                "{}{}{}{}",
                placeholder_sp(
                    2,
                    "NoType",
                    "idx=\"0\"",
                    "<p:spPr><a:xfrm/></p:spPr>",
                    empty_tx_body()
                ),
                placeholder_sp(
                    3,
                    "NoOff",
                    "type=\"body\" idx=\"5\"",
                    "<p:spPr><a:xfrm><a:ext cx=\"200\" cy=\"100\"/></a:xfrm></p:spPr>",
                    empty_tx_body()
                ),
                placeholder_sp(
                    4,
                    "NoExt",
                    "type=\"ftr\"",
                    "<p:spPr><a:xfrm><a:off x=\"1\" y=\"2\"/></a:xfrm></p:spPr>",
                    empty_tx_body()
                ),
                placeholder_sp(5, "RebindDt", "type=\"dt\"", "<p:spPr/>", empty_tx_body()),
            ),
            "",
            "",
        ),
    );
    let slide_state = first_slide_state(&entries);
    assert!(reapply_layout(&mut entries, &slide_state, LAYOUT2_PART).expect("reapply succeeds"));
    let engine = extract_engine(&entries).expect("read completed transforms");
    for (id, expected) in [
        (2, Geometry::new(10, 20, 100, 50)),
        (3, Geometry::new(0, 0, 200, 100)),
        (4, Geometry::new(1, 2, 500, 40)),
    ] {
        let element = engine
            .resolve_element(slide_state.id, ObjectId(id))
            .expect("unbound shape");
        assert_eq!(element.placeholder, None);
        assert_eq!(element.geometry, expected);
        assert_eq!(element.geometry_source, ResolutionSource::SlideElement);
    }
    let date = engine
        .resolve_element(slide_state.id, ObjectId(5))
        .expect("rebound date");
    assert_eq!(date.placeholder, Some(PlaceholderId(10)));

    // No-op reapply to the same layout returns false.
    assert!(!reapply_layout(&mut entries, &slide_state, LAYOUT2_PART).expect("no-op succeeds"));

    // Placeholder kind mismatch fails closed.
    let mut mismatch = base.clone();
    set_xml(
        &mut mismatch,
        LAYOUT2_PART,
        wrap_layout(
            "Mismatch",
            &placeholder_sp(
                2,
                "Body",
                "type=\"body\" idx=\"0\"",
                "<p:spPr/>",
                empty_tx_body(),
            ),
            "",
        ),
    );
    set_xml(
        &mut mismatch,
        LAYOUT2_RELS_PART,
        wrap_rels(&[(
            "rId1",
            RT_SLIDE_MASTER,
            "../slideMasters/slideMaster1.xml",
            None,
        )]),
    );
    set_xml(
        &mut mismatch,
        SLIDE1_PART,
        wrap_slide(
            &placeholder_sp(
                2,
                "Title",
                "type=\"title\" idx=\"0\"",
                "<p:spPr/>",
                empty_tx_body(),
            ),
            "",
            "",
        ),
    );
    let mismatch_slide = first_slide_state(&mismatch);
    let err = reapply_layout(&mut mismatch, &mismatch_slide, LAYOUT2_PART)
        .expect_err("kind mismatch fails closed");
    assert!(err.to_string().contains("placeholder-kind-mismatch"));

    // Missing slideLayout relationship / Target in slide rels fails closed.
    let mut no_rel = base.clone();
    set_xml(&mut no_rel, LAYOUT2_PART, wrap_layout("L2", "", ""));
    set_xml(
        &mut no_rel,
        LAYOUT2_RELS_PART,
        wrap_rels(&[(
            "rId1",
            RT_SLIDE_MASTER,
            "../slideMasters/slideMaster1.xml",
            None,
        )]),
    );
    set_xml(&mut no_rel, SLIDE1_RELS_PART, wrap_rels(&[]));
    assert!(reapply_layout(&mut no_rel, &slide1, LAYOUT2_PART).is_err());

    // Slide rels with slideLayout relationship missing Target attribute fails closed.
    set_xml(
        &mut no_rel,
        SLIDE1_RELS_PART,
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<Relationships xmlns=\"{REL_NS}\"><Relationship Id=\"rId1\" Type=\"{RT_SLIDE_LAYOUT}\"/></Relationships>"
        ),
    );
    assert!(reapply_layout(&mut no_rel, &slide1, LAYOUT2_PART).is_err());

    // Unbound content/chrome placeholders when previous layout/master lack geometry fall back to slide bounds.
    let mut fallback = base.clone();
    set_xml(&mut fallback, MASTER_PART, wrap_master("M", "", "", ""));
    set_xml(&mut fallback, LAYOUT_PART, wrap_layout("L1", "", ""));
    set_xml(&mut fallback, LAYOUT2_PART, wrap_layout("L2", "", ""));
    set_xml(
        &mut fallback,
        LAYOUT2_RELS_PART,
        wrap_rels(&[(
            "rId1",
            RT_SLIDE_MASTER,
            "../slideMasters/slideMaster1.xml",
            None,
        )]),
    );
    set_xml(
        &mut fallback,
        SLIDE1_PART,
        wrap_slide(
            &format!(
                "{}{}{}",
                placeholder_sp(2, "NoType", "idx=\"0\"", "<p:spPr/>", empty_tx_body()),
                placeholder_sp(
                    3,
                    "Body",
                    "type=\"body\" idx=\"1\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
                placeholder_sp(
                    4,
                    "Footer",
                    "type=\"ftr\" idx=\"10\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
            ),
            "",
            "",
        ),
    );
    let fb_slide = first_slide_state(&fallback);
    assert!(reapply_layout(&mut fallback, &fb_slide, LAYOUT2_PART).expect("reapply fallback"));

    // Chrome placeholder geometry falls back to previous master by kind when idx differs,
    // and to previous layout by kind when master lacks it.
    let mut kind_fb = base.clone();
    set_xml(
        &mut kind_fb,
        MASTER_PART,
        wrap_master(
            "M",
            &placeholder_sp(
                2,
                "Date",
                "type=\"dt\" idx=\"2\"",
                "<p:spPr><a:xfrm><a:off x=\"5\" y=\"6\"/><a:ext cx=\"70\" cy=\"80\"/></a:xfrm></p:spPr>",
                empty_tx_body(),
            ),
            "",
            "",
        ),
    );
    set_xml(
        &mut kind_fb,
        LAYOUT_PART,
        wrap_layout(
            "L1",
            &placeholder_sp(2, "Footer", "type=\"ftr\" idx=\"9\"", "<p:spPr><a:xfrm><a:off x=\"7\" y=\"8\"/><a:ext cx=\"90\" cy=\"100\"/></a:xfrm></p:spPr>", empty_tx_body()),
            "",
        ),
    );
    set_xml(&mut kind_fb, LAYOUT2_PART, wrap_layout("L2", "", ""));
    set_xml(
        &mut kind_fb,
        LAYOUT2_RELS_PART,
        wrap_rels(&[(
            "rId1",
            RT_SLIDE_MASTER,
            "../slideMasters/slideMaster1.xml",
            None,
        )]),
    );
    set_xml(
        &mut kind_fb,
        SLIDE1_PART,
        wrap_slide(
            &format!(
                "{}{}",
                placeholder_sp(
                    2,
                    "Dt",
                    "type=\"dt\" idx=\"10\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
                placeholder_sp(
                    3,
                    "Ftr",
                    "type=\"ftr\" idx=\"11\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
            ),
            "",
            "",
        ),
    );
    let kf_slide = first_slide_state(&kind_fb);
    assert!(reapply_layout(&mut kind_fb, &kf_slide, LAYOUT2_PART).expect("reapply kind fallback"));
    let kf_xml = String::from_utf8(kind_fb[SLIDE1_PART].clone()).expect("utf8");
    assert!(kf_xml.contains("<a:off x=\"5\" y=\"6\"/>"));
    assert!(kf_xml.contains("<a:off x=\"7\" y=\"8\"/>"));

    // Updating existing xfrm on a master placeholder works and returns false when unchanged.
    assert!(set_placeholder_geometry(
        &mut kind_fb,
        MASTER_PART,
        PlaceholderRef::by_kind(PlaceholderKind::Date),
        Geometry::new(11, 22, 33, 44),
    )
    .expect("rewrites master xfrm"));
    assert!(!set_placeholder_geometry(
        &mut kind_fb,
        MASTER_PART,
        PlaceholderRef::by_kind(PlaceholderKind::Date),
        Geometry::new(11, 22, 33, 44),
    )
    .expect("unchanged master xfrm returns false"));

    // Chrome rebind rewriting an existing idx attribute, plus compatible-kind geometry fallback
    // (slide body unbound resolves master subTitle geometry).
    let mut rebind_existing = base.clone();
    set_xml(
        &mut rebind_existing,
        MASTER_PART,
        wrap_master(
            "M",
            &placeholder_sp(
                2,
                "SubTitle",
                "type=\"subTitle\" idx=\"4\"",
                "<p:spPr><a:xfrm><a:off x=\"12\" y=\"34\"/><a:ext cx=\"560\" cy=\"78\"/></a:xfrm></p:spPr>",
                empty_tx_body(),
            ),
            "",
            "",
        ),
    );
    set_xml(&mut rebind_existing, LAYOUT_PART, wrap_layout("L1", "", ""));
    set_xml(
        &mut rebind_existing,
        LAYOUT2_PART,
        wrap_layout(
            "L2",
            &placeholder_sp(
                2,
                "Date",
                "type=\"dt\" idx=\"10\"",
                "<p:spPr/>",
                empty_tx_body(),
            ),
            "",
        ),
    );
    set_xml(
        &mut rebind_existing,
        LAYOUT2_RELS_PART,
        wrap_rels(&[(
            "rId1",
            RT_SLIDE_MASTER,
            "../slideMasters/slideMaster1.xml",
            None,
        )]),
    );
    set_xml(
        &mut rebind_existing,
        SLIDE1_PART,
        wrap_slide(
            &format!(
                "{}{}",
                placeholder_sp(
                    2,
                    "Dt",
                    "type=\"dt\" idx=\"9\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
                placeholder_sp(
                    3,
                    "Body",
                    "type=\"body\" idx=\"7\"",
                    "<p:spPr/>",
                    empty_tx_body()
                ),
            ),
            "",
            "",
        ),
    );
    let re_slide = first_slide_state(&rebind_existing);
    assert!(
        reapply_layout(&mut rebind_existing, &re_slide, LAYOUT2_PART).expect("rebind succeeds")
    );
    let re_xml = String::from_utf8(rebind_existing[SLIDE1_PART].clone()).expect("utf8");
    assert!(re_xml.contains("type=\"dt\" idx=\"10\""));
    assert!(re_xml.contains("<a:off x=\"12\" y=\"34\"/>"));
}
