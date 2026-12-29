//! D02 (#1032) exercises master and theme edits across layout changes in a PPTX.

use fixture::{
    Fixture, CONTENT_TYPES_PART, LAYOUT_PART, MASTER_PART, PRESENTATION_PART,
    PRESENTATION_RELS_PART, THEME_PART,
};
use setjoin_presentation_format::{
    master_layout::FontCatalog,
    master_theme::{
        DiagnosticCode, FontRole, FontScript, Geometry, LayoutId, MasterId, ResolutionSource,
        ResolvedColor, RgbColor, ThemeColorSlot, ThemeId,
    },
    open, EditError, ObjectId, OpenOutcome, PlaceholderKind, PlaceholderRef, PresentationDocument,
    SlideId,
};

#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// Supply the in-memory ZIP writer used by this crate's synthetic deck fixture.
mod archive {
    use std::io::{Cursor, Write};
    use zip::{result::ZipResult, write::SimpleFileOptions, CompressionMethod, ZipWriter};

    pub type Entries = std::collections::BTreeMap<String, Vec<u8>>;

    pub fn write_archive(entries: &Entries) -> ZipResult<Vec<u8>> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for (name, bytes) in entries {
            zip.start_file(name.as_str(), options)?;
            zip.write_all(bytes)?;
        }
        Ok(zip.finish()?.into_inner())
    }
}

// Distinct part numbers force the resolver to follow the package relationships.
const MASTER: &str = "ppt/slideMasters/slideMaster2.xml";
const LAYOUT: &str = "ppt/slideLayouts/slideLayout5.xml";
const THEME: &str = "ppt/theme/theme7.xml";
const FIRST: SlideId = SlideId(256);
const HIDDEN: SlideId = SlideId(257);
const LAST: SlideId = SlideId(258);
const TITLE: ObjectId = ObjectId(2);
const BODY: ObjectId = ObjectId(3);
const SUBTITLE: ObjectId = ObjectId(4);
const TITLE_SLOT: PlaceholderRef = PlaceholderRef::by_kind(PlaceholderKind::Title);
const SUBTITLE_SLOT: PlaceholderRef = PlaceholderRef::exact(PlaceholderKind::Subtitle, 2);

fn two_masters() -> Fixture {
    let mut deck = Fixture::placeholders();
    deck.replace(
        CONTENT_TYPES_PART,
        "</Types>",
        r#"<Override PartName="/ppt/slideMasters/slideMaster2.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml"/>
           <Override PartName="/ppt/slideLayouts/slideLayout5.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/>
           <Override PartName="/ppt/theme/theme7.xml" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/></Types>"#,
    );
    deck.replace(
        PRESENTATION_PART,
        "</p:sldMasterIdLst>",
        r#"<p:sldMasterId id="2147483650" r:id="rId8"/></p:sldMasterIdLst>"#,
    );
    deck.replace(
        PRESENTATION_RELS_PART,
        "</Relationships>",
        r#"<Relationship Id="rId8" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="slideMasters/slideMaster2.xml"/></Relationships>"#,
    );
    deck.set(
        "ppt/slideMasters/_rels/slideMaster2.xml.rels",
        deck.text("ppt/slideMasters/_rels/slideMaster1.xml.rels")
            .replace("slideLayout1.xml", "slideLayout5.xml")
            .replace("theme1.xml", "theme7.xml"),
    );
    deck.set(
        "ppt/slideLayouts/_rels/slideLayout5.xml.rels",
        deck.text("ppt/slideLayouts/_rels/slideLayout1.xml.rels")
            .replace("slideMaster1.xml", "slideMaster2.xml"),
    );
    deck.set(THEME, deck.text(THEME_PART));
    deck.set(MASTER, deck.text(MASTER_PART));
    deck.replace(MASTER, "2147483649", "2147483651");
    deck.replace(MASTER, r#"tx1="dk1""#, r#"tx1="accent1""#);
    deck.replace(
        MASTER,
        "</p:spTree>",
        r#"<p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/>
           <p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:spPr/>
           <p:txBody><a:bodyPr/><a:lstStyle/><a:p/></p:txBody></p:sp></p:spTree>"#,
    );

    // The second layout inherits its title bounds and adds one editable subtitle.
    deck.set(LAYOUT, deck.text(LAYOUT_PART));
    deck.replace(
        LAYOUT,
        r#"<a:xfrm><a:off x="838200" y="457200"/><a:ext cx="10515600" cy="914400"/></a:xfrm>"#,
        "",
    );
    deck.replace(
        LAYOUT,
        "</p:spTree>",
        r#"<p:sp><p:nvSpPr><p:cNvPr id="7" name="Subtitle"/><p:cNvSpPr/>
           <p:nvPr><p:ph type="subTitle" idx="2"/></p:nvPr></p:nvSpPr><p:spPr/>
           <p:txBody><a:bodyPr/><a:lstStyle/><a:p/></p:txBody></p:sp></p:spTree>"#,
    );
    deck
}

fn editable(bytes: Vec<u8>) -> PresentationDocument {
    match open(bytes) {
        OpenOutcome::Editable(deck) => deck,
        OpenOutcome::ReadOnly(input) => panic!("unexpected refusal: {:?}", input.reasons()),
    }
}

#[test]
fn distinct_master_targets_cannot_share_a_numeric_id() {
    let mut deck = two_masters();
    deck.replace(PRESENTATION_PART, "2147483650", "02147483648");
    let bytes = deck.bytes();
    let refused = open(bytes.clone())
        .into_read_only()
        .expect("duplicate master id");
    assert!(refused.has_code(setjoin_presentation_format::ReadOnlyCode::InconsistentPresentation));
    assert_eq!(refused.original_bytes(), bytes);
}

#[test]
fn edits_follow_the_selected_master_and_preserve_local_and_sibling_styles() {
    let mut package = two_masters();
    package.replace(
        "ppt/slides/slide1.xml",
        r#"typeface="+mn-lt""#,
        r#"typeface="Local Headline""#,
    );
    let mut deck = editable(package.bytes());
    let before = deck.snapshot();
    let sibling = deck.resolve_slide_element(LAST, TITLE).unwrap();
    deck.reapply_layout(FIRST, LAYOUT).unwrap();
    deck.reapply_layout(HIDDEN, LAYOUT).unwrap();
    let bounds = Geometry::new(200_000, 300_000, 8_000_000, 900_000);
    deck.set_placeholder_geometry(MASTER, TITLE_SLOT, bounds)
        .unwrap();
    let accent = RgbColor::new(31, 89, 116);
    deck.set_theme_color(THEME, ThemeColorSlot::Accent1, accent)
        .unwrap();
    deck.set_theme_font_family(THEME, FontRole::Minor, FontScript::Latin, "Body & Text")
        .unwrap();
    deck.set_theme_font_family(THEME, FontRole::Major, FontScript::Latin, "Display")
        .unwrap();

    let reopened = editable(deck.to_bytes().unwrap());
    let engine = reopened.inheritance_engine().unwrap();
    assert_eq!(engine.slide(FIRST).unwrap().layout, LayoutId(5));
    assert_eq!(engine.layout(LayoutId(5)).unwrap().master, MasterId(2));
    assert_eq!(engine.master(MasterId(2)).unwrap().theme, ThemeId(7));
    let title = engine.resolve_element(FIRST, TITLE).unwrap();
    assert_eq!(title.geometry, bounds);
    assert_eq!(title.geometry_source, ResolutionSource::MasterPlaceholder);
    assert_eq!(title.color, ResolvedColor::opaque(accent));
    assert_eq!(title.fonts.latin, "Local Headline");
    assert_eq!(title.font_sources.latin, ResolutionSource::SlideElement);
    assert!(title.bold);
    let hidden = engine.resolve_element(HIDDEN, TITLE).unwrap();
    assert!(!hidden.visible);
    assert_eq!(hidden.geometry, bounds);
    assert_eq!(hidden.fonts.latin, "Display");
    assert_eq!(hidden.font_sources.latin, ResolutionSource::ThemeDefault);
    assert_eq!(
        engine.resolve_element(FIRST, BODY).unwrap().fonts.latin,
        "Body & Text"
    );
    assert_eq!(engine.resolve_element(LAST, TITLE).unwrap(), sibling);

    let after = reopened.snapshot();
    assert_eq!(after.sections, before.sections);
    assert_eq!(after.theme_sha256[0], before.theme_sha256[0]);
    assert_ne!(after.theme_sha256[1], before.theme_sha256[1]);
    assert_eq!(
        &after.slides[0].shapes[..2],
        before.slides[0].shapes.as_slice()
    );
    assert_eq!(after.slides[2], before.slides[2]);
}

#[test]
fn switching_back_preserves_edited_subtitle_and_reapplying_adds_one_fresh_binding() {
    let mut deck = editable(two_masters().bytes());
    let bounds = Geometry::new(600_000, 4_800_000, 9_000_000, 700_000);
    deck.set_placeholder_geometry(LAYOUT, SUBTITLE_SLOT, bounds)
        .unwrap();
    deck.reapply_layout(FIRST, LAYOUT).unwrap();
    let inserted = deck.snapshot();
    let shapes = &inserted.slides[0].shapes;
    assert_eq!(shapes.len(), 3);
    assert_eq!(shapes[2].id, SUBTITLE);
    assert_eq!(shapes[2].placeholder, Some(SUBTITLE_SLOT));
    assert!(shapes[2].paragraphs[0].text.is_empty());
    deck.set_paragraph_text(FIRST, SUBTITLE, 0, "Costs & 预算")
        .unwrap();
    let bound = deck.to_bytes().unwrap();
    let mut deck = editable(bound.clone());
    let subtitle = deck.resolve_slide_element(FIRST, SUBTITLE).unwrap();
    assert_eq!(subtitle.geometry, bounds);
    assert_eq!(
        subtitle.geometry_source,
        ResolutionSource::LayoutPlaceholder
    );

    deck.reapply_layout(FIRST, LAYOUT_PART).unwrap();
    let detached = deck.to_bytes().unwrap();
    assert!(deck.undo());
    assert_eq!(deck.to_bytes().unwrap(), bound);
    assert!(deck.redo());
    assert_eq!(deck.to_bytes().unwrap(), detached);
    let mut deck = editable(detached);
    let free = deck.resolve_slide_element(FIRST, SUBTITLE).unwrap();
    assert_eq!(free.placeholder, None);
    assert_eq!(free.geometry, bounds);
    assert_eq!(free.geometry_source, ResolutionSource::SlideElement);

    deck.reapply_layout(FIRST, LAYOUT).unwrap();
    deck.reapply_layout(FIRST, LAYOUT).unwrap();
    assert_eq!(deck.revision(), 1);
    let saved = editable(deck.to_bytes().unwrap()).snapshot();
    let shapes = &saved.slides[0].shapes;
    assert_eq!(shapes.len(), 4);
    assert_eq!(shapes[2].id, SUBTITLE);
    assert_eq!(shapes[2].placeholder, None);
    assert_eq!(shapes[2].paragraphs[0].text, "Costs & 预算");
    assert_eq!(shapes[3].id, ObjectId(5));
    assert_eq!(shapes[3].placeholder, Some(SUBTITLE_SLOT));
    assert!(shapes[3].paragraphs[0].text.is_empty());
}

#[test]
fn layout_and_theme_edits_clear_overflow_and_missing_font_after_reopen() {
    let mut deck = editable(two_masters().bytes());
    deck.reapply_layout(HIDDEN, LAYOUT).unwrap();
    deck.set_paragraph_text(HIDDEN, TITLE, 0, "Plan预算خطة")
        .unwrap();
    let narrow = Geometry::new(100_000, 100_000, 500_000, 350_000);
    deck.set_placeholder_geometry(MASTER, TITLE_SLOT, narrow)
        .unwrap();
    deck.set_theme_font_family(THEME, FontRole::Major, FontScript::EastAsian, "Missing CJK")
        .unwrap();
    deck.set_theme_font_family(THEME, FontRole::Major, FontScript::ComplexScript, "Amiri")
        .unwrap();
    let catalog = FontCatalog::new()
        .with_family("Aptos Display")
        .with_family("Amiri")
        .with_family("CJK Fallback")
        .with_family("Noto Sans SC")
        .with_fallback(FontScript::EastAsian, "CJK Fallback");
    let mut deck = editable(deck.to_bytes().unwrap());
    let snapshot = deck.snapshot();
    let text = &snapshot.slides[1].shapes[0].paragraphs[0].text;
    assert_eq!(text, "Plan预算خطة");
    let engine = deck.inheritance_engine().unwrap();
    let layout = engine
        .layout_element(HIDDEN, TITLE, text, &catalog)
        .unwrap();
    assert_eq!(layout.box_width_emu, narrow.width);
    assert!(layout.overflow);
    assert!(layout.required_height_emu > narrow.height);
    assert_eq!(
        layout
            .diagnostics
            .iter()
            .map(|d| d.code)
            .collect::<Vec<_>>(),
        [DiagnosticCode::MissingFont, DiagnosticCode::TextOverflow]
    );
    assert_eq!(
        layout
            .runs
            .iter()
            .map(|run| (run.text.as_str(), run.family.as_str()))
            .collect::<Vec<_>>(),
        [
            ("Plan", "Aptos Display"),
            ("预算", "CJK Fallback"),
            ("خطة", "Amiri")
        ]
    );

    let wide = Geometry::new(100_000, 100_000, 4_000_000, 700_000);
    deck.set_placeholder_geometry(LAYOUT, TITLE_SLOT, wide)
        .unwrap();
    deck.set_theme_font_family(
        THEME,
        FontRole::Major,
        FontScript::EastAsian,
        "Noto Sans SC",
    )
    .unwrap();
    let reopened = editable(deck.to_bytes().unwrap());
    assert_eq!(reopened.snapshot().slides, snapshot.slides);
    let engine = reopened.inheritance_engine().unwrap();
    let title = engine.resolve_element(HIDDEN, TITLE).unwrap();
    assert_eq!(title.geometry_source, ResolutionSource::LayoutPlaceholder);
    assert_eq!(title.geometry, wide);
    let layout = engine
        .layout_element(HIDDEN, TITLE, text, &catalog)
        .unwrap();
    assert!(layout.diagnostics.is_empty());
    assert!(!layout.overflow);
    assert_eq!(layout.lines.len(), 1);
    assert_eq!(layout.lines[0].text, text.as_str());
    assert_eq!(layout.runs[1].family, "Noto Sans SC");
}

#[test]
fn incompatible_layout_cannot_consume_a_pending_theme_redo() {
    let mut package = two_masters();
    package.replace(
        LAYOUT,
        r#"<p:ph type="body" idx="1"/>"#,
        r#"<p:ph type="ctrTitle" idx="1"/>"#,
    );
    let mut deck = editable(package.bytes());
    deck.set_paragraph_runs(FIRST, BODY, 1, &["Updated ", "forecast"])
        .unwrap();
    let before = deck.to_bytes().unwrap();
    let ink = RgbColor::new(16, 48, 80);
    deck.set_theme_color(THEME_PART, ThemeColorSlot::Dk1, ink)
        .unwrap();
    let edited = deck.to_bytes().unwrap();
    assert!(deck.undo());
    let checkpoint = deck.snapshot();
    assert!(matches!(
        deck.reapply_layout(FIRST, LAYOUT),
        Err(EditError::InvalidEdit(detail)) if detail.contains("placeholder-kind-mismatch")
    ));
    assert_eq!(deck.snapshot(), checkpoint);
    assert_eq!(deck.to_bytes().unwrap(), before);
    assert!(deck.redo());
    assert_eq!(deck.to_bytes().unwrap(), edited);
    let reopened = editable(edited);
    assert_eq!(
        reopened.resolve_slide_element(FIRST, BODY).unwrap().color,
        ResolvedColor::opaque(ink)
    );
    assert_eq!(
        reopened.snapshot().slides[0].shapes[1].paragraphs[1].run_texts,
        ["Updated ", "forecast"]
    );
}
