//! Integration and regression tests for D02 (#1032): slide masters, themes,
//! layouts and the inheritance cascade.

use setjoin_presentation_format::master_layout::{
    layout_text, resolve_font_availability, segment_script_runs, FontCatalog,
    DEFAULT_TEXT_SIZE_HUNDREDTHS_PT,
};
use setjoin_presentation_format::master_theme::{
    Background, ColorRef, ColorScheme, ColorTransform, DefaultTextStyles, DiagnosticCode,
    FontChoice, FontRole, FontScheme, FontScript, FontSet, Geometry, InheritanceEngine, LayoutId,
    LayoutPlaceholder, MasterId, MasterPlaceholder, ObjectId, PlaceholderId, PlaceholderKind,
    PlaceholderRef, ResolutionSource, RgbColor, Slide, SlideElement, SlideId, SlideLayout,
    SlideMaster, TextStyle, TextStyleSlot, Theme, ThemeColorSlot, ThemeId,
};
use setjoin_presentation_format::{open, EditError, OpenOutcome, PresentationDocument};

fn editable_document(bytes: Vec<u8>) -> PresentationDocument {
    match open(bytes) {
        OpenOutcome::Editable(document) => document,
        OpenOutcome::ReadOnly(read_only) => {
            panic!("fixture must be editable: {:?}", read_only.reasons())
        }
    }
}

fn extra_placeholder_shape(id: u32, name: &str, ph: &str, geometry: Option<Geometry>) -> String {
    let sp_pr = geometry
        .map(|value| {
            format!(
                "<a:xfrm><a:off x=\"{}\" y=\"{}\"/><a:ext cx=\"{}\" cy=\"{}\"/></a:xfrm>",
                value.x, value.y, value.width, value.height
            )
        })
        .unwrap_or_default();
    format!(
        "<p:sp><p:nvSpPr><p:cNvPr id=\"{id}\" name=\"{name}\"/><p:cNvSpPr><a:spLocks noGrp=\"1\"/></p:cNvSpPr><p:nvPr>{ph}</p:nvPr></p:nvSpPr><p:spPr>{sp_pr}</p:spPr><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:endParaRPr lang=\"en-US\"/></a:p></p:txBody></p:sp>"
    )
}

fn remove_shape_markup(xml: &str, marker: &str) -> String {
    let marker_pos = xml.find(marker).expect("shape marker present");
    let start = xml[..marker_pos].rfind("<p:sp>").expect("shape start");
    let end = xml[start..]
        .find("</p:sp>")
        .map(|offset| start + offset + "</p:sp>".len())
        .expect("shape end");
    format!("{}{}", &xml[..start], &xml[end..])
}

fn scheme() -> ColorScheme {
    ColorScheme::from_array([
        RgbColor::new(0x11, 0x11, 0x11), // dk1
        RgbColor::new(0xFF, 0xFF, 0xFF), // lt1
        RgbColor::new(0x1F, 0x49, 0x7D), // dk2
        RgbColor::new(0xEE, 0xEC, 0xE1), // lt2
        RgbColor::new(0x44, 0x72, 0xC4), // accent1
        RgbColor::new(0xED, 0x7D, 0x31), // accent2
        RgbColor::new(0xA5, 0xA5, 0xA5), // accent3
        RgbColor::new(0xFF, 0xC0, 0x00), // accent4
        RgbColor::new(0x5B, 0x9B, 0xD5), // accent5
        RgbColor::new(0x70, 0xAD, 0x47), // accent6
        RgbColor::new(0x05, 0x63, 0xC1), // hlink
        RgbColor::new(0x95, 0x4F, 0x72), // folHlink
    ])
}

fn fonts(major_latin: &str, minor_latin: &str) -> FontScheme {
    FontScheme::new(
        FontSet::new(major_latin, "Microsoft YaHei Light", "Arial"),
        FontSet::new(minor_latin, "Microsoft YaHei", "Calibri"),
    )
}

fn theme(id: u32, accent1: RgbColor, major_latin: &str, minor_latin: &str) -> Theme {
    let mut color_scheme = scheme();
    color_scheme.accent1 = accent1;
    Theme::new(
        ThemeId(id),
        format!("Theme {id}"),
        color_scheme,
        fonts(major_latin, minor_latin),
    )
}

fn geometry(x: i64, y: i64, width: i64, height: i64) -> Geometry {
    Geometry::new(x, y, width, height)
}

fn title_placeholder() -> MasterPlaceholder {
    MasterPlaceholder::new(
        PlaceholderId(0),
        PlaceholderKind::Title,
        geometry(100, 50, 1200, 200),
    )
}

fn body_placeholder() -> MasterPlaceholder {
    MasterPlaceholder::new(
        PlaceholderId(1),
        PlaceholderKind::Body,
        geometry(100, 300, 1200, 700),
    )
}

fn layout_with(title_geometry: Option<Geometry>, body_geometry: Option<Geometry>) -> SlideLayout {
    let mut title = LayoutPlaceholder::new(PlaceholderId(0), PlaceholderKind::Title);
    if let Some(value) = title_geometry {
        title = title.with_geometry(value);
    }
    let mut body = LayoutPlaceholder::new(PlaceholderId(1), PlaceholderKind::Body);
    if let Some(value) = body_geometry {
        body = body.with_geometry(value);
    }
    SlideLayout::new(LayoutId(10), "Title and Content", MasterId(1))
        .with_placeholder(title)
        .with_placeholder(body)
}

fn base_engine() -> InheritanceEngine {
    let mut engine = InheritanceEngine::new();
    engine
        .insert_theme(theme(
            1,
            RgbColor::new(0x44, 0x72, 0xC4),
            "Calibri Light",
            "Calibri",
        ))
        .expect("valid theme");
    let master = SlideMaster::new(MasterId(1), "Master", ThemeId(1))
        .with_background(Background::solid(ColorRef::scheme(ThemeColorSlot::Lt2)))
        .with_placeholder(title_placeholder())
        .with_placeholder(body_placeholder());
    engine.insert_master(master).expect("valid master");
    engine
        .insert_layout(layout_with(None, None))
        .expect("valid layout");
    engine
}

fn two_slide_engine() -> InheritanceEngine {
    let mut engine = base_engine();
    let inherited = Slide::new(SlideId(100), "Inherited", LayoutId(10))
        .with_element(
            SlideElement::new(ObjectId(2), "Title").with_placeholder(PlaceholderRef::by_idx(0)),
        )
        .with_element(
            SlideElement::new(ObjectId(3), "Body").with_placeholder(PlaceholderRef::by_idx(1)),
        );
    engine
        .insert_slide(inherited)
        .expect("valid inherited slide");
    let overridden = Slide::new(SlideId(101), "Overridden", LayoutId(10))
        .with_background(Background::solid(ColorRef::rgb(10, 20, 30)))
        .with_element(
            SlideElement::new(ObjectId(2), "Title")
                .with_placeholder(PlaceholderRef::by_idx(0))
                .with_geometry(geometry(1, 2, 3, 4))
                .with_text_style(
                    TextStyle::new()
                        .with_color(ColorRef::rgb(240, 10, 20))
                        .with_font(FontChoice::named("Georgia"))
                        .with_bold(false)
                        .with_italic(true)
                        .with_size_hundredths_pt(2800),
                ),
        )
        .with_element(
            SlideElement::new(ObjectId(3), "Body")
                .with_placeholder(PlaceholderRef::by_idx(1))
                .with_hidden(false),
        );
    engine
        .insert_slide(overridden)
        .expect("valid overridden slide");
    engine
}

// ---------------------------------------------------------------------------
// Theme model: color scheme, transforms, fonts and deterministic validation
// ---------------------------------------------------------------------------

#[test]
fn color_scheme_has_all_twelve_slots_and_resolves_scheme_references() {
    let theme = theme(
        1,
        RgbColor::new(0x10, 0x20, 0x30),
        "Calibri Light",
        "Calibri",
    );
    assert_eq!(ThemeColorSlot::ALL.len(), 12);
    for slot in ThemeColorSlot::ALL {
        assert_eq!(ThemeColorSlot::parse(slot.as_str()), Some(slot));
        let expected = theme.color_scheme.get(slot);
        let resolved = theme
            .resolve_color(&ColorRef::scheme(slot))
            .expect("scheme slot resolves");
        assert_eq!(
            resolved,
            setjoin_presentation_format::master_theme::ResolvedColor::opaque(expected)
        );
    }
    assert_eq!(
        theme.color_scheme.to_array(),
        ThemeColorSlot::ALL.map(|slot| theme.color_scheme.get(slot))
    );
    assert_eq!(
        theme.color_scheme.fol_hlink,
        RgbColor::new(0x95, 0x4F, 0x72)
    );
}

#[test]
fn tint_shade_alpha_and_ordering_resolve_deterministically() {
    let theme = theme(
        1,
        RgbColor::new(0x44, 0x72, 0xC4),
        "Calibri Light",
        "Calibri",
    );
    let base = RgbColor::new(100, 50, 200);

    // ECMA-376 a:tint: 100_000 is unchanged and 0 is white. At 40_000 the
    // blend is c * 0.4 + 255 * 0.6, rounded half up.
    let tinted = theme
        .resolve_color(&ColorRef::from_rgb(base).tint(40_000))
        .expect("valid tint");
    assert_eq!(
        (tinted.red, tinted.green, tinted.blue, tinted.alpha),
        (193, 173, 233, 255)
    );

    // tint 100% leaves the base unchanged; tint 0 is white.
    assert_eq!(
        theme
            .resolve_color(&ColorRef::from_rgb(base).tint(100_000))
            .expect("tint identity")
            .to_rgb(),
        base
    );
    assert_eq!(
        theme
            .resolve_color(&ColorRef::from_rgb(base).tint(0))
            .expect("zero tint")
            .to_rgb(),
        RgbColor::WHITE
    );

    // shade 50% halves each channel with half-up rounding
    let shaded = theme
        .resolve_color(&ColorRef::from_rgb(base).shade(50_000))
        .expect("valid shade");
    assert_eq!(
        (shaded.red, shaded.green, shaded.blue, shaded.alpha),
        (50, 25, 100, 255)
    );

    // a:alpha sets opacity directly; a:alphaMod scales multiplicatively.
    let alpha = theme
        .resolve_color(&ColorRef::from_rgb(base).alpha(50_000))
        .expect("valid alpha");
    assert_eq!(alpha.alpha, 128);
    let direct_reset = theme
        .resolve_color(&ColorRef::from_rgb(base).alpha(50_000).alpha(50_000))
        .expect("direct alpha replaces earlier opacity");
    assert_eq!(direct_reset.alpha, 128);
    let alpha_mod = theme
        .resolve_color(&ColorRef::from_rgb(base).alpha_mod(50_000).alpha_mod(50_000))
        .expect("chained alphaMod");
    assert_eq!(alpha_mod.alpha, 64);
    let mixed = theme
        .resolve_color(&ColorRef::from_rgb(base).alpha(50_000).alpha_mod(50_000))
        .expect("alpha then alphaMod");
    assert_eq!(mixed.alpha, 64);
    let transparent = theme
        .resolve_color(&ColorRef::from_rgb(base).alpha(0))
        .expect("zero alpha");
    assert_eq!(transparent.alpha, 0);
    assert!(!transparent.is_opaque());

    // Order matters: tint then shade differs from shade then tint.
    let tint_then_shade = theme
        .resolve_color(&ColorRef::from_rgb(base).tint(50_000).shade(50_000))
        .expect("ordered transforms");
    let shade_then_tint = theme
        .resolve_color(&ColorRef::from_rgb(base).shade(50_000).tint(50_000))
        .expect("ordered transforms");
    assert_ne!(tint_then_shade, shade_then_tint);
    assert_eq!(tint_then_shade.to_rgb(), RgbColor::new(89, 77, 114));
    assert_eq!(shade_then_tint.to_rgb(), RgbColor::new(153, 140, 178));

    // Scheme references transform the theme slot, not the literal color.
    let unchanged = theme
        .resolve_color(&ColorRef::scheme(ThemeColorSlot::Accent1).tint(100_000))
        .expect("scheme unchanged tint");
    assert_eq!(unchanged.to_rgb(), RgbColor::new(0x44, 0x72, 0xC4));
    let whitened = theme
        .resolve_color(&ColorRef::scheme(ThemeColorSlot::Accent1).tint(0))
        .expect("scheme white tint");
    assert_eq!(whitened.to_rgb(), RgbColor::WHITE);

    // Explicit transforms are representable directly through the enum.
    let explicit = ColorRef::from_rgb(base).with_transform(ColorTransform::Alpha(25_000));
    let resolved = theme.resolve_color(&explicit).expect("explicit transform");
    assert_eq!(resolved.alpha, 64);
}

#[test]
fn invalid_color_transforms_are_rejected_explicitly() {
    let theme = theme(
        1,
        RgbColor::new(0x44, 0x72, 0xC4),
        "Calibri Light",
        "Calibri",
    );
    for transform in [
        ColorTransform::Tint(100_001),
        ColorTransform::Shade(100_001),
        ColorTransform::Alpha(100_001),
        ColorTransform::AlphaMod(100_001),
    ] {
        let error = theme
            .resolve_color(&ColorRef::from_rgb(RgbColor::BLACK).with_transform(transform))
            .expect_err("out-of-range transform");
        assert_eq!(error.code, DiagnosticCode::InvalidColor);
    }
    assert_eq!(ColorTransform::Tint(7).raw(), 7);
}

#[test]
fn rgb_hex_parsing_and_formatting_are_strict() {
    assert_eq!(
        RgbColor::parse_hex("#0A1b2C").expect("valid hex"),
        RgbColor::new(10, 27, 44)
    );
    assert_eq!(
        RgbColor::parse_hex("ffffff")
            .expect("valid lowercase")
            .to_hex(),
        "FFFFFF"
    );
    assert_eq!(RgbColor::new(255, 0, 128).to_string(), "#FF0080");
    for bad in ["", "#12345", "#1234567", "#GGGGGG", "é12345", "#12 456"] {
        let error = RgbColor::parse_hex(bad).expect_err("invalid hex");
        assert_eq!(error.code, DiagnosticCode::InvalidColor, "input {bad:?}");
    }
}

#[test]
fn font_scheme_resolves_major_and_minor_latin_ea_cs() {
    let theme = theme(1, RgbColor::BLACK, "Georgia", "Verdana");
    assert_eq!(
        theme
            .font_family(FontRole::Major, FontScript::Latin)
            .expect("major latin"),
        "Georgia"
    );
    assert_eq!(
        theme
            .font_family(FontRole::Major, FontScript::EastAsian)
            .expect("major ea"),
        "Microsoft YaHei Light"
    );
    assert_eq!(
        theme
            .font_family(FontRole::Major, FontScript::ComplexScript)
            .expect("major cs"),
        "Arial"
    );
    assert_eq!(
        theme
            .font_family(FontRole::Minor, FontScript::Latin)
            .expect("minor latin"),
        "Verdana"
    );
    assert_eq!(
        theme
            .font_family(FontRole::Minor, FontScript::EastAsian)
            .expect("minor ea"),
        "Microsoft YaHei"
    );
    assert_eq!(
        theme
            .font_family(FontRole::Minor, FontScript::ComplexScript)
            .expect("minor cs"),
        "Calibri"
    );
    assert_eq!(FontChoice::major(), FontChoice::Theme(FontRole::Major));
    assert_eq!(FontChoice::minor(), FontChoice::Theme(FontRole::Minor));
    assert_eq!(
        FontChoice::named("Arial"),
        FontChoice::Named("Arial".to_owned())
    );
    assert_eq!(FontScript::EastAsian.as_str(), "ea");
    assert_eq!(FontRole::Minor.as_str(), "minor");
}

#[test]
fn theme_validation_is_deterministic_and_rejects_bad_names_and_fonts() {
    let mut invalid = theme(7, RgbColor::BLACK, "Calibri Light", "Calibri");
    invalid.name = " Theme ".to_owned();
    invalid.font_scheme.major.latin.clear();
    invalid.font_scheme.major.east_asian = "Bad\nName".to_owned();
    invalid.font_scheme.minor.complex_script = "x".repeat(129);

    let first = invalid.validate().expect_err("invalid theme");
    let second = invalid.validate().expect_err("same diagnostics");
    assert_eq!(first, second);
    assert_eq!(first.len(), 4);
    assert!(first.windows(2).all(|pair| pair[0] <= pair[1]));
    assert_eq!(
        first
            .iter()
            .filter(|diagnostic| diagnostic.code == DiagnosticCode::InvalidTheme)
            .count(),
        1
    );
    assert_eq!(
        first
            .iter()
            .filter(|diagnostic| diagnostic.code == DiagnosticCode::InvalidFont)
            .count(),
        3
    );

    let mut blank_name = theme(8, RgbColor::BLACK, "Calibri Light", "Calibri");
    blank_name.name.clear();
    let diagnostics = blank_name.validate().expect_err("blank name");
    assert_eq!(diagnostics[0].code, DiagnosticCode::InvalidTheme);

    let mut control_font = theme(9, RgbColor::BLACK, "Calibri Light", "Calibri");
    control_font.font_scheme.minor.latin = "Calibri\u{7}".to_owned();
    let diagnostics = control_font.validate().expect_err("control char font");
    assert_eq!(diagnostics[0].code, DiagnosticCode::InvalidFont);
}

// ---------------------------------------------------------------------------
// Master -> layout -> slide cascade
// ---------------------------------------------------------------------------

#[test]
fn background_cascades_from_master_to_layout_to_slide_with_default_white() {
    let mut engine = base_engine();
    engine
        .insert_slide(
            Slide::new(SlideId(100), "Inherits master", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Title").with_placeholder(PlaceholderRef::by_idx(0)),
            ),
        )
        .expect("slide");
    engine
        .insert_slide(
            Slide::new(SlideId(101), "Inherits layout", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Title").with_placeholder(PlaceholderRef::by_idx(0)),
            ),
        )
        .expect("slide");
    engine
        .insert_slide(Slide::new(SlideId(102), "Explicit slide", LayoutId(10)))
        .expect("slide");

    let inherited = engine
        .resolve_background(SlideId(100))
        .expect("master background");
    assert_eq!(inherited.source, ResolutionSource::Master);
    assert_eq!(
        inherited.color.to_rgb(),
        engine
            .theme(ThemeId(1))
            .expect("theme")
            .color_scheme
            .get(ThemeColorSlot::Lt2)
    );

    engine
        .set_layout_background(
            LayoutId(10),
            Some(Background::solid(ColorRef::scheme(ThemeColorSlot::Accent2))),
        )
        .expect("layout background");
    let layout = engine
        .resolve_background(SlideId(101))
        .expect("layout background");
    assert_eq!(layout.source, ResolutionSource::Layout);
    assert_eq!(layout.color.to_rgb(), RgbColor::new(0xED, 0x7D, 0x31));
    let still_master = engine
        .resolve_background(SlideId(100))
        .expect("layout overrides master for all slides under layout");
    assert_eq!(still_master.source, ResolutionSource::Layout);

    engine
        .set_slide_background(
            SlideId(102),
            Some(Background::solid(ColorRef::rgb(1, 2, 3))),
        )
        .expect("slide background");
    let slide = engine
        .resolve_background(SlideId(102))
        .expect("slide background");
    assert_eq!(slide.source, ResolutionSource::Slide);
    assert_eq!(slide.color.to_rgb(), RgbColor::new(1, 2, 3));

    // Clear slide background: falls back to layout, then master, then white.
    engine
        .set_slide_background(SlideId(102), None)
        .expect("clear slide");
    assert_eq!(
        engine
            .resolve_background(SlideId(102))
            .expect("layout")
            .source,
        ResolutionSource::Layout
    );
    engine
        .set_layout_background(LayoutId(10), None)
        .expect("clear layout");
    assert_eq!(
        engine
            .resolve_background(SlideId(102))
            .expect("master")
            .source,
        ResolutionSource::Master
    );
    engine
        .set_master_background(MasterId(1), None)
        .expect("clear master");
    let default = engine
        .resolve_background(SlideId(102))
        .expect("default white");
    assert_eq!(default.source, ResolutionSource::Default);
    assert_eq!(default.color.to_rgb(), RgbColor::WHITE);
    assert!(default.color.is_opaque());
}

#[test]
fn color_and_font_cascade_master_layout_and_slide_overrides() {
    let mut engine = base_engine();
    // Master placeholder style: accent1 + major font.
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.placeholders[0].text_style = TextStyle::new()
            .with_color(ColorRef::scheme(ThemeColorSlot::Accent1))
            .with_font(FontChoice::major())
            .with_bold(true)
            .with_italic(false)
            .with_size_hundredths_pt(4000);
        master.default_text_styles.title = TextStyle::new()
            .with_color(ColorRef::rgb(1, 1, 1))
            .with_font(FontChoice::minor());
    }
    // Layout overrides color and italic; geometry inherited separately.
    if let Some(layout) = engine.layout_mut(LayoutId(10)) {
        layout.placeholders[0].text_style = TextStyle::new()
            .with_color(ColorRef::scheme(ThemeColorSlot::Accent2))
            .with_italic(true);
    }
    engine
        .insert_slide(
            Slide::new(SlideId(100), "Inherits", LayoutId(10))
                .with_element(
                    SlideElement::new(ObjectId(2), "Title")
                        .with_placeholder(PlaceholderRef::by_idx(0)),
                )
                .with_element(
                    SlideElement::new(ObjectId(3), "Body")
                        .with_placeholder(PlaceholderRef::by_idx(1)),
                ),
        )
        .expect("slide");

    let resolved = engine
        .resolve_element(SlideId(100), ObjectId(2))
        .expect("resolved title");
    assert_eq!(resolved.placeholder, Some(PlaceholderId(0)));
    assert_eq!(resolved.color.to_rgb(), RgbColor::new(0xED, 0x7D, 0x31));
    assert_eq!(resolved.color_source, ResolutionSource::LayoutPlaceholder);
    assert_eq!(resolved.fonts.latin, "Calibri Light");
    assert_eq!(resolved.fonts.east_asian, "Microsoft YaHei Light");
    assert_eq!(resolved.fonts.complex_script, "Arial");
    assert_eq!(resolved.font_source, ResolutionSource::MasterPlaceholder);
    // bold inherited from master placeholder, italic from layout placeholder
    assert!(resolved.bold);
    assert_eq!(resolved.bold_source, ResolutionSource::MasterPlaceholder);
    assert!(resolved.italic);
    assert_eq!(resolved.italic_source, ResolutionSource::LayoutPlaceholder);
    assert_eq!(resolved.size_hundredths_pt, Some(4000));
    assert_eq!(resolved.size_source, ResolutionSource::MasterPlaceholder);
    assert_eq!(resolved.geometry, geometry(100, 50, 1200, 200));
    assert_eq!(
        resolved.geometry_source,
        ResolutionSource::MasterPlaceholder
    );

    // Body inherits the master placeholder style and fallback font/geometry.
    let body = engine
        .resolve_element(SlideId(100), ObjectId(3))
        .expect("resolved body");
    assert_eq!(body.color.to_rgb(), RgbColor::new(0x11, 0x11, 0x11));
    assert_eq!(body.color_source, ResolutionSource::ThemeDefault);
    // Body placeholder has no font override; master body default style is
    // empty so the theme default minor role applies.
    assert_eq!(body.fonts.latin, "Calibri");
    assert_eq!(body.font_source, ResolutionSource::ThemeDefault);
    assert_eq!(body.geometry, geometry(100, 300, 1200, 700));
    assert_eq!(body.size_hundredths_pt, None);
    assert_eq!(body.size_source, ResolutionSource::Default);
}

#[test]
fn theme_defaults_apply_when_master_has_no_styles() {
    let mut engine = base_engine();
    engine
        .insert_slide(
            Slide::new(SlideId(100), "Defaults", LayoutId(10))
                .with_element(
                    SlideElement::new(ObjectId(2), "Title")
                        .with_placeholder(PlaceholderRef::by_idx(0)),
                )
                .with_element(
                    SlideElement::new(ObjectId(3), "Body")
                        .with_placeholder(PlaceholderRef::by_idx(1)),
                )
                .with_element(
                    SlideElement::new(ObjectId(4), "Text box")
                        .with_geometry(geometry(0, 0, 10, 10)),
                ),
        )
        .expect("slide");

    let title = engine
        .resolve_element(SlideId(100), ObjectId(2))
        .expect("title");
    assert_eq!(title.color_source, ResolutionSource::ThemeDefault);
    assert_eq!(title.color.to_rgb(), RgbColor::new(0x11, 0x11, 0x11));
    assert_eq!(title.font_source, ResolutionSource::ThemeDefault);
    assert_eq!(title.fonts.latin, "Calibri Light");
    assert!(!title.bold);
    assert_eq!(title.bold_source, ResolutionSource::Default);
    assert!(!title.italic);
    assert!(title.visible);
    assert_eq!(title.visibility_source, ResolutionSource::Default);

    let body = engine
        .resolve_element(SlideId(100), ObjectId(3))
        .expect("body");
    assert_eq!(body.color_source, ResolutionSource::ThemeDefault);
    assert_eq!(body.fonts.latin, "Calibri");

    // A non-placeholder text box uses the "other" master default style and
    // explicitly supplies geometry.
    let text_box = engine
        .resolve_element(SlideId(100), ObjectId(4))
        .expect("text box");
    assert_eq!(text_box.placeholder, None);
    assert_eq!(text_box.fonts.latin, "Calibri");
    assert_eq!(text_box.geometry, geometry(0, 0, 10, 10));
    assert_eq!(text_box.geometry_source, ResolutionSource::SlideElement);
    assert_eq!(text_box.font_source, ResolutionSource::ThemeDefault);
}

#[test]
fn master_default_text_styles_are_keyed_by_placeholder_role() {
    let mut engine = base_engine();
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.default_text_styles = DefaultTextStyles {
            title: TextStyle::new()
                .with_color(ColorRef::rgb(11, 11, 11))
                .with_font(FontChoice::named("Title Font"))
                .with_bold(true)
                .with_size_hundredths_pt(4400),
            body: TextStyle::new()
                .with_color(ColorRef::rgb(22, 22, 22))
                .with_font(FontChoice::named("Body Font"))
                .with_size_hundredths_pt(2000),
            other: TextStyle::new()
                .with_color(ColorRef::rgb(33, 33, 33))
                .with_font(FontChoice::named("Other Font"))
                .with_italic(true),
        };
    }
    engine
        .insert_slide(
            Slide::new(SlideId(100), "Roles", LayoutId(10))
                .with_element(
                    SlideElement::new(ObjectId(2), "Title")
                        .with_placeholder(PlaceholderRef::exact(PlaceholderKind::Title, 0)),
                )
                .with_element(
                    SlideElement::new(ObjectId(3), "Body")
                        .with_placeholder(PlaceholderRef::exact(PlaceholderKind::Body, 1)),
                )
                .with_element(
                    SlideElement::new(ObjectId(4), "Box").with_geometry(geometry(0, 0, 5, 5)),
                ),
        )
        .expect("slide");

    let title = engine
        .resolve_element(SlideId(100), ObjectId(2))
        .expect("title");
    assert_eq!(title.color.to_rgb(), RgbColor::new(11, 11, 11));
    assert_eq!(title.color_source, ResolutionSource::MasterDefaultStyle);
    assert_eq!(title.fonts.latin, "Title Font");
    assert_eq!(title.font_source, ResolutionSource::MasterDefaultStyle);
    assert!(title.bold);
    assert_eq!(title.bold_source, ResolutionSource::MasterDefaultStyle);
    assert_eq!(title.size_hundredths_pt, Some(4400));
    assert_eq!(title.size_source, ResolutionSource::MasterDefaultStyle);

    let body = engine
        .resolve_element(SlideId(100), ObjectId(3))
        .expect("body");
    assert_eq!(body.color.to_rgb(), RgbColor::new(22, 22, 22));
    assert_eq!(body.fonts.latin, "Body Font");
    assert_eq!(body.size_hundredths_pt, Some(2000));
    assert!(!body.bold);
    assert_eq!(body.bold_source, ResolutionSource::Default);

    let other = engine
        .resolve_element(SlideId(100), ObjectId(4))
        .expect("other");
    assert_eq!(other.color.to_rgb(), RgbColor::new(33, 33, 33));
    assert_eq!(other.fonts.latin, "Other Font");
    assert!(other.italic);
    assert_eq!(other.italic_source, ResolutionSource::MasterDefaultStyle);

    assert_eq!(
        TextStyleSlot::for_placeholder(PlaceholderKind::CenteredTitle),
        TextStyleSlot::Title
    );
    assert_eq!(
        TextStyleSlot::for_placeholder(PlaceholderKind::Subtitle),
        TextStyleSlot::Body
    );
    assert_eq!(
        TextStyleSlot::for_placeholder(PlaceholderKind::Object),
        TextStyleSlot::Body
    );
    assert_eq!(
        TextStyleSlot::for_placeholder(PlaceholderKind::Date),
        TextStyleSlot::Other
    );
    assert_eq!(
        TextStyleSlot::for_placeholder(PlaceholderKind::Footer),
        TextStyleSlot::Other
    );
    assert_eq!(
        TextStyleSlot::for_placeholder(PlaceholderKind::SlideNumber),
        TextStyleSlot::Other
    );
    assert_eq!(
        TextStyleSlot::for_placeholder(PlaceholderKind::Header),
        TextStyleSlot::Other
    );
    assert_eq!(TextStyleSlot::ALL.len(), 3);
    assert_eq!(TextStyleSlot::Title.as_str(), "title");

    let mut styles = DefaultTextStyles::new();
    styles.get_mut(TextStyleSlot::Title).bold = Some(true);
    assert_eq!(styles.get(TextStyleSlot::Title).bold, Some(true));
}

#[test]
fn geometry_cascades_master_layout_and_slide_and_reports_missing_or_invalid() {
    let mut engine = base_engine();
    // Layout overrides only the title placeholder geometry.
    if let Some(layout) = engine.layout_mut(LayoutId(10)) {
        layout.placeholders[0].geometry = Some(geometry(200, 60, 900, 150));
    }
    engine
        .insert_slide(
            Slide::new(SlideId(100), "Geometry", LayoutId(10))
                .with_element(
                    SlideElement::new(ObjectId(2), "Title")
                        .with_placeholder(PlaceholderRef::by_idx(0)),
                )
                .with_element(
                    SlideElement::new(ObjectId(3), "Body")
                        .with_placeholder(PlaceholderRef::by_idx(1)),
                ),
        )
        .expect("slide");
    // Compare a local override on another slide using the same title slot.
    engine
        .insert_slide(
            Slide::new(SlideId(102), "Geometry override", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(4), "Slide geometry")
                    .with_placeholder(PlaceholderRef::by_idx(0))
                    .with_geometry(geometry(7, 8, 9, 10)),
            ),
        )
        .expect("override slide");

    let title = engine
        .resolve_geometry(SlideId(100), ObjectId(2))
        .expect("layout geometry");
    assert_eq!(title.geometry, geometry(200, 60, 900, 150));
    assert_eq!(title.source, ResolutionSource::LayoutPlaceholder);
    assert_eq!(
        engine
            .resolve_placeholder_geometry(SlideId(100), ObjectId(2))
            .expect("alias"),
        title
    );

    let body = engine
        .resolve_geometry(SlideId(100), ObjectId(3))
        .expect("master geometry");
    assert_eq!(body.geometry, geometry(100, 300, 1200, 700));
    assert_eq!(body.source, ResolutionSource::MasterPlaceholder);

    let explicit = engine
        .resolve_geometry(SlideId(102), ObjectId(4))
        .expect("slide geometry");
    assert_eq!(explicit.geometry, geometry(7, 8, 9, 10));
    assert_eq!(explicit.source, ResolutionSource::SlideElement);

    // Non-placeholder without geometry cannot resolve geometry.
    engine
        .insert_slide(
            Slide::new(SlideId(101), "Missing geometry", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Text box").with_geometry(geometry(0, 0, 10, 10)),
            ),
        )
        .expect("slide");
    if let Some(slide) = engine.slide_mut(SlideId(101)) {
        slide.elements[0].geometry = None;
    }
    let error = engine
        .resolve_geometry(SlideId(101), ObjectId(2))
        .expect_err("no geometry");
    assert_eq!(error.code, DiagnosticCode::MissingGeometry);
    assert!(engine
        .validate()
        .expect_err("missing geometry")
        .iter()
        .any(|diagnostic| diagnostic.code == DiagnosticCode::MissingGeometry));

    // Negative geometry is rejected on insert and on resolution after mutation.
    let invalid_master =
        SlideMaster::new(MasterId(2), "Bad", ThemeId(1)).with_placeholder(MasterPlaceholder::new(
            PlaceholderId(0),
            PlaceholderKind::Title,
            geometry(0, 0, -5, 10),
        ));
    let error = engine
        .insert_master(invalid_master)
        .expect_err("negative geometry");
    assert_eq!(error.code, DiagnosticCode::InvalidGeometry);

    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.placeholders[1].geometry = geometry(0, 0, -1, 1);
    }
    let error = engine
        .resolve_geometry(SlideId(100), ObjectId(3))
        .expect_err("mutated negative geometry");
    assert_eq!(error.code, DiagnosticCode::InvalidGeometry);
}

#[test]
fn visibility_cascades_master_layout_slide_element_and_slide_hidden() {
    let mut engine = base_engine();
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.placeholders[0].hidden = Some(true);
        master.placeholders[1].hidden = Some(true);
    }
    if let Some(layout) = engine.layout_mut(LayoutId(10)) {
        layout.placeholders[0].hidden = Some(false);
    }
    engine
        .insert_slide(
            Slide::new(SlideId(100), "Visibility", LayoutId(10))
                .with_element(
                    SlideElement::new(ObjectId(2), "Title")
                        .with_placeholder(PlaceholderRef::by_idx(0)),
                )
                .with_element(
                    SlideElement::new(ObjectId(3), "Body")
                        .with_placeholder(PlaceholderRef::by_idx(1)),
                ),
        )
        .expect("slide");
    engine
        .insert_slide(
            Slide::new(SlideId(101), "Visibility override", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(4), "Title explicit")
                    .with_placeholder(PlaceholderRef::by_idx(0))
                    .with_hidden(true),
            ),
        )
        .expect("override slide");

    let title = engine
        .resolve_visibility(SlideId(100), ObjectId(2))
        .expect("title");
    assert!(title.visible);
    assert_eq!(title.source, ResolutionSource::LayoutPlaceholder);

    let body = engine
        .resolve_visibility(SlideId(100), ObjectId(3))
        .expect("body");
    assert!(!body.visible);
    assert_eq!(body.source, ResolutionSource::MasterPlaceholder);

    let explicit = engine
        .resolve_visibility(SlideId(101), ObjectId(4))
        .expect("explicit");
    assert!(!explicit.visible);
    assert_eq!(explicit.source, ResolutionSource::SlideElement);

    // Hiding the slide overrides every element-level flag.
    engine
        .set_slide_hidden(SlideId(100), true)
        .expect("hide slide");
    let hidden_slide = engine
        .resolve_visibility(SlideId(100), ObjectId(2))
        .expect("hidden slide");
    assert!(!hidden_slide.visible);
    assert_eq!(hidden_slide.source, ResolutionSource::Slide);
    engine
        .set_slide_hidden(SlideId(100), false)
        .expect("show slide");
    assert!(
        engine
            .resolve_visibility(SlideId(100), ObjectId(2))
            .expect("shown slide")
            .visible
    );
}

// ---------------------------------------------------------------------------
// Propagation while preserving slide-level overrides
// ---------------------------------------------------------------------------

#[test]
fn theme_color_update_propagates_and_preserves_explicit_slide_color() {
    let mut engine = two_slide_engine();
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.placeholders[0].text_style.color = Some(ColorRef::scheme(ThemeColorSlot::Accent1));
    }
    assert_eq!(
        engine
            .resolve_color(SlideId(100), ObjectId(2))
            .expect("inherited")
            .to_rgb(),
        RgbColor::new(0x44, 0x72, 0xC4)
    );
    let explicit_before = engine
        .resolve_color(SlideId(101), ObjectId(2))
        .expect("explicit")
        .to_rgb();

    engine
        .set_theme_color(
            ThemeId(1),
            ThemeColorSlot::Accent1,
            RgbColor::new(0x00, 0xAA, 0x00),
        )
        .expect("update theme color");

    assert_eq!(
        engine
            .resolve_color(SlideId(100), ObjectId(2))
            .expect("inherited after update")
            .to_rgb(),
        RgbColor::new(0x00, 0xAA, 0x00)
    );
    let explicit_after = engine
        .resolve_color(SlideId(101), ObjectId(2))
        .expect("explicit after update")
        .to_rgb();
    assert_eq!(explicit_before, explicit_after);
    assert_eq!(explicit_after, RgbColor::new(240, 10, 20));
}

#[test]
fn theme_font_update_propagates_and_preserves_explicit_named_font() {
    let mut engine = base_engine();
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.placeholders[0].text_style.font = Some(FontChoice::major());
    }
    engine
        .insert_slide(
            Slide::new(SlideId(100), "Inherits font", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Title").with_placeholder(PlaceholderRef::by_idx(0)),
            ),
        )
        .expect("inherited slide");
    engine
        .insert_slide(
            Slide::new(SlideId(101), "Explicit font", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Title")
                    .with_placeholder(PlaceholderRef::by_idx(0))
                    .with_text_style(TextStyle::new().with_font(FontChoice::named("Georgia"))),
            ),
        )
        .expect("explicit slide");

    assert_eq!(
        engine
            .resolve_font(SlideId(100), ObjectId(2), FontScript::Latin)
            .expect("latin")
            .family,
        "Calibri Light"
    );
    engine
        .set_theme_font_family(
            ThemeId(1),
            FontRole::Major,
            FontScript::Latin,
            "Georgia Serif",
        )
        .expect("update major latin");
    engine
        .set_theme_font_family(ThemeId(1), FontRole::Major, FontScript::EastAsian, "SimSun")
        .expect("update major ea");
    engine
        .set_theme_font_family(
            ThemeId(1),
            FontRole::Major,
            FontScript::ComplexScript,
            "Tahoma",
        )
        .expect("update major cs");

    let inherited = engine
        .resolve_font(SlideId(100), ObjectId(2), FontScript::Latin)
        .expect("latin");
    assert_eq!(inherited.family, "Georgia Serif");
    assert_eq!(inherited.source, ResolutionSource::MasterPlaceholder);
    assert_eq!(
        engine
            .resolve_font(SlideId(100), ObjectId(2), FontScript::EastAsian)
            .expect("ea")
            .family,
        "SimSun"
    );
    assert_eq!(
        engine
            .resolve_font(SlideId(100), ObjectId(2), FontScript::ComplexScript)
            .expect("cs")
            .family,
        "Tahoma"
    );
    let explicit = engine
        .resolve_font(SlideId(101), ObjectId(2), FontScript::Latin)
        .expect("explicit latin");
    assert_eq!(explicit.family, "Georgia");
    assert_eq!(explicit.source, ResolutionSource::SlideElement);
    let explicit_ea = engine
        .resolve_font(SlideId(101), ObjectId(2), FontScript::EastAsian)
        .expect("explicit ea");
    assert_eq!(explicit_ea.family, "Georgia");
    assert_eq!(explicit_ea.source, ResolutionSource::SlideElement);
}

#[test]
fn theme_swap_propagates_to_inheriting_slides_and_keeps_overrides() {
    let mut engine = two_slide_engine();
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.background = Some(Background::solid(ColorRef::scheme(ThemeColorSlot::Accent1)));
        master.placeholders[0].text_style = TextStyle::new()
            .with_color(ColorRef::scheme(ThemeColorSlot::Accent1))
            .with_font(FontChoice::major());
    }
    engine
        .insert_theme(theme(
            2,
            RgbColor::new(0x99, 0x11, 0x22),
            "Cambria",
            "Verdana",
        ))
        .expect("second theme");

    engine
        .set_master_theme(MasterId(1), ThemeId(2))
        .expect("swap theme");

    let inherited = engine
        .resolve_element(SlideId(100), ObjectId(2))
        .expect("inherited resolution");
    assert_eq!(inherited.color.to_rgb(), RgbColor::new(0x99, 0x11, 0x22));
    assert_eq!(inherited.color_source, ResolutionSource::MasterPlaceholder);
    assert_eq!(inherited.fonts.latin, "Cambria");
    assert_eq!(inherited.fonts.east_asian, "Microsoft YaHei Light");
    assert_eq!(inherited.fonts.complex_script, "Arial");
    assert_eq!(
        engine
            .resolve_background(SlideId(100))
            .expect("inherited background")
            .color
            .to_rgb(),
        RgbColor::new(0x99, 0x11, 0x22)
    );

    let overridden = engine
        .resolve_element(SlideId(101), ObjectId(2))
        .expect("overridden resolution");
    assert_eq!(overridden.color.to_rgb(), RgbColor::new(240, 10, 20));
    assert_eq!(overridden.color_source, ResolutionSource::SlideElement);
    assert_eq!(overridden.fonts.latin, "Georgia");
    assert_eq!(overridden.font_source, ResolutionSource::SlideElement);
    assert_eq!(overridden.geometry, geometry(1, 2, 3, 4));
    assert_eq!(overridden.geometry_source, ResolutionSource::SlideElement);
    assert!(!overridden.bold);
    assert_eq!(overridden.bold_source, ResolutionSource::SlideElement);
    assert!(overridden.italic);
    assert_eq!(overridden.italic_source, ResolutionSource::SlideElement);
    assert_eq!(overridden.size_hundredths_pt, Some(2800));
    assert_eq!(overridden.size_source, ResolutionSource::SlideElement);
    let background = engine
        .resolve_background(SlideId(101))
        .expect("overridden background");
    assert_eq!(background.source, ResolutionSource::Slide);
    assert_eq!(background.color.to_rgb(), RgbColor::new(10, 20, 30));
}

#[test]
fn replace_theme_updates_colors_and_fonts_in_place_and_preserves_overrides() {
    let mut engine = two_slide_engine();
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.placeholders[0].text_style = TextStyle::new()
            .with_color(ColorRef::scheme(ThemeColorSlot::Accent1))
            .with_font(FontChoice::minor());
    }
    let replacement = theme(1, RgbColor::new(0xAB, 0xCD, 0xEF), "Cambria", "Consolas");
    engine.replace_theme(replacement).expect("replace theme");

    let inherited = engine
        .resolve_element(SlideId(100), ObjectId(2))
        .expect("inherited");
    assert_eq!(inherited.color.to_rgb(), RgbColor::new(0xAB, 0xCD, 0xEF));
    assert_eq!(inherited.fonts.latin, "Consolas");
    let overridden = engine
        .resolve_element(SlideId(101), ObjectId(2))
        .expect("overridden");
    assert_eq!(overridden.color.to_rgb(), RgbColor::new(240, 10, 20));
    assert_eq!(overridden.fonts.latin, "Georgia");
    assert_eq!(overridden.fonts.east_asian, "Georgia");
}

#[test]
fn master_updates_propagate_without_overwriting_layout_or_slide_overrides() {
    let mut engine = two_slide_engine();
    // Layout override for body geometry; slide explicit title geometry/color/font.
    if let Some(layout) = engine.layout_mut(LayoutId(10)) {
        layout.placeholders[1].geometry = Some(geometry(400, 400, 500, 500));
    }
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.placeholders[0].text_style = TextStyle::new()
            .with_color(ColorRef::rgb(5, 5, 5))
            .with_font(FontChoice::named("Master Font"))
            .with_bold(true);
        master.placeholders[0].hidden = Some(true);
    }

    // Inherited title picks up the master update.
    let inherited_title = engine
        .resolve_element(SlideId(100), ObjectId(2))
        .expect("inherited title");
    assert_eq!(inherited_title.color.to_rgb(), RgbColor::new(5, 5, 5));
    assert_eq!(inherited_title.fonts.latin, "Master Font");
    assert!(inherited_title.bold);
    assert!(!inherited_title.visible);

    // Body inherits layout geometry over master geometry.
    let body = engine
        .resolve_geometry(SlideId(100), ObjectId(3))
        .expect("body geometry");
    assert_eq!(body.geometry, geometry(400, 400, 500, 500));
    assert_eq!(body.source, ResolutionSource::LayoutPlaceholder);

    // Slide explicit title keeps all explicit overrides even after master
    // geometry/style/visibility changes.
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.placeholders[0].geometry = geometry(900, 900, 100, 100);
        master.placeholders[0].text_style.color = Some(ColorRef::rgb(6, 6, 6));
        master.placeholders[0].text_style.font = Some(FontChoice::named("Changed Master Font"));
    }
    let explicit_title = engine
        .resolve_element(SlideId(101), ObjectId(2))
        .expect("explicit title");
    assert_eq!(explicit_title.color.to_rgb(), RgbColor::new(240, 10, 20));
    assert_eq!(explicit_title.color_source, ResolutionSource::SlideElement);
    assert_eq!(explicit_title.fonts.latin, "Georgia");
    assert_eq!(explicit_title.font_source, ResolutionSource::SlideElement);
    assert_eq!(explicit_title.geometry, geometry(1, 2, 3, 4));
    assert_eq!(
        explicit_title.geometry_source,
        ResolutionSource::SlideElement
    );
    assert!(!explicit_title.visible);
    assert_eq!(
        explicit_title.visibility_source,
        ResolutionSource::MasterPlaceholder
    );

    // The inherited slide still tracks the latest master geometry.
    assert_eq!(
        engine
            .resolve_geometry(SlideId(100), ObjectId(2))
            .expect("inherited title geometry")
            .geometry,
        geometry(900, 900, 100, 100)
    );
}

#[test]
fn master_background_update_propagates_and_slide_background_wins() {
    let mut engine = two_slide_engine();
    engine
        .set_master_background(
            MasterId(1),
            Some(Background::solid(ColorRef::scheme(ThemeColorSlot::Accent2))),
        )
        .expect("set master background");
    let inherited = engine.resolve_background(SlideId(100)).expect("inherited");
    assert_eq!(inherited.source, ResolutionSource::Master);
    assert_eq!(inherited.color.to_rgb(), RgbColor::new(0xED, 0x7D, 0x31));
    let explicit = engine.resolve_background(SlideId(101)).expect("explicit");
    assert_eq!(explicit.source, ResolutionSource::Slide);
    assert_eq!(explicit.color.to_rgb(), RgbColor::new(10, 20, 30));

    engine
        .set_theme_color(
            ThemeId(1),
            ThemeColorSlot::Accent2,
            RgbColor::new(0, 0, 0xFF),
        )
        .expect("recolor accent2");
    assert_eq!(
        engine
            .resolve_background(SlideId(100))
            .expect("recolored")
            .color
            .to_rgb(),
        RgbColor::new(0, 0, 0xFF)
    );
    assert_eq!(
        engine
            .resolve_background(SlideId(101))
            .expect("explicit preserved")
            .color
            .to_rgb(),
        RgbColor::new(10, 20, 30)
    );
}

// ---------------------------------------------------------------------------
// Multiple masters and layouts stay isolated
// ---------------------------------------------------------------------------

#[test]
fn multiple_masters_and_layouts_are_isolated() {
    let mut engine = InheritanceEngine::new();
    engine
        .insert_theme(theme(
            1,
            RgbColor::new(0x11, 0x22, 0x33),
            "Master One Font",
            "Body One",
        ))
        .expect("theme 1");
    engine
        .insert_theme(theme(
            2,
            RgbColor::new(0xAA, 0xBB, 0xCC),
            "Master Two Font",
            "Body Two",
        ))
        .expect("theme 2");

    engine
        .insert_master(
            SlideMaster::new(MasterId(1), "Master One", ThemeId(1))
                .with_background(Background::solid(ColorRef::scheme(ThemeColorSlot::Accent1)))
                .with_placeholder(
                    MasterPlaceholder::new(
                        PlaceholderId(0),
                        PlaceholderKind::Title,
                        geometry(10, 10, 100, 50),
                    )
                    .with_text_style(
                        TextStyle::new()
                            .with_color(ColorRef::scheme(ThemeColorSlot::Accent1))
                            .with_font(FontChoice::major()),
                    ),
                ),
        )
        .expect("master 1");
    engine
        .insert_master(
            SlideMaster::new(MasterId(2), "Master Two", ThemeId(2))
                .with_background(Background::solid(ColorRef::scheme(ThemeColorSlot::Accent2)))
                .with_placeholder(
                    MasterPlaceholder::new(
                        PlaceholderId(0),
                        PlaceholderKind::Title,
                        geometry(20, 20, 200, 60),
                    )
                    .with_text_style(
                        TextStyle::new()
                            .with_color(ColorRef::scheme(ThemeColorSlot::Accent1))
                            .with_font(FontChoice::major()),
                    ),
                ),
        )
        .expect("master 2");
    engine
        .insert_layout(
            SlideLayout::new(LayoutId(10), "Layout One", MasterId(1)).with_placeholder(
                LayoutPlaceholder::new(PlaceholderId(0), PlaceholderKind::Title),
            ),
        )
        .expect("layout 1");
    engine
        .insert_layout(
            SlideLayout::new(LayoutId(20), "Layout Two", MasterId(2)).with_placeholder(
                LayoutPlaceholder::new(PlaceholderId(0), PlaceholderKind::Title),
            ),
        )
        .expect("layout 2");
    for (slide_id, layout_id) in [(SlideId(100), LayoutId(10)), (SlideId(200), LayoutId(20))] {
        engine
            .insert_slide(
                Slide::new(slide_id, format!("Slide {slide_id}"), layout_id).with_element(
                    SlideElement::new(ObjectId(2), "Title")
                        .with_placeholder(PlaceholderRef::by_idx(0)),
                ),
            )
            .expect("slide");
    }

    let one_before = engine
        .resolve_element(SlideId(100), ObjectId(2))
        .expect("slide one");
    let two_before = engine
        .resolve_element(SlideId(200), ObjectId(2))
        .expect("slide two");
    assert_eq!(one_before.color.to_rgb(), RgbColor::new(0x11, 0x22, 0x33));
    assert_eq!(two_before.color.to_rgb(), RgbColor::new(0xAA, 0xBB, 0xCC));
    assert_ne!(one_before.geometry, two_before.geometry);
    assert_ne!(one_before.fonts.latin, two_before.fonts.latin);
    assert_ne!(
        engine
            .resolve_background(SlideId(100))
            .expect("bg one")
            .color,
        engine
            .resolve_background(SlideId(200))
            .expect("bg two")
            .color
    );

    // Mutate master one, its layout, its placeholder and its theme.
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.placeholders[0].geometry = geometry(99, 99, 999, 99);
        master.placeholders[0].text_style.color = Some(ColorRef::rgb(7, 7, 7));
    }
    if let Some(layout) = engine.layout_mut(LayoutId(10)) {
        layout.placeholders[0].hidden = Some(true);
    }
    engine
        .set_theme_color(
            ThemeId(1),
            ThemeColorSlot::Accent1,
            RgbColor::new(0x01, 0x02, 0x03),
        )
        .expect("recolor theme one");
    engine
        .set_theme_font_family(
            ThemeId(1),
            FontRole::Major,
            FontScript::Latin,
            "Replaced One",
        )
        .expect("refont theme one");
    engine
        .set_master_theme(MasterId(1), ThemeId(2))
        .expect("swap master one to theme two");

    let one_after = engine
        .resolve_element(SlideId(100), ObjectId(2))
        .expect("slide one after");
    let two_after = engine
        .resolve_element(SlideId(200), ObjectId(2))
        .expect("slide two after");
    assert_eq!(one_after.color.to_rgb(), RgbColor::new(7, 7, 7));
    assert_eq!(one_after.geometry, geometry(99, 99, 999, 99));
    assert_eq!(one_after.fonts.latin, "Master Two Font");
    assert!(!one_after.visible);

    // Master two is completely untouched.
    assert_eq!(two_after, two_before);
    assert_eq!(
        engine
            .resolve_element(SlideId(200), ObjectId(2))
            .expect("slide two again"),
        two_before
    );
    assert_eq!(
        engine
            .resolve_background(SlideId(200))
            .expect("bg two after")
            .source,
        ResolutionSource::Master
    );
    assert_eq!(
        engine
            .resolve_background(SlideId(200))
            .expect("bg two after")
            .color
            .to_rgb(),
        RgbColor::new(0xED, 0x7D, 0x31)
    );
}

// ---------------------------------------------------------------------------
// Broken references, duplicates and diagnostics
// ---------------------------------------------------------------------------

#[test]
fn inserting_nodes_with_broken_references_reports_explicit_diagnostics() {
    let mut engine = InheritanceEngine::new();
    let error = engine
        .insert_master(SlideMaster::new(MasterId(1), "Missing theme", ThemeId(42)))
        .expect_err("missing theme");
    assert_eq!(error.code, DiagnosticCode::BrokenMasterTheme);
    assert!(error.detail.contains("theme 42"));
    assert!(engine.master(MasterId(1)).is_none());

    engine
        .insert_theme(theme(1, RgbColor::new(1, 2, 3), "Major", "Minor"))
        .expect("theme");
    let error = engine
        .insert_layout(SlideLayout::new(
            LayoutId(10),
            "Missing master",
            MasterId(99),
        ))
        .expect_err("missing master");
    assert_eq!(error.code, DiagnosticCode::BrokenLayoutMaster);
    assert!(error.detail.contains("master 99"));
    assert!(engine.layout(LayoutId(10)).is_none());

    let error = engine
        .insert_slide(Slide::new(SlideId(100), "Missing layout", LayoutId(77)))
        .expect_err("missing layout");
    assert_eq!(error.code, DiagnosticCode::BrokenSlideLayout);
    assert!(error.detail.contains("layout 77"));
    assert!(engine.slide(SlideId(100)).is_none());

    // Layout placeholder without a matching master placeholder.
    engine
        .insert_master(
            SlideMaster::new(MasterId(1), "Master", ThemeId(1))
                .with_placeholder(title_placeholder()),
        )
        .expect("master");
    let error = engine
        .insert_layout(
            SlideLayout::new(LayoutId(10), "Orphan placeholder", MasterId(1)).with_placeholder(
                LayoutPlaceholder::new(PlaceholderId(9), PlaceholderKind::Body),
            ),
        )
        .expect_err("unresolved layout placeholder");
    assert_eq!(error.code, DiagnosticCode::UnresolvedLayoutPlaceholder);
    assert!(error.detail.contains("placeholder 9"));

    // Layout placeholder kind must match the master placeholder.
    let error = engine
        .insert_layout(
            SlideLayout::new(LayoutId(11), "Kind mismatch", MasterId(1)).with_placeholder(
                LayoutPlaceholder::new(PlaceholderId(0), PlaceholderKind::Body),
            ),
        )
        .expect_err("kind mismatch");
    assert_eq!(error.code, DiagnosticCode::PlaceholderKindMismatch);
}

#[test]
fn slide_placeholder_binding_errors_are_explicit() {
    let mut engine = base_engine();
    // Unknown idx.
    let error = engine
        .insert_slide(
            Slide::new(SlideId(100), "Bad idx", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Title")
                    .with_placeholder(PlaceholderRef::by_idx(77)),
            ),
        )
        .expect_err("unknown idx");
    assert_eq!(error.code, DiagnosticCode::UnresolvedPlaceholder);
    assert!(error.detail.contains("idx 77"));

    // Unknown kind.
    let error = engine
        .insert_slide(
            Slide::new(SlideId(100), "Bad kind", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Title")
                    .with_placeholder(PlaceholderRef::by_kind(PlaceholderKind::Footer)),
            ),
        )
        .expect_err("unknown kind");
    assert_eq!(error.code, DiagnosticCode::UnresolvedPlaceholder);
    assert!(error.detail.contains("kind ftr"));

    // Empty binding.
    let empty = PlaceholderRef {
        kind: None,
        idx: None,
    };
    let error = engine
        .insert_slide(
            Slide::new(SlideId(100), "Empty", LayoutId(10))
                .with_element(SlideElement::new(ObjectId(2), "Title").with_placeholder(empty)),
        )
        .expect_err("empty binding");
    assert_eq!(error.code, DiagnosticCode::UnresolvedPlaceholder);

    // Kind mismatch against idx.
    let error = engine
        .insert_slide(
            Slide::new(SlideId(100), "Mismatch", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Title")
                    .with_placeholder(PlaceholderRef::exact(PlaceholderKind::Body, 0)),
            ),
        )
        .expect_err("kind mismatch");
    assert_eq!(error.code, DiagnosticCode::PlaceholderKindMismatch);
    assert!(error.detail.contains("title"));
    assert!(error.detail.contains("body"));

    // Ambiguous kind binding when a layout has two body placeholders.
    engine
        .insert_master(
            SlideMaster::new(MasterId(2), "Two bodies", ThemeId(1))
                .with_placeholder(MasterPlaceholder::new(
                    PlaceholderId(1),
                    PlaceholderKind::Body,
                    geometry(0, 0, 10, 10),
                ))
                .with_placeholder(MasterPlaceholder::new(
                    PlaceholderId(2),
                    PlaceholderKind::Body,
                    geometry(0, 0, 20, 20),
                )),
        )
        .expect("master two");
    engine
        .insert_layout(
            SlideLayout::new(LayoutId(20), "Two bodies", MasterId(2))
                .with_placeholder(LayoutPlaceholder::new(
                    PlaceholderId(1),
                    PlaceholderKind::Body,
                ))
                .with_placeholder(LayoutPlaceholder::new(
                    PlaceholderId(2),
                    PlaceholderKind::Body,
                )),
        )
        .expect("layout two");
    let error = engine
        .insert_slide(
            Slide::new(SlideId(200), "Ambiguous", LayoutId(20)).with_element(
                SlideElement::new(ObjectId(2), "Body")
                    .with_placeholder(PlaceholderRef::by_kind(PlaceholderKind::Body)),
            ),
        )
        .expect_err("ambiguous kind");
    assert_eq!(error.code, DiagnosticCode::AmbiguousPlaceholderBinding);
    assert!(error.detail.contains("ids 1 and 2"));
}

#[test]
fn slide_occupancy_follows_resolved_layout_ids_and_resets_per_slide() {
    let mut engine = two_slide_engine();
    engine
        .validate()
        .expect("both slides may bind the same layout slots");
    let aliases = [
        PlaceholderRef::by_kind(PlaceholderKind::Title),
        PlaceholderRef::by_idx(0),
        PlaceholderRef::exact(PlaceholderKind::Title, 0),
    ];
    for first in aliases {
        for second in aliases {
            let duplicate = Slide::new(SlideId(102), "Duplicate slot", LayoutId(10))
                .with_element(SlideElement::new(ObjectId(2), "First").with_placeholder(first))
                .with_element(
                    SlideElement::new(ObjectId(3), "Second")
                        .with_placeholder(second)
                        .with_hidden(true),
                );
            let error = engine
                .insert_slide(duplicate)
                .expect_err("occupied placeholder");
            assert_eq!(error.code, DiagnosticCode::DuplicatePlaceholderId);
            assert!(error.detail.contains("slide 102 element 3"));
            assert!(error.detail.contains("placeholder id 0"));
            assert!(engine.slide(SlideId(102)).is_none());
        }
    }
    let original = engine.slide(SlideId(101)).unwrap().elements[1].placeholder;
    engine.slide_mut(SlideId(101)).unwrap().elements[1].placeholder = Some(aliases[0]);
    let failures = engine.validate().expect_err("mutated duplicate slot");
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].code, DiagnosticCode::DuplicatePlaceholderId);
    engine.slide_mut(SlideId(101)).unwrap().elements[1].placeholder = original;
    engine.validate().expect("restored binding");
}

#[test]
fn duplicate_ids_are_rejected_on_insert_and_caught_after_mutation() {
    let mut engine = base_engine();

    // Duplicate identities.
    let error = engine
        .insert_theme(theme(1, RgbColor::new(1, 1, 1), "Major", "Minor"))
        .expect_err("duplicate theme");
    assert_eq!(error.code, DiagnosticCode::DuplicateTheme);
    let error = engine
        .insert_master(SlideMaster::new(MasterId(1), "Dup", ThemeId(1)))
        .expect_err("duplicate master");
    assert_eq!(error.code, DiagnosticCode::DuplicateMaster);
    let error = engine
        .insert_layout(SlideLayout::new(LayoutId(10), "Dup", MasterId(1)))
        .expect_err("duplicate layout");
    assert_eq!(error.code, DiagnosticCode::DuplicateLayout);
    engine
        .insert_slide(Slide::new(SlideId(100), "Base", LayoutId(10)).with_element(
            SlideElement::new(ObjectId(2), "Box").with_geometry(geometry(0, 0, 1, 1)),
        ))
        .expect("slide");
    let error = engine
        .insert_slide(Slide::new(SlideId(100), "Dup", LayoutId(10)))
        .expect_err("duplicate slide");
    assert_eq!(error.code, DiagnosticCode::DuplicateSlide);

    // Duplicate placeholder IDs in a new master are refused at insertion.
    let duplicate_master = SlideMaster::new(MasterId(2), "Duplicate placeholders", ThemeId(1))
        .with_placeholder(title_placeholder())
        .with_placeholder(title_placeholder());
    let error = engine
        .insert_master(duplicate_master)
        .expect_err("duplicate master placeholder");
    assert_eq!(error.code, DiagnosticCode::DuplicatePlaceholderId);
    assert!(error.detail.contains("placeholder id 0"));
    assert!(engine.master(MasterId(2)).is_none());

    // Duplicate placeholder IDs in a new layout are refused at insertion.
    let duplicate_layout = SlideLayout::new(LayoutId(11), "Duplicate layout", MasterId(1))
        .with_placeholder(LayoutPlaceholder::new(
            PlaceholderId(0),
            PlaceholderKind::Title,
        ))
        .with_placeholder(LayoutPlaceholder::new(
            PlaceholderId(0),
            PlaceholderKind::Title,
        ));
    let error = engine
        .insert_layout(duplicate_layout)
        .expect_err("duplicate layout placeholder");
    assert_eq!(error.code, DiagnosticCode::DuplicatePlaceholderId);

    // Duplicate element IDs on one slide are refused at insertion.
    let duplicate_elements = Slide::new(SlideId(101), "Duplicate elements", LayoutId(10))
        .with_element(SlideElement::new(ObjectId(2), "A").with_geometry(geometry(0, 0, 1, 1)))
        .with_element(SlideElement::new(ObjectId(2), "B").with_geometry(geometry(0, 0, 1, 1)));
    let error = engine
        .insert_slide(duplicate_elements)
        .expect_err("duplicate element");
    assert_eq!(error.code, DiagnosticCode::DuplicateElementId);

    // Mutating a stored layout to introduce duplicates is caught by validate
    // and by resolution instead of silently picking the first placeholder.
    if let Some(layout) = engine.layout_mut(LayoutId(10)) {
        layout.placeholders.push(LayoutPlaceholder::new(
            PlaceholderId(0),
            PlaceholderKind::Title,
        ));
    }
    let diagnostics = engine.validate().expect_err("duplicate placeholder id");
    assert!(diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == DiagnosticCode::DuplicatePlaceholderId));
    assert_eq!(
        engine
            .resolve_color(SlideId(100), ObjectId(2))
            .expect("non-placeholder element resolves through theme defaults"),
        setjoin_presentation_format::master_theme::ResolvedColor::opaque(RgbColor::new(
            0x11, 0x11, 0x11
        ))
    );
}

#[test]
fn duplicate_placeholder_id_on_resolution_is_never_silently_resolved() {
    let mut engine = base_engine();
    engine
        .insert_slide(
            Slide::new(SlideId(100), "Title", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Title").with_placeholder(PlaceholderRef::by_idx(0)),
            ),
        )
        .expect("valid slide before mutation");
    // Replace the stored layout with one containing duplicate placeholder ids
    // after insertion (bypassing insertion validation through the mutable API).
    if let Some(layout) = engine.layout_mut(LayoutId(10)) {
        layout.placeholders.push(LayoutPlaceholder::new(
            PlaceholderId(0),
            PlaceholderKind::Title,
        ));
    }
    // The duplicate must fail explicitly instead of picking the first match.
    let error = engine
        .resolve_element(SlideId(100), ObjectId(2))
        .expect_err("duplicate placeholder id");
    assert_eq!(error.code, DiagnosticCode::DuplicatePlaceholderId);
    assert!(error.detail.contains("layout 10"));
}

#[test]
fn mutated_broken_references_are_reported_by_validate_and_resolution() {
    let mut engine = two_slide_engine();
    // Break the master theme reference.
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.theme = ThemeId(404);
    }
    let error = engine
        .resolve_color(SlideId(100), ObjectId(2))
        .expect_err("broken master theme");
    assert_eq!(error.code, DiagnosticCode::BrokenMasterTheme);
    assert!(error.detail.contains("theme 404"));
    let diagnostics = engine.validate().expect_err("broken master theme");
    assert!(diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == DiagnosticCode::BrokenMasterTheme));
    // Restore.
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.theme = ThemeId(1);
    }

    // Break the layout -> master reference.
    if let Some(layout) = engine.layout_mut(LayoutId(10)) {
        layout.master = MasterId(404);
    }
    let error = engine
        .resolve_background(SlideId(100))
        .expect_err("broken layout master");
    assert_eq!(error.code, DiagnosticCode::BrokenLayoutMaster);
    assert!(error.detail.contains("master 404"));
    assert!(engine
        .validate()
        .expect_err("broken layout master")
        .iter()
        .any(|diagnostic| diagnostic.code == DiagnosticCode::BrokenLayoutMaster));
    if let Some(layout) = engine.layout_mut(LayoutId(10)) {
        layout.master = MasterId(1);
    }

    // Break the slide -> layout reference.
    if let Some(slide) = engine.slide_mut(SlideId(100)) {
        slide.layout = LayoutId(404);
    }
    let error = engine
        .resolve_geometry(SlideId(100), ObjectId(2))
        .expect_err("broken slide layout");
    assert_eq!(error.code, DiagnosticCode::BrokenSlideLayout);
    assert!(error.detail.contains("layout 404"));
    let diagnostics = engine.validate().expect_err("broken slide layout");
    assert!(diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == DiagnosticCode::BrokenSlideLayout));
}

#[test]
fn master_placeholder_missing_kind_mismatch_and_duplicates_are_reported() {
    let mut engine = base_engine();
    engine
        .insert_slide(
            Slide::new(SlideId(100), "Title", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Title").with_placeholder(PlaceholderRef::by_idx(0)),
            ),
        )
        .expect("valid slide");
    // Remove the layout's matching master placeholder after insertion.
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.placeholders.remove(0);
    }
    let error = engine
        .resolve_color(SlideId(100), ObjectId(2))
        .expect_err("missing master placeholder");
    assert_eq!(error.code, DiagnosticCode::UnresolvedLayoutPlaceholder);
    assert!(engine
        .validate()
        .expect_err("missing master placeholder")
        .iter()
        .any(|diagnostic| diagnostic.code == DiagnosticCode::UnresolvedLayoutPlaceholder));
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.placeholders.insert(
            0,
            MasterPlaceholder::new(
                PlaceholderId(0),
                PlaceholderKind::Body,
                geometry(0, 0, 1, 1),
            ),
        );
    }
    let error = engine
        .resolve_color(SlideId(100), ObjectId(2))
        .expect_err("kind mismatch");
    assert_eq!(error.code, DiagnosticCode::PlaceholderKindMismatch);
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.placeholders[0] = title_placeholder();
        master.placeholders.push(title_placeholder());
    }
    let error = engine
        .resolve_color(SlideId(100), ObjectId(2))
        .expect_err("duplicate master placeholder");
    assert_eq!(error.code, DiagnosticCode::DuplicatePlaceholderId);
    assert!(error.detail.contains("master 1"));
}

#[test]
fn unknown_ids_and_duplicate_elements_produce_explicit_diagnostics() {
    let mut engine = two_slide_engine();
    assert_eq!(
        engine
            .resolve_color(SlideId(999), ObjectId(2))
            .expect_err("unknown slide")
            .code,
        DiagnosticCode::UnknownSlide
    );
    assert_eq!(
        engine
            .resolve_color(SlideId(100), ObjectId(999))
            .expect_err("unknown element")
            .code,
        DiagnosticCode::UnknownElement
    );
    assert_eq!(
        engine
            .set_theme_color(ThemeId(999), ThemeColorSlot::Accent1, RgbColor::BLACK)
            .expect_err("unknown theme")
            .code,
        DiagnosticCode::UnknownTheme
    );
    assert_eq!(
        engine
            .set_master_background(MasterId(999), None)
            .expect_err("unknown master")
            .code,
        DiagnosticCode::UnknownMaster
    );
    assert_eq!(
        engine
            .set_layout_background(LayoutId(999), None)
            .expect_err("unknown layout")
            .code,
        DiagnosticCode::UnknownLayout
    );
    assert_eq!(
        engine
            .set_slide_background(SlideId(999), None)
            .expect_err("unknown slide")
            .code,
        DiagnosticCode::UnknownSlide
    );
    assert_eq!(
        engine
            .set_slide_hidden(SlideId(999), true)
            .expect_err("unknown slide")
            .code,
        DiagnosticCode::UnknownSlide
    );
    assert_eq!(
        engine
            .set_master_theme(MasterId(1), ThemeId(999))
            .expect_err("unknown theme")
            .code,
        DiagnosticCode::UnknownTheme
    );
    assert_eq!(
        engine
            .replace_theme(theme(999, RgbColor::BLACK, "A", "B"))
            .expect_err("unknown theme")
            .code,
        DiagnosticCode::UnknownTheme
    );
    assert_eq!(
        engine
            .set_theme_font_family(ThemeId(999), FontRole::Major, FontScript::Latin, "Arial")
            .expect_err("unknown theme")
            .code,
        DiagnosticCode::UnknownTheme
    );
    assert_eq!(
        engine
            .set_master_theme(MasterId(999), ThemeId(1))
            .expect_err("unknown master")
            .code,
        DiagnosticCode::UnknownMaster
    );

    if let Some(slide) = engine.slide_mut(SlideId(100)) {
        slide
            .elements
            .push(SlideElement::new(ObjectId(2), "Duplicate").with_geometry(geometry(0, 0, 1, 1)));
    }
    let error = engine
        .resolve_color(SlideId(100), ObjectId(2))
        .expect_err("duplicate element");
    assert_eq!(error.code, DiagnosticCode::DuplicateElementId);
    assert!(engine
        .validate()
        .expect_err("duplicate element")
        .iter()
        .any(|diagnostic| diagnostic.code == DiagnosticCode::DuplicateElementId));
}

#[test]
fn invalid_styles_geometry_and_setter_inputs_are_diagnosed_and_leave_state_unchanged() {
    let mut engine = two_slide_engine();
    let before = engine.clone();

    // Invalid color transform through setter.
    let background = Some(Background::solid(ColorRef::rgb(1, 2, 3).tint(100_001)));
    assert_eq!(
        engine
            .set_master_background(MasterId(1), background)
            .expect_err("invalid color")
            .code,
        DiagnosticCode::InvalidColor
    );
    assert_eq!(engine, before);

    // Invalid font family through setter.
    assert_eq!(
        engine
            .set_theme_font_family(ThemeId(1), FontRole::Major, FontScript::Latin, " ")
            .expect_err("invalid font")
            .code,
        DiagnosticCode::InvalidFont
    );
    assert_eq!(engine, before);

    // Invalid style values on insertion: named font whitespace, zero size,
    // invalid color transform.
    let error = engine
        .insert_slide(
            Slide::new(SlideId(300), "Bad font", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Box")
                    .with_geometry(geometry(0, 0, 1, 1))
                    .with_font(FontChoice::named(" Trailing ")),
            ),
        )
        .expect_err("invalid named font");
    assert_eq!(error.code, DiagnosticCode::InvalidFont);
    let error = engine
        .insert_slide(
            Slide::new(SlideId(300), "Zero size", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Box")
                    .with_geometry(geometry(0, 0, 1, 1))
                    .with_text_style(TextStyle::new().with_size_hundredths_pt(0)),
            ),
        )
        .expect_err("zero size");
    assert_eq!(error.code, DiagnosticCode::InvalidTextStyle);
    let error = engine
        .insert_slide(
            Slide::new(SlideId(300), "Bad transform", LayoutId(10))
                .with_background(Background::solid(ColorRef::rgb(0, 0, 0).alpha(100_001))),
        )
        .expect_err("invalid transform");
    assert_eq!(error.code, DiagnosticCode::InvalidColor);
    assert_eq!(engine.validate(), Ok(()));

    // Missing geometry on a non-placeholder element is diagnosed at insert
    // and by validate.
    let error = engine
        .insert_slide(
            Slide::new(SlideId(300), "Missing geometry", LayoutId(10))
                .with_element(SlideElement::new(ObjectId(2), "Text box")),
        )
        .expect_err("missing geometry");
    assert_eq!(error.code, DiagnosticCode::MissingGeometry);

    // Mutate a stored element to an invalid style and check validate reports
    // each problem, sorted and deduplicated.
    if let Some(slide) = engine.slide_mut(SlideId(101)) {
        slide.elements[0].text_style.size_hundredths_pt = Some(0);
        slide.elements[0].text_style.font = Some(FontChoice::named("\tbad"));
        slide.background = Some(Background::solid(ColorRef::rgb(0, 0, 0).tint(100_001)));
    }
    let first = engine.validate().expect_err("mutated invalid slide");
    let second = engine.validate().expect_err("same result");
    assert_eq!(first, second);
    assert!(first.windows(2).all(|pair| pair[0] <= pair[1]));
    for code in [
        DiagnosticCode::InvalidColor,
        DiagnosticCode::InvalidFont,
        DiagnosticCode::InvalidTextStyle,
    ] {
        assert!(
            first.iter().any(|diagnostic| diagnostic.code == code),
            "missing diagnostic {code}"
        );
    }
}

#[test]
fn validation_is_deterministic_over_all_collections() {
    let mut engine = InheritanceEngine::new();
    for id in [1_u8, 2, 3] {
        engine
            .insert_theme(theme(
                u32::from(id),
                RgbColor::new(id, 0, 0),
                "Major",
                "Minor",
            ))
            .expect("theme");
    }
    let master =
        SlideMaster::new(MasterId(10), "Valid", ThemeId(1)).with_placeholder(title_placeholder());
    engine.insert_master(master).expect("master");
    engine
        .insert_layout(
            SlideLayout::new(LayoutId(10), "Layout", MasterId(10)).with_placeholder(
                LayoutPlaceholder::new(PlaceholderId(0), PlaceholderKind::Title),
            ),
        )
        .expect("layout");
    engine
        .insert_slide(
            Slide::new(SlideId(100), "Slide", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Title").with_placeholder(PlaceholderRef::by_idx(0)),
            ),
        )
        .expect("slide");
    assert_eq!(engine.validate(), Ok(()));

    // Break several unrelated invariants across themes, masters, layouts and
    // slides; diagnostics must be deterministic, sorted and deduplicated.
    if let Some(invalid_theme) = engine.theme_mut(ThemeId(3)) {
        invalid_theme.name.clear();
    }
    if let Some(stored_master) = engine.master_mut(MasterId(10)) {
        stored_master.placeholders.push(title_placeholder());
    }
    if let Some(layout) = engine.layout_mut(LayoutId(10)) {
        layout.master = MasterId(999);
    }
    if let Some(slide) = engine.slide_mut(SlideId(100)) {
        slide.layout = LayoutId(999);
    }

    let first = engine.validate().expect_err("invalid state");
    let second = engine.validate().expect_err("invalid state");
    assert_eq!(first, second);
    assert!(first.windows(2).all(|pair| pair[0] <= pair[1]));
    assert_eq!(first, {
        let mut copy = first.clone();
        copy.sort();
        copy.dedup();
        copy
    });
    for code in [
        DiagnosticCode::InvalidTheme,
        DiagnosticCode::DuplicatePlaceholderId,
        DiagnosticCode::BrokenLayoutMaster,
        DiagnosticCode::BrokenSlideLayout,
    ] {
        assert!(
            first.iter().any(|diagnostic| diagnostic.code == code),
            "missing diagnostic {code}"
        );
    }
}

// ---------------------------------------------------------------------------
// Wave 11G blockers: ECMA-376 color transforms, per-script fonts, AC2 layout
// diagnostics and AC3 save/reopen/reapply-layout persistence.
// ---------------------------------------------------------------------------

#[test]
fn ecma376_tint_endpoints_midpoint_and_alpha_vs_alpha_mod() {
    let theme = theme(
        1,
        RgbColor::new(0x44, 0x72, 0xC4),
        "Calibri Light",
        "Calibri",
    );
    let base = RgbColor::new(100, 50, 200);

    // ECMA-376 a:tint: 100_000 unchanged (100% base), 0 is white.
    assert_eq!(
        theme
            .resolve_color(&ColorRef::from_rgb(base).tint(100_000))
            .expect("unchanged tint")
            .to_rgb(),
        base
    );
    assert_eq!(
        theme
            .resolve_color(&ColorRef::from_rgb(base).tint(0))
            .expect("white tint")
            .to_rgb(),
        RgbColor::WHITE
    );
    // 50_000: c * 0.5 + 255 * 0.5, half-up.
    assert_eq!(
        theme
            .resolve_color(&ColorRef::from_rgb(base).tint(50_000))
            .expect("midpoint tint")
            .to_rgb(),
        RgbColor::new(178, 153, 228)
    );

    // a:alpha sets opacity directly; repeating it replaces rather than scales.
    let direct = theme
        .resolve_color(&ColorRef::from_rgb(base).alpha(50_000))
        .expect("direct alpha");
    assert_eq!(direct.alpha, 128);
    let direct_again = theme
        .resolve_color(&ColorRef::from_rgb(base).alpha(50_000).alpha(25_000))
        .expect("direct alpha replaced");
    assert_eq!(direct_again.alpha, 64);
    assert_eq!(
        theme
            .resolve_color(&ColorRef::from_rgb(base).alpha(0))
            .expect("transparent")
            .alpha,
        0
    );

    // a:alphaMod multiplies the current opacity.
    let modded = theme
        .resolve_color(&ColorRef::from_rgb(base).alpha_mod(50_000))
        .expect("alphaMod");
    assert_eq!(modded.alpha, 128);
    let stacked = theme
        .resolve_color(&ColorRef::from_rgb(base).alpha_mod(50_000).alpha_mod(50_000))
        .expect("stacked alphaMod");
    assert_eq!(stacked.alpha, 64);
    let mixed = theme
        .resolve_color(&ColorRef::from_rgb(base).alpha(50_000).alpha_mod(50_000))
        .expect("alpha then alphaMod");
    assert_eq!(mixed.alpha, 64);
    assert_eq!(ColorTransform::AlphaMod(50_000).raw(), 50_000);
    assert_eq!(ColorTransform::Alpha(25_000).raw(), 25_000);
}

#[test]
fn independent_script_font_overrides_inherit_unset_scripts() {
    let mut engine = base_engine();
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.placeholders[0].text_style = TextStyle::new();
        master.default_text_styles.title =
            TextStyle::new().with_complex_script_font(FontChoice::named("Tahoma"));
    }
    if let Some(layout) = engine.layout_mut(LayoutId(10)) {
        layout.placeholders[0].text_style =
            TextStyle::new().with_latin_font(FontChoice::named("Roboto"));
    }
    engine
        .insert_slide(
            Slide::new(SlideId(100), "Slide EA override", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Title")
                    .with_placeholder(PlaceholderRef::by_idx(0))
                    .with_text_style(
                        TextStyle::new()
                            .with_east_asian_font(FontChoice::named("Noto Sans CJK SC")),
                    ),
            ),
        )
        .expect("slide 100");
    engine
        .insert_slide(
            Slide::new(SlideId(101), "All inherited", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Title").with_placeholder(PlaceholderRef::by_idx(0)),
            ),
        )
        .expect("slide 101");
    engine
        .insert_slide(
            Slide::new(SlideId(102), "All-script plus Latin", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Title")
                    .with_placeholder(PlaceholderRef::by_idx(0))
                    .with_text_style(
                        TextStyle::new()
                            .with_font(FontChoice::named("All Scripts"))
                            .with_latin_font(FontChoice::named("Cambria")),
                    ),
            ),
        )
        .expect("slide 102");

    let slide_100 = engine
        .resolve_element(SlideId(100), ObjectId(2))
        .expect("slide 100 resolved");
    assert_eq!(slide_100.fonts.latin, "Roboto");
    assert_eq!(slide_100.fonts.east_asian, "Noto Sans CJK SC");
    assert_eq!(slide_100.fonts.complex_script, "Tahoma");
    assert_eq!(
        slide_100.font_sources.latin,
        ResolutionSource::LayoutPlaceholder
    );
    assert_eq!(
        slide_100.font_sources.east_asian,
        ResolutionSource::SlideElement
    );
    assert_eq!(
        slide_100.font_sources.complex_script,
        ResolutionSource::MasterDefaultStyle
    );
    let latin = engine
        .resolve_font(SlideId(100), ObjectId(2), FontScript::Latin)
        .expect("latin");
    let east_asian = engine
        .resolve_font(SlideId(100), ObjectId(2), FontScript::EastAsian)
        .expect("ea");
    let complex_script = engine
        .resolve_font(SlideId(100), ObjectId(2), FontScript::ComplexScript)
        .expect("cs");
    assert_eq!(
        (latin.family.as_str(), latin.source),
        ("Roboto", ResolutionSource::LayoutPlaceholder)
    );
    assert_eq!(
        (east_asian.family.as_str(), east_asian.source),
        ("Noto Sans CJK SC", ResolutionSource::SlideElement)
    );
    assert_eq!(
        (complex_script.family.as_str(), complex_script.source),
        ("Tahoma", ResolutionSource::MasterDefaultStyle)
    );

    let slide_101 = engine
        .resolve_element(SlideId(101), ObjectId(2))
        .expect("slide 101 resolved");
    assert_eq!(slide_101.fonts.latin, "Roboto");
    assert_eq!(slide_101.fonts.east_asian, "Microsoft YaHei Light");
    assert_eq!(slide_101.fonts.complex_script, "Tahoma");
    assert_eq!(
        slide_101.font_sources.east_asian,
        ResolutionSource::ThemeDefault
    );

    let slide_102 = engine
        .resolve_element(SlideId(102), ObjectId(2))
        .expect("slide 102 resolved");
    assert_eq!(slide_102.fonts.latin, "Cambria");
    assert_eq!(slide_102.fonts.east_asian, "All Scripts");
    assert_eq!(slide_102.fonts.complex_script, "All Scripts");
    assert_eq!(
        slide_102.font_sources.east_asian,
        ResolutionSource::SlideElement
    );

    // Editing one script in the theme propagates only to scripts that still
    // inherit; the explicit slide East Asian override stays intact.
    engine
        .set_theme_font_family(ThemeId(1), FontRole::Major, FontScript::EastAsian, "SimHei")
        .expect("theme ea");
    engine
        .set_theme_font_family(ThemeId(1), FontRole::Major, FontScript::Latin, "Inter")
        .expect("theme latin");
    let slide_100_after = engine
        .resolve_element(SlideId(100), ObjectId(2))
        .expect("slide 100 after");
    assert_eq!(slide_100_after.fonts.latin, "Roboto");
    assert_eq!(slide_100_after.fonts.east_asian, "Noto Sans CJK SC");
    assert_eq!(slide_100_after.fonts.complex_script, "Tahoma");
    let slide_101_after = engine
        .resolve_element(SlideId(101), ObjectId(2))
        .expect("slide 101 after");
    assert_eq!(slide_101_after.fonts.east_asian, "SimHei");
    assert_eq!(
        slide_101_after.font_sources.east_asian,
        ResolutionSource::ThemeDefault
    );
    assert_eq!(slide_101_after.fonts.latin, "Roboto");

    // Per-script named fonts are syntax-validated like all-script fonts.
    let error = engine
        .insert_slide(
            Slide::new(SlideId(103), "Bad script font", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(2), "Title")
                    .with_placeholder(PlaceholderRef::by_idx(0))
                    .with_east_asian_font(FontChoice::named("Bad\nFont")),
            ),
        )
        .expect_err("invalid per-script font");
    assert_eq!(error.code, DiagnosticCode::InvalidFont);
}

#[test]
fn mixed_script_layout_missing_font_and_overflow_diagnostics() {
    let fonts = setjoin_presentation_format::master_theme::ResolvedFontSet {
        latin: "Aptos".to_owned(),
        east_asian: "Microsoft YaHei".to_owned(),
        complex_script: "Arial".to_owned(),
    };
    let runs = segment_script_runs("Hello 世界 مرحبا", &fonts);
    assert_eq!(runs.len(), 3);
    assert_eq!(runs[0].text, "Hello ");
    assert_eq!(runs[0].script, FontScript::Latin);
    assert_eq!(runs[0].family, "Aptos");
    assert_eq!(runs[1].text, "世界 ");
    assert_eq!(runs[1].script, FontScript::EastAsian);
    assert_eq!(runs[1].family, "Microsoft YaHei");
    assert_eq!(runs[2].text, "مرحبا");
    assert_eq!(runs[2].script, FontScript::ComplexScript);
    assert_eq!(runs[2].family, "Arial");

    // Missing family yields a structured missing-font diagnostic and a
    // deterministic fallback, distinct from syntax validation.
    let catalog = FontCatalog::new()
        .with_family("Calibri")
        .with_family("Arial")
        .with_family("Microsoft YaHei")
        .with_family("SimSun");
    let (resolved, diagnostics) =
        resolve_font_availability(&fonts, &catalog).expect("valid syntax");
    assert_eq!(resolved.latin, "Arial");
    assert_eq!(resolved.east_asian, "Microsoft YaHei");
    assert_eq!(resolved.complex_script, "Arial");
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].code, DiagnosticCode::MissingFont);
    assert_eq!(diagnostics[0].code.as_str(), "missing-font");
    assert!(diagnostics[0].detail.contains("Aptos"));
    assert!(diagnostics[0].detail.contains("Arial"));
    assert_ne!(DiagnosticCode::MissingFont, DiagnosticCode::InvalidFont);

    let invalid_fonts = setjoin_presentation_format::master_theme::ResolvedFontSet {
        latin: "Bad\nFont".to_owned(),
        east_asian: "Microsoft YaHei".to_owned(),
        complex_script: "Arial".to_owned(),
    };
    let error = resolve_font_availability(&invalid_fonts, &catalog)
        .expect_err("invalid syntax is invalid-font");
    assert_eq!(error.code, DiagnosticCode::InvalidFont);

    // Deterministic mixed CJK/Latin/Complex Script wrapping. At 18 pt one em
    // is 228_600 EMU, narrow glyphs are half an em, line height is 1.2 em
    // (274_320 EMU). A 4-em by 2-line box fits exactly two wrapped lines.
    let box_geometry = geometry(0, 0, 4 * 228_600, 2 * 274_320);
    let layout = layout_text(
        "Hello 世界 مرحبا",
        &fonts,
        DEFAULT_TEXT_SIZE_HUNDREDTHS_PT,
        box_geometry,
        &catalog,
    )
    .expect("layout");
    assert_eq!(layout.fonts.latin, "Arial");
    assert_eq!(layout.runs.len(), 3);
    assert_eq!(layout.lines.len(), 2);
    assert_eq!(layout.lines[0].text, "Hello 世");
    assert_eq!(layout.lines[1].text, "界 مرحبا");
    assert_eq!(layout.lines[0].width_emu, 4 * 228_600);
    assert_eq!(layout.lines[1].width_emu, 4 * 228_600);
    assert_eq!(layout.line_height_emu, 274_320);
    assert_eq!(layout.required_height_emu, 2 * 274_320);
    assert!(!layout.overflow);
    assert!(layout
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == DiagnosticCode::MissingFont));
    assert!(!layout
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == DiagnosticCode::TextOverflow));
    // Repeated layout is deterministic.
    assert_eq!(
        layout,
        layout_text(
            "Hello 世界 مرحبا",
            &fonts,
            DEFAULT_TEXT_SIZE_HUNDREDTHS_PT,
            box_geometry,
            &catalog
        )
        .expect("same layout")
    );
    // The Latin line runs carry the fallback family.
    assert_eq!(layout.lines[0].runs[0].family, "Arial");
    assert_eq!(layout.lines[0].runs[1].family, "Microsoft YaHei");

    // Height overflow emits a structured text-overflow warning.
    let short_box = geometry(0, 0, 4 * 228_600, 274_320);
    let overflow_height = layout_text(
        "Hello 世界 مرحبا",
        &fonts,
        DEFAULT_TEXT_SIZE_HUNDREDTHS_PT,
        short_box,
        &catalog,
    )
    .expect("overflow height layout");
    assert!(overflow_height.overflow);
    let warning = overflow_height
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == DiagnosticCode::TextOverflow)
        .expect("text-overflow diagnostic");
    assert_eq!(warning.code.as_str(), "text-overflow");
    assert!(warning.detail.contains("requires"));

    // Width overflow when a single glyph is wider than the box.
    let narrow_box = geometry(0, 0, 100_000, 1_000_000);
    let overflow_width = layout_text(
        "世界",
        &fonts,
        DEFAULT_TEXT_SIZE_HUNDREDTHS_PT,
        narrow_box,
        &catalog,
    )
    .expect("overflow width layout");
    assert!(overflow_width.overflow);
    assert!(overflow_width
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == DiagnosticCode::TextOverflow));

    // Empty text fits every box and invalid size/geometry remain explicit.
    let empty = layout_text(
        "",
        &fonts,
        DEFAULT_TEXT_SIZE_HUNDREDTHS_PT,
        short_box,
        &catalog,
    )
    .expect("empty text");
    assert!(empty.lines.is_empty());
    assert!(!empty.overflow);
    let bad_size = layout_text("x", &fonts, 0, short_box, &catalog).expect_err("zero size");
    assert_eq!(bad_size.code, DiagnosticCode::InvalidTextStyle);
    let bad_geometry = layout_text(
        "x",
        &fonts,
        DEFAULT_TEXT_SIZE_HUNDREDTHS_PT,
        geometry(0, 0, -1, 1),
        &catalog,
    )
    .expect_err("negative geometry");
    assert_eq!(bad_geometry.code, DiagnosticCode::InvalidGeometry);

    // Engine helper resolves inherited fonts/geometry/size into the layout.
    let mut engine = base_engine();
    if let Some(master) = engine.master_mut(MasterId(1)) {
        master.placeholders[1].text_style = TextStyle::new().with_size_hundredths_pt(1_800);
    }
    engine
        .insert_slide(
            Slide::new(SlideId(100), "Layout", LayoutId(10)).with_element(
                SlideElement::new(ObjectId(3), "Body").with_placeholder(PlaceholderRef::by_idx(1)),
            ),
        )
        .expect("slide");
    let engine_layout = engine
        .layout_element(SlideId(100), ObjectId(3), "Hello 世界", &catalog)
        .expect("engine layout");
    assert_eq!(engine_layout.box_width_emu, 1200);
    assert!(engine_layout.overflow);
}

mod pptx_roundtrip_fixture {
    use std::collections::BTreeMap;
    use std::io::{Cursor, Read, Write};

    use setjoin_presentation_format::master_theme::Geometry;

    pub const SLIDE_ID: u32 = 256;
    pub const THEME_PART: &str = "ppt/theme/theme1.xml";
    pub const MASTER_PART: &str = "ppt/slideMasters/slideMaster1.xml";
    pub const LAYOUT1_PART: &str = "ppt/slideLayouts/slideLayout1.xml";
    pub const LAYOUT2_PART: &str = "ppt/slideLayouts/slideLayout2.xml";
    pub const SLIDE_PART: &str = "ppt/slides/slide1.xml";
    pub const SLIDE_RELS_PART: &str = "ppt/slides/_rels/slide1.xml.rels";

    pub const MASTER_TITLE: Geometry = Geometry::new(100, 100, 1000, 200);
    pub const MASTER_BODY: Geometry = Geometry::new(100, 400, 1000, 600);
    pub const MASTER_SUBTITLE: Geometry = Geometry::new(100, 1100, 1000, 300);
    pub const LAYOUT1_TITLE: Geometry = Geometry::new(200, 150, 900, 180);
    pub const LAYOUT1_BODY: Geometry = Geometry::new(200, 450, 900, 580);
    pub const LAYOUT2_TITLE: Geometry = Geometry::new(300, 160, 800, 170);
    pub const LAYOUT2_SUBTITLE: Geometry = Geometry::new(300, 1200, 800, 250);
    pub const LOCAL_BODY: Geometry = Geometry::new(999, 888, 777, 666);

    const A_NS: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
    const P_NS: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
    const R_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const REL_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
    const CT_NS: &str = "http://schemas.openxmlformats.org/package/2006/content-types";

    fn xfrm(geometry: Geometry) -> String {
        format!(
            "<a:xfrm><a:off x=\"{}\" y=\"{}\"/><a:ext cx=\"{}\" cy=\"{}\"/></a:xfrm><a:prstGeom prst=\"rect\"><a:avLst/></a:prstGeom>",
            geometry.x, geometry.y, geometry.width, geometry.height
        )
    }

    fn sp_tree(shapes: &[String]) -> String {
        format!(
            "<p:spTree><p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr><a:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"0\" cy=\"0\"/><a:chOff x=\"0\" y=\"0\"/><a:chExt cx=\"0\" cy=\"0\"/></a:xfrm></p:grpSpPr>{}</p:spTree>",
            shapes.join("")
        )
    }

    fn placeholder_shape(id: u32, name: &str, ph: &str, sp_pr: &str, paragraphs: &str) -> String {
        format!(
            "<p:sp><p:nvSpPr><p:cNvPr id=\"{id}\" name=\"{name}\"/><p:cNvSpPr><a:spLocks noGrp=\"1\"/></p:cNvSpPr><p:nvPr>{ph}</p:nvPr></p:nvSpPr><p:spPr>{sp_pr}</p:spPr><p:txBody><a:bodyPr/><a:lstStyle/>{paragraphs}</p:txBody></p:sp>"
        )
    }

    fn empty_paragraph() -> &'static str {
        "<a:p><a:endParaRPr lang=\"en-US\"/></a:p>"
    }

    fn layout_placeholder(id: u32, name: &str, ph: &str, geometry: Option<Geometry>) -> String {
        let sp_pr = geometry.map(xfrm).unwrap_or_default();
        placeholder_shape(id, name, ph, &sp_pr, empty_paragraph())
    }

    fn theme_xml() -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<a:theme xmlns:a=\"{A_NS}\" name=\"D02 Round Trip\"><a:themeElements><a:clrScheme name=\"D02\"><a:dk1><a:srgbClr val=\"000000\"/></a:dk1><a:lt1><a:srgbClr val=\"FFFFFF\"/></a:lt1><a:dk2><a:srgbClr val=\"1F2937\"/></a:dk2><a:lt2><a:srgbClr val=\"F3F4F6\"/></a:lt2><a:accent1><a:srgbClr val=\"2563EB\"/></a:accent1><a:accent2><a:srgbClr val=\"DC2626\"/></a:accent2><a:accent3><a:srgbClr val=\"16A34A\"/></a:accent3><a:accent4><a:srgbClr val=\"D97706\"/></a:accent4><a:accent5><a:srgbClr val=\"7C3AED\"/></a:accent5><a:accent6><a:srgbClr val=\"0891B2\"/></a:accent6><a:hlink><a:srgbClr val=\"2563EB\"/></a:hlink><a:folHlink><a:srgbClr val=\"7C3AED\"/></a:folHlink></a:clrScheme><a:fontScheme name=\"D02\"><a:majorFont><a:latin typeface=\"Aptos Display\"/><a:ea typeface=\"Microsoft YaHei\"/><a:cs typeface=\"\"/></a:majorFont><a:minorFont><a:latin typeface=\"Aptos\"/><a:ea typeface=\"Microsoft YaHei\"/><a:cs typeface=\"\"/></a:minorFont></a:fontScheme><a:fmtScheme name=\"D02\"><a:fillStyleLst><a:solidFill><a:schemeClr val=\"phClr\"/></a:solidFill></a:fillStyleLst><a:lnStyleLst><a:ln w=\"6350\"><a:solidFill><a:schemeClr val=\"phClr\"/></a:solidFill></a:ln></a:lnStyleLst><a:effectStyleLst><a:effectStyle><a:effectLst/></a:effectStyle></a:effectStyleLst><a:bgFillStyleLst><a:solidFill><a:schemeClr val=\"phClr\"/></a:solidFill></a:bgFillStyleLst></a:fmtScheme></a:themeElements></a:theme>\n"
        )
    }

    fn master_xml() -> String {
        let shapes = [
            layout_placeholder(
                2,
                "Master Title",
                "<p:ph type=\"title\"/>",
                Some(MASTER_TITLE),
            ),
            layout_placeholder(
                3,
                "Master Body",
                "<p:ph type=\"body\" idx=\"1\"/>",
                Some(MASTER_BODY),
            ),
            layout_placeholder(
                4,
                "Master Subtitle",
                "<p:ph type=\"subTitle\" idx=\"2\"/>",
                Some(MASTER_SUBTITLE),
            ),
        ];
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<p:sldMaster xmlns:a=\"{A_NS}\" xmlns:r=\"{R_NS}\" xmlns:p=\"{P_NS}\"><p:cSld><p:bg><p:bgRef idx=\"1001\"><a:schemeClr val=\"bg1\"/></p:bgRef></p:bg>{}</p:cSld><p:clrMap bg1=\"lt1\" tx1=\"dk1\" bg2=\"lt2\" tx2=\"dk2\" accent1=\"accent1\" accent2=\"accent2\" accent3=\"accent3\" accent4=\"accent4\" accent5=\"accent5\" accent6=\"accent6\" hlink=\"hlink\" folHlink=\"folHlink\"/><p:sldLayoutIdLst><p:sldLayoutId id=\"2147483649\" r:id=\"rId1\"/><p:sldLayoutId id=\"2147483650\" r:id=\"rId2\"/></p:sldLayoutIdLst></p:sldMaster>\n",
            sp_tree(&shapes)
        )
    }

    fn layout_xml(name: &str, shapes: &[String]) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<p:sldLayout xmlns:a=\"{A_NS}\" xmlns:r=\"{R_NS}\" xmlns:p=\"{P_NS}\" type=\"title\" preserve=\"1\"><p:cSld name=\"{name}\">{}</p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sldLayout>\n",
            sp_tree(shapes)
        )
    }

    fn layout1_xml() -> String {
        layout_xml(
            "Layout One",
            &[
                layout_placeholder(
                    2,
                    "Layout Title",
                    "<p:ph type=\"title\"/>",
                    Some(LAYOUT1_TITLE),
                ),
                layout_placeholder(
                    3,
                    "Layout Body",
                    "<p:ph type=\"body\" idx=\"1\"/>",
                    Some(LAYOUT1_BODY),
                ),
            ],
        )
    }

    fn layout2_xml() -> String {
        layout_xml(
            "Layout Two",
            &[
                layout_placeholder(
                    2,
                    "Layout Title",
                    "<p:ph type=\"title\"/>",
                    Some(LAYOUT2_TITLE),
                ),
                layout_placeholder(3, "Layout Body", "<p:ph type=\"body\" idx=\"1\"/>", None),
                layout_placeholder(
                    4,
                    "Layout Subtitle",
                    "<p:ph type=\"subTitle\" idx=\"2\"/>",
                    Some(LAYOUT2_SUBTITLE),
                ),
            ],
        )
    }

    fn slide_xml() -> String {
        let title_paragraph = "<a:p><a:r><a:rPr lang=\"en-US\" sz=\"3200\" b=\"1\" dirty=\"0\"><a:solidFill><a:srgbClr val=\"FF0000\"/></a:solidFill></a:rPr><a:t>Hello 世界</a:t></a:r><a:endParaRPr lang=\"en-US\"/></a:p>";
        let body_paragraph = "<a:p><a:r><a:rPr lang=\"en-US\" sz=\"2000\" dirty=\"0\"/><a:t>Body 文本</a:t></a:r><a:endParaRPr lang=\"en-US\"/></a:p>";
        let shapes = [
            placeholder_shape(2, "Title 1", "<p:ph type=\"title\"/>", "", title_paragraph),
            placeholder_shape(
                3,
                "Content Placeholder 2",
                "<p:ph type=\"body\" idx=\"1\"/>",
                &xfrm(LOCAL_BODY),
                body_paragraph,
            ),
        ];
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<p:sld xmlns:a=\"{A_NS}\" xmlns:r=\"{R_NS}\" xmlns:p=\"{P_NS}\"><p:cSld>{}</p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sld>\n",
            sp_tree(&shapes)
        )
    }

    fn presentation_xml() -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<p:presentation xmlns:a=\"{A_NS}\" xmlns:r=\"{R_NS}\" xmlns:p=\"{P_NS}\"><p:sldMasterIdLst><p:sldMasterId id=\"2147483648\" r:id=\"rId1\"/></p:sldMasterIdLst><p:sldIdLst><p:sldId id=\"256\" r:id=\"rId2\"/></p:sldIdLst><p:sldSz cx=\"12192000\" cy=\"6858000\"/><p:notesSz cx=\"6858000\" cy=\"9144000\"/></p:presentation>\n"
        )
    }

    fn content_types_xml() -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Types xmlns=\"{CT_NS}\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/><Override PartName=\"/ppt/slides/slide1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slide+xml\"/><Override PartName=\"/ppt/slideLayouts/slideLayout1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml\"/><Override PartName=\"/ppt/slideLayouts/slideLayout2.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml\"/><Override PartName=\"/ppt/slideMasters/slideMaster1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml\"/><Override PartName=\"/ppt/theme/theme1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.theme+xml\"/></Types>\n"
        )
    }

    pub fn bytes() -> Vec<u8> {
        let mut parts: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
        parts.insert("[Content_Types].xml", content_types_xml().into_bytes());
        parts.insert(
            "_rels/.rels",
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"{REL_NS}\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"ppt/presentation.xml\"/></Relationships>\n"
            )
            .into_bytes(),
        );
        parts.insert("ppt/presentation.xml", presentation_xml().into_bytes());
        parts.insert(
            "ppt/_rels/presentation.xml.rels",
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"{REL_NS}\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster\" Target=\"slideMasters/slideMaster1.xml\"/><Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide\" Target=\"slides/slide1.xml\"/></Relationships>\n"
            )
            .into_bytes(),
        );
        parts.insert(THEME_PART, theme_xml().into_bytes());
        parts.insert(MASTER_PART, master_xml().into_bytes());
        parts.insert(
            "ppt/slideMasters/_rels/slideMaster1.xml.rels",
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"{REL_NS}\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout\" Target=\"../slideLayouts/slideLayout1.xml\"/><Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout\" Target=\"../slideLayouts/slideLayout2.xml\"/><Relationship Id=\"rId3\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme\" Target=\"../theme/theme1.xml\"/></Relationships>\n"
            )
            .into_bytes(),
        );
        parts.insert(LAYOUT1_PART, layout1_xml().into_bytes());
        parts.insert(LAYOUT2_PART, layout2_xml().into_bytes());
        let layout_rels = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"{REL_NS}\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster\" Target=\"../slideMasters/slideMaster1.xml\"/></Relationships>\n"
        );
        parts.insert(
            "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
            layout_rels.clone().into_bytes(),
        );
        parts.insert(
            "ppt/slideLayouts/_rels/slideLayout2.xml.rels",
            layout_rels.into_bytes(),
        );
        parts.insert(SLIDE_PART, slide_xml().into_bytes());
        parts.insert(
            SLIDE_RELS_PART,
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"{REL_NS}\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout\" Target=\"../slideLayouts/slideLayout1.xml\"/></Relationships>\n"
            )
            .into_bytes(),
        );

        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, data) in parts {
            writer.start_file(name, options).expect("zip entry");
            writer.write_all(&data).expect("zip write");
        }
        writer.finish().expect("zip finish").into_inner()
    }

    pub fn read_part(bytes: &[u8], name: &str) -> String {
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).expect("zip open");
        let mut file = archive.by_name(name).expect("zip part exists");
        let mut out = String::new();
        file.read_to_string(&mut out).expect("utf-8 part");
        out
    }

    pub fn with_part(bytes: &[u8], name: &str, content: &str) -> Vec<u8> {
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).expect("zip open");
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index).expect("zip entry");
            let entry_name = entry.name().expect("zip name").into_owned();
            let mut data = Vec::new();
            if entry_name == name {
                data.extend_from_slice(content.as_bytes());
            } else {
                entry.read_to_end(&mut data).expect("zip read");
            }
            writer.start_file(entry_name, options).expect("zip entry");
            writer.write_all(&data).expect("zip write");
        }
        writer.finish().expect("zip finish").into_inner()
    }
}

#[test]
fn distinct_layout_targets_cannot_share_a_numeric_id() {
    use pptx_roundtrip_fixture as fixture;

    let bytes = fixture::bytes();
    let master =
        fixture::read_part(&bytes, fixture::MASTER_PART).replace("2147483650", "02147483649");
    let bytes = fixture::with_part(&bytes, fixture::MASTER_PART, &master);
    let refused = open(bytes.clone())
        .into_read_only()
        .expect("duplicate layout id");
    assert!(refused.has_code(setjoin_presentation_format::ReadOnlyCode::InconsistentPresentation));
    assert_eq!(refused.original_bytes(), bytes);
}

#[test]
fn save_reopen_reapply_layout_round_trip_preserves_structured_text() {
    use pptx_roundtrip_fixture as fixture;

    let document = match open(fixture::bytes()) {
        OpenOutcome::Editable(document) => document,
        OpenOutcome::ReadOnly(read_only) => {
            panic!("fixture must be editable: {:?}", read_only.reasons())
        }
    };
    let initial = document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("initial title resolution");
    assert_eq!(initial.geometry, fixture::LAYOUT1_TITLE);
    assert_eq!(initial.geometry_source, ResolutionSource::LayoutPlaceholder);
    assert_eq!(initial.fonts.latin, "Aptos Display");
    assert_eq!(initial.font_source, ResolutionSource::ThemeDefault);
    assert_eq!(initial.color.to_rgb(), RgbColor::new(255, 0, 0));
    assert_eq!(initial.color_source, ResolutionSource::SlideElement);

    // Save and reopen the package before mutating anything.
    let saved = document.to_bytes().expect("first save");
    let mut reopened = match open(saved) {
        OpenOutcome::Editable(document) => document,
        OpenOutcome::ReadOnly(read_only) => {
            panic!(
                "saved package must reopen editable: {:?}",
                read_only.reasons()
            )
        }
    };

    let new_title = geometry(400, 170, 700, 160);
    let new_master_body = geometry(120, 420, 980, 620);
    let new_layout_body = geometry(320, 480, 780, 560);
    reopened
        .set_theme_color(
            fixture::THEME_PART,
            ThemeColorSlot::Accent1,
            RgbColor::new(0x12, 0x34, 0x56),
        )
        .expect("theme color persisted");
    reopened
        .set_theme_font_family(
            fixture::THEME_PART,
            FontRole::Major,
            FontScript::Latin,
            "Georgia",
        )
        .expect("theme Latin font persisted");
    reopened
        .set_theme_font_family(
            fixture::THEME_PART,
            FontRole::Major,
            FontScript::EastAsian,
            "SimSun",
        )
        .expect("theme EA font persisted");
    reopened
        .set_placeholder_geometry(
            fixture::LAYOUT2_PART,
            PlaceholderRef::by_kind(PlaceholderKind::Title),
            new_title,
        )
        .expect("layout placeholder geometry persisted");
    reopened
        .set_placeholder_geometry(
            fixture::MASTER_PART,
            PlaceholderRef::by_kind(PlaceholderKind::Body),
            new_master_body,
        )
        .expect("master placeholder geometry persisted");
    reopened
        .set_placeholder_geometry(
            fixture::LAYOUT2_PART,
            PlaceholderRef::by_kind(PlaceholderKind::Body),
            new_layout_body,
        )
        .expect("layout body placeholder geometry persisted");

    reopened
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT2_PART)
        .expect("reapply layout 2");

    let title = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("title after reapply");
    assert_eq!(title.geometry, new_title);
    assert_eq!(title.geometry_source, ResolutionSource::LayoutPlaceholder);
    assert_eq!(title.fonts.latin, "Georgia");
    assert_eq!(title.fonts.east_asian, "SimSun");
    assert_eq!(title.font_source, ResolutionSource::ThemeDefault);
    assert_eq!(title.color.to_rgb(), RgbColor::new(255, 0, 0));
    assert_eq!(title.color_source, ResolutionSource::SlideElement);
    assert!(title.bold);
    assert_eq!(title.bold_source, ResolutionSource::SlideElement);
    assert_eq!(title.size_hundredths_pt, Some(3200));
    let body = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(3))
        .expect("body after reapply");
    assert_eq!(body.geometry, fixture::LOCAL_BODY);
    assert_eq!(body.geometry_source, ResolutionSource::SlideElement);

    let snapshot = reopened.snapshot();
    assert_eq!(snapshot.slides[0].shapes.len(), 3);
    assert_eq!(
        snapshot.slides[0].shapes[0].paragraphs[0].text,
        "Hello 世界"
    );
    assert_eq!(snapshot.slides[0].shapes[1].paragraphs[0].text, "Body 文本");
    let materialized = &snapshot.slides[0].shapes[2];
    assert_eq!(
        materialized.placeholder,
        Some(PlaceholderRef {
            kind: Some(PlaceholderKind::Subtitle),
            idx: Some(2)
        })
    );
    assert_eq!(materialized.paragraphs[0].text, "");
    assert!(materialized.paragraphs[0].editable);

    // Save the mutated deck and reopen it again: all edits and structural
    // elements must survive the package round-trip.
    let saved_again = reopened.to_bytes().expect("second save");
    let final_document = match open(saved_again.clone()) {
        OpenOutcome::Editable(document) => document,
        OpenOutcome::ReadOnly(read_only) => {
            panic!(
                "second save must reopen editable: {:?}",
                read_only.reasons()
            )
        }
    };
    let final_title = final_document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("persisted title");
    assert_eq!(final_title.geometry, new_title);
    assert_eq!(
        final_title.geometry_source,
        ResolutionSource::LayoutPlaceholder
    );
    assert_eq!(final_title.fonts.latin, "Georgia");
    assert_eq!(final_title.fonts.east_asian, "SimSun");
    assert_eq!(final_title.color.to_rgb(), RgbColor::new(255, 0, 0));
    assert_eq!(final_title.color_source, ResolutionSource::SlideElement);
    let final_body = final_document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(3))
        .expect("persisted body");
    assert_eq!(final_body.geometry, fixture::LOCAL_BODY);
    assert_eq!(final_body.geometry_source, ResolutionSource::SlideElement);
    let final_snapshot = final_document.snapshot();
    assert_eq!(final_snapshot.slides[0].shapes.len(), 3);
    assert_eq!(
        final_snapshot.slides[0].shapes[0].paragraphs[0].text,
        "Hello 世界"
    );
    assert_eq!(
        final_snapshot.slides[0].shapes[1].paragraphs[0].text,
        "Body 文本"
    );
    assert_eq!(
        final_snapshot.slides[0].shapes[2].placeholder,
        Some(PlaceholderRef {
            kind: Some(PlaceholderKind::Subtitle),
            idx: Some(2)
        })
    );
    let engine = final_document
        .inheritance_engine()
        .expect("engine from reopened package");
    let master = engine.master(MasterId(1)).expect("master 1");
    let master_body = master
        .placeholders
        .iter()
        .find(|placeholder| placeholder.kind == PlaceholderKind::Body)
        .expect("master body placeholder");
    assert_eq!(master_body.geometry, new_master_body);
    let layout_two = engine.layout(LayoutId(2)).expect("layout 2");
    let layout_body = layout_two
        .placeholders
        .iter()
        .find(|placeholder| placeholder.kind == PlaceholderKind::Body)
        .expect("layout body placeholder");
    assert_eq!(layout_body.geometry, Some(new_layout_body));

    // Inspect the saved OOXML parts directly: structured placeholder shapes
    // only (no p:pic/whole-page image), local overrides intact, updated theme/
    // master/layout values present and the slide layout link rewritten.
    let slide_xml = fixture::read_part(&saved_again, fixture::SLIDE_PART);
    assert!(!slide_xml.contains("<p:pic"));
    assert!(slide_xml.contains("Hello 世界"));
    assert!(slide_xml.contains("Body 文本"));
    assert!(slide_xml.contains("<a:srgbClr val=\"FF0000\"/>"));
    assert!(slide_xml.contains("b=\"1\""));
    assert!(slide_xml.contains("x=\"999\" y=\"888\""));
    assert!(slide_xml.contains("<p:ph type=\"subTitle\" idx=\"2\"/>"));
    let rels_xml = fixture::read_part(&saved_again, fixture::SLIDE_RELS_PART);
    assert!(rels_xml.contains("Target=\"../slideLayouts/slideLayout2.xml\""));
    let theme_xml = fixture::read_part(&saved_again, fixture::THEME_PART);
    assert!(theme_xml.contains("<a:accent1><a:srgbClr val=\"123456\"/></a:accent1>"));
    assert!(theme_xml.contains("<a:latin typeface=\"Georgia\"/>"));
    assert!(theme_xml.contains("<a:ea typeface=\"SimSun\"/>"));
    let layout2_xml = fixture::read_part(&saved_again, fixture::LAYOUT2_PART);
    assert!(layout2_xml.contains("x=\"400\" y=\"170\""));
    assert!(layout2_xml.contains("x=\"320\" y=\"480\""));
    let master_xml = fixture::read_part(&saved_again, fixture::MASTER_PART);
    assert!(master_xml.contains("x=\"120\" y=\"420\""));

    // Reopen once more and reapply the original layout: text, local overrides
    // and structured elements are still preserved.
    let mut second_reopen = match open(final_document.to_bytes().expect("third save")) {
        OpenOutcome::Editable(document) => document,
        OpenOutcome::ReadOnly(read_only) => {
            panic!("third save must reopen editable: {:?}", read_only.reasons())
        }
    };
    second_reopen
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect("reapply original layout");
    let after_back = second_reopen.snapshot();
    assert_eq!(after_back.slides[0].shapes.len(), 3);
    assert_eq!(
        after_back.slides[0].shapes[0].paragraphs[0].text,
        "Hello 世界"
    );
    assert_eq!(
        after_back.slides[0].shapes[1].paragraphs[0].text,
        "Body 文本"
    );
    let saved_back = second_reopen.to_bytes().expect("save after reapply back");
    assert!(fixture::read_part(&saved_back, fixture::SLIDE_RELS_PART)
        .contains("Target=\"../slideLayouts/slideLayout1.xml\""));
    let slide_back = fixture::read_part(&saved_back, fixture::SLIDE_PART);
    assert!(!slide_back.contains("<p:pic"));
    assert!(slide_back.contains("Hello 世界"));
    assert!(slide_back.contains("<a:srgbClr val=\"FF0000\"/>"));
    assert!(slide_back.contains("x=\"999\" y=\"888\""));
}

#[test]
fn layout_text_handles_tabs_nbsp_and_crlf_without_hanging() {
    let resolved = setjoin_presentation_format::master_theme::ResolvedFontSet {
        latin: "Aptos".to_owned(),
        east_asian: "Microsoft YaHei".to_owned(),
        complex_script: "Arial".to_owned(),
    };
    let catalog = FontCatalog::new()
        .with_family("Aptos")
        .with_family("Microsoft YaHei")
        .with_family("Arial");
    // At 18 pt a narrow glyph is 114_300 EMU and a line is 274_320 EMU. The
    // 457_200 EMU box is two em wide, so the tab-terminated first token and
    // the NBSP-glued second token wrap deterministically.
    let box_geometry = geometry(0, 0, 457_200, 10 * 274_320);
    let layout = layout_text(
        "a\tb\u{00A0}c\r\nd",
        &resolved,
        DEFAULT_TEXT_SIZE_HUNDREDTHS_PT,
        box_geometry,
        &catalog,
    )
    .expect("text with tab, NBSP and CRLF lays out");
    assert_eq!(layout.lines.len(), 3);
    assert_eq!(layout.lines[0].text, "a\t");
    assert_eq!(layout.lines[0].width_emu, 228_600);
    assert_eq!(layout.lines[1].text, "b\u{00A0}c");
    assert_eq!(layout.lines[1].width_emu, 342_900);
    assert_eq!(layout.lines[2].text, "d");
    assert_eq!(layout.lines[2].width_emu, 114_300);
    assert_eq!(layout.required_width_emu, 342_900);
    assert_eq!(layout.required_height_emu, 3 * 274_320);
    assert!(!layout.overflow);
    assert!(layout.lines.iter().all(|line| !line.text.contains('\r')));
}

#[test]
fn non_text_placeholders_are_skipped_for_engine_extraction_and_geometry_edits() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let shape = |id: u32, name: &str, ph: &str, x: i64, y: i64| {
        format!(
            "<p:sp><p:nvSpPr><p:cNvPr id=\"{id}\" name=\"{name}\"/><p:cNvSpPr><a:spLocks noGrp=\"1\"/></p:cNvSpPr><p:nvPr>{ph}</p:nvPr></p:nvSpPr><p:spPr><a:xfrm><a:off x=\"{x}\" y=\"{y}\"/><a:ext cx=\"100\" cy=\"100\"/></a:xfrm></p:spPr><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:endParaRPr lang=\"en-US\"/></a:p></p:txBody></p:sp>"
        )
    };
    let layout_extra = [
        shape(10, "Picture Placeholder 9", "<p:ph type=\"pic\"/>", 11, 12),
        shape(11, "Chart Placeholder 10", "<p:ph type=\"chart\"/>", 31, 32),
        shape(12, "Table Placeholder 11", "<p:ph type=\"tbl\"/>", 41, 42),
        shape(
            13,
            "Object Placeholder 12",
            "<p:ph type=\"obj\" idx=\"3\"/>",
            51,
            52,
        ),
    ]
    .concat();
    let layout = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
        "</p:grpSpPr>",
        &format!("</p:grpSpPr>{layout_extra}"),
        1,
    );
    let master_extra = shape(
        20,
        "Master Picture Placeholder 19",
        "<p:ph type=\"pic\"/>",
        61,
        62,
    );
    let master = fixture::read_part(&base, fixture::MASTER_PART).replacen(
        "</p:grpSpPr>",
        &format!("</p:grpSpPr>{master_extra}"),
        1,
    );
    let bytes = fixture::with_part(
        &fixture::with_part(&base, fixture::LAYOUT1_PART, &layout),
        fixture::MASTER_PART,
        &master,
    );
    let mut document = editable_document(bytes);

    let engine = document
        .inheritance_engine()
        .expect("non-text placeholders must not collide with text placeholder ids");
    let stored_layout = engine.layout(LayoutId(1)).expect("layout 1");
    let mut layout_placeholders: Vec<(u32, PlaceholderKind)> = stored_layout
        .placeholders
        .iter()
        .map(|placeholder| (placeholder.id.0, placeholder.kind))
        .collect();
    layout_placeholders.sort_by_key(|(id, _)| *id);
    assert_eq!(
        layout_placeholders,
        vec![
            (0, PlaceholderKind::Title),
            (1, PlaceholderKind::Body),
            (3, PlaceholderKind::Object),
        ]
    );
    let stored_master = engine.master(MasterId(1)).expect("master 1");
    let mut master_ids: Vec<u32> = stored_master
        .placeholders
        .iter()
        .map(|placeholder| placeholder.id.0)
        .collect();
    master_ids.sort_unstable();
    assert_eq!(master_ids, vec![0, 1, 2, 3]);
    assert!(stored_master
        .placeholders
        .iter()
        .all(|placeholder| placeholder.kind != PlaceholderKind::Object || placeholder.id.0 == 3));

    document
        .set_placeholder_geometry(
            fixture::LAYOUT1_PART,
            PlaceholderRef::by_kind(PlaceholderKind::Object),
            geometry(777, 888, 99, 100),
        )
        .expect("text Object placeholder geometry persisted");
    let saved = document.to_bytes().expect("save");
    let saved_layout = fixture::read_part(&saved, fixture::LAYOUT1_PART);
    assert!(saved_layout.contains("x=\"11\" y=\"12\""));
    assert!(saved_layout.contains("x=\"31\" y=\"32\""));
    assert!(saved_layout.contains("x=\"41\" y=\"42\""));
    assert!(saved_layout.contains("x=\"777\" y=\"888\""));
    assert_eq!(saved_layout.matches("x=\"777\" y=\"888\"").count(), 1);
}

#[test]
fn reapply_layout_is_idempotent_for_bare_and_implicit_idx_placeholders() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();

    // Bare <p:ph/> has effective type="obj" and idx=0. Reapplying a layout
    // whose placeholder is also bare must not duplicate the slide shape.
    let bare_slide = fixture::read_part(&base, fixture::SLIDE_PART).replacen(
        "<p:ph type=\"title\"/>",
        "<p:ph/>",
        1,
    );
    assert!(bare_slide.contains("<p:ph/>"));
    let bare_layout = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
        "<p:ph type=\"title\"/>",
        "<p:ph/>",
        1,
    );
    assert!(bare_layout.contains("<p:ph/>"));
    let bare_bytes = fixture::with_part(
        &fixture::with_part(&base, fixture::SLIDE_PART, &bare_slide),
        fixture::LAYOUT1_PART,
        &bare_layout,
    );
    let mut bare_document = editable_document(bare_bytes);
    bare_document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect("first reapply");
    bare_document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect("second reapply");
    let bare_snapshot = bare_document.snapshot();
    assert_eq!(bare_snapshot.slides[0].shapes.len(), 2);
    let saved_bare = fixture::read_part(
        &bare_document.to_bytes().expect("save bare"),
        fixture::SLIDE_PART,
    );
    assert_eq!(saved_bare.matches("<p:ph/>").count(), 1);

    // A slide `type="body" idx="1"` placeholder binds to a layout
    // `<p:ph idx="1"/>` (effective obj) by idx without duplicating idx 1.
    let implicit_layout = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
        "<p:ph type=\"body\" idx=\"1\"/>",
        "<p:ph idx=\"1\"/>",
        1,
    );
    assert!(implicit_layout.contains("<p:ph idx=\"1\"/>"));
    let implicit_bytes = fixture::with_part(&base, fixture::LAYOUT1_PART, &implicit_layout);
    let mut implicit_document = editable_document(implicit_bytes);
    implicit_document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect("reapply implicit obj layout");
    assert_eq!(implicit_document.snapshot().slides[0].shapes.len(), 2);
    let saved_implicit = fixture::read_part(
        &implicit_document.to_bytes().expect("save implicit"),
        fixture::SLIDE_PART,
    );
    assert_eq!(saved_implicit.matches("idx=\"1\"").count(), 1);
}

#[test]
fn reapply_layout_materializes_distinct_multi_body_idx_placeholders() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    // Slide: title (implicit idx 0) + body idx 1. Target layout: title +
    // body idx 1 + a distinct body idx 2, so no raw idx collides across
    // incompatible kinds.
    let slide = fixture::read_part(&base, fixture::SLIDE_PART);
    assert!(slide.contains("<p:ph type=\"title\"/>"));
    assert!(slide.contains("<p:ph type=\"body\" idx=\"1\"/>"));
    let layout = fixture::read_part(&base, fixture::LAYOUT2_PART).replacen(
        "<p:ph type=\"subTitle\" idx=\"2\"/>",
        "<p:ph type=\"body\" idx=\"2\"/>",
        1,
    );
    assert!(layout.contains("<p:ph type=\"title\"/>"));
    assert!(layout.contains("<p:ph type=\"body\" idx=\"1\"/>"));
    assert!(layout.contains("<p:ph type=\"body\" idx=\"2\"/>"));
    let bytes = fixture::with_part(&base, fixture::LAYOUT2_PART, &layout);
    let mut document = editable_document(bytes);
    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT2_PART)
        .expect("reapply multi-body layout");
    let snapshot = document.snapshot();
    assert_eq!(snapshot.slides[0].shapes.len(), 3);
    let bindings: Vec<Option<PlaceholderRef>> = snapshot.slides[0]
        .shapes
        .iter()
        .map(|shape| shape.placeholder)
        .collect();
    assert_eq!(
        bindings,
        vec![
            Some(PlaceholderRef {
                kind: Some(PlaceholderKind::Title),
                idx: None,
            }),
            Some(PlaceholderRef {
                kind: Some(PlaceholderKind::Body),
                idx: Some(1),
            }),
            Some(PlaceholderRef {
                kind: Some(PlaceholderKind::Body),
                idx: Some(2),
            }),
        ]
    );
    assert_eq!(snapshot.slides[0].shapes[1].paragraphs[0].text, "Body 文本");
    assert_eq!(snapshot.slides[0].shapes[2].paragraphs[0].text, "");
    let saved = document.to_bytes().expect("save multi-body");
    let saved_slide = fixture::read_part(&saved, fixture::SLIDE_PART);
    assert_eq!(saved_slide.matches("<p:ph type=\"title\"/>").count(), 1);
    assert_eq!(
        saved_slide
            .matches("<p:ph type=\"body\" idx=\"1\"/>")
            .count(),
        1
    );
    assert_eq!(
        saved_slide
            .matches("<p:ph type=\"body\" idx=\"2\"/>")
            .count(),
        1
    );
    let reopened = editable_document(saved);
    let engine = reopened
        .inheritance_engine()
        .expect("multi-body reapply reopens with a valid inheritance engine");
    assert_eq!(
        engine
            .layout(LayoutId(2))
            .expect("layout 2")
            .placeholders
            .len(),
        3
    );
}

#[test]
fn extraction_resolves_compatible_shared_idx_across_layouts_under_one_master() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    // Title Slide layout uses ctrTitle (idx 0) and subTitle (idx 1).
    let layout1 = fixture::read_part(&base, fixture::LAYOUT1_PART)
        .replacen("<p:ph type=\"title\"/>", "<p:ph type=\"ctrTitle\"/>", 1)
        .replacen(
            "<p:ph type=\"body\" idx=\"1\"/>",
            "<p:ph type=\"subTitle\" idx=\"1\"/>",
            1,
        );
    // Title & Content layout reuses idx 0/1 with title and default obj.
    let layout2 = fixture::read_part(&base, fixture::LAYOUT2_PART).replacen(
        "<p:ph type=\"body\" idx=\"1\"/>",
        "<p:ph idx=\"1\"/>",
        1,
    );
    assert!(layout1.contains("ctrTitle"));
    assert!(layout1.contains("subTitle"));
    assert!(layout2.contains("<p:ph idx=\"1\"/>"));
    let bytes = fixture::with_part(
        &fixture::with_part(&base, fixture::LAYOUT1_PART, &layout1),
        fixture::LAYOUT2_PART,
        &layout2,
    );
    // Remove master placeholders so master synthesis sees both layouts reusing
    // idx 0/1 with compatible content roles.
    let master = fixture::read_part(&bytes, fixture::MASTER_PART)
        .replace("<p:ph type=\"title\"/>", "")
        .replace("<p:ph type=\"body\" idx=\"1\"/>", "")
        .replace("<p:ph type=\"subTitle\" idx=\"2\"/>", "");
    assert!(!master.contains("<p:ph "));
    let bytes = fixture::with_part(&bytes, fixture::MASTER_PART, &master);

    let document = editable_document(bytes);
    let engine = document
        .inheritance_engine()
        .expect("multi-layout deck extraction succeeds");
    assert_eq!(
        engine
            .layout(LayoutId(1))
            .expect("layout 1")
            .placeholders
            .len(),
        2
    );
    assert_eq!(
        engine
            .layout(LayoutId(2))
            .expect("layout 2")
            .placeholders
            .len(),
        3
    );
    let title = document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("title resolves through compatible ctrTitle/title idx 0");
    assert_eq!(title.placeholder, Some(PlaceholderId(0)));
    assert_eq!(title.geometry, fixture::LAYOUT1_TITLE);
    let body = document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(3))
        .expect("body resolves through compatible subTitle/body idx 1");
    assert_eq!(body.placeholder, Some(PlaceholderId(1)));
    assert_eq!(body.geometry, fixture::LOCAL_BODY);
    assert_eq!(body.geometry_source, ResolutionSource::SlideElement);
}

#[test]
fn reapply_layout_body_binding_to_default_obj_layout_resolves_after_reopen() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let layout = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
        "<p:ph type=\"body\" idx=\"1\"/>",
        "<p:ph idx=\"1\"/>",
        1,
    );
    assert!(layout.contains("<p:ph idx=\"1\"/>"));
    let bytes = fixture::with_part(&base, fixture::LAYOUT1_PART, &layout);
    let mut document = editable_document(bytes);
    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect("reapply layout with default obj idx 1");
    let saved = document.to_bytes().expect("save reapplied layout");
    let reopened = editable_document(saved);
    let body = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(3))
        .expect("slide body idx 1 resolves against layout default obj idx 1");
    assert_eq!(body.placeholder, Some(PlaceholderId(1)));
    assert_eq!(body.geometry, fixture::LOCAL_BODY);
    let engine = reopened
        .inheritance_engine()
        .expect("engine extracts reapplied layout");
    let layout = engine.layout(LayoutId(1)).expect("layout 1");
    assert!(layout
        .placeholders
        .iter()
        .any(|placeholder| placeholder.id == PlaceholderId(1)
            && placeholder.kind == PlaceholderKind::Body));
}

#[test]
fn bare_placeholder_defaults_and_reapply_materialization_resolve_to_layout_id_zero() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    // Existing bare <p:ph/> applies CT_Placeholder defaults obj/idx 0 and
    // inherits layout PlaceholderId(0), before and after save/reopen.
    let bare_slide = fixture::read_part(&base, fixture::SLIDE_PART).replacen(
        "<p:ph type=\"title\"/>",
        "<p:ph/>",
        1,
    );
    assert!(bare_slide.contains("<p:ph/>"));
    let bytes = fixture::with_part(&base, fixture::SLIDE_PART, &bare_slide);
    let document = editable_document(bytes);
    let title = document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("existing bare placeholder resolves");
    assert_eq!(title.placeholder, Some(PlaceholderId(0)));
    assert_eq!(title.geometry, fixture::LAYOUT1_TITLE);
    assert_eq!(title.geometry_source, ResolutionSource::LayoutPlaceholder);
    let reopened = editable_document(document.to_bytes().expect("save existing bare"));
    let persisted_title = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("existing bare placeholder resolves after reopen");
    assert_eq!(persisted_title.placeholder, Some(PlaceholderId(0)));

    // A bare layout placeholder materialized onto a slide by reapply_layout
    // also resolves to layout PlaceholderId(0) after save/reopen.
    let bare_layout = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
        "<p:ph type=\"title\"/>",
        "<p:ph/>",
        1,
    );
    let bare_master = fixture::read_part(&base, fixture::MASTER_PART).replacen(
        "<p:ph type=\"title\"/>",
        "<p:ph/>",
        1,
    );
    let bare_layout2 = fixture::read_part(&base, fixture::LAYOUT2_PART).replacen(
        "<p:ph type=\"title\"/>",
        "<p:ph/>",
        1,
    );
    let slide_xml = fixture::read_part(&base, fixture::SLIDE_PART);
    let start = slide_xml
        .find("<p:sp><p:nvSpPr><p:cNvPr id=\"2\"")
        .expect("title shape start");
    let end =
        slide_xml[start..].find("</p:sp>").expect("title shape end") + start + "</p:sp>".len();
    let slide_without_title = format!("{}{}", &slide_xml[..start], &slide_xml[end..]);
    let bytes = fixture::with_part(
        &fixture::with_part(
            &fixture::with_part(
                &fixture::with_part(&base, fixture::SLIDE_PART, &slide_without_title),
                fixture::LAYOUT1_PART,
                &bare_layout,
            ),
            fixture::LAYOUT2_PART,
            &bare_layout2,
        ),
        fixture::MASTER_PART,
        &bare_master,
    );
    let mut document = editable_document(bytes);
    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect("reapply bare layout placeholder");
    let saved = document
        .to_bytes()
        .expect("save materialized bare placeholder");
    let saved_slide = fixture::read_part(&saved, fixture::SLIDE_PART);
    assert!(saved_slide.contains("<p:ph/>"));
    let reopened = editable_document(saved);
    assert_eq!(reopened.snapshot().slides[0].shapes.len(), 2);
    let materialized = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(4))
        .expect("materialized bare placeholder resolves");
    assert_eq!(materialized.placeholder, Some(PlaceholderId(0)));
    assert_eq!(materialized.geometry, fixture::LAYOUT1_TITLE);
    assert_eq!(
        materialized.geometry_source,
        ResolutionSource::LayoutPlaceholder
    );
}

#[test]
fn trailing_overflowing_space_does_not_emit_an_empty_line() {
    let resolved = setjoin_presentation_format::master_theme::ResolvedFontSet {
        latin: "Aptos".to_owned(),
        east_asian: "Microsoft YaHei".to_owned(),
        complex_script: "Arial".to_owned(),
    };
    let catalog = FontCatalog::new()
        .with_family("Aptos")
        .with_family("Microsoft YaHei")
        .with_family("Arial");
    // One narrow glyph (114_300 EMU) fits; the trailing space overflows and is
    // discarded without emitting a second empty line.
    let layout = layout_text(
        "a ",
        &resolved,
        DEFAULT_TEXT_SIZE_HUNDREDTHS_PT,
        geometry(0, 0, 114_300, 10 * 274_320),
        &catalog,
    )
    .expect("trailing space layout");
    assert_eq!(layout.lines.len(), 1);
    assert_eq!(layout.lines[0].text, "a");
    assert_eq!(layout.required_height_emu, 274_320);
}

#[test]
fn invalid_color_transform_values_return_invalid_edit() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let theme_xml = fixture::read_part(&base, fixture::THEME_PART);
    let slot = "<a:accent1><a:srgbClr val=\"2563EB\"/></a:accent1>";
    assert!(theme_xml.contains(slot));
    for transform in ["tint", "shade", "alpha", "alphaMod"] {
        for attribute in [
            "",
            " val=\"50%\"",
            " val=\"-1\"",
            " val=\"abc\"",
            " val=\"100001\"",
        ] {
            let replacement = format!(
                "<a:accent1><a:srgbClr val=\"2563EB\"><a:{transform}{attribute}/></a:srgbClr></a:accent1>"
            );
            let modified = theme_xml.replace(slot, &replacement);
            assert_ne!(modified, theme_xml);
            let bytes = fixture::with_part(&base, fixture::THEME_PART, &modified);
            let document = editable_document(bytes);
            let error = document
                .inheritance_engine()
                .expect_err("invalid transform val must fail closed");
            assert!(
                matches!(error, EditError::InvalidEdit(_)),
                "expected InvalidEdit for {transform}{attribute}, got {error:?}"
            );
            assert!(
                error.to_string().contains(transform),
                "error detail should name {transform}: {error}"
            );
        }
    }

    // A valid bounded transform is still accepted by the color parser.
    let master_xml = fixture::read_part(&base, fixture::MASTER_PART);
    let bg = "<a:schemeClr val=\"bg1\"/>";
    assert!(master_xml.contains(bg));
    let modified_master = master_xml.replace(
        bg,
        "<a:schemeClr val=\"bg1\"><a:tint val=\"50000\"/></a:schemeClr>",
    );
    let bytes = fixture::with_part(&base, fixture::MASTER_PART, &modified_master);
    let document = editable_document(bytes);
    let engine = document
        .inheritance_engine()
        .expect("valid tint transform parses");
    let master = engine.master(MasterId(1)).expect("master 1");
    let background = master.background.as_ref().expect("master background");
    assert_eq!(
        background.color.transforms,
        vec![ColorTransform::Tint(50_000)]
    );
}

#[test]
fn malformed_present_placeholder_idx_returns_invalid_edit() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let original = "<p:ph type=\"body\" idx=\"1\"/>";
    for bad_idx in ["abc", "-1"] {
        for part in [fixture::LAYOUT1_PART, fixture::MASTER_PART] {
            let xml = fixture::read_part(&base, part);
            assert!(xml.contains(original));
            let modified = xml.replacen(
                original,
                &format!("<p:ph type=\"body\" idx=\"{bad_idx}\"/>"),
                1,
            );
            let bytes = fixture::with_part(&base, part, &modified);
            let document = editable_document(bytes);
            let error = document
                .inheritance_engine()
                .expect_err("malformed present idx must fail extraction");
            assert!(
                matches!(error, EditError::InvalidEdit(_)),
                "expected InvalidEdit for {part} idx={bad_idx}, got {error:?}"
            );
            assert!(
                error.to_string().contains("idx"),
                "error should mention idx for {part} idx={bad_idx}: {error}"
            );
        }
    }

    let layout = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
        original,
        "<p:ph type=\"body\" idx=\"abc\"/>",
        1,
    );
    let bytes = fixture::with_part(&base, fixture::LAYOUT1_PART, &layout);
    let mut document = editable_document(bytes);
    let error = document
        .set_placeholder_geometry(
            fixture::LAYOUT1_PART,
            PlaceholderRef::by_kind(PlaceholderKind::Body),
            geometry(1, 2, 3, 4),
        )
        .expect_err("malformed present layout idx must fail geometry edit");
    assert!(matches!(error, EditError::InvalidEdit(_)));
    assert!(error.to_string().contains("idx"));
}

#[test]
fn office_theme_chrome_and_content_idx_collisions_extract_and_inherit() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    // Standard Office Theme master: chrome at idx 2/3/4.
    let master = fixture::read_part(&base, fixture::MASTER_PART)
        .replacen("<p:ph type=\"title\"/>", "<p:ph type=\"dt\" idx=\"2\"/>", 1)
        .replacen(
            "<p:ph type=\"body\" idx=\"1\"/>",
            "<p:ph type=\"ftr\" idx=\"3\"/>",
            1,
        )
        .replacen(
            "<p:ph type=\"subTitle\" idx=\"2\"/>",
            "<p:ph type=\"sldNum\" idx=\"4\"/>",
            1,
        );
    assert!(master.contains("<p:ph type=\"dt\" idx=\"2\"/>"));
    assert!(master.contains("<p:ph type=\"ftr\" idx=\"3\"/>"));
    assert!(master.contains("<p:ph type=\"sldNum\" idx=\"4\"/>"));

    // Two Content layout: content at idx 2/3 and footer chrome at idx 11.
    let footer_shape = |id: u32, name: &str| {
        format!(
            "<p:sp><p:nvSpPr><p:cNvPr id=\"{id}\" name=\"{name}\"/><p:cNvSpPr><a:spLocks noGrp=\"1\"/></p:cNvSpPr><p:nvPr><p:ph type=\"ftr\" idx=\"11\"/></p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:endParaRPr lang=\"en-US\"/></a:p></p:txBody></p:sp>"
        )
    };
    let layout1 = fixture::read_part(&base, fixture::LAYOUT1_PART)
        .replacen(
            "<p:ph type=\"title\"/>",
            "<p:ph type=\"obj\" idx=\"2\"/>",
            1,
        )
        .replacen(
            "<p:ph type=\"body\" idx=\"1\"/>",
            "<p:ph type=\"body\" idx=\"3\"/>",
            1,
        )
        .replacen(
            "</p:spTree>",
            &format!("{}</p:spTree>", footer_shape(20, "Footer")),
            1,
        );
    assert!(layout1.contains("<p:ph type=\"obj\" idx=\"2\"/>"));
    assert!(layout1.contains("<p:ph type=\"body\" idx=\"3\"/>"));
    assert!(layout1.contains("<p:ph type=\"ftr\" idx=\"11\"/>"));

    let slide = fixture::read_part(&base, fixture::SLIDE_PART)
        .replacen(
            "<p:ph type=\"title\"/>",
            "<p:ph type=\"obj\" idx=\"2\"/>",
            1,
        )
        .replacen(
            "<p:ph type=\"body\" idx=\"1\"/>",
            "<p:ph type=\"body\" idx=\"3\"/>",
            1,
        )
        .replacen(
            "</p:spTree>",
            &format!("{}</p:spTree>", footer_shape(4, "Footer")),
            1,
        );
    let bytes = fixture::with_part(
        &fixture::with_part(
            &fixture::with_part(&base, fixture::MASTER_PART, &master),
            fixture::LAYOUT1_PART,
            &layout1,
        ),
        fixture::SLIDE_PART,
        &slide,
    );
    let document = editable_document(bytes);
    let engine = document
        .inheritance_engine()
        .expect("standard Office Theme idx collisions must extract");
    let layout = engine.layout(LayoutId(1)).expect("layout 1");
    let footer = layout
        .placeholders
        .iter()
        .find(|placeholder| placeholder.id == PlaceholderId(11))
        .expect("layout footer idx 11");
    assert_eq!(footer.kind, PlaceholderKind::Footer);
    assert!(layout
        .placeholders
        .iter()
        .any(|placeholder| placeholder.id == PlaceholderId(2)
            && placeholder.kind == PlaceholderKind::Object));
    assert!(layout
        .placeholders
        .iter()
        .any(|placeholder| placeholder.id == PlaceholderId(3)
            && placeholder.kind == PlaceholderKind::Body));
    let master = engine.master(MasterId(1)).expect("master 1");
    let inherited_footer = master
        .placeholders
        .iter()
        .find(|placeholder| placeholder.id == PlaceholderId(11))
        .expect("master footer bound to layout idx 11");
    assert_eq!(inherited_footer.kind, PlaceholderKind::Footer);
    assert_eq!(inherited_footer.geometry, fixture::MASTER_BODY);

    let content = document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("layout obj idx 2 resolves");
    assert_eq!(content.placeholder, Some(PlaceholderId(2)));
    assert_eq!(content.geometry, fixture::LAYOUT1_TITLE);
    assert_eq!(content.geometry_source, ResolutionSource::LayoutPlaceholder);
    let resolved_footer = document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(4))
        .expect("layout footer idx 11 inherits master footer idx 3");
    assert_eq!(resolved_footer.placeholder, Some(PlaceholderId(11)));
    assert_eq!(resolved_footer.geometry, fixture::MASTER_BODY);
    assert_eq!(
        resolved_footer.geometry_source,
        ResolutionSource::MasterPlaceholder
    );
}

#[test]
fn extraction_rejects_title_body_family_mismatch_at_same_idx() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let bad_layout = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"body\"/>",
        1,
    );
    assert!(bad_layout.contains("<p:ph type=\"body\"/>"));
    let layout_bytes = fixture::with_part(&base, fixture::LAYOUT1_PART, &bad_layout);
    let layout_document = editable_document(layout_bytes);
    let error = layout_document
        .inheritance_engine()
        .expect_err("layout body idx 0 must not merge with master title idx 0");
    assert!(matches!(error, EditError::InvalidEdit(_)));
    assert!(error.to_string().contains("placeholder-kind-mismatch"));

    let bad_slide = fixture::read_part(&base, fixture::SLIDE_PART).replacen(
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"body\"/>",
        1,
    );
    assert!(bad_slide.contains("<p:ph type=\"body\"/>"));
    let slide_bytes = fixture::with_part(&base, fixture::SLIDE_PART, &bad_slide);
    let slide_document = editable_document(slide_bytes);
    let error = slide_document
        .inheritance_engine()
        .expect_err("slide body idx 0 must not merge with layout title idx 0");
    assert!(matches!(error, EditError::InvalidEdit(_)));
    assert!(error.to_string().contains("placeholder-kind-mismatch"));
}

#[test]
fn reapply_layout_materializes_content_when_slide_binding_kind_differs() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();

    // A slide chrome placeholder `dt idx=2` must not suppress materializing a
    // target layout's content placeholder `obj idx=2`.
    let layout = fixture::read_part(&base, fixture::LAYOUT1_PART)
        .replacen(
            "<p:ph type=\"title\"/>",
            "<p:ph type=\"obj\" idx=\"2\"/>",
            1,
        )
        .replacen(
            "<p:ph type=\"body\" idx=\"1\"/>",
            "<p:ph type=\"body\" idx=\"3\"/>",
            1,
        );
    let slide = fixture::read_part(&base, fixture::SLIDE_PART)
        .replacen("<p:ph type=\"title\"/>", "<p:ph type=\"dt\" idx=\"2\"/>", 1)
        .replacen(
            "<p:ph type=\"body\" idx=\"1\"/>",
            "<p:ph type=\"body\" idx=\"3\"/>",
            1,
        );
    assert!(slide.contains("<p:ph type=\"dt\" idx=\"2\"/>"));
    let bytes = fixture::with_part(
        &fixture::with_part(&base, fixture::LAYOUT1_PART, &layout),
        fixture::SLIDE_PART,
        &slide,
    );
    let mut document = editable_document(bytes);
    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect("reapply layouts materializes obj idx 2");
    let snapshot = document.snapshot();
    assert_eq!(snapshot.slides[0].shapes.len(), 3);
    assert!(snapshot.slides[0].shapes.iter().any(|shape| {
        shape.placeholder
            == Some(PlaceholderRef {
                kind: Some(PlaceholderKind::Object),
                idx: Some(2),
            })
    }));

    // A slide explicit `body idx=0` against a target layout `title idx=0`
    // conflicts with the layout family; fail closed before committing so the
    // saved package never becomes a reopen `InvalidEdit`.
    let slide = fixture::read_part(&base, fixture::SLIDE_PART).replacen(
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"body\"/>",
        1,
    );
    assert!(slide.contains("<p:ph type=\"body\"/>"));
    let bytes = fixture::with_part(&base, fixture::SLIDE_PART, &slide);
    let mut document = editable_document(bytes);
    let error = document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect_err("explicit body idx 0 must not be replayed onto title idx 0");
    assert!(
        matches!(error, EditError::InvalidEdit(_)),
        "expected InvalidEdit, got {error:?}"
    );
    assert!(error.to_string().contains("placeholder-kind-mismatch"));
    let snapshot = document.snapshot();
    assert_eq!(snapshot.slides[0].shapes.len(), 2);
    assert_eq!(
        fixture::read_part(
            &document.to_bytes().expect("save after refused reapply"),
            fixture::SLIDE_PART
        ),
        fixture::read_part(&base, fixture::SLIDE_PART).replacen(
            "<p:ph type=\"title\"/>",
            "<p:ph type=\"body\"/>",
            1
        )
    );
}

#[test]
fn reapply_layout_rejects_malformed_layout_idx_without_committing() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    for bad_idx in ["abc", "-1"] {
        let layout = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
            "<p:ph type=\"body\" idx=\"1\"/>",
            &format!("<p:ph type=\"body\" idx=\"{bad_idx}\"/>"),
            1,
        );
        assert!(layout.contains(&format!("idx=\"{bad_idx}\"")));
        let bytes = fixture::with_part(&base, fixture::LAYOUT1_PART, &layout);
        let mut document = editable_document(bytes);
        let error = document
            .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
            .expect_err("malformed layout idx must fail reapply_layout");
        assert!(
            matches!(error, EditError::InvalidEdit(_)),
            "expected InvalidEdit for idx={bad_idx}, got {error:?}"
        );
        assert!(error.to_string().contains("idx"));
        let saved = document.to_bytes().expect("save after refused reapply");
        assert_eq!(
            fixture::read_part(&saved, fixture::SLIDE_PART),
            fixture::read_part(&base, fixture::SLIDE_PART),
            "slide must stay byte-identical for idx={bad_idx}"
        );
        assert_eq!(
            fixture::read_part(&saved, fixture::SLIDE_RELS_PART),
            fixture::read_part(&base, fixture::SLIDE_RELS_PART),
            "slide relationships must stay byte-identical for idx={bad_idx}"
        );
    }
}

#[test]
fn synthesized_master_placeholder_does_not_leak_first_layout_style_or_geometry() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let slide_size = geometry(0, 0, 12_192_000, 6_858_000);
    let master = fixture::read_part(&base, fixture::MASTER_PART)
        .replace("<p:ph type=\"subTitle\" idx=\"2\"/>", "")
        .replacen(
            "</p:sldMaster>",
            r#"<p:txStyles><p:titleStyle><a:lvl1pPr><a:defRPr sz="4400" b="1"><a:solidFill><a:srgbClr val="112233"/></a:solidFill></a:defRPr></a:lvl1pPr></p:titleStyle><p:bodyStyle><a:lvl1pPr><a:defRPr sz="1800"><a:solidFill><a:srgbClr val="223344"/></a:solidFill></a:defRPr></a:lvl1pPr></p:bodyStyle><p:otherStyle><a:lvl1pPr/></p:otherStyle></p:txStyles></p:sldMaster>"#,
            1,
        );
    assert!(!master.contains("<p:ph type=\"subTitle\" idx=\"2\"/>"));
    assert!(master.contains("<p:bodyStyle>"));

    // Layout A: content at idx 2 with local lstStyle and custom geometry.
    let source_layout_a = fixture::read_part(&base, fixture::LAYOUT1_PART);
    let body_start = source_layout_a
        .find(r#"<p:cNvPr id="3" name="Layout Body"/>"#)
        .and_then(|marker| source_layout_a[..marker].rfind("<p:sp>"))
        .expect("layout A body shape start");
    let body_end = source_layout_a[body_start..]
        .find("</p:sp>")
        .map(|offset| body_start + offset + "</p:sp>".len())
        .expect("layout A body shape end");
    let custom_body = r#"<p:sp><p:nvSpPr><p:cNvPr id="3" name="Layout Body"/><p:cNvSpPr><a:spLocks noGrp="1"/></p:cNvSpPr><p:nvPr><p:ph type="obj" idx="2"/></p:nvPr></p:nvSpPr><p:spPr><a:xfrm><a:off x="321" y="654"/><a:ext cx="111" cy="222"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr><p:txBody><a:bodyPr/><a:lstStyle><a:lvl1pPr><a:defRPr sz="3700" b="1"><a:solidFill><a:srgbClr val="AA00FF"/></a:solidFill></a:defRPr></a:lvl1pPr></a:lstStyle><a:p><a:endParaRPr lang="en-US"/></a:p></p:txBody></p:sp>"#;
    let layout_a = format!(
        "{}{}{}",
        &source_layout_a[..body_start],
        custom_body,
        &source_layout_a[body_end..]
    );
    assert!(layout_a.contains(r#"<a:srgbClr val="AA00FF"/>"#));

    // Layout B: content at idx 2 with no local style or geometry override.
    let layout_b = fixture::read_part(&base, fixture::LAYOUT2_PART)
        .replacen(
            r#"<p:ph type="subTitle" idx="2"/>"#,
            r#"<p:ph type="obj" idx="2"/>"#,
            1,
        )
        .replacen(
            r#"<p:spPr><a:xfrm><a:off x="300" y="1200"/><a:ext cx="800" cy="250"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr>"#,
            "<p:spPr/>",
            1,
        );
    assert!(layout_b.contains(r#"<p:ph type="obj" idx="2"/>"#));
    assert!(!layout_b.contains(r#"x="300" y="1200""#));

    // Slide points at layout B and binds idx 2 with no local geometry or run
    // style so every effective value comes through inheritance.
    let source_slide = fixture::read_part(&base, fixture::SLIDE_PART);
    let title_start = source_slide
        .find(r#"<p:cNvPr id="2" name="Title 1"/>"#)
        .and_then(|marker| source_slide[..marker].rfind("<p:sp>"))
        .expect("slide title shape start");
    let title_end = source_slide[title_start..]
        .find("</p:sp>")
        .map(|offset| title_start + offset + "</p:sp>".len())
        .expect("slide title shape end");
    let empty_idx_two = r#"<p:sp><p:nvSpPr><p:cNvPr id="2" name="Title 1"/><p:cNvSpPr><a:spLocks noGrp="1"/></p:cNvSpPr><p:nvPr><p:ph idx="2"/></p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:endParaRPr lang="en-US"/></a:p></p:txBody></p:sp>"#;
    let slide = format!(
        "{}{}{}",
        &source_slide[..title_start],
        empty_idx_two,
        &source_slide[title_end..]
    );
    let slide_rels = fixture::read_part(&base, fixture::SLIDE_RELS_PART).replacen(
        "../slideLayouts/slideLayout1.xml",
        "../slideLayouts/slideLayout2.xml",
        1,
    );
    let bytes = fixture::with_part(
        &fixture::with_part(
            &fixture::with_part(
                &fixture::with_part(
                    &fixture::with_part(&base, fixture::MASTER_PART, &master),
                    fixture::LAYOUT1_PART,
                    &layout_a,
                ),
                fixture::LAYOUT2_PART,
                &layout_b,
            ),
            fixture::SLIDE_PART,
            &slide,
        ),
        fixture::SLIDE_RELS_PART,
        &slide_rels,
    );
    let document = editable_document(bytes);
    let engine = document
        .inheritance_engine()
        .expect("sibling layouts sharing synthesized idx 2 extract");
    let stored_master = engine.master(MasterId(1)).expect("master 1");
    let synthesized = stored_master
        .placeholders
        .iter()
        .find(|placeholder| placeholder.id == PlaceholderId(2))
        .expect("synthesized master idx 2");
    assert_eq!(synthesized.kind, PlaceholderKind::Object);
    assert_eq!(synthesized.text_style, TextStyle::new());
    assert_eq!(synthesized.geometry, slide_size);
    let stored_layout_a = engine.layout(LayoutId(1)).expect("layout A");
    let placeholder_a = stored_layout_a
        .placeholders
        .iter()
        .find(|placeholder| placeholder.id == PlaceholderId(2))
        .expect("layout A idx 2");
    assert_eq!(placeholder_a.kind, PlaceholderKind::Object);
    assert_eq!(placeholder_a.geometry, Some(geometry(321, 654, 111, 222)));
    assert_eq!(placeholder_a.text_style.size_hundredths_pt, Some(3700));
    assert_eq!(placeholder_a.text_style.bold, Some(true));
    let stored_layout_b = engine.layout(LayoutId(2)).expect("layout B");
    let placeholder_b = stored_layout_b
        .placeholders
        .iter()
        .find(|placeholder| placeholder.id == PlaceholderId(2))
        .expect("layout B idx 2");
    assert_eq!(placeholder_b.kind, PlaceholderKind::Object);
    assert_eq!(placeholder_b.geometry, None);
    assert_eq!(placeholder_b.text_style, TextStyle::new());

    let resolved = document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("layout B idx 2 resolves");
    assert_eq!(resolved.placeholder, Some(PlaceholderId(2)));
    assert_eq!(resolved.geometry, slide_size);
    assert_eq!(
        resolved.geometry_source,
        ResolutionSource::MasterPlaceholder
    );
    assert_eq!(resolved.color.to_rgb(), RgbColor::new(0x22, 0x33, 0x44));
    assert_eq!(resolved.color_source, ResolutionSource::MasterDefaultStyle);
    assert_eq!(resolved.size_hundredths_pt, Some(1800));
    assert_eq!(resolved.size_source, ResolutionSource::MasterDefaultStyle);
    assert!(!resolved.bold);
    assert_eq!(resolved.bold_source, ResolutionSource::Default);
}

#[test]
fn standard_master_bare_placeholders_reapply_and_reopen_consistently() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    // Standard master keeps `<p:ph type="title"/>` at idx 0 and body at idx 1;
    // the layout body placeholder omits `type` (effective obj, Body family).
    let layout = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
        "<p:ph type=\"body\" idx=\"1\"/>",
        "<p:ph idx=\"1\"/>",
        1,
    );
    assert!(layout.contains("<p:ph type=\"title\"/>"));
    assert!(layout.contains("<p:ph idx=\"1\"/>"));
    assert!(fixture::read_part(&base, fixture::MASTER_PART).contains("<p:ph type=\"title\"/>"));

    // An omitted-type slide placeholder inherits the matched layout role:
    // bare `<p:ph/>` at idx 0 matches the layout title idx 0, and bare
    // `<p:ph idx="1"/>` matches the layout body family at idx 1. Reapplying
    // must not materialize duplicate idx 0/1 shapes and must survive reopen.
    let slide = fixture::read_part(&base, fixture::SLIDE_PART)
        .replacen("<p:ph type=\"title\"/>", "<p:ph/>", 1)
        .replacen("<p:ph type=\"body\" idx=\"1\"/>", "<p:ph idx=\"1\"/>", 1);
    assert!(slide.contains("<p:ph/>"));
    assert!(slide.contains("<p:ph idx=\"1\"/>"));
    let bytes = fixture::with_part(
        &fixture::with_part(&base, fixture::LAYOUT1_PART, &layout),
        fixture::SLIDE_PART,
        &slide,
    );
    let mut document = editable_document(bytes);
    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect("reapply omitted-type placeholders");
    assert_eq!(document.snapshot().slides[0].shapes.len(), 2);
    let saved = document.to_bytes().expect("save omitted-type slide");
    let saved_slide = fixture::read_part(&saved, fixture::SLIDE_PART);
    assert_eq!(saved_slide.matches("<p:ph/>").count(), 1);
    assert_eq!(saved_slide.matches("<p:ph idx=\"1\"/>").count(), 1);
    assert!(!saved_slide.contains("<p:ph type=\"title\"/>"));
    let reopened = editable_document(saved);
    let engine = reopened
        .inheritance_engine()
        .expect("omitted-type placeholders reopen consistently");
    let stored_slide = engine.slide(SlideId(fixture::SLIDE_ID)).expect("slide");
    let stored_bindings: Vec<Option<PlaceholderRef>> = stored_slide
        .elements
        .iter()
        .map(|element| element.placeholder)
        .collect();
    assert_eq!(
        stored_bindings,
        vec![
            Some(PlaceholderRef {
                kind: Some(PlaceholderKind::Title),
                idx: Some(0),
            }),
            Some(PlaceholderRef {
                kind: Some(PlaceholderKind::Body),
                idx: Some(1),
            }),
        ]
    );
    let title = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("bare idx 0 resolves through layout title idx 0");
    assert_eq!(title.placeholder, Some(PlaceholderId(0)));
    assert_eq!(title.geometry, fixture::LAYOUT1_TITLE);
    let body = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(3))
        .expect("bare type idx 1 resolves through layout body idx 1");
    assert_eq!(body.placeholder, Some(PlaceholderId(1)));
    assert_eq!(body.geometry, fixture::LOCAL_BODY);

    // Explicit title/body slide placeholders match the same layout without
    // duplicating any shape and reopen cleanly.
    let explicit_bytes = fixture::with_part(&base, fixture::LAYOUT1_PART, &layout);
    let mut explicit_document = editable_document(explicit_bytes);
    explicit_document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect("reapply explicit title/body placeholders");
    assert_eq!(explicit_document.snapshot().slides[0].shapes.len(), 2);
    let explicit_reopened = editable_document(
        explicit_document
            .to_bytes()
            .expect("save explicit title/body"),
    );
    explicit_reopened
        .inheritance_engine()
        .expect("explicit title/body reopen consistently");

    // Explicit body idx 0 against title idx 0 is a placeholder-family mismatch:
    // extraction and reapply_layout reject it consistently, and reapply leaves
    // the slide and relationship parts byte-identical instead of committing a
    // package that only fails on reopen.
    let mismatched_slide = fixture::read_part(&base, fixture::SLIDE_PART).replacen(
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"body\"/>",
        1,
    );
    assert!(mismatched_slide.contains("<p:ph type=\"body\"/>"));
    let mismatched_bytes = fixture::with_part(
        &fixture::with_part(&base, fixture::LAYOUT1_PART, &layout),
        fixture::SLIDE_PART,
        &mismatched_slide,
    );
    let mut mismatched_document = editable_document(mismatched_bytes);
    let extraction_error = mismatched_document
        .inheritance_engine()
        .expect_err("explicit body vs title idx 0 must fail extraction");
    assert!(matches!(extraction_error, EditError::InvalidEdit(_)));
    assert!(extraction_error
        .to_string()
        .contains("placeholder-kind-mismatch"));
    let reapply_error = mismatched_document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect_err("explicit body vs title idx 0 must fail reapply");
    assert!(matches!(reapply_error, EditError::InvalidEdit(_)));
    assert!(reapply_error
        .to_string()
        .contains("placeholder-kind-mismatch"));
    let saved_mismatch = mismatched_document
        .to_bytes()
        .expect("save after refused mismatched reapply");
    assert_eq!(
        fixture::read_part(&saved_mismatch, fixture::SLIDE_PART),
        mismatched_slide
    );
    assert_eq!(
        fixture::read_part(&saved_mismatch, fixture::SLIDE_RELS_PART),
        fixture::read_part(&base, fixture::SLIDE_RELS_PART)
    );
}

#[test]
fn reapply_layout_separates_preserved_chrome_from_layout_content_at_same_idx() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let content_layout = fixture::read_part(&base, fixture::LAYOUT1_PART)
        .replacen(
            "<p:ph type=\"title\"/>",
            "<p:ph type=\"obj\" idx=\"2\"/>",
            1,
        )
        .replacen(
            "<p:ph type=\"body\" idx=\"1\"/>",
            "<p:ph type=\"body\" idx=\"3\"/>",
            1,
        );
    let chrome_slide = fixture::read_part(&base, fixture::SLIDE_PART)
        .replacen("<p:ph type=\"title\"/>", "<p:ph type=\"dt\" idx=\"2\"/>", 1)
        .replacen(
            "<p:ph type=\"body\" idx=\"1\"/>",
            "<p:ph type=\"body\" idx=\"3\"/>",
            1,
        );
    assert!(chrome_slide.contains("<p:ph type=\"dt\" idx=\"2\"/>"));

    // Case 1: the target layout has no chrome placeholder, so the preserved
    // dt shape is unbound instead of colliding with the materialized obj idx 2.
    let bytes = fixture::with_part(
        &fixture::with_part(&base, fixture::LAYOUT1_PART, &content_layout),
        fixture::SLIDE_PART,
        &chrome_slide,
    );
    let mut document = editable_document(bytes);
    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect("reapply content layout over chrome placeholder");
    let snapshot = document.snapshot();
    assert_eq!(snapshot.slides[0].shapes.len(), 3);
    assert_eq!(snapshot.slides[0].shapes[0].id, ObjectId(2));
    assert_eq!(
        snapshot.slides[0].shapes[0].paragraphs[0].text,
        "Hello 世界"
    );
    assert_eq!(snapshot.slides[0].shapes[0].placeholder, None);
    let materialized = &snapshot.slides[0].shapes[2];
    assert_eq!(materialized.id, ObjectId(4));
    assert_eq!(
        materialized.placeholder,
        Some(PlaceholderRef {
            kind: Some(PlaceholderKind::Object),
            idx: Some(2)
        })
    );
    assert_eq!(materialized.paragraphs[0].text, "");

    let saved = document.to_bytes().expect("save unbound chrome");
    let reopened = editable_document(saved);
    reopened
        .inheritance_engine()
        .expect("reopened slide extracts without a binding collision");
    let preserved = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("preserved dt-shaped text resolves after reopen");
    assert_eq!(preserved.placeholder, None);
    assert_eq!(preserved.geometry_source, ResolutionSource::SlideElement);
    let created = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(4))
        .expect("materialized obj idx 2 resolves after reopen");
    assert_eq!(created.placeholder, Some(PlaceholderId(2)));
    assert_eq!(created.geometry_source, ResolutionSource::LayoutPlaceholder);

    // Case 2: when the target layout defines date chrome at another idx, the
    // preserved dt binding moves to that chrome placeholder and both shapes
    // reopen and resolve without sharing a raw idx.
    let date_shape = r#"<p:sp><p:nvSpPr><p:cNvPr id="5" name="Date Placeholder"/><p:cNvSpPr><a:spLocks noGrp="1"/></p:cNvSpPr><p:nvPr><p:ph type="dt" idx="10"/></p:nvPr></p:nvSpPr><p:spPr><a:xfrm><a:off x="10" y="20"/><a:ext cx="30" cy="40"/></a:xfrm></p:spPr><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:endParaRPr lang="en-US"/></a:p></p:txBody></p:sp>"#;
    let layout_with_chrome =
        content_layout.replacen("</p:spTree>", &format!("{date_shape}</p:spTree>"), 1);
    assert!(layout_with_chrome.contains("<p:ph type=\"dt\" idx=\"10\"/>"));
    let bytes = fixture::with_part(
        &fixture::with_part(&base, fixture::LAYOUT1_PART, &layout_with_chrome),
        fixture::SLIDE_PART,
        &chrome_slide,
    );
    let mut document = editable_document(bytes);
    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect("reapply layout with separate date chrome idx");
    let snapshot = document.snapshot();
    assert_eq!(snapshot.slides[0].shapes.len(), 3);
    assert_eq!(
        snapshot.slides[0].shapes[0].placeholder,
        Some(PlaceholderRef {
            kind: Some(PlaceholderKind::Date),
            idx: Some(10)
        })
    );
    assert_eq!(
        snapshot.slides[0].shapes[2].placeholder,
        Some(PlaceholderRef {
            kind: Some(PlaceholderKind::Object),
            idx: Some(2)
        })
    );
    let reopened = editable_document(document.to_bytes().expect("save rebound chrome"));
    reopened
        .inheritance_engine()
        .expect("reopened slide extracts with separate chrome and content bindings");
    let date = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("preserved dt resolves through layout date chrome");
    assert_eq!(date.placeholder, Some(PlaceholderId(10)));
    assert_eq!(date.geometry, geometry(10, 20, 30, 40));
    assert_eq!(date.geometry_source, ResolutionSource::LayoutPlaceholder);
    let content = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(4))
        .expect("materialized obj resolves through layout content placeholder");
    assert_eq!(content.placeholder, Some(PlaceholderId(2)));
    assert_eq!(content.geometry_source, ResolutionSource::LayoutPlaceholder);
}

#[test]
fn sibling_layout_chrome_idx_collision_rekeys_slide_binding_across_reopen() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let layout1 = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"dt\" idx=\"2\"/>",
        1,
    );
    assert!(layout1.contains("<p:ph type=\"dt\" idx=\"2\"/>"));
    let layout2 = fixture::read_part(&base, fixture::LAYOUT2_PART)
        .replacen(
            "<p:ph type=\"title\"/>",
            "<p:ph type=\"obj\" idx=\"2\"/>",
            1,
        )
        .replacen(
            "<p:ph type=\"subTitle\" idx=\"2\"/>",
            "<p:ph type=\"dt\" idx=\"10\"/>",
            1,
        );
    assert!(layout2.contains("<p:ph type=\"obj\" idx=\"2\"/>"));
    assert!(layout2.contains("<p:ph type=\"dt\" idx=\"10\"/>"));
    let slide = fixture::read_part(&base, fixture::SLIDE_PART).replacen(
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"dt\" idx=\"2\"/>",
        1,
    );
    assert!(slide.contains("<p:ph type=\"dt\" idx=\"2\"/>"));
    let bytes = fixture::with_part(
        &fixture::with_part(
            &fixture::with_part(&base, fixture::LAYOUT1_PART, &layout1),
            fixture::LAYOUT2_PART,
            &layout2,
        ),
        fixture::SLIDE_PART,
        &slide,
    );
    let mut document = editable_document(bytes);
    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect("reapply layout 1");
    document
        .inheritance_engine()
        .expect("engine extracts colliding sibling chrome idx");
    let saved = document
        .to_bytes()
        .expect("save colliding sibling chrome idx");
    let reopened = editable_document(saved.clone());
    let engine = reopened
        .inheritance_engine()
        .expect("reopened engine extracts colliding sibling chrome idx");
    let stored_layout1 = engine.layout(LayoutId(1)).expect("layout 1");
    let date = stored_layout1
        .placeholders
        .iter()
        .find(|placeholder| placeholder.kind == PlaceholderKind::Date)
        .expect("re-keyed layout 1 date");
    assert!(
        date.id.0 > 10,
        "synthetic id must be above every raw idx: {date:?}"
    );
    let stored_layout2 = engine.layout(LayoutId(2)).expect("layout 2");
    assert!(stored_layout2
        .placeholders
        .iter()
        .any(|placeholder| placeholder.kind == PlaceholderKind::Date
            && placeholder.id == PlaceholderId(10)));
    let resolved = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("slide date resolves through re-keyed layout chrome");
    assert_eq!(resolved.placeholder, Some(date.id));
    assert_eq!(resolved.geometry, fixture::LAYOUT1_TITLE);
    assert_eq!(
        resolved.geometry_source,
        ResolutionSource::LayoutPlaceholder
    );
    let body = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(3))
        .expect("slide body resolves");
    assert_eq!(body.placeholder, Some(PlaceholderId(1)));
    assert!(
        fixture::read_part(&saved, fixture::LAYOUT1_PART).contains("<p:ph type=\"dt\" idx=\"2\"/>")
    );
    assert!(
        fixture::read_part(&saved, fixture::SLIDE_PART).contains("<p:ph type=\"dt\" idx=\"2\"/>")
    );
}

#[test]
fn reapply_layout_chrome_rebind_rejects_occupied_target_and_preserves_other_chrome() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let date_extra = extra_placeholder_shape(
        5,
        "Layout Date",
        "<p:ph type=\"dt\" idx=\"10\"/>",
        Some(geometry(10, 20, 30, 40)),
    );
    let layout = fixture::read_part(&base, fixture::LAYOUT1_PART)
        .replacen(
            "<p:ph type=\"title\"/>",
            "<p:ph type=\"obj\" idx=\"2\"/>",
            1,
        )
        .replacen("</p:spTree>", &format!("{date_extra}</p:spTree>"), 1);
    let slide = fixture::read_part(&base, fixture::SLIDE_PART)
        .replacen("<p:ph type=\"title\"/>", "<p:ph type=\"dt\" idx=\"2\"/>", 1)
        .replacen(
            "<p:ph type=\"body\" idx=\"1\"/>",
            "<p:ph type=\"ftr\" idx=\"10\"/>",
            1,
        );
    let bytes = fixture::with_part(
        &fixture::with_part(&base, fixture::LAYOUT1_PART, &layout),
        fixture::SLIDE_PART,
        &slide,
    );
    let mut document = editable_document(bytes);
    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect("reapply preserves both colliding chrome shapes");
    let snapshot = document.snapshot();
    assert_eq!(snapshot.slides[0].shapes.len(), 4);
    assert_eq!(
        snapshot.slides[0].shapes[0].placeholder, None,
        "dt idx 2 must not rebind onto the occupied dt idx 10 target"
    );
    assert_eq!(
        snapshot.slides[0].shapes[0].paragraphs[0].text,
        "Hello 世界"
    );
    assert_eq!(
        snapshot.slides[0].shapes[1].placeholder, None,
        "ftr idx 10 must not be overwritten by the colliding dt"
    );
    assert_eq!(snapshot.slides[0].shapes[1].paragraphs[0].text, "Body 文本");
    assert!(snapshot.slides[0]
        .shapes
        .iter()
        .all(|shape| shape.placeholder.and_then(|binding| binding.idx) != Some(10)));
    let saved = document.to_bytes().expect("save preserved chrome");
    let saved_slide = fixture::read_part(&saved, fixture::SLIDE_PART);
    assert!(!saved_slide.contains("idx=\"10\""));
    assert!(saved_slide.contains("Body 文本"));
    let reopened = editable_document(saved);
    reopened
        .inheritance_engine()
        .expect("reopened unbound chrome extraction succeeds");
    let preserved_date = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("preserved dt resolves as an ordinary text shape");
    assert_eq!(preserved_date.placeholder, None);
    assert_eq!(
        preserved_date.geometry_source,
        ResolutionSource::SlideElement
    );
    let preserved_footer = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(3))
        .expect("preserved ftr resolves with its local geometry");
    assert_eq!(preserved_footer.placeholder, None);
    assert_eq!(preserved_footer.geometry, fixture::LOCAL_BODY);
    let content = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(4))
        .expect("materialized content resolves");
    assert_eq!(content.placeholder, Some(PlaceholderId(2)));
    assert_eq!(content.geometry, fixture::LAYOUT1_TITLE);
}

#[test]
fn reapply_layout_two_colliding_dates_claim_only_one_target_idx() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let date_extra = extra_placeholder_shape(
        5,
        "Layout Date",
        "<p:ph type=\"dt\" idx=\"10\"/>",
        Some(geometry(10, 20, 30, 40)),
    );
    let layout = fixture::read_part(&base, fixture::LAYOUT1_PART)
        .replacen(
            "<p:ph type=\"title\"/>",
            "<p:ph type=\"obj\" idx=\"2\"/>",
            1,
        )
        .replacen(
            "<p:ph type=\"body\" idx=\"1\"/>",
            "<p:ph type=\"obj\" idx=\"3\"/>",
            1,
        )
        .replacen("</p:spTree>", &format!("{date_extra}</p:spTree>"), 1);
    let slide = fixture::read_part(&base, fixture::SLIDE_PART)
        .replacen("<p:ph type=\"title\"/>", "<p:ph type=\"dt\" idx=\"2\"/>", 1)
        .replacen(
            "<p:ph type=\"body\" idx=\"1\"/>",
            "<p:ph type=\"dt\" idx=\"3\"/>",
            1,
        );
    let bytes = fixture::with_part(
        &fixture::with_part(&base, fixture::LAYOUT1_PART, &layout),
        fixture::SLIDE_PART,
        &slide,
    );
    let mut document = editable_document(bytes);
    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect("reapply claims the date target at most once");
    let snapshot = document.snapshot();
    assert_eq!(snapshot.slides[0].shapes.len(), 4);
    assert_eq!(
        snapshot.slides[0].shapes[0].placeholder,
        Some(PlaceholderRef {
            kind: Some(PlaceholderKind::Date),
            idx: Some(10),
        })
    );
    assert_eq!(snapshot.slides[0].shapes[1].placeholder, None);
    let idx10_count = snapshot.slides[0]
        .shapes
        .iter()
        .filter(|shape| shape.placeholder.and_then(|binding| binding.idx) == Some(10))
        .count();
    assert_eq!(idx10_count, 1, "idx 10 must not be duplicated");
    let saved = document.to_bytes().expect("save single claimed target");
    let saved_slide = fixture::read_part(&saved, fixture::SLIDE_PART);
    assert_eq!(saved_slide.matches("idx=\"10\"").count(), 1);
    let reopened = editable_document(saved);
    reopened
        .inheritance_engine()
        .expect("reopened claimed date extraction succeeds");
    let rebound = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("rebound date resolves through layout date chrome");
    assert_eq!(rebound.placeholder, Some(PlaceholderId(10)));
    assert_eq!(rebound.geometry, geometry(10, 20, 30, 40));
    let unbound = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(3))
        .expect("second colliding date unbinds cleanly");
    assert_eq!(unbound.placeholder, None);
    assert_eq!(unbound.geometry, fixture::LOCAL_BODY);
    assert_eq!(unbound.geometry_source, ResolutionSource::SlideElement);
}

#[test]
fn reapply_layout_unbinds_slide_date_bound_to_layout_footer_at_same_idx() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let footer_extra = extra_placeholder_shape(
        5,
        "Layout Footer",
        "<p:ph type=\"ftr\" idx=\"10\"/>",
        Some(geometry(11, 22, 33, 44)),
    );
    let layout = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
        "</p:spTree>",
        &format!("{footer_extra}</p:spTree>"),
        1,
    );
    let slide = fixture::read_part(&base, fixture::SLIDE_PART).replacen(
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"dt\" idx=\"10\"/>",
        1,
    );
    let bytes = fixture::with_part(
        &fixture::with_part(&base, fixture::LAYOUT1_PART, &layout),
        fixture::SLIDE_PART,
        &slide,
    );
    let mut document = editable_document(bytes);
    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect("reapply unbinds date colliding with layout footer");
    let snapshot = document.snapshot();
    assert_eq!(snapshot.slides[0].shapes.len(), 3);
    assert_eq!(snapshot.slides[0].shapes[0].placeholder, None);
    assert_eq!(
        snapshot.slides[0].shapes[0].paragraphs[0].text,
        "Hello 世界"
    );
    assert_eq!(
        snapshot.slides[0].shapes[1].placeholder,
        Some(PlaceholderRef {
            kind: Some(PlaceholderKind::Body),
            idx: Some(1),
        })
    );
    let saved = document.to_bytes().expect("save unbound date");
    let reopened = editable_document(saved);
    reopened
        .inheritance_engine()
        .expect("reopened slide extracts cleanly");
    let unbound = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("unbound date resolves with explicit geometry");
    assert_eq!(unbound.placeholder, None);
    assert_eq!(unbound.geometry_source, ResolutionSource::SlideElement);
    let title = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(4))
        .expect("materialized title resolves");
    assert_eq!(title.placeholder, Some(PlaceholderId(0)));
    assert_eq!(title.geometry, fixture::LAYOUT1_TITLE);
}

#[test]
fn reapply_layout_rejects_omitted_idx_content_collision_atomically() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    // Slide: title at implicit idx 0 plus body at implicit idx 0. The target
    // layout defines title at idx 0, so the omitted-idx body collides with an
    // incompatible kind and must fail closed like inheritance_engine().
    let slide = fixture::read_part(&base, fixture::SLIDE_PART).replacen(
        "<p:ph type=\"body\" idx=\"1\"/>",
        "<p:ph type=\"body\"/>",
        1,
    );
    assert!(slide.contains("<p:ph type=\"title\"/>"));
    assert!(slide.contains("<p:ph type=\"body\"/>"));
    let bytes = fixture::with_part(&base, fixture::SLIDE_PART, &slide);
    let mut document = editable_document(bytes);
    let before = document.snapshot();
    let error = document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect_err("omitted-idx body colliding with layout title must fail closed");
    assert!(
        matches!(error, EditError::InvalidEdit(_)),
        "expected InvalidEdit, got {error:?}"
    );
    assert!(
        error.to_string().contains("placeholder-kind-mismatch"),
        "error must report placeholder-kind-mismatch: {error}"
    );
    assert_eq!(
        document.snapshot(),
        before,
        "a refused reapply must commit nothing"
    );
    let saved = document.to_bytes().expect("save after refused reapply");
    assert_eq!(fixture::read_part(&saved, fixture::SLIDE_PART), slide);
    assert_eq!(
        fixture::read_part(&saved, fixture::SLIDE_RELS_PART),
        fixture::read_part(&base, fixture::SLIDE_RELS_PART)
    );
}

#[test]
fn reapply_layout_to_title_only_unbinds_orphaned_body_losslessly() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    // Target layout keeps only the title placeholder at idx 0.
    let layout = remove_shape_markup(
        &fixture::read_part(&base, fixture::LAYOUT1_PART),
        "name=\"Layout Body\"",
    );
    assert!(layout.contains("<p:ph type=\"title\"/>"));
    assert!(!layout.contains("<p:ph type=\"body\""));
    let bytes = fixture::with_part(&base, fixture::LAYOUT1_PART, &layout);
    let mut document = editable_document(bytes);
    assert_eq!(document.snapshot().slides[0].shapes.len(), 2);
    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
        .expect("reapply title-only layout");
    let snapshot = document.snapshot();
    assert_eq!(snapshot.slides[0].shapes.len(), 2);
    assert_eq!(
        snapshot.slides[0].shapes[0].placeholder,
        Some(PlaceholderRef {
            kind: Some(PlaceholderKind::Title),
            idx: None,
        })
    );
    assert_eq!(snapshot.slides[0].shapes[1].placeholder, None);
    assert_eq!(snapshot.slides[0].shapes[1].paragraphs[0].text, "Body 文本");
    let saved = document.to_bytes().expect("save title-only reapply");
    let saved_slide = fixture::read_part(&saved, fixture::SLIDE_PART);
    assert!(!saved_slide.contains("type=\"body\""));
    assert!(saved_slide.contains("Body 文本"));
    assert!(saved_slide.contains("x=\"999\" y=\"888\""));
    assert_eq!(saved_slide.matches("<p:ph").count(), 1);
    let reopened = editable_document(saved);
    let engine = reopened
        .inheritance_engine()
        .expect("reopened title-only slide extracts cleanly");
    assert!(engine.layout(LayoutId(1)).is_some());
    let body = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(3))
        .expect("unbound body resolves as an ordinary text shape");
    assert_eq!(body.placeholder, None);
    assert_eq!(body.geometry, fixture::LOCAL_BODY);
    assert_eq!(body.geometry_source, ResolutionSource::SlideElement);
}

#[test]
fn layout_duplicate_raw_placeholder_idx_is_rejected_fail_closed() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let content_chrome = fixture::read_part(&base, fixture::LAYOUT1_PART)
        .replacen(
            "<p:ph type=\"title\"/>",
            "<p:ph type=\"body\" idx=\"2\"/>",
            1,
        )
        .replacen(
            "</p:spTree>",
            &format!(
                "{}</p:spTree>",
                extra_placeholder_shape(
                    5,
                    "Layout Date",
                    "<p:ph type=\"dt\" idx=\"2\"/>",
                    Some(geometry(10, 20, 30, 40)),
                )
            ),
            1,
        );
    assert!(content_chrome.contains("<p:ph type=\"body\" idx=\"2\"/>"));
    assert!(content_chrome.contains("<p:ph type=\"dt\" idx=\"2\"/>"));

    let chrome_chrome = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
        "</p:spTree>",
        &format!(
            "{}{}</p:spTree>",
            extra_placeholder_shape(
                5,
                "Layout Date",
                "<p:ph type=\"dt\" idx=\"10\"/>",
                Some(geometry(10, 20, 30, 40)),
            ),
            extra_placeholder_shape(
                6,
                "Layout Footer",
                "<p:ph type=\"ftr\" idx=\"10\"/>",
                Some(geometry(11, 22, 33, 44)),
            )
        ),
        1,
    );
    assert!(chrome_chrome.contains("<p:ph type=\"dt\" idx=\"10\"/>"));
    assert!(chrome_chrome.contains("<p:ph type=\"ftr\" idx=\"10\"/>"));

    for (label, layout) in [
        ("content+chrome", content_chrome),
        ("chrome+chrome", chrome_chrome),
    ] {
        let bytes = fixture::with_part(&base, fixture::LAYOUT1_PART, &layout);
        let mut document = editable_document(bytes);
        let error = document
            .inheritance_engine()
            .expect_err("duplicate layout raw idx must fail extraction");
        assert!(
            matches!(error, EditError::InvalidEdit(_)),
            "expected InvalidEdit for {label}, got {error:?}"
        );
        assert!(
            error.to_string().contains("duplicate placeholder"),
            "error must report duplicate placeholder for {label}: {error}"
        );

        let before = document.snapshot();
        let error = document
            .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT1_PART)
            .expect_err("duplicate layout raw idx must fail reapply_layout");
        assert!(
            matches!(error, EditError::InvalidEdit(_)),
            "expected InvalidEdit from reapply_layout for {label}, got {error:?}"
        );
        assert!(
            error.to_string().contains("duplicate placeholder"),
            "reapply error must report duplicate placeholder for {label}: {error}"
        );
        assert_eq!(
            document.snapshot(),
            before,
            "a refused reapply must commit nothing for {label}"
        );
        let saved = document.to_bytes().expect("save after refused reapply");
        assert_eq!(
            fixture::read_part(&saved, fixture::LAYOUT1_PART),
            layout,
            "layout must stay byte-identical for {label}"
        );
        assert_eq!(
            fixture::read_part(&saved, fixture::SLIDE_PART),
            fixture::read_part(&base, fixture::SLIDE_PART),
            "slide must stay byte-identical for {label}"
        );
        assert_eq!(
            fixture::read_part(&saved, fixture::SLIDE_RELS_PART),
            fixture::read_part(&base, fixture::SLIDE_RELS_PART),
            "slide relationships must stay byte-identical for {label}"
        );
    }
}

#[test]
fn reapply_layout_materializes_geometry_into_rotation_only_xfrm() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let layout = remove_shape_markup(
        &remove_shape_markup(
            &fixture::read_part(&base, fixture::LAYOUT2_PART),
            "name=\"Layout Body\"",
        ),
        "name=\"Layout Subtitle\"",
    );
    assert!(layout.contains("<p:ph type=\"title\"/>"));
    assert!(!layout.contains("<p:ph type=\"body\""));
    assert!(!layout.contains("<p:ph type=\"subTitle\""));
    let slide = fixture::read_part(&base, fixture::SLIDE_PART).replacen(
        "<a:xfrm><a:off x=\"999\" y=\"888\"/><a:ext cx=\"777\" cy=\"666\"/></a:xfrm>",
        "<a:xfrm rot=\"5400000\"/>",
        1,
    );
    assert!(slide.contains("<a:xfrm rot=\"5400000\"/>"));
    assert!(!slide.contains("x=\"999\""));
    let bytes = fixture::with_part(
        &fixture::with_part(&base, fixture::LAYOUT2_PART, &layout),
        fixture::SLIDE_PART,
        &slide,
    );
    let mut document = editable_document(bytes);
    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT2_PART)
        .expect("reapply title-only layout materializes missing xfrm geometry");
    let snapshot = document.snapshot();
    assert_eq!(snapshot.slides[0].shapes.len(), 2);
    assert_eq!(snapshot.slides[0].shapes[1].placeholder, None);
    assert_eq!(snapshot.slides[0].shapes[1].paragraphs[0].text, "Body 文本");
    let saved = document
        .to_bytes()
        .expect("save rotation-only xfrm reapply");
    let saved_slide = fixture::read_part(&saved, fixture::SLIDE_PART);
    assert!(
        saved_slide.contains(
            "<a:xfrm rot=\"5400000\"><a:off x=\"200\" y=\"450\"/><a:ext cx=\"900\" cy=\"580\"/></a:xfrm>"
        ),
        "missing off/ext must be materialized inside existing xfrm preserving rot: {saved_slide}"
    );
    assert_eq!(saved_slide.matches("<p:ph").count(), 1);
    let reopened = editable_document(saved);
    let engine = reopened
        .inheritance_engine()
        .expect("reopened rotation-only xfrm slide extracts cleanly");
    let body = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(3))
        .expect("unbound rotation-only body resolves after reopen");
    assert_eq!(body.placeholder, None);
    assert_eq!(body.geometry, fixture::LAYOUT1_BODY);
    assert_eq!(body.geometry_source, ResolutionSource::SlideElement);
    let catalog = FontCatalog::new()
        .with_family("Aptos")
        .with_family("Microsoft YaHei");
    let text_layout = engine
        .layout_element(
            SlideId(fixture::SLIDE_ID),
            ObjectId(3),
            "Body 文本",
            &catalog,
        )
        .expect("rotation-only unbound body lays out after reopen");
    assert_eq!(text_layout.box_width_emu, 900);
    assert_eq!(text_layout.box_height_emu, 580);
}

#[test]
fn orphaned_slide_placeholder_idx_never_binds_to_synthetic_chrome_id() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    // Master: title(0), body(1), dt(2), ftr(3), sldNum(4).
    let master = fixture::read_part(&base, fixture::MASTER_PART)
        .replacen(
            "<p:ph type=\"subTitle\" idx=\"2\"/>",
            "<p:ph type=\"dt\" idx=\"2\"/>",
            1,
        )
        .replacen(
            "</p:spTree>",
            &format!(
                "{}{}</p:spTree>",
                extra_placeholder_shape(
                    8,
                    "Master Footer",
                    "<p:ph type=\"ftr\" idx=\"3\"/>",
                    Some(geometry(0, 0, 100, 100)),
                ),
                extra_placeholder_shape(
                    9,
                    "Master Slide Number",
                    "<p:ph type=\"sldNum\" idx=\"4\"/>",
                    Some(geometry(0, 0, 100, 100)),
                ),
            ),
            1,
        );
    assert!(master.contains("<p:ph type=\"title\"/>"));
    assert!(master.contains("<p:ph type=\"body\" idx=\"1\"/>"));
    assert!(master.contains("<p:ph type=\"dt\" idx=\"2\"/>"));
    assert!(master.contains("<p:ph type=\"ftr\" idx=\"3\"/>"));
    assert!(master.contains("<p:ph type=\"sldNum\" idx=\"4\"/>"));

    // Layout 1 defines only content obj(2).
    let layout1 = remove_shape_markup(
        &fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
            "<p:ph type=\"title\"/>",
            "<p:ph type=\"obj\" idx=\"2\"/>",
            1,
        ),
        "name=\"Layout Body\"",
    );
    assert!(layout1.contains("<p:ph type=\"obj\" idx=\"2\"/>"));
    assert!(!layout1.contains("<p:ph type=\"body\""));

    // Layout 2 defines only chrome dt(2), which must be re-keyed to a
    // synthetic id because master content obj(2) occupies idx 2 in memory.
    let layout2 = remove_shape_markup(
        &remove_shape_markup(
            &fixture::read_part(&base, fixture::LAYOUT2_PART).replacen(
                "<p:ph type=\"title\"/>",
                "<p:ph type=\"dt\" idx=\"2\"/>",
                1,
            ),
            "name=\"Layout Body\"",
        ),
        "name=\"Layout Subtitle\"",
    );
    assert!(layout2.contains("<p:ph type=\"dt\" idx=\"2\"/>"));
    assert!(!layout2.contains("<p:ph type=\"title\""));
    assert!(!layout2.contains("<p:ph type=\"body\""));
    assert!(!layout2.contains("<p:ph type=\"subTitle\""));

    // Slide on layout 2 carries orphaned idx 5 placeholders.
    let slide = remove_shape_markup(
        &remove_shape_markup(
            &fixture::read_part(&base, fixture::SLIDE_PART),
            "name=\"Title 1\"",
        ),
        "name=\"Content Placeholder 2\"",
    );
    let slide = slide.replacen(
        "</p:spTree>",
        &format!(
            "{}{}{}</p:spTree>",
            extra_placeholder_shape(2, "Orphan", "<p:ph idx=\"5\"/>", None),
            extra_placeholder_shape(3, "Orphan Date", "<p:ph type=\"dt\" idx=\"5\"/>", None,),
            extra_placeholder_shape(4, "Orphan Body", "<p:ph type=\"body\" idx=\"5\"/>", None,),
        ),
        1,
    );
    assert!(slide.contains("<p:ph idx=\"5\"/>"));
    assert!(slide.contains("<p:ph type=\"dt\" idx=\"5\"/>"));
    assert!(slide.contains("<p:ph type=\"body\" idx=\"5\"/>"));

    let slide_rels = fixture::read_part(&base, fixture::SLIDE_RELS_PART).replacen(
        "../slideLayouts/slideLayout1.xml",
        "../slideLayouts/slideLayout2.xml",
        1,
    );
    let bytes = fixture::with_part(
        &fixture::with_part(
            &fixture::with_part(
                &fixture::with_part(
                    &fixture::with_part(&base, fixture::MASTER_PART, &master),
                    fixture::LAYOUT1_PART,
                    &layout1,
                ),
                fixture::LAYOUT2_PART,
                &layout2,
            ),
            fixture::SLIDE_PART,
            &slide,
        ),
        fixture::SLIDE_RELS_PART,
        &slide_rels,
    );
    let document = editable_document(bytes);
    let error = document
        .inheritance_engine()
        .expect_err("orphaned slide idx 5 must fail closed");
    assert!(matches!(error, EditError::InvalidEdit(_)), "got {error:?}");
    let message = error.to_string();
    assert!(
        message.contains("unresolved-placeholder"),
        "orphaned idx 5 must report an unresolved placeholder: {message}"
    );
    assert!(
        message.contains("idx 5"),
        "error must retain the orphaned raw idx: {message}"
    );
    assert!(
        !message.contains("placeholder-kind-mismatch"),
        "orphaned idx 5 must not be misdiagnosed as a kind mismatch: {message}"
    );
}

#[test]
fn slide_placeholder_idx_u32_max_does_not_overflow_synthetic_id_allocation() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    // Master: title(0), body(1), dt(2).
    let master = fixture::read_part(&base, fixture::MASTER_PART).replacen(
        "<p:ph type=\"subTitle\" idx=\"2\"/>",
        "<p:ph type=\"dt\" idx=\"2\"/>",
        1,
    );
    assert!(master.contains("<p:ph type=\"dt\" idx=\"2\"/>"));

    // Layout 1 content obj(2) collides with master dt(2), forcing the layout 2
    // dt(2) chrome placeholder to allocate a synthetic id.
    let layout1 = remove_shape_markup(
        &fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
            "<p:ph type=\"title\"/>",
            "<p:ph type=\"obj\" idx=\"2\"/>",
            1,
        ),
        "name=\"Layout Body\"",
    );
    assert!(layout1.contains("<p:ph type=\"obj\" idx=\"2\"/>"));

    let layout2 = remove_shape_markup(
        &fixture::read_part(&base, fixture::LAYOUT2_PART)
            .replacen("<p:ph type=\"title\"/>", "<p:ph type=\"dt\" idx=\"2\"/>", 1)
            .replacen(
                "<p:ph type=\"body\" idx=\"1\"/>",
                "<p:ph type=\"body\" idx=\"4294967295\"/>",
                1,
            ),
        "name=\"Layout Subtitle\"",
    );
    assert!(layout2.contains("<p:ph type=\"dt\" idx=\"2\"/>"));
    assert!(layout2.contains("<p:ph type=\"body\" idx=\"4294967295\"/>"));

    let slide = remove_shape_markup(
        &remove_shape_markup(
            &fixture::read_part(&base, fixture::SLIDE_PART),
            "name=\"Title 1\"",
        ),
        "name=\"Content Placeholder 2\"",
    );
    let slide = slide.replacen(
        "</p:spTree>",
        &format!(
            "{}</p:spTree>",
            extra_placeholder_shape(2, "Max Index", "<p:ph idx=\"4294967295\"/>", None),
        ),
        1,
    );
    assert!(slide.contains("<p:ph idx=\"4294967295\"/>"));
    let slide_rels = fixture::read_part(&base, fixture::SLIDE_RELS_PART).replacen(
        "../slideLayouts/slideLayout1.xml",
        "../slideLayouts/slideLayout2.xml",
        1,
    );
    let bytes = fixture::with_part(
        &fixture::with_part(
            &fixture::with_part(
                &fixture::with_part(
                    &fixture::with_part(&base, fixture::MASTER_PART, &master),
                    fixture::LAYOUT1_PART,
                    &layout1,
                ),
                fixture::LAYOUT2_PART,
                &layout2,
            ),
            fixture::SLIDE_PART,
            &slide,
        ),
        fixture::SLIDE_RELS_PART,
        &slide_rels,
    );
    let document = editable_document(bytes);
    let engine = document
        .inheritance_engine()
        .expect("u32::MAX slide idx must not exhaust synthetic id allocation");
    let stored_layout2 = engine.layout(LayoutId(2)).expect("layout 2");
    let date = stored_layout2
        .placeholders
        .iter()
        .find(|placeholder| placeholder.kind == PlaceholderKind::Date)
        .expect("re-keyed layout date");
    assert_ne!(date.id.0, u32::MAX);
    assert!(stored_layout2
        .placeholders
        .iter()
        .any(|placeholder| placeholder.id == PlaceholderId(u32::MAX)
            && placeholder.kind == PlaceholderKind::Body));
    let resolved = document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("u32::MAX slide placeholder resolves");
    assert_eq!(resolved.placeholder, Some(PlaceholderId(u32::MAX)));
}

#[test]
fn synthetic_chrome_ids_reserve_raw_master_layout_and_slide_placeholder_ids() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    // Master: title(0), body(1), dt(2).
    let master = fixture::read_part(&base, fixture::MASTER_PART).replacen(
        "<p:ph type=\"subTitle\" idx=\"2\"/>",
        "<p:ph type=\"dt\" idx=\"2\"/>",
        1,
    );
    assert!(master.contains("<p:ph type=\"dt\" idx=\"2\"/>"));

    // Layout 1 defines content obj(2), which occupies idx 2 in the master and
    // forces layout 2's date chrome at idx 2 to allocate a synthetic id.
    let layout1 = remove_shape_markup(
        &fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
            "<p:ph type=\"title\"/>",
            "<p:ph type=\"obj\" idx=\"2\"/>",
            1,
        ),
        "name=\"Layout Body\"",
    );
    assert!(layout1.contains("<p:ph type=\"obj\" idx=\"2\"/>"));

    // Layout 2 defines date chrome at idx 2 and idx 3, plus a body placeholder
    // at u32::MAX that pushes direct synthetic allocation past the id space.
    let date_extra = extra_placeholder_shape(
        5,
        "Layout Extra Date",
        "<p:ph type=\"dt\" idx=\"3\"/>",
        Some(geometry(10, 20, 30, 40)),
    );
    let layout2 = remove_shape_markup(
        &fixture::read_part(&base, fixture::LAYOUT2_PART)
            .replacen("<p:ph type=\"title\"/>", "<p:ph type=\"dt\" idx=\"2\"/>", 1)
            .replacen(
                "<p:ph type=\"body\" idx=\"1\"/>",
                "<p:ph type=\"body\" idx=\"4294967295\"/>",
                1,
            )
            .replacen("</p:spTree>", &format!("{date_extra}</p:spTree>"), 1),
        "name=\"Layout Subtitle\"",
    );
    assert!(layout2.contains("<p:ph type=\"dt\" idx=\"2\"/>"));
    assert!(layout2.contains("<p:ph type=\"dt\" idx=\"3\"/>"));
    assert!(layout2.contains("<p:ph type=\"body\" idx=\"4294967295\"/>"));

    let slide = remove_shape_markup(
        &remove_shape_markup(
            &fixture::read_part(&base, fixture::SLIDE_PART),
            "name=\"Title 1\"",
        ),
        "name=\"Content Placeholder 2\"",
    );
    let slide = slide.replacen(
        "</p:spTree>",
        &format!(
            "{}</p:spTree>",
            extra_placeholder_shape(
                2,
                "Max Index",
                "<p:ph type=\"body\" idx=\"4294967295\"/>",
                None
            ),
        ),
        1,
    );
    assert!(slide.contains("<p:ph type=\"body\" idx=\"4294967295\"/>"));
    assert!(!slide.contains("idx=\"3\""));
    let slide_rels = fixture::read_part(&base, fixture::SLIDE_RELS_PART).replacen(
        "../slideLayouts/slideLayout1.xml",
        "../slideLayouts/slideLayout2.xml",
        1,
    );
    let bytes = fixture::with_part(
        &fixture::with_part(
            &fixture::with_part(
                &fixture::with_part(
                    &fixture::with_part(&base, fixture::MASTER_PART, &master),
                    fixture::LAYOUT1_PART,
                    &layout1,
                ),
                fixture::LAYOUT2_PART,
                &layout2,
            ),
            fixture::SLIDE_PART,
            &slide,
        ),
        fixture::SLIDE_RELS_PART,
        &slide_rels,
    );
    let mut document = editable_document(bytes);
    let engine = document
        .inheritance_engine()
        .expect("raw layout idx 3 must stay reserved during synthetic allocation");
    let stored_layout2 = engine.layout(LayoutId(2)).expect("layout 2");
    let mut dates: Vec<u32> = stored_layout2
        .placeholders
        .iter()
        .filter(|placeholder| placeholder.kind == PlaceholderKind::Date)
        .map(|placeholder| placeholder.id.0)
        .collect();
    dates.sort_unstable();
    let synthetic = *dates
        .iter()
        .find(|&&id| id != 3)
        .expect("synthetic date id for raw idx 2");
    assert_ne!(
        synthetic, 3,
        "synthetic id for dt idx 2 must not hijack raw dt idx 3"
    );
    assert_ne!(synthetic, u32::MAX);
    assert_eq!(dates.len(), 2);
    assert!(
        dates.contains(&3),
        "raw dt idx 3 must keep its id: {dates:?}"
    );
    let stored_master = engine.master(MasterId(1)).expect("master 1");
    assert!(stored_master
        .placeholders
        .iter()
        .any(|placeholder| placeholder.kind == PlaceholderKind::Date
            && placeholder.id == PlaceholderId(3)));
    assert!(stored_master
        .placeholders
        .iter()
        .any(|placeholder| placeholder.kind == PlaceholderKind::Date
            && placeholder.id == PlaceholderId(synthetic)));
    let resolved = document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("u32::MAX slide placeholder resolves");
    assert_eq!(resolved.placeholder, Some(PlaceholderId(u32::MAX)));
    assert!(stored_layout2
        .placeholders
        .iter()
        .any(|placeholder| placeholder.id == PlaceholderId(u32::MAX)
            && placeholder.kind == PlaceholderKind::Body));

    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT2_PART)
        .expect("reapply_layout must reserve raw master/layout/slide ids too");
    let snapshot = document.snapshot();
    assert_eq!(snapshot.slides[0].shapes.len(), 1);
    assert_eq!(
        snapshot.slides[0].shapes[0].placeholder,
        Some(PlaceholderRef {
            kind: Some(PlaceholderKind::Body),
            idx: Some(u32::MAX),
        })
    );
    let reopened = editable_document(document.to_bytes().expect("save reapplied deck"));
    let engine = reopened
        .inheritance_engine()
        .expect("reopened deck extracts after reapply_layout");
    let reopened_layout2 = engine.layout(LayoutId(2)).expect("layout 2");
    assert!(reopened_layout2
        .placeholders
        .iter()
        .any(|placeholder| placeholder.kind == PlaceholderKind::Date
            && placeholder.id == PlaceholderId(3)));
    assert!(reopened_layout2
        .placeholders
        .iter()
        .any(|placeholder| placeholder.kind == PlaceholderKind::Date
            && placeholder.id != PlaceholderId(3)
            && placeholder.id != PlaceholderId(u32::MAX)));
}

#[test]
fn reapply_layout_unbinds_omitted_type_title_preserving_previous_layout_geometry() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    // Slide binds its title shape with a bare <p:ph/> (omitted type and idx 0),
    // inheriting the title placeholder at idx 0 from layout 1.
    let slide = fixture::read_part(&base, fixture::SLIDE_PART).replacen(
        "<p:ph type=\"title\"/>",
        "<p:ph/>",
        1,
    );
    assert!(slide.contains("<p:ph/>"));
    // Target layout 2 lacks idx 0 completely (only keeps its subtitle at idx 2).
    let layout2 = remove_shape_markup(
        &fixture::read_part(&base, fixture::LAYOUT2_PART),
        "<p:ph type=\"title\"/>",
    );
    assert!(!layout2.contains("<p:ph type=\"title\"/>"));
    let bytes = fixture::with_part(
        &fixture::with_part(&base, fixture::SLIDE_PART, &slide),
        fixture::LAYOUT2_PART,
        &layout2,
    );
    let mut document = editable_document(bytes);
    let slide_bounds = geometry(0, 0, 12_192_000, 6_858_000);
    assert!(fixture::read_part(&base, "ppt/presentation.xml")
        .contains("cx=\"12192000\" cy=\"6858000\""));
    assert_ne!(fixture::LAYOUT1_TITLE, slide_bounds);

    let before_title = document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("bare placeholder resolves before reapply");
    assert_eq!(before_title.placeholder, Some(PlaceholderId(0)));
    assert_eq!(before_title.geometry, fixture::LAYOUT1_TITLE);

    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT2_PART)
        .expect("reapply layout lacking idx 0");
    let snapshot = document.snapshot();
    let unbound_shape = snapshot.slides[0]
        .shapes
        .iter()
        .find(|shape| shape.id == ObjectId(2))
        .expect("original title shape remains");
    assert_eq!(unbound_shape.placeholder, None);

    let saved = document
        .to_bytes()
        .expect("save deck after unbinding bare title");
    let saved_slide = fixture::read_part(&saved, fixture::SLIDE_PART);
    assert!(!saved_slide.contains("<p:ph/>"));
    assert!(saved_slide.contains(&format!(
        "<a:off x=\"{}\" y=\"{}\"/>",
        fixture::LAYOUT1_TITLE.x,
        fixture::LAYOUT1_TITLE.y
    )));
    assert!(saved_slide.contains(&format!(
        "<a:ext cx=\"{}\" cy=\"{}\"/>",
        fixture::LAYOUT1_TITLE.width,
        fixture::LAYOUT1_TITLE.height
    )));

    let reopened = editable_document(saved);
    reopened
        .inheritance_engine()
        .expect("reopened deck extracts cleanly");
    let title = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("unbound bare title resolves after reopen");
    assert_eq!(title.placeholder, None);
    assert_eq!(title.geometry, fixture::LAYOUT1_TITLE);
    assert_ne!(title.geometry, slide_bounds);
    assert_eq!(title.geometry_source, ResolutionSource::SlideElement);
}

#[test]
fn extract_engine_preserves_explicit_slide_background_over_layout_and_master() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let layout_bg =
        "<p:bg><p:bgPr><a:solidFill><a:srgbClr val=\"00FF00\"/></a:solidFill></p:bgPr></p:bg>";
    let slide_bg =
        "<p:bg><p:bgPr><a:solidFill><a:srgbClr val=\"123456\"/></a:solidFill></p:bgPr></p:bg>";

    // Baseline: slide without p:bg inherits master background (#FFFFFF).
    let base_doc = editable_document(base.clone());
    let base_resolved = base_doc
        .inheritance_engine()
        .expect("base deck extracts")
        .resolve_background(SlideId(fixture::SLIDE_ID))
        .expect("base background resolves");
    assert_eq!(base_resolved.source, ResolutionSource::Master);
    assert_eq!(base_resolved.color.to_rgb(), RgbColor::WHITE);

    // Layout with explicit p:bg overrides master for a slide without p:bg.
    let layout1 = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
        "<p:cSld name=\"Layout One\">",
        &format!("<p:cSld name=\"Layout One\">{layout_bg}"),
        1,
    );
    let with_layout_bg = fixture::with_part(&base, fixture::LAYOUT1_PART, &layout1);
    let layout_doc = editable_document(with_layout_bg.clone());
    let layout_resolved = layout_doc
        .inheritance_engine()
        .expect("layout-bg deck extracts")
        .resolve_background(SlideId(fixture::SLIDE_ID))
        .expect("layout background resolves");
    assert_eq!(layout_resolved.source, ResolutionSource::Layout);
    assert_eq!(
        layout_resolved.color.to_rgb(),
        RgbColor::new(0x00, 0xFF, 0x00)
    );

    // Slide with explicit p:bg overrides both layout and master backgrounds.
    let slide = fixture::read_part(&with_layout_bg, fixture::SLIDE_PART).replacen(
        "<p:cSld>",
        &format!("<p:cSld>{slide_bg}"),
        1,
    );
    let with_slide_bg = fixture::with_part(&with_layout_bg, fixture::SLIDE_PART, &slide);
    let slide_doc = editable_document(with_slide_bg);
    let slide_resolved = slide_doc
        .inheritance_engine()
        .expect("slide-bg deck extracts")
        .resolve_background(SlideId(fixture::SLIDE_ID))
        .expect("slide background resolves");
    assert_eq!(slide_resolved.source, ResolutionSource::Slide);
    assert_eq!(
        slide_resolved.color.to_rgb(),
        RgbColor::new(0x12, 0x34, 0x56)
    );
}

#[test]
fn reapply_layout_unbinds_same_kind_chrome_placeholders_by_exact_idx_geometry() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let date1_geom = geometry(500, 6_000, 2_000, 300);
    let date2_geom = geometry(8_500, 6_000, 2_500, 350);
    let slide_bounds = geometry(0, 0, 12_192_000, 6_858_000);
    assert_ne!(date1_geom, date2_geom);
    assert_ne!(date2_geom, slide_bounds);

    let layout1 = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
        "</p:spTree>",
        &format!(
            "{}{}</p:spTree>",
            extra_placeholder_shape(
                10,
                "Date Placeholder 10",
                "<p:ph type=\"dt\" idx=\"10\"/>",
                Some(date1_geom),
            ),
            extra_placeholder_shape(
                11,
                "Date Placeholder 11",
                "<p:ph type=\"dt\" idx=\"11\"/>",
                Some(date2_geom),
            ),
        ),
        1,
    );
    let slide = fixture::read_part(&base, fixture::SLIDE_PART).replacen(
        "</p:spTree>",
        &format!(
            "{}{}</p:spTree>",
            extra_placeholder_shape(10, "Date 10", "<p:ph type=\"dt\" idx=\"10\"/>", None),
            extra_placeholder_shape(11, "Date 11", "<p:ph type=\"dt\" idx=\"11\"/>", None),
        ),
        1,
    );
    let bytes = fixture::with_part(
        &fixture::with_part(&base, fixture::LAYOUT1_PART, &layout1),
        fixture::SLIDE_PART,
        &slide,
    );

    let mut document = editable_document(bytes);
    let before_10 = document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(10))
        .expect("date 10 resolves before reapply");
    let before_11 = document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(11))
        .expect("date 11 resolves before reapply");
    assert_eq!(before_10.geometry, date1_geom);
    assert_eq!(before_11.geometry, date2_geom);

    // Target layout 2 defines no dt placeholders, so both must unbind keeping
    // their own idx-matched geometry instead of copying the first dt's bounds.
    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT2_PART)
        .expect("reapply layout lacking date placeholders");

    let saved = document
        .to_bytes()
        .expect("save deck after unbinding two date placeholders");
    let reopened = editable_document(saved);
    reopened
        .inheritance_engine()
        .expect("reopened deck extracts cleanly");

    let after_10 = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(10))
        .expect("unbound date 10 resolves after reopen");
    let after_11 = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(11))
        .expect("unbound date 11 resolves after reopen");
    assert_eq!(after_10.placeholder, None);
    assert_eq!(after_10.geometry, date1_geom);
    assert_eq!(after_10.geometry_source, ResolutionSource::SlideElement);
    assert_eq!(after_11.placeholder, None);
    assert_eq!(after_11.geometry, date2_geom);
    assert_eq!(after_11.geometry_source, ResolutionSource::SlideElement);
}

#[test]
fn reapply_layout_unbinds_layout_placeholder_inheriting_master_geometry() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let slide_bounds = geometry(0, 0, 12_192_000, 6_858_000);
    let master_date_geom = geometry(4_000, 6_100, 3_000, 400);
    assert_ne!(fixture::MASTER_TITLE, slide_bounds);
    assert_ne!(fixture::MASTER_BODY, slide_bounds);
    assert_ne!(master_date_geom, slide_bounds);

    // Master holds title(0), body(1), and dt(5) with explicit geometries.
    let master = fixture::read_part(&base, fixture::MASTER_PART).replacen(
        "</p:spTree>",
        &format!(
            "{}</p:spTree>",
            extra_placeholder_shape(
                12,
                "Master Date",
                "<p:ph type=\"dt\" idx=\"5\"/>",
                Some(master_date_geom),
            ),
        ),
        1,
    );

    // Layout 1 omits <a:xfrm> on title(0), body(1), and dt(10), so all three
    // inherit geometry from the slide master.
    let layout1 = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
         <p:sldLayout xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" \
         xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\" \
         xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\" \
         type=\"title\" preserve=\"1\"><p:cSld name=\"Layout One\">\
         <p:spTree><p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>\
         <p:grpSpPr><a:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"0\" cy=\"0\"/>\
         <a:chOff x=\"0\" y=\"0\"/><a:chExt cx=\"0\" cy=\"0\"/></a:xfrm></p:grpSpPr>\
         {}{}{}\
         </p:spTree></p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sldLayout>\n",
        extra_placeholder_shape(2, "Layout Title", "<p:ph type=\"title\"/>", None),
        extra_placeholder_shape(3, "Layout Body", "<p:ph type=\"body\" idx=\"1\"/>", None),
        extra_placeholder_shape(10, "Layout Date", "<p:ph type=\"dt\" idx=\"10\"/>", None),
    );

    // Target layout 2 defines none of idx 0, idx 1, or dt.
    let layout2 = remove_shape_markup(
        &remove_shape_markup(
            &fixture::read_part(&base, fixture::LAYOUT2_PART),
            "<p:ph type=\"title\"/>",
        ),
        "<p:ph type=\"body\" idx=\"1\"/>",
    );
    assert!(!layout2.contains("<p:ph type=\"title\"/>"));
    assert!(!layout2.contains("<p:ph type=\"body\" idx=\"1\"/>"));
    assert!(!layout2.contains("type=\"dt\""));

    // Slide binds title as bare <p:ph/>, body explicitly without local <a:xfrm>,
    // and dt at idx 10 without local <a:xfrm>.
    let slide = remove_shape_markup(
        &remove_shape_markup(
            &fixture::read_part(&base, fixture::SLIDE_PART),
            "name=\"Title 1\"",
        ),
        "name=\"Content Placeholder 2\"",
    )
    .replacen(
        "</p:spTree>",
        &format!(
            "{}{}{}</p:spTree>",
            extra_placeholder_shape(2, "Title 1", "<p:ph/>", None),
            extra_placeholder_shape(3, "Body 1", "<p:ph type=\"body\" idx=\"1\"/>", None),
            extra_placeholder_shape(10, "Date 10", "<p:ph type=\"dt\" idx=\"10\"/>", None),
        ),
        1,
    );

    let bytes = fixture::with_part(
        &fixture::with_part(
            &fixture::with_part(
                &fixture::with_part(&base, fixture::MASTER_PART, &master),
                fixture::LAYOUT1_PART,
                &layout1,
            ),
            fixture::LAYOUT2_PART,
            &layout2,
        ),
        fixture::SLIDE_PART,
        &slide,
    );

    let mut document = editable_document(bytes);
    for (object_id, expected_geom) in [
        (2, fixture::MASTER_TITLE),
        (3, fixture::MASTER_BODY),
        (10, master_date_geom),
    ] {
        let before = document
            .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(object_id))
            .expect("placeholder resolves before reapply");
        assert_eq!(before.geometry, expected_geom);
        assert_eq!(before.geometry_source, ResolutionSource::MasterPlaceholder);
    }

    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT2_PART)
        .expect("reapply layout unbinds placeholders using master geometry fallback");

    let saved = document
        .to_bytes()
        .expect("save deck after master-geometry fallback unbind");
    let reopened = editable_document(saved);
    reopened
        .inheritance_engine()
        .expect("reopened deck extracts cleanly");

    for (object_id, expected_geom) in [
        (2, fixture::MASTER_TITLE),
        (3, fixture::MASTER_BODY),
        (10, master_date_geom),
    ] {
        let after = reopened
            .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(object_id))
            .expect("unbound shape resolves after reopen");
        assert_eq!(after.placeholder, None);
        assert_eq!(after.geometry, expected_geom);
        assert_ne!(after.geometry, slide_bounds);
        assert_eq!(after.geometry_source, ResolutionSource::SlideElement);
    }
}

#[test]
fn extract_engine_preserves_distinct_master_chrome_geometries_by_exact_idx() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let date2_geom = geometry(600, 6_200, 2_200, 320);
    let date3_geom = geometry(9_100, 6_200, 2_400, 360);
    assert_ne!(date2_geom, date3_geom);

    // Master defines two dt chrome placeholders at distinct indices with distinct
    // geometries (replacing subTitle at idx 2 to avoid role collision).
    let master = remove_shape_markup(
        &fixture::read_part(&base, fixture::MASTER_PART),
        "name=\"Master Subtitle\"",
    )
    .replacen(
        "</p:spTree>",
        &format!(
            "{}{}</p:spTree>",
            extra_placeholder_shape(
                10,
                "Master Date 2",
                "<p:ph type=\"dt\" idx=\"2\"/>",
                Some(date2_geom),
            ),
            extra_placeholder_shape(
                11,
                "Master Date 3",
                "<p:ph type=\"dt\" idx=\"3\"/>",
                Some(date3_geom),
            ),
        ),
        1,
    );

    // Layout 1 references both dt indices without local <a:xfrm>.
    let layout1 = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
        "</p:spTree>",
        &format!(
            "{}{}</p:spTree>",
            extra_placeholder_shape(10, "Layout Date 2", "<p:ph type=\"dt\" idx=\"2\"/>", None),
            extra_placeholder_shape(11, "Layout Date 3", "<p:ph type=\"dt\" idx=\"3\"/>", None),
        ),
        1,
    );

    // Layout 2 drops subTitle(2) so idx 2 stays reserved for dt.
    let layout2 = remove_shape_markup(
        &fixture::read_part(&base, fixture::LAYOUT2_PART),
        "name=\"Layout Subtitle\"",
    );

    // Slide binds both dt shapes to matching layout indices without local <a:xfrm>.
    let slide = fixture::read_part(&base, fixture::SLIDE_PART).replacen(
        "</p:spTree>",
        &format!(
            "{}{}</p:spTree>",
            extra_placeholder_shape(10, "Date 2", "<p:ph type=\"dt\" idx=\"2\"/>", None),
            extra_placeholder_shape(11, "Date 3", "<p:ph type=\"dt\" idx=\"3\"/>", None),
        ),
        1,
    );

    let bytes = fixture::with_part(
        &fixture::with_part(
            &fixture::with_part(
                &fixture::with_part(&base, fixture::MASTER_PART, &master),
                fixture::LAYOUT1_PART,
                &layout1,
            ),
            fixture::LAYOUT2_PART,
            &layout2,
        ),
        fixture::SLIDE_PART,
        &slide,
    );

    let document = editable_document(bytes);
    let engine = document
        .inheritance_engine()
        .expect("deck with two exact-index dt placeholders extracts");
    let stored_master = engine.master(MasterId(1)).expect("master 1");
    let master_dt_2 = stored_master
        .placeholders
        .iter()
        .find(|p| p.kind == PlaceholderKind::Date && p.id == PlaceholderId(2))
        .expect("master dt idx 2");
    let master_dt_3 = stored_master
        .placeholders
        .iter()
        .find(|p| p.kind == PlaceholderKind::Date && p.id == PlaceholderId(3))
        .expect("master dt idx 3");
    assert_eq!(master_dt_2.geometry, date2_geom);
    assert_eq!(master_dt_3.geometry, date3_geom);

    let resolved_2 = document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(10))
        .expect("slide dt 2 resolves");
    let resolved_3 = document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(11))
        .expect("slide dt 3 resolves");
    assert_eq!(resolved_2.geometry, date2_geom);
    assert_eq!(
        resolved_2.geometry_source,
        ResolutionSource::MasterPlaceholder
    );
    assert_eq!(resolved_3.geometry, date3_geom);
    assert_eq!(
        resolved_3.geometry_source,
        ResolutionSource::MasterPlaceholder
    );
}

#[test]
fn reapply_layout_unbinds_footer_using_master_kind_before_unrelated_layout_footer() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let slide_bounds = geometry(0, 0, 12_192_000, 6_858_000);
    let master_footer_geom = geometry(3_200_000, 6_200_000, 5_000_000, 350_000);
    let unrelated_layout_footer_geom = geometry(9_000_000, 6_400_000, 2_500_000, 250_000);
    assert_ne!(master_footer_geom, unrelated_layout_footer_geom);
    assert_ne!(master_footer_geom, slide_bounds);
    assert_ne!(unrelated_layout_footer_geom, slide_bounds);

    // Master defines a footer at idx=3 with explicit geometry.
    let master = fixture::read_part(&base, fixture::MASTER_PART).replacen(
        "</p:spTree>",
        &format!(
            "{}</p:spTree>",
            extra_placeholder_shape(
                12,
                "Master Footer",
                "<p:ph type=\"ftr\" idx=\"3\"/>",
                Some(master_footer_geom),
            ),
        ),
        1,
    );

    // Layout 1 has footer idx=10 WITHOUT local <a:xfrm> (inherits master's
    // idx=3 footer) and a DIFFERENT footer idx=11 WITH explicit geometry.
    let layout1 = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
        "</p:spTree>",
        &format!(
            "{}{}</p:spTree>",
            extra_placeholder_shape(
                10,
                "Layout Footer 10",
                "<p:ph type=\"ftr\" idx=\"10\"/>",
                None
            ),
            extra_placeholder_shape(
                11,
                "Layout Footer 11",
                "<p:ph type=\"ftr\" idx=\"11\"/>",
                Some(unrelated_layout_footer_geom),
            ),
        ),
        1,
    );

    // Slide binds footer idx=10 without local <a:xfrm>.
    let slide = fixture::read_part(&base, fixture::SLIDE_PART).replacen(
        "</p:spTree>",
        &format!(
            "{}</p:spTree>",
            extra_placeholder_shape(10, "Footer 10", "<p:ph type=\"ftr\" idx=\"10\"/>", None),
        ),
        1,
    );

    let bytes = fixture::with_part(
        &fixture::with_part(
            &fixture::with_part(&base, fixture::MASTER_PART, &master),
            fixture::LAYOUT1_PART,
            &layout1,
        ),
        fixture::SLIDE_PART,
        &slide,
    );

    let mut document = editable_document(bytes);
    let before = document
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(10))
        .expect("footer 10 resolves before reapply");
    assert_eq!(before.geometry, master_footer_geom);
    assert_eq!(before.geometry_source, ResolutionSource::MasterPlaceholder);

    // Target layout 2 defines no footer placeholders, so footer 10 unbinds and
    // must pick master footer geometry (NOT the unrelated idx=11 layout footer).
    document
        .reapply_layout(SlideId(fixture::SLIDE_ID), fixture::LAYOUT2_PART)
        .expect("reapply layout lacking footer placeholders");

    let saved = document
        .to_bytes()
        .expect("save deck after unbinding footer 10");
    let reopened = editable_document(saved);
    reopened
        .inheritance_engine()
        .expect("reopened deck extracts cleanly");

    let after = reopened
        .resolve_slide_element(SlideId(fixture::SLIDE_ID), ObjectId(10))
        .expect("unbound footer 10 resolves after reopen");
    assert_eq!(after.placeholder, None);
    assert_eq!(after.geometry, master_footer_geom);
    assert_ne!(after.geometry, unrelated_layout_footer_geom);
    assert_ne!(after.geometry, slide_bounds);
    assert_eq!(after.geometry_source, ResolutionSource::SlideElement);
}

#[test]
fn extract_engine_honors_reversed_master_clr_map_and_clr_map_ovr() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let reversed_master_map = "<p:clrMap bg1=\"dk1\" tx1=\"lt1\" bg2=\"dk2\" tx2=\"lt2\" accent1=\"accent1\" accent2=\"accent2\" accent3=\"accent3\" accent4=\"accent4\" accent5=\"accent5\" accent6=\"accent6\" hlink=\"hlink\" folHlink=\"folHlink\"/>";
    let master = fixture::read_part(&base, fixture::MASTER_PART).replacen(
        "<p:clrMap bg1=\"lt1\" tx1=\"dk1\" bg2=\"lt2\" tx2=\"dk2\" accent1=\"accent1\" accent2=\"accent2\" accent3=\"accent3\" accent4=\"accent4\" accent5=\"accent5\" accent6=\"accent6\" hlink=\"hlink\" folHlink=\"folHlink\"/>",
        reversed_master_map,
        1,
    );
    assert!(master.contains(reversed_master_map));

    // Slide title run uses schemeClr val="tx1" so reversed clrMap resolves it to lt1 (#FFFFFF).
    let slide = fixture::read_part(&base, fixture::SLIDE_PART).replacen(
        "<a:srgbClr val=\"FF0000\"/>",
        "<a:schemeClr val=\"tx1\"/>",
        1,
    );
    assert!(slide.contains("<a:schemeClr val=\"tx1\"/>"));

    let reversed_bytes = fixture::with_part(
        &fixture::with_part(&base, fixture::MASTER_PART, &master),
        fixture::SLIDE_PART,
        &slide,
    );
    let doc = editable_document(reversed_bytes.clone());
    let engine = doc
        .inheritance_engine()
        .expect("reversed clrMap deck extracts");
    let bg = engine
        .resolve_background(SlideId(fixture::SLIDE_ID))
        .expect("master bg1 background resolves");
    assert_eq!(bg.source, ResolutionSource::Master);
    assert_eq!(bg.color.to_rgb(), RgbColor::BLACK); // dk1 = 000000

    let title = engine
        .resolve_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("title resolves");
    assert_eq!(title.color_source, ResolutionSource::SlideElement);
    assert_eq!(title.color.to_rgb(), RgbColor::WHITE); // lt1 = FFFFFF

    // Slide-level <p:clrMapOvr><a:overrideClrMapping .../></p:clrMapOvr>
    // overrides the master mapping for the slide back to tx1 -> dk1 (#000000).
    let slide_ovr = slide.replacen(
        "<p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>",
        "<p:clrMapOvr><a:overrideClrMapping bg1=\"lt1\" tx1=\"dk1\" bg2=\"lt2\" tx2=\"dk2\" accent1=\"accent1\" accent2=\"accent2\" accent3=\"accent3\" accent4=\"accent4\" accent5=\"accent5\" accent6=\"accent6\" hlink=\"hlink\" folHlink=\"folHlink\"/></p:clrMapOvr>",
        1,
    );
    let layout_ovr = fixture::read_part(&base, fixture::LAYOUT1_PART)
        .replacen(
            "<p:cSld name=\"Layout One\">",
            "<p:cSld name=\"Layout One\"><p:bg><p:bgRef idx=\"1001\"><a:schemeClr val=\"bg1\"/></p:bgRef></p:bg>",
            1,
        )
        .replacen(
            "<p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>",
            "<p:clrMapOvr><a:overrideClrMapping bg1=\"lt2\" tx1=\"dk2\" bg2=\"lt1\" tx2=\"dk1\" accent1=\"accent1\" accent2=\"accent2\" accent3=\"accent3\" accent4=\"accent4\" accent5=\"accent5\" accent6=\"accent6\" hlink=\"hlink\" folHlink=\"folHlink\"/></p:clrMapOvr>",
            1,
        );
    let ovr_bytes = fixture::with_part(
        &fixture::with_part(&reversed_bytes, fixture::SLIDE_PART, &slide_ovr),
        fixture::LAYOUT1_PART,
        &layout_ovr,
    );
    let ovr_doc = editable_document(ovr_bytes);
    let ovr_engine = ovr_doc
        .inheritance_engine()
        .expect("clrMapOvr deck extracts");
    let ovr_bg = ovr_engine
        .resolve_background(SlideId(fixture::SLIDE_ID))
        .expect("layout bg1 override resolves");
    assert_eq!(ovr_bg.source, ResolutionSource::Layout);
    assert_eq!(ovr_bg.color.to_rgb(), RgbColor::new(0xF3, 0xF4, 0xF6)); // lt2
    let ovr_title = ovr_engine
        .resolve_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("slide title override resolves");
    assert_eq!(ovr_title.color.to_rgb(), RgbColor::BLACK); // dk1
}

#[test]
fn extract_engine_slide_inherits_layout_clr_map_ovr_unless_overridden() {
    use pptx_roundtrip_fixture as fixture;

    let base = fixture::bytes();
    let master = fixture::read_part(&base, fixture::MASTER_PART).replacen(
        "<p:clrMap bg1=\"lt1\" tx1=\"dk1\" bg2=\"lt2\" tx2=\"dk2\" accent1=\"accent1\" accent2=\"accent2\" accent3=\"accent3\" accent4=\"accent4\" accent5=\"accent5\" accent6=\"accent6\" hlink=\"hlink\" folHlink=\"folHlink\"/>",
        "<p:clrMap bg1=\"dk1\" tx1=\"lt1\" bg2=\"dk2\" tx2=\"lt2\" accent1=\"accent1\" accent2=\"accent2\" accent3=\"accent3\" accent4=\"accent4\" accent5=\"accent5\" accent6=\"accent6\" hlink=\"hlink\" folHlink=\"folHlink\"/>",
        1,
    );
    let layout_ovr = fixture::read_part(&base, fixture::LAYOUT1_PART).replacen(
        "<p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>",
        "<p:clrMapOvr><a:overrideClrMapping bg1=\"lt2\" tx1=\"dk2\" bg2=\"lt1\" tx2=\"dk1\" accent1=\"accent1\" accent2=\"accent2\" accent3=\"accent3\" accent4=\"accent4\" accent5=\"accent5\" accent6=\"accent6\" hlink=\"hlink\" folHlink=\"folHlink\"/></p:clrMapOvr>",
        1,
    );
    let slide_base = fixture::read_part(&base, fixture::SLIDE_PART).replacen(
        "<a:srgbClr val=\"FF0000\"/>",
        "<a:schemeClr val=\"tx1\"/>",
        1,
    );
    assert!(slide_base.contains("<a:schemeClr val=\"tx1\"/>"));
    assert!(slide_base.contains("<p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>"));

    let deck_base = fixture::with_part(
        &fixture::with_part(&base, fixture::MASTER_PART, &master),
        fixture::LAYOUT1_PART,
        &layout_ovr,
    );

    // 1. Slide omits <p:clrMapOvr> completely: inherits layout override (tx1 -> dk2 = #1F2937).
    let slide_omitted =
        slide_base.replacen("<p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>", "", 1);
    assert!(!slide_omitted.contains("clrMapOvr"));
    let omitted_doc = editable_document(fixture::with_part(
        &deck_base,
        fixture::SLIDE_PART,
        &slide_omitted,
    ));
    let omitted_engine = omitted_doc
        .inheritance_engine()
        .expect("slide without clrMapOvr extracts");
    let omitted_title = omitted_engine
        .resolve_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("title resolves");
    assert_eq!(
        omitted_title.color.to_rgb(),
        RgbColor::new(0x1F, 0x29, 0x37)
    ); // dk2

    // 2. Slide carries <p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>:
    // still inherits layout override (tx1 -> dk2 = #1F2937).
    let master_ref_doc = editable_document(fixture::with_part(
        &deck_base,
        fixture::SLIDE_PART,
        &slide_base,
    ));
    let master_ref_engine = master_ref_doc
        .inheritance_engine()
        .expect("slide with masterClrMapping extracts");
    let master_ref_title = master_ref_engine
        .resolve_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("title resolves");
    assert_eq!(
        master_ref_title.color.to_rgb(),
        RgbColor::new(0x1F, 0x29, 0x37) // dk2
    );

    // 3. Slide carries its own <a:overrideClrMapping/>: overrides layout (tx1 -> accent2 = #DC2626).
    let slide_ovr = slide_base.replacen(
        "<p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>",
        "<p:clrMapOvr><a:overrideClrMapping bg1=\"lt1\" tx1=\"accent2\" bg2=\"lt2\" tx2=\"dk2\" accent1=\"accent1\" accent2=\"accent2\" accent3=\"accent3\" accent4=\"accent4\" accent5=\"accent5\" accent6=\"accent6\" hlink=\"hlink\" folHlink=\"folHlink\"/></p:clrMapOvr>",
        1,
    );
    let ovr_doc = editable_document(fixture::with_part(
        &deck_base,
        fixture::SLIDE_PART,
        &slide_ovr,
    ));
    let ovr_engine = ovr_doc
        .inheritance_engine()
        .expect("slide with overrideClrMapping extracts");
    let ovr_title = ovr_engine
        .resolve_element(SlideId(fixture::SLIDE_ID), ObjectId(2))
        .expect("title resolves");
    assert_eq!(ovr_title.color.to_rgb(), RgbColor::new(0xDC, 0x26, 0x26)); // accent2
}
