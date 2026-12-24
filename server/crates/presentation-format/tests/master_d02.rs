//! Integration and regression tests for D02 (#1032): slide masters, themes,
//! layouts and the inheritance cascade.

use setjoin_presentation_format::master_theme::{
    Background, ColorRef, ColorScheme, ColorTransform, DefaultTextStyles, DiagnosticCode,
    FontChoice, FontRole, FontScheme, FontScript, FontSet, Geometry, InheritanceEngine, LayoutId,
    LayoutPlaceholder, MasterId, MasterPlaceholder, ObjectId, PlaceholderId, PlaceholderKind,
    PlaceholderRef, ResolutionSource, RgbColor, Slide, SlideElement, SlideId, SlideLayout,
    SlideMaster, TextStyle, TextStyleSlot, Theme, ThemeColorSlot, ThemeId,
};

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

    // tint 40%: c + (255 - c) * 0.4 rounded half up
    let tinted = theme
        .resolve_color(&ColorRef::from_rgb(base).tint(40_000))
        .expect("valid tint");
    assert_eq!(
        (tinted.red, tinted.green, tinted.blue, tinted.alpha),
        (162, 132, 222, 255)
    );

    // tint 0 is identity, tint 100% is white
    assert_eq!(
        theme
            .resolve_color(&ColorRef::from_rgb(base).tint(0))
            .expect("tint identity")
            .to_rgb(),
        base
    );
    assert_eq!(
        theme
            .resolve_color(&ColorRef::from_rgb(base).tint(100_000))
            .expect("full tint")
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

    // alpha scales multiplicatively and rounding is half up: 255 * 0.5 -> 128
    let alpha = theme
        .resolve_color(&ColorRef::from_rgb(base).alpha(50_000))
        .expect("valid alpha");
    assert_eq!(alpha.alpha, 128);
    let stacked = theme
        .resolve_color(&ColorRef::from_rgb(base).alpha(50_000).alpha(50_000))
        .expect("chained alpha");
    assert_eq!(stacked.alpha, 64);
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
    let transformed = theme
        .resolve_color(&ColorRef::scheme(ThemeColorSlot::Accent1).tint(100_000))
        .expect("scheme transform");
    assert_eq!(transformed.to_rgb(), RgbColor::WHITE);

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
                )
                .with_element(
                    SlideElement::new(ObjectId(4), "Slide geometry")
                        .with_placeholder(PlaceholderRef::by_idx(0))
                        .with_geometry(geometry(7, 8, 9, 10)),
                ),
        )
        .expect("slide");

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
        .resolve_geometry(SlideId(100), ObjectId(4))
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
                )
                .with_element(
                    SlideElement::new(ObjectId(4), "Title explicit")
                        .with_placeholder(PlaceholderRef::by_idx(0))
                        .with_hidden(true),
                ),
        )
        .expect("slide");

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
        .resolve_visibility(SlideId(100), ObjectId(4))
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
