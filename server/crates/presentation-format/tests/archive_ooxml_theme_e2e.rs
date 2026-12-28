//! PPTX admission, master inheritance and theme edits through the public document API.

use std::io::{Cursor, Read};

use fixture::{Fixture, CORE_PART, LAYOUT_PART, MASTER_PART, THEME_PART};
use setjoin_presentation_format::{
    master_theme::{
        FontRole, FontScript, Geometry, ResolutionSource, ResolvedColor, RgbColor, ThemeColorSlot,
        ThemeId,
    },
    open,
    theme_color_resolve::{resolve_theme_color, ColorMap, ColorTransform},
    EditError, ObjectId, OpenOutcome, PlaceholderRef, PresentationDocument, ReadOnlyCode, SlideId,
};
use sha2::{Digest, Sha256};
use zip::{CompressionMethod, ZipArchive};

#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// The shared fixture needs a ZIP writer. Stored entries also let us change a
// payload without recomputing its checksum or disturbing the ZIP directory.
mod archive {
    use std::io::{Cursor, Write};
    use zip::{result::ZipResult, write::SimpleFileOptions, CompressionMethod, ZipWriter};

    pub type Entries = std::collections::BTreeMap<String, Vec<u8>>;

    pub fn write_archive(entries: &Entries) -> ZipResult<Vec<u8>> {
        encode(entries, CompressionMethod::Stored)
    }

    pub fn encode(entries: &Entries, method: CompressionMethod) -> ZipResult<Vec<u8>> {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(method);
        for (name, data) in entries {
            writer.start_file(name.as_str(), options)?;
            writer.write_all(data)?;
        }
        Ok(writer.finish()?.into_inner())
    }
}

const FIRST: SlideId = SlideId(256);
const THIRD: SlideId = SlideId(258);
const TITLE: ObjectId = ObjectId(2);
const MASTER_RELS: &str = "ppt/slideMasters/_rels/slideMaster1.xml.rels";

fn editable(bytes: Vec<u8>) -> PresentationDocument {
    match open(bytes) {
        OpenOutcome::Editable(deck) => deck,
        OpenOutcome::ReadOnly(input) => panic!("unexpected refusal: {:?}", input.reasons()),
    }
}

fn assert_refused(bytes: &[u8], code: ReadOnlyCode, detail: &str) {
    let input = open(bytes.to_vec()).into_read_only().expect("must refuse");
    assert!(
        input
            .reasons()
            .iter()
            .any(|reason| reason.code == code && reason.detail.contains(detail)),
        "expected {code:?} mentioning {detail:?}, got {:?}",
        input.reasons()
    );
    assert_eq!(
        input.original_sha256(),
        format!("{:x}", Sha256::digest(bytes))
    );
    assert_eq!(input.into_original_bytes(), bytes);
}

#[test]
fn truncated_directory_and_corrupt_theme_payload_keep_the_original_archive() {
    let mut bytes = Fixture::placeholders().bytes();
    // Remove the end-of-central-directory record from the comment-free ZIP.
    assert_refused(&bytes[..bytes.len() - 22], ReadOnlyCode::Archive, "ZIP");

    // This is still a valid RGB literal. Only the stored checksum is wrong.
    let offset = bytes
        .windows(6)
        .position(|window| window == b"DC2626")
        .expect("accent2 in the stored theme");
    bytes[offset] = b'E';
    assert_refused(&bytes, ReadOnlyCode::Archive, THEME_PART);
}

#[test]
fn ambiguous_theme_entry_names_are_rejected_before_xml_parsing() {
    let mut package = Fixture::placeholders();
    package.set("ppt/theme/../theme/theme1.xml", "<broken");
    assert_refused(&package.bytes(), ReadOnlyCode::Archive, "non-canonical");

    // ZipWriter enforces unique names. Rename a second entry in both headers
    // after writing, leaving all offsets and payload checksums intact.
    let mut package = Fixture::placeholders();
    let other = "ppt/theme/theme2.xml";
    package.set(other, "<broken");
    let mut bytes = package.bytes();
    let offsets: Vec<_> = bytes
        .windows(other.len())
        .enumerate()
        .filter_map(|(i, name)| (name == other.as_bytes()).then_some(i))
        .collect();
    assert_eq!(offsets.len(), 2);
    for i in offsets {
        bytes[i..i + other.len()].copy_from_slice(THEME_PART.as_bytes());
    }
    assert_refused(&bytes, ReadOnlyCode::Archive, "duplicate");
}

#[test]
fn highly_compressible_xml_obeys_the_ratio_threshold_on_open_and_save() {
    let mut package = Fixture::placeholders();
    let core = package.entries.get_mut(CORE_PART).expect("core properties");
    core.resize(64 * 1024, b' ');
    let at_limit = archive::encode(&package.entries, CompressionMethod::Deflated).unwrap();
    editable(at_limit);

    package.entries.get_mut(CORE_PART).unwrap().push(b' ');
    let compressed = archive::encode(&package.entries, CompressionMethod::Deflated).unwrap();
    assert_refused(
        &compressed,
        ReadOnlyCode::LimitExceeded,
        "compression ratio",
    );

    // The same XML in a stored entry must survive the production ZIP writer.
    let deck = editable(package.bytes());
    let reopened = editable(deck.to_bytes().unwrap());
    let mut zip = ZipArchive::new(Cursor::new(reopened.original_bytes())).unwrap();
    let mut part = zip.by_name(CORE_PART).unwrap();
    assert_eq!(part.compression(), CompressionMethod::Stored);
    let mut payload = Vec::new();
    part.read_to_end(&mut payload).unwrap();
    assert_eq!(payload, package.entries[CORE_PART]);
}

#[test]
fn malformed_theme_and_dangling_master_relationship_fail_during_admission() {
    let mut package = Fixture::placeholders();
    package.replace(THEME_PART, "</a:clrScheme>", "</a:fontScheme>");
    assert_refused(&package.bytes(), ReadOnlyCode::MalformedXml, THEME_PART);

    let mut package = Fixture::placeholders();
    package.replace(MASTER_RELS, "../theme/theme1.xml", "../theme/theme9.xml");
    assert_refused(
        &package.bytes(),
        ReadOnlyCode::BrokenRelationship,
        "ppt/theme/theme9.xml",
    );
}

#[test]
fn master_geometry_survives_reopen_and_failed_edits_preserve_layout_redo() {
    let mut package = Fixture::placeholders();
    package.replace(
        MASTER_PART,
        "</p:spTree>",
        r#"<p:sp><p:nvSpPr><p:cNvPr id="2" name="Master title"/><p:cNvSpPr/>
           <p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:spPr/>
           <p:txBody><a:bodyPr/><a:lstStyle/><a:p/></p:txBody></p:sp></p:spTree>"#,
    );
    // Leave title placement to the master until a layout override is added.
    package.replace(
        LAYOUT_PART,
        r#"<a:xfrm><a:off x="838200" y="457200"/><a:ext cx="10515600" cy="914400"/></a:xfrm>"#,
        "",
    );
    let mut deck = editable(package.bytes());
    let title = PlaceholderRef::by_idx(0);
    let master = Geometry::new(100_000, 200_000, 6_000_000, 900_000);
    let layout = Geometry::new(300_000, 400_000, 5_000_000, 800_000);
    deck.set_placeholder_geometry(MASTER_PART, title, master)
        .unwrap();
    let master_only = deck.to_bytes().unwrap();
    deck.set_placeholder_geometry(LAYOUT_PART, title, layout)
        .unwrap();
    assert!(deck.undo());
    assert!(matches!(
        deck.set_placeholder_geometry(MASTER_PART, PlaceholderRef::by_idx(99), layout),
        Err(EditError::InvalidEdit(_))
    ));
    assert_eq!(deck.to_bytes().unwrap(), master_only);
    let inherited = editable(master_only)
        .resolve_slide_element(FIRST, TITLE)
        .unwrap();
    assert_eq!(inherited.geometry, master);
    assert_eq!(
        inherited.geometry_source,
        ResolutionSource::MasterPlaceholder
    );

    assert!(deck.redo());
    let reopened = editable(deck.to_bytes().unwrap());
    for slide in [FIRST, THIRD] {
        let resolved = reopened.resolve_slide_element(slide, TITLE).unwrap();
        assert_eq!(resolved.geometry, layout);
        assert_eq!(
            resolved.geometry_source,
            ResolutionSource::LayoutPlaceholder
        );
    }
}

#[test]
fn theme_edits_follow_layout_mapping_and_preserve_slide_overrides() {
    let mut package = Fixture::placeholders();
    package.replace(MASTER_PART, r#"tx1="dk1""#, r#"tx1="accent1""#);
    package.replace(
        LAYOUT_PART,
        "<a:masterClrMapping/>",
        r#"<a:overrideClrMapping tx1="accent2"/>"#,
    );
    let slide = "ppt/slides/slide1.xml";
    package.replace(
        slide,
        "<a:masterClrMapping/>",
        r#"<a:overrideClrMapping tx1="accent3"/>"#,
    );
    package.replace(slide, r#"typeface="+mn-lt""#, r#"typeface="Local Title""#);
    let mut deck = editable(package.bytes());
    let initial = deck.resolve_slide_element(FIRST, TITLE).unwrap();
    assert_eq!(initial.color, ResolvedColor::new(22, 163, 74, 255));
    assert_eq!(initial.fonts.latin, "Local Title");
    let accent = RgbColor::new(0, 0, 255);
    deck.set_theme_color(THEME_PART, ThemeColorSlot::Accent2, accent)
        .unwrap();
    deck.set_theme_font_family(THEME_PART, FontRole::Minor, FontScript::Latin, "Ink & Type")
        .unwrap();
    let reopened = editable(deck.to_bytes().unwrap());
    let local = reopened.resolve_slide_element(FIRST, TITLE).unwrap();
    assert_eq!(local.color, initial.color);
    assert_eq!(local.fonts.latin, initial.fonts.latin);
    // The fixture's empty minor complex-script family follows the theme Latin family.
    assert_eq!(local.fonts.complex_script, "Ink & Type");
    let inherited = reopened.resolve_slide_element(THIRD, TITLE).unwrap();
    assert_eq!(inherited.color, ResolvedColor::opaque(accent));
    assert_eq!(inherited.fonts.latin, "Ink & Type");
    assert_eq!(inherited.fonts.east_asian, "Microsoft YaHei");

    // Check every part, including the untouched bytes around both XML splices.
    package.replace(THEME_PART, "DC2626", "0000FF");
    package.replace(
        THEME_PART,
        r#"typeface="Aptos""#,
        r#"typeface="Ink &amp; Type""#,
    );
    let mut zip = ZipArchive::new(Cursor::new(reopened.original_bytes())).unwrap();
    assert_eq!(zip.len(), package.entries.len());
    for (name, expected) in package.entries {
        let mut actual = Vec::new();
        zip.by_name(&name)
            .unwrap()
            .read_to_end(&mut actual)
            .unwrap();
        assert_eq!(actual, expected, "{name}");
    }
}

#[test]
fn a_nonliteral_theme_slot_blocks_extraction_until_repaired() {
    let mut package = Fixture::placeholders();
    package.replace(
        THEME_PART,
        r#"<a:srgbClr val="DC2626"/>"#,
        r#"<a:schemeClr val="accent1"/>"#,
    );
    // Ordinary admission checks the theme root. Inheritance needs literal slots.
    let mut deck = editable(package.bytes());
    assert!(matches!(
        deck.inheritance_engine(),
        Err(EditError::InvalidEdit(detail)) if detail.contains("accent2")
    ));
    assert!(!deck.can_undo());
    deck.set_theme_color(
        THEME_PART,
        ThemeColorSlot::Accent2,
        RgbColor::new(0, 255, 0),
    )
    .unwrap();
    let reopened = editable(deck.to_bytes().unwrap());
    let engine = reopened.inheritance_engine().unwrap();
    let scheme = &engine.theme(ThemeId(1)).unwrap().color_scheme;
    let map = ColorMap::from([
        ("tx1", "accent1"),
        ("accent1", "accent2"),
        ("accent2", "accent2"),
    ]);
    let tint = ColorTransform::Tint(50_000);
    let shade = ColorTransform::Shade(50_000);
    let alpha = ColorTransform::Alpha(25_000);
    assert_eq!(
        resolve_theme_color(scheme, &map, "tx1", &[tint, shade, alpha]),
        Some(ResolvedColor::new(137, 188, 137, 64))
    );
    assert_eq!(
        resolve_theme_color(scheme, &map, "tx1", &[shade, tint, alpha]),
        Some(ResolvedColor::new(188, 225, 188, 64))
    );
    let cycle = ColorMap::from([("tx1", "accent2"), ("accent2", "tx1")]);
    assert_eq!(resolve_theme_color(scheme, &cycle, "tx1", &[]), None);
    assert_eq!(
        resolve_theme_color(scheme, &cycle, "bg1", &[]),
        Some(ResolvedColor::opaque(RgbColor::WHITE))
    );
}
