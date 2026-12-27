use std::collections::BTreeMap;

use crate::archive::{write_archive, MAX_ENTRIES};
use crate::ooxml::MAX_XML_DEPTH;
use crate::tests::fixture::{
    Fixture, APP_PART, CONTENT_TYPES_PART, PRESENTATION_PART, PRESENTATION_RELS_PART,
};
use crate::tests::sha256;
use crate::{open, OpenOutcome, ReadOnlyCode, ReadOnlyPresentation};

fn read_only(bytes: Vec<u8>) -> ReadOnlyPresentation {
    match open(bytes) {
        OpenOutcome::ReadOnly(read_only) => read_only,
        OpenOutcome::Editable(_) => panic!("input must stay read-only"),
    }
}

fn assert_original(read_only: &ReadOnlyPresentation, original: &[u8]) {
    assert_eq!(read_only.original_bytes(), original);
    assert_eq!(read_only.original_sha256(), sha256(original));
    assert!(!read_only.reasons().is_empty());
    assert!(read_only
        .reasons()
        .iter()
        .all(|reason| !reason.detail.is_empty()));
}

fn assert_code(bytes: Vec<u8>, code: ReadOnlyCode) -> ReadOnlyPresentation {
    let original = bytes.clone();
    let read_only = read_only(bytes);
    assert_original(&read_only, &original);
    assert!(
        read_only.has_code(code),
        "expected read-only code {code}; got {:?}",
        read_only.reasons()
    );
    read_only
}

fn slide_with_child(child: &str) -> Vec<u8> {
    let mut fixture = Fixture::standard();
    fixture.replace(
        "ppt/slides/slide1.xml",
        "</p:spTree>",
        &format!("{child}</p:spTree>"),
    );
    fixture.bytes()
}

/// Minimal deterministic stored ZIP with no validation, used to author
/// hostile entry names and duplicate entries that a well-behaved writer
/// refuses to emit.
fn raw_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for byte in bytes {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }
    fn push_u16(out: &mut Vec<u8>, value: u16) {
        out.extend_from_slice(&value.to_le_bytes());
    }
    fn push_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    let mut local = Vec::new();
    let mut central = Vec::new();
    let mut count = 0u16;
    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32(data);
        let size = u32::try_from(data.len()).expect("small test payload");
        let name_len = u16::try_from(name_bytes.len()).expect("short test name");
        let offset = u32::try_from(local.len()).expect("small test archive");

        local.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        push_u16(&mut local, 20);
        push_u16(&mut local, 0);
        push_u16(&mut local, 0);
        push_u16(&mut local, 0);
        push_u16(&mut local, 0x0021);
        push_u32(&mut local, crc);
        push_u32(&mut local, size);
        push_u32(&mut local, size);
        push_u16(&mut local, name_len);
        push_u16(&mut local, 0);
        local.extend_from_slice(name_bytes);
        local.extend_from_slice(data);

        central.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        push_u16(&mut central, 20);
        push_u16(&mut central, 20);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0x0021);
        push_u32(&mut central, crc);
        push_u32(&mut central, size);
        push_u32(&mut central, size);
        push_u16(&mut central, name_len);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u32(&mut central, 0);
        push_u32(&mut central, offset);
        central.extend_from_slice(name_bytes);
        count += 1;
    }
    let central_offset = u32::try_from(local.len()).expect("small test archive");
    let central_size = u32::try_from(central.len()).expect("small test archive");
    let mut out = local;
    out.extend_from_slice(&central);
    out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, count);
    push_u16(&mut out, count);
    push_u32(&mut out, central_size);
    push_u32(&mut out, central_offset);
    push_u16(&mut out, 0);
    out
}

#[test]
fn macro_enabled_package_is_read_only_before_any_write() {
    let mut fixture = Fixture::standard();
    fixture.replace(
        CONTENT_TYPES_PART,
        "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
        "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml",
    );
    fixture.set("ppt/vbaProject.bin", vec![0xDE, 0xAD, 0xBE, 0xEF]);
    let original = fixture.bytes();
    let read_only = assert_code(original.clone(), ReadOnlyCode::MacroEnabled);
    assert_eq!(read_only.original_bytes(), original.as_slice());

    // A macro part alone is also refused even if the main content type still
    // claims to be macro-free.
    let mut with_vba = Fixture::standard();
    with_vba.set("ppt/vbaProject.bin", vec![0x00, 0x01, 0x02]);
    assert_code(with_vba.bytes(), ReadOnlyCode::MacroEnabled);

    // A macro-enabled slide content type is refused too.
    let mut macro_slide = Fixture::standard();
    macro_slide.replace(
        CONTENT_TYPES_PART,
        "PartName=\"/ppt/slides/slide1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slide+xml\"",
        "PartName=\"/ppt/slides/slide1.xml\" ContentType=\"application/vnd.ms-powerpoint.slide.macroEnabled.main+xml\"",
    );
    assert_code(macro_slide.bytes(), ReadOnlyCode::MacroEnabled);
}

#[test]
fn legacy_or_encrypted_ole_container_is_read_only_and_recoverable() {
    let mut original = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    original.extend_from_slice(b"\0\0\0\0 synthetic OLE marker, never a real file");
    let read_only = assert_code(original.clone(), ReadOnlyCode::EncryptedOrLegacy);
    assert_eq!(read_only.original_bytes(), original.as_slice());
}

#[test]
fn non_zip_and_non_presentation_archives_are_read_only() {
    let raw = b"not a zip archive at all".to_vec();
    let read_only = assert_code(raw.clone(), ReadOnlyCode::Archive);
    assert_eq!(read_only.original_bytes(), raw.as_slice());

    let mut empty_package: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    empty_package.insert(
        "[Content_Types].xml".into(),
        b"<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"/>".to_vec(),
    );
    let archive = write_archive(&empty_package).expect("write");
    let read_only = assert_code(archive.clone(), ReadOnlyCode::NotPresentation);
    assert_eq!(read_only.original_bytes(), archive.as_slice());

    // A Word-like package has an officeDocument root relationship but not to
    // ppt/presentation.xml; it must not be silently treated as a presentation.
    let mut word_like: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    word_like.insert(
        "[Content_Types].xml".into(),
        b"<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/></Types>".to_vec(),
    );
    word_like.insert(
        "_rels/.rels".into(),
        b"<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>".to_vec(),
    );
    word_like.insert(
        "word/document.xml".into(),
        b"<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"/>"
            .to_vec(),
    );
    let archive = write_archive(&word_like).expect("write");
    let read_only = assert_code(archive.clone(), ReadOnlyCode::NotPresentation);
    assert_eq!(read_only.original_bytes(), archive.as_slice());
}

#[test]
fn notes_parts_and_thumbnails_are_read_only() {
    let mut notes = Fixture::standard();
    notes.set(
        "ppt/notesSlides/notesSlide1.xml",
        b"<?xml version=\"1.0\"?><p:notes xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\"/>".to_vec(),
    );
    let read_only = assert_code(notes.bytes(), ReadOnlyCode::UnsupportedPart);
    assert!(read_only.reasons()[0].detail.contains("notesSlide1.xml"));

    let mut thumbnail = Fixture::standard();
    thumbnail.set(
        "docProps/thumbnail.jpeg",
        vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46],
    );
    let read_only = assert_code(thumbnail.bytes(), ReadOnlyCode::UnsupportedPart);
    assert!(read_only.reasons()[0].detail.contains("thumbnail.jpeg"));
}

#[test]
fn pictures_tables_and_groups_are_outside_the_text_shape_slice() {
    let picture = "<p:pic><p:nvPicPr><p:cNvPr id=\"9\" name=\"Picture 1\"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr><p:blipFill/><p:spPr/></p:pic>";
    let read_only = assert_code(slide_with_child(picture), ReadOnlyCode::UnsupportedSlide);
    assert!(read_only.reasons()[0].detail.contains("p:pic"));

    let group = "<p:grpSp><p:nvGrpSpPr><p:cNvPr id=\"9\" name=\"Group 1\"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:grpSp>";
    assert_code(slide_with_child(group), ReadOnlyCode::UnsupportedSlide);

    let table = "<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id=\"9\" name=\"Table 1\"/><p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr><p:xfrm/><a:graphic><a:graphicData uri=\"http://schemas.openxmlformats.org/drawingml/2006/table\"/></a:graphic></p:graphicFrame>";
    assert_code(slide_with_child(table), ReadOnlyCode::UnsupportedSlide);
}

#[test]
fn animations_and_extensions_are_read_only() {
    let mut timing = Fixture::standard();
    timing.replace(
        "ppt/slides/slide1.xml",
        "</p:sld>",
        "<p:timing><p:tnLst/></p:timing></p:sld>",
    );
    let read_only = assert_code(timing.bytes(), ReadOnlyCode::UnsupportedSlide);
    assert!(read_only.reasons()[0].detail.contains("p:timing"));

    // D05 admits `<p:transition>` directly into the editable slide slice;
    // `<p:timing>` (object animations) and non-transition AlternateContent
    // remain read-only.
    let mut transition = Fixture::standard();
    transition.replace(
        "ppt/slides/slide1.xml",
        "</p:sld>",
        "<p:transition><p:fade/></p:transition></p:sld>",
    );
    assert!(open(transition.bytes()).is_editable());

    let mut alt_timing = Fixture::standard();
    alt_timing.replace(
        "ppt/slides/slide1.xml",
        "</p:sld>",
        "<mc:AlternateContent xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\"><mc:Fallback><p:timing><p:tnLst/></p:timing></mc:Fallback></mc:AlternateContent></p:sld>",
    );
    assert_code(alt_timing.bytes(), ReadOnlyCode::UnsupportedSlide);

    let mut extension = Fixture::standard();
    extension.replace(
        PRESENTATION_PART,
        "</p:extLst>",
        "<p:ext uri=\"{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}\"/></p:extLst>",
    );
    let read_only = assert_code(extension.bytes(), ReadOnlyCode::UnsupportedExtension);
    assert!(read_only.reasons()[0].detail.contains("AAAAAAAA"));
}

#[test]
fn external_relationships_are_read_only() {
    let mut fixture = Fixture::standard();
    fixture.replace(
        "ppt/slides/_rels/slide1.xml.rels",
        "</Relationships>",
        "<Relationship Id=\"rId9\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink\" Target=\"https://example.invalid/\" TargetMode=\"External\"/></Relationships>",
    );
    let read_only = assert_code(fixture.bytes(), ReadOnlyCode::ExternalRelationship);
    assert!(read_only.reasons()[0].detail.contains("rId9"));
}

#[test]
fn broken_and_unsupported_relationship_graphs_are_read_only() {
    // A slide whose layout target does not exist.
    let mut broken = Fixture::standard();
    broken.replace(
        "ppt/slides/_rels/slide2.xml.rels",
        "../slideLayouts/slideLayout1.xml",
        "../slideLayouts/slideLayout9.xml",
    );
    assert_code(broken.bytes(), ReadOnlyCode::BrokenRelationship);

    // A slide without any slideLayout relationship (only one relationship
    // existed, so remove the relationship element).
    let mut missing_layout = Fixture::standard();
    let rels = missing_layout.text("ppt/slides/_rels/slide1.xml.rels");
    let start = rels.find("<Relationship ").expect("relationship start");
    let end = rels.find("/>").expect("relationship end") + 2;
    missing_layout.set(
        "ppt/slides/_rels/slide1.xml.rels",
        format!("{}{}", &rels[..start], &rels[end..]).into_bytes(),
    );
    assert_code(missing_layout.bytes(), ReadOnlyCode::BrokenRelationship);

    // A slide relationship kind outside the text-only slice (an image link
    // even to an otherwise allowed part).
    let mut unsupported = Fixture::standard();
    unsupported.replace(
        "ppt/slides/_rels/slide1.xml.rels",
        "</Relationships>",
        "<Relationship Id=\"rId9\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/image\" Target=\"../theme/theme1.xml\"/></Relationships>",
    );
    assert_code(unsupported.bytes(), ReadOnlyCode::UnsupportedRelationship);
}

#[test]
fn inconsistent_sections_are_read_only() {
    let mut missing = Fixture::standard();
    missing.replace(PRESENTATION_PART, "<p14:sldId id=\"259\"/>", "");
    assert_code(missing.bytes(), ReadOnlyCode::InconsistentSections);

    let mut duplicate = Fixture::standard();
    duplicate.replace(
        PRESENTATION_PART,
        "<p14:sldId id=\"259\"/>",
        "<p14:sldId id=\"259\"/><p14:sldId id=\"259\"/>",
    );
    assert_code(duplicate.bytes(), ReadOnlyCode::InconsistentSections);

    let mut unknown = Fixture::standard();
    unknown.replace(
        PRESENTATION_PART,
        "<p14:sldId id=\"259\"/>",
        "<p14:sldId id=\"999\"/>",
    );
    assert_code(unknown.bytes(), ReadOnlyCode::InconsistentSections);

    let mut out_of_order = Fixture::standard();
    out_of_order.replace(
        PRESENTATION_PART,
        "<p14:sldId id=\"256\"/><p14:sldId id=\"257\"/>",
        "<p14:sldId id=\"257\"/><p14:sldId id=\"256\"/>",
    );
    assert_code(out_of_order.bytes(), ReadOnlyCode::InconsistentSections);
}

#[test]
fn unsupported_or_missing_content_types_are_read_only() {
    let mut wrong = Fixture::standard();
    wrong.replace(
        CONTENT_TYPES_PART,
        "PartName=\"/ppt/slides/slide1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slide+xml\"",
        "PartName=\"/ppt/slides/slide1.xml\" ContentType=\"application/xml\"",
    );
    let read_only = assert_code(wrong.bytes(), ReadOnlyCode::UnsupportedContentType);
    assert!(read_only.reasons()[0].detail.contains("slide1.xml"));
}

#[test]
fn non_text_and_malformed_placeholders_are_read_only() {
    // A text shape bound to a picture/chart placeholder is not a text-only
    // placeholder: refuse before any write and keep the original bytes.
    let mut picture = Fixture::placeholders();
    picture.replace(
        "ppt/slides/slide1.xml",
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"pic\"/>",
    );
    let read_only = assert_code(picture.bytes(), ReadOnlyCode::UnsupportedSlide);
    assert!(read_only.reasons()[0].detail.contains("placeholder"));

    let mut chart = Fixture::placeholders();
    chart.replace(
        "ppt/slides/slide2.xml",
        "<p:ph idx=\"1\"/>",
        "<p:ph type=\"chart\" idx=\"1\"/>",
    );
    assert_code(chart.bytes(), ReadOnlyCode::UnsupportedSlide);

    let mut unknown_type = Fixture::placeholders();
    unknown_type.replace(
        "ppt/slides/slide1.xml",
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"custom\"/>",
    );
    assert_code(unknown_type.bytes(), ReadOnlyCode::UnsupportedSlide);

    let mut unknown_attribute = Fixture::placeholders();
    unknown_attribute.replace(
        "ppt/slides/slide1.xml",
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"title\" bogus=\"1\"/>",
    );
    let read_only = assert_code(unknown_attribute.bytes(), ReadOnlyCode::UnsupportedSlide);
    assert!(read_only.reasons()[0].detail.contains("placeholder"));

    let mut bad_idx = Fixture::placeholders();
    bad_idx.replace(
        "ppt/slides/slide2.xml",
        "<p:ph idx=\"1\"/>",
        "<p:ph type=\"body\" idx=\"nope\"/>",
    );
    assert_code(bad_idx.bytes(), ReadOnlyCode::UnsupportedSlide);

    let mut bad_orient = Fixture::placeholders();
    bad_orient.replace(
        "ppt/slides/slide1.xml",
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"title\" orient=\"diagonal\"/>",
    );
    assert_code(bad_orient.bytes(), ReadOnlyCode::UnsupportedSlide);

    let mut duplicate = Fixture::placeholders();
    duplicate.replace(
        "ppt/slides/slide1.xml",
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"title\"/><p:ph type=\"title\"/>",
    );
    assert_code(duplicate.bytes(), ReadOnlyCode::UnsupportedSlide);

    let mut extra_binding = Fixture::placeholders();
    extra_binding.replace(
        "ppt/slides/slide1.xml",
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"title\"/><p:extLst/>",
    );
    let read_only = assert_code(extra_binding.bytes(), ReadOnlyCode::UnsupportedSlide);
    assert!(read_only.reasons()[0].detail.contains("placeholder"));

    let mut mixed_text = Fixture::placeholders();
    mixed_text.replace(
        "ppt/slides/slide1.xml",
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"title\">loose text</p:ph>",
    );
    assert_code(mixed_text.bytes(), ReadOnlyCode::UnsupportedSlide);
}

#[test]
fn malformed_xml_or_unsupported_markup_is_read_only() {
    let mut malformed = Fixture::standard();
    malformed.replace("ppt/slides/slide1.xml", "</p:sld>", "</p:sld");
    let read_only = assert_code(malformed.bytes(), ReadOnlyCode::MalformedXml);
    assert!(read_only.reasons()[0].detail.contains("slide1.xml"));

    let mut comment = Fixture::standard();
    comment.replace(
        "ppt/slides/slide1.xml",
        "</p:sld>",
        "<!-- not in the slice --></p:sld>",
    );
    let read_only = assert_code(comment.bytes(), ReadOnlyCode::UnsupportedMarkup);
    assert!(read_only.reasons()[0].detail.contains("slide1.xml"));

    let mut dtd = Fixture::standard();
    dtd.replace(
        "ppt/slides/slide1.xml",
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n",
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<!DOCTYPE p:sld [<!ENTITY x \"y\">]>\n",
    );
    assert_code(dtd.bytes(), ReadOnlyCode::MalformedXml);

    let mut broken_properties = Fixture::standard();
    broken_properties.set(APP_PART, b"<Properties".to_vec());
    let read_only = assert_code(broken_properties.bytes(), ReadOnlyCode::MalformedXml);
    assert!(read_only.reasons()[0].detail.contains("docProps/app.xml"));
}

#[test]
fn duplicate_slide_part_targets_are_read_only() {
    let mut fixture = Fixture::standard();
    fixture.replace(
        PRESENTATION_RELS_PART,
        "Target=\"slides/slide2.xml\"",
        "Target=\"slides/slide1.xml\"",
    );
    fixture.entries.remove("ppt/slides/slide2.xml");
    fixture.entries.remove("ppt/slides/_rels/slide2.xml.rels");
    fixture.replace(
        CONTENT_TYPES_PART,
        "<Override PartName=\"/ppt/slides/slide2.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slide+xml\"/>",
        "",
    );
    let read_only = assert_code(fixture.bytes(), ReadOnlyCode::InconsistentPresentation);
    assert!(
        read_only
            .reasons()
            .iter()
            .any(|reason| reason.detail.contains("slides/slide1.xml")),
        "duplicate resolved slide part must be named: {:?}",
        read_only.reasons()
    );
}

#[test]
fn archive_compression_ratio_and_entry_count_limits_are_read_only() {
    let mut bomb: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    bomb.insert("bomb.bin".into(), vec![0u8; 1024 * 1024]);
    let archive = write_archive(&bomb).expect("write synthetic zip bomb");
    let read_only = assert_code(archive, ReadOnlyCode::LimitExceeded);
    assert!(
        read_only.reasons()[0].detail.contains("compression ratio"),
        "ratio gate must be reported: {:?}",
        read_only.reasons()
    );

    let mut many: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for index in 0..=MAX_ENTRIES {
        many.insert(format!("part{index:04}.bin"), Vec::new());
    }
    assert!(crate::archive::write_editable(&many).is_err());
    let archive = write_archive(&many).expect("write many-entry archive");
    let read_only = assert_code(archive, ReadOnlyCode::LimitExceeded);
    assert!(
        read_only.reasons()[0].detail.contains("entries; limit"),
        "entry count gate must be reported: {:?}",
        read_only.reasons()
    );
}

#[test]
fn unsafe_and_duplicate_zip_entry_names_are_read_only() {
    for name in [
        "../evil.xml",
        "/absolute/evil.xml",
        "ppt\\evil.xml",
        "ppt//evil.xml",
        "./evil.xml",
    ] {
        let archive = raw_stored_zip(&[(name, b"payload")]);
        let read_only = assert_code(archive, ReadOnlyCode::Archive);
        assert!(
            read_only.reasons()[0]
                .detail
                .contains("unsafe or non-canonical"),
            "entry name {name:?} must be refused as unsafe: {:?}",
            read_only.reasons()
        );
    }

    let duplicate = raw_stored_zip(&[("dup.xml", b"first"), ("dup.xml", b"second")]);
    let read_only = assert_code(duplicate, ReadOnlyCode::Archive);
    assert!(
        read_only.reasons()[0].detail.contains("duplicate"),
        "duplicate entry must be refused: {:?}",
        read_only.reasons()
    );
}

#[test]
fn encrypted_zip_entry_is_read_only() {
    let mut package: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    package.insert("secret.xml".into(), b"<x/>".to_vec());
    let mut archive = write_archive(&package).expect("write synthetic archive");
    let mut patched = 0usize;
    let mut index = 0usize;
    while index + 4 <= archive.len() {
        if archive[index..index + 4] == [0x50, 0x4B, 0x03, 0x04] {
            archive[index + 6] |= 0x01;
            patched += 1;
        } else if archive[index..index + 4] == [0x50, 0x4B, 0x01, 0x02] {
            archive[index + 8] |= 0x01;
            patched += 1;
        }
        index += 1;
    }
    assert_eq!(
        patched, 2,
        "one local header and one central-directory entry must be patched"
    );
    let read_only = assert_code(archive, ReadOnlyCode::Encrypted);
    assert!(
        read_only.reasons()[0].detail.contains("encrypted"),
        "encryption gate must be reported: {:?}",
        read_only.reasons()
    );
}

#[test]
fn xml_depth_beyond_the_limit_is_read_only() {
    let depth = MAX_XML_DEPTH + 3;
    let nested = format!("{}{}", "<a:deep>".repeat(depth), "</a:deep>".repeat(depth));
    let mut fixture = Fixture::standard();
    fixture.replace(
        "ppt/slides/slide1.xml",
        "</p:spTree>",
        &format!("{nested}</p:spTree>"),
    );
    let read_only = assert_code(fixture.bytes(), ReadOnlyCode::LimitExceeded);
    assert!(
        read_only.reasons()[0].detail.contains("XML nests deeper"),
        "depth gate must be reported: {:?}",
        read_only.reasons()
    );
}
