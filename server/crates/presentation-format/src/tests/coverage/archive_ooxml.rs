//! Coverage for `archive.rs` and `ooxml.rs` bounds, validation and helpers.
use crate::archive::{MAX_ARCHIVE_BYTES, MAX_ENTRIES};
use crate::ooxml::{
    append_child_markup, element_label, find_unquoted_gt, insert_attr, parse_xml, part_text,
    qname_of, replace_element_inner, splice, xml_escape_attr, xml_escape_text, xml_valid_text,
    A_NS, MAX_XML_BYTES, P14_NS, PM_NS,
};
use crate::tests::coverage::helpers::{
    assert_code, bytes_of, editable, raw_stored_fixture, total_uncompressed_bomb_entries,
    write_entries,
};
use crate::tests::fixture::Fixture;
use crate::tests::stable;
use crate::{ReadOnlyCode, SlideId};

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

/// Build a single-entry stored/deflated ZIP with caller-chosen local magic and
/// declared sizes, for exercising archive metadata validation.
fn raw_single_entry_zip(
    method: u16,
    declared_compressed: u32,
    declared_uncompressed: u32,
    checksum: u32,
    local_magic: [u8; 4],
    data: &[u8],
) -> Vec<u8> {
    let name = b"part.bin";
    let name_len = u16::try_from(name.len()).expect("short name");
    let mut out = Vec::new();
    out.extend_from_slice(&local_magic);
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x0021u16.to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&declared_compressed.to_le_bytes());
    out.extend_from_slice(&declared_uncompressed.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(data);
    let central_offset = u32::try_from(out.len()).expect("small archive");
    let mut central = Vec::new();
    central.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
    central.extend_from_slice(&20u16.to_le_bytes());
    central.extend_from_slice(&20u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&method.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0x0021u16.to_le_bytes());
    central.extend_from_slice(&checksum.to_le_bytes());
    central.extend_from_slice(&declared_compressed.to_le_bytes());
    central.extend_from_slice(&declared_uncompressed.to_le_bytes());
    central.extend_from_slice(&name_len.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u32.to_le_bytes());
    central.extend_from_slice(&0u32.to_le_bytes());
    central.extend_from_slice(name);
    let central_len = u32::try_from(central.len()).expect("small archive");
    out.extend_from_slice(&central);
    out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&central_len.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn archive_larger_than_the_compressed_limit_is_read_only() {
    let oversized = vec![0u8; MAX_ARCHIVE_BYTES + 1];
    let read_only = assert_code(oversized, ReadOnlyCode::LimitExceeded);
    assert!(
        read_only.reasons()[0].detail.contains("compressed limit"),
        "compressed byte limit must be reported: {:?}",
        read_only.reasons()
    );
}

#[test]
fn archive_declared_size_mismatch_is_read_only() {
    let data = b"abc";
    let archive = raw_single_entry_zip(0, 3, 5, crc32(data), [0x50, 0x4B, 0x03, 0x04], data);
    let read_only = assert_code(archive, ReadOnlyCode::Archive);
    assert!(
        read_only.reasons()[0]
            .detail
            .contains("declares 5 bytes but decompressed to 3"),
        "declared-size mismatch must be reported: {:?}",
        read_only.reasons()
    );
}

#[test]
fn archive_invalid_deflate_stream_and_local_header_are_read_only() {
    let invalid_deflate =
        raw_single_entry_zip(8, 2, 10, 0, [0x50, 0x4B, 0x03, 0x04], &[0xFF, 0xFF]);
    let read_only = assert_code(invalid_deflate, ReadOnlyCode::Archive);
    assert!(
        read_only.reasons()[0].detail.contains("part.bin"),
        "entry read failure must name the entry: {:?}",
        read_only.reasons()
    );

    let corrupt_local = raw_single_entry_zip(0, 3, 3, crc32(b"abc"), [0, 0, 0, 0], b"abc");
    let read_only = assert_code(corrupt_local, ReadOnlyCode::Archive);
    assert!(
        read_only.reasons()[0].detail.contains("ZIP entry 0"),
        "local header failure must name the entry index: {:?}",
        read_only.reasons()
    );
}

#[test]
fn directory_entries_are_skipped_and_the_package_stays_editable() {
    let fixture = Fixture::standard();
    let raw = raw_stored_fixture(&fixture, &[("ppt/", b""), ("ppt/slides/", b"")]);
    let deck = editable(raw);
    let expected = editable(bytes_of(&fixture));
    assert_eq!(stable(deck.snapshot()), stable(expected.snapshot()));
    assert_eq!(
        deck.snapshot()
            .slides
            .iter()
            .map(|slide| slide.id)
            .collect::<Vec<_>>(),
        vec![SlideId(256), SlideId(257), SlideId(258), SlideId(259),]
    );
    assert!(deck.validate().is_ok());
}

#[test]
fn declared_total_uncompressed_size_beyond_the_shared_budget_is_read_only() {
    let entries = total_uncompressed_bomb_entries();
    assert_eq!(entries.len(), MAX_ENTRIES);
    let archive = write_entries(&entries);
    let read_only = assert_code(archive, ReadOnlyCode::LimitExceeded);
    assert!(
        read_only.reasons()[0]
            .detail
            .contains("declared decompressed size exceeds"),
        "declared total gate must be reported: {:?}",
        read_only.reasons()
    );
}

#[test]
fn part_helpers_report_missing_and_non_utf8_parts() {
    let mut entries = Fixture::standard().entries;
    let missing = part_text(&entries, "ppt/missing.xml").expect_err("missing part must fail");
    assert_eq!(missing.code, ReadOnlyCode::MissingPart);
    assert!(missing.detail.contains("ppt/missing.xml"));

    entries.insert("ppt/bad.bin".into(), vec![0xFF, 0xFE, 0xFD]);
    let invalid = part_text(&entries, "ppt/bad.bin").expect_err("invalid UTF-8 must fail");
    assert_eq!(invalid.code, ReadOnlyCode::UnsupportedEncoding);
    assert!(invalid.detail.contains("bad.bin"));
}

#[test]
fn non_utf8_package_part_is_read_only_via_open() {
    let mut fixture = Fixture::standard();
    fixture.set("ppt/slides/slide1.xml", vec![0xFF, 0xFE, 0x00, 0x01]);
    let read_only = assert_code(bytes_of(&fixture), ReadOnlyCode::UnsupportedEncoding);
    assert!(
        read_only.reasons()[0].detail.contains("slide1.xml"),
        "part name must be named: {:?}",
        read_only.reasons()
    );
}

#[test]
fn parse_xml_refuses_a_part_beyond_the_byte_limit() {
    let oversized = "a".repeat(MAX_XML_BYTES + 1);
    let reason = parse_xml("ppt/big.xml", &oversized).expect_err("oversized XML must fail");
    assert_eq!(reason.code, ReadOnlyCode::LimitExceeded);
    assert!(reason.detail.contains("XML limit"));
    assert!(reason.detail.contains("ppt/big.xml"));
}

#[test]
fn element_label_prefixes_known_namespaces_and_qualifies_unknown_ones() {
    let xml = format!(
        "<root xmlns:p=\"{PM_NS}\" xmlns:a=\"{A_NS}\" xmlns:p14=\"{P14_NS}\" xmlns:x=\"urn:foreign:ns\"><p:sp/><a:t/><p14:section/><x:z/><plain/></root>"
    );
    let doc = parse_xml("labels.xml", &xml).expect("XML parses");
    let labels: Vec<String> = doc
        .root_element()
        .children()
        .filter(|child| child.is_element())
        .map(element_label)
        .collect();
    assert_eq!(
        labels,
        vec![
            "p:sp".to_owned(),
            "a:t".to_owned(),
            "p14:section".to_owned(),
            "{urn:foreign:ns}z".to_owned(),
            "plain".to_owned(),
        ]
    );
}

#[test]
fn splice_rejects_invalid_ranges_and_splices_valid_ones() {
    assert_eq!(splice("abc", 2, 1, "x"), None);
    assert_eq!(splice("abc", 0, 4, "x"), None);
    assert_eq!(
        splice("é", 1, 2, "x"),
        None,
        "start must be a char boundary"
    );
    assert_eq!(splice("é", 0, 1, "x"), None, "end must be a char boundary");
    assert_eq!(
        splice("hello", 1, 3, "X").as_deref(),
        Some("hXlo"),
        "valid splice replaces the requested range"
    );
}

#[test]
fn find_unquoted_gt_tracks_single_and_double_quotes() {
    assert_eq!(find_unquoted_gt("<a b=\">\">"), Some(8));
    assert_eq!(find_unquoted_gt("<a b='>'>"), Some(8));
    assert_eq!(find_unquoted_gt("<a"), None);
    assert_eq!(
        find_unquoted_gt("<a x=\"still open>"),
        None,
        "unterminated quote hides every >"
    );
}

#[test]
fn qname_of_handles_names_without_names_and_malformed_names() {
    assert_eq!(qname_of("<p:sp id=\"1\">"), Some("p:sp"));
    assert_eq!(qname_of("<p:sp/>"), Some("p:sp"));
    assert_eq!(qname_of("<"), None);
    assert_eq!(qname_of("<>"), None);
    assert_eq!(qname_of("<a<b"), None);
    assert_eq!(qname_of("no-leading-bracket"), None);
}

#[test]
fn replace_element_inner_rewrites_self_closing_and_paired_elements() {
    let self_closing = "<a:foo/>";
    assert_eq!(
        replace_element_inner(self_closing, 0..self_closing.len(), "x").as_deref(),
        Some("<a:foo>x</a:foo>")
    );
    let paired = "<a:foo></a:foo>";
    assert_eq!(
        replace_element_inner(paired, 0..paired.len(), "x").as_deref(),
        Some("<a:foo>x</a:foo>")
    );
    assert_eq!(
        replace_element_inner(paired, 0..1, "x"),
        None,
        "invalid range must not splice"
    );
}

#[test]
fn append_child_markup_handles_self_closing_empty_and_non_empty_parents() {
    assert_eq!(
        append_child_markup("<a/>", 0..4, "<b/>").as_deref(),
        Some("<a>\n<b/>\n</a>")
    );
    assert_eq!(
        append_child_markup("<a></a>", 0..7, "<b/>").as_deref(),
        Some("<a>\n<b/>\n</a>")
    );
    let nested = "<a>\n<c/>\n</a>";
    assert_eq!(
        append_child_markup(nested, 0..nested.len(), "<b/>").as_deref(),
        Some("<a>\n<c/>\n\n<b/>\n</a>")
    );
}

#[test]
fn insert_attr_handles_self_closing_and_paired_start_tags() {
    assert_eq!(
        insert_attr("<a/>", 0..4, "x=\"1\"").as_deref(),
        Some("<a x=\"1\"/>")
    );
    assert_eq!(
        insert_attr("<a>", 0..3, "x=\"1\"").as_deref(),
        Some("<a x=\"1\">")
    );
    assert_eq!(
        insert_attr("<a>", 0..99, "x=\"1\""),
        None,
        "out-of-bounds range must not splice"
    );
}

#[test]
fn xml_escape_helpers_escape_every_special_character() {
    assert_eq!(xml_escape_attr("&<>\"'ok"), "&amp;&lt;&gt;&quot;&apos;ok");
    assert_eq!(
        xml_escape_text("&<>\"'\r\n"),
        "&amp;&lt;&gt;\"'&#13;\n",
        "text escaping escapes &, <, > and CR but not quotes"
    );
    assert!(!xml_valid_text("bad\u{0}text"));
    assert!(xml_valid_text("tab\tlf\ncr\rtext"));
}
