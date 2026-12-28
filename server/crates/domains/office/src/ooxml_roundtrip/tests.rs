use std::io::Write;

use serde_json::json;
use setjoin_contracts::ids::{ActorId, MailboxId, NodeId, SpaceId, VersionId};
use setjoin_spreadsheet::CellAddr;
use zip::{write::SimpleFileOptions, ZipWriter};

use super::*;
use OfficeFamily::{Presentation, Sheet, Word};

#[path = "../../tests/support/deck.rs"]
mod slides;
#[path = "../../tests/support/mod.rs"]
mod word;

fn docx() -> Vec<u8> {
    word::package(word::BODY, None)
}

fn xlsx() -> Vec<u8> {
    let mut book = Workbook::with_sheet_name("Totals").unwrap();
    book.set_formula(0, CellAddr::from_a1("A1").unwrap(), "1+1")
        .unwrap();
    book.recalculate().unwrap();
    book.to_bytes().unwrap()
}

fn selection(family: OfficeFamily, bytes: &[u8]) -> (Pin, Launch) {
    let (name, mime) = match family {
        Word => ("copy.docx", word::MIME),
        Sheet => ("copy.xlsx", xlsx_handoff::CONTENT_TYPE),
        Presentation => ("copy.pptx", pptx_handoff::CONTENT_TYPE),
    };
    let pin = Pin {
        owner: Owner {
            user_id: ActorId::new(11).unwrap(),
            account_id: MailboxId::new(12).unwrap(),
        },
        version: VersionScope {
            tenant_id: 13,
            space_id: SpaceId::new(14).unwrap(),
            file_id: NodeId::new(15).unwrap(),
            version_id: VersionId::new(16).unwrap(),
        },
        generation: Generation(17),
        family,
        source_sha256: digest(bytes),
    };
    let launch = Launch(json!({
        "actorUserId":11, "spaceId":14, "fileNodeId":15, "versionId":16,
        "fenceGeneration":17, "canWrite":true, "name":name, "contentType":mime,
        "size":bytes.len(), "contentSha256":crate::token_hash_bytes(bytes)
    }));
    (pin, launch)
}

// Pin even the modified candidate to exercise fidelity independently of transport integrity.
fn compare(family: OfficeFamily, original: &[u8], candidate: &[u8]) -> Result<Evidence, Error> {
    let (pin, launch) = selection(family, original);
    verify(
        pin,
        Some(pin),
        &launch,
        original,
        candidate,
        digest(candidate),
    )
}

type Parts = Vec<(String, Vec<u8>)>;

fn unpack(bytes: &[u8]) -> Parts {
    let mut zip = ZipArchive::new(Cursor::new(bytes)).unwrap();
    (0..zip.len())
        .map(|i| {
            let mut file = zip.by_index(i).unwrap();
            let mut data = Vec::new();
            file.read_to_end(&mut data).unwrap();
            (file.name().unwrap().into_owned(), data)
        })
        .collect()
}

fn pack(parts: &[(String, Vec<u8>)], method: CompressionMethod) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(method);
    for (name, data) in parts.iter().rev() {
        zip.start_file(name.as_str(), options).unwrap();
        zip.write_all(data).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn change(bytes: &[u8], target: &str, from: &str, to: &str) -> Vec<u8> {
    let mut parts = unpack(bytes);
    let (_, part) = parts.iter_mut().find(|(name, _)| name == target).unwrap();
    let xml = std::str::from_utf8(part).unwrap();
    assert!(xml.contains(from));
    *part = xml.replacen(from, to, 1).into_bytes();
    pack(&parts, CompressionMethod::Stored)
}

#[test]
fn reordered_and_recompressed_copies_reopen_in_all_three_engines() {
    for (family, bytes, formulas) in [
        (Word, docx(), None),
        (Sheet, xlsx(), Some(1)),
        (Presentation, slides::deck(None), None),
    ] {
        let parts = unpack(&bytes);
        let expected = Evidence {
            family,
            parts: parts.len(),
            expanded_bytes: parts.iter().map(|(_, data)| data.len() as u64).sum(),
            formula_cells: formulas,
        };
        for method in [CompressionMethod::Stored, CompressionMethod::Deflated] {
            let copy = pack(&parts, method);
            assert_ne!(bytes, copy);
            assert_eq!(compare(family, &bytes, &copy), Ok(expected));
        }
    }
}

#[test]
fn live_authority_must_cover_the_entire_pin_before_inspection() {
    let (pin, launch) = selection(Word, b"invalid");
    let denied = |grant| {
        assert_eq!(
            verify(pin, grant, &launch, &[], &[], Digest([0; 32])),
            Err(Error::Denied)
        );
    };
    denied(None);
    let mut changed = [pin; 9];
    changed[0].owner.user_id = ActorId::new(21).unwrap();
    changed[1].owner.account_id = MailboxId::new(22).unwrap();
    changed[2].version.tenant_id += 1;
    changed[3].version.space_id = SpaceId::new(24).unwrap();
    changed[4].version.file_id = NodeId::new(25).unwrap();
    changed[5].version.version_id = VersionId::new(26).unwrap();
    changed[6].generation = Generation(18);
    changed[7].family = Sheet;
    changed[8].source_sha256 = Digest([1; 32]);
    for other in changed {
        denied(Some(other));
    }
    for tenant in [0, -1] {
        let mut invalid = pin;
        invalid.version.tenant_id = tenant;
        assert_eq!(
            authorize(invalid, Some(invalid), &launch),
            Err(Error::Denied)
        );
    }
    let mut invalid = pin;
    invalid.generation = Generation(0);
    let mut projection = launch;
    projection.0["fenceGeneration"] = json!(0);
    assert_eq!(
        authorize(invalid, Some(invalid), &projection),
        Err(Error::Denied)
    );
    assert_eq!(format!("{pin:?}"), "Pin { family: Word, .. }");
}

#[test]
fn sealed_projection_must_agree_even_with_a_live_grant() {
    for (key, value) in [
        ("actorUserId", json!(0)),
        ("actorUserId", json!(22)),
        ("spaceId", json!(-1)),
        ("fileNodeId", json!(99)),
        ("versionId", json!(17)),
        ("fenceGeneration", json!(16)),
        ("fenceGeneration", json!("17")),
        ("canWrite", json!(false)),
        ("canWrite", json!(null)),
        ("name", json!("copy.docm")),
        ("name", json!("../copy.docx")),
        ("contentType", json!(xlsx_handoff::CONTENT_TYPE)),
    ] {
        let (pin, mut projection) = selection(Word, b"");
        projection.0[key] = value;
        assert_eq!(authorize(pin, Some(pin), &projection), Err(Error::Denied));
    }
}

#[test]
fn transport_hashes_and_projected_size_are_independent_pins() {
    let source = docx();
    let copy = pack(&unpack(&source), CompressionMethod::Stored);
    let (pin, mut launch) = selection(Word, &source);
    let wrong = Err(Error::DigestMismatch);
    assert_eq!(
        verify(pin, Some(pin), &launch, &source, &copy, digest(&source)),
        wrong
    );
    assert_eq!(
        verify(pin, Some(pin), &launch, &copy, &copy, digest(&copy)),
        wrong
    );
    let other = Pin {
        source_sha256: digest(&copy),
        ..pin
    };
    assert_eq!(
        verify(other, Some(other), &launch, &source, &copy, digest(&copy)),
        wrong
    );
    launch.0["size"] = json!(source.len() + 1);
    assert_eq!(
        verify(pin, Some(pin), &launch, &source, &copy, digest(&copy)),
        wrong
    );
    launch.0["size"] = json!(source.len());
    launch.0["contentSha256"] = json!(crate::token_hash_bytes(&copy));
    assert_eq!(
        verify(pin, Some(pin), &launch, &source, &copy, digest(&copy)),
        wrong
    );
}

#[test]
fn dropping_adding_or_renaming_even_one_part_fails() {
    for (family, original, target) in [
        (Word, docx(), "_rels/.rels"),
        (Sheet, xlsx(), "xl/worksheets/sheet1.xml"),
        (Presentation, slides::deck(None), "ppt/slides/slide2.xml"),
        (Presentation, slides::deck(None), "ppt/theme/theme1.xml"),
    ] {
        let mut parts = unpack(&original);
        let index = parts.iter().position(|(name, _)| name == target).unwrap();
        let (_, data) = parts.remove(index);
        let dropped = pack(&parts, CompressionMethod::Stored);
        let mismatch = Err(Error::PartSetChanged);
        assert_eq!(compare(family, &original, &dropped), mismatch);
        assert_eq!(compare(family, &dropped, &original), mismatch);
        parts.push(("alternate.xml".into(), data));
        assert_eq!(
            compare(family, &original, &pack(&parts, CompressionMethod::Stored)),
            mismatch
        );
    }
}

#[test]
fn lexical_xml_drift_is_loss_even_if_displayed_text_matches() {
    let document = docx();
    let deck = slides::deck(None);
    for (family, original, path, old, new) in [
        (Word, &document, "word/document.xml", "<w:b/>", "<w:b />"),
        (
            Word,
            &document,
            "word/document.xml",
            "original",
            "&#111;riginal",
        ),
        (
            Word,
            &document,
            "[Content_Types].xml",
            "</Types>",
            " </Types>",
        ),
        (
            Presentation,
            &deck,
            "ppt/slides/slide1.xml",
            "Slide 1",
            "Slide 2",
        ),
        (
            Presentation,
            &deck,
            "ppt/_rels/presentation.xml.rels",
            "slide1.xml",
            "slide2.xml",
        ),
    ] {
        let candidate = change(original, path, old, new);
        assert_eq!(
            compare(family, original, &candidate),
            Err(Error::ContentChanged)
        );
    }
}

#[test]
fn formula_text_location_and_cached_value_are_all_lossless() {
    let source = xlsx();
    for (old, new) in [
        ("<f>1+1</f>", "<f>2+0</f>"),
        ("<f>1+1</f>", ""),
        ("<f>1+1</f>", "<f>1 + 1</f>"),
        ("<v>2</v>", "<v>3</v>"),
        ("<v>2</v>", ""),
        ("<c r=\"A1\"", "<c r=\"B1\""),
    ] {
        let candidate = change(&source, "xl/worksheets/sheet1.xml", old, new);
        assert_eq!(
            compare(Sheet, &source, &candidate),
            Err(Error::ContentChanged)
        );
    }
}

#[test]
fn same_bytes_do_not_excuse_wrong_format_missing_parts_or_malformed_xml() {
    let document = docx();
    assert_eq!(
        compare(Sheet, &document, &document),
        Err(Error::UnsafePackage)
    );
    let invalid = word::package_xml("<broken>", None);
    assert_eq!(compare(Word, &invalid, &invalid), Err(Error::UnsafePackage));
    let mut parts = unpack(&slides::deck(None));
    parts.retain(|(name, _)| name != "ppt/slides/slide2.xml");
    let missing = pack(&parts, CompressionMethod::Stored);
    assert!(compare(Presentation, &missing, &missing).is_err());
    let bare = pack(
        &[("word/document.xml".into(), b"<doc/>".to_vec())],
        CompressionMethod::Stored,
    );
    assert_eq!(compare(Word, &bare, &bare), Err(Error::UnsafePackage));
}

#[test]
fn block_active_parts_in_either_archive_and_identical_unsafe_pairs() {
    let original = docx();
    for name in [
        "word/VbApRoJeCt.BIN",
        "custom/vbaData.xml",
        "word/AcTiVeX/control.xml",
        "xl/macrosheets/sheet1.xml",
        "other.bin",
    ] {
        let bad = word::package(word::BODY, Some((name, "<payload/>")));
        for (first, second) in [(&original, &bad), (&bad, &original), (&bad, &bad)] {
            assert_eq!(compare(Word, first, second), Err(Error::UnsafePackage));
        }
    }
    let mut parts = unpack(&original);
    parts.push((
        "word/media/image.png".into(),
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1".to_vec(),
    ));
    let disguised = pack(&parts, CompressionMethod::Stored);
    assert_eq!(
        compare(Word, &disguised, &disguised),
        Err(Error::UnsafePackage)
    );
}

#[test]
fn active_content_declared_only_in_xml_is_also_blocked() {
    for marker in ["vbaProject", "activeX+xml", "macroEnabled.main+xml"] {
        let mime = format!("application/vnd.ms-office.{marker}");
        let xml = format!(r#"<Default Extension="extra" ContentType="{mime}"/></Types>"#);
        let bad = change(&docx(), "[Content_Types].xml", "</Types>", &xml);
        assert_eq!(compare(Word, &bad, &bad), Err(Error::UnsafePackage));
    }
    let rel = concat!(
        r#"<Relationship Id="rId2" Type="urn:example/control" Target="other.xml"/>"#,
        "</Relationships>"
    );
    let bad = change(&docx(), "_rels/.rels", "</Relationships>", rel);
    assert_eq!(compare(Word, &bad, &bad), Err(Error::UnsafePackage));
}

#[test]
fn reject_ambiguous_names_and_case_collisions() {
    for path in [
        "../x", "/x", "a/./x", "a//x", "a\\b", "a:b", "a%2fb", "a./b",
    ] {
        assert_eq!(check_name(path), Err(Error::InvalidArchive));
    }
    assert_eq!(check_name(&"x".repeat(MAX_NAME_BYTES)), Ok(()));
    assert_eq!(
        check_name(&"x".repeat(MAX_NAME_BYTES + 1)),
        Err(Error::InvalidArchive)
    );
    let alias = word::package(word::BODY, Some(("word/DOCUMENT.xml", "<duplicate/>")));
    assert_eq!(compare(Word, &alias, &alias), Err(Error::UnsafePackage));
}

#[test]
fn corrupt_crc_and_forged_expanded_length_fail_even_when_headers_agree() {
    let original = slides::deck(None);
    let (local, central) = {
        let mut zip = archive(&original).unwrap();
        let part = zip.by_name("ppt/theme/theme1.xml").unwrap();
        (
            part.header_start() as usize,
            part.central_header_start() as usize,
        )
    };
    let mut bad = original.clone();
    bad[local + 14] ^= 1;
    assert_eq!(
        compare(Presentation, &original, &bad),
        Err(Error::InvalidArchive)
    );
    bad[central + 16] ^= 1;
    assert_eq!(
        compare(Presentation, &bad, &bad),
        Err(Error::InvalidArchive)
    );

    let mut short = original.clone();
    for offset in [local + 22, central + 24] {
        short[offset..offset + 4].copy_from_slice(&1u32.to_le_bytes());
    }
    assert_eq!(
        compare(Presentation, &original, &short),
        Err(Error::InvalidArchive)
    );
}

#[test]
fn truncated_prefixed_and_oversized_directories_are_refused() {
    let source = docx();
    for len in [0, 1, 21, 22, source.len() - 1] {
        assert_eq!(
            compare(Word, &source, &source[..len]),
            Err(Error::InvalidArchive)
        );
    }
    let prefixed = [b"prefix".as_slice(), &source].concat();
    assert_eq!(
        compare(Word, &source, &prefixed),
        Err(Error::InvalidArchive)
    );
    let mut bad = source.clone();
    let end = bad.len() - 22;
    for offset in [end + 8, end + 10] {
        bad[offset..offset + 2].copy_from_slice(&u16::MAX.to_le_bytes());
    }
    assert_eq!(compare(Word, &source, &bad), Err(Error::Limit));
}

#[test]
fn size_ratio_part_count_and_aggregate_bounds_are_inclusive() {
    let mut remaining = MAX_ZIP_DECOMPRESSED_BYTES;
    assert_eq!(
        charge(&mut remaining, MAX_PART_BYTES + 1, MAX_PART_BYTES),
        Err(Error::Limit)
    );
    assert_eq!(charge(&mut remaining, 1, 0), Err(Error::Limit));
    assert_eq!(
        charge(&mut remaining, MAX_ZIP_COMPRESSION_RATIO + 1, 1),
        Err(Error::Limit)
    );
    assert_eq!(remaining, MAX_ZIP_DECOMPRESSED_BYTES);
    while remaining >= MAX_PART_BYTES {
        charge(&mut remaining, MAX_PART_BYTES, MAX_PART_BYTES).unwrap();
    }
    assert_eq!(remaining, 0);
    assert_eq!(charge(&mut remaining, 1, 1), Err(Error::Limit));
    let mut budget = MAX_ZIP_COMPRESSION_RATIO;
    charge(&mut budget, MAX_ZIP_COMPRESSION_RATIO, 1).unwrap();
    assert_eq!(budget, 0);

    let mut parts: Parts = (0..MAX_ZIP_ENTRIES)
        .map(|index| (format!("part{index}.xml"), vec![1]))
        .collect();
    let zip = pack(&parts, CompressionMethod::Stored);
    assert_eq!(inventory(&zip).unwrap().len(), MAX_ZIP_ENTRIES);
    parts.push(("extra.xml".into(), vec![1]));
    let large = pack(&parts, CompressionMethod::Stored);
    assert_eq!(inventory(&large).err(), Some(Error::Limit));
}

#[test]
fn deflate_bomb_and_input_ceiling_apply_to_both_sides() {
    let source = docx();
    let parts = vec![("data.xml".into(), vec![b'x'; 256 * 1024])];
    let bomb = pack(&parts, CompressionMethod::Deflated);
    assert_eq!(compare(Word, &source, &bomb), Err(Error::Limit));
    assert_eq!(compare(Word, &bomb, &source), Err(Error::Limit));

    let (pin, projection) = selection(Word, &source);
    let large = vec![0; MAX_PREFLIGHT_INPUT_BYTES + 1];
    let check = |left: &[u8], right: &[u8]| {
        verify(pin, Some(pin), &projection, left, right, digest(&source))
    };
    assert_eq!(check(&source, &large), Err(Error::Limit));
    assert_eq!(check(&large, &source), Err(Error::Limit));
    assert_eq!(check(&source, &large[1..]), Err(Error::DigestMismatch));
}
