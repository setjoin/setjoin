//! Shared helpers for the spreadsheet crate's synthetic-fixture tests.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::path::PathBuf;

use setjoin_spreadsheet::CellAddr;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

pub fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

pub fn repo_fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../docs/verification/meet-m0-corpus")
        .join(name)
}

pub fn a1(text: &str) -> CellAddr {
    CellAddr::from_a1(text).unwrap_or_else(|error| panic!("bad test address {text:?}: {error}"))
}

/// Read every ZIP entry into a name-sorted map.
pub fn xlsx_entries(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut archive = ZipArchive::new(Cursor::new(bytes)).expect("valid zip");
    let mut entries = BTreeMap::new();
    for index in 0..archive.len() {
        let mut file = archive.by_index(index).expect("zip entry");
        let name = file.name().expect("entry name").into_owned();
        if name.ends_with('/') {
            continue;
        }
        let mut data = Vec::new();
        file.read_to_end(&mut data).expect("entry bytes");
        assert!(entries.insert(name, data).is_none(), "duplicate zip entry");
    }
    entries
}

/// Build a ZIP from a name-sorted map, either deflated or stored.
pub fn zip_bytes(entries: &BTreeMap<String, Vec<u8>>, stored: bool) -> Vec<u8> {
    let method = if stored {
        CompressionMethod::Stored
    } else {
        CompressionMethod::Deflated
    };
    let options = SimpleFileOptions::DEFAULT
        .compression_method(method)
        .unix_permissions(0o644);
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        writer
            .start_file(name.as_str(), options)
            .expect("start file");
        writer.write_all(data).expect("write entry");
    }
    writer.finish().expect("finish zip").into_inner()
}

/// Patch the local and central directory headers for `target` so they claim
/// an uncompressed size of zero while keeping the original compressed bytes.
pub fn forge_uncompressed_size_zero(bytes: &[u8], target: &str) -> Vec<u8> {
    const CENTRAL_SIG: &[u8; 4] = b"PK\x01\x02";
    const LOCAL_SIG: &[u8; 4] = b"PK\x03\x04";
    let mut headings = None;
    for (start, signature) in bytes.windows(4).enumerate() {
        if signature != CENTRAL_SIG || start + 46 > bytes.len() {
            continue;
        }
        let name_len = u16::from_le_bytes([bytes[start + 28], bytes[start + 29]]) as usize;
        let name_start = start + 46;
        let Some(name_end) = name_start.checked_add(name_len) else {
            continue;
        };
        if name_end > bytes.len() || &bytes[name_start..name_end] != target.as_bytes() {
            continue;
        }
        let local_offset = u32::from_le_bytes([
            bytes[start + 42],
            bytes[start + 43],
            bytes[start + 44],
            bytes[start + 45],
        ]) as usize;
        headings = Some((start, local_offset));
        break;
    }
    let (central, local) = headings.expect("central directory entry for forged target");
    let mut forged = bytes.to_vec();
    forged[central + 24..central + 28].copy_from_slice(&0u32.to_le_bytes());
    assert!(
        local + 30 <= forged.len() && &forged[local..local + 4] == LOCAL_SIG,
        "local header for forged target"
    );
    forged[local + 22..local + 26].copy_from_slice(&0u32.to_le_bytes());
    forged
}

pub fn replace_part(bytes: &[u8], name: &str, data: &[u8]) -> Vec<u8> {
    let mut entries = xlsx_entries(bytes);
    let replaced = entries.insert(name.to_owned(), data.to_vec());
    assert!(replaced.is_some(), "part {name} must exist to be replaced");
    zip_bytes(&entries, false)
}

pub fn replace_part_text(
    bytes: &[u8],
    name: &str,
    transform: impl FnOnce(&str) -> String,
) -> Vec<u8> {
    let entries = xlsx_entries(bytes);
    let original = entries
        .get(name)
        .unwrap_or_else(|| panic!("missing part {name}"));
    let text = std::str::from_utf8(original).expect("utf8 part");
    let updated = transform(text);
    replace_part(bytes, name, updated.as_bytes())
}

pub fn add_part(bytes: &[u8], name: &str, data: &[u8]) -> Vec<u8> {
    let mut entries = xlsx_entries(bytes);
    let previous = entries.insert(name.to_owned(), data.to_vec());
    assert!(previous.is_none(), "part {name} already exists");
    zip_bytes(&entries, false)
}

pub fn remove_part(bytes: &[u8], name: &str) -> Vec<u8> {
    let mut entries = xlsx_entries(bytes);
    let removed = entries.remove(name);
    assert!(removed.is_some(), "part {name} must exist to be removed");
    zip_bytes(&entries, false)
}

/// Re-encode every entry with STORED compression and flip one byte inside the
/// first occurrence of `needle`, so only the ZIP CRC can detect corruption.
pub fn flip_stored_byte(bytes: &[u8], needle: &[u8]) -> Vec<u8> {
    let stored = zip_bytes(&xlsx_entries(bytes), true);
    let position = stored
        .windows(needle.len())
        .position(|window| window == needle)
        .unwrap_or_else(|| panic!("needle {needle:?} not found in stored package"));
    let mut broken = stored;
    let target = position + needle.len() - 1;
    broken[target] ^= 0x01;
    broken
}
