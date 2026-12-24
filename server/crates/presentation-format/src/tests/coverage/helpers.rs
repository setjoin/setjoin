//! Shared helpers for the exhaustive line-coverage tests.
use std::collections::BTreeMap;

use crate::archive::{write_archive, MAX_ENTRIES};
use crate::tests::fixture::Fixture;
use crate::tests::sha256;
use crate::{open, OpenOutcome, PresentationDocument, ReadOnlyCode, ReadOnlyPresentation};

pub(crate) fn write_entries(entries: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    write_archive(entries).expect("synthetic archive must serialize")
}

pub(crate) fn bytes_of(fixture: &Fixture) -> Vec<u8> {
    write_entries(&fixture.entries)
}

pub(crate) fn read_only(bytes: Vec<u8>) -> ReadOnlyPresentation {
    match open(bytes) {
        OpenOutcome::ReadOnly(read_only) => read_only,
        OpenOutcome::Editable(_) => panic!("input must stay read-only"),
    }
}

pub(crate) fn assert_code(bytes: Vec<u8>, code: ReadOnlyCode) -> ReadOnlyPresentation {
    let original = bytes.clone();
    let read_only = read_only(bytes);
    assert_eq!(read_only.original_bytes(), original.as_slice());
    assert_eq!(read_only.original_sha256(), sha256(&original));
    assert!(!read_only.reasons().is_empty());
    assert!(
        read_only.has_code(code),
        "expected read-only code {code}; got {:?}",
        read_only.reasons()
    );
    for reason in read_only.reasons() {
        assert!(!reason.detail.is_empty());
        assert!(reason.to_string().contains(reason.code.as_str()));
    }
    read_only
}

pub(crate) fn editable(bytes: Vec<u8>) -> PresentationDocument {
    match open(bytes) {
        OpenOutcome::Editable(document) => document,
        OpenOutcome::ReadOnly(read_only) => panic!(
            "synthetic package must be editable; read-only reasons: {:?}",
            read_only.reasons()
        ),
    }
}

pub(crate) fn set_text(fixture: &mut Fixture, part: &str, mutate: impl FnOnce(String) -> String) {
    let before = fixture.text(part);
    let after = mutate(before.clone());
    assert_ne!(after, before, "mutation of {part} must change the XML");
    fixture.set(part, after.into_bytes());
}

pub(crate) fn error_detail(read_only: &ReadOnlyPresentation) -> String {
    read_only
        .reasons()
        .iter()
        .map(|reason| reason.detail.as_str())
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Remove the first `<p:txBody>...</p:txBody>` belonging to the shape whose
/// `p:cNvPr` carries `id_marker`.
pub(crate) fn strip_tx_body_after(xml: &str, id_marker: &str) -> String {
    let id_at = xml
        .find(id_marker)
        .unwrap_or_else(|| panic!("shape marker {id_marker:?} must exist"));
    let open_rel = xml[id_at..]
        .find("<p:txBody>")
        .unwrap_or_else(|| panic!("shape {id_marker:?} must have a txBody"));
    let open = id_at + open_rel;
    let close_rel = xml[open..].find("</p:txBody>").expect("txBody must close");
    let close = open + close_rel + "</p:txBody>".len();
    format!("{}{}", &xml[..open], &xml[close..])
}

/// Remove every `<a:p>...</a:p>` paragraph from the first shape's txBody.
pub(crate) fn strip_all_paragraphs_from_first_tx_body(xml: &str) -> String {
    let open = xml.find("<p:txBody>").expect("txBody exists");
    let close = xml[open..].find("</p:txBody>").expect("txBody closes") + open;
    let mut inner = xml[open..close].to_owned();
    while let Some(start) = inner.find("<a:p>") {
        let Some(rel_end) = inner[start..].find("</a:p>") else {
            panic!("paragraph must close");
        };
        let end = start + rel_end + "</a:p>".len();
        inner.replace_range(start..end, "");
    }
    format!("{}{}{}", &xml[..open], inner, &xml[close..])
}

/// Minimal deterministic stored ZIP with no validation, used to author entries
/// whose central-directory metadata a valid writer would not emit.
pub(crate) fn raw_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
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

/// Build a raw stored ZIP from a fixture's entries plus extra records.
pub(crate) fn raw_stored_fixture(fixture: &Fixture, extra: &[(&str, &[u8])]) -> Vec<u8> {
    let mut records: Vec<(&str, &[u8])> = fixture
        .entries
        .iter()
        .map(|(name, data)| (name.as_str(), data.as_slice()))
        .collect();
    records.extend_from_slice(extra);
    raw_stored_zip(&records)
}

/// Deterministic pseudo-random bytes that deflate do not crush into a tiny
/// payload, used to avoid the compression-ratio gate in archive tests.
pub(crate) fn incompressible_bytes(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out.push((state & 0xFF) as u8);
    }
    out
}

/// Entries with `MAX_ENTRIES` payloads whose declared total uncompressed size
/// exceeds the shared 64 MiB budget while staying within the per-entry ratio
/// limit and the compressed-size limit.
pub(crate) fn total_uncompressed_bomb_entries() -> BTreeMap<String, Vec<u8>> {
    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for index in 0..(MAX_ENTRIES - 1) {
        entries.insert(format!("p{index:04}.bin"), vec![0u8; 64 * 1024]);
    }
    entries.insert(
        "zz.bin".to_owned(),
        incompressible_bytes(64 * 1024 + 1, 0x5E71_0713),
    );
    entries
}
