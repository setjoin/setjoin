//! Bounded OPC ZIP container access. No caller-supplied part name is ever
//! written to the file system: parts live in a `BTreeMap` keyed by their OPC
//! part name.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};

use crate::model::{ro, ReadOnlyCode, ReadOnlyReason};

pub(crate) type Entries = BTreeMap<String, Vec<u8>>;

/// Compressed input bound. Synthetic slice decks are a few tens of KiB; the
/// generous bound still caps central-directory work on hostile input.
pub const MAX_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;
/// Shared decompressed budget across every entry in one archive.
pub(crate) const MAX_TOTAL_UNCOMPRESSED: usize = 64 * 1024 * 1024;
pub(crate) const MAX_ENTRIES: usize = 1024;
const MAX_COMPRESSION_RATIO: u64 = 100;
const RATIO_MIN_BYTES: u64 = 64 * 1024;
const OLE_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

struct EntryMeta {
    index: usize,
    name: String,
    declared_size: u64,
}

fn archive_reason(detail: impl Into<String>) -> ReadOnlyReason {
    ro(ReadOnlyCode::Archive, detail)
}

fn validate_entry_name(name: &str) -> Result<(), ReadOnlyReason> {
    if name.is_empty()
        || name.starts_with('/')
        || name.contains('\\')
        || name.contains('\0')
        || name
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(archive_reason(format!(
            "unsafe or non-canonical ZIP entry name {name:?}"
        )));
    }
    Ok(())
}

/// Read an OPC archive into raw part bytes. Every failure keeps the input
/// recoverable at the caller (the function borrows the original slice).
pub(crate) fn read_archive(bytes: &[u8]) -> Result<Entries, ReadOnlyReason> {
    if bytes.starts_with(&OLE_MAGIC) {
        return Err(ro(
            ReadOnlyCode::EncryptedOrLegacy,
            "OLE compound container: legacy binary and encrypted OOXML are outside the slice",
        ));
    }
    if bytes.len() > MAX_ARCHIVE_BYTES {
        return Err(ro(
            ReadOnlyCode::LimitExceeded,
            format!(
                "archive is {} bytes; compressed limit is {MAX_ARCHIVE_BYTES}",
                bytes.len()
            ),
        ));
    }

    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|error| archive_reason(format!("not a readable ZIP/OPC archive: {error}")))?;
    let entry_count = archive.len();
    if archive.has_duplicate_names() {
        return Err(archive_reason(
            "duplicate ZIP entry name in the central directory",
        ));
    }
    if entry_count > MAX_ENTRIES {
        return Err(ro(
            ReadOnlyCode::LimitExceeded,
            format!("archive has {entry_count} entries; limit is {MAX_ENTRIES}"),
        ));
    }

    let mut metas: Vec<EntryMeta> = Vec::with_capacity(entry_count);
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut declared_total: u64 = 0;
    for index in 0..entry_count {
        let raw = archive
            .by_index_raw(index)
            .map_err(|error| archive_reason(format!("ZIP entry {index}: {error}")))?;
        if raw.encrypted() {
            return Err(ro(
                ReadOnlyCode::Encrypted,
                format!("ZIP entry {index} is encrypted"),
            ));
        }
        let name = raw
            .name()
            .map_err(|error| archive_reason(format!("ZIP entry {index} name: {error}")))?
            .into_owned();
        if name.ends_with('/') {
            // Explicit directory records carry no OPC part and are not needed
            // when a new archive is written. Do not treat them as parts.
            continue;
        }
        validate_entry_name(&name)?;
        if !names.insert(name.to_ascii_lowercase()) {
            return Err(archive_reason(format!("duplicate ZIP entry name {name}")));
        }
        let declared_size = raw.size();
        let compressed_size = raw.compressed_size();
        declared_total = declared_total.saturating_add(declared_size);
        if declared_total > MAX_TOTAL_UNCOMPRESSED as u64 {
            return Err(ro(
                ReadOnlyCode::LimitExceeded,
                format!("declared decompressed size exceeds {MAX_TOTAL_UNCOMPRESSED} bytes"),
            ));
        }
        if excessive_ratio(declared_size, compressed_size) {
            return Err(ro(
                ReadOnlyCode::LimitExceeded,
                format!("ZIP entry {name} exceeds the {MAX_COMPRESSION_RATIO}:1 compression ratio"),
            ));
        }
        metas.push(EntryMeta {
            index,
            name,
            declared_size,
        });
    }

    let mut entries = Entries::new();
    let mut remaining = MAX_TOTAL_UNCOMPRESSED;
    for meta in metas {
        let file = archive
            .by_index(meta.index)
            .map_err(|error| archive_reason(format!("ZIP entry {}: {error}", meta.name)))?;
        if file.encrypted() {
            return Err(ro(
                ReadOnlyCode::Encrypted,
                format!("ZIP entry {} is encrypted", meta.name),
            ));
        }
        let mut data = Vec::new();
        file.take(remaining as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|error| archive_reason(format!("ZIP entry {} read: {error}", meta.name)))?;
        if data.len() > remaining {
            return Err(ro(
                ReadOnlyCode::LimitExceeded,
                format!(
                    "decompressed data exceeds {MAX_TOTAL_UNCOMPRESSED} bytes at {}",
                    meta.name
                ),
            ));
        }
        if data.len() as u64 != meta.declared_size {
            return Err(archive_reason(format!(
                "ZIP entry {} declares {} bytes but decompressed to {}",
                meta.name,
                meta.declared_size,
                data.len()
            )));
        }
        remaining -= data.len();
        entries.insert(meta.name, data);
    }
    Ok(entries)
}

fn excessive_ratio(size: u64, compressed: u64) -> bool {
    size > RATIO_MIN_BYTES && size > compressed.saturating_mul(MAX_COMPRESSION_RATIO)
}

pub(crate) fn check_edit_budget(entries: &Entries) -> Result<(), String> {
    if entries.len() > MAX_ENTRIES
        || entries.values().map(Vec::len).sum::<usize>() > MAX_TOTAL_UNCOMPRESSED
    {
        return Err("edited package exceeds the entry or expanded size limit".into());
    }
    Ok(())
}

/// A valid edit can grow the package or make a part compress far more
/// efficiently than the original. Keep the reader's limits intact.
pub(crate) fn write_editable(entries: &Entries) -> Result<Vec<u8>, String> {
    check_edit_budget(entries)?;
    let mut bytes = write_archive(entries)?;
    if entries
        .values()
        .any(|part| part.len() as u64 > RATIO_MIN_BYTES)
    {
        let mut archive = zip::ZipArchive::new(Cursor::new(&bytes)).map_err(|e| e.to_string())?;
        let mut stored = BTreeSet::new();
        for index in 0..archive.len() {
            let part = archive.by_index_raw(index).map_err(|e| e.to_string())?;
            if excessive_ratio(part.size(), part.compressed_size()) {
                stored.insert(part.name().map_err(|e| e.to_string())?.into_owned());
            }
        }
        drop(archive);
        if !stored.is_empty() {
            bytes = encode(entries, &stored)?;
        }
    }
    if bytes.len() > MAX_ARCHIVE_BYTES {
        return Err("edited package exceeds the archive size limit".into());
    }
    Ok(bytes)
}

pub(crate) fn write_archive(entries: &Entries) -> Result<Vec<u8>, String> {
    encode(entries, &BTreeSet::new())
}

fn encode(entries: &Entries, stored: &BTreeSet<String>) -> Result<Vec<u8>, String> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .last_modified_time(zip::DateTime::default())
        .unix_permissions(0o644);
    for (name, data) in entries {
        let part_options = if stored.contains(name) {
            options.compression_method(zip::CompressionMethod::Stored)
        } else {
            options
        };
        writer
            .start_file(name.as_str(), part_options)
            .map_err(|error| format!("ZIP entry {name}: {error}"))?;
        writer
            .write_all(data)
            .map_err(|error| format!("ZIP entry {name}: {error}"))?;
    }
    writer
        .finish()
        .map(|cursor| cursor.into_inner())
        .map_err(|error| format!("ZIP finish: {error}"))
}
