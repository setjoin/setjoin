//! Offline address book v4. MS-OXOAB's decoded OAB_HDR and the MS-OXWOAB
//! download envelopes have different versions. Sequence numbers live in
//! oab.xml, independently of the decoded header's serial.
//!
//! The envelope checks cover framing only. They neither run LZX nor apply
//! patches or verify decompressed CRCs. Check the decoded file separately
//! with `parse_full_header`.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::fmt::Write;

pub const VERSION: u32 = 32;
/// Local limits on both transferred and expanded files.
pub const MAX_FILE_BYTES: u32 = 128 << 20;
pub const MAX_DIFFS: usize = 64;
const MAX_BLOCK_BYTES: u32 = 32 << 20;
const MAX_BLOCKS: usize = 65_536;
const MAX_DOWNLOAD_BYTES: usize = 256 << 20;
const FULL_HEADER_BYTES: u32 = 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    WrongPolicy,
    InvalidText,
    InvalidFileName,
    InvalidSequence,
    InvalidVersion,
    LimitExceeded,
    Truncated,
    InvalidSize,
    InvalidBlock,
    BrokenChain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FullHeader {
    pub serial: u32,
    pub record_count: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LzxHeader {
    pub block_max: u32,
    pub target_size: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiffHeader {
    pub block_max: u32,
    pub source_size: u32,
    pub target_size: u32,
    pub source_crc: u32,
    pub target_crc: u32,
}

fn word(input: &mut &[u8]) -> Result<u32, Error> {
    let (bytes, rest) = input.split_first_chunk().ok_or(Error::Truncated)?;
    *input = rest;
    Ok(u32::from_le_bytes(*bytes))
}

fn file_size(size: usize) -> Result<u32, Error> {
    if size > MAX_FILE_BYTES as usize {
        return Err(Error::LimitExceeded);
    }
    if size < FULL_HEADER_BYTES as usize {
        return Err(Error::Truncated);
    }
    Ok(size as u32)
}

/// Read the little-endian OAB_HDR from a complete, uncompressed data file.
/// Each address record needs at least its four-byte size field.
pub fn parse_full_header(bytes: &[u8]) -> Result<FullHeader, Error> {
    decoded_header(bytes, file_size(bytes.len())?)
}

fn decoded_header(mut bytes: &[u8], size: u32) -> Result<FullHeader, Error> {
    if word(&mut bytes)? != VERSION {
        return Err(Error::InvalidVersion);
    }
    let serial = word(&mut bytes)?;
    let record_count = word(&mut bytes)?;
    if record_count > size.saturating_sub(FULL_HEADER_BYTES) / 4 {
        return Err(Error::InvalidSize);
    }
    Ok(FullHeader {
        serial,
        record_count,
    })
}

fn envelope(input: &mut &[u8], minor: u32) -> Result<u32, Error> {
    file_size(input.len())?;
    if word(input)? != 3 || word(input)? != minor {
        return Err(Error::InvalidVersion);
    }
    let block_max = word(input)?;
    if !(1..=MAX_BLOCK_BYTES).contains(&block_max) {
        return Err(Error::InvalidBlock);
    }
    Ok(block_max)
}

/// Validate the full 3.1 LZX download, including stored and compressed blocks.
pub fn parse_lzx_header(mut bytes: &[u8]) -> Result<LzxHeader, Error> {
    let block_max = envelope(&mut bytes, 1)?;
    let target_size = word(&mut bytes)?;
    validate_blocks(bytes, block_max, target_size, None)?;
    Ok(LzxHeader {
        block_max,
        target_size,
    })
}

/// Validate a complete 3.2 binary patch against its declared source and target sizes.
pub fn parse_diff_header(mut bytes: &[u8]) -> Result<DiffHeader, Error> {
    let header = DiffHeader {
        block_max: envelope(&mut bytes, 2)?,
        source_size: word(&mut bytes)?,
        target_size: word(&mut bytes)?,
        source_crc: word(&mut bytes)?,
        target_crc: word(&mut bytes)?,
    };
    file_size(header.source_size as usize)?;
    validate_blocks(
        bytes,
        header.block_max,
        header.target_size,
        Some(header.source_size),
    )?;
    Ok(header)
}

fn validate_blocks(
    mut input: &[u8],
    block_max: u32,
    target_size: u32,
    mut source_left: Option<u32>,
) -> Result<(), Error> {
    let mut remaining = file_size(target_size as usize)?;
    let mut prefix = Vec::new();
    for _ in 0..MAX_BLOCKS {
        let (stored, encoded, decoded) = if let Some(left) = &mut source_left {
            let patch = word(&mut input)?;
            let target = word(&mut input)?;
            let source = word(&mut input)?;
            if source > block_max || patch > block_max {
                return Err(Error::InvalidBlock);
            }
            *left = left.checked_sub(source).ok_or(Error::InvalidSize)?;
            (false, patch, target)
        } else {
            let flags = word(&mut input)?;
            if flags > 1 {
                return Err(Error::InvalidBlock);
            }
            (flags == 0, word(&mut input)?, word(&mut input)?)
        };
        let _crc = word(&mut input)?;
        if !(1..=MAX_BLOCK_BYTES).contains(&encoded)
            || !(1..=block_max).contains(&decoded)
            || (stored && encoded != decoded)
        {
            return Err(Error::InvalidBlock);
        }
        let offset = target_size - remaining;
        remaining = remaining.checked_sub(decoded).ok_or(Error::InvalidSize)?;
        let (payload, rest) = input
            .split_at_checked(encoded as usize)
            .ok_or(Error::Truncated)?;
        // Only consecutive stored blocks from offset zero expose OAB_HDR.
        // Never join bytes across a gap that requires decompression.
        if stored && offset < FULL_HEADER_BYTES && prefix.len() == offset as usize {
            prefix.extend(payload.iter().take((FULL_HEADER_BYTES - offset) as usize));
            if prefix.len() == FULL_HEADER_BYTES as usize {
                decoded_header(&prefix, target_size)?;
            }
        }
        input = rest;
        if remaining == 0 {
            return if input.is_empty() {
                Ok(())
            } else {
                Err(Error::InvalidSize)
            };
        }
    }
    Err(Error::LimitExceeded)
}

/// A download and its trusted address book policy binding. For a diff,
/// seq identifies the target revision.
#[derive(Clone, Copy)]
pub struct Download<'a> {
    pub abp_id: i64,
    pub seq: u32,
    pub filename: &'a str,
    pub bytes: &'a [u8],
}

pub struct AddressList<'a> {
    pub abp_id: i64,
    pub id: &'a str,
    pub dn: &'a str,
    pub name: &'a str,
    pub full: Download<'a>,
    /// Oldest to newest, ending at the current full revision.
    pub diffs: &'a [Download<'a>],
}

fn escape(value: &str) -> Result<String, Error> {
    if value.len() > 1024 || value.trim().is_empty() {
        return Err(Error::InvalidText);
    }
    let mut out = String::new();
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            '\0'..='\u{1f}' | '\u{fffe}' | '\u{ffff}' => return Err(Error::InvalidText),
            _ => out.push(ch),
        }
    }
    Ok(out)
}

fn append_download(
    xml: &mut String,
    tag: &str,
    file: &Download<'_>,
    expanded: u32,
) -> Result<(), Error> {
    let size = file.bytes.len();
    let sha = Sha256::digest(file.bytes);
    let seq = file.seq;
    let name = escape(file.filename)?;
    writeln!(
        xml,
        r#"    <{tag} seq="{seq}" ver="{VERSION}" size="{size}" uncompressedsize="{expanded}" SHA="{sha:X}">{name}</{tag}>"#
    )
    .map_err(|_| Error::LimitExceeded)
}

/// Build one OAL for a policy resolved by the caller from authenticated
/// context. Reject mixed scopes before inspecting any payload. The SHA
/// attribute is the SHA-256 of the exact downloadable bytes.
pub fn build_manifest(authorized_abp: i64, list: &AddressList<'_>) -> Result<String, Error> {
    if list.diffs.len() > MAX_DIFFS {
        return Err(Error::LimitExceeded);
    }
    let files = std::iter::once(&list.full).chain(list.diffs);
    if authorized_abp <= 0
        || list.abp_id != authorized_abp
        || files.clone().any(|file| file.abp_id != authorized_abp)
    {
        return Err(Error::WrongPolicy);
    }
    let mut budget = MAX_DOWNLOAD_BYTES;
    let mut names = std::collections::BTreeSet::new();
    for file in files {
        budget = budget
            .checked_sub(file.bytes.len())
            .ok_or(Error::LimitExceeded)?;
        let name = file.filename;
        if name.is_empty()
            || name.len() > 255
            || name.starts_with('.')
            || name.ends_with('.')
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.&'".contains(&b))
            || !names.insert(name.to_ascii_lowercase())
        {
            return Err(Error::InvalidFileName);
        }
    }
    let mut expected = list.full.seq;
    for diff in list.diffs.iter().rev() {
        if diff.seq != expected {
            return Err(Error::InvalidSequence);
        }
        expected = expected.checked_sub(1).ok_or(Error::InvalidSequence)?;
    }
    if expected == 0 {
        return Err(Error::InvalidSequence);
    }
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<OAB>\n  <OAL id=\"{}\" dn=\"{}\" name=\"{}\">\n",
        escape(list.id)?, escape(list.dn)?, escape(list.name)?
    );
    let full = parse_lzx_header(list.full.bytes)?;
    append_download(&mut xml, "Full", &list.full, full.target_size)?;
    let mut previous = None;
    for diff in list.diffs {
        let patch = parse_diff_header(diff.bytes)?;
        if previous.is_some_and(|end| end != (patch.source_size, patch.source_crc)) {
            return Err(Error::BrokenChain);
        }
        previous = Some((patch.target_size, patch.target_crc));
        append_download(&mut xml, "Diff", diff, patch.target_size)?;
    }
    if previous.is_some_and(|(size, _)| size != full.target_size) {
        return Err(Error::BrokenChain);
    }
    xml.push_str("  </OAL>\n</OAB>\n");
    Ok(xml)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Independent little-endian fixtures. Block contents and CRCs are opaque.
    const FULL: [u32; 12] = [3, 1, 32, 16, 0, 16, 16, 0, 32, 7, 1, 4];
    const DIFF: [u32; 12] = [3, 2, 32, 12, 16, 11, 22, 4, 16, 12, 0, 42];

    fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    fn download<'a>(filename: &'a str, bytes: &'a [u8]) -> Download<'a> {
        Download {
            abp_id: 7,
            seq: 3,
            filename,
            bytes,
        }
    }

    fn list<'a>(bytes: &'a [u8], diffs: &'a [Download<'a>]) -> AddressList<'a> {
        AddressList {
            abp_id: 7,
            id: "abc",
            dn: "/o=A&B",
            name: "Team <'\"研发\">\t\n\r",
            full: download("full.lzx", bytes),
            diffs,
        }
    }

    #[test]
    fn stored_full_and_patch_headers_round_trip() {
        let bytes = words(&FULL);
        let lzx = parse_lzx_header(&bytes).unwrap();
        let full = parse_full_header(&bytes[32..]).unwrap();
        assert_eq!(words(&[3, 1, lzx.block_max, lzx.target_size]), bytes[..16]);
        assert_eq!(words(&[32, full.serial, full.record_count]), bytes[32..44]);

        let bytes = words(&DIFF);
        let diff = parse_diff_header(&bytes).unwrap();
        assert_eq!(
            words(&[
                3,
                2,
                diff.block_max,
                diff.source_size,
                diff.target_size,
                diff.source_crc,
                diff.target_crc
            ]),
            bytes[..28]
        );
    }

    #[test]
    fn manifest_escapes_attributes_and_text_and_hashes_wire_bytes() {
        let full = words(&FULL);
        let diff = words(&DIFF);
        let files = [download("a&b.binpatch", &diff)];
        let xml = build_manifest(7, &list(&full, &files)).unwrap();
        assert_eq!(xml, concat!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<OAB>\n",
            "  <OAL id=\"abc\" dn=\"/o=A&amp;B\" name=\"Team &lt;&apos;&quot;研发&quot;&gt;&#x9;&#xA;&#xD;\">\n",
            "    <Full seq=\"3\" ver=\"32\" size=\"48\" uncompressedsize=\"16\" ",
            "SHA=\"8C3C74C335BE3F1DC4638BF9234F6FF58E96BBCD98D3157854A5DF42BBC981E3\">full.lzx</Full>\n",
            "    <Diff seq=\"3\" ver=\"32\" size=\"48\" uncompressedsize=\"16\" ",
            "SHA=\"A54CBCFE9EFB7832AA9BF78378951E1D6FEAE890BA1F14CF7502BCFD691B1545\">a&amp;b.binpatch</Diff>\n",
            "  </OAL>\n</OAB>\n"
        ));
    }

    #[test]
    fn rejects_every_truncated_prefix_and_trailing_block_data() {
        let mut full = words(&FULL);
        let mut diff = words(&DIFF);
        for n in 0..full.len() {
            assert!(parse_lzx_header(&full[..n]).is_err());
            assert!(parse_diff_header(&diff[..n]).is_err());
        }
        for n in 0..16 {
            assert!(parse_full_header(&full[32..32 + n]).is_err());
        }
        full.push(0);
        diff.push(0);
        assert_eq!(parse_lzx_header(&full), Err(Error::InvalidSize));
        assert_eq!(parse_diff_header(&diff), Err(Error::InvalidSize));
    }

    #[test]
    fn invalid_versions_lengths_and_counts_fail_closed() {
        for (index, value) in [
            (0, 2),
            (1, 2),
            (2, 0),
            (2, MAX_BLOCK_BYTES + 1),
            (3, MAX_FILE_BYTES + 1),
            (3, 15),
            (3, 17),
            (4, 2),
            (5, 0),
            (5, 15),
            (6, u32::MAX),
            (8, 31),
            (10, u32::MAX),
        ] {
            let mut bad = FULL;
            bad[index] = value;
            assert!(parse_lzx_header(&words(&bad)).is_err(), "{index}={value}");
        }
        for (index, value) in [
            (0, 4),
            (1, 1),
            (2, 15),
            (3, 0),
            (3, u32::MAX),
            (4, u32::MAX),
            (7, 0),
            (7, u32::MAX),
            (8, 0),
            (8, 17),
            (9, 13),
        ] {
            let mut bad = DIFF;
            bad[index] = value;
            assert!(parse_diff_header(&words(&bad)).is_err(), "{index}={value}");
        }
        assert_eq!(
            parse_full_header(&words(&[33, 0, 0])),
            Err(Error::InvalidVersion)
        );
        assert_eq!(
            file_size(MAX_FILE_BYTES as usize + 1),
            Err(Error::LimitExceeded)
        );
    }

    #[test]
    fn patch_source_and_encoded_sizes_obey_the_declared_block_max() {
        let patch = |source, encoded| {
            let mut bytes = words(&[3, 2, 12, source, 12, 11, 22, encoded, 12, source, 0]);
            bytes.resize(bytes.len() + encoded as usize, 0);
            parse_diff_header(&bytes)
        };
        assert!(patch(12, 12).is_ok());
        assert_eq!(patch(13, 12), Err(Error::InvalidBlock));
        assert_eq!(patch(12, 13), Err(Error::InvalidBlock));
    }

    #[test]
    fn checks_decoded_version_across_stored_blocks() {
        let mut split = [3, 1, 8, 12, 0, 4, 4, 0, 32, 0, 8, 8, 0, 7, 0];
        assert!(parse_lzx_header(&words(&split)).is_ok());
        split[8] = 31;
        assert_eq!(parse_lzx_header(&words(&split)), Err(Error::InvalidVersion));
        split[4] = 1;
        // The first four bytes are now compressed, so the version is unknown.
        assert!(parse_lzx_header(&words(&split)).is_ok());
    }

    #[test]
    fn block_sizes_accumulate_without_wrapping() {
        let bytes = words(&[3, 1, 16, 24, 1, 4, 12, 0, 42, 1, 4, 12, 0, 43]);
        assert_eq!(parse_lzx_header(&bytes).unwrap().target_size, 24);
        let mut diff = [3, 2, 16, 16, 24, 1, 2, 4, 12, 8, 0, 42, 4, 12, 8, 0, 43];
        assert_eq!(parse_diff_header(&words(&diff)).unwrap().source_size, 16);
        diff[14] = 9;
        assert_eq!(parse_diff_header(&words(&diff)), Err(Error::InvalidSize));
    }

    #[test]
    fn rejects_wrong_policy_at_each_level_before_parsing() {
        let mut foreign = download("d", &[]);
        foreign.abp_id = 8;
        let diffs = [foreign];
        assert_eq!(
            build_manifest(7, &list(&[], &diffs)),
            Err(Error::WrongPolicy)
        );
        let mut oal = list(&[], &[]);
        oal.full.abp_id = 8;
        assert_eq!(build_manifest(7, &oal), Err(Error::WrongPolicy));
        assert_eq!(build_manifest(8, &oal), Err(Error::WrongPolicy));
        oal.abp_id = 0;
        oal.full.abp_id = 0;
        assert_eq!(build_manifest(0, &oal), Err(Error::WrongPolicy));
    }

    #[test]
    fn rejects_unsafe_names_invalid_xml_and_excess_entries() {
        let bytes = words(&FULL);
        let mut oal = list(&bytes, &[]);
        for bad in ["", "../a", "a\\b", "a?b", "a%2fb", ".hidden", "a\0"] {
            oal.full.filename = bad;
            assert_eq!(build_manifest(7, &oal), Err(Error::InvalidFileName));
        }
        let mut oal = list(&bytes, &[]);
        let long = "a".repeat(1025);
        for bad in [" ", "\u{fffe}", "a\u{1f}", &long] {
            oal.name = bad;
            assert_eq!(build_manifest(7, &oal), Err(Error::InvalidText));
        }
        let duplicates = [download("FULL.LZX", &[])];
        assert_eq!(
            build_manifest(7, &list(&bytes, &duplicates)),
            Err(Error::InvalidFileName)
        );
        let too_many = [download("d", &[]); MAX_DIFFS + 1];
        assert_eq!(
            build_manifest(7, &list(&bytes, &too_many)),
            Err(Error::LimitExceeded)
        );
    }

    #[test]
    fn diffs_must_form_one_contiguous_chain_to_current_full() {
        let full = words(&FULL);
        let first = words(&[3, 2, 32, 12, 12, 0, 11, 4, 12, 12, 0, 41]);
        let last = words(&DIFF);
        let mut a = download("a", &first);
        let b = download("b", &last);
        a.seq = 2;
        assert!(build_manifest(7, &list(&full, &[a, b])).is_ok());
        assert_eq!(
            build_manifest(7, &list(&full, &[a])),
            Err(Error::InvalidSequence)
        );
        for bad in [0, 1, 3, 4, u32::MAX] {
            let wrong = Download { seq: bad, ..a };
            assert_eq!(
                build_manifest(7, &list(&full, &[wrong, b])),
                Err(Error::InvalidSequence)
            );
        }
        let mut oal = list(&full, &[]);
        oal.full.seq = 0;
        assert_eq!(build_manifest(7, &oal), Err(Error::InvalidSequence));
        oal.full.seq = u32::MAX;
        assert!(build_manifest(7, &oal).is_ok());

        let mut bad = DIFF;
        bad[5] = 99;
        let mismatch = words(&bad);
        let wrong = download("b", &mismatch);
        assert_eq!(
            build_manifest(7, &list(&full, &[a, wrong])),
            Err(Error::BrokenChain)
        );
        let wrong = download("b", &first);
        assert_eq!(
            build_manifest(7, &list(&full, &[wrong])),
            Err(Error::BrokenChain)
        );
    }
}
