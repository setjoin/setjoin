//! Offline address book v4. MS-OXOAB's decoded OAB_HDR and the MS-OXWOAB
//! download envelopes have different versions. Sequence numbers live in
//! oab.xml, independently of the decoded header's serial.
//!
//! Header parsers check framing. Publication checks every stored Full block's
//! CRC and replays the literal or reference LZXD frames emitted here.
//! A chain requiring an unavailable reference must fall back to Full.
#![forbid(unsafe_code)]

use flate2::Crc;
use setjoin_http_wire::{
    mapi_nspi::DirectoryPrincipal, oab_binpatch::Revision, oab_manifest_verifier::CachedBook,
};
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
const FRAME_BYTES: usize = 32 * 1024;
// Room for a literal frame including its chunk length and repeated offsets.
const BLOCK_MAX: u32 = 64 * 1024;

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
pub fn parse_lzx_header(bytes: &[u8]) -> Result<LzxHeader, Error> {
    read_full(bytes, |_| Ok(()))
}

fn read_full(
    mut bytes: &[u8],
    visit: impl FnMut(Block<'_>) -> Result<(), Error>,
) -> Result<LzxHeader, Error> {
    let block_max = envelope(&mut bytes, 1)?;
    let target_size = word(&mut bytes)?;
    validate_blocks(bytes, block_max, target_size, None, visit)?;
    Ok(LzxHeader {
        block_max,
        target_size,
    })
}

/// Validate a complete 3.2 binary patch against its declared source and target sizes.
pub fn parse_diff_header(bytes: &[u8]) -> Result<DiffHeader, Error> {
    read_diff(bytes, |_| Ok(()))
}

fn read_diff(
    mut bytes: &[u8],
    visit: impl FnMut(Block<'_>) -> Result<(), Error>,
) -> Result<DiffHeader, Error> {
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
        visit,
    )?;
    Ok(header)
}

struct Block<'a> {
    stored: bool,
    source: u32,
    decoded: u32,
    crc: u32,
    payload: &'a [u8],
}

fn validate_blocks(
    mut input: &[u8],
    block_max: u32,
    target_size: u32,
    mut source_left: Option<u32>,
    mut visit: impl FnMut(Block<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut remaining = file_size(target_size as usize)?;
    let mut prefix = Vec::new();
    for _ in 0..MAX_BLOCKS {
        let (stored, encoded, decoded, source) = if let Some(left) = &mut source_left {
            let patch = word(&mut input)?;
            let target = word(&mut input)?;
            let source = word(&mut input)?;
            if source > block_max || patch > block_max {
                return Err(Error::InvalidBlock);
            }
            *left = left.checked_sub(source).ok_or(Error::InvalidSize)?;
            (false, patch, target, source)
        } else {
            let flags = word(&mut input)?;
            if flags > 1 {
                return Err(Error::InvalidBlock);
            }
            (flags == 0, word(&mut input)?, word(&mut input)?, 0)
        };
        let crc = word(&mut input)?;
        if !(1..=MAX_BLOCK_BYTES).contains(&encoded)
            || !(1..=block_max).contains(&decoded)
            || (stored && encoded != decoded)
            // A compressed Full block needs at least the 3-bit type and 24-bit length.
            || (source_left.is_none() && !stored && encoded < 4)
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
        visit(Block {
            stored,
            source,
            decoded,
            crc,
            payload,
        })?;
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

// OAB carries the running CRC-32 register, before the final complement.
fn crc(bytes: &[u8]) -> u32 {
    let mut checksum = Crc::new();
    checksum.update(bytes);
    !checksum.sum()
}

fn put_words(out: &mut Vec<u8>, words: &[u32]) {
    out.extend(words.iter().flat_map(|value| value.to_le_bytes()));
}

fn wire_buffer(size: usize) -> Result<Vec<u8>, Error> {
    file_size(size)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size)
        .map_err(|_| Error::LimitExceeded)?;
    Ok(bytes)
}

// MS-PATCH LZX DELTA. Each envelope block starts a fresh window and has
// exactly one chunk. Literal blocks carry an aligned type-3 block, R0..R2
// initialized to one, and a pad byte for an odd number of literals.
fn literal_header(size: usize) -> [u8; 18] {
    let mut header = [0; 18];
    let chunk = 16 + size.next_multiple_of(2);
    header[..2].copy_from_slice(&(chunk as u16).to_le_bytes());
    let bits = 0x3000_0000 | ((size as u32) << 4);
    header[2..4].copy_from_slice(&((bits >> 16) as u16).to_le_bytes());
    header[4..6].copy_from_slice(&(bits as u16).to_le_bytes());
    for offset in header[6..].as_chunks_mut::<4>().0 {
        offset[0] = 1;
    }
    header
}

// One verbatim block reproducing an unchanged 32 KiB reference frame.
// Its bitstream is independent of the reference bytes. Keeping a single
// canonical stream also lets the decoder reject unsupported Huffman tables.
static COPY_FRAME: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
    let mut frame = vec![0, 0];
    let mut pending = 0_u16;
    let mut used = 0;
    let mut write = |value: usize, count: usize| {
        for shift in (0..count).rev() {
            pending = (pending << 1) | ((value >> shift) & 1) as u16;
            used += 1;
            if used == 16 {
                frame.extend(pending.to_le_bytes());
                used = 0;
            }
        }
    };
    write(0, 1); // no E8 translation
    write(1, 3); // verbatim
    write(FRAME_BYTES, 24);
    // The 17-bit delta window has 34 position slots. Only two main
    // symbols have length one: length 8 with R0, and length 8 with slot 30.
    // Each pretree encodes zero (unchanged) and 16 (0 - 16 mod 17 = 1).
    for (count, matches) in [(256, false), (34 * 8, true), (249, false)] {
        for symbol in 0..20 {
            write(usize::from(matches!(symbol, 0 | 16)), 4);
        }
        for symbol in 0..count {
            write(usize::from(matches && matches!(symbol, 6 | 246)), 1);
        }
    }
    write(1, 1);
    write(2, 14); // slot 30 base + 2 - 2 = 32768
    for _ in 1..FRAME_BYTES / 8 {
        write(0, 1); // repeat at the same offset
    }
    if used != 0 {
        frame.extend((pending << (16 - used)).to_le_bytes());
    }
    let size = (frame.len() - 2) as u16;
    frame[..2].copy_from_slice(&size.to_le_bytes());
    frame
});

/// Wire files for a single revision. The caller retains the decoded OAL
/// under the same tenant, policy, list ID and sequence for the next update.
pub struct GeneratedRevision {
    pub revision: Revision,
    pub full: Vec<u8>,
    pub diff: Option<Vec<u8>>,
}

fn check_base(
    principal: DirectoryPrincipal,
    id: &str,
    seq: u32,
    base: CachedBook<'_>,
) -> Result<(), Error> {
    if principal.scope() != Some(base.scope) || base.oal_id != id {
        return Err(Error::WrongPolicy);
    }
    if base.revision.seq == 0 || base.revision.seq.checked_add(1) != Some(seq) {
        return Err(Error::InvalidSequence);
    }
    parse_full_header(base.bytes)?;
    if base.revision.size as usize != base.bytes.len() || base.revision.crc != crc(base.bytes) {
        return Err(Error::BrokenChain);
    }
    Ok(())
}

/// Encode an already filtered, decoded OAL from the live directory snapshot.
/// The first publication has no parent. A retained parent must be the
/// immediate predecessor in the same authenticated OAL.
pub fn generate_revision(
    principal: DirectoryPrincipal,
    id: &str,
    seq: u32,
    decoded: &[u8],
    base: Option<CachedBook<'_>>,
) -> Result<GeneratedRevision, Error> {
    principal.scope().ok_or(Error::WrongPolicy)?;
    if let Some(parent) = base {
        check_base(principal, id, seq, parent)?;
    }
    if seq == 0 {
        return Err(Error::InvalidSequence);
    }
    escape(id)?;
    parse_full_header(decoded)?;
    let size = decoded.len() as u32;
    let revision = Revision {
        seq,
        size,
        crc: crc(decoded),
    };
    // Preflight both wire sizes, including overhead, before allocating either
    // file. The decoded file limit bounds this to at most 4096 frames.
    let source = base.map_or(&[][..], |parent| parent.bytes);
    let frames: Vec<_> = decoded
        .chunks(FRAME_BYTES)
        .zip(source.chunks(FRAME_BYTES).chain(std::iter::repeat(&[][..])))
        .map(|(target, reference)| {
            let copy = target.len() == FRAME_BYTES && target == reference;
            let encoded = if copy {
                COPY_FRAME.len()
            } else {
                18 + target.len().next_multiple_of(2)
            };
            (target, reference.len() as u32, copy, encoded)
        })
        .collect();
    let patch_size = 28
        + frames
            .iter()
            .map(|(_, _, _, encoded)| 16 + encoded)
            .sum::<usize>();
    if base.is_some() {
        file_size(patch_size)?;
    }
    let mut full = wire_buffer(16 + 16 * frames.len() + decoded.len())?;
    put_words(&mut full, &[3, 1, BLOCK_MAX, size]);
    let mut diff = if let Some(parent) = base {
        let mut patch = wire_buffer(patch_size)?;
        put_words(
            &mut patch,
            &[
                3,
                2,
                BLOCK_MAX,
                parent.revision.size,
                size,
                parent.revision.crc,
                revision.crc,
            ],
        );
        Some(patch)
    } else {
        None
    };
    for (target, consumed, copy, encoded) in frames {
        let length = target.len() as u32;
        let checksum = crc(target);
        put_words(&mut full, &[0, length, length, checksum]);
        full.extend_from_slice(target);
        if let Some(patch) = &mut diff {
            put_words(patch, &[encoded as u32, length, consumed, checksum]);
            if copy {
                patch.extend_from_slice(&COPY_FRAME);
            } else {
                patch.extend(literal_header(target.len()));
                patch.extend_from_slice(target);
                if !target.len().is_multiple_of(2) {
                    patch.push(0);
                }
            }
        }
    }
    Ok(GeneratedRevision {
        revision,
        full,
        diff,
    })
}

fn replay(source: Option<&[u8]>, patch: &[u8], output: &mut [u8]) -> Result<u32, Error> {
    let mut consumed = 0;
    let mut written = 0;
    let header = read_diff(patch, |block| {
        let size = block.decoded as usize;
        let next = consumed + block.source as usize;
        let bytes = if size == FRAME_BYTES && block.payload == COPY_FRAME.as_slice() {
            source
                .and_then(|data| data.get(consumed..next))
                .ok_or(Error::BrokenChain)?
        } else {
            if size > FRAME_BYTES || !block.payload.starts_with(&literal_header(size)) {
                return Err(Error::BrokenChain);
            }
            let (data, padding) = block.payload[18..]
                .split_at_checked(size)
                .ok_or(Error::BrokenChain)?;
            if padding != &[0_u8][..size % 2] {
                return Err(Error::BrokenChain);
            }
            data
        };
        if bytes.len() != size || crc(bytes) != block.crc {
            return Err(Error::BrokenChain);
        }
        output
            .get_mut(written..written + size)
            .ok_or(Error::InvalidSize)?
            .copy_from_slice(bytes);
        written += size;
        consumed = next;
        Ok(())
    })?;
    if written != output.len()
        || source.is_some_and(|data| {
            data.len() != header.source_size as usize || crc(data) != header.source_crc
        })
        || crc(output) != header.target_crc
    {
        return Err(Error::BrokenChain);
    }
    parse_full_header(output)?;
    Ok(header.target_crc)
}

/// Decoder for VerifiedManifest::verify_incremental. As with that API,
/// discard the entire staging buffer on failure.
pub fn apply_diff(source: &[u8], patch: &[u8], output: &mut [u8]) -> Option<(usize, u32)> {
    parse_full_header(source).ok()?;
    let checksum = replay(Some(source), patch, output).ok()?;
    Some((output.len(), checksum))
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

// Match the HTTP basename and wire manifest checks for both Full and Diff.
// Fold case for reserved names and duplicates, preserving the original in XML.
fn filename_key(name: &str) -> Result<String, Error> {
    if name.is_empty()
        || name.len() > 255
        || name.starts_with('.')
        || name.ends_with('.')
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.&'".contains(&b))
    {
        return Err(Error::InvalidFileName);
    }
    let key = name.to_ascii_lowercase();
    let stem = key.split_once('.').map_or(key.as_str(), |(stem, _)| stem);
    if key == "oab.xml"
        || matches!(
            stem.as_bytes(),
            b"con"
                | b"prn"
                | b"aux"
                | b"nul"
                | [b'c', b'o', b'm', b'0'..=b'9']
                | [b'l', b'p', b't', b'0'..=b'9']
        )
    {
        return Err(Error::InvalidFileName);
    }
    Ok(key)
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
    manifest(authorized_abp, list, None)
}

/// Bind the first patch to the retained source. Required when it contains
/// any reference copies. The caller selects the list from the same tenant.
pub fn build_manifest_from(
    principal: DirectoryPrincipal,
    list: &AddressList<'_>,
    base: CachedBook<'_>,
) -> Result<String, Error> {
    let scope = principal.scope().ok_or(Error::WrongPolicy)?;
    manifest(scope.abp_id, list, Some((principal, base)))
}

fn manifest(
    authorized_abp: i64,
    list: &AddressList<'_>,
    retained: Option<(DirectoryPrincipal, CachedBook<'_>)>,
) -> Result<String, Error> {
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
        if !names.insert(filename_key(file.filename)?) {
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
    if let Some((principal, base)) = retained {
        let first = list.diffs.first().ok_or(Error::InvalidSequence)?;
        check_base(principal, list.id, first.seq, base)?;
    }
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<OAB>\n  <OAL id=\"{}\" dn=\"{}\" name=\"{}\">\n",
        escape(list.id)?, escape(list.dn)?, escape(list.name)?
    );
    let full = read_full(list.full.bytes, |block| {
        if block.stored && crc(block.payload) != block.crc {
            return Err(Error::BrokenChain);
        }
        Ok(())
    })?;
    let sizes = verify_chain(list, full, retained.map(|(_, base)| base))?;
    append_download(&mut xml, "Full", &list.full, full.target_size)?;
    for (diff, size) in list.diffs.iter().zip(sizes) {
        append_download(&mut xml, "Diff", diff, size)?;
    }
    xml.push_str("  </OAL>\n</OAB>\n");
    Ok(xml)
}

fn verify_chain(
    list: &AddressList<'_>,
    full: LzxHeader,
    retained: Option<CachedBook<'_>>,
) -> Result<Vec<u32>, Error> {
    if list.diffs.is_empty() {
        return Ok(Vec::new());
    }
    let mut previous = retained.map(|base| (base.revision.size, base.revision.crc));
    let mut sizes = Vec::with_capacity(list.diffs.len());
    let mut remaining = MAX_FILE_BYTES;
    for diff in list.diffs {
        let patch = read_diff(diff.bytes, |block| {
            // Reject impossible frame sizes before reserving the target.
            let size = block.decoded as usize;
            let literal =
                size <= FRAME_BYTES && block.payload.len() == 18 + size.next_multiple_of(2);
            let copy = previous.is_some()
                && size == FRAME_BYTES
                && block.source as usize == FRAME_BYTES
                && block.payload == COPY_FRAME.as_slice();
            if !literal && !copy {
                return Err(Error::BrokenChain);
            }
            Ok(())
        })?;
        if previous.is_some_and(|end| end != (patch.source_size, patch.source_crc)) {
            return Err(Error::BrokenChain);
        }
        previous = Some((patch.target_size, patch.target_crc));
        remaining = remaining
            .checked_sub(patch.target_size)
            .ok_or(Error::BrokenChain)?;
        sizes.push(patch.target_size);
    }
    if sizes.last() != Some(&full.target_size) {
        return Err(Error::BrokenChain);
    }
    // All envelopes and the aggregate replay budget are checked before
    // allocation. Without a retained base only a literal first patch
    // can determine the first target unambiguously.
    let mut staged: Option<Vec<u8>> = None;
    for (diff, &size) in list.diffs.iter().zip(&sizes) {
        let size = size as usize;
        let source = staged
            .as_deref()
            .or_else(|| retained.map(|base| base.bytes));
        let mut output = wire_buffer(size)?;
        output.resize(size, 0);
        replay(source, diff.bytes, &mut output).map_err(|_| Error::BrokenChain)?;
        staged = Some(output);
    }
    let mut target = staged.as_deref().ok_or(Error::BrokenChain)?;
    read_full(list.full.bytes, |block| {
        if !block.stored {
            return Err(Error::BrokenChain);
        }
        target = target
            .strip_prefix(block.payload)
            .ok_or(Error::BrokenChain)?;
        Ok(())
    })?;
    if !target.is_empty() {
        return Err(Error::BrokenChain);
    }
    Ok(sizes)
}

#[cfg(test)]
mod tests {
    use super::*;

    use setjoin_http_wire::{oab_binpatch::Scope, oab_manifest_verifier::verify_manifest};

    const SCOPE: Scope = Scope {
        tenant_id: 5,
        abp_id: 7,
    };
    const ACTIVE: DirectoryPrincipal = DirectoryPrincipal::Active(SCOPE);
    const FULL: [u32; 12] = [3, 1, 32, 16, 0, 16, 16, 858501521, 32, 7, 1, 4];
    // Deliberately opaque payload for envelope-only checks.
    const DIFF: [u32; 12] = [3, 2, 32, 12, 16, 11, 22, 4, 16, 12, 0, 42];

    fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    fn cached(seq: u32, bytes: &[u8]) -> CachedBook<'_> {
        CachedBook {
            scope: SCOPE,
            oal_id: "abc",
            revision: Revision {
                seq,
                size: bytes.len() as u32,
                crc: crc(bytes),
            },
            bytes,
        }
    }

    fn literal_diff() -> Vec<u8> {
        // [32, 6, 0] -> [32, 7, 1, 4], independent of the encoder.
        let mut result = words(&[
            3, 2, 64, 12, 16, 1517612015, 858501521, 34, 16, 12, 858501521,
        ]);
        result.extend([32, 0, 0, 48, 0, 1]);
        result.extend(words(&[1, 1, 1, 32, 7, 1, 4]));
        result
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
        let diff = literal_diff();
        let files = [download("a&b.binpatch", &diff)];
        let xml = build_manifest(7, &list(&full, &files)).unwrap();
        assert_eq!(xml, concat!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<OAB>\n",
            "  <OAL id=\"abc\" dn=\"/o=A&amp;B\" name=\"Team &lt;&apos;&quot;研发&quot;&gt;&#x9;&#xA;&#xD;\">\n",
            "    <Full seq=\"3\" ver=\"32\" size=\"48\" uncompressedsize=\"16\" ",
            "SHA=\"2E988BF067EADB09027517702BE897DCC54932937C1AA0A2805441593E30B863\">full.lzx</Full>\n",
            "    <Diff seq=\"3\" ver=\"32\" size=\"78\" uncompressedsize=\"16\" ",
            "SHA=\"05BD52B68F9BEFAE49B98F981E7CD0B194898937A9C3E1F667265FCE8308DABE\">a&amp;b.binpatch</Diff>\n",
            "  </OAL>\n</OAB>\n"
        ));
    }

    #[test]
    fn publication_rejects_bad_stored_crc_even_on_full_only_retry() {
        let mut full = FULL;
        full[7] = 0;
        let bytes = words(&full);
        let patch = literal_diff();
        let diffs = [download("3.binpatch", &patch)];
        assert!(parse_lzx_header(&bytes).is_ok());
        assert_eq!(
            build_manifest(7, &list(&bytes, &diffs)),
            Err(Error::BrokenChain)
        );
        assert_eq!(
            build_manifest(7, &list(&bytes, &[])),
            Err(Error::BrokenChain)
        );
    }

    #[test]
    fn full_only_checks_stored_blocks_after_the_decoded_header() {
        let mut decoded = words(&[32, 7, 0]);
        decoded.resize(FRAME_BYTES + 1, 0);
        let mut full = generate_revision(ACTIVE, "abc", 3, &decoded, None)
            .unwrap()
            .full;
        assert!(build_manifest(7, &list(&full, &[])).is_ok());
        *full.last_mut().unwrap() ^= 1;
        assert_eq!(
            build_manifest(7, &list(&full, &[])),
            Err(Error::BrokenChain)
        );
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
    fn compressed_full_block_must_fit_an_lzx_header() {
        for encoded in 1..=3 {
            let mut bytes = words(&[3, 1, 32, 12, 1, encoded, 12, 0]);
            bytes.resize(bytes.len() + encoded as usize, 0);
            assert_eq!(parse_lzx_header(&bytes), Err(Error::InvalidBlock));
            assert_eq!(
                build_manifest(7, &list(&bytes, &[])),
                Err(Error::InvalidBlock)
            );
        }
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
    fn full_and_diff_names_follow_the_wire_manifest_rules() {
        let full = words(&FULL);
        let patch = literal_diff();
        for name in [
            "a..b",
            "oab.xml",
            "OaB.XML",
            "CON.lzx",
            "prn",
            "Aux.v4.lzx",
            "NUL",
            "com0",
            "Com9.binpatch",
            "LPT0.lzx",
            "lpt9",
        ] {
            let mut book = list(&full, &[]);
            book.full.filename = name;
            assert_eq!(
                build_manifest(7, &book),
                Err(Error::InvalidFileName),
                "{name}"
            );
            let diffs = [download(name, &patch)];
            assert_eq!(
                build_manifest(7, &list(&full, &diffs)),
                Err(Error::InvalidFileName),
                "{name}"
            );
        }
        let diffs = [download("Com10.binpatch", &patch)];
        let mut book = list(&full, &diffs);
        book.full.filename = "Console.v4.lzx";
        let xml = build_manifest(7, &book).unwrap();
        assert!(verify_manifest(xml.as_bytes(), SCOPE, ACTIVE).is_ok());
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
    fn generation_binds_the_retained_revision_and_scope() {
        let parent = words(&[32, 6, 0]);
        let target = words(&[32, 7, 1, 4]);
        let initial = generate_revision(ACTIVE, "abc", 2, &parent, None).unwrap();
        let base = cached(2, &parent);
        assert_eq!(initial.revision, base.revision);
        assert!(initial.diff.is_none());
        let next = generate_revision(ACTIVE, "abc", 3, &target, Some(base)).unwrap();
        assert_eq!(&next.full[12..], &words(&FULL)[12..]);
        assert_eq!(&next.diff.unwrap()[12..], &literal_diff()[12..]);
        for principal in [
            DirectoryPrincipal::Revoked,
            DirectoryPrincipal::Disabled,
            DirectoryPrincipal::Active(Scope {
                tenant_id: 8,
                ..SCOPE
            }),
            DirectoryPrincipal::Active(Scope { abp_id: 8, ..SCOPE }),
        ] {
            assert_eq!(
                generate_revision(principal, "abc", 3, &[], Some(base)).err(),
                Some(Error::WrongPolicy)
            );
        }
        assert_eq!(
            generate_revision(ACTIVE, "other", 3, &[], Some(base)).err(),
            Some(Error::WrongPolicy)
        );
        assert_eq!(
            generate_revision(ACTIVE, "abc", 4, &target, Some(base)).err(),
            Some(Error::InvalidSequence)
        );
        let stale = CachedBook {
            bytes: &target,
            ..base
        };
        assert_eq!(
            generate_revision(ACTIVE, "abc", 3, &target, Some(stale)).err(),
            Some(Error::BrokenChain)
        );
    }

    #[test]
    fn reference_frame_requires_the_real_parent_and_replays_with_an_odd_tail() {
        // Pin the bitstream separately from replay's canonical-frame check.
        assert_eq!(
            format!("{:X}", Sha256::digest(COPY_FRAME.as_slice())),
            "3578435450A7B9F8F2C497AF4DB3A1EDD6B8605DDB4D64508315805F38255A87"
        );
        let mut parent = words(&[32, 6, 0]);
        parent.resize(2 * FRAME_BYTES, 17);
        let mut target = parent.clone();
        target[4] = 7;
        target.push(31);
        let base = cached(2, &parent);
        let next = generate_revision(ACTIVE, "abc", 3, &target, Some(base)).unwrap();
        let patch = next.diff.unwrap();
        assert!(patch.len() < next.full.len());
        let mut decoded = vec![0; target.len()];
        assert_eq!(
            apply_diff(&parent, &patch, &mut decoded),
            Some((target.len(), next.revision.crc))
        );
        assert_eq!(decoded, target);
        let files = [download("3.binpatch", &patch)];
        let book = list(&next.full, &files);
        assert_eq!(build_manifest(7, &book), Err(Error::BrokenChain));
        assert!(build_manifest_from(ACTIVE, &book, base).is_ok());
        let mut wrong = parent.clone();
        wrong[FRAME_BYTES] ^= 1;
        assert_eq!(apply_diff(&wrong, &patch, &mut decoded), None);
        assert_eq!(
            build_manifest_from(ACTIVE, &book, cached(2, &wrong)),
            Err(Error::BrokenChain)
        );
        assert_eq!(apply_diff(&parent, &patch, &mut decoded[1..]), None);
    }

    #[test]
    fn manifest_rejects_a_different_same_size_target_and_damaged_frames() {
        let full = words(&FULL);
        let other = generate_revision(ACTIVE, "abc", 3, &words(&[32, 8, 1, 4]), None).unwrap();
        let patch = literal_diff();
        let files = [download("3.binpatch", &patch)];
        assert_eq!(
            build_manifest(7, &list(&other.full, &files)),
            Err(Error::BrokenChain)
        );
        for offset in [24, 40, 44, 66] {
            let mut corrupt = patch.clone();
            corrupt[offset] ^= 1;
            assert!(parse_diff_header(&corrupt).is_ok());
            let files = [download("3.binpatch", &corrupt)];
            assert_eq!(
                build_manifest(7, &list(&full, &files)),
                Err(Error::BrokenChain)
            );
        }
        let mut split = words(&[
            3,
            1,
            12,
            16,
            0,
            4,
            4,
            crc(&full[32..36]),
            32,
            0,
            12,
            12,
            crc(&full[36..]),
            7,
            1,
            4,
        ]);
        assert!(build_manifest(7, &list(&split, &files)).is_ok());
        split[36] = 1;
        assert!(parse_lzx_header(&split).is_ok());
        assert_eq!(
            build_manifest(7, &list(&split, &files)),
            Err(Error::BrokenChain)
        );
    }

    #[test]
    fn diffs_must_form_one_contiguous_chain_to_current_full() {
        let full = words(&FULL);
        let parent = words(&[32, 5, 0]);
        let first = generate_revision(
            ACTIVE,
            "abc",
            2,
            &words(&[32, 6, 0]),
            Some(cached(1, &parent)),
        )
        .unwrap()
        .diff
        .unwrap();
        let last = literal_diff();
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

        let mut mismatch = last.clone();
        mismatch[20] ^= 1;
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
