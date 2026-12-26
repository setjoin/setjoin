//! In-memory Git PACK and index v2 verification. The repository supplies its
//! object format because neither header identifies the hash algorithm.
//!
//! Verification covers the envelopes, checksums, record boundaries and delta
//! graph of a self-contained pack. Compressed streams remain opaque. Only
//! `VerifiedObject::blob_descriptor` binds an indexed ID to resolved bytes.
//! This reader caps each pack at 65,536 objects and applies Drive's 100 MiB
//! limit to each declared record size and resolved blob. Storage and
//! authorization stay with the caller.
#![forbid(unsafe_code)]

use crate::git_version_graph::{blob_oid, Oid};
use crate::lfs_pointer::{LfsPointer, MAX_OBJECT_BYTES};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const MAX_OBJECTS: u32 = 65_536;
pub const MAX_DELTA_DEPTH: u8 = 50;
const PACK_HEADER_LEN: u64 = 12;
const LARGE_OFFSET: u32 = 1 << 31;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackError {
    Truncated,
    InvalidMagic,
    UnsupportedVersion,
    ObjectLimit,
    InvalidFanout,
    UnsortedIds,
    InvalidOffset,
    ChecksumMismatch,
    CountMismatch,
    InvalidObject,
    MissingBase,
    DeltaDepthExceeded,
    NotBlob,
    ContentMismatch,
    Overflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackHeader {
    pub version: u32,
    pub object_count: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct IndexHeader {
    pub version: u32,
    pub fanout: [u32; 256],
    pub object_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectFormat {
    Sha1,
    Sha256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObjectId {
    Sha1([u8; 20]),
    Sha256(Oid),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexEntry {
    pub oid: ObjectId,
    pub crc32: u32,
    pub offset: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PackIndex {
    pub header: IndexHeader,
    /// Indexed by byte offset in the pack, independent of OID order on disk.
    pub entries: BTreeMap<u64, IndexEntry>,
    pub pack_checksum: ObjectId,
}

fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Result<&'a [u8], PackError> {
    let (head, tail) = bytes.split_at_checked(len).ok_or(PackError::Truncated)?;
    *bytes = tail;
    Ok(head)
}

fn read<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], PackError> {
    take(bytes, N)?.try_into().map_err(|_| PackError::Truncated)
}

fn word(bytes: &mut &[u8]) -> Result<u32, PackError> {
    Ok(u32::from_be_bytes(read(bytes)?))
}

fn version(bytes: &mut &[u8], magic: [u8; 4]) -> Result<u32, PackError> {
    if read::<4>(bytes)? != magic {
        return Err(PackError::InvalidMagic);
    }
    match word(bytes)? {
        2 => Ok(2),
        _ => Err(PackError::UnsupportedVersion),
    }
}

/// Read just the 12-byte prefix, allowing a caller to reject large counts early.
pub fn parse_pack_header(mut pack: &[u8]) -> Result<PackHeader, PackError> {
    let version = version(&mut pack, *b"PACK")?;
    let object_count = word(&mut pack)?;
    if object_count > MAX_OBJECTS {
        return Err(PackError::ObjectLimit);
    }
    Ok(PackHeader {
        version,
        object_count,
    })
}

fn index_header(bytes: &mut &[u8]) -> Result<IndexHeader, PackError> {
    let version = version(bytes, [0xff, 0x74, 0x4f, 0x63])?;
    let mut fanout = [0; 256];
    let mut object_count = 0;
    for end in &mut fanout {
        *end = word(bytes)?;
        if *end < object_count {
            return Err(PackError::InvalidFanout);
        }
        if *end > MAX_OBJECTS {
            return Err(PackError::ObjectLimit);
        }
        object_count = *end;
    }
    Ok(IndexHeader {
        version,
        fanout,
        object_count,
    })
}

/// Read the index prefix and all 256 cumulative counts, without requiring the tables.
pub fn parse_index_header(mut index: &[u8]) -> Result<IndexHeader, PackError> {
    index_header(&mut index)
}

impl ObjectFormat {
    fn width(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    fn read_id(self, bytes: &mut &[u8]) -> Result<ObjectId, PackError> {
        Ok(match self {
            Self::Sha1 => ObjectId::Sha1(read(bytes)?),
            Self::Sha256 => ObjectId::Sha256(Oid(read(bytes)?)),
        })
    }

    fn checksum(self, bytes: &[u8]) -> Result<ObjectId, PackError> {
        Ok(match self {
            Self::Sha1 => ObjectId::Sha1(sha1(&[], bytes)?),
            Self::Sha256 => ObjectId::Sha256(Oid(Sha256::digest(bytes).into())),
        })
    }
}

fn split_trailer(bytes: &[u8], format: ObjectFormat) -> Result<(&[u8], ObjectId), PackError> {
    let end = bytes
        .len()
        .checked_sub(format.width())
        .ok_or(PackError::Truncated)?;
    let (body, mut trailer) = bytes.split_at_checked(end).ok_or(PackError::Truncated)?;
    Ok((body, format.read_id(&mut trailer)?))
}

fn table<'a>(bytes: &mut &'a [u8], count: usize, width: usize) -> Result<&'a [u8], PackError> {
    take(bytes, count.checked_mul(width).ok_or(PackError::Overflow)?)
}

fn resolve_offset(raw: u32, large: &[u8]) -> Result<u64, PackError> {
    let offset = if raw & LARGE_OFFSET == 0 {
        u64::from(raw)
    } else {
        let slot = usize::try_from(raw & !LARGE_OFFSET).map_err(|_| PackError::Overflow)?;
        let start = slot.checked_mul(8).ok_or(PackError::Overflow)?;
        let mut bytes = large.get(start..).ok_or(PackError::InvalidOffset)?;
        u64::from_be_bytes(read(&mut bytes).map_err(|_| PackError::InvalidOffset)?)
    };
    if offset < PACK_HEADER_LEN {
        return Err(PackError::InvalidOffset);
    }
    Ok(offset)
}

/// Verify an entire index including its trailer. Absolute upper bounds on
/// offsets and the embedded pack checksum are checked by verify_pack_index.
pub fn parse_index(index: &[u8], format: ObjectFormat) -> Result<PackIndex, PackError> {
    let (body, checksum) = split_trailer(index, format)?;
    let (mut tables, pack_checksum) = split_trailer(body, format)?;
    let header = index_header(&mut tables)?;
    let count = usize::try_from(header.object_count).map_err(|_| PackError::Overflow)?;
    let mut ids = table(&mut tables, count, format.width())?;
    let mut crcs = table(&mut tables, count, 4)?;
    let mut offsets = table(&mut tables, count, 4)?;
    let large_count = offsets
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|raw| u32::from_be_bytes(**raw) & LARGE_OFFSET != 0)
        .count();
    let large = table(&mut tables, large_count, 8)?;
    if !tables.is_empty() {
        return Err(PackError::InvalidOffset);
    }
    if format.checksum(body)? != checksum {
        return Err(PackError::ChecksumMismatch);
    }

    let mut entries = BTreeMap::new();
    let mut previous = None;
    let mut start = 0;
    for (bucket, &end) in header.fanout.iter().enumerate() {
        for _ in start..end {
            if ids.first().copied().map(usize::from) != Some(bucket) {
                return Err(PackError::InvalidFanout);
            }
            let oid = format.read_id(&mut ids)?;
            if previous.is_some_and(|id| id >= oid) {
                return Err(PackError::UnsortedIds);
            }
            previous = Some(oid);
            let crc32 = word(&mut crcs)?;
            let offset = resolve_offset(word(&mut offsets)?, large)?;
            // Duplicate large-table references also resolve to duplicate offsets.
            if entries
                .insert(offset, IndexEntry { oid, crc32, offset })
                .is_some()
            {
                return Err(PackError::InvalidOffset);
            }
        }
        start = end;
    }
    Ok(PackIndex {
        header,
        entries,
        pack_checksum,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    Commit,
    Tree,
    Blob,
    Tag,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Whole(ObjectKind),
    Delta(ObjectId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedObject {
    entry: IndexEntry,
    kind: ObjectKind,
    depth: u8,
    declared_size: u64,
}

impl VerifiedObject {
    pub fn entry(&self) -> &IndexEntry {
        &self.entry
    }

    pub fn kind(&self) -> ObjectKind {
        self.kind
    }

    pub fn delta_depth(&self) -> u8 {
        self.depth
    }

    /// Supply an already resolved Git blob. Git hashes "blob <len>\0" plus
    /// content. SeaweedFS/S3 uses the bare SHA-256 of just the content.
    pub fn blob_descriptor(&self, content: &[u8]) -> Result<LfsPointer, PackError> {
        if self.kind != ObjectKind::Blob {
            return Err(PackError::NotBlob);
        }
        let size = u64::try_from(content.len()).map_err(|_| PackError::Overflow)?;
        if size > MAX_OBJECT_BYTES {
            return Err(PackError::ObjectLimit);
        }
        // For a delta the size in the record describes the instructions.
        if self.depth == 0 && size != self.declared_size {
            return Err(PackError::ContentMismatch);
        }
        let actual = match self.entry.oid {
            ObjectId::Sha1(_) => {
                ObjectId::Sha1(sha1(format!("blob {size}\0").as_bytes(), content)?)
            }
            ObjectId::Sha256(_) => ObjectId::Sha256(blob_oid(content)),
        };
        if actual != self.entry.oid {
            return Err(PackError::ContentMismatch);
        }
        LfsPointer::new(&format!("{:x}", Sha256::digest(content)), size)
            .map_err(|_| PackError::ContentMismatch)
    }
}

fn object_header(bytes: &mut &[u8]) -> Result<(u8, u64), PackError> {
    let [mut byte] = read(bytes)?;
    let kind = (byte >> 4) & 7;
    let mut size = u64::from(byte & 15);
    let mut scale = 16_u64;
    while byte & 0x80 != 0 {
        [byte] = read(bytes)?;
        let part = u64::from(byte & 0x7f)
            .checked_mul(scale)
            .ok_or(PackError::Overflow)?;
        size = size.checked_add(part).ok_or(PackError::Overflow)?;
        if byte & 0x80 != 0 {
            scale = scale.checked_mul(128).ok_or(PackError::Overflow)?;
        }
    }
    if size > MAX_OBJECT_BYTES {
        return Err(PackError::ObjectLimit);
    }
    Ok((kind, size))
}

// Unlike the size field, Git OFS_DELTA uses biased, big-endian base 128.
fn base_offset(bytes: &mut &[u8], offset: u64) -> Result<u64, PackError> {
    let [mut byte] = read(bytes)?;
    let mut distance = u64::from(byte & 0x7f);
    while byte & 0x80 != 0 {
        [byte] = read(bytes)?;
        distance = distance
            .checked_add(1)
            .and_then(|v| v.checked_mul(128))
            .and_then(|v| v.checked_add(u64::from(byte & 0x7f)))
            .ok_or(PackError::Overflow)?;
    }
    if distance == 0 {
        return Err(PackError::InvalidOffset);
    }
    offset.checked_sub(distance).ok_or(PackError::InvalidOffset)
}

fn record(
    mut bytes: &[u8],
    entry: &IndexEntry,
    index: &PackIndex,
    format: ObjectFormat,
) -> Result<(Source, u64), PackError> {
    if crc32(bytes) != entry.crc32 {
        return Err(PackError::ChecksumMismatch);
    }
    let (kind, size) = object_header(&mut bytes)?;
    let source = match kind {
        1 => Source::Whole(ObjectKind::Commit),
        2 => Source::Whole(ObjectKind::Tree),
        3 => Source::Whole(ObjectKind::Blob),
        4 => Source::Whole(ObjectKind::Tag),
        6 => {
            let base = base_offset(&mut bytes, entry.offset)?;
            Source::Delta(index.entries.get(&base).ok_or(PackError::MissingBase)?.oid)
        }
        7 => Source::Delta(format.read_id(&mut bytes)?),
        _ => return Err(PackError::InvalidObject),
    };
    // Require a zlib header with deflate, no dictionary, and room for a
    // minimal deflate block and Adler-32. No payload is ever expanded.
    let [cmf, flags] = read(&mut bytes)?;
    if bytes.len() < 6
        || cmf & 15 != 8
        || cmf >> 4 > 7
        || flags & 0x20 != 0
        || !u16::from_be_bytes([cmf, flags]).is_multiple_of(31)
    {
        return Err(PackError::InvalidObject);
    }
    Ok((source, size))
}

/// Check both files together. Thin packs, cycles and chains over 50 edges
/// are rejected. REF_DELTA may point forward in pack order.
pub fn verify_pack_index(
    pack: &[u8],
    index: &[u8],
    format: ObjectFormat,
) -> Result<BTreeMap<ObjectId, VerifiedObject>, PackError> {
    let header = parse_pack_header(pack)?;
    let index = parse_index(index, format)?;
    if header.object_count != index.header.object_count {
        return Err(PackError::CountMismatch);
    }
    let (body, checksum) = split_trailer(pack, format)?;
    if checksum != index.pack_checksum || format.checksum(body)? != checksum {
        return Err(PackError::ChecksumMismatch);
    }

    // Walk backwards so the next offset (or the trailer) bounds every read.
    let mut end = body.len();
    let mut records = BTreeMap::new();
    for entry in index.entries.values().rev() {
        let start = usize::try_from(entry.offset).map_err(|_| PackError::InvalidOffset)?;
        let bytes = body
            .get(start..end)
            .filter(|span| !span.is_empty())
            .ok_or(PackError::InvalidOffset)?;
        let (source, size) = record(bytes, entry, &index, format)?;
        records.insert(entry.oid, (source, size));
        end = start;
    }
    if u64::try_from(end) != Ok(PACK_HEADER_LEN) {
        return Err(PackError::InvalidOffset);
    }

    let mut verified = BTreeMap::new();
    for entry in index.entries.into_values() {
        let &(mut source, declared_size) = records.get(&entry.oid).ok_or(PackError::MissingBase)?;
        let mut depth = 0_u8;
        let kind = loop {
            match source {
                Source::Whole(kind) => break kind,
                Source::Delta(base) => {
                    if depth >= MAX_DELTA_DEPTH {
                        return Err(PackError::DeltaDepthExceeded);
                    }
                    depth = depth.checked_add(1).ok_or(PackError::Overflow)?;
                    source = records.get(&base).ok_or(PackError::MissingBase)?.0;
                }
            }
        };
        verified.insert(
            entry.oid,
            VerifiedObject {
                entry,
                kind,
                depth,
                declared_size,
            },
        );
    }
    Ok(verified)
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 0 {
                crc >> 1
            } else {
                (crc >> 1) ^ 0xedb8_8320
            };
        }
    }
    !crc
}

// SHA-1 is needed only for legacy Git format interoperability. It never
// supplies a storage key. Feed the optional Git header without copying a blob.
fn sha1(prefix: &[u8], data: &[u8]) -> Result<[u8; 20], PackError> {
    let len = prefix
        .len()
        .checked_add(data.len())
        .ok_or(PackError::Overflow)?;
    let bits = u64::try_from(len)
        .ok()
        .and_then(|n| n.checked_mul(8))
        .ok_or(PackError::Overflow)?;
    // One marker byte and the eight-byte bit length must fit after the data.
    let padded = len.checked_add(9).ok_or(PackError::Overflow)?;
    let blocks = padded.div_ceil(64);
    let zeros = blocks
        .checked_mul(64)
        .and_then(|n| n.checked_sub(padded))
        .ok_or(PackError::Overflow)?;
    let mut bytes = prefix
        .iter()
        .chain(data)
        .copied()
        .chain([0x80])
        .chain(std::iter::repeat_n(0, zeros))
        .chain(bits.to_be_bytes());
    let mut state = [
        0x6745_2301_u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    for _ in 0..blocks {
        let mut schedule = [0_u32; 16];
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for round in 0..80 {
            let w = if round < 16 {
                let mut buf = [0; 4];
                for byte in &mut buf {
                    *byte = bytes.next().ok_or(PackError::Truncated)?;
                }
                u32::from_be_bytes(buf)
            } else {
                // All four taps are fixed positions in the 16-word window.
                (schedule[13] ^ schedule[8] ^ schedule[2] ^ schedule[0]).rotate_left(1)
            };
            schedule.rotate_left(1);
            schedule[15] = w;
            let (f, k) = match round {
                0..20 => ((b & c) | (!b & d), 0x5a82_7999),
                20..40 => (b ^ c ^ d, 0x6ed9_eba1),
                40..60 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            // The SHA-1 compression function uses arithmetic modulo 2^32.
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w);
            [a, b, c, d, e] = [next, a, b.rotate_left(30), c, d];
        }
        for (value, delta) in state.iter_mut().zip([a, b, c, d, e]) {
            *value = value.wrapping_add(delta);
        }
    }
    let mut digest = [0; 20];
    for (out, value) in digest.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *out = value.to_be_bytes();
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ObjectFormat::{Sha1, Sha256 as Git256};

    const TABLES: usize = 8 + 256 * 4;

    fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn git_pack_objects_and_index_pack_for_abc() {
        // Git pack-objects --stdout and index-pack --stdin in both repository
        // formats. Only the repeated fanout words are expanded here.
        for (format, oid, pack_hash, index_hash) in [
            (
                Sha1,
                "f2ba8f84ab5c1bce84a7b441cb1959cfc7093b7f",
                "3c62e0665289735099b51e42dfdeed7c36ebedd8",
                "e7881fa22299da6d639f1f0ef1025d94f0e7897d",
            ),
            (
                Git256,
                "c1cf6e465077930e88dc5136641d402f72a229ddd996f627d60e9639eaba35a6",
                "e6984c5a8bf91e841bf8202dfca82d23f15680184d8bdbf0ac50014ea8216ab7",
                "7946d269c17de03415234eeb48ac2b6664a2002b6ab90bc5963ec71729a75a5d",
            ),
        ] {
            let mut pack = hex("5041434b000000020000000133789c4b4c4a0600024d0127");
            pack.extend(hex(pack_hash));
            let mut idx = hex("ff744f6300000002");
            let id = hex(oid);
            for bucket in 0..=255 {
                idx.extend(u32::from(bucket >= id[0]).to_be_bytes());
            }
            idx.extend(&id);
            idx.extend(hex("fd99282a0000000c"));
            idx.extend(hex(pack_hash));
            idx.extend(hex(index_hash));

            let objects = verify_pack_index(&pack, &idx, format).unwrap();
            let object = objects[&format.read_id(&mut id.as_slice()).unwrap()];
            assert_eq!(object.entry().offset, 12);
            assert_eq!(object.kind(), ObjectKind::Blob);
            assert_eq!(object.delta_depth(), 0);
            let blob = object.blob_descriptor(b"abc").unwrap();
            assert_eq!(blob.size, 3);
            assert_eq!(
                blob.s3_key(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            );
            assert_eq!(
                object.blob_descriptor(b"abd"),
                Err(PackError::ContentMismatch)
            );
            assert_eq!(object.blob_descriptor(b""), Err(PackError::ContentMismatch));
        }
    }

    fn seal(bytes: &mut Vec<u8>) {
        bytes.extend(Sha256::digest(&*bytes));
    }

    fn fixture(records: &[(Oid, Vec<u8>)]) -> (Vec<u8>, Vec<u8>) {
        let mut pack = hex("5041434b00000002");
        pack.extend((records.len() as u32).to_be_bytes());
        let mut entries = Vec::new();
        for (oid, data) in records {
            entries.push((oid.0, crc32(data), pack.len() as u32));
            pack.extend(data);
        }
        entries.sort();
        let mut idx = hex("ff744f6300000002");
        for bucket in 0..=255 {
            let count = entries.iter().filter(|(id, _, _)| id[0] <= bucket).count();
            idx.extend((count as u32).to_be_bytes());
        }
        for (id, _, _) in &entries {
            idx.extend(id);
        }
        for (_, crc, _) in &entries {
            idx.extend(crc.to_be_bytes());
        }
        for (_, _, offset) in &entries {
            idx.extend(offset.to_be_bytes());
        }
        idx.extend(Sha256::digest(&pack));
        seal(&mut pack);
        seal(&mut idx);
        (pack, idx)
    }

    fn empty_blob() -> Vec<u8> {
        hex("30789c030000000001")
    }

    #[test]
    fn headers_limits_empty_pack_and_all_truncations() {
        let (pack, idx) = fixture(&[]);
        assert!(verify_pack_index(&pack, &idx, Git256).unwrap().is_empty());
        assert_eq!(parse_pack_header(&pack[..12]).unwrap().object_count, 0);
        assert_eq!(parse_index_header(&idx[..TABLES]).unwrap().fanout, [0; 256]);
        assert_eq!(parse_pack_header(b"FAIL"), Err(PackError::InvalidMagic));
        assert_eq!(parse_index_header(b"PACK"), Err(PackError::InvalidMagic));
        assert_eq!(
            parse_pack_header(b"PACK\0\0\0\x03"),
            Err(PackError::UnsupportedVersion)
        );
        assert_eq!(
            parse_index_header(b"\xfftOc\0\0\0\x01"),
            Err(PackError::UnsupportedVersion)
        );
        assert_eq!(
            parse_pack_header(b"PACK\0\0\0\x02\xff\xff\xff\xff"),
            Err(PackError::ObjectLimit)
        );
        assert_eq!(
            parse_index_header(b"\xfftOc\0\0\0\x02\xff\xff\xff\xff"),
            Err(PackError::ObjectLimit)
        );
        let (pack, idx) = fixture(&[(blob_oid(b""), empty_blob())]);
        for len in 0..pack.len() {
            assert!(verify_pack_index(&pack[..len], &idx, Git256).is_err());
        }
        for len in 0..idx.len() {
            assert!(parse_index(&idx[..len], Git256).is_err());
        }
        assert!(parse_index(&idx, Sha1).is_err());
    }

    fn change(idx: &[u8], start: usize, replacement: &[u8]) -> Vec<u8> {
        let mut modified = idx[..idx.len() - 32].to_vec();
        modified[start..start + replacement.len()].copy_from_slice(replacement);
        seal(&mut modified);
        modified
    }

    #[test]
    fn checks_bucket_membership_strict_order_and_unique_offsets() {
        let mut second = [1; 32];
        second[31] = 2;
        let (_, idx) = fixture(&[(Oid([1; 32]), empty_blob()), (Oid(second), empty_blob())]);
        for (start, value, error) in [
            (12, 3_u32, PackError::InvalidFanout), // decreases at the next bucket
            (8, 1, PackError::InvalidFanout),      // monotone, wrong bucket
            (TABLES + 60, 0x01010101, PackError::UnsortedIds),
            (TABLES + 60, 0, PackError::UnsortedIds),
            (TABLES + 76, 12, PackError::InvalidOffset),
            (TABLES + 72, 11, PackError::InvalidOffset),
        ] {
            assert_eq!(
                parse_index(&change(&idx, start, &value.to_be_bytes()), Git256),
                Err(error)
            );
        }
    }

    #[test]
    fn large_offsets_use_indirection_and_are_bounded_by_pack_body() {
        let (pack, idx) = fixture(&[(blob_oid(b""), empty_blob())]);
        let at = TABLES + 36;
        let wide = |slot: u32, offset: u64| {
            let mut bytes = idx[..at].to_vec();
            bytes.extend((LARGE_OFFSET | slot).to_be_bytes());
            bytes.extend(offset.to_be_bytes());
            bytes.extend(&idx[at + 4..idx.len() - 32]);
            seal(&mut bytes);
            bytes
        };
        assert!(verify_pack_index(&pack, &wide(0, 12), Git256).is_ok());
        for offset in [(pack.len() - 32) as u64, 1_u64 << 40, u64::MAX] {
            let index = wide(0, offset);
            assert_eq!(
                parse_index(&index, Git256).unwrap().entries[&offset].offset,
                offset
            );
            assert_eq!(
                verify_pack_index(&pack, &index, Git256),
                Err(PackError::InvalidOffset)
            );
        }
        assert_eq!(
            parse_index(&wide(1, 12), Git256),
            Err(PackError::InvalidOffset)
        );
        assert_eq!(
            parse_index(&wide(0x7fff_ffff, 12), Git256),
            Err(PackError::InvalidOffset)
        );
        assert!(parse_index(&change(&idx, at, &LARGE_OFFSET.to_be_bytes()), Git256).is_err());
    }

    #[test]
    fn pack_index_crc_and_count_must_agree() {
        let (pack, idx) = fixture(&[(blob_oid(b""), empty_blob())]);
        let mut damaged = idx.clone();
        damaged[TABLES + 1] ^= 1;
        assert_eq!(
            parse_index(&damaged, Git256),
            Err(PackError::ChecksumMismatch)
        );
        let mut damaged = pack.clone();
        damaged[13] ^= 1;
        assert_eq!(
            verify_pack_index(&damaged, &idx, Git256),
            Err(PackError::ChecksumMismatch)
        );
        for start in [TABLES + 32, TABLES + 40] {
            let wrong = change(&idx, start, &[idx[start] ^ 1]);
            assert_eq!(
                verify_pack_index(&pack, &wrong, Git256),
                Err(PackError::ChecksumMismatch)
            );
        }
        assert_eq!(
            verify_pack_index(&fixture(&[]).0, &idx, Git256),
            Err(PackError::CountMismatch)
        );
    }

    fn reference(base: Oid) -> Vec<u8> {
        let mut record = vec![0x74];
        record.extend(base.0);
        record.extend(hex("789c6364644c0200006f0066")); // insert 'b' over a one-byte base
        record
    }

    #[test]
    fn forward_ref_delta_resolves_type_and_checks_final_content() {
        let a = blob_oid(b"a");
        let b = blob_oid(b"b");
        let (pack, idx) = fixture(&[(b, reference(a)), (a, hex("31789c4b040000620062"))]);
        let objects = verify_pack_index(&pack, &idx, Git256).unwrap();
        let delta = objects[&ObjectId::Sha256(b)];
        assert_eq!(delta.delta_depth(), 1);
        assert!(delta.blob_descriptor(b"b").unwrap().matches_content(b"b"));
        assert_eq!(delta.blob_descriptor(b"a"), Err(PackError::ContentMismatch));

        let (pack, idx) = fixture(&[(a, reference(b))]);
        assert_eq!(
            verify_pack_index(&pack, &idx, Git256),
            Err(PackError::MissingBase)
        );
        let (pack, idx) = fixture(&[(b, reference(a)), (a, reference(b))]);
        assert_eq!(
            verify_pack_index(&pack, &idx, Git256),
            Err(PackError::DeltaDepthExceeded)
        );
        let (pack, idx) = fixture(&[(b, reference(a)), (a, hex("21789c4b040000620062"))]);
        let tree = verify_pack_index(&pack, &idx, Git256).unwrap()[&ObjectId::Sha256(b)];
        assert_eq!(tree.blob_descriptor(b"b"), Err(PackError::NotBlob));
    }

    #[test]
    fn ofs_chain_depth_is_inclusive_and_bounded() {
        let mut records = vec![(Oid([0; 32]), hex("31789c4b040000620062"))];
        for depth in 1..=51 {
            let distance = records.last().unwrap().1.len() as u8;
            let mut delta = vec![0x64, distance];
            delta.extend(hex("789c6364644c0200006f0066"));
            // Synthetic IDs isolate structural checks from blob resolution.
            records.push((Oid([depth; 32]), delta));
        }
        let (pack, idx) = fixture(&records[..51]);
        let objects = verify_pack_index(&pack, &idx, Git256).unwrap();
        assert_eq!(objects[&ObjectId::Sha256(Oid([50; 32]))].delta_depth(), 50);
        let (pack, idx) = fixture(&records);
        assert_eq!(
            verify_pack_index(&pack, &idx, Git256),
            Err(PackError::DeltaDepthExceeded)
        );
    }

    #[test]
    fn malformed_record_headers_fail_without_inflation() {
        assert_eq!(base_offset(&mut &[0x80, 1][..], 141), Ok(12));
        assert_eq!(
            base_offset(&mut &[0xff; 16][..], u64::MAX),
            Err(PackError::Overflow)
        );
        assert_eq!(
            object_header(&mut &[0xff; 16][..]),
            Err(PackError::Overflow)
        );
        assert_eq!(
            object_header(&mut &[0xb0, 0x80, 0x80, 0x80, 4][..]),
            Err(PackError::ObjectLimit)
        );
        for (record, error) in [
            ("6000", PackError::InvalidOffset),
            ("600d", PackError::InvalidOffset),
            ("6001", PackError::MissingBase),
            ("70", PackError::Truncated),
            ("80", PackError::Truncated),
            ("50", PackError::InvalidObject),
            ("300000000000000000", PackError::InvalidObject),
        ] {
            let (pack, idx) = fixture(&[(Oid([0; 32]), hex(record))]);
            assert_eq!(verify_pack_index(&pack, &idx, Git256), Err(error));
        }
    }
}
