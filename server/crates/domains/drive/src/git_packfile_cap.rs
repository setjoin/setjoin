//! Resource admission for one self-contained Drive PACK v2 and its index.
//! Run before applying deltas or publishing objects. The index builder must
//! also bound its own work if it decodes the pack to produce the index.
//! Object identity, delta application and authorization stay with the caller.
#![forbid(unsafe_code)]

use crate::git_pack_index::{verify_pack_index, ObjectFormat, PackError};
use crate::lfs_pointer::MAX_OBJECT_BYTES;
use std::io::{self, Write};

pub const MAX_PACK_BYTES: usize = 128 << 20;
// Even 65,536 SHA-256 entries with large offsets fit in 4 MiB.
pub const MAX_INDEX_BYTES: usize = 4 << 20;
pub const MAX_TOTAL_INFLATED_BYTES: u64 = 1 << 30;
/// Bounds each stream (including growth beyond a delta's base) and the
/// entire pack (including every byte copied from a base).
pub const MAX_COMPRESSION_RATIO: u64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionError {
    InputLimit,
    Pack(PackError),
    AllocationFailed,
    InvalidStream,
    InvalidDelta,
    ObjectLimit,
    TotalLimit,
    RatioLimit,
    Overflow,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PackUsage {
    pub objects: usize,
    pub max_delta_depth: u8,
    /// Whole bodies plus both instructions and reconstructed bodies for deltas.
    pub inflated_bytes: u64,
}

/// Verify the envelope and graph before invoking the trusted streaming decoder.
/// The index verifier enforces PACK v2, exact counts, the object and depth
/// ceilings, and in-pack OFS_DELTA and REF_DELTA bases. Cycles exhaust its
/// bounded walk and return PackError::DeltaDepthExceeded.
///
/// `inflate` must validate one complete zlib stream (including its checksum),
/// write its output in bounded chunks, propagate write failures and return the
/// exact number of input bytes consumed. Never use a peer-provided byte count.
/// Before applying a delta, use [`checked_delta_result_size`] with the resolved
/// base. Enforce the returned length on every write and reject invalid instructions.
pub fn admit_pack(
    pack: &[u8],
    index: &[u8],
    format: ObjectFormat,
    mut inflate: impl FnMut(&[u8], &mut dyn Write) -> io::Result<usize>,
) -> Result<PackUsage, AdmissionError> {
    if pack.len() > MAX_PACK_BYTES || index.len() > MAX_INDEX_BYTES {
        return Err(AdmissionError::InputLimit);
    }
    let objects = verify_pack_index(pack, index, format).map_err(AdmissionError::Pack)?;
    let mut records = Vec::new();
    records
        .try_reserve_exact(objects.len())
        .map_err(|_| AdmissionError::AllocationFailed)?;
    for object in objects.into_values() {
        records.push((object.entry().offset, object.delta_depth()));
    }
    // Only the zlib member contributes to the ratio denominator. Exclude
    // the pack trailer, adjacent records, object header and base reference.
    records.sort_unstable();
    let hash_bytes = match format {
        ObjectFormat::Sha1 => 20,
        ObjectFormat::Sha256 => 32,
    };
    let mut end = pack
        .len()
        .checked_sub(hash_bytes)
        .ok_or(AdmissionError::Overflow)?;
    let mut usage = PackUsage {
        objects: records.len(),
        ..PackUsage::default()
    };
    let mut pack_allowance = 0_u64;
    for (offset, depth) in records.into_iter().rev() {
        let start = usize::try_from(offset).map_err(|_| AdmissionError::Overflow)?;
        let record = pack.get(start..end).ok_or(AdmissionError::InvalidStream)?;
        let (declared, stream) = payload(record, hash_bytes)?;
        let compressed = u64::try_from(stream.len()).map_err(|_| AdmissionError::Overflow)?;
        let allowance = ratio_allowance(compressed)?;
        pack_allowance = pack_allowance
            .checked_add(allowance)
            .ok_or(AdmissionError::Overflow)?;
        // A small instruction stream can legitimately copy most of its base.
        // Never credit those copies against the pack-wide budget.
        let growth = allowance
            .checked_sub(declared)
            .ok_or(AdmissionError::RatioLimit)?;
        usage.inflated_bytes = charge(usage.inflated_bytes, declared)?;
        let mut sink = Output::new(declared);
        let consumed = inflate(stream, &mut sink).map_err(|_| AdmissionError::InvalidStream)?;
        if consumed != stream.len() || sink.remaining != Some(0) {
            return Err(AdmissionError::InvalidStream);
        }
        if depth != 0 {
            usage.inflated_bytes = charge(usage.inflated_bytes, sink.delta_result(growth)?)?;
        }
        usage.max_delta_depth = usage.max_delta_depth.max(depth);
        end = start;
    }
    if usage.inflated_bytes > pack_allowance {
        return Err(AdmissionError::RatioLimit);
    }
    Ok(usage)
}

fn ratio_allowance(compressed: u64) -> Result<u64, AdmissionError> {
    if compressed == 0 {
        return Err(AdmissionError::InvalidStream);
    }
    compressed
        .checked_mul(MAX_COMPRESSION_RATIO)
        .ok_or(AdmissionError::Overflow)
}

fn charge(total: u64, bytes: u64) -> Result<u64, AdmissionError> {
    if bytes > MAX_OBJECT_BYTES {
        return Err(AdmissionError::ObjectLimit);
    }
    let next = total.checked_add(bytes).ok_or(AdmissionError::Overflow)?;
    if next > MAX_TOTAL_INFLATED_BYTES {
        return Err(AdmissionError::TotalLimit);
    }
    Ok(next)
}

// VerifiedObject keeps the declared size private. Re-read the size and
// skip the already verified base field within this record's exact span.
fn payload(mut record: &[u8], hash_bytes: usize) -> Result<(u64, &[u8]), AdmissionError> {
    let first = *record.first().ok_or(AdmissionError::InvalidStream)?;
    let size = size_field(&mut record, 0x0f)?;
    match (first >> 4) & 7 {
        1..=4 => {}
        6 => loop {
            let (byte, rest) = record.split_first().ok_or(AdmissionError::InvalidStream)?;
            record = rest;
            if byte & 0x80 == 0 {
                break;
            }
        },
        7 => {
            record = record
                .get(hash_bytes..)
                .ok_or(AdmissionError::InvalidStream)?
        }
        _ => return Err(AdmissionError::InvalidStream),
    }
    Ok((size, record))
}

// PACK uses four size bits in the first byte. Delta source and result
// lengths use seven. Multiplication detects discarded high bits on overflow.
fn size_field(bytes: &mut &[u8], mask: u8) -> Result<u64, AdmissionError> {
    let (mut byte, rest) = bytes.split_first().ok_or(AdmissionError::InvalidDelta)?;
    *bytes = rest;
    let mut scale = u64::from(mask)
        .checked_add(1)
        .ok_or(AdmissionError::Overflow)?;
    let mut size = u64::from(byte & mask);
    while byte & 0x80 != 0 {
        let (next, rest) = bytes.split_first().ok_or(AdmissionError::InvalidDelta)?;
        *bytes = rest;
        byte = next;
        let part = u64::from(byte & 0x7f)
            .checked_mul(scale)
            .ok_or(AdmissionError::Overflow)?;
        size = size.checked_add(part).ok_or(AdmissionError::Overflow)?;
        if byte & 0x80 != 0 {
            scale = scale.checked_mul(128).ok_or(AdmissionError::Overflow)?;
        }
    }
    Ok(size)
}

fn delta_sizes(mut prefix: &[u8]) -> Result<(u64, u64), AdmissionError> {
    let base = size_field(&mut prefix, 0x7f)?;
    let result = size_field(&mut prefix, 0x7f)?;
    if base > MAX_OBJECT_BYTES || result > MAX_OBJECT_BYTES {
        return Err(AdmissionError::ObjectLimit);
    }
    Ok((base, result))
}

/// Read the two leading varints of an inflated delta. Return its declared result
/// size only if the declared base size matches the fully resolved base's byte
/// length. The caller must still validate the instructions.
pub fn checked_delta_result_size(
    prefix: &[u8],
    resolved_base_size: u64,
) -> Result<u64, AdmissionError> {
    let (base, result) = delta_sizes(prefix)?;
    if base != resolved_base_size {
        return Err(AdmissionError::InvalidDelta);
    }
    Ok(result)
}

// Retain at most two u64 varints. An overrun permanently poisons the sink,
// even if a decoder swallows a write error and reports success.
struct Output {
    remaining: Option<u64>,
    prefix: [u8; 20],
    filled: usize,
}

impl Output {
    fn new(limit: u64) -> Self {
        Self {
            remaining: Some(limit),
            prefix: [0; 20],
            filled: 0,
        }
    }

    fn delta_result(&self, growth: u64) -> Result<u64, AdmissionError> {
        let prefix = self
            .prefix
            .get(..self.filled)
            .ok_or(AdmissionError::InvalidDelta)?;
        let (base_size, result) = delta_sizes(prefix)?;
        if result
            > base_size
                .checked_add(growth)
                .ok_or(AdmissionError::Overflow)?
        {
            return Err(AdmissionError::RatioLimit);
        }
        Ok(result)
    }
}

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        let remaining = self.remaining.take().ok_or_else(invalid)?;
        let len = u64::try_from(bytes.len()).map_err(|_| invalid())?;
        let next = remaining.checked_sub(len).ok_or_else(invalid)?;
        let mut tail = self.prefix.get_mut(self.filled..).ok_or_else(invalid)?;
        self.filled = self
            .filled
            .checked_add(tail.write(bytes)?)
            .ok_or_else(invalid)?;
        self.remaining = Some(next);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_pack_index::{MAX_DELTA_DEPTH, MAX_OBJECTS};
    use sha2::{Digest, Sha256};
    use AdmissionError::*;

    const FORMAT: ObjectFormat = ObjectFormat::Sha256;
    const BLOB: &[u8] = b"\x78\x9c\x4b\x04\x00\x00\x62\x00\x62";
    const DELTA: &[u8] = b"\x78\x9c\x63\x64\x64\x4c\x02\x00\x00\x6f\x00\x66";

    // Synthetic IDs in ascending pack order isolate admission from object hashing.
    fn fixture(records: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
        let mut pack = b"PACK\0\0\0\x02".to_vec();
        pack.extend((records.len() as u32).to_be_bytes());
        let mut index = b"\xfftOc\0\0\0\x02".to_vec();
        for bucket in 0..=255_u32 {
            index.extend(bucket.min(records.len() as u32).to_be_bytes());
        }
        for id in 1..=records.len() {
            index.extend([id as u8; 32]);
        }
        let mut offsets = Vec::new();
        for record in records {
            offsets.extend((pack.len() as u32).to_be_bytes());
            pack.extend(record);
            let mut crc = u32::MAX;
            for byte in record {
                crc ^= u32::from(*byte);
                for _ in 0..8 {
                    crc = (crc >> 1) ^ if crc & 1 == 0 { 0 } else { 0xedb8_8320 };
                }
            }
            index.extend((!crc).to_be_bytes());
        }
        index.extend(offsets);
        let checksum = Sha256::digest(&pack);
        pack.extend(checksum);
        index.extend(checksum);
        index.extend(Sha256::digest(&index));
        (pack, index)
    }

    fn blob() -> Vec<u8> {
        [b"\x31", BLOB].concat()
    }

    fn reference(id: u8) -> Vec<u8> {
        [b"\x74", &[id; 32][..], DELTA].concat()
    }

    fn offset(distance: u8) -> Vec<u8> {
        [&[0x64, distance][..], DELTA].concat()
    }

    fn decode(stream: &[u8], sink: &mut dyn Write) -> io::Result<usize> {
        match stream {
            BLOB => sink.write_all(b"a")?,
            DELTA => {
                sink.write_all(&[1])?;
                sink.write_all(&[1, 1, b'b'])?;
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
        Ok(stream.len())
    }

    fn reject_before_decode(pack: &[u8], index: &[u8], reason: AdmissionError) {
        assert_eq!(
            admit_pack(pack, index, FORMAT, |_, _| panic!("unexpected inflate")),
            Err(reason)
        );
    }

    #[test]
    fn header_count_and_checksum_are_mandatory() {
        let (empty, idx) = fixture(&[]);
        assert_eq!(
            admit_pack(&empty, &idx, FORMAT, decode),
            Ok(PackUsage::default())
        );
        for len in 0..12 {
            reject_before_decode(&empty[..len], &idx, Pack(PackError::Truncated));
        }
        reject_before_decode(b"PAXK", &idx, Pack(PackError::InvalidMagic));
        for version in [0, 1, 3, 255] {
            let mut bad = empty.clone();
            bad[7] = version;
            reject_before_decode(&bad, &idx, Pack(PackError::UnsupportedVersion));
        }
        let mut bad = empty.clone();
        bad[8..12].copy_from_slice(&(MAX_OBJECTS + 1).to_be_bytes());
        reject_before_decode(&bad, &idx, Pack(PackError::ObjectLimit));
        let (mut pack, index) = fixture(&[blob()]);
        reject_before_decode(&pack, &idx, Pack(PackError::CountMismatch));
        pack[13] ^= 1;
        reject_before_decode(&pack, &index, Pack(PackError::ChecksumMismatch));
        reject_before_decode(&empty, &vec![0; MAX_INDEX_BYTES + 1], InputLimit);
    }

    #[test]
    fn forward_reference_and_offset_charge_both_delta_stages() {
        let (pack, index) = fixture(&[reference(2), blob(), offset(blob().len() as u8)]);
        assert_eq!(
            admit_pack(&pack, &index, FORMAT, decode),
            Ok(PackUsage {
                objects: 3,
                max_delta_depth: 1,
                inflated_bytes: 11
            })
        );
    }

    #[test]
    fn refuses_self_references_mixed_cycles_and_missing_bases() {
        for (records, error) in [
            (vec![offset(0)], PackError::InvalidOffset),
            (vec![offset(1)], PackError::MissingBase),
            (vec![reference(2)], PackError::MissingBase),
            (vec![reference(1)], PackError::DeltaDepthExceeded),
            (
                vec![reference(2), reference(1)],
                PackError::DeltaDepthExceeded,
            ),
            (
                vec![reference(2), offset(reference(2).len() as u8)],
                PackError::DeltaDepthExceeded,
            ),
        ] {
            let (pack, index) = fixture(&records);
            reject_before_decode(&pack, &index, Pack(error));
        }
    }

    #[test]
    fn depth_counts_edges_and_includes_the_limit() {
        let mut records = vec![blob()];
        for _ in 0..MAX_DELTA_DEPTH {
            records.push(offset(records.last().unwrap().len() as u8));
        }
        let (pack, index) = fixture(&records);
        let usage = admit_pack(&pack, &index, FORMAT, decode).unwrap();
        assert_eq!(usage.max_delta_depth, MAX_DELTA_DEPTH);
        assert_eq!(usage.inflated_bytes, 1 + 5 * u64::from(MAX_DELTA_DEPTH));
        records.push(offset(records.last().unwrap().len() as u8));
        let (pack, index) = fixture(&records);
        reject_before_decode(&pack, &index, Pack(PackError::DeltaDepthExceeded));
    }

    #[test]
    fn limits_are_inclusive_and_arithmetic_fails_closed() {
        let cap = MAX_OBJECT_BYTES;
        let total = MAX_TOTAL_INFLATED_BYTES;
        assert_eq!(charge(total - cap, cap), Ok(total));
        assert_eq!(charge(total, 1), Err(TotalLimit));
        assert_eq!(charge(0, cap + 1), Err(ObjectLimit));
        assert_eq!(charge(u64::MAX, 1), Err(Overflow));
        assert_eq!(ratio_allowance(0), Err(InvalidStream));
        assert_eq!(ratio_allowance(u64::MAX), Err(Overflow));
        assert_eq!(ratio_allowance(2), Ok(200));
    }

    #[test]
    fn ratio_excludes_header_and_other_objects_and_bounds_delta_results() {
        // 901 declared bytes over nine compressed bytes. Counting even one
        // byte of header would incorrectly admit this record.
        let (pack, index) = fixture(&[blob(), [b"\xb5\x38", BLOB].concat()]);
        reject_before_decode(&pack, &index, RatioLimit);
        let (pack, index) = fixture(&[blob(), reference(1)]);
        let result = admit_pack(&pack, &index, FORMAT, |stream, sink| {
            assert_eq!(stream, DELTA);
            // Four instruction bytes plus 1197 bytes of growth over twelve.
            sink.write_all(&[1, 0xae, 9, 1])?;
            Ok(stream.len())
        });
        assert_eq!(result, Err(RatioLimit));
    }

    #[test]
    fn copying_the_base_is_cheap_per_delta_but_costs_the_pack_full_size() {
        // A 2,000-byte blob and a seven-byte delta copying its first 1,999 bytes.
        let body = b"\x78\x9c\xed\xc0\x01\x0d\x00\x00\x00\xc2\xa0\xac\xef\x5f\xc2\x1c\x6e\x50\x00\xc0\xbb\x01\x64\xc6\xf5\xef";
        let copy = b"\x78\x9c\xbb\xc0\x7f\x9e\x7f\xc3\x79\x76\x00\x0e\x0d\x03\x44";
        let mut records = vec![
            [b"\xb0\x7d".as_slice(), body].concat(),
            [b"\x67\x1c".as_slice(), copy].concat(),
        ];
        let inflate = |stream: &[u8], sink: &mut dyn Write| {
            if stream == body {
                sink.write_all(&[b'a'; 2000])?;
            } else {
                assert_eq!(stream, copy);
                sink.write_all(&[0xd0, 0x0f, 0xcf, 0x0f, 0xb0, 0xcf, 7])?;
            }
            Ok(stream.len())
        };
        let (pack, index) = fixture(&records);
        let usage = admit_pack(&pack, &index, FORMAT, inflate).unwrap();
        assert_eq!(usage.inflated_bytes, 4006);
        // With another copy, 6,012 bytes exceed the 56-byte payload's allowance.
        records.push([b"\x67\x2d".as_slice(), copy].concat());
        let (pack, index) = fixture(&records);
        assert_eq!(admit_pack(&pack, &index, FORMAT, inflate), Err(RatioLimit));
    }

    #[test]
    fn short_output_ignored_overrun_trailing_input_and_decoder_error_fail() {
        let (pack, index) = fixture(&[blob()]);
        for case in 0..4 {
            let result = admit_pack(&pack, &index, FORMAT, |stream, sink| {
                match case {
                    0 => {}
                    1 => {
                        sink.write_all(b"a")?;
                        assert!(sink.write_all(b"b").is_err());
                    }
                    2 => {
                        sink.write_all(b"a")?;
                        return Ok(stream.len() - 1);
                    }
                    _ => return Err(io::ErrorKind::InvalidData.into()),
                }
                Ok(stream.len())
            });
            assert_eq!(result, Err(InvalidStream));
        }
    }

    #[test]
    fn delta_header_must_match_the_resolved_base_length() {
        let prefix = [0xd0, 0x0f, 0xcf, 0x0f];
        assert_eq!(checked_delta_result_size(&prefix, 2000), Ok(1999));
        for size in [1999, 2001] {
            assert_eq!(checked_delta_result_size(&prefix, size), Err(InvalidDelta));
        }
        assert_eq!(checked_delta_result_size(&[0, 0], 0), Ok(0));
        assert_eq!(checked_delta_result_size(&[1, 0x80], 1), Err(InvalidDelta));
    }

    #[test]
    fn delta_sizes_are_bounded_even_across_chunk_boundaries() {
        for (header, error) in [
            (vec![1, 0x80], InvalidDelta),
            (vec![1, 0x81, 0x80, 0x80, 0x32], ObjectLimit),
            (vec![0x81, 0x80, 0x80, 0x32, 1], ObjectLimit),
            (vec![0xff; 20], Overflow),
        ] {
            let mut output = Output::new(header.len() as u64);
            for byte in header {
                output.write_all(&[byte]).unwrap();
            }
            assert_eq!(output.delta_result(800), Err(error));
        }
        let mut output = Output::new(64);
        output.write_all(&[1, 0x80, 1]).unwrap();
        output.write_all(&[0; 61]).unwrap();
        assert_eq!(output.delta_result(127), Ok(128));
        assert_eq!(output.delta_result(126), Err(RatioLimit));
        assert_eq!(output.remaining, Some(0));
    }
}
