//! Admission for a self-contained Drive PACK v2 and its matching index.
//! Bind the stored upload owner to an independently resolved quota snapshot.
//! Charge the full expansion, including delta programs and reconstructed bodies.
//! This preflight reserves nothing. Recheck authority and quota atomically at
//! publication, and verify delta instructions and object identities before use.
#![forbid(unsafe_code)]

use crate::git_pack_delta_guard::RepoScope;
use crate::git_pack_index::{
    parse_index_header, parse_pack_header, ObjectFormat, PackError, MAX_DELTA_DEPTH, MAX_OBJECTS,
};
use crate::git_packfile_cap::{
    admit_pack, AdmissionError, PackUsage, MAX_INDEX_BYTES, MAX_PACK_BYTES,
    MAX_TOTAL_INFLATED_BYTES,
};
use std::io::{self, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardError {
    InvalidScope,
    InvalidPolicy,
    QuotaExceeded,
    Pack(AdmissionError),
}

impl From<PackError> for GuardError {
    fn from(error: PackError) -> Self {
        Self::Pack(AdmissionError::Pack(error))
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ByteQuota {
    pub limit_bytes: u64,
    pub used_bytes: u64,
    pub reserved_bytes: u64,
}

impl ByteQuota {
    fn headroom(self) -> Result<u64, GuardError> {
        self.limit_bytes
            .checked_sub(self.used_bytes)
            .and_then(|free| free.checked_sub(self.reserved_bytes))
            .ok_or(GuardError::QuotaExceeded)
    }
}

/// Trusted, inclusive limits for one tenant and its Drive space. A depth
/// of zero admits only whole objects. Other ceilings must be positive.
#[derive(Debug, Clone, Copy)]
pub struct PackIndexPolicy {
    pub scope: RepoScope,
    pub format: ObjectFormat,
    pub tenant: ByteQuota,
    pub repository: ByteQuota,
    pub max_objects: u32,
    pub max_inflated_bytes: u64,
    pub max_delta_depth: u8,
}

impl PackIndexPolicy {
    fn budget(self, owner: RepoScope) -> Result<(u64, GuardError), GuardError> {
        if owner.tenant_id <= 0 || owner != self.scope {
            return Err(GuardError::InvalidScope);
        }
        if self.tenant.limit_bytes == 0
            || self.repository.limit_bytes == 0
            || !(1..=MAX_OBJECTS).contains(&self.max_objects)
            || !(1..=MAX_TOTAL_INFLATED_BYTES).contains(&self.max_inflated_bytes)
            || self.max_delta_depth > MAX_DELTA_DEPTH
        {
            return Err(GuardError::InvalidPolicy);
        }
        let free = self.tenant.headroom()?.min(self.repository.headroom()?);
        if free < self.max_inflated_bytes {
            Ok((free, GuardError::QuotaExceeded))
        } else {
            Ok((
                self.max_inflated_bytes,
                GuardError::Pack(AdmissionError::TotalLimit),
            ))
        }
    }
}

/// Check scope, headroom and object counts before allocating record tables.
/// The shared verifier checks all 256 cumulative buckets against strictly
/// ordered OIDs, checksums, record spans and the hard delta depth limit before
/// decoding. We check any tighter depth ceiling before admitting the result.
///
/// Supply a trusted streaming zlib decoder following [`admit_pack`]'s contract.
/// Decoder errors are reduced to a fixed code without retaining diagnostic text.
pub fn admit_pack_index(
    owner: RepoScope,
    policy: PackIndexPolicy,
    pack: &[u8],
    index: &[u8],
    mut inflate: impl FnMut(&[u8], &mut dyn Write) -> io::Result<usize>,
) -> Result<PackUsage, GuardError> {
    let (budget, exceeded) = policy.budget(owner)?;
    if pack.len() > MAX_PACK_BYTES || index.len() > MAX_INDEX_BYTES {
        return Err(GuardError::Pack(AdmissionError::InputLimit));
    }
    let count = parse_pack_header(pack)?.object_count;
    let indexed = parse_index_header(index)?.object_count;
    if count > policy.max_objects || indexed > policy.max_objects {
        return Err(PackError::ObjectLimit.into());
    }
    if count != indexed {
        return Err(PackError::CountMismatch.into());
    }

    // Stop zlib output at the tighter budget across all members. A failed
    // write poisons the budget even if the decoder ignores the error.
    let mut remaining = Some(budget);
    let result = admit_pack(pack, index, policy.format, |stream, sink| {
        let consumed = inflate(
            stream,
            &mut LimitedOutput {
                sink,
                remaining: &mut remaining,
            },
        )?;
        remaining.ok_or(io::ErrorKind::InvalidData)?;
        Ok(consumed)
    });
    remaining.ok_or(exceeded)?;
    let usage = result.map_err(GuardError::Pack)?;
    if usage.max_delta_depth > policy.max_delta_depth {
        return Err(PackError::DeltaDepthExceeded.into());
    }
    // The decoder emits instructions only. The verifier also charges the
    // declared result of every delta, including copies from shared bases.
    if usage.inflated_bytes > budget {
        return Err(exceeded);
    }
    Ok(usage)
}

struct LimitedOutput<'a> {
    sink: &'a mut dyn Write,
    remaining: &'a mut Option<u64>,
}

impl Write for LimitedOutput<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        *self.remaining = self
            .remaining
            .take()
            .and_then(|left| left.checked_sub(u64::try_from(bytes.len()).ok()?));
        self.remaining.ok_or(io::ErrorKind::InvalidData)?;
        self.sink.write_all(bytes)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sink.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::SpaceId;
    use sha2::{Digest, Sha256};

    fn policy() -> PackIndexPolicy {
        let quota = ByteQuota {
            limit_bytes: 1000,
            used_bytes: 100,
            reserved_bytes: 50,
        };
        PackIndexPolicy {
            scope: RepoScope {
                tenant_id: 7,
                space_id: SpaceId::new(11).unwrap(),
            },
            format: ObjectFormat::Sha256,
            tenant: quota,
            repository: quota,
            max_objects: MAX_OBJECTS,
            max_inflated_bytes: MAX_TOTAL_INFLATED_BYTES,
            max_delta_depth: MAX_DELTA_DEPTH,
        }
    }

    // Fixed PACK records with their CRC32 values. The two OFS distances
    // refer to the preceding blob (10 bytes) or delta (14 bytes).
    type Record = (&'static [u8], u32);
    const BLOB: Record = (b"\x31\x78\x9c\x4b\x04\x00\x00\x62\x00\x62", 0x629d3dac);
    const DELTA: Record = (
        b"\x64\x0a\x78\x9c\x63\x64\x64\x4c\x02\x00\x00\x6f\x00\x66",
        0xc919bca6,
    );
    const NEXT: Record = (
        b"\x64\x0e\x78\x9c\x63\x64\x64\x4c\x02\x00\x00\x6f\x00\x66",
        0x09a0d630,
    );
    const IDS: usize = 8 + 256 * 4;

    fn fixture(records: &[Record]) -> (Vec<u8>, Vec<u8>) {
        let count = u32::try_from(records.len()).unwrap();
        let mut pack = b"PACK\0\0\0\x02".to_vec();
        pack.extend(count.to_be_bytes());
        let mut index = b"\xfftOc\0\0\0\x02".to_vec();
        // Synthetic IDs in one bucket allow independent ordering tests.
        for bucket in 0..256 {
            index.extend(if bucket < 128 { 0 } else { count }.to_be_bytes());
        }
        for id in 1..=count {
            index.extend([128; 28]);
            index.extend(id.to_be_bytes());
        }
        let mut offsets = Vec::new();
        for &(record, crc) in records {
            offsets.extend(u32::try_from(pack.len()).unwrap().to_be_bytes());
            pack.extend(record);
            index.extend(crc.to_be_bytes());
        }
        index.extend(offsets);
        let checksum = Sha256::digest(&pack);
        pack.extend(checksum);
        index.extend(checksum);
        index.extend(Sha256::digest(&index));
        (pack, index)
    }

    fn decode(stream: &[u8], sink: &mut dyn Write) -> io::Result<usize> {
        if stream == &BLOB.0[1..] {
            sink.write_all(b"a")?;
        } else if stream == &DELTA.0[2..] {
            sink.write_all(&[1, 1])?;
            sink.write_all(&[1, b'b'])?;
        } else {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(stream.len())
    }

    fn reject_before_decode(p: PackIndexPolicy, pack: &[u8], index: &[u8], error: GuardError) {
        assert_eq!(
            admit_pack_index(p.scope, p, pack, index, |_, _| panic!("unexpected decode")),
            Err(error)
        );
    }

    #[test]
    fn validates_scope_and_policy_even_for_empty_packs() {
        let (pack, index) = fixture(&[]);
        let p = policy();
        assert_eq!(
            admit_pack_index(p.scope, p, &pack, &index, decode),
            Ok(PackUsage::default())
        );
        for owner in [
            RepoScope {
                tenant_id: 8,
                ..p.scope
            },
            RepoScope {
                space_id: SpaceId::new(12).unwrap(),
                ..p.scope
            },
        ] {
            assert_eq!(
                admit_pack_index(owner, p, &pack, &index, decode),
                Err(GuardError::InvalidScope)
            );
        }
        let mut invalid = p;
        invalid.scope.tenant_id = 0;
        reject_before_decode(invalid, &pack, &index, GuardError::InvalidScope);
        for invalid in [
            PackIndexPolicy {
                max_objects: 0,
                ..p
            },
            PackIndexPolicy {
                max_objects: MAX_OBJECTS + 1,
                ..p
            },
            PackIndexPolicy {
                max_inflated_bytes: 0,
                ..p
            },
            PackIndexPolicy {
                max_inflated_bytes: MAX_TOTAL_INFLATED_BYTES + 1,
                ..p
            },
            PackIndexPolicy {
                max_delta_depth: MAX_DELTA_DEPTH + 1,
                ..p
            },
        ] {
            reject_before_decode(invalid, &pack, &index, GuardError::InvalidPolicy);
        }
        invalid = p;
        invalid.tenant.limit_bytes = 0;
        reject_before_decode(invalid, &pack, &index, GuardError::InvalidPolicy);
        invalid = p;
        invalid.repository.used_bytes = u64::MAX;
        invalid.repository.limit_bytes = u64::MAX;
        reject_before_decode(invalid, &pack, &index, GuardError::QuotaExceeded);
    }

    #[test]
    fn checks_v2_counts_and_complete_fanout_before_decode() {
        let (pack, index) = fixture(&[BLOB, BLOB]);
        let p = policy();
        for at in [0, 7] {
            let error = if at == 0 {
                PackError::InvalidMagic
            } else {
                PackError::UnsupportedVersion
            };
            let mut bad_pack = pack.clone();
            bad_pack[at] ^= 1;
            reject_before_decode(p, &bad_pack, &index, error.into());
            let mut bad_index = index.clone();
            bad_index[at] ^= 1;
            reject_before_decode(p, &pack, &bad_index, error.into());
        }
        reject_before_decode(p, &pack, &index[..IDS - 1], PackError::Truncated.into());
        let mut bad = index.clone();
        bad[IDS - 1] = 1;
        reject_before_decode(p, &pack, &bad, PackError::InvalidFanout.into());
        bad[IDS - 1] = 3;
        reject_before_decode(p, &pack, &bad, PackError::CountMismatch.into());
        let tight = PackIndexPolicy {
            max_objects: 1,
            ..p
        };
        reject_before_decode(
            tight,
            &pack[..12],
            &index[..IDS],
            PackError::ObjectLimit.into(),
        );
        let mut huge = pack.clone();
        huge[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        reject_before_decode(p, &huge, &index, PackError::ObjectLimit.into());
    }

    #[test]
    fn rejects_wrong_buckets_duplicate_and_descending_ids_with_valid_checksums() {
        let (pack, index) = fixture(&[BLOB, BLOB]);
        for (at, value, error) in [
            (IDS, 127, PackError::InvalidFanout),
            (IDS + 63, 1, PackError::UnsortedIds),
            (IDS + 63, 0, PackError::UnsortedIds),
        ] {
            let mut bad = index.clone();
            bad[at] = value;
            bad.truncate(bad.len() - 32);
            bad.extend(Sha256::digest(&bad));
            reject_before_decode(policy(), &pack, &bad, error.into());
        }
    }

    #[test]
    fn charges_delta_program_and_result_to_both_quotas_and_pack_limit() {
        let (pack, index) = fixture(&[BLOB, DELTA]);
        let mut p = policy();
        p.max_objects = 2;
        p.max_delta_depth = 1;
        p.max_inflated_bytes = 6;
        p.tenant.limit_bytes = 156;
        p.repository.limit_bytes = 156;
        let check = |p: PackIndexPolicy| admit_pack_index(p.scope, p, &pack, &index, decode);
        assert_eq!(
            check(p),
            Ok(PackUsage {
                objects: 2,
                max_delta_depth: 1,
                inflated_bytes: 6
            })
        );
        let mut tight = p;
        tight.tenant.reserved_bytes += 1;
        assert_eq!(check(tight), Err(GuardError::QuotaExceeded));
        tight = p;
        tight.repository.used_bytes += 1;
        assert_eq!(check(tight), Err(GuardError::QuotaExceeded));
        tight = p;
        tight.max_inflated_bytes = 5;
        assert_eq!(
            check(tight),
            Err(GuardError::Pack(AdmissionError::TotalLimit))
        );
        tight = p;
        tight.max_delta_depth = 0;
        assert_eq!(check(tight), Err(PackError::DeltaDepthExceeded.into()));
    }

    #[test]
    fn depth_counts_edges_including_the_last_allowed_delta() {
        let mut records = vec![BLOB, DELTA];
        records.resize(usize::from(MAX_DELTA_DEPTH) + 1, NEXT);
        let (pack, index) = fixture(&records);
        let p = policy();
        let usage = admit_pack_index(p.scope, p, &pack, &index, decode).unwrap();
        assert_eq!(usage.max_delta_depth, MAX_DELTA_DEPTH);
        records.push(NEXT);
        let (pack, index) = fixture(&records);
        reject_before_decode(p, &pack, &index, PackError::DeltaDepthExceeded.into());
    }

    #[test]
    fn rejects_bombs_and_stops_at_cumulative_stream_limit_even_if_error_is_ignored() {
        // 901 declared bytes from a nine-byte zlib member.
        let (pack, index) =
            fixture(&[(b"\xb5\x38\x78\x9c\x4b\x04\x00\x00\x62\x00\x62", 0x38591d3d)]);
        reject_before_decode(
            policy(),
            &pack,
            &index,
            GuardError::Pack(AdmissionError::RatioLimit),
        );
        let (pack, index) = fixture(&[BLOB, BLOB, BLOB]);
        let mut p = policy();
        p.repository.limit_bytes = 151;
        let mut calls = 0;
        let result = admit_pack_index(p.scope, p, &pack, &index, |stream, sink| {
            calls += 1;
            assert_eq!(sink.write_all(b"a").is_ok(), calls == 1);
            Ok(stream.len())
        });
        assert_eq!(result, Err(GuardError::QuotaExceeded));
        assert_eq!(calls, 2);
    }

    #[test]
    fn decoder_diagnostics_never_escape() {
        let (pack, index) = fixture(&[BLOB]);
        let p = policy();
        let result = admit_pack_index(p.scope, p, &pack, &index, |_, _| {
            Err(io::Error::other("private/path and object identifier"))
        });
        assert_eq!(result, Err(GuardError::Pack(AdmissionError::InvalidStream)));
    }
}
