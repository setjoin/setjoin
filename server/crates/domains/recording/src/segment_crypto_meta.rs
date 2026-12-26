//! Envelope metadata for one complete recording rendition. No key bytes are needed.
//! The caller must bind canonical IDs one-to-one to immutable data encryption keys
//! and enforce nonce uniqueness across manifests, retries and concurrent writers.
//! This check neither reserves IVs nor authenticates ciphertext or grants access.

#![forbid(unsafe_code)]

use crate::hls_segment_manifest::{SegmentManifest, MAX_SEGMENTS};
use std::{collections::HashSet, fmt};

pub const MAX_KEY_ID_BYTES: usize = 128;
pub const IV_BYTES: usize = 12;
pub const AES_256_GCM: &str = "AES-256-GCM";

#[derive(Clone, Copy)]
pub struct SegmentCryptoMeta<'a> {
    pub sequence: u64,
    pub algorithm: &'a str,
    /// Lowercase ASCII letters, digits, '-' and '_', starting with a letter or digit.
    pub key_id: &'a str,
    /// Positive BIGINT, constant for the lifetime of this key ID.
    pub rotation_generation: u64,
    /// Raw nonce bytes, before any transport encoding.
    pub iv: &'a [u8],
}

impl fmt::Debug for SegmentCryptoMeta<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Even the algorithm field may contain arbitrary unvalidated input.
        f.write_str("SegmentCryptoMeta { [redacted] }")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoMetaError {
    Empty,
    TooManySegments,
    CountMismatch,
    CapacityExceeded,
    SequenceMismatch { index: usize },
    UnsupportedAlgorithm { index: usize },
    InvalidKeyId { index: usize },
    InvalidIv { index: usize },
    ReusedIv { index: usize },
    InvalidGeneration { index: usize },
    InvalidRotation { index: usize },
}

fn valid_key_id(id: &str) -> bool {
    (1..=MAX_KEY_ID_BYTES).contains(&id.len())
        && id.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || (i != 0 && matches!(b, b'-' | b'_'))
        })
}

/// Require one row per manifest entry, in order. Rotation requires a previously
/// unused key ID and a strictly newer generation. Generation gaps are allowed.
pub fn validate_segment_crypto_meta(
    manifest: &SegmentManifest,
    rows: &[SegmentCryptoMeta<'_>],
) -> Result<(), CryptoMetaError> {
    if rows.is_empty() {
        return Err(CryptoMetaError::Empty);
    }
    if rows.len() > MAX_SEGMENTS {
        return Err(CryptoMetaError::TooManySegments);
    }
    if rows.len() != manifest.entries().len() {
        return Err(CryptoMetaError::CountMismatch);
    }

    let mut keys = HashSet::new();
    let mut nonces = HashSet::new();
    keys.try_reserve(rows.len())
        .map_err(|_| CryptoMetaError::CapacityExceeded)?;
    nonces
        .try_reserve(rows.len())
        .map_err(|_| CryptoMetaError::CapacityExceeded)?;
    let mut previous = None;
    for (index, (row, entry)) in rows.iter().zip(manifest.entries()).enumerate() {
        if row.sequence != entry.segment.sequence {
            return Err(CryptoMetaError::SequenceMismatch { index });
        }
        if row.algorithm != AES_256_GCM {
            return Err(CryptoMetaError::UnsupportedAlgorithm { index });
        }
        if !valid_key_id(row.key_id) {
            return Err(CryptoMetaError::InvalidKeyId { index });
        }
        let iv: &[u8; IV_BYTES] = row
            .iv
            .try_into()
            .map_err(|_| CryptoMetaError::InvalidIv { index })?;
        if iv == &[0; IV_BYTES] {
            return Err(CryptoMetaError::InvalidIv { index });
        }
        // A different generation cannot make a repeated (key, nonce) safe.
        if !nonces.insert((row.key_id, iv)) {
            return Err(CryptoMetaError::ReusedIv { index });
        }
        if !(1..=i64::MAX as u64).contains(&row.rotation_generation) {
            return Err(CryptoMetaError::InvalidGeneration { index });
        }
        let new_key = keys.insert(row.key_id);
        if let Some((key, generation)) = previous {
            let valid = if key == row.key_id {
                row.rotation_generation == generation
            } else {
                new_key && row.rotation_generation > generation
            };
            if !valid {
                return Err(CryptoMetaError::InvalidRotation { index });
            }
        }
        previous = Some((row.key_id, row.rotation_generation));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hls_segment_manifest::{build_segment_manifest, ManifestFence, Segment};
    use crate::transcript_retention_plan::LegalHold;
    use setjoin_contracts::{
        authority::{AuthorityKey, ResourceScope},
        ids::{ActorId, Generation, MeetingId, RecordingId},
    };

    fn manifest(count: u64) -> SegmentManifest {
        let fence = ManifestFence {
            recording: RecordingId::new(1).unwrap(),
            authority: AuthorityKey {
                actor: ActorId::new(2).unwrap(),
                scope: ResourceScope::Meeting(MeetingId::new(3).unwrap()),
                generation: Generation(4),
            },
            hold: LegalHold::Clear,
        };
        let segments: Vec<_> = (0..count)
            .map(|i| Segment {
                sequence: 7 + i,
                pts_us: i,
                duration_us: 1,
                sha256: "ab".repeat(32),
            })
            .collect();
        build_segment_manifest(fence.recording, fence.authority, &segments, |_| Some(fence))
            .unwrap()
    }

    fn row<'a>(
        sequence: u64,
        key_id: &'a str,
        rotation_generation: u64,
        iv: &'a [u8],
    ) -> SegmentCryptoMeta<'a> {
        SegmentCryptoMeta {
            sequence,
            algorithm: "AES-256-GCM",
            key_id,
            rotation_generation,
            iv,
        }
    }

    #[test]
    fn permits_same_iv_under_distinct_keys_and_compares_all_96_bits() {
        let rows = [
            row(7, "key-a", 1, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            row(8, "key-a", 1, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
            row(
                9,
                "key_b",
                i64::MAX as u64,
                &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            ),
        ];
        assert_eq!(validate_segment_crypto_meta(&manifest(3), &rows), Ok(()));
    }

    #[test]
    fn rejects_nonadjacent_reuse_even_after_rotation() {
        let manifest = manifest(3);
        for (middle, generation, last) in [("a", 1, 1), ("a", 1, 2), ("b", 2, 3)] {
            let rows = [
                row(7, "a", 1, &[1; 12]),
                row(8, middle, generation, &[2; 12]),
                row(9, "a", last, &[1; 12]),
            ];
            assert_eq!(
                validate_segment_crypto_meta(&manifest, &rows),
                Err(CryptoMetaError::ReusedIv { index: 2 })
            );
        }
    }

    #[test]
    fn rejects_malformed_and_zero_nonces() {
        let manifest = manifest(1);
        let invalid: [&[u8]; 5] = [&[], &[1; 11], &[0; 12], &[1; 13], &[1; 16]];
        for iv in invalid {
            assert_eq!(
                validate_segment_crypto_meta(&manifest, &[row(7, "a", 1, iv)]),
                Err(CryptoMetaError::InvalidIv { index: 0 })
            );
        }
    }

    #[test]
    fn requires_positive_bigint_and_strict_rotation_to_a_fresh_key() {
        let manifest = manifest(3);
        let first = row(7, "a", 1, &[1; 12]);
        let second = row(8, "b", 3, &[1; 12]);
        for generation in [0, i64::MAX as u64 + 1, u64::MAX] {
            let rows = [first, second, row(9, "c", generation, &[2; 12])];
            assert_eq!(
                validate_segment_crypto_meta(&manifest, &rows),
                Err(CryptoMetaError::InvalidGeneration { index: 2 })
            );
        }
        for (key, generation) in [("c", 2), ("c", 3), ("b", 2), ("b", 4), ("a", 4)] {
            let rows = [first, second, row(9, key, generation, &[2; 12])];
            assert_eq!(
                validate_segment_crypto_meta(&manifest, &rows),
                Err(CryptoMetaError::InvalidRotation { index: 2 })
            );
        }
    }

    #[test]
    fn algorithm_is_an_exact_allowlist() {
        let manifest = manifest(1);
        for algorithm in [
            "",
            "AES-128-GCM",
            "AES-256-CBC",
            "aes-256-gcm",
            "AES-256-GCM ",
            "AES-256-GCM\0",
        ] {
            let metadata = SegmentCryptoMeta {
                algorithm,
                ..row(7, "a", 1, &[1; 12])
            };
            assert_eq!(
                validate_segment_crypto_meta(&manifest, &[metadata]),
                Err(CryptoMetaError::UnsupportedAlgorithm { index: 0 })
            );
        }
    }

    #[test]
    fn rejects_ambiguous_or_unbounded_key_ids_without_normalizing() {
        let manifest = manifest(1);
        let check = |id: &str| validate_segment_crypto_meta(&manifest, &[row(7, id, 1, &[1; 12])]);
        assert_eq!(check(&"a".repeat(MAX_KEY_ID_BYTES)), Ok(()));
        for id in [
            "",
            "_",
            "-a",
            "A",
            " a",
            "a ",
            "a\0",
            "a\n",
            "../a",
            "a\u{202e}",
            "é",
            &"a".repeat(MAX_KEY_ID_BYTES + 1),
        ] {
            assert_eq!(check(id), Err(CryptoMetaError::InvalidKeyId { index: 0 }));
        }
    }

    #[test]
    fn requires_exact_ordered_manifest_coverage_and_bounds_before_scanning() {
        let manifest = manifest(2);
        let first = row(7, "a", 1, &[1; 12]);
        let second = row(8, "a", 1, &[2; 12]);
        let check = |rows: &[SegmentCryptoMeta<'_>]| validate_segment_crypto_meta(&manifest, rows);
        assert_eq!(check(&[]), Err(CryptoMetaError::Empty));
        assert_eq!(check(&[first]), Err(CryptoMetaError::CountMismatch));
        assert_eq!(
            check(&[first, second, first]),
            Err(CryptoMetaError::CountMismatch)
        );
        assert_eq!(
            check(&[second, first]),
            Err(CryptoMetaError::SequenceMismatch { index: 0 })
        );
        assert_eq!(
            check(&[first, first]),
            Err(CryptoMetaError::SequenceMismatch { index: 1 })
        );
        assert_eq!(
            check(&vec![first; MAX_SEGMENTS + 1]),
            Err(CryptoMetaError::TooManySegments)
        );
    }

    #[test]
    fn debug_never_formats_untrusted_fields_or_echoes_them_in_errors() {
        let metadata = SegmentCryptoMeta {
            algorithm: "invalid-algorithm",
            ..row(7, "private-id", 1, b"private-iv!!")
        };
        for output in [format!("{metadata:?}"), format!("{metadata:#?}")] {
            assert_eq!(output, "SegmentCryptoMeta { [redacted] }");
        }
        let result = validate_segment_crypto_meta(&manifest(1), &[metadata]);
        assert_eq!(
            format!("{result:?}"),
            "Err(UnsupportedAlgorithm { index: 0 })"
        );
    }
}
