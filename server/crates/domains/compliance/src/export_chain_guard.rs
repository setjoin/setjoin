//! In-memory verification of a complete encrypted eDiscovery archive.
//! Supply the authorized scope and manifest pin from independent trusted storage.
//! The caller owns authorization, envelope decoding and authenticated decryption.
//! Only aggregate counts and fieldless errors are suitable for diagnostics.
#![forbid(unsafe_code)]

use crate::ediscovery_bundle_verify::{MAX_CHUNKS, MAX_CHUNK_BYTES};
use crate::ediscovery_export_manifest::MAX_EXPORT_BYTES;
use setjoin_contracts::ids::Digest;
use sha2::{Digest as _, Sha256};

pub const MAX_PARTS: usize = MAX_CHUNKS;
pub const MAX_PART_BYTES: u64 = MAX_CHUNK_BYTES;
pub const MAX_KEY_ID_BYTES: usize = 128;
pub const MAX_ENVELOPE_BYTES: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExportScope<'a> {
    pub tenant_id: i64,
    pub export_id: i64,
    /// Opaque, case-sensitive printable ASCII without spaces.
    pub key_id: &'a str,
}

#[derive(Clone, Copy)]
pub struct ArchivePart<'a> {
    pub scope: ExportScope<'a>,
    pub sequence: u64,
    /// Absent only on part one. Otherwise the preceding ciphertext's SHA-256.
    pub previous_sha256: Option<&'a str>,
    pub sha256: &'a str,
    pub ciphertext: &'a [u8],
    /// Exact serialized encryption envelope, separate from the ciphertext.
    pub encryption_envelope: &'a [u8],
}

#[derive(Clone, Copy)]
pub struct ManifestEntry<'a> {
    pub sequence: u64,
    pub byte_count: u64,
    pub sha256: &'a str,
    pub envelope_sha256: &'a str,
}

/// The v1 SHA-256 input starts with `setjoin/ediscovery-export-chain/v1` and
/// a NUL, followed by tenant ID, export ID, key ID byte length, key ID bytes,
/// entry count and total ciphertext bytes. Append each row's sequence, byte
/// count, ciphertext digest and envelope digest in order. Integers are 64-bit
/// big-endian and digests are 32 raw bytes. The manifest excludes its own hash.
#[derive(Clone, Copy)]
pub struct ArchiveManifest<'a> {
    pub scope: ExportScope<'a>,
    pub entries: &'a [ManifestEntry<'a>],
    /// Ciphertext bytes only. Envelope bytes are bounded separately per part.
    pub total_bytes: u64,
    pub sha256: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerificationSummary {
    pub part_count: usize,
    pub total_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidCount,
    InvalidSequence,
    InvalidSize,
    InvalidEnvelope,
    InvalidDigest,
    ManifestMismatch,
    PreviousDigestMismatch,
    PartMismatch,
}

fn check_scope(scope: ExportScope<'_>) -> Result<(), Error> {
    if scope.tenant_id <= 0
        || scope.export_id <= 0
        || !(1..=MAX_KEY_ID_BYTES).contains(&scope.key_id.len())
        || !scope.key_id.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(Error::InvalidScope);
    }
    Ok(())
}

// Compare all 32 bytes regardless of the first differing position. Keep each
// difference observable to the optimizer to discourage a short-circuit memcmp.
fn digest_eq(left: Digest, right: Digest) -> bool {
    let mut difference = 0_u8;
    for (a, b) in left.0.into_iter().zip(right.0) {
        difference |= std::hint::black_box(a ^ b);
    }
    difference == 0
}

fn parse_digest(hex: &str) -> Result<Digest, Error> {
    let digest = Digest::from_hex(hex).map_err(|_| Error::InvalidDigest)?;
    if digest_eq(digest, Digest([0; 32])) {
        return Err(Error::InvalidDigest);
    }
    Ok(digest)
}

// Ordered rows determine every previous link, including the absence of the first.
fn manifest_digest(manifest: &ArchiveManifest<'_>) -> Result<Digest, Error> {
    let scope = manifest.scope;
    let key_len = u64::try_from(scope.key_id.len()).map_err(|_| Error::InvalidScope)?;
    let count = u64::try_from(manifest.entries.len()).map_err(|_| Error::InvalidCount)?;
    let mut hash = Sha256::new()
        .chain_update(b"setjoin/ediscovery-export-chain/v1\0")
        .chain_update(scope.tenant_id.to_be_bytes())
        .chain_update(scope.export_id.to_be_bytes())
        .chain_update(key_len.to_be_bytes())
        .chain_update(scope.key_id.as_bytes())
        .chain_update(count.to_be_bytes())
        .chain_update(manifest.total_bytes.to_be_bytes());

    let mut total = 0_u64;
    for (sequence, entry) in (1..=count).zip(manifest.entries) {
        if entry.sequence != sequence {
            return Err(Error::InvalidSequence);
        }
        if !(1..=MAX_PART_BYTES).contains(&entry.byte_count) {
            return Err(Error::InvalidSize);
        }
        total = total
            .checked_add(entry.byte_count)
            .filter(|&sum| sum <= MAX_EXPORT_BYTES)
            .ok_or(Error::InvalidSize)?;
        hash.update(sequence.to_be_bytes());
        hash.update(entry.byte_count.to_be_bytes());
        hash.update(parse_digest(entry.sha256)?.0);
        hash.update(parse_digest(entry.envelope_sha256)?.0);
    }
    if total != manifest.total_bytes {
        return Err(Error::InvalidSize);
    }
    Ok(Digest(hash.finalize().into()))
}

/// Verify both inventories in encounter order. All SHA-256 strings, including
/// the independent pin, must be nonzero, lowercase, 64-digit hexadecimal.
pub fn verify_export_chain(
    expected_scope: ExportScope<'_>,
    expected_manifest_sha256: &str,
    manifest: &ArchiveManifest<'_>,
    parts: &[ArchivePart<'_>],
) -> Result<VerificationSummary, Error> {
    check_scope(expected_scope)?;
    if manifest.scope != expected_scope {
        return Err(Error::InvalidScope);
    }
    let pin = parse_digest(expected_manifest_sha256)?;
    if !(1..=MAX_PARTS).contains(&parts.len()) || parts.len() != manifest.entries.len() {
        return Err(Error::InvalidCount);
    }
    if !digest_eq(parse_digest(manifest.sha256)?, pin)
        || !digest_eq(manifest_digest(manifest)?, pin)
    {
        return Err(Error::ManifestMismatch);
    }

    // The authenticated rows are exactly 1..=N. Matching lengths and sequence
    // numbers consume each row once and bound hashing even for aliased slices.
    let mut previous = None;
    for (part, entry) in parts.iter().zip(manifest.entries) {
        if part.scope != expected_scope {
            return Err(Error::InvalidScope);
        }
        if part.sequence != entry.sequence {
            return Err(Error::InvalidSequence);
        }
        if u64::try_from(part.ciphertext.len()) != Ok(entry.byte_count) {
            return Err(Error::InvalidSize);
        }
        if !(1..=MAX_ENVELOPE_BYTES).contains(&part.encryption_envelope.len()) {
            return Err(Error::InvalidEnvelope);
        }
        match (previous, part.previous_sha256) {
            (None, None) => {}
            (Some(parent), Some(hex)) if digest_eq(parent, parse_digest(hex)?) => {}
            _ => return Err(Error::PreviousDigestMismatch),
        }
        let envelope = Digest(Sha256::digest(part.encryption_envelope).into());
        if !digest_eq(envelope, parse_digest(entry.envelope_sha256)?) {
            return Err(Error::InvalidEnvelope);
        }
        let declared = parse_digest(part.sha256)?;
        if !digest_eq(declared, parse_digest(entry.sha256)?) {
            return Err(Error::PartMismatch);
        }
        let actual = Digest(Sha256::digest(part.ciphertext).into());
        if !digest_eq(actual, declared) {
            return Err(Error::PartMismatch);
        }
        previous = Some(actual);
    }
    Ok(VerificationSummary {
        part_count: parts.len(),
        total_bytes: manifest.total_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Independently encoded and hashed with .NET SHA256, including both
    // the complete two-part manifest and the valid one-part prefix.
    const SCOPE: ExportScope<'static> = ExportScope {
        tenant_id: 7,
        export_id: 19,
        key_id: "Key-A",
    };
    const FIRST: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const SECOND: &str = "4c8a43980498636e9c1d1595fa5d115af7937c2422dfe68a2520a52b7a5fb4de";
    const PIN: &str = "eda4adebcf0bbe44ff87c87cdadc08c555d1b6fd5c883fe8ff209e1e76f65cb6";
    const PREFIX: &str = "17f49cc40b719ddf79c36eaf1ffb5ce150877153519869a9e0d430d2e9911bf6";
    const PARTS: [ArchivePart<'static>; 2] = [
        ArchivePart {
            scope: SCOPE,
            sequence: 1,
            previous_sha256: None,
            sha256: FIRST,
            ciphertext: b"abc",
            encryption_envelope: b"wrap-1",
        },
        ArchivePart {
            scope: SCOPE,
            sequence: 2,
            previous_sha256: Some(FIRST),
            sha256: SECOND,
            ciphertext: b"defg",
            encryption_envelope: b"wrap-2",
        },
    ];
    const ROWS: [ManifestEntry<'static>; 2] = [
        ManifestEntry {
            sequence: 1,
            byte_count: 3,
            sha256: FIRST,
            envelope_sha256: "82d8d569ac36fa45eb0ffb5343ff3508c676abccc14fb5fa5bbb3a2f0421ec15",
        },
        ManifestEntry {
            sequence: 2,
            byte_count: 4,
            sha256: SECOND,
            envelope_sha256: "1de84fc1ec749ffa3fa882a4698e6e44941f7a3b506187052c730f38fe531a2b",
        },
    ];
    const MANIFEST: ArchiveManifest<'static> = ArchiveManifest {
        scope: SCOPE,
        entries: &ROWS,
        total_bytes: 7,
        sha256: PIN,
    };

    fn check(
        entries: &[ManifestEntry<'_>],
        parts: &[ArchivePart<'_>],
    ) -> Result<VerificationSummary, Error> {
        let manifest = ArchiveManifest {
            entries,
            ..MANIFEST
        };
        verify_export_chain(SCOPE, PIN, &manifest, parts)
    }

    #[test]
    fn accepts_pinned_archives_but_never_a_valid_prefix_of_another_export() {
        assert_eq!(
            check(&ROWS, &PARTS),
            Ok(VerificationSummary {
                part_count: 2,
                total_bytes: 7
            })
        );
        let prefix = ArchiveManifest {
            entries: &ROWS[..1],
            total_bytes: 3,
            sha256: PREFIX,
            ..MANIFEST
        };
        assert_eq!(
            verify_export_chain(SCOPE, PREFIX, &prefix, &PARTS[..1]),
            Ok(VerificationSummary {
                part_count: 1,
                total_bytes: 3
            })
        );
        assert_eq!(
            verify_export_chain(SCOPE, PIN, &prefix, &PARTS[..1]),
            Err(Error::ManifestMismatch)
        );
        let forged = ArchiveManifest {
            sha256: PIN,
            ..prefix
        };
        assert_eq!(
            verify_export_chain(SCOPE, PIN, &forged, &PARTS[..1]),
            Err(Error::ManifestMismatch)
        );
    }

    #[test]
    fn validates_authority_even_with_no_parts() {
        let long = "a".repeat(MAX_KEY_ID_BYTES + 1);
        for scope in [
            ExportScope {
                tenant_id: 0,
                ..SCOPE
            },
            ExportScope {
                export_id: -1,
                ..SCOPE
            },
            ExportScope {
                key_id: "",
                ..SCOPE
            },
            ExportScope {
                key_id: &long,
                ..SCOPE
            },
            ExportScope {
                key_id: "key A",
                ..SCOPE
            },
            ExportScope {
                key_id: "key\0",
                ..SCOPE
            },
            ExportScope {
                key_id: "key\u{202e}",
                ..SCOPE
            },
            ExportScope {
                key_id: "key\u{2066}",
                ..SCOPE
            },
            ExportScope {
                key_id: "key\u{2028}",
                ..SCOPE
            },
            ExportScope {
                key_id: "key\u{2029}",
                ..SCOPE
            },
        ] {
            let manifest = ArchiveManifest { scope, ..MANIFEST };
            assert_eq!(
                verify_export_chain(scope, PIN, &manifest, &[]),
                Err(Error::InvalidScope)
            );
        }
    }

    #[test]
    fn binds_each_scope_field_to_manifest_parts_and_pin() {
        for scope in [
            ExportScope {
                tenant_id: 8,
                ..SCOPE
            },
            ExportScope {
                export_id: 20,
                ..SCOPE
            },
            ExportScope {
                key_id: "key-A",
                ..SCOPE
            },
        ] {
            let manifest = ArchiveManifest { scope, ..MANIFEST };
            assert_eq!(
                verify_export_chain(SCOPE, PIN, &manifest, &PARTS),
                Err(Error::InvalidScope)
            );
            let mut parts = PARTS;
            parts[1].scope = scope;
            assert_eq!(check(&ROWS, &parts), Err(Error::InvalidScope));
            parts[0].scope = scope;
            assert_eq!(
                verify_export_chain(scope, PIN, &manifest, &parts),
                Err(Error::ManifestMismatch)
            );
        }
    }

    #[test]
    fn requires_exactly_one_row_per_part_in_order() {
        assert_eq!(check(&[], &[]), Err(Error::InvalidCount));
        assert_eq!(check(&ROWS, &PARTS[..1]), Err(Error::InvalidCount));
        assert_eq!(check(&ROWS[..1], &PARTS), Err(Error::InvalidCount));
        let mut rows = ROWS;
        let mut parts = PARTS;
        rows.swap(0, 1);
        parts.swap(0, 1);
        assert_eq!(check(&rows, &parts), Err(Error::InvalidSequence));
        assert_eq!(check(&ROWS, &parts), Err(Error::InvalidSequence));
        for (index, sequence) in [(0, 0), (0, 2), (1, 1), (1, 3), (1, u64::MAX)] {
            let mut parts = PARTS;
            let mut rows = ROWS;
            parts[index].sequence = sequence;
            rows[index].sequence = sequence;
            assert_eq!(check(&ROWS, &parts), Err(Error::InvalidSequence));
            assert_eq!(check(&rows, &parts), Err(Error::InvalidSequence));
        }
    }

    #[test]
    fn rejects_missing_spurious_and_incorrect_links() {
        for (index, link) in [(0, Some(FIRST)), (1, None), (1, Some(SECOND))] {
            let mut parts = PARTS;
            parts[index].previous_sha256 = link;
            assert_eq!(check(&ROWS, &parts), Err(Error::PreviousDigestMismatch));
        }
    }

    #[test]
    fn rejects_noncanonical_digests_in_every_position() {
        for bad in [
            String::new(),
            "a".repeat(63),
            "a".repeat(65),
            "0".repeat(64),
            FIRST.to_ascii_uppercase(),
            "g".repeat(64),
            format!("{}\n", "a".repeat(63)),
            format!("{}\u{202e}", "a".repeat(61)),
        ] {
            let invalid = Err(Error::InvalidDigest);
            assert_eq!(verify_export_chain(SCOPE, &bad, &MANIFEST, &PARTS), invalid);
            let manifest = ArchiveManifest {
                sha256: &bad,
                ..MANIFEST
            };
            assert_eq!(verify_export_chain(SCOPE, PIN, &manifest, &PARTS), invalid);
            let mut parts = PARTS;
            parts[1].sha256 = &bad;
            assert_eq!(check(&ROWS, &parts), invalid);
            parts[1] = ArchivePart {
                previous_sha256: Some(&bad),
                ..PARTS[1]
            };
            assert_eq!(check(&ROWS, &parts), invalid);
            let mut rows = ROWS;
            rows[1].sha256 = &bad;
            assert_eq!(check(&rows, &PARTS), invalid);
            rows[1] = ManifestEntry {
                envelope_sha256: &bad,
                ..ROWS[1]
            };
            assert_eq!(check(&rows, &PARTS), invalid);
        }
    }

    #[test]
    fn recomputes_manifest_and_payload_digests() {
        let mut parts = PARTS;
        parts[1].ciphertext = b"defh";
        assert_eq!(check(&ROWS, &parts), Err(Error::PartMismatch));
        // A self-consistent replacement still disagrees with the pinned row.
        let replacement = format!("{:x}", Sha256::digest(parts[1].ciphertext));
        parts[1].sha256 = &replacement;
        assert_eq!(check(&ROWS, &parts), Err(Error::PartMismatch));
        let mut rows = ROWS;
        rows[1].sha256 = &replacement;
        assert_eq!(check(&rows, &parts), Err(Error::ManifestMismatch));
        rows[1] = ManifestEntry {
            envelope_sha256: FIRST,
            ..ROWS[1]
        };
        assert_eq!(check(&rows, &PARTS), Err(Error::ManifestMismatch));
    }

    #[test]
    fn digest_comparison_detects_a_difference_at_every_position() -> Result<(), Error> {
        let digest = parse_digest(PIN)?;
        for offset in 0..32 {
            let mut changed = digest;
            changed.0[offset] ^= 1;
            assert!(!digest_eq(digest, changed));
        }
        Ok(())
    }

    #[test]
    fn requires_bounded_matching_envelopes_without_disclosing_evidence() {
        for envelope in [b"".as_slice(), b"wrap-1", &[1; MAX_ENVELOPE_BYTES + 1]] {
            let mut parts = PARTS;
            parts[1].encryption_envelope = envelope;
            let error = check(&ROWS, &parts).unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidEnvelope");
        }
    }

    #[test]
    fn enforces_actual_declared_and_aggregate_sizes() {
        let mut parts = PARTS;
        for bytes in [b"".as_slice(), b"abc", b"defgh"] {
            parts[1].ciphertext = bytes;
            assert_eq!(check(&ROWS, &parts), Err(Error::InvalidSize));
        }
        let mut rows = ROWS;
        for size in [0, 5, MAX_PART_BYTES + 1, u64::MAX] {
            rows[1].byte_count = size;
            assert_eq!(check(&rows, &PARTS), Err(Error::InvalidSize));
        }
        // Exercise the inclusive byte ceiling without allocating the archive.
        let count = MAX_EXPORT_BYTES / MAX_PART_BYTES;
        let mut entries: Vec<_> = (1..=count)
            .map(|sequence| ManifestEntry {
                sequence,
                byte_count: MAX_PART_BYTES,
                ..ROWS[0]
            })
            .collect();
        assert!(manifest_digest(&ArchiveManifest {
            entries: &entries,
            total_bytes: MAX_EXPORT_BYTES,
            ..MANIFEST
        })
        .is_ok());
        entries.push(ManifestEntry {
            sequence: count + 1,
            byte_count: 1,
            ..ROWS[0]
        });
        let oversized = ArchiveManifest {
            entries: &entries,
            total_bytes: MAX_EXPORT_BYTES + 1,
            ..MANIFEST
        };
        assert_eq!(manifest_digest(&oversized), Err(Error::InvalidSize));
    }

    #[test]
    fn caps_both_inventories_before_processing_entries() {
        let parts = vec![PARTS[0]; MAX_PARTS + 1];
        let rows = vec![ROWS[0]; MAX_PARTS + 1];
        assert_eq!(check(&rows, &parts), Err(Error::InvalidCount));
        assert_eq!(
            check(&rows[..MAX_PARTS], &parts[..MAX_PARTS]),
            Err(Error::InvalidSequence)
        );
    }
}
