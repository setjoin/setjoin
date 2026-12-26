//! Evidence for one authorized tenant and case, possibly several custodians.
//! The caller supplies that tenant's hold registry, search membership and
//! approved redaction decisions. Keep the final digest independently with the
//! case. A digest received with the bundle cannot authenticate its origin.
//!
//! Items are the exported, post-redaction bytes. For PST the caller extracts
//! them independently and supplies the entire archive as ordered chunks. This
//! module verifies both inventories without interpreting PST or redacting mail.
//! For EML the chunks must also reproduce the primary objects in key order.
//! Both formats allow up to 8192 nonempty chunks of at most 8 MiB each,
//! subject to the export's 512 MiB limit on the complete delivery.
//! Only aggregate results and errors implement Debug for evidence reporting.
#![forbid(unsafe_code)]

use crate::ediscovery_export_manifest::{
    ExportItem, ExportManifest, ExportObject, ItemKey, ManifestError, VerificationSummary,
    MAX_EXPORT_BYTES, MAX_ITEMS,
};
use crate::ediscovery_hold::HoldManager;
use setjoin_contracts::ids::Digest;
use sha2::{Digest as _, Sha256};

pub const MAX_CHUNKS: usize = 8192;
pub const MAX_CHUNK_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Format {
    Pst,
    Eml,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BundleScope {
    pub tenant_id: i64,
    pub case_id: i64,
    pub format: Format,
}

/// One stamp per changed source, including duplicates. Omission means unchanged.
/// The decision digest commits to the approved redaction record without copying
/// sensitive reasons or original mail into the bundle.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RedactionStamp {
    pub key: ItemKey,
    pub original_sha256: Digest,
    pub decision_sha256: Digest,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ChunkRecord {
    pub byte_count: u64,
    pub sha256: Digest,
    pub chain_digest: Digest,
}

#[derive(Clone, Eq, PartialEq)]
pub struct BundleManifest {
    pub scope: BundleScope,
    pub export: ExportManifest,
    pub redactions: Vec<RedactionStamp>,
    pub chunks: Vec<ChunkRecord>,
    pub digest: Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BundleSummary {
    pub inventory: VerificationSummary,
    pub redaction_count: usize,
    pub chunk_count: usize,
    pub bundle_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundleError {
    InvalidScope,
    Manifest(ManifestError),
    InvalidRedaction,
    InvalidChunkCount,
    SizeLimit,
    Truncated,
    UnexpectedTail,
    ChunkMismatch,
    EmlMismatch,
    DigestMismatch,
}

impl BundleManifest {
    /// Each nonempty EML file starts on a chunk boundary. Supply stamps in
    /// strictly ascending source key order. Preserve the exact chunk boundaries.
    pub fn build(
        scope: BundleScope,
        holds: &HoldManager,
        items: &[ExportItem<'_>],
        redactions: &[RedactionStamp],
        chunks: &[&[u8]],
    ) -> Result<Self, BundleError> {
        check_scope(scope)?;
        let bytes = check_sizes(chunks)?;
        let export = ExportManifest::build(holds, items).map_err(BundleError::Manifest)?;
        let mut head = header(scope, &export, redactions)?;
        if scope.format == Format::Eml {
            check_eml(&export, chunks)?;
        }
        let mut records = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            let record = link(head, records.len(), chunk)?;
            head = record.chain_digest;
            records.push(record);
        }
        Ok(Self {
            scope,
            export,
            redactions: redactions.to_vec(),
            chunks: records,
            digest: seal(head, chunks.len(), bytes)?,
        })
    }

    /// Require the authorized scope and a trusted final digest. Supply one
    /// delivered object per primary, as for ExportManifest::verify. Never
    /// normalize a received manifest or accept an internally valid prefix.
    pub fn verify(
        &self,
        expected_scope: BundleScope,
        expected_digest: Digest,
        holds: &HoldManager,
        objects: &[ExportObject<'_>],
        chunks: &[&[u8]],
    ) -> Result<BundleSummary, BundleError> {
        check_scope(expected_scope)?;
        if self.scope != expected_scope {
            return Err(BundleError::InvalidScope);
        }
        if self.digest != expected_digest || expected_digest == Digest([0; 32]) {
            return Err(BundleError::DigestMismatch);
        }
        if !(1..=MAX_CHUNKS).contains(&self.chunks.len()) {
            return Err(BundleError::InvalidChunkCount);
        }
        match chunks.len().cmp(&self.chunks.len()) {
            std::cmp::Ordering::Less => return Err(BundleError::Truncated),
            std::cmp::Ordering::Greater => return Err(BundleError::UnexpectedTail),
            std::cmp::Ordering::Equal => {}
        }
        let bundle_bytes = check_sizes(chunks)?;
        let mut head = header(self.scope, &self.export, &self.redactions)?;
        for (index, (record, chunk)) in self.chunks.iter().zip(chunks).enumerate() {
            let actual = link(head, index, chunk)?;
            if *record != actual {
                return Err(BundleError::ChunkMismatch);
            }
            head = actual.chain_digest;
        }
        if seal(head, chunks.len(), bundle_bytes)? != expected_digest {
            return Err(BundleError::DigestMismatch);
        }
        // Only now is the embedded export digest pinned by the trusted seal.
        let inventory = self
            .export
            .verify(self.export.manifest_digest, holds, objects)
            .map_err(BundleError::Manifest)?;
        if self.scope.format == Format::Eml {
            check_eml(&self.export, chunks)?;
        }
        Ok(BundleSummary {
            inventory,
            redaction_count: self.redactions.len(),
            chunk_count: chunks.len(),
            bundle_bytes,
        })
    }
}

fn check_scope(scope: BundleScope) -> Result<(), BundleError> {
    if scope.tenant_id <= 0 || scope.case_id <= 0 {
        return Err(BundleError::InvalidScope);
    }
    Ok(())
}

fn length(n: usize) -> Result<u64, BundleError> {
    u64::try_from(n).map_err(|_| BundleError::SizeLimit)
}

/// Bound hashing work before reading even the first chunk. Aliased buffers
/// count once per occurrence.
fn check_sizes(chunks: &[&[u8]]) -> Result<u64, BundleError> {
    if !(1..=MAX_CHUNKS).contains(&chunks.len()) {
        return Err(BundleError::InvalidChunkCount);
    }
    chunks.iter().try_fold(0_u64, |total, chunk| {
        let size = length(chunk.len())?;
        total
            .checked_add(size)
            .filter(|&sum| (1..=MAX_CHUNK_BYTES).contains(&size) && sum <= MAX_EXPORT_BYTES)
            .ok_or(BundleError::SizeLimit)
    })
}

// V1 uses fixed-width big-endian 64-bit integers, raw SHA-256 digests and
// one format byte. The export digest covers every hold, snapshot, custodian,
// mailbox, item digest, length and duplicate link, even for unstamped rows.
fn header(
    scope: BundleScope,
    export: &ExportManifest,
    stamps: &[RedactionStamp],
) -> Result<Digest, BundleError> {
    if !(1..=MAX_ITEMS).contains(&export.entries.len()) {
        return Err(BundleError::Manifest(ManifestError::InvalidCount));
    }
    if export
        .entries
        .iter()
        .any(|e| e.binding.scope.case_id != scope.case_id)
    {
        return Err(BundleError::InvalidScope);
    }
    if stamps.len() > export.entries.len() {
        return Err(BundleError::InvalidRedaction);
    }
    let format = match scope.format {
        Format::Pst => 1,
        Format::Eml => 2,
    };
    let mut hash = Sha256::new()
        .chain_update(b"setjoin/ediscovery-bundle/v1/header\0")
        .chain_update(scope.tenant_id.to_be_bytes())
        .chain_update(scope.case_id.to_be_bytes())
        .chain_update([format])
        .chain_update(export.manifest_digest.0)
        .chain_update(length(stamps.len())?.to_be_bytes());
    let mut rows = export.entries.iter();
    for stamp in stamps {
        // Consuming each match enforces unique, ascending keys on the
        // canonical inventory. Export verification checks its order in full.
        let row = rows
            .find(|entry| entry.key() == stamp.key)
            .ok_or(BundleError::InvalidRedaction)?;
        if stamp.decision_sha256 == Digest([0; 32])
            || stamp.original_sha256 == Digest([0; 32])
            || stamp.original_sha256 == row.content.sha256
        {
            return Err(BundleError::InvalidRedaction);
        }
        hash.update(stamp.key.custodian_id.to_be_bytes());
        hash.update(stamp.key.mailbox_id.to_be_bytes());
        hash.update(stamp.key.item_id.to_be_bytes());
        hash.update(stamp.original_sha256.0);
        hash.update(stamp.decision_sha256.0);
    }
    Ok(Digest(hash.finalize().into()))
}

fn link(parent: Digest, index: usize, chunk: &[u8]) -> Result<ChunkRecord, BundleError> {
    let byte_count = length(chunk.len())?;
    let sha256 = Digest(Sha256::digest(chunk).into());
    let hash = Sha256::new()
        .chain_update(b"setjoin/ediscovery-bundle/v1/chunk\0")
        .chain_update(parent.0)
        .chain_update(length(index)?.to_be_bytes())
        .chain_update(byte_count.to_be_bytes())
        .chain_update(sha256.0)
        .finalize();
    Ok(ChunkRecord {
        byte_count,
        sha256,
        chain_digest: Digest(hash.into()),
    })
}

fn seal(head: Digest, count: usize, bytes: u64) -> Result<Digest, BundleError> {
    let hash = Sha256::new()
        .chain_update(b"setjoin/ediscovery-bundle/v1/seal\0")
        .chain_update(head.0)
        .chain_update(length(count)?.to_be_bytes())
        .chain_update(bytes.to_be_bytes())
        .finalize();
    Ok(Digest(hash.into()))
}

/// Walk whole chunks without assembling a second copy of a message.
fn check_eml(export: &ExportManifest, chunks: &[&[u8]]) -> Result<(), BundleError> {
    let mut remaining = chunks.iter();
    for entry in &export.entries {
        if export.duplicates.contains_key(&entry.key()) {
            continue;
        }
        let mut left = entry.content.byte_count;
        let mut hash = Sha256::new();
        while left > 0 {
            let chunk = remaining.next().ok_or(BundleError::EmlMismatch)?;
            left = left
                .checked_sub(length(chunk.len())?)
                .ok_or(BundleError::EmlMismatch)?;
            hash.update(chunk);
        }
        if Digest(hash.finalize().into()) != entry.content.sha256 {
            return Err(BundleError::EmlMismatch);
        }
    }
    if remaining.next().is_some() {
        return Err(BundleError::EmlMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custodian_bundle::HoldSnapshot;
    use crate::ediscovery_hold::{HoldBinding, HoldScope, ReleaseApproval};
    use BundleError::*;

    const SCOPE: BundleScope = BundleScope {
        tenant_id: 7,
        case_id: 11,
        format: Format::Eml,
    };
    const FIRST: HoldBinding = HoldBinding {
        hold_id: 3101,
        scope: HoldScope {
            case_id: 11,
            custodian_id: 22001,
            mailbox_id: 4401,
            search_id: Some(5501),
        },
        placed_at_unix_seconds: 66,
    };
    const SECOND: HoldBinding = HoldBinding {
        hold_id: 3102,
        scope: HoldScope {
            custodian_id: 22002,
            mailbox_id: 4402,
            search_id: None,
            ..FIRST.scope
        },
        ..FIRST
    };
    const STAMP: RedactionStamp = RedactionStamp {
        key: ItemKey {
            custodian_id: 22001,
            mailbox_id: 4401,
            item_id: 1001,
        },
        original_sha256: Digest([4; 32]),
        decision_sha256: Digest([5; 32]),
    };
    const CHUNKS: &[&[u8]] = &[b"a", b"bc", b"def"];

    fn holds() -> HoldManager {
        let mut holds = HoldManager::default();
        holds.place(FIRST).unwrap();
        holds.place(SECOND).unwrap();
        holds
    }

    fn items() -> [ExportItem<'static>; 3] {
        let item = |binding: HoldBinding, item_id, bytes| ExportItem {
            binding,
            snapshot: HoldSnapshot {
                case_id: 11,
                custodian_id: binding.scope.custodian_id,
                hold_epoch: 77,
                max_indexable_bytes: 88,
            },
            item_id,
            bytes,
        };
        [
            item(SECOND, 1001, b"abc"),
            item(FIRST, 1002, b"def"),
            item(FIRST, 1001, b"abc"),
        ]
    }

    fn objects() -> [ExportObject<'static>; 2] {
        [b"def".as_slice(), b"abc"].map(|bytes| ExportObject {
            sha256: Digest(Sha256::digest(bytes).into()),
            bytes,
        })
    }

    fn build(format: Format, chunks: &[&[u8]]) -> BundleManifest {
        BundleManifest::build(
            BundleScope { format, ..SCOPE },
            &holds(),
            &items(),
            &[STAMP],
            chunks,
        )
        .unwrap()
    }

    #[test]
    fn v1_vectors_cover_both_formats_and_only_counts_are_reported() {
        for (format, vector) in [
            (
                Format::Eml,
                "9d30a49fc0793f4e445b0903727e3c6dee2064dd77171e69836c05d90ad0c7fb",
            ),
            (
                Format::Pst,
                "ebf876f5c122c55f85f38ee8bc40d19fc7a38a8b7887a1cb3e8df8de163139d3",
            ),
        ] {
            let bundle = build(format, CHUNKS);
            let pin = Digest::from_hex(vector).unwrap();
            let summary = bundle
                .verify(bundle.scope, pin, &holds(), &objects(), CHUNKS)
                .unwrap();
            assert_eq!(
                format!("{summary:?}"),
                "BundleSummary { inventory: VerificationSummary { custodian_count: 2, item_count: 3, primary_count: 2, duplicate_count: 1, logical_bytes: 9, exported_bytes: 6 }, redaction_count: 1, chunk_count: 3, bundle_bytes: 6 }"
            );
        }
    }

    #[test]
    fn authorized_scope_and_embedded_scope_must_both_match_the_pin() {
        let bundle = build(Format::Eml, CHUNKS);
        for scope in [
            BundleScope {
                tenant_id: 8,
                ..SCOPE
            },
            BundleScope {
                case_id: 12,
                ..SCOPE
            },
            BundleScope {
                format: Format::Pst,
                ..SCOPE
            },
        ] {
            let check =
                |b: &BundleManifest| b.verify(scope, bundle.digest, &holds(), &objects(), CHUNKS);
            assert_eq!(check(&bundle), Err(InvalidScope));
            let mut relabeled = bundle.clone();
            relabeled.scope = scope;
            assert!(check(&relabeled).is_err());
        }
        for scope in [
            BundleScope {
                tenant_id: 0,
                ..SCOPE
            },
            BundleScope {
                case_id: -1,
                ..SCOPE
            },
            BundleScope {
                case_id: 12,
                ..SCOPE
            },
        ] {
            assert_eq!(
                BundleManifest::build(scope, &holds(), &items(), &[], CHUNKS).err(),
                Some(InvalidScope)
            );
        }
    }

    #[test]
    fn stamps_must_identify_changed_sources_once_in_key_order() {
        let later = RedactionStamp {
            key: ItemKey {
                item_id: 1002,
                ..STAMP.key
            },
            ..STAMP
        };
        let make = |stamps: &[RedactionStamp]| {
            BundleManifest::build(SCOPE, &holds(), &items(), stamps, CHUNKS)
        };
        assert!(make(&[STAMP, later]).is_ok());
        for stamps in [
            vec![STAMP, STAMP],
            vec![later, STAMP],
            vec![RedactionStamp {
                key: ItemKey {
                    item_id: 1003,
                    ..STAMP.key
                },
                ..STAMP
            }],
            vec![RedactionStamp {
                decision_sha256: Digest([0; 32]),
                ..STAMP
            }],
            vec![RedactionStamp {
                original_sha256: Digest([0; 32]),
                ..STAMP
            }],
            vec![RedactionStamp {
                original_sha256: objects()[1].sha256,
                ..STAMP
            }],
        ] {
            assert_eq!(make(&stamps).err(), Some(InvalidRedaction));
        }
        let pin = make(&[STAMP]).unwrap().digest;
        for mut alternate in [
            make(&[]).unwrap(),
            make(&[later]).unwrap(),
            make(&[RedactionStamp {
                decision_sha256: Digest([6; 32]),
                ..STAMP
            }])
            .unwrap(),
            make(&[RedactionStamp {
                original_sha256: Digest([7; 32]),
                ..STAMP
            }])
            .unwrap(),
        ] {
            assert_eq!(
                alternate.verify(SCOPE, pin, &holds(), &objects(), CHUNKS),
                Err(DigestMismatch)
            );
            alternate.digest = pin;
            assert_eq!(
                alternate.verify(SCOPE, pin, &holds(), &objects(), CHUNKS),
                Err(DigestMismatch)
            );
        }
    }

    #[test]
    fn altered_inventory_or_released_duplicate_hold_fails_closed() {
        let bundle = build(Format::Eml, CHUNKS);
        let pin = bundle.digest;
        let mut registry = holds();
        let verify = |b: &BundleManifest| b.verify(SCOPE, pin, &registry, &objects(), CHUNKS);
        let edits: &[fn(&mut BundleManifest)] = &[
            |b| b.export.entries[2].binding.scope.custodian_id += 1,
            |b| b.export.entries[1].content.sha256 = Digest([9; 32]),
            |b| b.export.entries[0].snapshot.hold_epoch += 1,
            |b| b.export.duplicates.clear(),
            |b| b.export.entries.swap(0, 1),
            |b| b.export.manifest_digest = Digest([1; 32]),
        ];
        for edit in edits {
            let mut changed = bundle.clone();
            edit(&mut changed);
            assert!(verify(&changed).is_err());
        }
        let mut wrong = objects();
        wrong[0].bytes = b"xyz";
        let error = bundle
            .verify(SCOPE, pin, &registry, &wrong, CHUNKS)
            .unwrap_err();
        assert_eq!(format!("{error:?}"), "Manifest(ContentMismatch)");
        let approvals = [1, 2].map(|approver_id| ReleaseApproval {
            hold_id: SECOND.hold_id,
            request_id: 1,
            approver_id,
            approved_at_unix_seconds: 70,
        });
        registry.release(SECOND.hold_id, &approvals, 71).unwrap();
        assert_eq!(
            bundle.verify(SCOPE, pin, &registry, &objects(), CHUNKS),
            Err(Manifest(ManifestError::HoldMismatch))
        );
    }

    #[test]
    fn pst_seal_covers_archive_and_extracted_inventory_independently() {
        let archive: &[&[u8]] = &[b"!BDN", b"\x00\xff\x01"];
        let bundle = build(Format::Pst, archive);
        let check = |b: &BundleManifest, delivered: &[ExportObject<'_>]| {
            b.verify(bundle.scope, bundle.digest, &holds(), delivered, archive)
        };
        assert_eq!(check(&bundle, &objects()).unwrap().bundle_bytes, 7);
        assert_eq!(
            check(&bundle, &[]),
            Err(Manifest(ManifestError::InventoryMismatch))
        );

        // A complete, valid replacement inventory cannot be spliced onto
        // the same archive under the original case pin.
        let mut sources = items();
        sources[1].bytes = b"xyz";
        let mut replaced = bundle.clone();
        replaced.export = ExportManifest::build(&holds(), &sources).unwrap();
        let mut delivered = objects();
        delivered[0] = ExportObject {
            sha256: Digest(Sha256::digest(b"xyz").into()),
            bytes: b"xyz",
        };
        assert_eq!(check(&replaced, &delivered), Err(ChunkMismatch));
    }

    #[test]
    fn ordered_chunks_and_every_record_field_are_checked() {
        let bundle = build(Format::Pst, CHUNKS);
        let check = |b: &BundleManifest, chunks: &[&[u8]]| {
            b.verify(bundle.scope, bundle.digest, &holds(), &objects(), chunks)
        };
        assert_eq!(check(&bundle, &[]), Err(Truncated));
        assert_eq!(check(&bundle, &[b"a", b"bc"]), Err(Truncated));
        assert_eq!(
            check(&bundle, &[b"a", b"bc", b"def", b"g"]),
            Err(UnexpectedTail)
        );
        for bad in [
            [b"a".as_slice(), b"bc", b"de"],
            [b"a", b"bc", b"deg"],
            [b"ab", b"c", b"def"],
            [b"bc", b"a", b"def"],
            [b"a", b"a", b"def"],
        ] {
            assert_eq!(check(&bundle, &bad), Err(ChunkMismatch));
        }
        let edits: &[fn(&mut ChunkRecord)] = &[
            |r| r.byte_count = u64::MAX,
            |r| r.sha256 = Digest([0; 32]),
            |r| r.chain_digest = Digest([0; 32]),
        ];
        for edit in edits {
            let mut changed = bundle.clone();
            edit(&mut changed.chunks[1]);
            assert_eq!(check(&changed, CHUNKS), Err(ChunkMismatch));
        }
        // Even a fully rebuilt fork or valid prefix with the original seal
        // pasted back over its new seal must fail finalization.
        for changed in [&[b"a".as_slice(), b"bc"][..], &[b"a", b"bc", b"deg"]] {
            let mut fork = build(Format::Pst, changed);
            fork.digest = bundle.digest;
            assert_eq!(check(&fork, changed), Err(DigestMismatch));
        }
    }

    #[test]
    fn eml_requires_complete_primary_files_with_no_cross_file_chunks() {
        let make = |chunks: &[&[u8]]| BundleManifest::build(SCOPE, &holds(), &items(), &[], chunks);
        assert!(make(&[b"abc", b"def"]).is_ok());
        for bad in [
            &[b"abc".as_slice()][..],
            &[b"def", b"abc"],
            &[b"abc", b"dEf"],
            &[b"abcd", b"ef"],
            &[b"abc", b"def", b"abc"],
        ] {
            assert_eq!(make(bad).err(), Some(EmlMismatch));
        }
    }

    #[test]
    fn chunk_limits_are_inclusive_and_charge_repeated_slices() {
        assert_eq!(check_sizes(&[]), Err(InvalidChunkCount));
        assert_eq!(check_sizes(&[b""]), Err(SizeLimit));
        let mut many = vec![b"x".as_slice(); MAX_CHUNKS];
        assert_eq!(check_sizes(&many), Ok(8192));
        many.push(b"x");
        assert_eq!(check_sizes(&many), Err(InvalidChunkCount));
        let bytes = vec![0; usize::try_from(MAX_CHUNK_BYTES).unwrap() + 1];
        assert_eq!(check_sizes(&[&bytes]), Err(SizeLimit));
        let full = &bytes[1..];
        let mut chunks = vec![full; usize::try_from(MAX_EXPORT_BYTES / MAX_CHUNK_BYTES).unwrap()];
        assert_eq!(check_sizes(&chunks), Ok(MAX_EXPORT_BYTES));
        chunks.push(b"x");
        assert_eq!(check_sizes(&chunks), Err(SizeLimit));
    }
}
