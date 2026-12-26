//! Custodian evidence for an already authorized export. Keep the manifest
//! digest independently with the case. A bundle cannot establish its own origin.
use setjoin_contracts::ids::Digest;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HoldSnapshot {
    pub case_id: i64,
    pub custodian_id: i64,
    pub hold_epoch: u64,
    /// Inclusive limit in force at collection time.
    pub max_indexable_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ItemDigest {
    pub item_id: i64,
    pub sha256: Digest,
    pub byte_count: u64,
}

impl ItemDigest {
    /// Hash the exact exported bytes, including encryption when present.
    pub fn from_bytes(item_id: i64, bytes: &[u8]) -> Self {
        Self {
            item_id,
            sha256: Digest(Sha256::digest(bytes).into()),
            byte_count: bytes.len() as u64,
        }
    }
}

/// Supply explicit scanner findings. An incomplete scan always blocks indexing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexingFacts {
    pub encrypted: bool,
    pub password_protected: bool,
    pub format_supported: bool,
    pub corrupted: bool,
    pub scan_complete: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestItem {
    pub content: ItemDigest,
    /// Lowercase media type without parameters or filenames.
    pub mime_type: String,
    pub retained: bool,
    pub legal_hold: bool,
    pub indexing: IndexingFacts,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodianManifest {
    pub snapshot: HoldSnapshot,
    pub items: Vec<ManifestItem>,
    pub manifest_digest: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleError {
    InvalidSnapshot,
    EmptyBundle,
    InvalidItemId,
    InvalidItemDigest,
    InvalidMimeType,
    DuplicateItemId,
    NonCanonicalOrder,
    ManifestDigestMismatch,
    MissingItem,
    ExtraItem,
    ItemDigestMismatch,
    ByteCountMismatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NonIndexableReason {
    Encrypted,
    PasswordProtected,
    UnsupportedFormat,
    Oversize,
    Corrupted,
    ScanPending,
}

impl ManifestItem {
    pub fn non_indexable_reasons(
        &self,
        max_indexable_bytes: u64,
    ) -> impl Iterator<Item = NonIndexableReason> {
        use NonIndexableReason::*;
        let facts = self.indexing;
        [
            (facts.encrypted, Encrypted),
            (facts.password_protected, PasswordProtected),
            (!facts.format_supported, UnsupportedFormat),
            (self.content.byte_count > max_indexable_bytes, Oversize),
            (facts.corrupted, Corrupted),
            (!facts.scan_complete, ScanPending),
        ]
        .into_iter()
        .filter_map(|(applies, reason)| applies.then_some(reason))
    }
}

/// Counts distinct items overall. An item can appear under several reasons.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonIndexableReport {
    pub total_items: usize,
    pub non_indexable_items: usize,
    by_reason: BTreeMap<NonIndexableReason, Vec<i64>>,
}

impl CustodianManifest {
    pub fn build(
        snapshot: HoldSnapshot,
        mut items: Vec<ManifestItem>,
    ) -> Result<Self, BundleError> {
        items.sort_unstable_by_key(|item| item.content.item_id);
        let bytes = canonical_bytes(snapshot, &items)?;
        Ok(Self {
            snapshot,
            items,
            manifest_digest: Digest(Sha256::digest(bytes).into()),
        })
    }

    /// Compare with the case's trusted digest and an independent inventory
    /// computed from the delivered objects. Inventory order is immaterial.
    /// Release the report only after the complete inventory matches.
    pub fn verify(
        &self,
        expected_digest: Digest,
        observed: &[ItemDigest],
    ) -> Result<NonIndexableReport, BundleError> {
        let bytes = canonical_bytes(self.snapshot, &self.items)?;
        if self.manifest_digest != expected_digest
            || Digest(Sha256::digest(bytes).into()) != expected_digest
        {
            return Err(BundleError::ManifestDigestMismatch);
        }

        let mut inventory = BTreeMap::new();
        for item in observed {
            if inventory.insert(item.item_id, item).is_some() {
                return Err(BundleError::DuplicateItemId);
            }
        }
        for item in &self.items {
            let expected = item.content;
            let actual = inventory
                .remove(&expected.item_id)
                .ok_or(BundleError::MissingItem)?;
            if actual.sha256 != expected.sha256 {
                return Err(BundleError::ItemDigestMismatch);
            }
            if actual.byte_count != expected.byte_count {
                return Err(BundleError::ByteCountMismatch);
            }
        }
        if !inventory.is_empty() {
            return Err(BundleError::ExtraItem);
        }

        Ok(NonIndexableReport::classify(self))
    }
}

impl NonIndexableReport {
    /// Only numeric references leave the classifier, in ascending order.
    pub fn item_ids(&self, reason: NonIndexableReason) -> &[i64] {
        self.by_reason.get(&reason).map_or(&[], Vec::as_slice)
    }

    pub fn count(&self, reason: NonIndexableReason) -> usize {
        self.item_ids(reason).len()
    }

    fn classify(manifest: &CustodianManifest) -> Self {
        let mut report = Self {
            total_items: manifest.items.len(),
            non_indexable_items: 0,
            by_reason: BTreeMap::new(),
        };
        for item in &manifest.items {
            let mut blocked = false;
            for reason in item.non_indexable_reasons(manifest.snapshot.max_indexable_bytes) {
                blocked = true;
                report
                    .by_reason
                    .entry(reason)
                    .or_default()
                    .push(item.content.item_id);
            }
            report.non_indexable_items += usize::from(blocked);
        }
        report
    }
}

// RFC 6838 restricted names, with one canonical spelling for ASCII case.
fn valid_mime_name(name: &str) -> bool {
    (1..=127).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$&-^_.+".contains(&b))
}

/// V1 uses a version tag, big-endian 64-bit IDs, epoch, limit and count,
/// then strictly ascending items. Each contains an ID, 32 raw digest bytes,
/// a 64-bit byte count, a one-byte length and ASCII MIME bytes, followed
/// by one byte per flag (0 or 1). The manifest digest is external.
pub fn canonical_bytes(
    snapshot: HoldSnapshot,
    items: &[ManifestItem],
) -> Result<Vec<u8>, BundleError> {
    if snapshot.case_id <= 0
        || snapshot.custodian_id <= 0
        || snapshot.hold_epoch == 0
        || snapshot.max_indexable_bytes == 0
    {
        return Err(BundleError::InvalidSnapshot);
    }
    if items.is_empty() {
        return Err(BundleError::EmptyBundle);
    }
    let mut bytes = b"setjoin/custodian-bundle/v1\0".to_vec();
    bytes.extend(snapshot.case_id.to_be_bytes());
    bytes.extend(snapshot.custodian_id.to_be_bytes());
    bytes.extend(snapshot.hold_epoch.to_be_bytes());
    bytes.extend(snapshot.max_indexable_bytes.to_be_bytes());
    bytes.extend((items.len() as u64).to_be_bytes());
    let empty_digest = Digest(Sha256::digest(b"").into());
    let mut previous = 0;
    for item in items {
        let content = item.content;
        if content.item_id <= 0 {
            return Err(BundleError::InvalidItemId);
        }
        if content.item_id == previous {
            return Err(BundleError::DuplicateItemId);
        }
        if content.item_id < previous {
            return Err(BundleError::NonCanonicalOrder);
        }
        previous = content.item_id;
        // Reject placeholder digests and impossible empty-object metadata.
        if content.sha256 == Digest([0; 32])
            || (content.byte_count == 0) != (content.sha256 == empty_digest)
        {
            return Err(BundleError::InvalidItemDigest);
        }
        let mime = &item.mime_type;
        let mime_len = u8::try_from(mime.len()).map_err(|_| BundleError::InvalidMimeType)?;
        if !mime
            .split_once('/')
            .is_some_and(|(kind, subtype)| valid_mime_name(kind) && valid_mime_name(subtype))
        {
            return Err(BundleError::InvalidMimeType);
        }
        bytes.extend(content.item_id.to_be_bytes());
        bytes.extend(content.sha256.0);
        bytes.extend(content.byte_count.to_be_bytes());
        bytes.push(mime_len);
        bytes.extend_from_slice(mime.as_bytes());
        let facts = item.indexing;
        bytes.extend([
            u8::from(item.retained),
            u8::from(item.legal_hold),
            u8::from(facts.encrypted),
            u8::from(facts.password_protected),
            u8::from(facts.format_supported),
            u8::from(facts.corrupted),
            u8::from(facts.scan_complete),
        ]);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use NonIndexableReason::*;

    const SNAPSHOT: HoldSnapshot = HoldSnapshot {
        case_id: 11,
        custodian_id: 22,
        hold_epoch: 33,
        max_indexable_bytes: 3,
    };

    fn item(id: i64, data: &[u8]) -> ManifestItem {
        ManifestItem {
            content: ItemDigest::from_bytes(id, data),
            mime_type: "text/plain".into(),
            retained: true,
            legal_hold: false,
            indexing: IndexingFacts {
                encrypted: false,
                password_protected: false,
                format_supported: true,
                corrupted: false,
                scan_complete: true,
            },
        }
    }

    fn manifest() -> CustodianManifest {
        CustodianManifest::build(SNAPSHOT, vec![item(10, b""), item(2, b"abc")]).unwrap()
    }

    #[test]
    fn canonical_v1_matches_independent_digest_in_both_input_orders() {
        let bundle = manifest();
        let sorted = vec![item(2, b"abc"), item(10, b"")];
        assert_eq!(bundle.items, sorted);
        assert_eq!(bundle, CustodianManifest::build(SNAPSHOT, sorted).unwrap());
        assert_eq!(canonical_bytes(SNAPSHOT, &bundle.items).unwrap().len(), 200);
        assert_eq!(
            bundle.items[0].content.sha256,
            Digest::from_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
                .unwrap()
        );
        let pin =
            Digest::from_hex("4ad0873c6101a0d6cd584c4835ce9b1c333ce6ecc0f971c95b2c1828ecf7d14a")
                .unwrap();
        assert_eq!(bundle.manifest_digest, pin);
        let observed = [
            ItemDigest::from_bytes(10, b""),
            ItemDigest::from_bytes(2, b"abc"),
        ];
        let report = bundle.verify(pin, &observed).unwrap();
        assert_eq!((report.total_items, report.non_indexable_items), (2, 0));
        assert_eq!(report.count(Oversize), 0);
        assert!(report.item_ids(ScanPending).is_empty());
    }

    #[test]
    fn every_snapshot_and_item_field_is_bound_to_the_digest() {
        let bundle = manifest();
        let edits: &[fn(&mut CustodianManifest)] = &[
            |m| m.snapshot.case_id += 1,
            |m| m.snapshot.custodian_id += 1,
            |m| m.snapshot.hold_epoch += 1,
            |m| m.snapshot.max_indexable_bytes += 1,
            |m| m.items[0].content.item_id += 1,
            |m| m.items[0].content.sha256.0[0] ^= 1,
            |m| m.items[0].content.byte_count += 1,
            |m| m.items[0].mime_type = "text/html".into(),
            |m| m.items[0].retained = false,
            |m| m.items[0].legal_hold = true,
            |m| m.items[0].indexing.encrypted = true,
            |m| m.items[0].indexing.password_protected = true,
            |m| m.items[0].indexing.format_supported = false,
            |m| m.items[0].indexing.corrupted = true,
            |m| m.items[0].indexing.scan_complete = false,
            |m| m.manifest_digest.0[0] ^= 1,
        ];
        for edit in edits {
            let mut changed = bundle.clone();
            edit(&mut changed);
            assert_eq!(
                changed.verify(bundle.manifest_digest, &[]),
                Err(BundleError::ManifestDigestMismatch)
            );
        }
    }

    #[test]
    fn rehashing_a_changed_hold_cannot_replace_the_trusted_pin() {
        let original = manifest();
        let mut items = original.items;
        items[0].legal_hold = true;
        let replacement = CustodianManifest::build(SNAPSHOT, items).unwrap();
        let observed = [
            ItemDigest::from_bytes(2, b"abc"),
            ItemDigest::from_bytes(10, b""),
        ];
        assert_eq!(
            replacement.verify(original.manifest_digest, &observed),
            Err(BundleError::ManifestDigestMismatch)
        );
    }

    #[test]
    fn rejects_duplicate_ids_at_build_and_verification_and_never_resorts_evidence() {
        assert_eq!(
            CustodianManifest::build(SNAPSHOT, vec![item(2, b"a"), item(3, b""), item(2, b"b")]),
            Err(BundleError::DuplicateItemId)
        );
        let mut bundle = manifest();
        let pin = bundle.manifest_digest;
        let first = bundle.items[0].content;
        let second = bundle.items[1].content;
        assert_eq!(
            bundle.verify(pin, &[first, second, first]),
            Err(BundleError::DuplicateItemId)
        );
        bundle.items.reverse();
        assert_eq!(
            bundle.verify(pin, &[first, second]),
            Err(BundleError::NonCanonicalOrder)
        );
        bundle.items[0].content.item_id = first.item_id;
        assert_eq!(
            bundle.verify(pin, &[first, second]),
            Err(BundleError::DuplicateItemId)
        );
    }

    #[test]
    fn inventory_requires_exact_ids_digests_and_lengths() {
        let bundle = manifest();
        let pin = bundle.manifest_digest;
        let first = ItemDigest::from_bytes(2, b"abc");
        let second = ItemDigest::from_bytes(10, b"");
        let extra = ItemDigest::from_bytes(99, b"abc");
        assert_eq!(bundle.verify(pin, &[first]), Err(BundleError::MissingItem));
        assert_eq!(
            bundle.verify(pin, &[second, extra]),
            Err(BundleError::MissingItem)
        );
        assert_eq!(
            bundle.verify(pin, &[first, second, extra]),
            Err(BundleError::ExtraItem)
        );
        let changed = ItemDigest::from_bytes(2, b"abd");
        assert_eq!(
            bundle.verify(pin, &[changed, second]),
            Err(BundleError::ItemDigestMismatch)
        );
        let truncated = ItemDigest {
            byte_count: 2,
            ..first
        };
        assert_eq!(
            bundle.verify(pin, &[truncated, second]),
            Err(BundleError::ByteCountMismatch)
        );
    }

    #[test]
    fn rejects_incomplete_or_invalid_evidence() {
        for snapshot in [
            HoldSnapshot {
                case_id: 0,
                ..SNAPSHOT
            },
            HoldSnapshot {
                custodian_id: -1,
                ..SNAPSHOT
            },
            HoldSnapshot {
                hold_epoch: 0,
                ..SNAPSHOT
            },
            HoldSnapshot {
                max_indexable_bytes: 0,
                ..SNAPSHOT
            },
        ] {
            assert_eq!(
                canonical_bytes(snapshot, &[item(1, b"a")]),
                Err(BundleError::InvalidSnapshot)
            );
        }
        assert_eq!(
            canonical_bytes(SNAPSHOT, &[]),
            Err(BundleError::EmptyBundle)
        );
        assert_eq!(
            canonical_bytes(SNAPSHOT, &[item(0, b"")]),
            Err(BundleError::InvalidItemId)
        );
        let mut invalid = item(1, b"abc");
        invalid.content.byte_count = 0;
        assert_eq!(
            canonical_bytes(SNAPSHOT, std::slice::from_ref(&invalid)),
            Err(BundleError::InvalidItemDigest)
        );
        invalid.content.byte_count = 3;
        invalid.content.sha256 = Digest([0; 32]);
        assert_eq!(
            canonical_bytes(SNAPSHOT, &[invalid]),
            Err(BundleError::InvalidItemDigest)
        );
    }

    #[test]
    fn rejects_mime_parameters_control_characters_and_unbounded_names() {
        let mut entry = item(1, b"");
        for mime in [
            "",
            "/plain",
            "text/",
            "Text/Plain",
            "text/*",
            "text/plain/extra",
            "text/plain; name=private",
            "text/plain\n",
            "text/\0plain",
            &format!("text/{}", "a".repeat(128)),
        ] {
            entry.mime_type = mime.into();
            assert_eq!(
                canonical_bytes(SNAPSHOT, std::slice::from_ref(&entry)),
                Err(BundleError::InvalidMimeType)
            );
        }
        entry.mime_type = "application/vnd.example+json".into();
        assert!(canonical_bytes(SNAPSHOT, &[entry]).is_ok());
    }

    #[test]
    fn overlapping_reasons_count_each_id_once_and_preserve_equal_content() {
        let mut encrypted = item(7, b"abc");
        encrypted.indexing.encrypted = true;
        encrypted.indexing.password_protected = true;
        let mut pending = item(3, b"abc");
        pending.indexing.encrypted = true;
        pending.indexing.scan_complete = false;
        let mut unsupported = item(4, b"abc");
        unsupported.indexing.format_supported = false;
        let mut corrupt = item(8, b"");
        corrupt.indexing.corrupted = true;
        let entries = vec![
            encrypted,
            item(1, b"abc"),
            corrupt,
            pending,
            unsupported,
            item(6, b"abcd"),
        ];
        let observed: Vec<_> = entries.iter().map(|entry| entry.content).collect();
        let bundle = CustodianManifest::build(SNAPSHOT, entries).unwrap();
        let report = bundle.verify(bundle.manifest_digest, &observed).unwrap();
        assert_eq!(report.total_items, 6);
        assert_eq!(report.non_indexable_items, 5);
        assert_eq!(report.count(Encrypted), 2);
        assert_eq!(report.item_ids(Encrypted), &[3, 7]);
        assert_eq!(report.item_ids(PasswordProtected), &[7]);
        assert_eq!(report.item_ids(UnsupportedFormat), &[4]);
        assert_eq!(report.item_ids(Oversize), &[6]);
        assert_eq!(report.item_ids(Corrupted), &[8]);
        assert_eq!(report.item_ids(ScanPending), &[3]);
    }
}
