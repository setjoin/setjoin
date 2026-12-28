//! Offline PST retention evidence for the H14 exit drill (#1569, #1528, #1199).
//!
//! Freeze a complete, independently counted source inventory and register its
//! digest in trusted storage. Supply fresh scoped measurements from the drill
//! target, including effective protection at the verification instant. The
//! caller owns authorization, decoding and hashing the actual archive and items.
//! This comparison neither releases holds nor authorizes deletion.

use crate::recovery::{digest_shape, stable};
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PstArchive {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub format_version: u16,
    pub size_bytes: u64,
    pub sha256: String,
}

/// Resolve all applicable legal holds for this version before supplying it.
/// `None` means no WORM deadline. Withhold incomplete evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Retention {
    pub delete_protected: bool,
    pub legal_hold: bool,
    pub worm_until: Option<Timestamp>,
}

impl Retention {
    fn protected_at(self, at: Timestamp) -> bool {
        self.delete_protected || self.legal_hold || self.worm_until.is_some_and(|end| at < end)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PstVersion {
    /// Case-sensitive PST key of 1–128 ASCII bytes. Start with an alphanumeric
    /// and use only alphanumerics and `._:-`. Identical content may have many keys.
    pub item_id: String,
    pub version_id: u64,
    pub size_bytes: u64,
    pub sha256: String,
    pub retention: Retention,
}

impl PstVersion {
    fn key(&self) -> (&str, u64) {
        (&self.item_id, self.version_id)
    }

    fn validate(&self) -> Result<(), Error> {
        if !stable(&self.item_id) || self.version_id == 0 || self.size_bytes == 0 {
            return Err(Error::InvalidVersion);
        }
        if !digest_shape(&self.sha256) {
            return Err(Error::InvalidSha256);
        }
        if self
            .retention
            .worm_until
            .is_some_and(|end| end <= Timestamp::UNIX_EPOCH)
        {
            return Err(Error::InvalidTime);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedVersion {
    pub version: PstVersion,
    /// Independently observed retention enforcement on the target.
    pub protected: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct DrillReport {
    pub verified_at: Timestamp,
    pub versions: u64,
    pub protected_versions: u64,
    /// Logical bytes, including repeated content at distinct keys.
    pub total_bytes: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    InvalidArchive,
    InvalidSha256,
    InvalidTime,
    InvalidVersion,
    InvalidSourceCount,
    DuplicateVersion,
    ConflictingSize,
    Overflow,
    ManifestMismatch,
    ArchiveMismatch,
    MissingVersion { item_id: String, version_id: u64 },
    UnexpectedVersion,
    ContentMismatch,
    RetentionMismatch,
}

/// Immutable after validation. Every version, including an unprotected one,
/// must survive the drill with its content and individual holds intact.
#[derive(Debug)]
pub struct PstManifest {
    archive: PstArchive,
    captured_at: Timestamp,
    source_total: u64,
    total_bytes: u64,
    versions: Vec<PstVersion>,
}

impl PstManifest {
    /// `source_total` counts item/version pairs before any deduplication.
    pub fn freeze(
        archive: PstArchive,
        captured_at: Timestamp,
        source_total: u64,
        mut versions: Vec<PstVersion>,
    ) -> Result<Self, Error> {
        if archive.tenant_id <= 0
            || archive.mailbox_id <= 0
            || archive.format_version == 0
            || archive.size_bytes == 0
        {
            return Err(Error::InvalidArchive);
        }
        if !digest_shape(&archive.sha256) {
            return Err(Error::InvalidSha256);
        }
        if captured_at <= Timestamp::UNIX_EPOCH {
            return Err(Error::InvalidTime);
        }
        let count = u64::try_from(versions.len()).map_err(|_| Error::Overflow)?;
        if source_total == 0 || count != source_total {
            return Err(Error::InvalidSourceCount);
        }
        versions.sort_unstable_by(|a, b| a.key().cmp(&b.key()));
        let mut total_bytes = 0_u64;
        let mut sizes = BTreeMap::new();
        let mut previous = None;
        for version in &versions {
            version.validate()?;
            if previous == Some(version.key()) {
                return Err(Error::DuplicateVersion);
            }
            previous = Some(version.key());
            if sizes
                .insert(&version.sha256, version.size_bytes)
                .is_some_and(|size| size != version.size_bytes)
            {
                return Err(Error::ConflictingSize);
            }
            total_bytes = total_bytes
                .checked_add(version.size_bytes)
                .ok_or(Error::Overflow)?;
        }
        Ok(Self {
            archive,
            captured_at,
            source_total,
            total_bytes,
            versions,
        })
    }

    pub fn versions(&self) -> &[PstVersion] {
        &self.versions
    }

    /// V1 uses fixed-width big-endian numbers, UTC nanoseconds (i128),
    /// 64 ASCII hex bytes per digest and NUL-terminated stable IDs. Zero
    /// is reserved for an absent deadline. Stream in item/version order.
    pub fn sha256(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"setjoin.backup.dpv-pst/v1\0");
        hash.update(self.archive.tenant_id.to_be_bytes());
        hash.update(self.archive.mailbox_id.to_be_bytes());
        hash.update(self.archive.format_version.to_be_bytes());
        hash.update(self.archive.size_bytes.to_be_bytes());
        hash.update(self.archive.sha256.as_bytes());
        hash.update(self.captured_at.as_nanosecond().to_be_bytes());
        hash.update(self.source_total.to_be_bytes());
        for version in &self.versions {
            hash.update(version.item_id.as_bytes());
            hash.update([0]);
            hash.update(version.version_id.to_be_bytes());
            hash.update(version.size_bytes.to_be_bytes());
            hash.update(version.sha256.as_bytes());
            let holds = version.retention;
            hash.update([u8::from(holds.delete_protected), u8::from(holds.legal_hold)]);
            let deadline = holds.worm_until.map_or(0, Timestamp::as_nanosecond);
            hash.update(deadline.to_be_bytes());
        }
        crate::hex(&hash.finalize())
    }

    /// Use the digest registered for this authorized scope, never one
    /// supplied by the target. Any missing or extra row fails the drill.
    pub fn verify_exit_drill(
        &self,
        registered_sha256: &str,
        observed_archive: &PstArchive,
        observed: &[ObservedVersion],
        at: Timestamp,
    ) -> Result<DrillReport, Error> {
        if at < self.captured_at {
            return Err(Error::InvalidTime);
        }
        if !digest_shape(registered_sha256) || !digest_shape(&observed_archive.sha256) {
            return Err(Error::InvalidSha256);
        }
        if self.sha256() != registered_sha256 {
            return Err(Error::ManifestMismatch);
        }
        if observed_archive != &self.archive {
            return Err(Error::ArchiveMismatch);
        }
        let mut remaining = BTreeMap::new();
        for row in observed {
            row.version.validate()?;
            if remaining.insert(row.version.key(), row).is_some() {
                return Err(Error::DuplicateVersion);
            }
        }
        let mut protected_versions = 0_u64;
        for expected in &self.versions {
            let row = remaining
                .remove(&expected.key())
                .ok_or_else(|| Error::MissingVersion {
                    item_id: expected.item_id.clone(),
                    version_id: expected.version_id,
                })?;
            if row.version.sha256 != expected.sha256
                || row.version.size_bytes != expected.size_bytes
            {
                return Err(Error::ContentMismatch);
            }
            let protected = expected.retention.protected_at(at);
            if row.version.retention != expected.retention || row.protected != protected {
                return Err(Error::RetentionMismatch);
            }
            // Bounded by the independently checked u64 source count.
            protected_versions += u64::from(protected);
        }
        if !remaining.is_empty() {
            return Err(Error::UnexpectedVersion);
        }
        Ok(DrillReport {
            verified_at: at,
            versions: self.source_total,
            protected_versions,
            total_bytes: self.total_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAPTURE: Timestamp = Timestamp::constant(1_700_000_000, 0);
    const DEADLINE: Timestamp = Timestamp::constant(1_700_000_060, 0);
    const PIN: &str = "8a4b97a5bca8b74504aa57cd550d226ecb015b0d9cba439bafd6a63324141808";

    fn archive() -> PstArchive {
        PstArchive {
            tenant_id: 7,
            mailbox_id: 11,
            format_version: 23,
            size_bytes: 4096,
            sha256: "a".repeat(64),
        }
    }

    fn inventory() -> Vec<PstVersion> {
        let first = PstVersion {
            item_id: "node-a".into(),
            version_id: 1,
            size_bytes: 5,
            sha256: "b".repeat(64),
            retention: Retention {
                delete_protected: true,
                legal_hold: false,
                worm_until: None,
            },
        };
        let second = PstVersion {
            version_id: 2,
            retention: Retention {
                delete_protected: false,
                legal_hold: true,
                worm_until: None,
            },
            ..first.clone()
        };
        let third = PstVersion {
            item_id: "node-b".into(),
            version_id: 1,
            size_bytes: 9,
            sha256: "c".repeat(64),
            retention: Retention {
                delete_protected: false,
                legal_hold: false,
                worm_until: Some(DEADLINE),
            },
        };
        vec![first, second, third]
    }

    fn observations() -> Vec<ObservedVersion> {
        inventory()
            .into_iter()
            .map(|version| ObservedVersion {
                version,
                protected: true,
            })
            .collect()
    }

    fn freeze(versions: Vec<PstVersion>) -> Result<PstManifest, Error> {
        PstManifest::freeze(archive(), CAPTURE, 3, versions)
    }

    #[test]
    fn frozen_digest_and_drill_are_order_independent() -> Result<(), Error> {
        let mut source = inventory();
        source.reverse();
        let manifest = freeze(source)?;
        assert_eq!(manifest.versions(), inventory().as_slice());
        assert_eq!(manifest.sha256(), PIN);
        assert_eq!(freeze(inventory())?.sha256(), PIN);
        let mut rows = observations();
        let report = DrillReport {
            verified_at: CAPTURE,
            versions: 3,
            protected_versions: 3,
            total_bytes: 19,
        };
        for _ in 0..3 {
            rows.rotate_left(1);
            assert_eq!(
                manifest.verify_exit_drill(PIN, &archive(), &rows, CAPTURE)?,
                report
            );
        }
        Ok(())
    }

    #[test]
    fn holds_are_independent_and_worm_expiry_is_exclusive() {
        let before = Timestamp::constant(1_700_000_059, 999_999_999);
        for (delete_protected, legal_hold, held) in [
            (false, false, false),
            (false, true, true),
            (true, false, true),
            (true, true, true),
        ] {
            let retention = Retention {
                delete_protected,
                legal_hold,
                worm_until: Some(DEADLINE),
            };
            assert!(retention.protected_at(before));
            assert_eq!(retention.protected_at(DEADLINE), held);
            assert_eq!(
                Retention {
                    worm_until: None,
                    ..retention
                }
                .protected_at(before),
                held
            );
        }
    }

    #[test]
    fn expiry_changes_enforcement_without_changing_the_manifest() -> Result<(), Error> {
        let manifest = freeze(inventory())?;
        let mut rows = observations();
        assert_eq!(
            manifest.verify_exit_drill(PIN, &archive(), &rows, DEADLINE),
            Err(Error::RetentionMismatch)
        );
        rows[2].protected = false;
        let report = manifest.verify_exit_drill(PIN, &archive(), &rows, DEADLINE)?;
        assert_eq!(report.protected_versions, 2);
        assert_eq!(report.versions, 3);
        assert_eq!(manifest.sha256(), PIN);
        Ok(())
    }

    #[test]
    fn no_missing_version_even_after_expiry_or_with_identical_content() -> Result<(), Error> {
        let manifest = freeze(inventory())?;
        let verify =
            |rows: &[ObservedVersion]| manifest.verify_exit_drill(PIN, &archive(), rows, DEADLINE);
        let missing = |item_id: &str, version_id| -> Result<DrillReport, Error> {
            Err(Error::MissingVersion {
                item_id: item_id.into(),
                version_id,
            })
        };
        let mut rows = observations();
        assert_eq!(verify(&[]), missing("node-a", 1));
        assert_eq!(verify(&rows[..2]), missing("node-b", 1));
        rows[2].protected = false;
        assert_eq!(verify(&rows[1..]), missing("node-a", 1));
        rows[1].version.version_id = 3;
        assert_eq!(verify(&rows), missing("node-a", 2));
        Ok(())
    }

    #[test]
    fn duplicate_or_extra_versions_never_reconcile() -> Result<(), Error> {
        let manifest = freeze(inventory())?;
        let mut source = inventory();
        source[1].version_id = 1;
        assert_eq!(freeze(source).err(), Some(Error::DuplicateVersion));
        let mut rows = observations();
        rows.push(rows[0].clone());
        assert_eq!(
            manifest.verify_exit_drill(PIN, &archive(), &rows, CAPTURE),
            Err(Error::DuplicateVersion)
        );
        rows[3].version.item_id = "node-c".into();
        assert_eq!(
            manifest.verify_exit_drill(PIN, &archive(), &rows, CAPTURE),
            Err(Error::UnexpectedVersion)
        );
        Ok(())
    }

    #[test]
    fn target_must_preserve_content_each_hold_and_effective_protection() -> Result<(), Error> {
        let manifest = freeze(inventory())?;
        let verify =
            |rows: &[ObservedVersion]| manifest.verify_exit_drill(PIN, &archive(), rows, CAPTURE);
        let mut rows = observations();
        rows[0].version.sha256 = "0".repeat(64);
        assert_eq!(verify(&rows), Err(Error::ContentMismatch));
        let mut rows = observations();
        rows[1].version.size_bytes += 1;
        assert_eq!(verify(&rows), Err(Error::ContentMismatch));
        let mut rows = observations();
        rows[0].protected = false;
        assert_eq!(verify(&rows), Err(Error::RetentionMismatch));
        let mut rows = observations();
        rows[0].version.retention = rows[1].version.retention;
        assert_eq!(verify(&rows), Err(Error::RetentionMismatch));
        let mut rows = observations();
        rows[2].version.retention.worm_until = Some(Timestamp::constant(1_700_000_060, 1));
        assert_eq!(verify(&rows), Err(Error::RetentionMismatch));
        Ok(())
    }

    #[test]
    fn pin_binds_scope_capture_content_and_protections() -> Result<(), Error> {
        let manifest = freeze(inventory())?;
        for changed in [
            PstArchive {
                tenant_id: 8,
                ..archive()
            },
            PstArchive {
                mailbox_id: 12,
                ..archive()
            },
            PstArchive {
                sha256: "f".repeat(64),
                ..archive()
            },
            PstArchive {
                size_bytes: 4097,
                ..archive()
            },
            PstArchive {
                format_version: 24,
                ..archive()
            },
        ] {
            assert_eq!(
                manifest.verify_exit_drill(PIN, &changed, &observations(), CAPTURE),
                Err(Error::ArchiveMismatch)
            );
            assert_ne!(
                PstManifest::freeze(changed, CAPTURE, 3, inventory())?.sha256(),
                PIN
            );
        }
        let later = Timestamp::constant(1_700_000_000, 1);
        assert_ne!(
            PstManifest::freeze(archive(), later, 3, inventory())?.sha256(),
            PIN
        );
        let mut source = inventory();
        source[2].sha256 = "d".repeat(64);
        assert_ne!(freeze(source)?.sha256(), PIN);
        let mut source = inventory();
        source[1].retention.delete_protected = true;
        assert_eq!(
            freeze(source)?.verify_exit_drill(PIN, &archive(), &observations(), CAPTURE),
            Err(Error::ManifestMismatch)
        );
        Ok(())
    }

    #[test]
    fn only_exact_lowercase_ascii_sha256_is_accepted() -> Result<(), Error> {
        let manifest = freeze(inventory())?;
        for bad in [
            String::new(),
            "a".repeat(63),
            "0".repeat(65),
            "F".repeat(64),
            "g".repeat(64),
            format!("{} ", "f".repeat(63)),
            "é".repeat(32),
        ] {
            let mut header = archive();
            header.sha256.clone_from(&bad);
            assert_eq!(
                manifest.verify_exit_drill(&bad, &archive(), &observations(), CAPTURE),
                Err(Error::InvalidSha256)
            );
            assert_eq!(
                manifest.verify_exit_drill(PIN, &header, &observations(), CAPTURE),
                Err(Error::InvalidSha256)
            );
            assert_eq!(
                PstManifest::freeze(header, CAPTURE, 3, inventory()).err(),
                Some(Error::InvalidSha256)
            );
            let mut source = inventory();
            let mut rows = observations();
            rows[0].version.sha256.clone_from(&bad);
            assert_eq!(
                manifest.verify_exit_drill(PIN, &archive(), &rows, CAPTURE),
                Err(Error::InvalidSha256)
            );
            source[0].sha256 = bad;
            assert_eq!(freeze(source).err(), Some(Error::InvalidSha256));
        }
        Ok(())
    }

    #[test]
    fn single_unprotected_version_at_key_length_limit() -> Result<(), Error> {
        let mut row = observations().remove(0);
        row.version.item_id = "x".repeat(128);
        row.version.retention.delete_protected = false;
        row.protected = false;
        let manifest = PstManifest::freeze(archive(), CAPTURE, 1, vec![row.version.clone()])?;
        let report = manifest.verify_exit_drill(&manifest.sha256(), &archive(), &[row], CAPTURE)?;
        assert_eq!(report.versions, 1);
        assert_eq!(report.protected_versions, 0);
        assert_eq!(report.total_bytes, 5);
        Ok(())
    }

    #[test]
    fn rejects_incomplete_sources_and_invalid_metadata() {
        for count in [0, 2, 4, u64::MAX] {
            assert_eq!(
                PstManifest::freeze(archive(), CAPTURE, count, inventory()).err(),
                Some(Error::InvalidSourceCount)
            );
        }
        assert_eq!(
            PstManifest::freeze(archive(), CAPTURE, 0, vec![]).err(),
            Some(Error::InvalidSourceCount)
        );
        for invalid in [
            PstArchive {
                tenant_id: -1,
                ..archive()
            },
            PstArchive {
                mailbox_id: 0,
                ..archive()
            },
            PstArchive {
                size_bytes: 0,
                ..archive()
            },
            PstArchive {
                format_version: 0,
                ..archive()
            },
        ] {
            assert_eq!(
                PstManifest::freeze(invalid, CAPTURE, 3, inventory()).err(),
                Some(Error::InvalidArchive)
            );
        }
        for id in ["", " ", "a\0b", "node-a ", "folder/item", &"a".repeat(129)] {
            let mut source = inventory();
            source[0].item_id = id.into();
            assert_eq!(freeze(source).err(), Some(Error::InvalidVersion));
        }
        let mut source = inventory();
        source[0].version_id = 0;
        assert_eq!(freeze(source).err(), Some(Error::InvalidVersion));
        let mut source = inventory();
        source[0].size_bytes = 0;
        assert_eq!(freeze(source).err(), Some(Error::InvalidVersion));
    }

    #[test]
    fn invalid_clocks_and_reversed_time_fail_closed() -> Result<(), Error> {
        assert_eq!(
            PstManifest::freeze(archive(), Timestamp::UNIX_EPOCH, 3, inventory()).err(),
            Some(Error::InvalidTime)
        );
        let mut source = inventory();
        source[0].retention.worm_until = Some(Timestamp::constant(-1, 0));
        assert_eq!(freeze(source).err(), Some(Error::InvalidTime));
        let before = Timestamp::constant(1_699_999_999, 999_999_999);
        assert_eq!(
            freeze(inventory())?.verify_exit_drill(PIN, &archive(), &observations(), before),
            Err(Error::InvalidTime)
        );
        Ok(())
    }

    #[test]
    fn rejects_conflicting_sizes_and_overflow_at_the_exact_boundary() -> Result<(), Error> {
        let mut source = inventory();
        source[1].size_bytes = 6;
        assert_eq!(freeze(source).err(), Some(Error::ConflictingSize));
        let mut source = inventory();
        source[2].size_bytes = u64::MAX - 10;
        let manifest = freeze(source.clone())?;
        let mut rows = observations();
        rows[2].version.size_bytes = u64::MAX - 10;
        assert_eq!(
            manifest
                .verify_exit_drill(&manifest.sha256(), &archive(), &rows, CAPTURE)?
                .total_bytes,
            u64::MAX
        );
        source[2].size_bytes += 1;
        assert_eq!(freeze(source).err(), Some(Error::Overflow));
        Ok(())
    }
}
