//! Integrity check for a split recording migration (#1197). The caller authenticates
//! the expected digest and measures both inventories independently. Hold the live
//! grant, versions and hold state stable through cutover. No copy or deletion here.

use crate::transcript_retention_plan::{ArtifactClass, LegalHold, MigrationArtifacts};
use setjoin_contracts::{
    command::request_digest_v1,
    ids::{ActorId, Digest, Generation, MailboxId, RecordingId, VersionId},
};
use std::fmt::Write;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MigrationScope {
    pub tenant_id: i64,
    pub mailbox: MailboxId,
    pub company_id: i64,
    pub recording: RecordingId,
}

/// Advance the generation on any permission change, including revocation and regrant.
#[derive(Clone, Copy)]
pub enum MigrationAccess {
    Granted(Generation),
    Revoked,
}

/// Current server authority for all three copies, resolved outside the manifest.
#[derive(Clone, Copy)]
pub struct MigrationGrant {
    pub scope: MigrationScope,
    pub actor: ActorId,
    pub access: MigrationAccess,
}

#[derive(Clone, Copy)]
pub struct ManifestEntry {
    pub scope: MigrationScope,
    pub class: ArtifactClass,
    /// Original logical version, preserved even when storage keys change.
    pub version: VersionId,
    pub sha256: Digest,
    /// Include inherited holds on this artifact.
    pub hold: LegalHold,
}

/// All slots are mandatory. The compliance record covers the complete hold inventory.
pub type SplitManifest = MigrationArtifacts<ManifestEntry>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestError {
    Denied,
    InvalidEntry,
    DigestMismatch,
}

/// Commit to one complete inventory. Persist the source digest independently
/// before migration. A digest supplied by the copy itself cannot authenticate it.
pub fn manifest_sha256(
    grant: &MigrationGrant,
    manifest: &SplitManifest,
) -> Result<Digest, ManifestError> {
    let MigrationAccess::Granted(Generation(generation)) = grant.access else {
        return Err(ManifestError::Denied);
    };
    let scope = grant.scope;
    let slots = [
        (ArtifactClass::Recording, &manifest.recording),
        (ArtifactClass::Transcript, &manifest.transcript),
        (ArtifactClass::ComplianceRecord, &manifest.compliance_record),
    ];
    if scope.tenant_id <= 0
        || scope.company_id <= 0
        || !(1..=i64::MAX as u64).contains(&generation)
        || slots.iter().any(|(_, entry)| entry.scope != scope)
    {
        return Err(ManifestError::Denied);
    }

    // v1 uses LF-terminated ASCII, decimal IDs and fixed-width lowercase hex.
    // This alphabet is unchanged by request_digest_v1's escaping rules.
    let mut canonical = format!(
        "setjoin/recording/split-migration/v1\n{} {} {} {} {} {}\n",
        scope.tenant_id,
        scope.mailbox.get(),
        scope.company_id,
        scope.recording.get(),
        grant.actor.get(),
        generation,
    );
    for (class, entry) in slots {
        if entry.class != class || entry.sha256.0 == [0; 32] {
            return Err(ManifestError::InvalidEntry);
        }
        let tag = match class {
            ArtifactClass::Recording => "recording",
            ArtifactClass::Transcript => "transcript",
            ArtifactClass::ComplianceRecord => "compliance-holds",
        };
        let hold = match entry.hold {
            LegalHold::Active => "active",
            LegalHold::Clear => "clear",
            LegalHold::Unknown => return Err(ManifestError::InvalidEntry),
        };
        write!(canonical, "{tag} {} {hold} ", entry.version.get())
            .map_err(|_| ManifestError::InvalidEntry)?;
        for byte in entry.sha256.0 {
            write!(canonical, "{byte:02x}").map_err(|_| ManifestError::InvalidEntry)?;
        }
        canonical.push('\n');
    }
    Digest::from_hex(&request_digest_v1(&canonical)).map_err(|_| ManifestError::InvalidEntry)
}

/// Reject the entire migration on drift, even if both copies changed together.
pub fn verify_split_migration_manifest(
    current: &MigrationGrant,
    source: &SplitManifest,
    destination: &SplitManifest,
    expected_sha256: Digest,
) -> Result<(), ManifestError> {
    let source_sha256 = manifest_sha256(current, source)?;
    let destination_sha256 = manifest_sha256(current, destination)?;
    if expected_sha256.0 == [0; 32]
        || source_sha256 != expected_sha256
        || destination_sha256 != expected_sha256
    {
        return Err(ManifestError::DigestMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::verify_split_migration_manifest as verify;
    use super::*;
    use setjoin_contracts::ids::InvalidId;
    use ArtifactClass::{ComplianceRecord, Recording, Transcript};
    use LegalHold::{Active, Clear, Unknown};
    use ManifestError::{Denied, DigestMismatch, InvalidEntry};

    fn slot(manifest: &mut SplitManifest, class: ArtifactClass) -> &mut ManifestEntry {
        match class {
            Recording => &mut manifest.recording,
            Transcript => &mut manifest.transcript,
            ComplianceRecord => &mut manifest.compliance_record,
        }
    }

    fn fixture() -> Result<(MigrationGrant, SplitManifest, Digest), InvalidId> {
        let scope = MigrationScope {
            tenant_id: 11,
            mailbox: MailboxId::new(22)?,
            company_id: 33,
            recording: RecordingId::new(44)?,
        };
        let grant = MigrationGrant {
            scope,
            actor: ActorId::new(55)?,
            access: MigrationAccess::Granted(Generation(6)),
        };
        let entry = |class, version, byte, hold| ManifestEntry {
            scope,
            class,
            version,
            sha256: Digest([byte; 32]),
            hold,
        };
        let manifest = SplitManifest {
            recording: entry(Recording, VersionId::new(101)?, 0x0a, Active),
            transcript: entry(Transcript, VersionId::new(102)?, 0xb1, Clear),
            compliance_record: entry(ComplianceRecord, VersionId::new(103)?, 0xfc, Active),
        };
        // Independently computed SHA-256 over the canonical ASCII including the final LF.
        let expected =
            Digest::from_hex("f34296469dcb49f00a26dd3ed73bc9df90b90ec2163b5f4123e71f0df2b79c91")?;
        Ok((grant, manifest, expected))
    }

    #[test]
    fn v1_preserves_separate_versions_and_holds() -> Result<(), InvalidId> {
        let (grant, manifest, expected) = fixture()?;
        assert_eq!(manifest_sha256(&grant, &manifest), Ok(expected));
        assert_eq!(verify(&grant, &manifest, &manifest, expected), Ok(()));
        for index in 0..32 {
            let mut wrong = expected;
            wrong.0[index] ^= 1;
            assert_eq!(
                verify(&grant, &manifest, &manifest, wrong),
                Err(DigestMismatch)
            );
        }
        assert_eq!(
            verify(&grant, &manifest, &manifest, Digest([0; 32])),
            Err(DigestMismatch)
        );
        Ok(())
    }

    #[test]
    fn revoked_or_invalid_grants_fail_and_regrant_requires_a_new_digest() -> Result<(), InvalidId> {
        let (mut grant, manifest, expected) = fixture()?;
        for access in [
            MigrationAccess::Revoked,
            MigrationAccess::Granted(Generation(0)),
            MigrationAccess::Granted(Generation(i64::MAX as u64 + 1)),
        ] {
            grant.access = access;
            assert_eq!(verify(&grant, &manifest, &manifest, expected), Err(Denied));
        }
        grant.access = MigrationAccess::Granted(Generation(7));
        assert_eq!(
            verify(&grant, &manifest, &manifest, expected),
            Err(DigestMismatch)
        );
        grant.access = MigrationAccess::Granted(Generation(6));
        grant.actor = ActorId::new(56)?;
        assert_eq!(
            verify(&grant, &manifest, &manifest, expected),
            Err(DigestMismatch)
        );
        Ok(())
    }

    #[test]
    fn isolation_applies_to_each_copy_and_to_rebound_inventories() -> Result<(), InvalidId> {
        let (grant, original, expected) = fixture()?;
        let scope = grant.scope;
        for other in [
            MigrationScope {
                tenant_id: 12,
                ..scope
            },
            MigrationScope {
                mailbox: MailboxId::new(23)?,
                ..scope
            },
            MigrationScope {
                company_id: 34,
                ..scope
            },
            MigrationScope {
                recording: RecordingId::new(45)?,
                ..scope
            },
        ] {
            let mut changed = original;
            for class in [Recording, Transcript, ComplianceRecord] {
                let mut mixed = original;
                slot(&mut mixed, class).scope = other;
                assert_eq!(verify(&grant, &original, &mixed, expected), Err(Denied));
                assert_eq!(verify(&grant, &mixed, &original, expected), Err(Denied));
                slot(&mut changed, class).scope = other;
            }
            let rebound = MigrationGrant {
                scope: other,
                ..grant
            };
            assert_eq!(
                verify(&rebound, &changed, &changed, expected),
                Err(DigestMismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn matching_nonpositive_scope_is_still_denied() -> Result<(), InvalidId> {
        let (mut grant, mut manifest, _) = fixture()?;
        for (tenant, company) in [(0, 33), (-1, 33), (11, 0), (11, -1)] {
            grant.scope.tenant_id = tenant;
            grant.scope.company_id = company;
            manifest.recording.scope = grant.scope;
            manifest.transcript.scope = grant.scope;
            manifest.compliance_record.scope = grant.scope;
            assert_eq!(manifest_sha256(&grant, &manifest), Err(Denied));
        }
        Ok(())
    }

    #[test]
    fn identical_content_cannot_replace_another_class() -> Result<(), InvalidId> {
        let (grant, mut manifest, _) = fixture()?;
        manifest.transcript.sha256 = manifest.recording.sha256;
        assert!(manifest_sha256(&grant, &manifest).is_ok());
        let mut duplicate = manifest;
        duplicate.transcript = manifest.recording;
        assert_eq!(manifest_sha256(&grant, &duplicate), Err(InvalidEntry));
        std::mem::swap(&mut manifest.recording, &mut manifest.compliance_record);
        assert_eq!(manifest_sha256(&grant, &manifest), Err(InvalidEntry));
        Ok(())
    }

    #[test]
    fn every_slot_rejects_missing_evidence_and_drift_on_either_side() -> Result<(), InvalidId> {
        let (grant, original, expected) = fixture()?;
        for class in [Recording, Transcript, ComplianceRecord] {
            let check = |mutate: &dyn Fn(&mut ManifestEntry), error| {
                let mut changed = original;
                mutate(slot(&mut changed, class));
                assert_eq!(verify(&grant, &changed, &original, expected), Err(error));
                assert_eq!(verify(&grant, &original, &changed, expected), Err(error));
                assert_eq!(verify(&grant, &changed, &changed, expected), Err(error));
            };
            let version = VersionId::new(104)?;
            check(&|entry| entry.hold = Unknown, InvalidEntry);
            check(&|entry| entry.sha256 = Digest([0; 32]), InvalidEntry);
            check(&|entry| entry.sha256 = Digest([1; 32]), DigestMismatch);
            check(&|entry| entry.version = version, DigestMismatch);
            check(
                &|entry| entry.hold = if entry.hold == Active { Clear } else { Active },
                DigestMismatch,
            );
        }
        Ok(())
    }
}
