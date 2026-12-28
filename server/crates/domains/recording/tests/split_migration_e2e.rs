//! Cutover checks for independently inventoried recording artifacts (#1197).

use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, RecordingId, VersionId};
use setjoin_recording::{
    split_migration_manifest_guard::{
        manifest_sha256, verify_split_migration_manifest as verify, ManifestEntry, ManifestError,
        MigrationAccess, MigrationGrant, MigrationScope, SplitManifest,
    },
    transcript_retention_plan::{ArtifactClass, LegalHold},
};
use ManifestError::{Denied, DigestMismatch, InvalidEntry};

fn grant() -> MigrationGrant {
    MigrationGrant {
        scope: MigrationScope {
            tenant_id: 17,
            mailbox: MailboxId::new(23).unwrap(),
            company_id: 41,
            recording: RecordingId::new(53).unwrap(),
        },
        actor: ActorId::new(61).unwrap(),
        access: MigrationAccess::Granted(Generation(1)),
    }
}

fn inventory(scope: MigrationScope) -> SplitManifest {
    let entry = |class, version, byte, hold| ManifestEntry {
        scope,
        class,
        version: VersionId::new(version).unwrap(),
        sha256: Digest([byte; 32]),
        hold,
    };
    SplitManifest {
        recording: entry(ArtifactClass::Recording, 101, 0x03, LegalHold::Clear),
        transcript: entry(ArtifactClass::Transcript, 208, 0xae, LegalHold::Active),
        compliance_record: entry(
            ArtifactClass::ComplianceRecord,
            i64::MAX,
            0xf0,
            LegalHold::Active,
        ),
    }
}

#[test]
fn independent_inventories_and_retries_match_the_v1_digest() -> Result<(), ManifestError> {
    let grant = grant();
    let source = inventory(grant.scope);
    let saved = manifest_sha256(&grant, &source)?;
    // Independently hashed v1 ASCII, including the final LF.
    let expected =
        Digest::from_hex("1fcf47ab2bc8c4001f9d4487d3a50b1fa47ec980a19de4e86ccd21301ed8da2e")
            .unwrap();
    assert_eq!(saved, expected);

    let mut destination = inventory(grant.scope);
    assert_eq!(manifest_sha256(&grant, &destination)?, saved);
    verify(&grant, &source, &destination, saved)?;
    destination.transcript.hold = LegalHold::Clear;
    assert_eq!(
        verify(&grant, &source, &destination, saved),
        Err(DigestMismatch)
    );
    destination.transcript.hold = LegalHold::Active;
    verify(&grant, &source, &destination, saved)
}

#[test]
fn foreign_artifacts_and_fully_rebound_copies_cannot_reuse_approval() -> Result<(), ManifestError> {
    let grant = grant();
    let scope = grant.scope;
    let source = inventory(scope);
    let saved = manifest_sha256(&grant, &source)?;
    for other in [
        MigrationScope {
            tenant_id: 18,
            ..scope
        },
        MigrationScope {
            mailbox: MailboxId::new(24).unwrap(),
            ..scope
        },
        MigrationScope {
            company_id: 42,
            ..scope
        },
        MigrationScope {
            recording: RecordingId::new(54).unwrap(),
            ..scope
        },
    ] {
        let foreign = inventory(other);
        let mut mixed = source;
        mixed.compliance_record = foreign.compliance_record;
        assert_eq!(verify(&grant, &source, &mixed, saved), Err(Denied));
        assert_eq!(verify(&grant, &mixed, &source, saved), Err(Denied));

        let rebound = MigrationGrant {
            scope: other,
            ..grant
        };
        assert_eq!(
            verify(&rebound, &foreign, &foreign, saved),
            Err(DigestMismatch)
        );
    }
    Ok(())
}

#[test]
fn revocation_takes_priority_and_regrant_needs_a_new_digest() -> Result<(), ManifestError> {
    let mut current = grant();
    let source = inventory(current.scope);
    let mut destination = inventory(current.scope);
    let saved = manifest_sha256(&current, &source)?;
    let missing = Digest([0; 32]);
    assert_eq!(
        verify(&current, &source, &destination, missing),
        Err(DigestMismatch)
    );
    destination.compliance_record.hold = LegalHold::Unknown;
    assert_eq!(
        verify(&current, &source, &destination, missing),
        Err(InvalidEntry)
    );

    // The caller resolves expiry or revocation to loss of live access before cutover.
    current.access = MigrationAccess::Revoked;
    assert_eq!(manifest_sha256(&current, &destination), Err(Denied));
    assert_eq!(
        verify(&current, &source, &destination, missing),
        Err(Denied)
    );
    destination = inventory(current.scope);
    assert_eq!(verify(&current, &source, &destination, saved), Err(Denied));

    current.access = MigrationAccess::Granted(Generation(2));
    assert_eq!(
        verify(&current, &source, &destination, saved),
        Err(DigestMismatch)
    );
    let renewed = manifest_sha256(&current, &source)?;
    verify(&current, &source, &destination, renewed)?;
    current.actor = ActorId::new(62).unwrap();
    assert_eq!(
        verify(&current, &source, &destination, renewed),
        Err(DigestMismatch)
    );
    Ok(())
}

#[test]
fn matching_inventories_still_require_positive_tenant_and_company_ids() {
    let mut current = grant();
    for (tenant, company) in [(0, 41), (i64::MIN, 41), (17, 0), (17, i64::MIN)] {
        current.scope.tenant_id = tenant;
        current.scope.company_id = company;
        let source = inventory(current.scope);
        assert_eq!(manifest_sha256(&current, &source), Err(Denied));
    }
}

#[test]
fn generation_must_fit_a_positive_bigint_without_wrapping() -> Result<(), ManifestError> {
    let mut current = grant();
    let source = inventory(current.scope);
    let first = manifest_sha256(&current, &source)?;
    let max = i64::MAX as u64;
    for generation in [(1_u64 << 32) + 1, max] {
        current.access = MigrationAccess::Granted(Generation(generation));
        assert_eq!(
            verify(&current, &source, &source, first),
            Err(DigestMismatch)
        );
        let saved = manifest_sha256(&current, &source)?;
        verify(&current, &source, &source, saved)?;
    }
    for generation in [0, max + 1, u64::MAX] {
        current.access = MigrationAccess::Granted(Generation(generation));
        assert_eq!(manifest_sha256(&current, &source), Err(Denied));
        assert_eq!(verify(&current, &source, &source, first), Err(Denied));
    }
    Ok(())
}

#[test]
fn matching_copies_cannot_hide_a_change_to_upper_version_bits() -> Result<(), ManifestError> {
    let grant = grant();
    let source = inventory(grant.scope);
    let saved = manifest_sha256(&grant, &source)?;
    let mut revised = source;
    revised.compliance_record.version = VersionId::new(i64::MAX - (1_i64 << 32)).unwrap();
    assert_eq!(
        verify(&grant, &revised, &source, saved),
        Err(DigestMismatch)
    );
    assert_eq!(
        verify(&grant, &revised, &revised, saved),
        Err(DigestMismatch)
    );
    let refreshed = manifest_sha256(&grant, &revised)?;
    verify(&grant, &revised, &revised, refreshed)
}

#[test]
fn a_partial_copy_cannot_substitute_another_artifact() -> Result<(), ManifestError> {
    let grant = grant();
    let source = inventory(grant.scope);
    let saved = manifest_sha256(&grant, &source)?;
    let mut copy = inventory(grant.scope);
    copy.transcript.sha256 = Digest([0; 32]);
    assert_eq!(verify(&grant, &source, &copy, saved), Err(InvalidEntry));
    copy.transcript = copy.recording;
    assert_eq!(verify(&grant, &source, &copy, saved), Err(InvalidEntry));
    copy.transcript = source.transcript;
    verify(&grant, &source, &copy, saved)
}

#[test]
fn cutover_checks_every_byte_of_each_artifact_and_the_saved_digest() -> Result<(), ManifestError> {
    let grant = grant();
    let source = inventory(grant.scope);
    let saved = manifest_sha256(&grant, &source)?;
    for index in 0..saved.0.len() {
        let mut damaged = saved;
        damaged.0[index] ^= 1;
        assert_eq!(
            verify(&grant, &source, &source, damaged),
            Err(DigestMismatch),
            "saved digest byte {index}"
        );

        for class in [
            ArtifactClass::Recording,
            ArtifactClass::Transcript,
            ArtifactClass::ComplianceRecord,
        ] {
            let mut copy = source;
            let entry = match class {
                ArtifactClass::Recording => &mut copy.recording,
                ArtifactClass::Transcript => &mut copy.transcript,
                ArtifactClass::ComplianceRecord => &mut copy.compliance_record,
            };
            entry.sha256.0[index] ^= 1;
            assert_eq!(
                verify(&grant, &source, &copy, saved),
                Err(DigestMismatch),
                "{class:?} byte {index}"
            );
        }
    }
    Ok(())
}
