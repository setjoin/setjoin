use super::*;
use crate::recovery::tests::{expected, verified_fixture};
use ApplicationStatus::*;
use Denial::*;
use SnapshotStatus::*;

const SCOPE: Scope = Scope {
    tenant_id: 11,
    owner_id: 22,
    generation: 33,
};
const OPERATOR: Operator = Operator {
    actor_id: 44,
    scope: SCOPE,
    has_global_upgrade: true,
};
const PROOF_ID: &str = "00000000-0000-4000-8000-000000000003";

fn at(s: &str) -> Timestamp {
    recovery::instant(s).unwrap()
}

fn now() -> Timestamp {
    at("2026-01-01T00:00:01Z")
}

fn point(verified: &VerifiedSet) -> RegisteredPoint<'_> {
    RegisteredPoint {
        scope: SCOPE,
        expected: expected(verified.envelope()),
        verified,
    }
}

fn proof(verified: &VerifiedSet) -> RestoreProof<'_> {
    let e = verified.envelope();
    RestoreProof {
        scope: SCOPE,
        proof_id: PROOF_ID,
        recovery_set_id: &e.manifest.recovery_set_id,
        manifest_sha256: &e.manifest_sha256,
        target_id: "isolated-cluster",
        source_system_id: 123,
        target_system_id: 456,
        proved_at: now(),
        restored_counts: &e.manifest.counts,
        checks: RestoreChecks {
            isolated: true,
            production_endpoints_absent: true,
            schema_and_ownership: true,
            representative_ids: true,
            mail_readable: true,
            blob_hashes: true,
            protected_config_decrypted: true,
            login: true,
            ready: true,
        },
    }
}

fn snapshot() -> PlatformSnapshot<'static> {
    PlatformSnapshot {
        scope: SCOPE,
        provider: "hypervisor",
        resource_id: "vm-1",
        snapshot_id: "snap-1",
        captured_at: now(),
    }
}

#[tokio::test]
async fn upgrade_uses_creation_time_even_after_a_successful_drill() {
    let (_cleanup, _store, verified) = verified_fixture().await;
    let point = point(&verified);
    let created = at("2026-01-01T00:00:00Z");
    let before = at("2025-12-31T23:59:59.999999999Z");
    let last = at("2026-01-01T23:59:59.999999999Z");
    let expires = at("2026-01-02T00:00:00Z");
    assert_eq!(
        point.status(OPERATOR, None, created),
        Ok(RecoveryPointCreated)
    );
    assert_eq!(point.status(OPERATOR, None, before), Err(InvalidTime));
    for clock in [created, last] {
        assert_eq!(point.authorize_destructive_upgrade(OPERATOR, clock), Ok(()));
    }
    let drill = RestoreProof {
        proved_at: last,
        ..proof(&verified)
    };
    assert_eq!(
        point.status(OPERATOR, Some(&drill), expires),
        Ok(RestoreProven)
    );
    for clock in [before, expires, at("2026-01-02T00:00:00.000000001Z")] {
        assert_eq!(
            point.authorize_destructive_upgrade(OPERATOR, clock),
            Err(StaleRecoveryPoint)
        );
    }
    assert_eq!(
        point.authorize_destructive_upgrade(OPERATOR, Timestamp::UNIX_EPOCH),
        Err(InvalidTime)
    );
}

#[tokio::test]
async fn restore_warning_starts_only_after_ninety_days() {
    let (_cleanup, _store, verified) = verified_fixture().await;
    let point = point(&verified);
    let drill = proof(&verified);
    let status = |s| point.status(OPERATOR, Some(&drill), at(s));
    assert_eq!(status("2026-04-01T00:00:01Z"), Ok(RestoreProven));
    assert_eq!(
        status("2026-04-01T00:00:01.000000001Z"),
        Ok(RestoreProofStale)
    );
}

#[tokio::test]
async fn live_authority_and_scope_are_required_on_every_path() {
    let (_cleanup, _store, verified) = verified_fixture().await;
    let point = point(&verified);
    let proof = proof(&verified);
    let snapshot = snapshot();
    let denied = |operator| {
        assert_eq!(
            point.authorize_destructive_upgrade(operator, now()),
            Err(Forbidden)
        );
        assert_eq!(point.status(operator, Some(&proof), now()), Err(Forbidden));
        assert_eq!(snapshot.status(operator, None, now()), Err(Forbidden));
    };
    denied(Operator {
        has_global_upgrade: false,
        ..OPERATOR
    });
    for id in [-1, 0] {
        denied(Operator {
            actor_id: id,
            ..OPERATOR
        });
    }
    for id in [-1, 0, 99] {
        for scope in [
            Scope {
                tenant_id: id,
                ..SCOPE
            },
            Scope {
                owner_id: id,
                ..SCOPE
            },
            Scope {
                generation: id,
                ..SCOPE
            },
        ] {
            let operator = Operator { scope, ..OPERATOR };
            denied(operator);
            let foreign = RestoreProof { scope, ..proof };
            assert_eq!(
                point.status(OPERATOR, Some(&foreign), now()),
                Err(Forbidden)
            );
            if id <= 0 {
                let invalid = RegisteredPoint { scope, ..point };
                assert_eq!(
                    invalid.authorize_destructive_upgrade(operator, now()),
                    Err(Forbidden)
                );
                let invalid = PlatformSnapshot { scope, ..snapshot };
                assert_eq!(invalid.status(operator, None, now()), Err(Forbidden));
            }
        }
    }
}

#[tokio::test]
async fn live_registration_must_pin_the_exact_verified_set() {
    let (_cleanup, _store, verified) = verified_fixture().await;
    let point = point(&verified);
    let e = point.expected;
    for expected in [
        ExpectedSet {
            recovery_set_id: PROOF_ID,
            ..e
        },
        ExpectedSet {
            installation_id: PROOF_ID,
            ..e
        },
        ExpectedSet {
            timeline_id: PROOF_ID,
            ..e
        },
        ExpectedSet {
            source_release_id: "2026.1.1",
            ..e
        },
        ExpectedSet {
            schema_version: 2,
            ..e
        },
        ExpectedSet {
            manifest_digest: None,
            ..e
        },
    ] {
        let changed = RegisteredPoint { expected, ..point };
        assert_eq!(
            changed.authorize_destructive_upgrade(OPERATOR, now()),
            Err(RegistrationMismatch)
        );
        assert_eq!(
            changed.status(OPERATOR, None, now()),
            Err(RegistrationMismatch)
        );
    }
}

#[tokio::test]
async fn neither_registration_nor_proof_can_substitute_or_normalize_a_digest() {
    let (_cleanup, _store, verified) = verified_fixture().await;
    let point = point(&verified);
    let proof = proof(&verified);
    let sha = proof.manifest_sha256;
    for digest in [
        String::new(),
        sha[..63].to_owned(),
        format!("{sha}0"),
        format!(" {sha}"),
        format!("{sha}\n"),
        format!("sha256:{sha}"),
        sha.to_ascii_uppercase(),
        "g".repeat(64),
        "é".repeat(32),
        "0".repeat(64),
        crate::digest(b"other"),
    ] {
        let mut changed = point;
        changed.expected.manifest_digest = Some(&digest);
        assert_eq!(
            changed.authorize_destructive_upgrade(OPERATOR, now()),
            Err(RegistrationMismatch)
        );
        let bad = RestoreProof {
            manifest_sha256: &digest,
            ..proof
        };
        assert_eq!(
            point.status(OPERATOR, Some(&bad), now()),
            Err(InvalidRestoreProof)
        );
    }
}

#[tokio::test]
async fn proof_requires_a_distinct_cluster_bound_to_the_same_set_and_cutoff() {
    let (_cleanup, _store, verified) = verified_fixture().await;
    let point = point(&verified);
    let p = proof(&verified);
    assert_eq!(point.status(OPERATOR, Some(&p), now()), Ok(RestoreProven));
    for bad in [
        RestoreProof {
            proof_id: "00000000-0000-0000-0000-000000000000",
            ..p
        },
        RestoreProof {
            proof_id: "invalid",
            ..p
        },
        RestoreProof {
            recovery_set_id: PROOF_ID,
            ..p
        },
        RestoreProof {
            target_id: point.expected.installation_id,
            ..p
        },
        RestoreProof { target_id: "", ..p },
        RestoreProof {
            target_id: "bad target",
            ..p
        },
        RestoreProof {
            source_system_id: 0,
            ..p
        },
        RestoreProof {
            target_system_id: 0,
            ..p
        },
        RestoreProof {
            target_system_id: p.source_system_id,
            ..p
        },
        RestoreProof {
            proved_at: at("2025-12-31T23:59:59.999999999Z"),
            ..p
        },
        RestoreProof {
            proved_at: at("2026-01-01T00:00:01.000000001Z"),
            ..p
        },
    ] {
        assert_eq!(
            point.status(OPERATOR, Some(&bad), now()),
            Err(InvalidRestoreProof)
        );
    }
}

#[tokio::test]
async fn every_restore_check_and_count_is_mandatory() {
    let (_cleanup, _store, verified) = verified_fixture().await;
    let point = point(&verified);
    let p = proof(&verified);
    for checks in [
        RestoreChecks {
            isolated: false,
            ..p.checks
        },
        RestoreChecks {
            production_endpoints_absent: false,
            ..p.checks
        },
        RestoreChecks {
            schema_and_ownership: false,
            ..p.checks
        },
        RestoreChecks {
            representative_ids: false,
            ..p.checks
        },
        RestoreChecks {
            mail_readable: false,
            ..p.checks
        },
        RestoreChecks {
            blob_hashes: false,
            ..p.checks
        },
        RestoreChecks {
            protected_config_decrypted: false,
            ..p.checks
        },
        RestoreChecks {
            login: false,
            ..p.checks
        },
        RestoreChecks {
            ready: false,
            ..p.checks
        },
    ] {
        let bad = RestoreProof { checks, ..p };
        assert_eq!(
            point.status(OPERATOR, Some(&bad), now()),
            Err(InvalidRestoreProof)
        );
    }
    let c = p.restored_counts;
    for counts in [
        Counts {
            users: c.users + 1,
            ..c.clone()
        },
        Counts {
            mailboxes: c.mailboxes + 1,
            ..c.clone()
        },
        Counts {
            blobs: c.blobs + 1,
            ..c.clone()
        },
        Counts {
            blob_bytes: c.blob_bytes + 1,
            ..c.clone()
        },
    ] {
        let bad = RestoreProof {
            restored_counts: &counts,
            ..p
        };
        assert_eq!(
            point.status(OPERATOR, Some(&bad), now()),
            Err(InvalidRestoreProof)
        );
    }
}

struct Provider(Option<PlatformSnapshot<'static>>);

impl SnapshotProvider for Provider {
    fn lookup(
        &self,
        scope: Scope,
        provider: &str,
        resource_id: &str,
        snapshot_id: &str,
    ) -> Option<PlatformSnapshot<'_>> {
        assert_eq!(scope, SCOPE);
        assert_eq!(provider, "hypervisor");
        assert_eq!(resource_id, "vm-1");
        assert_eq!(snapshot_id, "snap-1");
        self.0
    }
}

#[test]
fn only_a_matching_provider_lookup_can_verify_a_platform_snapshot() {
    let s = snapshot();
    assert_eq!(s.status(OPERATOR, None, now()), Ok(OperatorAttestationOnly));
    assert_eq!(
        s.status(OPERATOR, Some(&Provider(None)), now()),
        Ok(OperatorAttestationOnly)
    );
    let status = |observed| s.status(OPERATOR, Some(&Provider(Some(observed))), now());
    assert_eq!(status(s), Ok(ProviderVerified));
    for changed in [
        PlatformSnapshot {
            scope: Scope {
                generation: 34,
                ..SCOPE
            },
            ..s
        },
        PlatformSnapshot {
            provider: "other",
            ..s
        },
        PlatformSnapshot {
            resource_id: "vm-2",
            ..s
        },
        PlatformSnapshot {
            snapshot_id: "snap-2",
            ..s
        },
        PlatformSnapshot {
            captured_at: at("2026-01-01T00:00:00Z"),
            ..s
        },
    ] {
        assert_eq!(status(changed), Err(ProviderMismatch));
    }
}

#[test]
fn reject_invalid_attestations_before_provider_lookup() {
    let s = snapshot();
    let long = "a".repeat(129);
    for bad in [
        PlatformSnapshot { provider: "", ..s },
        PlatformSnapshot {
            resource_id: "bad id",
            ..s
        },
        PlatformSnapshot {
            snapshot_id: &long,
            ..s
        },
        PlatformSnapshot {
            snapshot_id: "snap\n",
            ..s
        },
        PlatformSnapshot {
            captured_at: Timestamp::UNIX_EPOCH,
            ..s
        },
        PlatformSnapshot {
            captured_at: at("2026-01-01T00:00:01.000000001Z"),
            ..s
        },
    ] {
        assert_eq!(
            bad.status(OPERATOR, Some(&Provider(None)), now()),
            Err(InvalidSnapshot)
        );
    }
}

#[tokio::test]
async fn diagnostics_omit_identities_and_digests() {
    let (_cleanup, _store, verified) = verified_fixture().await;
    for value in [
        format!("{SCOPE:?}"),
        format!("{OPERATOR:?}"),
        format!("{:?}", point(&verified)),
        format!("{:?}", proof(&verified)),
        format!("{:?}", snapshot()),
    ] {
        assert!(value.ends_with("([REDACTED])"));
        assert!(!value.contains(&verified.envelope().manifest_sha256));
    }
}
