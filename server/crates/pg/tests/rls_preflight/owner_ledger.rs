//! The owner's locked ledger, recovery identity and signed provenance.
use setjoin_pg::operator::{LockedSchema, MigrationEvidence, MigrationRelease};
use setjoin_schema::{MIGRATIONS, SCHEMA_GENERATION};
use std::time::{Duration, SystemTime};
use tokio_postgres::Client;

#[test]
fn schema_target_requires_an_explicit_database() {
    use setjoin_pg::operator::schema_database;

    assert_eq!(
        schema_database("user=setjoin_owner dbname='").unwrap_err(),
        "invalid schema owner DSN"
    );
    assert_eq!(
        schema_database("user=setjoin_owner").unwrap_err(),
        "schema owner DSN must name the target database"
    );
    assert_eq!(
        schema_database("user=setjoin_owner dbname=mailserver_e2e_778").unwrap(),
        "mailserver_e2e_778"
    );
}

pub(super) async fn exercise(locked: &mut LockedSchema, db: &Client) {
    let head = MIGRATIONS.last().unwrap().0;
    let state = locked.ledger().await.unwrap();
    assert_eq!(state.current, head);
    assert!(state.pending.is_empty());
    let identity = locked.recovery_context().await.unwrap();
    let input = locked.backup_upgrade_input().await.unwrap();
    let valid: bool = db
        .query_one(
            "SELECT $1::text::jsonb @> jsonb_build_object(
                 'installationId', installation_id, 'timelineId', timeline_id,
                 'schemaVersion', $2::int, 'recoverySetId', NULL, 'fresh', false)
             FROM public.installation_identity WHERE singleton",
            &[&input, &head],
        )
        .await
        .unwrap()
        .get(0);
    assert!(valid);
    assert!(!identity.installation_id.is_empty() && !identity.timeline_id.is_empty());
    assert!(
        locked.evidence().await.unwrap().is_empty(),
        "unsigned fixture must have no evidence"
    );

    // Simulate the V001 evidence written by the signed installer.
    let (_, name, raw) = MIGRATIONS[0];
    let sha: String = db
        .query_one(
            "SELECT encode(pg_catalog.sha256($1::bytea), 'hex')",
            &[&raw.as_bytes()],
        )
        .await
        .unwrap()
        .get(0);
    let release_id = "2027.1.0";
    let hash = "a".repeat(64);
    db.execute(
        "INSERT INTO public.schema_migration_evidence
         (schema_version, release_id, manifest_digest, migration_id, migration_sha256)
         VALUES (1, $1, $2, $3, $4)",
        &[&release_id, &hash, &name, &sha],
    )
    .await
    .unwrap();
    let baseline = MigrationEvidence {
        schema_version: 1,
        release_id: release_id.into(),
        manifest_digest: hash,
        migration_id: name.into(),
        migration_sha256: sha,
    };
    assert_eq!(locked.evidence().await.unwrap(), [baseline]);

    db.batch_execute("COMMENT ON TABLE public.schema_migrations IS NULL")
        .await
        .unwrap();
    for result in [
        locked.ledger().await.unwrap_err(),
        locked.recovery_context().await.unwrap_err(),
        locked.backup_upgrade_input().await.unwrap_err(),
        locked.evidence().await.unwrap_err(),
        locked.provision_and_verify().await.unwrap_err(),
    ] {
        assert!(
            result.contains("unsupported database schema generation"),
            "{result}"
        );
    }
    db.batch_execute(&format!(
        "COMMENT ON TABLE public.schema_migrations IS '{SCHEMA_GENERATION}'",
    ))
    .await
    .unwrap();
    assert_eq!(locked.ledger().await.unwrap(), state);

    if MIGRATIONS
        .get(1)
        .is_some_and(|m| m.1 == "V002__fixture_patch.sql")
        && MIGRATIONS
            .get(2)
            .is_some_and(|m| m.1 == "V003__fixture_patch.sql")
    {
        exercise_forward_patch(locked, db).await;
        eprintln!("PASS owner signed V001-V003 fixture");
    }
}

/// Runs the normal owner path from a separate build with the two test-only
/// schema fixtures in its canonical catalog.
async fn exercise_forward_patch(locked: &mut LockedSchema, db: &Client) {
    db.batch_execute(
        "DELETE FROM public.schema_migrations WHERE version > 1;
         DROP TABLE public.schema_fixture_followup, public.schema_fixture_patch;",
    )
    .await
    .unwrap();
    let release = MigrationRelease {
        release_id: "2027.1.1".into(),
        manifest_digest: "b".repeat(64),
        valid_until: SystemTime::now() + Duration::from_secs(600),
    };
    let prefix = locked.ledger().await.unwrap();
    assert_eq!((prefix.current, prefix.expected), (1, 3));
    assert!(locked
        .apply_batch(&[3], Some(&release), |_| panic!("non-prefix step started"))
        .await
        .is_err());
    let mut seen = Vec::new();
    let error = locked
        .apply_batch(&[2, 3], Some(&release), |version| {
            seen.push(version);
            if version == 3 {
                Err("abort after first step".into())
            } else {
                Ok(())
            }
        })
        .await
        .unwrap_err();
    assert_eq!(error, "abort after first step");
    assert_eq!(seen, [2, 3]);
    assert_eq!(locked.ledger().await.unwrap(), prefix);
    assert_eq!(locked.evidence().await.unwrap().len(), 1);
    let absent: bool = db
        .query_one(
            "SELECT to_regclass('public.schema_fixture_patch') IS NULL",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        absent,
        "the first step DDL must roll back with its ledger and evidence"
    );

    let expired = MigrationRelease {
        release_id: release.release_id.clone(),
        manifest_digest: release.manifest_digest.clone(),
        valid_until: SystemTime::UNIX_EPOCH,
    };
    assert!(locked
        .apply_batch(&[2], Some(&expired), |_| Ok(()))
        .await
        .unwrap_err()
        .contains("expired"));
    assert_eq!(locked.ledger().await.unwrap(), prefix);

    // A conflicting attestation must roll back DDL and keep the existing row.
    db.batch_execute(
        "INSERT INTO public.schema_migration_evidence
             (schema_version, release_id, manifest_digest, migration_id, migration_sha256)
         VALUES (2, '2027.2.0', repeat('e', 64), 'V002__fixture_patch.sql', repeat('f', 64));",
    )
    .await
    .unwrap();
    assert!(locked.evidence().await.is_err());
    assert!(locked
        .apply_batch(&[2], Some(&release), |_| Ok(()))
        .await
        .unwrap_err()
        .contains("SQLSTATE 23505"));
    assert_eq!(locked.ledger().await.unwrap(), prefix);
    let unchanged: bool = db
        .query_one(
            "SELECT to_regclass('public.schema_fixture_patch') IS NULL
                AND EXISTS (SELECT FROM public.schema_migration_evidence
                            WHERE schema_version=2 AND manifest_digest=repeat('e', 64))",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(unchanged);
    db.batch_execute("DELETE FROM public.schema_migration_evidence WHERE schema_version=2")
        .await
        .unwrap();

    locked
        .apply_batch(&[2], Some(&release), |_| Ok(()))
        .await
        .unwrap();
    assert_eq!(locked.ledger().await.unwrap().current, 2);
    assert_eq!(
        locked.evidence().await.unwrap()[1].migration_id,
        MIGRATIONS[1].1
    );
    locked
        .apply_batch(&[3], Some(&release), |_| Ok(()))
        .await
        .unwrap();
    assert_eq!(locked.ledger().await.unwrap().current, 3);
    let evidence = locked.evidence().await.unwrap();
    assert_eq!(evidence.len(), 3);
    for (row, &(_, name, raw)) in evidence[1..].iter().zip(&MIGRATIONS[1..]) {
        let sha: String = db
            .query_one(
                "SELECT encode(pg_catalog.sha256($1::bytea), 'hex')",
                &[&raw.as_bytes()],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(row.migration_id, name);
        assert_eq!(row.migration_sha256, sha);
        assert_eq!(row.manifest_digest, release.manifest_digest);
    }
    assert!(locked
        .apply_batch(&[3], Some(&release), |_| panic!("committed step reran"))
        .await
        .is_err());
    locked.provision_and_verify().await.unwrap();
}

/// Observe admits unknown rows for inventory and cleanup, never for package activation.
pub(super) async fn check_registry_admission(locked: &LockedSchema, db: &Client) {
    let head = MIGRATIONS.last().unwrap().0;
    let initial = locked.ledger().await.unwrap();
    assert_eq!(initial.current, head);
    let digest = locked.registry_digest().await.unwrap();
    db.batch_execute(
        "SELECT feature_toggle_set('legacy.unknown755', true, 1, '127.0.0.1', 'test observed drift')",
    )
    .await
    .unwrap();
    assert_eq!(
        locked.registry_digest().await.unwrap_err(),
        "missing or invalid feature registry"
    );
    assert_eq!(
        locked.verify_target().await.unwrap_err(),
        "missing or invalid feature registry"
    );
    assert_eq!(locked.ledger().await.unwrap(), initial);

    db.batch_execute(
        "SELECT feature_toggle_delete_unknown('legacy.unknown755', 1, '127.0.0.1', 'clean test drift')",
    )
    .await
    .unwrap();
    assert_eq!(locked.registry_digest().await.unwrap(), digest);
    locked.verify_target().await.unwrap();
    assert_eq!(locked.ledger().await.unwrap(), initial);
}
