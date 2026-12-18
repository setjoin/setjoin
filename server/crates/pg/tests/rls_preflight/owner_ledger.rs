//! #778. See pg/DOX.md and V335/V336. The migration ledger, receipt DDL,
//! recovery identity and original file provenance form one durable transition.
use super::{connect, replace_dbname};
use futures_util::FutureExt;
use setjoin_pg::operator::{
    LockedSchema, MigrationEvidence, MigrationRelease, OperatorConnection, RecoveryContext,
};
use setjoin_schema::{provision_roles_passes, SchemaState, MIGRATIONS};
use std::{
    io::Write,
    panic::{resume_unwind, AssertUnwindSafe},
    process::{Command, Stdio},
    time::{Duration, SystemTime},
};
use tokio_postgres::{config::Host, Client, Config};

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

pub(super) async fn exercise(admin: &Client, fixture: &str, owner: &str, handover: &str) {
    let name = format!("mailserver_e2e_778_{}", std::process::id());
    admin
        .batch_execute(&format!(
            "CREATE DATABASE {name} OWNER setjoin_owner TEMPLATE template0"
        ))
        .await
        .expect("create fresh historical fixture");
    let test = AssertUnwindSafe(async {
        let dsn = replace_dbname(fixture, &name);
        let observer = connect(&dsn).await;
        let owner = OperatorConnection::connect(&replace_dbname(owner, &name))
            .await
            .unwrap();
        assert!(owner
            .schema_status()
            .await
            .unwrap_err()
            .contains("database has no baseline"));
        replay(&observer, &dsn).await;
        let mut locked = owner.lock_schema(&name).await.unwrap();
        assert!(locked
            .verify_ownership()
            .await
            .unwrap_err()
            .contains("dedicated DDL ownership"));
        observer.batch_execute(handover).await.unwrap();
        check_snapshot(&mut locked, &name).await;
        upgrade(&mut locked, &observer).await;
    })
    .catch_unwind()
    .await;

    // Only a successful CREATE reaches this point. Close any remaining fixture
    // connections during DROP, even when the migration or an assertion failed.
    let cleanup = admin
        .batch_execute(&format!("DROP DATABASE {name} WITH (FORCE)"))
        .await;
    if let Err(panic) = test {
        if let Err(error) = cleanup {
            eprintln!("failed to drop owned fixture {name}: {error}");
        }
        resume_unwind(panic);
    }
    cleanup.expect("drop historical fixture");
}

// V001 is a pg_dump script. Feed the embedded source to psql so an archived
// test needs neither a build-machine path nor credentials in its arguments.
fn bootstrap(config: Config) {
    let [host] = config.get_hosts() else {
        panic!("expected a single fixture host")
    };
    assert!(config.get_ports().len() <= 1);
    let mut command = Command::new("psql");
    command
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("PGDATABASE", config.get_dbname().unwrap())
        .env("PGUSER", config.get_user().unwrap())
        .env(
            "PGPORT",
            config.get_ports().first().unwrap_or(&5432).to_string(),
        )
        .env("PGSSLMODE", "disable")
        .env("PGCONNECT_TIMEOUT", "15")
        .env("PGPASSFILE", "/dev/null");
    match host {
        Host::Tcp(host) => command.env("PGHOST", host),
        #[cfg(unix)]
        Host::Unix(path) => command.env("PGHOST", path),
    };
    if let Some(password) = config.get_password() {
        command.env("PGPASSWORD", std::str::from_utf8(password).unwrap());
    }
    let mut child = command
        .args(["-Xwq", "-v", "ON_ERROR_STOP=1", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("psql for V001");
    let write = child
        .stdin
        .take()
        .unwrap()
        .write_all(MIGRATIONS[0].2.as_bytes());
    assert!(child.wait().unwrap().success(), "V001 bootstrap failed");
    write.unwrap();
}

async fn replay(db: &Client, dsn: &str) {
    // Match the historical loader. Use only database-local grants, never
    // today's reducer reload or the cluster-global provisioning pass.
    let (_, local) = provision_roles_passes();
    db.batch_execute(local).await.unwrap();
    let config = dsn.parse().unwrap();
    tokio::task::spawn_blocking(move || bootstrap(config))
        .await
        .unwrap();
    for &(version, name, raw) in &MIGRATIONS[1..] {
        if version > 334 {
            break;
        }
        // A single simple-query message is atomic for the unframed V333+
        // files. Earlier files retain their own transaction boundaries.
        db.batch_execute(raw)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        db.batch_execute("DISCARD ALL").await.unwrap();
    }
    db.batch_execute(local).await.unwrap();
}

async fn check_snapshot(locked: &mut LockedSchema, name: &str) {
    let pid = locked.backend_pid();
    let snapshot = locked.read_only().await.unwrap();
    let rows = snapshot
        .query(
            "SELECT pg_backend_pid(), current_database()::text,
                session_user = current_user AND current_user = 'setjoin_owner',
                current_setting('transaction_read_only')::boolean,
                current_setting('transaction_isolation')",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.get::<_, i32>(0), pid);
    assert_eq!(row.get::<_, &str>(1), name);
    assert!(row.get::<_, bool>(2) && row.get::<_, bool>(3));
    assert_eq!(row.get::<_, &str>(4), "repeatable read");
    snapshot.commit().await.unwrap();
    locked.check_lock().await.unwrap();
}

#[derive(Debug, PartialEq)]
struct Checkpoint {
    stamps: Vec<(i32, SystemTime)>,
    identity: RecoveryContext,
    evidence: Vec<String>,
}

async fn checkpoint(locked: &LockedSchema, db: &Client, version: i32) -> Checkpoint {
    // Returning from a failed callback drops the transaction. Round-trip on
    // the same owner first so rollback is complete before the observer reads.
    let catalog = MIGRATIONS.partition_point(|m| m.0 <= version);
    let expected = SchemaState {
        current: version,
        expected: MIGRATIONS.last().unwrap().0,
        pending: MIGRATIONS[catalog..].iter().map(|m| m.1).collect(),
    };
    assert_eq!(locked.ledger().await.unwrap(), expected);
    let stamps: Vec<_> = db
        .query(
            "SELECT version, applied_at FROM public.schema_migrations ORDER BY version",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    assert!(stamps
        .iter()
        .map(|r| r.0)
        .eq(MIGRATIONS[..catalog].iter().map(|m| m.0)));
    let (identity_sql, evidence_sql) = if version < 336 {
        ("SELECT installation_id::text, timeline_id::text FROM public.upgrade_control_state WHERE singleton",
         "SELECT to_jsonb(e)::text FROM public.upgrade_schema_migration_evidence e ORDER BY schema_version")
    } else {
        ("SELECT installation_id::text, timeline_id::text FROM public.installation_identity WHERE singleton",
         "SELECT to_jsonb(e)::text FROM public.schema_migration_evidence e ORDER BY schema_version")
    };
    let row = db.query_one(identity_sql, &[]).await.unwrap();
    let identity = RecoveryContext {
        installation_id: row.get(0),
        timeline_id: row.get(1),
    };
    if version < 336 {
        // The bare prefix omits the legacy reducer reload. Its missing
        // reader must fail closed until V336 installs the new reader.
        let error = locked.recovery_context().await.unwrap_err();
        assert!(
            error.contains("upgrade_recovery_identity_read") && error.contains("SQLSTATE 42883"),
            "{error}"
        );
        locked.check_lock().await.unwrap();
        assert_eq!(
            locked.backup_upgrade_input().await.unwrap_err(),
            "backup_upgrade_input requires schema V336 or later"
        );
    } else {
        assert_eq!(locked.recovery_context().await.unwrap(), identity);
        let input = locked.backup_upgrade_input().await.unwrap();
        let valid: bool = db
            .query_one(
                "SELECT $1::text::jsonb @> jsonb_build_object(
                'installationId', installation_id, 'timelineId', timeline_id,
                'schemaVersion', $2::int, 'recoverySetId', NULL, 'fresh', false)
             FROM public.installation_identity WHERE singleton",
                &[&input, &version],
            )
            .await
            .unwrap()
            .get(0);
        assert!(
            valid,
            "backup input must match this installation without a registration"
        );
    }
    let evidence = db
        .query(evidence_sql, &[])
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    let receipt_digest: bool = db.query_one(
        "SELECT EXISTS (SELECT FROM pg_attribute WHERE attrelid='public.rust_operation_receipts'::regclass
         AND attname='payload_digest' AND atttypid='uuid'::regtype AND NOT attisdropped)", &[]
    ).await.unwrap().get(0);
    assert_eq!(receipt_digest, version >= 335);
    Checkpoint {
        stamps,
        identity,
        evidence,
    }
}

async fn check_evidence(
    locked: &LockedSchema,
    db: &Client,
    release: &MigrationRelease,
    versions: &[i32],
) {
    let mut expected = Vec::new();
    for &version in versions {
        let &(_, name, raw) = MIGRATIONS.iter().find(|m| m.0 == version).unwrap();
        let digest = db
            .query_one("SELECT encode(sha256($1), 'hex')", &[&raw.as_bytes()])
            .await
            .unwrap()
            .get(0);
        expected.push(MigrationEvidence {
            schema_version: version,
            migration_id: name.into(),
            migration_sha256: digest,
            release_id: release.release_id.clone(),
            manifest_digest: release.manifest_digest.clone(),
        });
    }
    assert_eq!(locked.evidence().await.unwrap(), expected);
}

async fn upgrade(locked: &mut LockedSchema, db: &Client) {
    let release = MigrationRelease {
        release_id: "2027.1.0".into(),
        manifest_digest: "a".repeat(64),
        valid_until: SystemTime::now() + Duration::from_secs(3600),
    };
    let expired = MigrationRelease {
        valid_until: SystemTime::UNIX_EPOCH,
        release_id: release.release_id.clone(),
        manifest_digest: release.manifest_digest.clone(),
    };
    let start = checkpoint(locked, db, 334).await;
    assert!(start.evidence.is_empty() && locked.evidence().await.unwrap().is_empty());
    assert_eq!(
        locked.verify_target().await.unwrap_err(),
        "database schema is behind the expected target"
    );
    assert_eq!(
        locked.provision_and_verify().await.unwrap_err(),
        "apply pending schema migrations before provisioning roles"
    );
    for versions in [&[][..], &[336]] {
        assert_eq!(
            locked
                .apply_batch(versions, Some(&release), |_| panic!("invalid prefix ran"))
                .await
                .unwrap_err(),
            "migration batch must be an exact nonempty prefix of the pending catalog"
        );
        assert_eq!(checkpoint(locked, db, 334).await, start);
    }
    assert_eq!(
        locked
            .apply_batch(&[335], Some(&expired), |_| Ok(()))
            .await
            .unwrap_err(),
        "release or recovery evidence expired before migration"
    );
    assert_eq!(checkpoint(locked, db, 334).await, start);

    let mut steps = Vec::new();
    let result = locked
        .apply_batch(&[335, 336], Some(&release), |v| {
            steps.push(v);
            if v == 336 {
                Err("stop before retirement".into())
            } else {
                Ok(())
            }
        })
        .await;
    assert_eq!(result.unwrap_err(), "stop before retirement");
    assert_eq!(steps, [335, 336]);
    assert_eq!(checkpoint(locked, db, 334).await, start);

    locked
        .apply_batch(&[335], Some(&release), |_| Ok(()))
        .await
        .unwrap();
    let legacy = checkpoint(locked, db, 335).await;
    assert!(legacy.stamps.starts_with(&start.stamps));
    assert_eq!(legacy.identity, start.identity);
    assert_eq!(legacy.evidence.len(), 1);
    check_evidence(locked, db, &release, &[335]).await;
    locked
        .apply_batch(&[336], Some(&release), |_| Ok(()))
        .await
        .unwrap();
    let retired = checkpoint(locked, db, 336).await;
    assert!(retired.stamps.starts_with(&legacy.stamps));
    assert!(retired.evidence.starts_with(&legacy.evidence));
    assert_eq!(retired.identity, legacy.identity);
    assert_eq!(retired.evidence.len(), 2);
    check_evidence(locked, db, &release, &[335, 336]).await;

    assert_eq!(
        locked
            .apply_package_batch(&[337], &[], Some(&release), |_| panic!(
                "pending adoption ran"
            ))
            .await
            .unwrap_err(),
        "invalid adoption migration version V337"
    );
    assert_eq!(checkpoint(locked, db, 336).await, retired);

    // A genuine unsigned install suffix leaves V337 and V338 to adopt.
    let suffix: Vec<_> = MIGRATIONS
        .iter()
        .map(|m| m.0)
        .filter(|v| *v > 336)
        .collect();
    locked.apply_batch(&suffix, None, |_| Ok(())).await.unwrap();
    let current = checkpoint(locked, db, *suffix.last().unwrap()).await;
    assert!(current.stamps.starts_with(&retired.stamps));
    assert_eq!(current.identity, retired.identity);
    assert_eq!(current.evidence, retired.evidence);
    adopt(locked, db, &release, current).await;
}

async fn adopt(
    locked: &mut LockedSchema,
    db: &Client,
    release: &MigrationRelease,
    current: Checkpoint,
) {
    let head = MIGRATIONS.last().unwrap().0;
    for (version, metadata, reason) in [
        (
            337,
            None,
            "release identity is required to record adoption provenance",
        ),
        (
            335,
            Some(release),
            "invalid adoption migration version V335",
        ),
    ] {
        assert_eq!(
            locked
                .apply_package_batch(&[version], &[], metadata, |_| panic!(
                    "invalid adoption ran"
                ))
                .await
                .unwrap_err(),
            reason
        );
        assert_eq!(checkpoint(locked, db, head).await, current);
    }

    let mut steps = Vec::new();
    let result = locked
        .apply_package_batch(&[337, 338], &[], Some(release), |v| {
            steps.push(v);
            if v == 338 {
                Err("pause adoption".into())
            } else {
                Ok(())
            }
        })
        .await;
    assert_eq!(result.unwrap_err(), "pause adoption");
    assert_eq!(steps, [337, 338]);
    assert_eq!(checkpoint(locked, db, head).await, current);

    // A second step colliding with V336 must also roll back the first.
    let other = MigrationRelease {
        release_id: "2027.2.0".into(),
        manifest_digest: "b".repeat(64),
        valid_until: release.valid_until,
    };
    steps.clear();
    let conflict = locked
        .apply_package_batch(&[337, 336], &[], Some(&other), |v| {
            steps.push(v);
            Ok(())
        })
        .await;
    let error = conflict.unwrap_err();
    assert!(error.contains("SQLSTATE 23505"), "{error}");
    assert_eq!(steps, [337, 336]);
    assert_eq!(checkpoint(locked, db, head).await, current);

    steps.clear();
    locked
        .apply_package_batch(&[337, 338], &[], Some(release), |v| {
            steps.push(v);
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(steps, [337, 338]);
    let adopted = checkpoint(locked, db, head).await;
    assert_eq!(adopted.stamps, current.stamps);
    assert_eq!(adopted.identity, current.identity);
    assert!(adopted.evidence.starts_with(&current.evidence));
    assert_eq!(adopted.evidence.len(), current.evidence.len() + 2);
    check_evidence(locked, db, release, &[335, 336, 337, 338]).await;

    locked
        .apply_package_batch(&[], &[], Some(release), |_| panic!("empty plan ran"))
        .await
        .unwrap();
    assert_eq!(checkpoint(locked, db, head).await, adopted);
    for _ in 0..2 {
        let report = locked.provision_and_verify().await.unwrap();
        assert!(!report.pass1_executed && report.pass2_executed);
        assert!(report.verified.all_roles_exist_with_expected_attrs());
        assert!(report.verified.fail_closed_errors().is_empty());
        locked.verify_target().await.unwrap();
        assert_eq!(checkpoint(locked, db, head).await, adopted);
    }
}

/// Observe admits unknown rows for inventory and cleanup, never for package activation.
pub(super) async fn check_registry_admission(locked: &LockedSchema, db: &Client) {
    let head = MIGRATIONS.last().unwrap().0;
    let initial = checkpoint(locked, db, head).await;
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
    assert_eq!(checkpoint(locked, db, head).await, initial);

    db.batch_execute(
        "SELECT feature_toggle_delete_unknown('legacy.unknown755', 1, '127.0.0.1', 'clean test drift')",
    )
    .await
    .unwrap();
    assert_eq!(locked.registry_digest().await.unwrap(), digest);
    locked.verify_target().await.unwrap();
    assert_eq!(checkpoint(locked, db, head).await, initial);
}
