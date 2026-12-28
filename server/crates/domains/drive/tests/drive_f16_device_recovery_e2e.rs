//! Drive F16 (#1121). Only owner issuance uses the disposable database.
//! The host supplies normalized observations before and after quarantine.

use setjoin_authz::{
    es256::VerifyingKey,
    policy_runtime::{PolicyRuntime, PolicyRuntimeConfig},
    principals::UserPrincipal,
    token::KeySource,
};
use setjoin_contracts::ids::{ActorId, Generation, SpaceId};
use setjoin_drive::sync_fault_diagnosis::{
    Condition,
    DiagnosisError::{self, InvalidTime, OutOfScope, StaleReview, UnsafeRebuild},
    DiagnosticReport,
    FailureClass::{NetworkTransient, PermanentError, PolicyDenied},
    RecoveryPlan, RootBinding, RootGrant, Snapshot, SyncAccess, SyncScope,
};
use std::{net::Ipv4Addr, sync::Arc};
use tokio::sync::{watch, OnceCell};

const DEPLOYMENT: i64 = 41;

struct NoKeys;

impl KeySource for NoKeys {
    async fn key(&self, _: &str) -> Option<VerifyingKey> {
        None
    }
}

async fn issue_owner() -> UserPrincipal {
    let config = PolicyRuntimeConfig::new(
        std::env::var("DB_APP_DSN").expect("test app connection"),
        std::env::var("DB_WORKER_DSN").expect("test worker connection"),
        "f16.test",
    )
    .with_pool_sizes(1, 1);
    let (_stop, rx) = watch::channel(false);
    let runtime = PolicyRuntime::build(config, Arc::new(NoKeys), None, rx)
        .await
        .expect("start test authorization runtime");
    let dsn = std::env::var("TEST_DB_DSN").expect("disposable test database");
    let (client, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("connect to fixture database");
    let driver = tokio::spawn(connection);
    let row = client
        .query_one(
            "WITH fixture AS (
                 INSERT INTO domains(name, is_local)
                 VALUES ('f16-' || gen_random_uuid()::text || '.test', true)
                 RETURNING id, name
             )
             INSERT INTO users(username, domain_id, email, display_name)
             SELECT 'owner@' || name, id, 'owner@' || name, 'Sync owner' FROM fixture
             RETURNING id, domain_id, email",
            &[],
        )
        .await
        .expect("create isolated device owner");
    let id: i64 = row.get(0);
    let domain: i64 = row.get(1);
    let actor = ActorId::new(id).unwrap();
    let result = runtime
        .tx_factory()
        .mint_capability_user(actor, row.get(2), &Ipv4Addr::LOCALHOST.to_string())
        .await;

    // Release the committed fixture before checking issuance or exercising Drive.
    let removed = client
        .execute(
            "WITH removed AS (
                 DELETE FROM users WHERE id = $1 AND domain_id = $2 RETURNING domain_id
             )
             DELETE FROM domains WHERE id = $2 AND id IN (SELECT domain_id FROM removed)",
            &[&id, &domain],
        )
        .await;
    drop(client);
    runtime.shutdown().await;
    driver.await.unwrap().unwrap();
    assert_eq!(removed.unwrap(), 1);
    let user = result.expect("issue verified owner");
    assert_eq!(user.user(), actor);
    assert_eq!(user.domain_id(), Some(domain));
    user
}

async fn owner_grant() -> (&'static UserPrincipal, RootGrant) {
    static OWNER: OnceCell<UserPrincipal> = OnceCell::const_new();
    let user = OWNER.get_or_init(issue_owner).await;
    let grant = RootGrant {
        actor: user.user(),
        generation: user.generation(),
        root: RootBinding {
            tenant_id: DEPLOYMENT,
            domain_id: user.domain_id().unwrap(),
            owner: user.user(),
            space: SpaceId::new(17).unwrap(),
            device_id: 101,
            root_id: 202,
        },
    };
    (user, grant)
}

async fn device() -> (SyncScope, Snapshot) {
    let (user, grant) = owner_grant().await;
    let scope = SyncScope::new(user, DEPLOYMENT, grant, None).unwrap();
    let reviewed = Snapshot {
        root: grant.root,
        access: SyncAccess::Granted,
        condition: Condition::CorruptIndex,
        observed_at_ms: 500,
        last_ack_ms: Some(450),
        changes_behind: 13,
        pending_uploads: Some(0),
        revision: 7,
    };
    (scope, reviewed)
}

#[test]
fn recovery_guidance_preserves_the_queue_and_quarantined_index() {
    use RecoveryPlan::{PreserveLocalWork, QuarantineIndex, RebuildMetadata, Retry};

    assert!(Retry.impact().contains("once after backoff"));
    assert!(Retry
        .rollback()
        .contains("retain pending uploads and acknowledgements"));
    assert!(PreserveLocalWork
        .impact()
        .contains("preserve local files and the upload journal"));
    assert!(QuarantineIndex
        .impact()
        .contains("Keep files and the journal"));
    assert!(QuarantineIndex
        .rollback()
        .contains("keep the index in quarantine"));
    assert!(RebuildMetadata.impact().contains("only derived metadata"));
    assert!(RebuildMetadata
        .impact()
        .contains("Verify a fresh acknowledgement"));
    assert!(RebuildMetadata
        .rollback()
        .contains("quarantined index, files and journal"));
}

#[tokio::test]
async fn owner_confirms_rebuild_then_verifies_fresh_ack() -> Result<(), DiagnosisError> {
    let (scope, reviewed) = device().await;
    let report = scope.build_report(&reviewed)?;
    assert_eq!(
        report,
        DiagnosticReport {
            device_id: 101,
            root_id: 202,
            last_ack_ms: Some(450),
            changes_behind: 13,
            pending_uploads: Some(0),
            failure: Some(PermanentError),
        }
    );
    assert_eq!(
        scope.plan_recovery(&reviewed)?,
        RecoveryPlan::QuarantineIndex
    );

    let live = Snapshot {
        observed_at_ms: 501,
        ..reviewed
    };
    assert_eq!(scope.plan_recovery(&live)?, RecoveryPlan::QuarantineIndex);
    assert_eq!(
        scope.confirm_metadata_rebuild(&reviewed, &live)?,
        RecoveryPlan::RebuildMetadata
    );

    let recovered = Snapshot {
        condition: Condition::Ready,
        observed_at_ms: 502,
        last_ack_ms: Some(502),
        changes_behind: 0,
        revision: 8,
        ..live
    };
    assert_eq!(
        scope.build_report(&recovered)?,
        DiagnosticReport {
            last_ack_ms: Some(502),
            changes_behind: 0,
            failure: None,
            ..report
        }
    );
    assert_eq!(scope.plan_recovery(&recovered)?, RecoveryPlan::NoAction);
    assert_eq!(
        scope.confirm_metadata_rebuild(&reviewed, &recovered),
        Err(StaleReview)
    );
    Ok(())
}

#[tokio::test]
async fn inventory_must_be_known_empty_at_both_checks() -> Result<(), DiagnosisError> {
    let (scope, reviewed) = device().await;
    let live = Snapshot {
        observed_at_ms: 501,
        ..reviewed
    };
    for pending_uploads in [None, Some(1), Some(u64::MAX)] {
        let before = Snapshot {
            pending_uploads,
            ..reviewed
        };
        let after = Snapshot {
            pending_uploads,
            ..live
        };
        let report = scope.build_report(&before)?;
        assert_eq!(report.pending_uploads, pending_uploads);
        assert_eq!(report.failure, Some(PermanentError));
        assert_eq!(
            scope.plan_recovery(&before)?,
            RecoveryPlan::PreserveLocalWork
        );
        assert_eq!(
            scope.confirm_metadata_rebuild(&before, &live),
            Err(UnsafeRebuild)
        );
        assert_eq!(
            scope.confirm_metadata_rebuild(&reviewed, &after),
            Err(UnsafeRebuild)
        );
    }
    Ok(())
}

#[tokio::test]
async fn access_denial_supersedes_retry_and_invalidates_repair() -> Result<(), DiagnosisError> {
    let (scope, reviewed) = device().await;
    for (access, plan) in [
        (SyncAccess::AuthExpired, RecoveryPlan::Reauthenticate),
        (SyncAccess::PolicyDenied, RecoveryPlan::ReviewPolicy),
        (SyncAccess::Revoked, RecoveryPlan::RequestEnrollment),
    ] {
        for condition in [Condition::NetworkTimeout, Condition::CorruptIndex] {
            let live = Snapshot {
                access,
                condition,
                observed_at_ms: 501,
                ..reviewed
            };
            assert_eq!(scope.build_report(&live)?.failure, Some(PolicyDenied));
            assert_eq!(scope.plan_recovery(&live)?, plan);
            assert_eq!(
                scope.confirm_metadata_rebuild(&reviewed, &live),
                Err(UnsafeRebuild)
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn only_transient_faults_retry_with_uploads_outstanding() -> Result<(), DiagnosisError> {
    use Condition::*;
    use RecoveryPlan::*;

    let (scope, reviewed) = device().await;
    for (condition, failure, plan) in [
        (NetworkUnavailable, NetworkTransient, Retry),
        (NetworkTimeout, NetworkTransient, Retry),
        (MissingRoot, PermanentError, RepairRoot),
        (QuotaExceeded, PermanentError, RestoreQuota),
        (DiskFull, PermanentError, FreeDiskSpace),
        (OtherFailure, PermanentError, ContactSupport),
    ] {
        let live = Snapshot {
            condition,
            observed_at_ms: 501,
            last_ack_ms: None,
            pending_uploads: Some(3),
            ..reviewed
        };
        let report = scope.build_report(&live)?;
        assert_eq!(report.last_ack_ms, None);
        assert_eq!(report.pending_uploads, Some(3));
        assert_eq!(report.failure, Some(failure), "{condition:?}");
        assert_eq!(scope.plan_recovery(&live)?, plan, "{condition:?}");
    }
    Ok(())
}

#[tokio::test]
async fn confirmation_rechecks_time_revision_and_fault_independently() {
    let (scope, reviewed) = device().await;
    let live = Snapshot {
        observed_at_ms: 501,
        ..reviewed
    };
    for stale in [
        reviewed,
        Snapshot {
            observed_at_ms: 499,
            ..reviewed
        },
        Snapshot {
            revision: 8,
            ..live
        },
    ] {
        assert_eq!(
            scope.confirm_metadata_rebuild(&reviewed, &stale),
            Err(StaleReview)
        );
    }
    let changed = Snapshot {
        condition: Condition::Ready,
        ..live
    };
    assert_eq!(
        scope.confirm_metadata_rebuild(&reviewed, &changed),
        Err(UnsafeRebuild)
    );
    let healthy_at_review = Snapshot {
        condition: Condition::Ready,
        ..reviewed
    };
    assert_eq!(
        scope.confirm_metadata_rebuild(&healthy_at_review, &live),
        Err(UnsafeRebuild)
    );
    let invalid = Snapshot {
        last_ack_ms: Some(502),
        ..live
    };
    assert_eq!(scope.build_report(&invalid), Err(InvalidTime));
    assert_eq!(scope.plan_recovery(&invalid), Err(InvalidTime));
    assert_eq!(
        scope.confirm_metadata_rebuild(&reviewed, &invalid),
        Err(InvalidTime)
    );
}

#[tokio::test]
async fn grants_and_observations_are_bound_to_one_owner_device_and_root() {
    let (user, grant) = owner_grant().await;
    let other = ActorId::new(grant.actor.get() + 1).unwrap();
    let root = grant.root;
    for invalid in [
        RootGrant {
            actor: other,
            ..grant
        },
        RootGrant {
            generation: Generation(grant.generation.0 + 1),
            ..grant
        },
        RootGrant {
            root: RootBinding {
                owner: other,
                ..root
            },
            ..grant
        },
    ] {
        assert_eq!(
            SyncScope::new(user, DEPLOYMENT, invalid, None).err(),
            Some(OutOfScope)
        );
    }
    assert_eq!(
        SyncScope::new(user, DEPLOYMENT + 1, grant, None).err(),
        Some(OutOfScope)
    );

    let (scope, reviewed) = device().await;
    for foreign in [
        RootBinding {
            tenant_id: DEPLOYMENT + 1,
            ..root
        },
        RootBinding {
            domain_id: root.domain_id + 1,
            ..root
        },
        RootBinding {
            owner: other,
            ..root
        },
        RootBinding {
            space: SpaceId::new(18).unwrap(),
            ..root
        },
        RootBinding {
            device_id: 102,
            ..root
        },
        RootBinding {
            root_id: 203,
            ..root
        },
    ] {
        let live = Snapshot {
            root: foreign,
            observed_at_ms: 501,
            ..reviewed
        };
        assert_eq!(scope.plan_recovery(&live), Err(OutOfScope));
        assert_eq!(
            scope.confirm_metadata_rebuild(&reviewed, &live),
            Err(OutOfScope)
        );
        let invalid = Snapshot {
            last_ack_ms: Some(502),
            ..live
        };
        assert_eq!(scope.build_report(&invalid), Err(OutOfScope));
    }
}
