//! F14 (#1003). Only reviewer admission uses disposable PostgreSQL with
//! the default SoD policy. Drive previews use fixed, in-memory snapshots.

use setjoin_authz::{
    authorize_basic_member,
    policy_runtime::{PolicyRuntime, PolicyRuntimeConfig},
    principals::AdminPrincipal,
    token::{KeySource, VerifyingKey},
};
use setjoin_contracts::ids::{Generation, NodeId, SpaceId, VersionId};
use setjoin_drive::{
    retention_hold::{
        Action, Decision, Error, Governance, Grant, Item, Outcome, Permission, Principal,
        Requirement, Review, Scope, State, Target, Version, MAX_EXPORT_ITEMS,
    },
    sync_restore_history::{
        plan_restore, FileHead, FileScope, FileState, Origin, Protection, RestoreAction,
        RestoreError, RestorePlan, RestoreRequest, RestoreSource,
    },
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::{watch, OnceCell};

const CONTENT: &[u8] = b"preserved revision";
const RECOVERY_END: u64 = 200;
const WORM_END: u64 = 300;
const GRANT_END: u64 = 400;
const CLEAR: Protection = Protection {
    delete_protected: false,
    legal_hold: false,
    worm_until_secs: None,
    strong_reference: None,
};

struct NoKeys;

impl KeySource for NoKeys {
    async fn key(&self, _: &str) -> Option<VerifyingKey> {
        None
    }
}

struct Fixture {
    viewer: AdminPrincipal,
    peer: AdminPrincipal,
    scope: Scope,
}

async fn issue_reviewers() -> Fixture {
    let config = PolicyRuntimeConfig::new(
        std::env::var("DB_APP_DSN").expect("test app connection"),
        std::env::var("DB_WORKER_DSN").expect("test worker connection"),
        "f14.test",
    )
    .with_pool_sizes(1, 1);
    let (_stop, rx) = watch::channel(false);
    let runtime = PolicyRuntime::build(config, Arc::new(NoKeys), None, rx)
        .await
        .expect("start test authorization runtime");
    let dsn = std::env::var("TEST_DB_DSN").expect("disposable test database");
    let (client, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .unwrap();
    let driver = tokio::spawn(connection);
    let rows = client
        .query(
            "WITH tenant AS (
                 INSERT INTO domains(name, is_local)
                 VALUES ('f14-' || gen_random_uuid()::text || '.test', true)
                 RETURNING id, name
             ), members AS (
                 INSERT INTO users(username, domain_id, email, display_name)
                 SELECT label || '@' || name, id, label || '@' || name, label
                 FROM tenant CROSS JOIN (VALUES ('viewer'), ('peer')) AS accounts(label)
                 RETURNING id, domain_id, email, display_name
             ), roles AS (
                 INSERT INTO admin_role_groups(name, permissions, domain_scope)
                 SELECT email, ARRAY[CASE display_name WHEN 'viewer' THEN 'drive.view'
                                      ELSE 'sharing.read' END], domain_id FROM members
                 RETURNING id, name
             ), assigned AS (
                 INSERT INTO admin_role_assignments(user_id, role_group_id)
                 SELECT m.id, r.id FROM members m JOIN roles r ON r.name = m.email
                 RETURNING user_id, role_group_id
             )
             SELECT m.id, m.domain_id, m.email, a.role_group_id
             FROM members m JOIN assigned a ON a.user_id = m.id
             ORDER BY (m.display_name = 'viewer') DESC",
            &[],
        )
        .await
        .unwrap();
    let domain: i64 = rows[0].get(1);
    let issue = async |row: &tokio_postgres::Row| {
        let auth = authorize_basic_member(runtime.app_pool(), row.get(0), row.get(2))
            .await
            .map_err(|e| format!("fixture admission: {e:?}"))?;
        runtime
            .tx_factory()
            .mint_admin_from_authorized(&auth, "")
            .await
            .map_err(|e| e.to_string())
    };
    let viewer = issue(&rows[0]).await;
    let peer = issue(&rows[1]).await;

    // Both foreign keys cascade to assignments. Clean up before checking issuance.
    let removed = client
        .execute(
            "WITH members AS (
                 DELETE FROM users WHERE domain_id = $1 AND id IN ($2, $3) RETURNING id
             ), roles AS (
                 DELETE FROM admin_role_groups
                 WHERE domain_scope = $1 AND id IN ($4, $5) RETURNING id
             )
             DELETE FROM domains WHERE id = $1
             AND (SELECT count(*) FROM members) = 2 AND (SELECT count(*) FROM roles) = 2",
            &[
                &domain,
                &rows[0].get::<_, i64>(0),
                &rows[1].get::<_, i64>(0),
                &rows[0].get::<_, i64>(3),
                &rows[1].get::<_, i64>(3),
            ],
        )
        .await;
    drop(rows);
    drop(client);
    runtime.shutdown().await;
    driver.await.unwrap().unwrap();
    assert_eq!(removed.unwrap(), 1);
    Fixture {
        viewer: viewer.unwrap(),
        peer: peer.unwrap(),
        scope: Scope {
            tenant_id: 17,
            domain_id: domain,
            space: SpaceId::new(23).unwrap(),
        },
    }
}

async fn fixture() -> &'static Fixture {
    static FIXTURE: OnceCell<Fixture> = OnceCell::const_new();
    FIXTURE.get_or_init(issue_reviewers).await
}

fn principal(admin: &AdminPrincipal) -> Principal {
    Principal {
        actor: admin.actor(),
        generation: admin.generation(),
    }
}

impl Fixture {
    fn review(&self) -> Review {
        Review::new(&self.viewer, self.scope, principal(&self.peer)).unwrap()
    }

    fn item(&self, id: i64, state: State, action: Action) -> Item {
        let target = Target {
            scope: self.scope,
            file: NodeId::new(31).unwrap(),
            version: VersionId::new(id).unwrap(),
        };
        Item {
            requested: target,
            version: Version {
                target,
                state,
                sha256: Sha256::digest(CONTENT).into(),
                protection: Some(CLEAR),
            },
            grant: Grant {
                reviewer: principal(&self.viewer),
                subject: principal(&self.peer),
                target,
                permission: Permission::Granted(action),
                expires_at_secs: GRANT_END,
            },
        }
    }
}

#[tokio::test]
async fn review_and_each_grant_bind_the_domain_subject_and_revision() {
    let f = fixture().await;
    let subject = principal(&f.peer);
    assert_eq!(f.viewer.enforced_domain_scope(), Some(f.scope.domain_id));
    assert!(f.peer.has_permission("sharing.read"));
    assert_eq!(
        Review::new(&f.peer, f.scope, principal(&f.viewer)).err(),
        Some(Error::OutOfScope)
    );
    let foreign = Scope {
        domain_id: f.scope.domain_id + 1,
        ..f.scope
    };
    assert_eq!(
        Review::new(&f.viewer, foreign, subject).err(),
        Some(Error::OutOfScope)
    );

    let review = f.review();
    let item = f.item(1, State::Current, Action::Trash);
    assert_eq!(
        review.assess(&item, Action::Trash, GRANT_END - 1),
        Ok(Decision {
            reviewer: f.viewer.actor(),
            subject: f.peer.actor(),
            target: item.requested,
            action: Action::Trash,
            outcome: Outcome::TrashKeepVersions,
        })
    );
    assert_eq!(
        review.assess(&item, Action::Trash, GRANT_END),
        Err(Error::ExpiredGrant)
    );
    assert_eq!(
        review.assess(&item, Action::Export, 100).unwrap().outcome,
        Outcome::Denied
    );
    let mut stale = item;
    stale.grant.subject.generation = Generation(subject.generation.0 + 1);
    let mut other = item;
    other.grant.target.version = VersionId::new(2).unwrap();
    let mut moved = item;
    moved.version.target.file = NodeId::new(32).unwrap();
    for invalid in [stale, other, moved] {
        assert_eq!(
            review.assess(&invalid, Action::Trash, 100),
            Err(Error::OutOfScope)
        );
    }
}

#[tokio::test]
async fn a_held_original_survives_trash_but_recovery_still_ends_on_time() {
    let f = fixture().await;
    let review = f.review();
    let mut item = f.item(2, State::Current, Action::Trash);
    let held = Protection {
        legal_hold: true,
        strong_reference: Some(item.version.sha256),
        ..CLEAR
    };
    item.version.protection = Some(held);
    assert_eq!(
        review.assess(&item, Action::Trash, 100).unwrap().outcome,
        Outcome::TrashKeepProtected
    );

    item.version.state = State::Trash {
        restore_until_secs: RECOVERY_END,
    };
    item.grant.permission = Permission::Granted(Action::Restore);
    let file = FileScope {
        tenant_id: f.scope.tenant_id,
        space_id: f.scope.space.get(),
        file_id: item.requested.file.get(),
    };
    let source = RestoreSource {
        file,
        version_id: item.requested.version.get(),
        generation: 7,
        origin: Origin::RecycleBin {
            deleted_at_secs: 100,
            purge_at_secs: RECOVERY_END,
        },
        sha256: item.version.sha256,
        protection: held,
    };
    let head = FileHead {
        file,
        version_id: source.version_id,
        generation: source.generation,
        state: FileState::Deleted,
    };
    let request = RestoreRequest {
        file,
        source_version_id: source.version_id,
        expected_generation: head.generation,
    };
    let restore = |now| plan_restore(request, source, head, CONTENT, now);
    let preview = |now| review.assess(&item, Action::Restore, now).unwrap().outcome;
    assert_eq!(preview(RECOVERY_END - 1), Outcome::RestorePreservingSource);
    assert_eq!(
        restore(RECOVERY_END - 1),
        Ok(RestorePlan {
            source,
            expected_head: head,
            action: RestoreAction::Undelete
        })
    );
    assert_eq!(preview(RECOVERY_END), Outcome::Ineligible);
    assert_eq!(restore(RECOVERY_END), Err(RestoreError::Expired));
}

#[tokio::test]
async fn release_requires_elapsed_grace_eligibility_and_every_protection_to_clear() {
    let f = fixture().await;
    let review = f.review();
    let history = |prune_eligible| State::History {
        prune_eligible,
        restore_until_secs: None,
    };
    let trash = |cleanup_eligible| State::AdminTrash {
        cleanup_eligible,
        restore_until_secs: RECOVERY_END,
    };
    for (action, state, blocked, allowed) in [
        (
            Action::Prune,
            history(true),
            history(false),
            Outcome::PruneRevision,
        ),
        (
            Action::Dispose,
            trash(true),
            trash(false),
            Outcome::ReleaseRevision,
        ),
    ] {
        let mut item = f.item(3, state, action);
        let preview = |item: &Item, now| review.assess(item, action, now).unwrap().outcome;
        if action == Action::Dispose {
            assert_eq!(preview(&item, RECOVERY_END - 1), Outcome::Ineligible);
        }
        assert_eq!(preview(&item, RECOVERY_END), allowed);
        let worm = Protection {
            worm_until_secs: Some(WORM_END),
            strong_reference: Some(item.version.sha256),
            ..CLEAR
        };
        item.version.protection = Some(worm);
        assert_eq!(preview(&item, WORM_END - 1), Outcome::Protected);
        assert_eq!(preview(&item, WORM_END), allowed);
        for protection in [
            Protection {
                legal_hold: true,
                ..worm
            },
            Protection {
                delete_protected: true,
                ..worm
            },
        ] {
            item.version.protection = Some(protection);
            assert_eq!(preview(&item, WORM_END), Outcome::Protected);
        }
        item.version.protection = Some(CLEAR);
        item.version.state = blocked;
        assert_eq!(preview(&item, WORM_END), Outcome::Ineligible);
    }
}

#[tokio::test]
async fn disposal_fails_closed_on_unknown_evidence_and_zero_deadlines() {
    let f = fixture().await;
    let review = f.review();
    let trash = |restore_until_secs| State::AdminTrash {
        restore_until_secs,
        cleanup_eligible: true,
    };
    let mut item = f.item(4, trash(RECOVERY_END), Action::Dispose);
    let dispose = |item: &Item| review.assess(item, Action::Dispose, RECOVERY_END);
    assert_eq!(dispose(&item).unwrap().outcome, Outcome::ReleaseRevision);
    for protection in [
        None,
        Some(Protection {
            legal_hold: true,
            ..CLEAR
        }),
        Some(Protection {
            legal_hold: true,
            strong_reference: Some([9; 32]),
            ..CLEAR
        }),
    ] {
        item.version.protection = protection;
        assert_eq!(dispose(&item), Err(Error::UnverifiedProtection));
    }
    item.version.protection = Some(Protection {
        worm_until_secs: Some(0),
        ..CLEAR
    });
    assert_eq!(dispose(&item), Err(Error::InvalidDeadline));
    item.version.protection = Some(CLEAR);
    item.version.state = trash(0);
    assert_eq!(dispose(&item), Err(Error::InvalidDeadline));
}

#[tokio::test]
async fn investigation_export_is_exact_even_for_identical_bytes_at_the_batch_limit() {
    let f = fixture().await;
    let review = f.review();
    assert_eq!(MAX_EXPORT_ITEMS, 256);
    let history = State::History {
        prune_eligible: false,
        restore_until_secs: None,
    };
    let mut batch: Vec<_> = (1..=256)
        .rev()
        .map(|id| f.item(id, history, Action::Export))
        .collect();
    let last = batch.len() - 1;
    let held = Protection {
        legal_hold: true,
        strong_reference: Some(batch[last].version.sha256),
        ..CLEAR
    };
    let plan = |items: &[Item]| review.plan_export(items, RECOVERY_END);
    assert_eq!(plan(&[]), Err(Error::InvalidBatch));
    assert_eq!(
        plan(&batch[last..]).unwrap()[0].outcome,
        Outcome::ExportOriginal
    );
    batch[last].grant.permission = Permission::Denied;
    assert_eq!(plan(&batch), Err(Error::ExportDenied));
    batch[last].grant.permission = Permission::Granted(Action::Export);
    batch[last].version.protection = Some(held);
    assert_eq!(plan(&batch), Err(Error::ExportDenied));
    batch[last].version.protection = Some(CLEAR);
    batch[last].version.state = State::AdminTrash {
        restore_until_secs: RECOVERY_END,
        cleanup_eligible: true,
    };
    assert_eq!(
        review
            .assess(&batch[last], Action::Export, RECOVERY_END - 1)
            .unwrap()
            .outcome,
        Outcome::Denied
    );
    batch[last].grant.permission = Permission::InvestigationExport;
    batch[last].version.protection = None;
    assert_eq!(plan(&batch), Err(Error::UnverifiedProtection));
    batch[last].version.protection = Some(held);
    let decisions = plan(&batch).unwrap();
    assert_eq!(decisions.len(), MAX_EXPORT_ITEMS);
    for (decision, item) in decisions.iter().zip(&batch) {
        assert_eq!(
            *decision,
            Decision {
                reviewer: f.viewer.actor(),
                subject: f.peer.actor(),
                target: item.requested,
                action: Action::Export,
                outcome: Outcome::ExportOriginal,
            }
        );
    }
    assert_eq!(
        review
            .assess(&batch[last], Action::Dispose, RECOVERY_END)
            .unwrap()
            .outcome,
        Outcome::Denied
    );
    batch.push(f.item(257, history, Action::Export));
    assert_eq!(plan(&batch), Err(Error::InvalidBatch));
    batch.truncate(MAX_EXPORT_ITEMS);
    batch[last].grant.expires_at_secs = RECOVERY_END;
    assert_eq!(plan(&batch), Err(Error::ExpiredGrant));
    batch[last] = batch[0];
    assert_eq!(plan(&batch), Err(Error::InvalidBatch));
}

#[tokio::test]
async fn retirement_needs_verified_hold_coverage_for_the_same_inventory() {
    use Requirement::*;
    fn inventory(scope: Scope, inventory_id: u64, requirements: &[Requirement]) -> Governance<'_> {
        Governance {
            scope,
            inventory_id,
            requirements,
        }
    }
    let f = fixture().await;
    let review = f.review();
    let required = &[Retention, InvestigationHold, GovernedExport, Disposition];
    let verified = &[
        Audit,
        Disposition,
        GovernedExport,
        InvestigationHold,
        Retention,
    ];
    let check = |id, evidence: &[Requirement]| {
        review.verify_retirement(
            inventory(f.scope, 7, required),
            inventory(f.scope, id, evidence),
        )
    };
    assert_eq!(check(7, verified), Ok(()));
    assert_eq!(check(8, verified), Err(Error::OutOfScope));
    for incomplete in [
        &[Retention, GovernedExport, Disposition, Audit][..],
        &[
            Retention,
            InvestigationHold,
            GovernedExport,
            Disposition,
            Unsupported,
        ],
        &[
            Retention,
            InvestigationHold,
            GovernedExport,
            Disposition,
            Retention,
        ],
    ] {
        assert_eq!(check(7, incomplete), Err(Error::GovernanceGap));
    }
}
