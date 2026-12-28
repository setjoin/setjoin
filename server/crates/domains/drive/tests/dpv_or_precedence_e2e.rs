//! Public Drive purge planning (#1528). Only principal issuance needs the
//! disposable test database. The file, grants and manifests are in memory.

use setjoin_authz::{
    es256::VerifyingKey,
    policy_runtime::{PolicyRuntime, PolicyRuntimeConfig},
    principals::UserPrincipal,
    token::KeySource,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId, NodeId, SpaceId, VersionId};
use setjoin_drive::{
    dpv_or_precedence_guard::{
        plan_purge,
        Disposition::{Release, Retain},
        Error::{Denied, InvalidSnapshot},
        FileScope, PurgeGrant, PurgePlan, Version,
    },
    git_blob_gc_plan::BlobDigest,
    sync_restore_history::Protection,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tokio::sync::{watch, OnceCell};

const NOW: u64 = 1_800_000_000;
const CHUNK: u64 = 4 * 1024 * 1024;
const SHARED: BlobDigest = [11; 32];
const TAIL: BlobDigest = [12; 32];
const CLEAR: Protection = Protection {
    legal_hold: false,
    worm_until_secs: None,
    delete_protected: false,
    strong_reference: None,
};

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
        "dpv.test",
    )
    .with_pool_sizes(1, 1);
    let (_stop, rx) = watch::channel(false);
    let runtime = PolicyRuntime::build(config, Arc::new(NoKeys), None, rx)
        .await
        .expect("start test authorization runtime");
    let dsn = std::env::var("TEST_DB_DSN").expect("disposable test database");
    let (client, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("connect fixture owner");
    let driver = tokio::spawn(connection);
    let row = client
        .query_one(
            "WITH tenant AS (
                 INSERT INTO domains(name, is_local)
                 VALUES ('dpv-' || gen_random_uuid()::text || '.test', true)
                 RETURNING id, name
             )
             INSERT INTO users(username, domain_id, email, display_name)
             SELECT 'owner@' || name, id, 'owner@' || name, 'Drive owner' FROM tenant
             RETURNING id, domain_id, email",
            &[],
        )
        .await
        .expect("create isolated purge owner");
    let actor: i64 = row.get(0);
    let tenant: i64 = row.get(1);
    let result = runtime
        .tx_factory()
        .mint_capability_user(ActorId::new(actor).unwrap(), row.get(2), "")
        .await;
    drop(row);

    // Remove the fixture even if issuance failed, before any scenario runs.
    let removed = client
        .execute(
            "WITH removed AS (
                 DELETE FROM users WHERE id = $1 AND domain_id = $2 RETURNING domain_id
             )
             DELETE FROM domains WHERE id = $2 AND id IN (SELECT domain_id FROM removed)",
            &[&actor, &tenant],
        )
        .await;
    drop(client);
    runtime.shutdown().await;
    driver.await.unwrap().unwrap();
    assert_eq!(removed.unwrap(), 1);
    let user = result.expect("mint fixture principal");
    assert_eq!(user.domain_id(), Some(tenant));
    user
}

async fn owner() -> &'static UserPrincipal {
    static OWNER: OnceCell<UserPrincipal> = OnceCell::const_new();
    OWNER.get_or_init(issue_owner).await
}

fn grant(user: &UserPrincipal, version_count: usize) -> PurgeGrant {
    PurgeGrant {
        scope: FileScope {
            tenant_id: user.domain_id().unwrap(),
            mailbox: MailboxId::new(21).unwrap(),
            company_id: 22,
            space: SpaceId::new(23).unwrap(),
            file: NodeId::new(24).unwrap(),
        },
        actor: user.user(),
        generation: user.generation(),
        expires_at_secs: NOW + 60,
        revoked: false,
        version_count,
    }
}

fn version(scope: FileScope, id: i64) -> Version<'static> {
    Version {
        scope,
        id: VersionId::new(id).unwrap(),
        sha256: Sha256::digest(id.to_be_bytes()).into(),
        size_bytes: CHUNK + 1,
        chunks: &[SHARED, TAIL],
        protection: Some(CLEAR),
    }
}

#[tokio::test]
async fn shared_chunks_stay_pinned_until_the_last_independent_protection_ends() {
    let user = owner().await;
    let live = grant(user, 3);
    let scope = live.scope;
    let mut held = version(scope, 30);
    let protection = Protection {
        legal_hold: true,
        delete_protected: true,
        worm_until_secs: Some(NOW + 1),
        strong_reference: Some(held.sha256),
    };
    held.protection = Some(protection);
    let mut timed = version(scope, 20);
    timed.chunks = &[SHARED, [13; 32]];
    timed.protection = Some(Protection {
        worm_until_secs: Some(NOW + 1),
        strong_reference: Some(timed.sha256),
        ..CLEAR
    });
    let clear = Version {
        chunks: &[SHARED, [14; 32]],
        ..version(scope, 10)
    };
    let check = |rows: &[Version<'_>], now| plan_purge(user, scope, Some(live), rows, now).unwrap();
    let initial = check(&[held, timed, clear], NOW);
    assert_eq!(
        initial,
        PurgePlan {
            scope,
            versions: BTreeMap::from([
                (held.id, Retain(held.sha256)),
                (timed.id, Retain(timed.sha256)),
                (clear.id, Release),
            ]),
            pinned_chunks: BTreeSet::from([SHARED, TAIL, [13; 32]]),
        }
    );
    assert_eq!(check(&[clear, held, timed], NOW), initial);

    // Dropping either hold early leaves WORM in force. At its deadline,
    // only the timed version loses its last protection.
    let mut expected = initial;
    expected.versions.insert(timed.id, Release);
    expected.pinned_chunks.remove(&[13; 32]);
    for (legal_hold, delete_protected) in [(true, true), (true, false), (false, true)] {
        held.protection = Some(Protection {
            legal_hold,
            delete_protected,
            ..protection
        });
        assert_eq!(
            check(&[held, timed, clear], NOW).pinned_chunks,
            BTreeSet::from([SHARED, TAIL, [13; 32]])
        );
        assert_eq!(check(&[timed, clear, held], NOW + 1), expected);
    }
    held.protection = Some(Protection {
        legal_hold: false,
        delete_protected: false,
        ..protection
    });
    expected.versions.insert(held.id, Release);
    expected.pinned_chunks.clear();
    assert_eq!(check(&[held, clear, timed], NOW + 2), expected);
}

#[tokio::test]
async fn revoked_or_expired_grants_take_precedence_over_snapshot_errors() {
    let user = owner().await;
    let live = grant(user, 2);
    let scope = live.scope;
    let first = version(scope, 1);
    let last = version(scope, 2);
    let incomplete = Version {
        protection: None,
        ..first
    };
    let check = |grant, rows: &[Version<'_>], now| plan_purge(user, scope, grant, rows, now);
    let deadline = live.expires_at_secs;
    let rows = [first, last];
    let invalid = [incomplete, last];
    assert!(check(Some(live), &rows, deadline - 1).is_ok());
    assert_eq!(
        check(Some(live), &invalid, deadline - 1),
        Err(InvalidSnapshot)
    );
    let other_actor = if live.actor.get() == 1 { 2 } else { 1 };
    let revoked = PurgeGrant {
        revoked: true,
        ..live
    };
    let stale = PurgeGrant {
        generation: Generation(live.generation.0.checked_add(1).unwrap()),
        ..live
    };
    let wrong_actor = PurgeGrant {
        actor: ActorId::new(other_actor).unwrap(),
        ..live
    };
    for (authority, now) in [
        (None, NOW),
        (Some(revoked), NOW),
        (Some(stale), NOW),
        (Some(wrong_actor), NOW),
        (Some(live), 0),
        (Some(live), deadline),
        (Some(live), u64::MAX),
    ] {
        assert_eq!(check(authority, &rows, now), Err(Denied));
        assert_eq!(check(authority, &invalid, now), Err(Denied));
    }
}

#[tokio::test]
async fn foreign_tenants_grants_and_rows_are_denied_before_manifest_validation() {
    let user = owner().await;
    let live = grant(user, 2);
    let scope = live.scope;
    let rows = [version(scope, 1), version(scope, 2)];
    let foreign_tenant = FileScope {
        tenant_id: if scope.tenant_id == 1 { 2 } else { 1 },
        ..scope
    };
    // Even mutually consistent foreign rows, route and grant cannot change the principal.
    let foreign = PurgeGrant {
        scope: foreign_tenant,
        ..live
    };
    let foreign_rows = [version(foreign_tenant, 1), version(foreign_tenant, 2)];
    assert_eq!(
        plan_purge(user, foreign_tenant, Some(foreign), &foreign_rows, NOW),
        Err(Denied)
    );
    for other in [
        foreign_tenant,
        FileScope {
            mailbox: MailboxId::new(31).unwrap(),
            ..scope
        },
        FileScope {
            company_id: 32,
            ..scope
        },
        FileScope {
            space: SpaceId::new(33).unwrap(),
            ..scope
        },
        FileScope {
            file: NodeId::new(34).unwrap(),
            ..scope
        },
    ] {
        let wrong = PurgeGrant {
            scope: other,
            ..live
        };
        assert_eq!(
            plan_purge(user, scope, Some(wrong), &rows, NOW),
            Err(Denied)
        );
        let mut mixed = rows;
        mixed[1].scope = other;
        assert_eq!(
            plan_purge(user, scope, Some(live), &mixed, NOW),
            Err(Denied)
        );
        mixed[0].protection = None;
        assert_eq!(
            plan_purge(user, scope, Some(live), &mixed, NOW),
            Err(Denied)
        );
    }
}

#[tokio::test]
async fn exact_chunk_boundaries_and_extreme_sizes_never_round_down() {
    let user = owner().await;
    let live = grant(user, 1);
    let scope = live.scope;
    let mut row = version(scope, i64::MAX);
    row.protection = Some(Protection {
        delete_protected: true,
        strong_reference: Some(row.sha256),
        ..CLEAR
    });
    let check = |size_bytes, chunks: &[BlobDigest]| {
        let manifest = Version {
            size_bytes,
            chunks,
            ..row
        };
        plan_purge(user, scope, Some(live), &[manifest], NOW)
    };
    let empty = check(0, &[]).unwrap();
    assert_eq!(
        empty.versions,
        BTreeMap::from([(row.id, Retain(row.sha256))])
    );
    assert!(empty.pinned_chunks.is_empty());
    for size in [1, CHUNK - 1, CHUNK] {
        assert_eq!(
            check(size, &[SHARED]).unwrap().pinned_chunks,
            BTreeSet::from([SHARED])
        );
    }
    for size in [CHUNK + 1, 2 * CHUNK] {
        assert_eq!(
            check(size, &[SHARED, TAIL]).unwrap().pinned_chunks,
            BTreeSet::from([SHARED, TAIL])
        );
    }
    // Repeated chunks occupy two manifest slots but require only one pin.
    assert_eq!(
        check(CHUNK + 1, &[SHARED, SHARED]).unwrap().pinned_chunks,
        BTreeSet::from([SHARED])
    );
    assert_eq!(check(0, &[SHARED]), Err(InvalidSnapshot));
    assert_eq!(check(1, &[]), Err(InvalidSnapshot));
    assert_eq!(check(CHUNK, &[SHARED, TAIL]), Err(InvalidSnapshot));
    assert_eq!(check(CHUNK + 1, &[SHARED]), Err(InvalidSnapshot));
    assert_eq!(check(CHUNK + 1, &[SHARED, [0; 32]]), Err(InvalidSnapshot));
    assert_eq!(check(u64::MAX, &[]), Err(InvalidSnapshot));
    assert_eq!(check(u64::MAX, &[SHARED]), Err(InvalidSnapshot));

    // A one-byte final chunk beyond 1 GiB must survive manifest processing.
    let mut chunks: Vec<BlobDigest> = (0..=256_u64)
        .map(|i| Sha256::digest(i.to_be_bytes()).into())
        .collect();
    let size = 256 * CHUNK + 1;
    assert_eq!(
        check(size, &chunks).unwrap().pinned_chunks,
        chunks.iter().copied().collect::<BTreeSet<_>>()
    );
    assert_eq!(check(size, &chunks[..256]), Err(InvalidSnapshot));
    chunks[256] = [0; 32];
    assert_eq!(check(size, &chunks), Err(InvalidSnapshot));
}

#[tokio::test]
async fn a_large_inventory_is_complete_or_rejected_as_a_whole() {
    let user = owner().await;
    let live = grant(user, 257);
    let scope = live.scope;
    let mut rows: Vec<_> = (1..=257).map(|id| version(scope, id)).collect();
    let mut last = rows.pop().unwrap();
    let tag = Protection {
        delete_protected: true,
        strong_reference: Some(last.sha256),
        ..CLEAR
    };
    last.protection = Some(tag);
    let check = |rows: &[Version<'_>]| plan_purge(user, scope, Some(live), rows, NOW);
    assert_eq!(check(&rows), Err(InvalidSnapshot));
    rows.push(last);
    let mut expected: BTreeMap<_, _> = rows.iter().map(|v| (v.id, Release)).collect();
    expected.insert(last.id, Retain(last.sha256));
    let full = check(&rows).unwrap();
    assert_eq!(full.versions, expected);
    assert_eq!(full.pinned_chunks, BTreeSet::from([SHARED, TAIL]));
    rows.reverse();
    assert_eq!(check(&rows).unwrap(), full);
    rows.reverse();

    for count in [256, usize::MAX] {
        let wrong = PurgeGrant {
            version_count: count,
            ..live
        };
        assert_eq!(
            plan_purge(user, scope, Some(wrong), &rows, NOW),
            Err(InvalidSnapshot)
        );
    }
    let empty = grant(user, 0);
    assert_eq!(
        plan_purge(user, scope, Some(empty), &[], NOW),
        Err(InvalidSnapshot)
    );

    // A sibling's matching chunks cannot supply the last version's strong reference.
    let sibling = rows[0];
    for bad in [
        Version {
            id: sibling.id,
            ..last
        },
        Version {
            protection: None,
            ..last
        },
        Version {
            sha256: [0; 32],
            protection: Some(CLEAR),
            ..last
        },
        Version {
            protection: Some(Protection {
                strong_reference: None,
                ..tag
            }),
            ..last
        },
        Version {
            protection: Some(Protection {
                strong_reference: Some(sibling.sha256),
                ..tag
            }),
            ..last
        },
        Version {
            protection: Some(Protection {
                worm_until_secs: Some(0),
                ..tag
            }),
            ..last
        },
        Version {
            chunks: &[SHARED],
            ..last
        },
    ] {
        *rows.last_mut().unwrap() = bad;
        assert_eq!(check(&rows), Err(InvalidSnapshot));
    }
    *rows.last_mut().unwrap() = last;
    assert_eq!(check(&rows).unwrap(), full);
}
