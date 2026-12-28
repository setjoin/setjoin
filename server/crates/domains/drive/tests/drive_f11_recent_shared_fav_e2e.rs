//! Drive F11 (#1002). Only member issuance needs the disposable database.

use setjoin_authz::{
    policy_runtime::{PolicyRuntime, PolicyRuntimeConfig},
    principals::UserPrincipal,
    token::{KeySource, VerifyingKey},
};
use setjoin_contracts::ids::{ActorId, NodeId, SpaceId, VersionId};
use setjoin_drive::{
    photo_scan_index::Source,
    recent_shared_favorites::{
        plan_page, Access,
        Collection::{self, Favorites, Recent, SharedByMe, SharedWithMe},
        Error, File, FileKey, Query, Reference, Scope, Sort, Surface, View,
    },
    sharing_views_guard::{Binding, Denied, Guard, ReadGrant},
};
use std::sync::Arc;
use tokio::sync::watch;

fn member() -> Scope {
    Scope {
        tenant_id: 7,
        actor: ActorId::new(11).unwrap(),
        revision: 1,
    }
}

fn space() -> SpaceId {
    SpaceId::new(23).unwrap()
}

fn file(scope: Scope, id: i64, name: &str) -> File<'_> {
    File {
        scope,
        key: FileKey {
            space: space(),
            node: NodeId::new(id).unwrap(),
        },
        version: VersionId::new(100 + id).unwrap(),
        parent: Some(NodeId::new(90).unwrap()),
        name,
        modified_at: 10,
        access: Access::MetadataAndPreview,
    }
}

fn reference(file: File<'_>, collection: Collection, occurred_at: u64) -> Reference {
    Reference {
        scope: file.scope,
        key: file.key,
        collection,
        occurred_at,
    }
}

fn list(collection: Collection) -> Query<'static> {
    Query {
        view: View::List(collection),
        space: Some(space()),
        sort: Sort::Newest,
        limit: 10,
    }
}

#[test]
fn each_collection_uses_its_own_latest_activity_and_live_file_location() -> Result<(), Error> {
    let scope = member();
    let incoming = File {
        access: Access::Metadata,
        ..file(scope, 1, "Brief")
    };
    let outgoing = File {
        parent: None,
        modified_at: 80,
        ..file(scope, 2, "Draft")
    };
    let private = file(scope, 3, "Notes");
    let revoked = File {
        access: Access::Denied,
        ..file(scope, 4, "Restricted")
    };
    let deleted = file(scope, 5, "Removed");
    let files = [private, revoked, outgoing, incoming, incoming];
    let mut refs = vec![
        reference(incoming, Recent, 15),
        reference(incoming, Recent, 40),
        reference(incoming, Recent, 10),
        reference(outgoing, Recent, 30),
        reference(incoming, SharedWithMe, 20),
        reference(outgoing, SharedByMe, 90),
        reference(private, Favorites, 60),
        reference(incoming, Favorites, 50),
    ];
    for collection in [Recent, SharedWithMe, SharedByMe, Favorites] {
        refs.push(reference(revoked, collection, 100));
        refs.push(reference(deleted, collection, 110));
    }

    for (collection, expected) in [
        (Recent, vec![incoming, outgoing]),
        (SharedWithMe, vec![incoming]),
        (SharedByMe, vec![outgoing]),
        (Favorites, vec![private, incoming]),
    ] {
        let page = plan_page(scope, &files, &refs, list(collection), None)?;
        assert_eq!(page.total, expected.len(), "{collection:?}");
        assert_eq!(page.hits.len(), expected.len());
        assert!(page.next.is_none());
        for (hit, live) in page.hits.iter().zip(expected) {
            assert_eq!(hit.key(), live.key);
            assert_eq!(hit.resolve(scope, Some(live), Surface::Result)?, live);
        }
    }
    Ok(())
}

#[test]
fn starred_search_filters_before_paging_and_binds_the_continuation() -> Result<(), Error> {
    let scope = member();
    let a = file(scope, 1, "Plan_50%");
    let b = file(scope, 2, "plan_50%");
    let other_space = File {
        key: FileKey {
            space: SpaceId::new(24).unwrap(),
            ..a.key
        },
        name: "A_50%",
        ..a
    };
    let hidden = File {
        access: Access::Denied,
        ..file(scope, 3, "B_50%")
    };
    let near_match = file(scope, 4, "C1500");
    let unstarred = file(scope, 5, "D_50%");
    let mut files = [b, other_space, hidden, near_match, unstarred, a];
    let mut refs = [b, other_space, hidden, near_match, a, b].map(|f| reference(f, Favorites, 20));
    let query = Query {
        view: View::Search {
            text: " _50% ",
            within: Some(Favorites),
        },
        sort: Sort::Name,
        limit: 1,
        ..list(Favorites)
    };
    let first = plan_page(scope, &files, &refs, query, None)?;
    assert_eq!(first.total, 2);
    assert_eq!(first.hits.len(), 1);
    assert_eq!(first.hits[0].key(), a.key);
    let cursor = first.next.expect("second distinct favorite");
    files.reverse();
    refs.reverse();
    let last = plan_page(scope, &files, &refs, query, Some(cursor))?;
    assert_eq!(last.total, 2);
    assert_eq!(last.hits.len(), 1);
    assert_eq!(last.hits[0].key(), b.key);
    assert!(last.next.is_none());

    let all_spaces = Query {
        space: None,
        ..query
    };
    assert_eq!(plan_page(scope, &files, &refs, all_spaces, None)?.total, 3);
    assert_eq!(
        plan_page(scope, &files, &refs, all_spaces, Some(cursor)),
        Err(Error::InvalidCursor)
    );
    let foreign = Scope {
        actor: ActorId::new(12).unwrap(),
        ..scope
    };
    refs[0].scope = foreign;
    assert_eq!(
        plan_page(scope, &files, &refs, query, None),
        Err(Error::WrongScope)
    );
    Ok(())
}

#[test]
fn cached_favorite_rechecks_preview_access_and_expires_across_regrant() -> Result<(), Error> {
    let scope = member();
    let original = file(scope, 1, "Minutes");
    let favorite = reference(original, Favorites, 12);
    let query = list(Favorites);
    let page = plan_page(scope, &[original], &[favorite], query, None)?;
    let hit = page.hits[0];
    let metadata = File {
        access: Access::Metadata,
        ..original
    };
    for surface in [Surface::Result, Surface::Suggestion] {
        assert_eq!(hit.resolve(scope, Some(metadata), surface)?, metadata);
    }
    for surface in [Surface::Summary, Surface::Thumbnail, Surface::Preview] {
        assert_eq!(hit.resolve(scope, Some(original), surface)?, original);
        assert_eq!(
            hit.resolve(scope, Some(metadata), surface),
            Err(Error::Denied)
        );
    }
    let changed = File {
        version: VersionId::new(201).unwrap(),
        ..original
    };
    let revoked = File {
        access: Access::Denied,
        ..original
    };
    for live in [None, Some(revoked), Some(changed)] {
        assert_eq!(
            hit.resolve(scope, live, Surface::Suggestion),
            Err(Error::Denied)
        );
    }

    let lost = Scope {
        revision: 2,
        ..scope
    };
    let denied = File {
        scope: lost,
        ..revoked
    };
    let refs = [reference(denied, Favorites, 12)];
    let empty = plan_page(lost, &[denied], &refs, query, None)?;
    assert_eq!(empty.total, 0);
    assert!(empty.hits.is_empty());
    assert!(empty.next.is_none());

    let fresh = Scope {
        revision: 3,
        ..scope
    };
    let restored = File {
        scope: fresh,
        ..original
    };
    let refs = [reference(restored, Favorites, 12)];
    let new_page = plan_page(fresh, &[restored], &refs, query, None)?;
    assert_eq!(
        hit.resolve(fresh, Some(restored), Surface::Result),
        Err(Error::Denied)
    );
    assert_eq!(
        new_page.hits[0].resolve(fresh, Some(restored), Surface::Preview)?,
        restored
    );
    Ok(())
}

struct NoKeys;

impl KeySource for NoKeys {
    async fn key(&self, _: &str) -> Option<VerifyingKey> {
        None
    }
}

async fn issue_member() -> UserPrincipal {
    let config = PolicyRuntimeConfig::new(
        std::env::var("DB_APP_DSN").expect("test app connection"),
        std::env::var("DB_WORKER_DSN").expect("test worker connection"),
        "f11.test",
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
                 VALUES ('f11-' || gen_random_uuid()::text || '.test', true)
                 RETURNING id, name
             )
             INSERT INTO users(username, domain_id, email, display_name)
             SELECT 'reader@' || name, id, 'reader@' || name, 'Drive reader' FROM tenant
             RETURNING id, domain_id, email",
            &[],
        )
        .await
        .expect("create isolated member");
    let id: i64 = row.get(0);
    let tenant: i64 = row.get(1);
    let issued = runtime
        .tx_factory()
        .mint_capability_user(ActorId::new(id).unwrap(), row.get(2), "")
        .await;
    drop(row);

    // Release the committed fixture before checking issuance or running assertions.
    let removed = client
        .execute(
            "WITH removed AS (
                 DELETE FROM users WHERE id = $1 AND domain_id = $2 RETURNING domain_id
             )
             DELETE FROM domains WHERE id = $2 AND id IN (SELECT domain_id FROM removed)",
            &[&id, &tenant],
        )
        .await;
    drop(client);
    runtime.shutdown().await;
    driver.await.unwrap().unwrap();
    assert_eq!(removed.unwrap(), 1);
    let user = issued.expect("issue Drive member");
    assert_eq!(user.user().get(), id);
    assert_eq!(user.domain_id(), Some(tenant));
    user
}

fn grant(binding: Binding, file: File<'_>) -> ReadGrant {
    ReadGrant {
        binding,
        source: Source {
            tenant_id: binding.tenant_id,
            space: file.key.space,
            node: file.key.node,
            version: file.version,
        },
        expires_at: None,
        access: Access::Metadata,
    }
}

fn snapshot(binding: Binding) -> ([File<'static>; 7], [ReadGrant; 6]) {
    let scope = Scope {
        tenant_id: binding.tenant_id,
        actor: binding.actor,
        revision: binding.revision,
    };
    let mut files = [1, 2, 3, 4, 5, 6, 7].map(|id| file(scope, id, "Report"));
    files[0].name = "Notes";
    files[5].access = Access::Denied;
    // The seventh reference remains after its grant was removed.
    let mut grants = std::array::from_fn(|i| grant(binding, files[i]));
    grants[2].expires_at = Some(50);
    grants[3].access = Access::Denied;
    grants[4].source.version = VersionId::new(99).unwrap();
    (files, grants)
}

#[tokio::test]
async fn live_grants_filter_every_collection_before_and_after_expiry() -> Result<(), Denied> {
    let user = issue_member().await;
    let peer = ActorId::new(if user.user().get() == 1 { 2 } else { 1 }).unwrap();
    let route = Binding {
        tenant_id: user.domain_id().unwrap(),
        space: space(),
        owner: user.user(),
        actor: user.user(),
        generation: user.generation(),
        revision: 1,
    };
    let foreign = Binding {
        actor: peer,
        ..route
    };
    assert!(matches!(Guard::for_user(&user, foreign, 49), Err(Denied)));

    for collection in [Recent, SharedWithMe, SharedByMe, Favorites] {
        let binding = if collection == SharedWithMe {
            Binding {
                owner: peer,
                ..route
            }
        } else {
            route
        };
        let (files, grants) = snapshot(binding);
        let activity = |f: File<'_>| reference(f, collection, f.key.node.get() as u64);
        let refs = files.map(activity);
        let query = Query {
            limit: 1,
            ..list(collection)
        };
        let first =
            Guard::for_user(&user, binding, 49)?.page(&files, &refs, &grants, query, None)?;
        assert_eq!(first.total, 3, "{collection:?}");
        assert_eq!(first.nodes, [files[2].key.node]);
        let cursor = first.next.expect("two older results");

        let updated = Binding {
            revision: 2,
            ..binding
        };
        let (current, live) = snapshot(updated);
        let refs = current.map(activity);
        let guard = || Guard::for_user(&user, updated, 50);
        assert_eq!(
            guard()?
                .page(&current, &refs, &live, query, Some(cursor))
                .unwrap_err(),
            Denied
        );
        let fresh = guard()?.page(&current, &refs, &live, query, None)?;
        assert_eq!(fresh.total, 2, "{collection:?}");
        assert_eq!(fresh.nodes, [files[1].key.node]);
        let last = guard()?.page(&current, &refs, &live, query, fresh.next)?;
        assert_eq!(last.total, 2);
        assert_eq!(last.nodes, [files[0].key.node]);
        assert!(last.next.is_none());

        let search = Query {
            view: View::Search {
                text: "REPORT",
                within: Some(collection),
            },
            ..query
        };
        let found = guard()?.page(&current, &refs, &live, search, None)?;
        assert_eq!(found.total, 1, "{collection:?}");
        assert_eq!(found.nodes, [files[1].key.node]);
        assert!(found.next.is_none());
    }
    Ok(())
}
