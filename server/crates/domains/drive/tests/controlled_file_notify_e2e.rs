//! F17 (#1042). Only principal issuance uses the disposable database.
//! All subscriptions and opaque tokens come from the public Drive API.

use setjoin_authz::{
    policy_runtime::{PolicyRuntime, PolicyRuntimeConfig},
    principals::UserPrincipal,
    token::{KeySource, VerifyingKey},
};
use setjoin_contracts::ids::{ActorId, NodeId, SpaceId, VersionId};
use setjoin_drive::controlled_file_api::{
    Authority, Binding, Change, ChangeKind, Continuation, DeltaPage, DeltaQuery, Error, FileApi,
    FileVersion, Grant, Listing, Notification, Operation, Rate, Scopes, Space, Subscription,
    MAX_PAGE_SIZE,
};
use std::{cell::Cell, sync::Arc};
use tokio::sync::{watch, OnceCell};

struct NoKeys;

impl KeySource for NoKeys {
    async fn key(&self, _: &str) -> Option<VerifyingKey> {
        None
    }
}

async fn issue_members() -> [UserPrincipal; 2] {
    let config = PolicyRuntimeConfig::new(
        std::env::var("DB_APP_DSN").expect("test app connection"),
        std::env::var("DB_WORKER_DSN").expect("test worker connection"),
        "drive-notify.test",
    )
    .with_pool_sizes(1, 1);
    let (_stop, rx) = watch::channel(false);
    let runtime = PolicyRuntime::build(config, Arc::new(NoKeys), None, rx)
        .await
        .expect("start authorization runtime");
    let dsn = std::env::var("TEST_DB_DSN").expect("disposable database");
    let (client, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("connect fixture owner");
    let driver = tokio::spawn(connection);
    let rows = client
        .query(
            "WITH tenant AS (
                 INSERT INTO domains(name, is_local)
                 VALUES ('notify-' || gen_random_uuid()::text || '.test', true)
                 RETURNING id, name
             )
             INSERT INTO users(username, domain_id, email, display_name)
             SELECT label || '@' || name, id, label || '@' || name, label
             FROM tenant CROSS JOIN (VALUES ('reader'), ('peer')) AS members(label)
             RETURNING id, domain_id, email",
            &[],
        )
        .await
        .expect("create two members of one tenant");
    let tenant: i64 = rows[0].get(1);
    let first: i64 = rows[0].get(0);
    let second: i64 = rows[1].get(0);
    let factory = runtime.tx_factory();
    let reader = factory
        .mint_capability_user(ActorId::new(first).unwrap(), rows[0].get(2), "")
        .await;
    let peer = factory
        .mint_capability_user(ActorId::new(second).unwrap(), rows[1].get(2), "")
        .await;
    drop(rows);

    // Release both rows before checking issuance or exercising any scenario.
    let removed = client
        .execute(
            "WITH removed AS (
                 DELETE FROM users WHERE domain_id = $1 AND id IN ($2, $3) RETURNING id
             )
             DELETE FROM domains WHERE id = $1 AND (SELECT count(*) FROM removed) = 2",
            &[&tenant, &first, &second],
        )
        .await;
    drop(client);
    runtime.shutdown().await;
    driver.await.unwrap().unwrap();
    assert_eq!(removed.unwrap(), 1);
    let members = [reader.unwrap(), peer.unwrap()];
    assert_ne!(members[0].user(), members[1].user());
    for member in &members {
        assert_eq!(member.domain_id(), Some(tenant));
    }
    members
}

async fn members() -> &'static [UserPrincipal; 2] {
    static MEMBERS: OnceCell<[UserPrincipal; 2]> = OnceCell::const_new();
    MEMBERS.get_or_init(issue_members).await
}

struct Host<'a> {
    user: &'a UserPrincipal,
    binding: Binding,
    list: Cell<bool>,
    revoked: Cell<bool>,
    change_checks: Cell<usize>,
}

impl<'a> Host<'a> {
    fn new(user: &'a UserPrincipal, space_id: i64, credential_id: u64) -> Self {
        Self {
            user,
            binding: Binding {
                space: Space {
                    tenant_id: user.domain_id().unwrap(),
                    space_id: SpaceId::new(space_id).unwrap(),
                },
                actor: user.user(),
                generation: user.generation(),
                credential_id,
            },
            list: Cell::new(true),
            revoked: Cell::new(false),
            change_checks: Cell::new(0),
        }
    }

    fn subscribe(&self, revision: u64, head: i64) -> (FileApi<&Self>, Subscription) {
        let mut api = FileApi::new(
            self.user,
            self.binding.space,
            self.binding.credential_id,
            self,
        )
        .unwrap();
        let listing = Listing {
            binding: self.binding,
            revision,
            head,
            files: &[],
        };
        let page = api.list(listing, None, 1).unwrap();
        let Continuation::Complete(feed) = page.continuation else {
            panic!("empty listing must establish a checkpoint");
        };
        assert_eq!(feed.watermark(), head);
        (api, feed)
    }
}

impl Authority for &Host<'_> {
    fn check_and_charge(&mut self, binding: Binding, operation: Operation) -> Option<Grant> {
        assert_eq!(binding, self.binding);
        if operation == Operation::Changes {
            self.change_checks.set(self.change_checks.get() + 1);
        }
        Some(Grant {
            binding: self.binding,
            operation,
            scopes: Scopes {
                list: self.list.get(),
                download: true,
                write: false,
            },
            now_secs: 10,
            expires_at_secs: 60,
            revoked: self.revoked.get(),
            rate: Rate::Charged,
        })
    }
}

fn refused(
    api: &mut FileApi<impl Authority>,
    feed: &mut Subscription,
    event: Option<Notification>,
    reason: Error,
) {
    let before = feed.watermark();
    let result = api.reconcile(
        feed,
        event,
        |_| panic!("denied reconciliation read the journal"),
        |_| panic!("denied reconciliation published a page"),
    );
    assert_eq!(result, Err(reason));
    assert_eq!(feed.watermark(), before);
}

fn assert_no_new_changes(
    api: &mut FileApi<impl Authority>,
    feed: &mut Subscription,
    binding: Binding,
    event: Notification,
) {
    let before = feed.watermark();
    let mut read = None;
    let result = api.reconcile(
        feed,
        Some(event),
        |query| {
            read = Some(query);
            Ok(DeltaPage {
                query,
                scanned_through: before,
                has_more: false,
                changes: vec![],
            })
        },
        |_| panic!("an unchanged journal must not be applied twice"),
    );
    assert_eq!(result, Ok(false));
    assert_eq!(
        read,
        Some(DeltaQuery {
            binding,
            after: before,
            limit: MAX_PAGE_SIZE,
        })
    );
    assert_eq!(feed.watermark(), before);
}

#[tokio::test]
async fn wakeups_are_bound_to_the_member_space_credential_and_completed_snapshot() {
    let [reader, peer] = members().await;
    let host = Host::new(reader, 5, 7);
    let (mut api, mut feed) = host.subscribe(2, 40);
    for other in [
        Host::new(peer, 5, 7),
        Host::new(reader, 6, 7),
        Host::new(reader, 5, 8),
    ] {
        let (_, mut foreign) = other.subscribe(2, 40);
        let event = Notification {
            token: foreign.token(),
            sequence: 41,
        };
        refused(&mut api, &mut feed, Some(event), Error::Denied);
        refused(&mut api, &mut foreign, Some(event), Error::Denied);
        refused(&mut api, &mut foreign, None, Error::Denied);
    }
    for (revision, head) in [(1, 40), (2, 39)] {
        let (_, old) = host.subscribe(revision, head);
        let event = Notification {
            token: old.token(),
            sequence: 41,
        };
        refused(&mut api, &mut feed, Some(event), Error::Denied);
    }
    let current = Notification {
        token: feed.token(),
        sequence: 41,
    };
    assert_no_new_changes(&mut api, &mut feed, host.binding, current);
}

#[tokio::test]
async fn a_scoped_wakeup_cannot_publish_a_mixed_page_or_skip_the_rejected_scan() {
    let [reader, _] = members().await;
    let host = Host::new(reader, 5, 7);
    let (mut api, mut feed) = host.subscribe(2, 40);
    let event = Notification {
        token: feed.token(),
        sequence: 900,
    };
    let expected = DeltaQuery {
        binding: host.binding,
        after: 40,
        limit: MAX_PAGE_SIZE,
    };
    let visible = Change {
        space: host.binding.space,
        sequence: 41,
        kind: ChangeKind::Upsert(NodeId::new(12).unwrap()),
    };
    for space in [
        Space {
            tenant_id: visible.space.tenant_id + 1,
            ..visible.space
        },
        Space {
            space_id: SpaceId::new(6).unwrap(),
            ..visible.space
        },
    ] {
        let foreign = Change {
            space,
            sequence: 42,
            ..visible
        };
        let result = api.reconcile(
            &mut feed,
            Some(event),
            |query| {
                assert_eq!(query, expected);
                Ok(DeltaPage {
                    query,
                    scanned_through: 43,
                    has_more: false,
                    changes: vec![visible, foreign],
                })
            },
            |_| panic!("a foreign row must reject even the visible prefix"),
        );
        assert_eq!(result, Err(Error::Denied));
        assert_eq!(feed.watermark(), 40);
    }

    let mut committed = Vec::new();
    let result = api.reconcile(
        &mut feed,
        Some(event),
        |query| {
            assert_eq!(query, expected);
            Ok(DeltaPage {
                query,
                scanned_through: 43,
                has_more: false,
                changes: vec![visible],
            })
        },
        |page| {
            committed.push((page.changes.clone(), page.scanned_through));
            Ok(())
        },
    );
    assert_eq!(result, Ok(false));
    assert_eq!(committed, [(vec![visible], 43)]);
    assert_eq!(feed.watermark(), 43);
    assert_no_new_changes(&mut api, &mut feed, host.binding, event);
}

#[tokio::test]
async fn losing_list_blocks_followups_and_revocation_permanently_retires_the_api() {
    let [reader, _] = members().await;
    let host = Host::new(reader, 5, 7);
    let (mut api, mut feed) = host.subscribe(2, 40);
    let end = 40 + MAX_PAGE_SIZE as i64;
    let event = Notification {
        token: feed.token(),
        sequence: end + 1,
    };
    let mut committed = None;
    let more = api.reconcile(
        &mut feed,
        Some(event),
        |query| {
            assert_eq!(query.after, 40);
            Ok(DeltaPage {
                query,
                scanned_through: end,
                has_more: true,
                changes: vec![],
            })
        },
        |page| {
            assert!(page.changes.is_empty());
            committed = Some(page.scanned_through);
            Ok(())
        },
    );
    assert_eq!(more, Ok(true));
    assert_eq!(committed, Some(end));
    assert_eq!(feed.watermark(), end);
    assert_eq!(host.change_checks.get(), 1);

    host.list.set(false);
    refused(&mut api, &mut feed, None, Error::Denied);
    refused(&mut api, &mut feed, Some(event), Error::Denied);
    assert_eq!(host.change_checks.get(), 3);
    let file = FileVersion {
        space: host.binding.space,
        node: NodeId::new(12).unwrap(),
        version: VersionId::new(13).unwrap(),
    };
    assert_eq!(api.download(file, file, b"data").unwrap(), b"data");

    host.list.set(true);
    host.revoked.set(true);
    refused(&mut api, &mut feed, Some(event), Error::Revoked);
    assert_eq!(host.change_checks.get(), 4);
    host.revoked.set(false);
    refused(&mut api, &mut feed, None, Error::Revoked);
    refused(&mut api, &mut feed, Some(event), Error::Revoked);
    assert_eq!(api.download(file, file, b"data"), Err(Error::Revoked));
    assert_eq!(host.change_checks.get(), 4);
}
