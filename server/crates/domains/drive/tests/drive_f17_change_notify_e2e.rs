//! F17 (#1042) bounds through the public file API. Only principal issuance
//! uses PostgreSQL. The host supplies the listing and journal in memory.

use setjoin_authz::{
    policy_runtime::{PolicyRuntime, PolicyRuntimeConfig},
    principals::UserPrincipal,
    token::{KeySource, VerifyingKey},
};
use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use setjoin_drive::controlled_file_api::{
    Authority, Binding, Change, ChangeKind, Continuation, DeltaPage, DeltaQuery, Error, FileApi,
    FileVersion, Grant, Listing, Notification, Operation, Rate, Scopes, Space, Subscription,
    MAX_FILES, MAX_PAGE_SIZE, MAX_UPLOAD_BYTES,
};
use sha2::{Digest as _, Sha256};
use std::sync::Arc;
use tokio::sync::{watch, OnceCell};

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
        "f17.test",
    )
    .with_pool_sizes(1, 1);
    let (_stop, rx) = watch::channel(false);
    let runtime = PolicyRuntime::build(config, Arc::new(NoKeys), None, rx)
        .await
        .expect("start test authorization runtime");
    let dsn = std::env::var("TEST_DB_DSN").expect("disposable database");
    let (client, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("connect to fixture database");
    let driver = tokio::spawn(connection);
    let row = client
        .query_one(
            "WITH tenant AS (
                 INSERT INTO domains(name, is_local)
                 VALUES ('f17-' || gen_random_uuid()::text || '.test', true)
                 RETURNING id, name
             )
             INSERT INTO users(username, domain_id, email, display_name)
             SELECT 'member@' || name, id, 'member@' || name, 'Drive member' FROM tenant
             RETURNING id, domain_id, email",
            &[],
        )
        .await
        .expect("create isolated member");
    let actor = ActorId::new(row.get(0)).unwrap();
    let tenant: i64 = row.get(1);
    let issued = runtime
        .tx_factory()
        .mint_capability_user(actor, row.get(2), "")
        .await;

    // Remove the committed fixture before checking the mint result.
    let removed = client
        .execute(
            "WITH removed AS (
                 DELETE FROM users WHERE id = $1 AND domain_id = $2 RETURNING domain_id
             )
             DELETE FROM domains WHERE id = $2 AND id IN (SELECT domain_id FROM removed)",
            &[&actor.get(), &tenant],
        )
        .await;
    drop(client);
    runtime.shutdown().await;
    driver.await.unwrap().unwrap();
    assert_eq!(removed.unwrap(), 1);
    let user = issued.expect("issue verified member");
    assert_eq!(user.user(), actor);
    assert_eq!(user.domain_id(), Some(tenant));
    user
}

struct Host(Binding);

impl Authority for Host {
    fn check_and_charge(&mut self, binding: Binding, operation: Operation) -> Option<Grant> {
        assert_eq!(binding, self.0);
        Some(Grant {
            binding: self.0,
            operation,
            scopes: Scopes {
                list: true,
                download: true,
                write: true,
            },
            now_secs: 10,
            expires_at_secs: 20,
            revoked: false,
            rate: Rate::Charged,
        })
    }
}

async fn open() -> (FileApi<Host>, Binding) {
    static MEMBER: OnceCell<UserPrincipal> = OnceCell::const_new();
    let user = MEMBER.get_or_init(issue_member).await;
    let binding = Binding {
        space: Space {
            tenant_id: user.domain_id().unwrap(),
            space_id: SpaceId::new(17).unwrap(),
        },
        actor: user.user(),
        generation: user.generation(),
        credential_id: 21,
    };
    let api = FileApi::new(user, binding.space, binding.credential_id, Host(binding)).unwrap();
    (api, binding)
}

fn file(space: Space, id: i64) -> FileVersion {
    FileVersion {
        space,
        node: NodeId::new(id).unwrap(),
        version: VersionId::new(id + 100).unwrap(),
    }
}

fn listing(binding: Binding, head: i64, files: &[FileVersion]) -> Listing<'_> {
    Listing {
        binding,
        revision: 1,
        head,
        files,
    }
}

fn subscribe(api: &mut FileApi<Host>, binding: Binding, head: i64) -> Subscription {
    let page = api.list(listing(binding, head, &[]), None, 1).unwrap();
    let Continuation::Complete(feed) = page.continuation else {
        panic!("empty listing must complete");
    };
    assert_eq!(feed.watermark(), head);
    feed
}

#[tokio::test]
async fn maximum_listing_requires_every_page_before_a_removal_can_be_delivered() {
    let (mut api, binding) = open().await;
    let files: Vec<_> = (1..=4097).map(|id| file(binding.space, id)).collect();
    assert_eq!(
        api.list(listing(binding, 0, &files), None, 1).err(),
        Some(Error::InvalidSnapshot)
    );
    let snapshot = &files[..files.len() - 1];
    assert_eq!(snapshot.len(), MAX_FILES);
    for limit in [0, MAX_PAGE_SIZE + 1] {
        assert_eq!(
            api.list(listing(binding, 0, snapshot), None, limit).err(),
            Some(Error::InvalidCursor)
        );
    }

    let mut cursor = None;
    let mut remaining = snapshot;
    let mut feed = loop {
        let page = api
            .list(listing(binding, 0, snapshot), cursor, MAX_PAGE_SIZE)
            .unwrap();
        let (expected, rest) = remaining.split_at(MAX_PAGE_SIZE.min(remaining.len()));
        assert_eq!(page.files, expected);
        match page.continuation {
            Continuation::Next(next) => {
                assert!(!rest.is_empty());
                if cursor.is_none() {
                    // Even a matching head and revision cannot excuse a lost row.
                    let shortened = listing(binding, 0, &snapshot[..snapshot.len() - 1]);
                    assert_eq!(
                        api.list(shortened, Some(next), MAX_PAGE_SIZE).err(),
                        Some(Error::InvalidCursor)
                    );
                }
                remaining = rest;
                cursor = Some(next);
            }
            Continuation::Complete(feed) => {
                assert!(rest.is_empty());
                break feed;
            }
        }
    };
    assert_eq!(feed.watermark(), 0);
    let event = Notification {
        token: feed.token(),
        sequence: i64::MAX,
    };
    let removal = Change {
        space: binding.space,
        sequence: 1,
        kind: ChangeKind::Removed(snapshot.last().unwrap().node),
    };
    let mut applied = Vec::new();
    let result = api.reconcile(
        &mut feed,
        Some(event),
        |query| {
            assert_eq!(
                query,
                DeltaQuery {
                    binding,
                    after: 0,
                    limit: 64,
                }
            );
            Ok(DeltaPage {
                query,
                scanned_through: 2,
                has_more: false,
                changes: vec![removal],
            })
        },
        |page| {
            applied.extend_from_slice(&page.changes);
            Ok(())
        },
    );
    assert_eq!(result, Ok(false));
    assert_eq!(applied, [removal]);
    assert_eq!(feed.watermark(), 2);
}

#[tokio::test]
async fn invalid_scans_and_failed_commits_leave_the_full_page_due() {
    let (mut api, binding) = open().await;
    let end = i64::MAX - 1;
    let head = end - MAX_PAGE_SIZE as i64;
    let mut feed = subscribe(&mut api, binding, head);
    let token = feed.token();
    for sequence in [i64::MIN, -1, 0] {
        let result = api.reconcile(
            &mut feed,
            Some(Notification { token, sequence }),
            |_| panic!("invalid sequence reached the journal"),
            |_| panic!("invalid sequence published a page"),
        );
        assert_eq!(result, Err(Error::Denied));
        assert_eq!(feed.watermark(), head);
    }

    let event = Notification {
        token,
        sequence: i64::MAX,
    };
    let expected = DeltaQuery {
        binding,
        after: head,
        limit: MAX_PAGE_SIZE,
    };
    for (limit, through, more) in [
        (MAX_PAGE_SIZE + 1, end, false),
        (MAX_PAGE_SIZE, i64::MIN, false),
        (MAX_PAGE_SIZE, end - 1, true),
        (MAX_PAGE_SIZE, i64::MAX, false),
    ] {
        let result = api.reconcile(
            &mut feed,
            Some(event),
            |query| {
                assert_eq!(query, expected);
                Ok(DeltaPage {
                    query: DeltaQuery { limit, ..query },
                    scanned_through: through,
                    has_more: more,
                    changes: vec![],
                })
            },
            |_| panic!("invalid scan advanced the consumer"),
        );
        assert_eq!(
            result,
            Err(Error::InvalidDelta),
            "limit={limit} through={through} more={more}"
        );
        assert_eq!(feed.watermark(), head);
    }

    let changes: Vec<_> = (head + 1..=end)
        .map(|sequence| Change {
            space: binding.space,
            sequence,
            kind: ChangeKind::Upsert(NodeId::new(sequence - head).unwrap()),
        })
        .collect();
    let read = |query| {
        assert_eq!(query, expected);
        Ok(DeltaPage {
            query,
            scanned_through: end,
            has_more: true,
            changes: changes.clone(),
        })
    };
    let failed = api.reconcile(&mut feed, Some(event), read, |page| {
        assert_eq!(page.changes, changes);
        assert_eq!(page.scanned_through, end);
        Err(Error::Unavailable)
    });
    assert_eq!(failed, Err(Error::Unavailable));
    assert_eq!(feed.watermark(), head);

    let mut committed = Vec::new();
    let retry = api.reconcile(&mut feed, None, read, |page| {
        committed.extend_from_slice(&page.changes);
        Ok(())
    });
    assert_eq!(retry, Ok(true));
    assert_eq!(committed, changes);
    assert_eq!(feed.watermark(), end);

    // The last journal entry is invisible. Persist its scan once, even if
    // the same wakeup arrives again after the follow-up poll.
    let mut reads = Vec::new();
    let mut checkpoints = Vec::new();
    for (hint, after) in [(None, end), (Some(event), i64::MAX)] {
        let result = api.reconcile(
            &mut feed,
            hint,
            |query| {
                assert_eq!(query, DeltaQuery { after, ..expected });
                reads.push(query.after);
                Ok(DeltaPage {
                    query,
                    scanned_through: i64::MAX,
                    has_more: false,
                    changes: vec![],
                })
            },
            |page| {
                assert!(page.changes.is_empty());
                checkpoints.push(page.scanned_through);
                Ok(())
            },
        );
        assert_eq!(result, Ok(false));
        assert_eq!(feed.watermark(), i64::MAX);
    }
    assert_eq!(reads, [end, i64::MAX]);
    assert_eq!(checkpoints, [i64::MAX]);
}

#[tokio::test]
async fn upload_accepts_one_complete_chunk_and_download_requires_the_exact_version() {
    let (mut api, binding) = open().await;
    let base = file(binding.space, 1);
    let bytes = vec![42; 4 * 1024 * 1024 + 1];
    let chunk = &bytes[..bytes.len() - 1];
    assert_eq!(chunk.len(), MAX_UPLOAD_BYTES);
    let digest = |body: &[u8]| Digest(Sha256::digest(body).into());
    for body in [&[][..], chunk] {
        let hash = digest(body);
        let plan = api
            .upload_version(base, body.len() as u64, hash, body)
            .unwrap();
        assert_eq!(plan.actor, binding.actor);
        assert_eq!(plan.base, base);
        assert_eq!(plan.sha256, hash);
        assert!(plan.bytes == body, "upload plan changed the file contents");
    }
    assert_eq!(
        api.upload_version(base, bytes.len() as u64, digest(&bytes), &bytes)
            .err(),
        Some(Error::InvalidSize)
    );
    assert_eq!(
        api.upload_version(base, 2, digest(b"a"), b"a").err(),
        Some(Error::InvalidSize)
    );
    assert_eq!(
        api.upload_version(base, 1, digest(b"a"), b"b").err(),
        Some(Error::DigestMismatch)
    );
    let newer = FileVersion {
        version: VersionId::new(102).unwrap(),
        ..base
    };
    assert_eq!(api.download(base, newer, b"b"), Err(Error::Denied));
    assert_eq!(api.download(base, base, b"a").unwrap(), b"a");
}
