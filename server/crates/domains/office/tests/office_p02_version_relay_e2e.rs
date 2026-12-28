//! P02 (#1023) checks sealed Office projections against independent Drive rows.

#[path = "support/xlsx.rs"]
pub mod xlsx_fixture;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use serde_json::Value;
use setjoin_authz::principals::TxFactory;
use setjoin_conformance::{
    fixture,
    harness::{request_tx, BoxError, Db},
};
use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use setjoin_office::{
    external_editor::MAX_FILE_BYTES,
    projection, token_hash, token_hash_bytes,
    version_relay::{
        Checkout, Confirmation, Error, File, FileLock, Grant, Live, Receipt, Version, VersionRelay,
    },
    xlsx_handoff::{self as xlsx, Prepared, Request, CONTENT_TYPE},
    Launch,
};
use setjoin_pg::CommandOutcome;
use setjoin_spreadsheet::{CellAddr, CellValue, Workbook};
use tokio_postgres::{Client, Row};
use xlsx_fixture::{run, STATE, VERSION};

#[test]
fn relay_requires_a_scoped_nonempty_version_with_a_digest() {
    let file = File {
        tenant_id: 1,
        space: SpaceId::new(2).unwrap(),
        node: NodeId::new(3).unwrap(),
    };
    let head = Version {
        id: VersionId::new(4).unwrap(),
        size: MAX_FILE_BYTES,
        sha256: Digest([1; 32]),
    };
    VersionRelay::new(file, head).expect("inclusive size limit");
    assert!(matches!(
        VersionRelay::new(
            File {
                tenant_id: 0,
                ..file
            },
            head
        ),
        Err(Error::Denied)
    ));
    for invalid in [
        Version { size: 0, ..head },
        Version {
            size: MAX_FILE_BYTES + 1,
            ..head
        },
        Version {
            sha256: Digest([0; 32]),
            ..head
        },
    ] {
        assert!(matches!(
            VersionRelay::new(file, invalid),
            Err(Error::InvalidVersion)
        ));
    }
}

type Store = Arc<Mutex<HashMap<String, Vec<u8>>>>;

fn live(file: File, actor: i64, projection: &Launch) -> Live<'_> {
    Live {
        grant: Some(Grant {
            file,
            actor: ActorId::new(actor).unwrap(),
            expires_at: 60,
        }),
        projection,
        now: 10,
        lock: FileLock::Free,
        presented_lock: None,
        checkout: Checkout::Writable,
    }
}

fn edit(launch: &Launch, base: i64, source: &[u8], value: f64) -> Prepared {
    let mut book = xlsx::Edit::open(launch, base, source).unwrap();
    book.set_value(
        0,
        CellAddr::from_a1("A1").unwrap(),
        CellValue::Number(value),
    )
    .unwrap();
    book.prepare().unwrap()
}

async fn publish(
    factory: &TxFactory,
    store: &Store,
    launch: &Launch,
    prepared: &Prepared,
    token: &str,
    key: &str,
    id: u8,
) -> xlsx::Receipt {
    let user = factory
        .mint_capability_user(launch.actor_user_id().unwrap(), "", "")
        .await
        .unwrap();
    let request = Request {
        token,
        operation_key: key,
        operation: [id; 16],
        lock: None,
    };
    let outcome = prepared
        .save(factory, &user, request, |path, bytes| async move {
            assert_eq!(path, format!("drive/g/{}", token_hash_bytes(bytes)));
            let previous = store.lock().unwrap().insert(path, bytes.to_vec());
            assert!(
                previous.is_none(),
                "a replay must not publish a second copy"
            );
            Ok(())
        })
        .await;
    match outcome {
        CommandOutcome::Committed(receipt) => receipt,
        other => panic!("unexpected save outcome {other:?}"),
    }
}

fn version(id: i64, row: &Row) -> Version {
    Version {
        id: VersionId::new(id).unwrap(),
        size: u64::try_from(row.get::<_, i64>(1)).unwrap(),
        sha256: Digest::from_hex(row.get(0)).unwrap(),
    }
}

struct Drive {
    client: Client,
    owner: i64,
    file: File,
}

impl Drive {
    async fn state(&self) -> Result<Value, BoxError> {
        let rows = run(&self.client, &STATE, &[&self.file.node.get(), &self.owner]).await?;
        Ok(serde_json::from_str(rows[0].get(0))?)
    }

    async fn row(&self, id: i64) -> Result<Row, BoxError> {
        let node = self.file.node.get();
        let mut rows = run(&self.client, &VERSION, &[&node, &self.owner, &id]).await?;
        assert_eq!(rows.len(), 1, "one content chunk per fixture version");
        Ok(rows.remove(0))
    }

    async fn observe(&self, result: &xlsx::Receipt) -> Result<Confirmation, BoxError> {
        let head = self.state().await?["head"].as_i64().unwrap();
        let row = self.row(result.version_id).await?;
        let receipt = Receipt {
            file: self.file,
            author: ActorId::new(row.get(4)).unwrap(),
            base: VersionId::new(row.get(5)).unwrap(),
            saved: version(result.version_id, &row),
            branch_id: row.get(6),
        };
        assert_eq!(receipt.branch_id, result.branch_id);
        assert_eq!(
            row.get::<_, Option<i64>>(7),
            result.conflict.then_some(head)
        );
        Ok(Confirmation {
            receipt,
            main_after: version(head, &self.row(head).await?),
            replayed: result.replayed,
        })
    }
}

#[tokio::test]
async fn peer_edit_stays_pinned_across_refresh_and_replay() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("office.p02_version_relay") else {
        return Ok(());
    };
    let mut client = db.connect().await?;
    let owner = fixture::account(&client, "p02-owner").await?;
    let peer = fixture::account(&client, "p02-peer").await?;
    let provider = format!("p02-{}", owner.user);
    let store = Store::default();
    // Keep teardown outside the task so a failed assertion also releases the fixture.
    let result = tokio::spawn(exercise(
        db,
        owner.clone(),
        peer.user,
        provider.clone(),
        store.clone(),
    ))
    .await;
    let hashes = store
        .lock()
        .unwrap()
        .values()
        .map(|b| token_hash_bytes(b))
        .collect();
    xlsx_fixture::cleanup(&mut client, owner.user, &provider, hashes).await?;
    fixture::remove(&client, &peer).await?;
    fixture::remove(&client, &owner).await?;
    result?
}

struct Cohort {
    drive: Drive,
    base: i64,
    source: Vec<u8>,
    first: String,
    second: String,
}

async fn seed(
    db: &Db,
    account: &fixture::Account,
    peer: i64,
    provider: &str,
    store: &Store,
) -> Result<Cohort, BoxError> {
    use xlsx_fixture::{ADMIN, BASE, CHUNK, FILE, LAUNCH, MEMBER, PROVIDER, SESSION, SPACE};

    let owner = account.user;
    let mut client = db.connect().await?;
    let source = Workbook::with_sheet_name(&format!("Sheet{owner}"))?.to_bytes()?;
    let sha = token_hash_bytes(&source);
    store
        .lock()
        .unwrap()
        .insert(format!("drive/g/{sha}"), source.clone());
    let tx = client.transaction().await?;
    run(&tx, &ADMIN, &[&owner]).await?;
    let space: i64 = run(&tx, &SPACE, &[&owner]).await?[0].get(0);
    run(&tx, &MEMBER, &[&owner, &space, &peer]).await?;
    let node: i64 = run(&tx, &FILE, &[&owner, &space]).await?[0].get(0);
    let size = i32::try_from(source.len())?;
    run(&tx, &CHUNK, &[&owner, &space, &sha, &size]).await?;
    let base: i64 = run(
        &tx,
        &BASE,
        &[&owner, &node, &sha, &i64::from(size), &CONTENT_TYPE],
    )
    .await?[0]
        .get(0);
    run(&tx, &PROVIDER, &[&provider]).await?;
    let session: String =
        run(&tx, &SESSION, &[&space, &node, &base, &provider, &owner]).await?[0].get(0);
    let first = token_hash(&format!("{session}-{owner}"));
    let second = token_hash(&format!("{session}-{peer}"));
    for (actor, nonce) in [(owner, &first), (peer, &second)] {
        run(&tx, &LAUNCH, &[&session, &actor, &token_hash(nonce)]).await?;
    }
    tx.commit().await?;

    let file = File {
        tenant_id: account.domain,
        space: SpaceId::new(space).unwrap(),
        node: NodeId::new(node).unwrap(),
    };
    Ok(Cohort {
        drive: Drive {
            client,
            owner,
            file,
        },
        base,
        source,
        first,
        second,
    })
}

async fn exercise(
    db: Db,
    account: fixture::Account,
    peer: i64,
    provider: String,
    store: Store,
) -> Result<(), BoxError> {
    let factory = request_tx(db.app_dsn(), 4)?;
    let Cohort {
        drive,
        base,
        source,
        first,
        second,
    } = seed(&db, &account, peer, &provider, &store).await?;
    let file = drive.file;
    let node = file.node.get();
    let original = version(base, &drive.row(base).await?);
    let mut relay = VersionRelay::new(file, original).unwrap();
    let a = projection(&factory, node, &first).await.unwrap();
    let b = projection(&factory, node, &second).await.unwrap();
    let alice = live(file, drive.owner, &a);
    let bob = live(file, peer, &b);
    // Matching version IDs alone cannot establish which bytes were opened.
    for different in [
        Version {
            size: original.size + 1,
            ..original
        },
        Version {
            sha256: Digest([1; 32]),
            ..original
        },
    ] {
        let mut mismatched = VersionRelay::new(file, different).unwrap();
        assert_eq!(mismatched.open(alice), Err(Error::StaleProjection));
    }
    let first_edit = relay.open(alice).unwrap();
    let pending = relay.open(bob).unwrap();
    assert_eq!(first_edit.base(), original);
    assert_eq!(pending.base(), original);
    let main = edit(&a, base, &source, 11.0);
    let other = edit(&b, base, &source, 23.0);
    assert_eq!(
        relay.verify_save(alice, &first_edit, "main", main.bytes(), None),
        Err(Error::Unconfirmed)
    );
    let saved = publish(&factory, &store, &a, &main, &first, "main", 1).await;
    let accepted = drive.observe(&saved).await?;
    let blocked = Live {
        lock: FileLock::Blocked,
        ..alice
    };
    assert_eq!(
        relay.verify_save(blocked, &first_edit, "main", main.bytes(), Some(accepted)),
        Err(Error::LockMismatch)
    );
    assert_eq!(
        relay.verify_save(alice, &first_edit, "main", main.bytes(), Some(accepted)),
        Ok(accepted.receipt)
    );
    assert_eq!(relay.open(bob), Err(Error::StaleProjection));

    // A new open sees main, but the peer's prepared bytes still belong to the old base.
    let fresh = projection(&factory, node, &second).await.unwrap();
    let current = live(file, peer, &fresh);
    let head = accepted.receipt.saved;
    assert_eq!(relay.open(current).unwrap().base(), head);
    assert_eq!(pending.base(), original);
    let saved = publish(&factory, &store, &b, &other, &second, "peer", 2).await;
    let branch = drive.observe(&saved).await?;
    assert!(branch.receipt.branch_id.is_some());
    assert_eq!(branch.receipt.base, original.id);
    assert_eq!(branch.main_after, head);
    let rebased = Confirmation {
        receipt: Receipt {
            base: head.id,
            ..branch.receipt
        },
        ..branch
    };
    assert_eq!(
        relay.verify_save(current, &pending, "peer", other.bytes(), Some(rebased)),
        Err(Error::ResultMismatch)
    );
    let promoted = Confirmation {
        receipt: Receipt {
            branch_id: None,
            ..branch.receipt
        },
        main_after: branch.receipt.saved,
        ..branch
    };
    assert_eq!(
        relay.verify_save(current, &pending, "peer", other.bytes(), Some(promoted)),
        Err(Error::ResultMismatch)
    );
    assert_eq!(
        relay.verify_save(current, &pending, "peer", other.bytes(), Some(branch)),
        Ok(branch.receipt)
    );

    let before = drive.state().await?;
    assert_eq!(before["versions"], 3);
    assert_eq!(before["branches"], 1);
    assert_eq!(before["receipts"], 2);
    let retried = publish(&factory, &store, &fresh, &other, &second, "peer", 3).await;
    let replay = drive.observe(&retried).await?;
    assert!(replay.replayed);
    assert_eq!(
        relay.verify_save(current, &pending, "peer", main.bytes(), Some(replay)),
        Err(Error::ReplayMismatch)
    );
    assert_eq!(
        relay.verify_save(current, &pending, "peer", other.bytes(), Some(replay)),
        Ok(branch.receipt)
    );
    assert_eq!(drive.state().await?, before);
    let reopened = projection(&factory, node, &second).await.unwrap();
    assert_eq!(
        relay.open(live(file, peer, &reopened)).unwrap().base(),
        head
    );
    let path = reopened["manifest"][0]["storageRef"].as_str().unwrap();
    let bytes = store.lock().unwrap()[path].clone();
    let book = xlsx::Edit::open(&reopened, head.id.get(), &bytes).unwrap();
    assert_eq!(
        book.workbook().evaluate_cell(0, CellAddr::from_a1("A1")?)?,
        CellValue::Number(11.0)
    );

    run(
        &drive.client,
        &xlsx_fixture::REVOKE,
        &[&drive.owner, &file.space.get(), &peer],
    )
    .await?;
    assert!(matches!(
        projection(&factory, node, &second).await,
        Err(err) if err.sqlstate.as_deref() == Some("BZ321")
    ));
    let revoked = Live {
        grant: None,
        ..current
    };
    assert_eq!(
        relay.verify_save(revoked, &pending, "peer", other.bytes(), Some(replay)),
        Err(Error::Denied)
    );
    Ok(())
}
