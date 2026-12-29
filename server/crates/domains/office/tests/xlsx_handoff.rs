//! Real V013 writes, independent Drive observations and a synthetic object store.
#![forbid(unsafe_code)]

#[path = "support/xlsx.rs"]
mod support;
use serde_json::Value;
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_conformance::{
    fixture,
    harness::{request_tx, BoxError, Db},
};
use setjoin_office::{
    projection, token_hash, token_hash_bytes,
    xlsx_handoff::{Edit, Prepared, Receipt, Request, CONTENT_TYPE},
};
use setjoin_pg::{CommandOutcome, Rejection, StatementFailure};
use setjoin_spreadsheet::{CellAddr, CellValue, Workbook};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use support::*;
use tokio_postgres::Client;

type Store = Arc<Mutex<HashMap<String, Vec<u8>>>>;
type Outcome = CommandOutcome<Receipt, StatementFailure>;

fn source(owner: i64) -> Vec<u8> {
    let mut w = Workbook::with_sheet_name("Inputs").unwrap();
    w.add_sheet("Report").unwrap();
    w.set_cell_value(0, addr(), CellValue::Number(1.0)).unwrap();
    w.set_cell_value(
        0,
        CellAddr::from_a1("B1").unwrap(),
        CellValue::Text(format!("2024-06-15/{owner}")),
    )
    .unwrap();
    w.set_formula(1, addr(), "Inputs!A1*2").unwrap();
    w.to_bytes().unwrap()
}

fn addr() -> CellAddr {
    CellAddr::from_a1("A1").unwrap()
}

struct Author {
    user: UserPrincipal,
    token: String,
    save: Prepared,
}

impl Author {
    async fn open(
        factory: &TxFactory,
        node: i64,
        version: i64,
        token: String,
        bytes: &[u8],
        input: f64,
    ) -> Self {
        let launch = projection(factory, node, &token).await.unwrap();
        let user = factory
            .mint_capability_user(launch.actor_user_id().unwrap(), "", "127.0.0.1")
            .await
            .unwrap();
        let mut edit = Edit::open(&launch, version, bytes).unwrap();
        edit.set_value(0, addr(), CellValue::Number(input)).unwrap();
        Self {
            user,
            token,
            save: edit.prepare().unwrap(),
        }
    }

    fn request<'a>(&'a self, key: &'a str, id: u8) -> Request<'a> {
        Request {
            token: &self.token,
            operation_key: key,
            operation: [id; 16],
            lock: None,
        }
    }

    async fn publish(&self, factory: &TxFactory, key: &str, id: u8, store: &Store) -> Receipt {
        let outcome = self
            .save
            .save(
                factory,
                &self.user,
                self.request(key, id),
                |path, bytes| async move {
                    assert_eq!(path, format!("drive/g/{}", token_hash_bytes(bytes)));
                    assert!(store.lock().unwrap().insert(path, bytes.to_vec()).is_none());
                    Ok(())
                },
            )
            .await;
        match outcome {
            CommandOutcome::Committed(receipt) => receipt,
            other => panic!("unexpected outcome {other:?}"),
        }
    }

    async fn reject(&self, factory: &TxFactory, request: Request<'_>, code: &str) {
        let outcome = self
            .save
            .save(factory, &self.user, request, |_, _| async {
                panic!("unexpected promotion")
            })
            .await;
        match outcome {
            Outcome::RolledBack(Rejection::Statement(error)) => {
                assert_eq!(error.sqlstate.as_deref(), Some(code), "{error:?}")
            }
            other => panic!("unexpected outcome {other:?}"),
        }
    }
}

async fn state(c: &Client, node: i64, owner: i64) -> Value {
    let rows = run(c, &STATE, &[&node, &owner]).await.unwrap();
    serde_json::from_str(rows[0].get(0)).unwrap()
}

async fn exercise(
    db: Db,
    owner: i64,
    peer: i64,
    provider: String,
    store: Store,
) -> Result<(), BoxError> {
    let mut c = db.connect().await?;
    let factory = request_tx(db.app_dsn(), 4)?;
    let bytes = source(owner);
    let sha = token_hash_bytes(&bytes);
    store
        .lock()
        .unwrap()
        .insert(format!("drive/g/{sha}"), bytes.clone());
    let tx = c.transaction().await?;
    run(&tx, &ADMIN, &[&owner]).await?;
    let space: i64 = run(&tx, &SPACE, &[&owner]).await?[0].get(0);
    run(&tx, &MEMBER, &[&owner, &space, &peer]).await?;
    let node: i64 = run(&tx, &FILE, &[&owner, &space]).await?[0].get(0);
    run(&tx, &CHUNK, &[&owner, &space, &sha, &(bytes.len() as i32)]).await?;
    let base: i64 = run(
        &tx,
        &BASE,
        &[&owner, &node, &sha, &(bytes.len() as i64), &CONTENT_TYPE],
    )
    .await?[0]
        .get(0);
    // Seed an already active synthetic cohort. No feature toggles change.
    run(&tx, &PROVIDER, &[&provider]).await?;
    let session: String =
        run(&tx, &SESSION, &[&space, &node, &base, &provider, &owner]).await?[0].get(0);
    let first = format!("p10-{session}-owner");
    let second = format!("p10-{session}-peer");
    for (user, token) in [(owner, &first), (peer, &second)] {
        run(&tx, &LAUNCH, &[&session, &user, &token_hash(token)]).await?;
    }
    tx.commit().await?;
    let a = Author::open(&factory, node, base, first, &bytes, 11.0).await;
    let b = Author::open(&factory, node, base, second, &bytes, 17.0).await;
    assert_eq!((a.user.user().get(), b.user.user().get()), (owner, peer));
    let original = state(&c, node, owner).await;
    a.reject(
        &factory,
        Request {
            token: &b.token,
            ..a.request("bad-token", 12)
        },
        "BZ321",
    )
    .await;
    assert!(matches!(
        a.save
            .save(&factory, &b.user, a.request("other", 1), |_, _| async {
                panic!()
            })
            .await,
        Outcome::RolledBack(Rejection::Body(_))
    ));
    a.reject(
        &factory,
        Request {
            lock: Some("absent"),
            ..a.request("lock", 2)
        },
        "BZ325",
    )
    .await;
    quota(&mut c, owner, space, Some(bytes.len() as i64)).await?;
    a.reject(&factory, a.request("quota", 3), "BZ148").await;
    quota(&mut c, owner, space, None).await?;
    let failed = a
        .save
        .save(&factory, &a.user, a.request("owner", 4), |_, _| async {
            Err(StatementFailure {
                sqlstate: None,
                hint: None,
                message: "storage unavailable".into(),
            })
        })
        .await;
    assert!(matches!(failed, Outcome::RolledBack(Rejection::Body(_))));
    assert_eq!(state(&c, node, owner).await, original);

    let (left, right) = tokio::join!(
        a.publish(&factory, "owner", 5, &store),
        b.publish(&factory, "peer", 6, &store)
    );
    assert_ne!(left.conflict, right.conflict);
    assert_ne!(left.version_id, right.version_id);
    assert!(!left.replayed && !right.replayed);
    let head = if left.conflict { &right } else { &left };
    let after = state(&c, node, owner).await;
    assert_eq!(after["head"], head.version_id);
    assert_eq!(after["versions"], 3);
    assert_eq!(after["branches"], 1);
    assert_eq!(after["receipts"], 2);
    assert_eq!(after["used"], bytes.len() + left.size + right.size);
    for (author, receipt, expected, key) in [(&a, &left, 22.0, "owner"), (&b, &right, 34.0, "peer")]
    {
        let rows = run(&c, &VERSION, &[&node, &owner, &receipt.version_id]).await?;
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.get::<_, String>(0), receipt.content_sha256);
        assert_eq!(row.get::<_, i64>(1), receipt.size as i64);
        assert_eq!(row.get::<_, String>(2), CONTENT_TYPE);
        assert_eq!(row.get::<_, i64>(4), author.user.user().get());
        assert_eq!(row.get::<_, i64>(5), base);
        assert_eq!(row.get::<_, Option<i64>>(6), receipt.branch_id);
        assert_eq!(
            row.get::<_, Option<i64>>(7),
            receipt.conflict.then_some(head.version_id)
        );
        let saved = store.lock().unwrap()[row.get::<_, &str>(3)].clone();
        assert_eq!(saved, author.save.bytes());
        assert_eq!(token_hash_bytes(&saved), receipt.content_sha256);
        let book = Workbook::from_bytes(&saved)?;
        assert_eq!(book.evaluate_cell(1, addr())?, CellValue::Number(expected));
        assert_eq!(
            book.cell(1, addr()).unwrap().formula.as_deref(),
            Some("Inputs!A1*2")
        );
        // A retry after losing the first reply must be safe for either ref.
        let replay = author.publish(&factory, key, 7, &store).await;
        assert!(replay.replayed);
        assert_eq!(replay.version_id, receipt.version_id);
        assert_eq!(replay.branch_id, receipt.branch_id);
        assert_eq!(replay.conflict, receipt.conflict);
        let mut promoted = false;
        let request = author.request("second-key", 15);
        let duplicate = author
            .save
            .save(&factory, &author.user, request, |_, _| {
                promoted = true;
                std::future::ready(Ok(()))
            })
            .await;
        assert!(matches!(duplicate, Outcome::RolledBack(Rejection::Body(_))));
        assert!(!promoted);
        assert_eq!(state(&c, node, owner).await, after);
    }
    a.reject(&factory, a.request("peer", 8), "BZ326").await;
    assert_eq!(state(&c, node, owner).await, after);
    run(&c, &REVOKE, &[&owner, &space, &peer]).await?;
    b.reject(&factory, b.request("revoked", 10), "BZ323").await;
    b.reject(&factory, b.request("peer", 11), "BZ323").await;
    assert_eq!(state(&c, node, owner).await, after);

    // Reopen with a fresh projection to exercise target/epoch-bound uploads.
    run(&c, &ACL, &[&space, &owner]).await?;
    let launch = projection(&factory, node, &a.token).await.unwrap();
    let main = store.lock().unwrap()[launch["manifest"][0]["storageRef"].as_str().unwrap()].clone();
    let mut reopened = Edit::open(&launch, head.version_id, &main).unwrap();
    assert_eq!(reopened.pin().sheets, head.sheets);
    reopened.set_formula(1, addr(), "Inputs!A1+1").unwrap();
    let continued = Author {
        user: a.user,
        token: a.token,
        save: reopened.prepare().unwrap(),
    };
    let next = continued.publish(&factory, "continued", 13, &store).await;
    assert!(!next.conflict && !next.replayed);
    let fresh = projection(&factory, node, &continued.token).await.unwrap();
    let saved = store.lock().unwrap()[fresh["manifest"][0]["storageRef"].as_str().unwrap()].clone();
    let checked = Edit::open(&fresh, next.version_id, &saved).unwrap();
    assert_eq!(
        checked.workbook().evaluate_cell(1, addr())?,
        CellValue::Number(if left.conflict { 18.0 } else { 12.0 })
    );
    let final_state = state(&c, node, owner).await;
    assert_eq!(final_state["versions"], 4);
    assert_eq!(final_state["head"], next.version_id);
    run(&c, &FENCE, &[&owner, &session]).await?;
    continued
        .reject(&factory, continued.request("fenced", 9), "BZ324")
        .await;
    assert_eq!(state(&c, node, owner).await, final_state);
    assert_eq!(store.lock().unwrap()[&format!("drive/g/{sha}")], bytes);

    // The revoked member now has only a node grant. Its original receipt
    // may be invisible to the upload precheck but visible to the reducer.
    run(&c, &NODE_EDITOR, &[&owner, &node, &peer, &space]).await?;
    let editor = Author::open(&factory, node, next.version_id, b.token, &saved, 31.0).await;
    let first = editor.publish(&factory, "node-edit", 16, &store).await;
    assert!(!first.replayed);
    let before_retry = state(&c, node, owner).await;
    let retry = editor.publish(&factory, "node-edit", 17, &store).await;
    assert_eq!(
        retry,
        Receipt {
            replayed: true,
            ..first
        }
    );
    assert_eq!(state(&c, node, owner).await, before_retry);
    let uploads = run(&c, &UPLOADS, &[&owner, &node, &peer]).await?;
    assert_eq!(uploads[0].get::<_, i64>(0), 0);
    assert_eq!(uploads[0].get::<_, i64>(1), 0);
    Ok(())
}

#[tokio::test]
async fn pinned_versions_conflicts_retries_and_atomic_refusals() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("office.xlsx_handoff") else {
        return Ok(());
    };
    let mut c = db.connect().await?;
    let owner = fixture::account(&c, "p10-owner").await?;
    let peer = fixture::account(&c, "p10-peer").await?;
    let provider = format!("p10-{}", owner.user);
    let store = Store::default();
    // Keep teardown outside the task so assertion failures also clean up.
    let result = tokio::spawn(exercise(
        db,
        owner.user,
        peer.user,
        provider.clone(),
        store.clone(),
    ))
    .await;
    let hashes = store
        .lock()
        .unwrap()
        .values()
        .map(|bytes| token_hash_bytes(bytes))
        .collect();
    cleanup(&mut c, owner.user, &provider, hashes).await?;
    fixture::remove(&c, &peer).await?;
    fixture::remove(&c, &owner).await?;
    result?
}
