//! P11 on disposable PostgreSQL 17 with an in-memory content-addressed store.
#![forbid(unsafe_code)]

#[path = "support/deck.rs"]
mod deck;
#[path = "support/pg.rs"]
mod pg;

use std::collections::BTreeMap;

use pg::*;
use serde_json::{json, Value};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_office::{
    commit_chunk, lock,
    pptx_handoff::{open, Opened, PreparedSave, Receipt, SaveRequest, CONTENT_TYPE},
    projection, save, sql, token_hash, token_hash_bytes, Launch, Save,
};
use setjoin_pg::{CommandOutcome, Rejection, StatementFailure};
use setjoin_presentation_format::{self as pptx, ObjectId, SlideId};

type Store = BTreeMap<String, Vec<u8>>;
type Outcome = CommandOutcome<Receipt, StatementFailure>;

#[test]
fn handoff_contracts_are_user_scoped_and_share_the_space_lock() {
    for contract in [
        sql::DOCX_SPACE_LOCK,
        sql::DOCX_CHANGE_SEQ,
        sql::XLSX_NEEDS_UPLOAD,
        sql::PPTX_SPACE_LOCK,
        sql::PPTX_UPLOAD_REQUIRED,
    ] {
        let mut entries = sql::SQL_CONTRACTS.iter().filter(|c| c.id == contract.id);
        assert_eq!(entries.next(), Some(&contract));
        assert_eq!(entries.next(), None);
        assert_eq!(contract.scope, setjoin_pg::SqlScope::UserScoped);
    }
    // DOCX resolves the space in SQL. XLSX and PPTX bind the projected ID.
    let projected = sql::PPTX_SPACE_LOCK.sql.replace("$1::bigint", "l.space_id");
    assert_eq!(
        sql::DOCX_SPACE_LOCK.sql.lines().next(),
        Some(projected.as_str())
    );
}

fn edited<'a>(launch: &'a Launch, base: i64, bytes: &[u8], title: &str) -> PreparedSave<'a> {
    let Opened::Editable(mut editor) = open(launch, base, bytes).unwrap() else {
        panic!("fixture refused")
    };
    let doc = editor.document();
    doc.set_paragraph_text(SlideId(257), ObjectId(2), 0, title)
        .unwrap();
    doc.set_slide_hidden(SlideId(257), false).unwrap();
    if doc.snapshot().slides[0].id != SlideId(257) {
        doc.move_slide(1, 0).unwrap();
    }
    assert_eq!(doc.original_bytes(), bytes);
    editor.prepare().unwrap()
}

fn request<'a>(token: &'a str, key: &'a str, id: u8) -> SaveRequest<'a> {
    SaveRequest {
        token,
        operation_key: key,
        lock: None,
        operation_id: [id; 16],
    }
}

async fn write(
    save: &PreparedSave<'_>,
    app: &TxFactory,
    actor: &UserPrincipal,
    req: SaveRequest<'_>,
    store: &mut Store,
) -> Outcome {
    save.save(app, actor, req, async |path, chunk| {
        assert_eq!(path, format!("drive/g/{}", token_hash_bytes(chunk)));
        store.insert(path, chunk.to_vec());
        Ok(())
    })
    .await
}

fn refused(outcome: Outcome, state: Option<&str>) {
    match outcome {
        CommandOutcome::RolledBack(Rejection::Statement(err) | Rejection::Body(err)) => {
            assert_eq!(err.sqlstate.as_deref(), state, "{err:?}");
        }
        other => panic!("expected refusal, got {other:?}"),
    }
}

struct File<'a> {
    db: Fixture<'a>,
    space: i64,
    node: i64,
    base: i64,
}

impl File<'_> {
    async fn state(&self) -> Value {
        let raw: String = self
            .db
            .query(
                &STATE,
                &[&self.db.principal.user().get(), &self.space, &self.node],
            )
            .await
            .get(0);
        serde_json::from_str(&raw).unwrap()
    }

    async fn verify(
        &self,
        receipt: &Receipt,
        store: &Store,
        title: &str,
        conflict_of: Option<i64>,
    ) -> Vec<u8> {
        let raw: String = self
            .db
            .query(
                &VERSION,
                &[
                    &self.db.principal.user().get(),
                    &self.space,
                    &self.node,
                    &receipt.version_id,
                ],
            )
            .await
            .get(0);
        let v: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["author"], receipt.author_user_id.get());
        assert_eq!(v["parent"], self.base);
        assert_eq!(v["base"], self.base);
        assert_eq!(v["sha"], receipt.content_sha256);
        assert_eq!(v["type"], CONTENT_TYPE);
        assert_eq!(v["size"], receipt.size);
        assert_eq!(
            v["class"],
            if conflict_of.is_some() {
                "branched"
            } else {
                "accepted"
            }
        );
        assert_eq!(v["branch"], json!(receipt.branch_id));
        assert_eq!(v["conflictOf"], json!(conflict_of));
        if receipt.conflict {
            assert_eq!(v["branchHead"], receipt.version_id);
        }
        let mut bytes = Vec::new();
        for path in v["refs"].as_array().unwrap() {
            bytes.extend_from_slice(&store[path.as_str().unwrap()]);
        }
        assert_eq!(token_hash_bytes(&bytes), receipt.content_sha256);
        assert_eq!(bytes.len(), receipt.size);
        let snap = pptx::open(bytes.clone())
            .into_editable()
            .unwrap()
            .snapshot();
        assert_eq!(snap.slides[0].id, SlideId(257));
        assert!(!snap.slides[0].hidden);
        assert_eq!(snap.slides[0].shapes[0].paragraphs[0].text, title);
        assert_eq!(snap.sections[0].slide_ids, [SlideId(257), SlideId(256)]);
        assert_eq!(
            receipt.presentation["sections"][0]["slideIds"],
            json!([257, 256])
        );
        assert_eq!(
            receipt.presentation["themeSha256"],
            json!(snap.theme_sha256)
        );
        bytes
    }
}

#[tokio::test]
async fn pinned_peers_replay_conflict_and_atomic_refusals() {
    let Some((fixtures, app)) = databases() else {
        return;
    };
    // A test-only scope for mk_account on the disposable schema owner pool.
    let bootstrap = Fixture {
        factory: &fixtures,
        principal: user(&fixtures, 1).await,
    };
    let owner = bootstrap.account().await;
    let peer = bootstrap.account().await;
    let db = Fixture {
        factory: &fixtures,
        principal: user(&fixtures, owner).await,
    };
    let space: i64 = db.query(&SPACE, &[&owner]).await.get(0);
    db.query(&GRANT_EDITOR, &[&owner, &space, &peer]).await;
    let node: i64 = db.query(&FILE, &[&owner, &space]).await.get(0);
    let original = deck::deck(None);
    let sha = token_hash_bytes(&original);
    let size = original.len() as i64;
    let mut store = Store::from([(format!("drive/g/{sha}"), original.clone())]);
    db.query(
        &sql::CHUNK_REGISTER,
        &[&owner, &space, &sha, &(size as i32)],
    )
    .await;
    let base: i64 = db
        .query(&ORIGINAL, &[&owner, &node, &sha, &size, &CONTENT_TYPE])
        .await
        .get(0);
    let session: String = db
        .query(&SESSION, &[&owner, &space, &node, &base])
        .await
        .get(0);
    let owner_token = format!("owner-{session}");
    let peer_token = format!("peer-{session}");
    db.query(&LAUNCH, &[&owner, &session, &token_hash(&owner_token)])
        .await;
    let peer_db = Fixture {
        factory: &fixtures,
        principal: user(&fixtures, peer).await,
    };
    peer_db
        .query(&LAUNCH, &[&peer, &session, &token_hash(&peer_token)])
        .await;
    let file = File {
        db,
        space,
        node,
        base,
    };
    let a = projection(&app, node, &owner_token).await.unwrap();
    let b = projection(&app, node, &peer_token).await.unwrap();
    assert_eq!(a["sessionId"], b["sessionId"]);
    let alice = user(&app, a.actor_user_id().unwrap().get()).await;
    let bob = user(&app, b.actor_user_id().unwrap().get()).await;
    let main = edited(&a, base, &original, "Main");
    let stale = edited(&b, base, &original, "Peer");
    let initial = json!([base, size, 1, 0, 0]);
    assert_eq!(file.state().await, initial);

    // Even a peer with write access to this file cannot supply the transaction
    // principal for another actor's WOPI launch.
    assert!(matches!(
        lock(&app, &bob, &a, &owner_token, "LOCK", "peer", None, [18; 16]).await,
        CommandOutcome::RolledBack(Rejection::Body(_))
    ));
    let manifest = json!([{"sha256": sha, "size": size}]).to_string();
    let peer_save = Save {
        token: &owner_token,
        key: "peer",
        sha: &sha,
        size,
        manifest: &manifest,
        lock: None,
    };
    assert!(matches!(
        save(&app, &bob, &a, peer_save, [19; 16]).await,
        CommandOutcome::RolledBack(Rejection::Body(_))
    ));
    let malformed = "g".repeat(64);
    let original_path = format!("drive/g/{sha}");
    for (principal, digest, length, expected_path) in [
        (&bob, sha.as_str(), size as i32, None),
        (&alice, malformed.as_str(), size as i32, None),
        (&alice, &sha[..63], size as i32, None),
        (&alice, sha.as_str(), 0, None),
        (&alice, sha.as_str(), (4 << 20) + 1, None),
        (&alice, sha.as_str(), size as i32, Some(original_path)),
    ] {
        // Only the valid control reaches storage. Force rollback there too.
        let mut attempted = None;
        let promote = |path| {
            attempted = Some(path);
            std::future::ready(Err(StatementFailure {
                sqlstate: None,
                hint: None,
                message: "store unavailable".into(),
            }))
        };
        let result = commit_chunk(&app, principal, &a, digest, length, [20; 16], promote).await;
        assert_eq!(attempted, expected_path);
        assert!(matches!(
            result,
            CommandOutcome::RolledBack(Rejection::Body(_))
        ));
    }
    assert_eq!(file.state().await, initial);

    refused(
        write(
            &main,
            &app,
            &bob,
            request(&owner_token, "main", 1),
            &mut store,
        )
        .await,
        None,
    );
    refused(
        write(
            &main,
            &app,
            &alice,
            request(&peer_token, "main", 2),
            &mut store,
        )
        .await,
        Some("BZ321"),
    );
    let mut wrong = request(&owner_token, "main", 3);
    wrong.lock = Some("wrong");
    assert_eq!(
        committed(
            lock(
                &app,
                &alice,
                &a,
                &owner_token,
                "LOCK",
                "right",
                None,
                [4; 16]
            )
            .await
        )["ok"],
        true
    );
    refused(
        write(&main, &app, &alice, wrong, &mut store).await,
        Some("BZ325"),
    );
    assert_eq!(
        committed(
            lock(
                &app,
                &alice,
                &a,
                &owner_token,
                "UNLOCK",
                "right",
                None,
                [5; 16]
            )
            .await
        )["ok"],
        true
    );
    let admin_id = file.db.account().await;
    let admin = Fixture {
        factory: &fixtures,
        principal: user(&fixtures, admin_id).await,
    };
    admin.query(&GRANT_ADMIN, &[&admin_id]).await;
    admin.query(&QUOTA, &[&admin_id, &space, &size]).await;
    refused(
        write(
            &main,
            &app,
            &alice,
            request(&owner_token, "main", 6),
            &mut store,
        )
        .await,
        Some("BZ148"),
    );
    admin.query(&QUOTA, &[&admin_id, &space, &i64::MAX]).await;
    let failed = main
        .save(
            &app,
            &alice,
            request(&owner_token, "main", 7),
            async |_, _| {
                Err(StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: "store unavailable".into(),
                })
            },
        )
        .await;
    refused(failed, None);
    assert_eq!(file.state().await, initial);
    assert_eq!(store.len(), 1);

    // Drop the first response as if the acknowledgement was lost.
    let first = committed(
        write(
            &main,
            &app,
            &alice,
            request(&owner_token, "main", 8),
            &mut store,
        )
        .await,
    );
    assert!(!first.conflict && !first.replayed);
    assert_eq!(first.author_user_id.get(), owner);
    let head = first.version_id;
    let after = json!([head, size + first.size as i64, 2, 1, 0]);
    assert_eq!(file.state().await, after);
    drop(first);
    let oversized = "a".repeat(4097);
    for lock in ["", "bad\r\nlock", oversized.as_str()] {
        let mut retry = request(&owner_token, "main", 22);
        retry.lock = Some(lock);
        let outcome = write(&main, &app, &alice, retry, &mut store).await;
        assert!(matches!(outcome, Outcome::RolledBack(Rejection::Body(_))));
        assert_eq!(file.state().await, after);
    }
    let recovered = committed(
        main.save(
            &app,
            &alice,
            request(&owner_token, "main", 9),
            async |_, _| panic!("replay uploaded bytes"),
        )
        .await,
    );
    assert!(recovered.replayed);
    assert_eq!(recovered.version_id, head);
    assert_eq!(file.state().await, after);
    let changed = edited(&a, base, &original, "Changed");
    refused(
        write(
            &changed,
            &app,
            &alice,
            request(&owner_token, "main", 10),
            &mut store,
        )
        .await,
        Some("BZ326"),
    );
    assert_eq!(file.state().await, after);
    let main_bytes = file.verify(&recovered, &store, "Main", None).await;
    assert_eq!(main_bytes, main.bytes());
    let fresh = projection(&app, node, &peer_token).await.unwrap();
    let Opened::Editable(reopened) = open(&fresh, head, &main_bytes).unwrap() else {
        panic!("peer refused")
    };
    assert_eq!(reopened.source_manifest(), &recovered.presentation);

    // Same caller key from a different collaborator cannot claim Alice's receipt.
    let branch = committed(
        write(
            &stale,
            &app,
            &bob,
            request(&peer_token, "main", 11),
            &mut store,
        )
        .await,
    );
    assert!(branch.conflict && !branch.replayed && branch.branch_id.is_some());
    assert_eq!(branch.author_user_id.get(), peer);
    let both = json!([head, size + (recovered.size + branch.size) as i64, 3, 2, 1]);
    assert_eq!(file.state().await, both);
    assert_eq!(
        file.verify(&branch, &store, "Peer", Some(head)).await,
        stale.bytes()
    );
    assert_eq!(
        file.verify(&recovered, &store, "Main", None).await,
        main_bytes
    );
    assert_eq!(
        projection(&app, node, &peer_token).await.unwrap()["versionId"],
        head
    );
    let retry = committed(
        write(
            &stale,
            &app,
            &bob,
            request(&peer_token, "main", 12),
            &mut store,
        )
        .await,
    );
    assert_eq!(
        retry,
        Receipt {
            replayed: true,
            ..branch
        }
    );
    let mut promoted = false;
    let duplicate = stale
        .save(
            &app,
            &bob,
            request(&peer_token, "second-key", 21),
            async |_, _| {
                promoted = true;
                Ok(())
            },
        )
        .await;
    assert!(matches!(duplicate, Outcome::RolledBack(Rejection::Body(_))));
    assert!(!promoted);
    assert_eq!(file.state().await, both);
    // Race independent transactions from the same newly opened base. Neither
    // actor is guaranteed to win. Both versions must remain recoverable.
    file.db.query(&ACL, &[&owner, &space]).await;
    let fresh = projection(&app, node, &peer_token).await.unwrap();
    assert_eq!(fresh["aclMode"], "acl");
    let owner_fresh = projection(&app, node, &owner_token).await.unwrap();
    let left = edited(&owner_fresh, head, &main_bytes, "Left");
    let right = edited(&fresh, head, &main_bytes, "Right");
    let mut second_store = Store::new();
    let (left_result, right_result) = tokio::join!(
        write(
            &left,
            &app,
            &alice,
            request(&owner_token, "left", 15),
            &mut store
        ),
        write(
            &right,
            &app,
            &bob,
            request(&peer_token, "right", 16),
            &mut second_store
        )
    );
    store.extend(second_store);
    let left_receipt = committed(left_result);
    let right_receipt = committed(right_result);
    assert_ne!(left_receipt.conflict, right_receipt.conflict);
    let winner = if left_receipt.conflict {
        right_receipt.version_id
    } else {
        left_receipt.version_id
    };
    let file = File { base: head, ..file };
    for (result, title, save) in [
        (&left_receipt, "Left", &left),
        (&right_receipt, "Right", &right),
    ] {
        let bytes = file
            .verify(result, &store, title, result.conflict.then_some(winner))
            .await;
        assert_eq!(bytes, save.bytes());
    }
    let final_state = json!([
        winner,
        size + (recovered.size + retry.size + left_receipt.size + right_receipt.size) as i64,
        5,
        4,
        2
    ]);
    assert_eq!(file.state().await, final_state);
    file.db.query(&REVOKE, &[&owner, &space, &peer]).await;
    for key in ["main", "new"] {
        refused(
            write(
                &stale,
                &app,
                &bob,
                request(&peer_token, key, 13),
                &mut store,
            )
            .await,
            Some("BZ323"),
        );
    }
    file.db.query(&EXPIRE, &[&owner, &session]).await;
    refused(
        write(
            &changed,
            &app,
            &alice,
            request(&owner_token, "expired", 17),
            &mut store,
        )
        .await,
        Some("BZ324"),
    );
    file.db.query(&FENCE, &[&owner, &session]).await;
    refused(
        write(
            &changed,
            &app,
            &alice,
            request(&owner_token, "next", 14),
            &mut store,
        )
        .await,
        Some("BZ324"),
    );
    assert_eq!(file.state().await, final_state);
    assert_eq!(store.len(), 5);
    assert_eq!(store[&format!("drive/g/{sha}")], original);
}
