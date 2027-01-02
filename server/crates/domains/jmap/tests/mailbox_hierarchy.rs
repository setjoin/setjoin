//! Race the production Mailbox/set batch on two constrained PostgreSQL sessions.
//! Wait for a real lock conflict, then commit or roll back the first writer.
#![forbid(unsafe_code)]

use futures_util::FutureExt;
use serde_json::{json, Value};
use setjoin_conformance::{
    fixture::{self, Account},
    harness::{BoxError, Db},
};
use setjoin_jmap::sql;
use std::time::Duration;
use tokio::time::{sleep, timeout};
use tokio_postgres::{types::Type, Client, IsolationLevel, Transaction};

#[derive(Clone, Copy, Debug)]
enum Edit {
    Move(i64, i64),
    Create(i64),
    Destroy(i64),
}

impl Edit {
    async fn apply(self, tx: &Transaction<'_>, mailbox: i64) -> Result<Value, BoxError> {
        let (create, update, destroy) = match self {
            Self::Move(id, parent) => (
                None,
                Some(json!({(id.to_string()): {"parentId":parent.to_string()}}).to_string()),
                None,
            ),
            Self::Create(parent) => (
                Some(json!({"new":{"name":"Child","parentId":parent.to_string()}}).to_string()),
                None,
                None,
            ),
            Self::Destroy(id) => (None, None, Some(vec![id])),
        };
        let row = tx
            .query_typed_one(
                sql::MAILBOX_SET.sql,
                &[
                    (&mailbox, Type::INT8),
                    (&create, Type::TEXT),
                    (&update, Type::TEXT),
                    (&destroy, Type::INT8_ARRAY),
                ],
            )
            .await?;
        let reply: Value = serde_json::from_str(row.try_get(0)?)?;
        assert_eq!(reply["accountId"], mailbox.to_string());
        Ok(reply)
    }

    fn check(self, reply: &Value, before: i64, accepted: bool) {
        assert_eq!(reply["oldState"], before.to_string(), "{self:?}: {reply}");
        assert_eq!(
            reply["newState"],
            (before + i64::from(accepted)).to_string(),
            "{self:?}: {reply}"
        );
        match (self, accepted) {
            (Self::Move(id, _), true) => assert_eq!(reply["updated"], json!([id])),
            (Self::Create(_), true) => assert!(reply["created"]["new"]["id"].is_string()),
            (Self::Destroy(id), true) => assert_eq!(reply["destroyed"], json!([id.to_string()])),
            (Self::Move(id, _), false) => {
                assert_eq!(reply["updated"], json!([]));
                assert_eq!(
                    reply["notUpdated"][id.to_string()]["type"],
                    "invalidProperties"
                );
                assert_eq!(
                    reply["notUpdated"][id.to_string()]["properties"],
                    json!(["parentId"])
                );
            }
            (Self::Create(_), false) => {
                assert_eq!(reply["created"], json!({}));
                assert_eq!(reply["notCreated"]["new"]["type"], "invalidProperties");
                assert_eq!(
                    reply["notCreated"]["new"]["properties"],
                    json!(["parentId"])
                );
            }
            (Self::Destroy(id), false) => {
                assert_eq!(reply["destroyed"], json!([]));
                assert_eq!(
                    reply["notDestroyed"][id.to_string()]["type"],
                    "mailboxHasChild"
                );
            }
        }
    }
}

async fn scoped<'a>(
    client: &'a mut Client,
    a: &Account,
) -> Result<(Transaction<'a>, i32), BoxError> {
    let tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .await?;
    tx.batch_execute("SET LOCAL statement_timeout = '20s'")
        .await?;
    let row = tx
        .query_typed_one(
            "SELECT set_config('app.current_mailbox_id', $1, true),
                set_config('app.current_user_id', $2, true), pg_backend_pid(),
                current_user = 'setjoin_app' AND row_security_active('public.tags')",
            &[
                (&a.mailbox.to_string(), Type::TEXT),
                (&a.user.to_string(), Type::TEXT),
            ],
        )
        .await?;
    assert!(row.try_get::<_, bool>(3)?);
    Ok((tx, row.try_get(2)?))
}

async fn wait_for_block(first: &Transaction<'_>, second_pid: i32) -> Result<(), BoxError> {
    loop {
        let row = first
            .query_typed_one(
                "SELECT pg_backend_pid() = ANY(pg_blocking_pids($1))",
                &[(&second_pid, Type::INT4)],
            )
            .await?;
        if row.try_get::<_, bool>(0)? {
            return Ok(());
        }
        sleep(Duration::from_millis(10)).await;
    }
}

// A fresh connection observes the exact committed tree and all audit effects.
async fn snapshot(db: &Db, mailbox: i64) -> Result<(i64, i64, Value), BoxError> {
    let row = db
        .connect()
        .await?
        .query_typed_one(
            "SELECT jmap_mailbox_state,
                (SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id = $1),
                (SELECT jsonb_object_agg(name, jsonb_build_array(id, parent_id))::text
                   FROM tags WHERE mailbox_id = $1 AND tag_type = 'user')
           FROM mailboxes WHERE id = $1",
            &[(&mailbox, Type::INT8)],
        )
        .await?;
    Ok((
        row.try_get(0)?,
        row.try_get(1)?,
        serde_json::from_str(row.try_get(2)?)?,
    ))
}

#[derive(Clone, Copy)]
enum Race {
    OppositeMoves,
    CreateFirst,
    DestroyFirst,
}

async fn contend(
    db: &Db,
    owner: &Client,
    a: &Account,
    race: Race,
    rollback: bool,
) -> Result<(), BoxError> {
    let root: i64 = owner
        .query_typed_one(
            "INSERT INTO tags(mailbox_id, name) VALUES ($1, 'Root') RETURNING id",
            &[(&a.mailbox, Type::INT8)],
        )
        .await?
        .try_get(0)?;
    let (first, second) = match race {
        Race::OppositeMoves => (Edit::Move(a.label, root), Edit::Move(root, a.label)),
        Race::CreateFirst => (Edit::Create(root), Edit::Destroy(root)),
        Race::DestroyFirst => (Edit::Destroy(root), Edit::Create(root)),
    };
    let (initial, audit, mut expected) = snapshot(db, a.mailbox).await?;
    let mut listener = db.listen(&format!("tag:{}", a.mailbox)).await?;
    let mut writer = db.connect_command().await?;
    let mut waiter = db.connect_command().await?;
    let (tx1, pid1) = scoped(&mut writer, a).await?;
    let (tx2, pid2) = scoped(&mut waiter, a).await?;
    assert_ne!(pid1, pid2);

    let reply1 = first.apply(&tx1, a.mailbox).await?;
    first.check(&reply1, initial, true);
    let reply2 = {
        let pending = second.apply(&tx2, a.mailbox);
        tokio::pin!(pending);
        tokio::select! {
            result = &mut pending => panic!("second edit completed before lock release: {result:?}"),
            blocked = timeout(Duration::from_secs(8), wait_for_block(&tx1, pid2)) => blocked??,
        }
        assert_eq!(
            snapshot(db, a.mailbox).await?,
            (initial, audit, expected.clone())
        );
        assert!(listener.drain(owner).await?.is_empty());
        if rollback {
            tx1.rollback().await?;
        } else {
            tx1.commit().await?;
        }
        pending.await?
    };
    second.check(&reply2, initial + i64::from(!rollback), rollback);
    tx2.commit().await?;

    let (winner, reply) = if rollback {
        (second, reply2)
    } else {
        (first, reply1)
    };
    let event = match winner {
        Edit::Move(id, parent) => {
            let name = if id == root { "Root" } else { "Oracle Label" };
            expected[name] = json!([id, parent]);
            "mailbox_updated"
        }
        Edit::Create(parent) => {
            let id = reply["created"]["new"]["id"]
                .as_str()
                .ok_or("missing child")?
                .parse::<i64>()?;
            expected["Child"] = json!([id, parent]);
            "mailbox_created"
        }
        Edit::Destroy(_) => {
            expected
                .as_object_mut()
                .ok_or("missing tags")?
                .remove("Root");
            "mailbox_destroyed"
        }
    };
    assert_eq!(
        snapshot(db, a.mailbox).await?,
        (initial + 1, audit, expected)
    );
    let notifications = listener.drain(owner).await?;
    assert_eq!(notifications.len(), 1, "{notifications:?}");
    assert_eq!(
        serde_json::from_str::<Value>(&notifications[0])?,
        json!({"event":event, "state":initial + 1})
    );
    Ok(())
}

async fn run(race: Race) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("mailbox-hierarchy") else {
        return Ok(());
    };
    db.app_dsn();
    let owner = db.connect().await?;
    for rollback in [false, true] {
        let a = fixture::account(&owner, "mailbox-hierarchy").await?;
        let outcome = std::panic::AssertUnwindSafe(contend(&db, &owner, &a, race, rollback))
            .catch_unwind()
            .await;
        let cleanup = owner
            .query_typed(
                "DELETE FROM notify_intents WHERE channel = $1",
                &[(&format!("tag:{}", a.mailbox), Type::TEXT)],
            )
            .await;
        fixture::remove(&owner, &a).await?;
        cleanup?;
        outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
    }
    Ok(())
}

#[tokio::test]
async fn opposite_moves_recheck_ancestry_after_commit_or_rollback() -> Result<(), BoxError> {
    run(Race::OppositeMoves).await
}

#[tokio::test]
async fn destroy_rechecks_children_after_create_commit_or_rollback() -> Result<(), BoxError> {
    run(Race::CreateFirst).await
}

#[tokio::test]
async fn create_rechecks_parent_after_destroy_commit_or_rollback() -> Result<(), BoxError> {
    run(Race::DestroyFirst).await
}
