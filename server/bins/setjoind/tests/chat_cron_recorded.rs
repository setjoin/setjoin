//! Anchor and purge a chat channel through the actual scheduled callbacks.
use setjoin_worker_adapters::chat_workers::{chain_anchor, purge_expired};
use sha2::{Digest, Sha256};
mod common;
use common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::harness::Db;
use setjoin_pg::WorkerPool;

const HMAC: &str = "gofree-chat-cron-test-hmac-key";
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn chat_cron_seed_plus_one_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("chat-cron-tick") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let prior: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.chat_compliance'",
            &[],
        )
        .await?
        .map(|row| row.get(0));
    owner.execute("INSERT INTO feature_toggles(key,enabled) VALUES ('feature.chat_compliance',false) ON CONFLICT(key) DO UPDATE SET enabled=false", &[]).await?;
    let channel: i64 = owner
        .query_one("INSERT INTO chat_channels(kind,name,created_by,retention_days) VALUES ('channel',$1,1,1) RETURNING id", &[&format!("gofree-chat-cron-{}", std::process::id())])
        .await?
        .get(0);
    let result = run(&db, &owner, channel).await;
    // Audit rows cascade with the channel; the append-only notary rows stay.
    owner
        .execute("DELETE FROM chat_channels WHERE id=$1", &[&channel])
        .await?;
    match prior {
        Some(enabled) => {
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.chat_compliance'",
                    &[&enabled],
                )
                .await?
        }
        None => {
            owner
                .execute(
                    "DELETE FROM feature_toggles WHERE key='feature.chat_compliance'",
                    &[],
                )
                .await?
        }
    };
    result
}

async fn run(db: &Db, owner: &tokio_postgres::Client, channel: i64) -> Result<(), BoxError> {
    // Three messages from earlier days (past the 1-day retention) and one today.
    let mut ids = Vec::new();
    for (seq, (age, body)) in [
        ("3 days", "a"),
        ("3 days", "b"),
        ("2 days", "c"),
        ("0 days", "today"),
    ]
    .into_iter()
    .enumerate()
    {
        ids.push(owner.query_one("INSERT INTO chat_messages(channel_id,seq,author_id,body,created_at) VALUES ($1,$2::bigint,7,$3, date_trunc('day', now()) - $4::text::interval + interval '1 hour' * ($2::bigint + 1)) RETURNING id", &[&channel, &(seq as i64 + 1), &body, &age]).await?.get::<_, i64>(0));
    }
    // Today's message must really be today, whatever the hour.
    owner
        .execute(
            "UPDATE chat_messages SET created_at=now() WHERE id=$1",
            &[&ids[3]],
        )
        .await?;
    let notary_base: i64 = owner
        .query_one(
            "SELECT count(*) FROM admin_audit_log WHERE action='chat.chain_notary'",
            &[],
        )
        .await?
        .get(0);
    let native = WorkerPool::from_dsn(db.worker_dsn(), 4)
        .map_err(|e| e.0)?
        .with_audit_keys(String::new(), HMAC.into());
    let messages=owner.query("SELECT id,author_id,extract(epoch FROM created_at)::text,body FROM chat_messages WHERE channel_id=$1 ORDER BY id",&[&channel]).await?;
    let mut leaves = Vec::new();
    let mut destroyed = serde_json::Map::new();
    for (row, id) in messages.iter().zip(&ids).take(3) {
        assert_eq!(row.get::<_, i64>(0), *id);
        let author = row.get::<_, i64>(1);
        let created = row.get::<_, &str>(2);
        let hash = Sha256::digest(row.get::<_, &str>(3).as_bytes());
        let leaf = format!("{id}:{author}:{created}:{hash:x}");
        destroyed.insert(id.to_string(), json!(leaf));
        leaves.push(leaf);
    }
    let digest = format!("{:x}", Sha256::digest(leaves.join("|").as_bytes()));
    let mut anchor_id = None;
    for stage in 0..4 {
        match stage {
            0 => {
                chain_anchor(&native).await?;
                purge_expired(&native).await?;
            }
            1 => {
                owner.execute("UPDATE feature_toggles SET enabled=true WHERE key='feature.chat_compliance'",&[]).await?;
                chain_anchor(&native).await?;
            }
            2 => purge_expired(&native).await?,
            3 => chain_anchor(&native).await?,
            _ => unreachable!(),
        }
        let purged = stage >= 2;
        let remaining: Vec<i64> = owner
            .query(
                "SELECT id FROM chat_messages WHERE channel_id=$1 ORDER BY id",
                &[&channel],
            )
            .await?
            .iter()
            .map(|r| r.get(0))
            .collect();
        assert_eq!(remaining, &ids[if purged { 3 } else { 0 }..]);
        let seq: i64 = owner
            .query_one(
                "SELECT last_purged_seq FROM chat_channels WHERE id=$1",
                &[&channel],
            )
            .await?
            .get(0);
        assert_eq!(seq, if purged { 3 } else { 0 });
        let logs=owner.query("SELECT id,action,after_state::text FROM chat_audit_log WHERE channel_id=$1 ORDER BY id",&[&channel]).await?;
        assert_eq!(logs.len(), stage.min(2));
        let notaries=owner.query("SELECT (after_state->'heads'->$1::text)::text FROM admin_audit_log WHERE action='chat.chain_notary' ORDER BY id OFFSET $2",&[&channel.to_string(),&notary_base]).await?;
        assert_eq!(notaries.len(), [0, 1, 1, 2][stage]);
        for (i, row) in logs.iter().enumerate() {
            let id = row.get::<_, i64>(0);
            let action = row.get::<_, &str>(1);
            let mut state = serde_json::from_str::<Value>(row.get(2))?;
            let checksum = state
                .as_object_mut()
                .unwrap()
                .remove("_checksum")
                .expect("audit checksum");
            assert!(!checksum.as_str().unwrap().is_empty());
            if let Some(notary) = notaries.get(i) {
                let head = serde_json::from_str::<Value>(notary.get(0))?;
                assert_eq!(head, json!({"id":id,"checksum":checksum}));
            }
            if i == 0 {
                assert_eq!(
                    *anchor_id.get_or_insert(id),
                    id,
                    "do not re-anchor after purge"
                );
                assert_eq!(action, "chain.anchor");
                assert_eq!(
                    state,
                    json!({"idFrom":ids[0],"idTo":ids[2],"count":3,"digest":digest})
                );
            } else {
                assert_eq!(action, "purge.execute");
                assert_eq!(
                    state,
                    json!({"idFrom":ids[0],"idTo":ids[2],"purgedCount":3,"retentionDays":1,"scheduledDestroyedCount":0,
                    "scheduledDestroyedIds":[],"seqMax":3,"source":"retention","destroyedElems":destroyed})
                );
            }
        }
    }
    Ok(())
}
