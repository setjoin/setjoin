//! Shared F13 fixtures: signed test tokens, resource ledger and exact cleanup.
#![allow(dead_code)]
use super::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::fixture;

/// Method, request path, JSON body, member flag, additional headers and expected status.
pub type DispatchCall<'a> = (&'a str, String, String, bool, Vec<(&'a str, String)>, u16);

pub fn token(user: i64, jti: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let h = B.encode(json!({"alg":"ES256","kid":"test-es256-1","typ":"JWT"}).to_string());
    let b = B.encode(
        json!({"uid":user,"email":"meet1@test","typ":"access","jti":jti,"fam":jti,
            "iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600})
        .to_string(),
    );
    let sig: p256::ecdsa::Signature = SigningKey::from_slice(&[0x11; 32])
        .unwrap()
        .sign(format!("{h}.{b}").as_bytes());
    format!("{h}.{b}.{}", B.encode(sig.to_bytes()))
}

pub fn ledger(line: &str) -> Result<(), BoxError> {
    use std::io::Write;
    if let Ok(path) = std::env::var("GOFREE_RESOURCE_LEDGER") {
        writeln!(
            std::fs::OpenOptions::new().append(true).open(path)?,
            "{line}"
        )?;
    }
    Ok(())
}

/// Remove the accounts' meetings, the channels created for them and their
/// audits, then the accounts. Meeting rows go first (their FKs cascade).
pub async fn cleanup(
    c: &tokio_postgres::Client,
    accounts: &[&fixture::Account],
) -> Result<(), BoxError> {
    let users: Vec<i64> = accounts.iter().map(|a| a.user).collect();
    let channels: Vec<i64> = c
        .query(
            "SELECT id FROM chat_channels WHERE created_by = ANY($1)",
            &[&users],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    // Recordings reference their meeting without a cascade.
    c.execute(
        "DELETE FROM meeting_recordings WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1))",
        &[&users],
    )
    .await?;
    c.execute(
        "DELETE FROM meetings WHERE owner_user_id = ANY($1)",
        &[&users],
    )
    .await?;
    c.batch_execute(&format!(
        "BEGIN; SET LOCAL session_replication_role=replica; \
         DELETE FROM chat_audit_log WHERE channel_id = ANY(ARRAY[{0}]::bigint[]); \
         DELETE FROM admin_audit_log WHERE user_id = ANY(ARRAY[{1}]::bigint[]); COMMIT;",
        channels
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(","),
        users
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",")
    ))
    .await?;
    for channel in channels {
        c.execute("DELETE FROM chat_channels WHERE id=$1", &[&channel])
            .await?;
    }
    // Recording ingest and presentation fixtures both create Drive files.
    // The protection trigger needs the node and space to remain visible
    // while it checks each version. Keep the ordinary manifest cascade
    // enabled so it releases the recording's chunk references.
    c.execute(
        "WITH files AS (
             UPDATE drive_files f SET head_version_id = NULL
               FROM drive_spaces s
              WHERE s.id = f.space_id AND s.owner_user_id = ANY($1)
          RETURNING f.space_id, f.node_id
         )
         DELETE FROM drive_file_versions v USING files f
          WHERE v.space_id = f.space_id AND v.file_node_id = f.node_id
            AND v.author_user_id = ANY($1)",
        &[&users],
    )
    .await?;
    c.execute(
        "DELETE FROM drive_nodes WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id = ANY($1))",
        &[&users],
    )
    .await?;
    c.batch_execute(&format!(
        "BEGIN; SET LOCAL session_replication_role=replica; \
         DELETE FROM drive_audit_log WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id = ANY(ARRAY[{}]::bigint[])); COMMIT;",
        users.iter().map(i64::to_string).collect::<Vec<_>>().join(",")
    ))
    .await?;
    c.execute(
        "DELETE FROM drive_spaces WHERE owner_user_id = ANY($1)",
        &[&users],
    )
    .await?;
    for a in accounts {
        fixture::remove(c, a).await?;
    }
    Ok(())
}

pub async fn events(
    listeners: &mut [(String, setjoin_conformance::harness::Listener)],
    c: &tokio_postgres::Client,
) -> Result<Value, BoxError> {
    let mut out = Vec::new();
    for (channel, listener) in listeners.iter_mut() {
        for event in listener.drain(c).await? {
            out.push(json!({"channel":channel,"payload":serde_json::from_str::<Value>(&event)?}));
        }
    }
    Ok(json!(out))
}

pub async fn rows(c: &tokio_postgres::Client, sql: &str, users: &[i64]) -> Result<Value, BoxError> {
    let raw: String = c.query_one(sql, &[&users.to_vec()]).await?.get(0);
    Ok(serde_json::from_str(&raw)?)
}

/// Core meeting and chat tables, scoped to the two principals.
pub async fn snapshot(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    b: &fixture::Account,
) -> Result<Value, BoxError> {
    let users = [a.user, b.user];
    let mut out = serde_json::Map::new();
    for (name, sql) in [
        ("meetings", "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY id),'[]')::text FROM meetings t WHERE owner_user_id = ANY($1)"),
        ("meeting_participants", "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY meeting_id,identity),'[]')::text FROM meeting_participants t WHERE meeting_id IN (SELECT id FROM meetings WHERE owner_user_id = ANY($1))"),
        ("chat_channels", "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY id),'[]')::text FROM chat_channels t WHERE created_by = ANY($1)"),
        ("chat_channel_members", "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY channel_id,user_id),'[]')::text FROM chat_channel_members t WHERE channel_id IN (SELECT id FROM chat_channels WHERE created_by = ANY($1))"),
        ("chat_audit_log", "SELECT coalesce(jsonb_agg((to_jsonb(t)-'id'-'checksum'-'prev_checksum') ORDER BY id),'[]')::text FROM chat_audit_log t WHERE channel_id IN (SELECT id FROM chat_channels WHERE created_by = ANY($1))"),
        ("guest_notification_intents", "SELECT coalesce(jsonb_agg((to_jsonb(t)-'id') ORDER BY ref,user_id),'[]')::text FROM guest_notification_intents t WHERE user_id = ANY($1)"),
    ] {
        out.insert(name.into(), rows(c, sql, &users).await?);
    }
    let invalid: i64 = c
        .query_one(
            "SELECT count(*) FROM chat_channels c CROSS JOIN LATERAL verify_chat_audit_chain(c.id) v WHERE c.created_by = ANY($1) AND NOT v.valid",
            &[&users.to_vec()],
        )
        .await?
        .get(0);
    assert_eq!(invalid, 0, "chat audit chain");
    Ok(Value::Object(out))
}

pub async fn audit_rows(
    c: &tokio_postgres::Client,
    before: i64,
    a: &fixture::Account,
    b: &fixture::Account,
) -> Result<Value, BoxError> {
    let users = vec![a.user, b.user];
    let invalid: i64 = c
        .query_one(
            "SELECT count(*) FROM admin_audit_log t CROSS JOIN LATERAL verify_audit_chain(t.id,t.id) v WHERE t.id>$1 AND NOT v.valid",
            &[&before],
        )
        .await?
        .get(0);
    assert_eq!(invalid, 0, "core audit chain");
    let raw: String = c
        .query_one(
            "SELECT coalesce(jsonb_agg(to_jsonb(t)-'id'-'checksum'-'occurred_at' ORDER BY id),'[]')::text FROM admin_audit_log t WHERE id>$1 AND user_id = ANY($2)",
            &[&before, &users],
        )
        .await?
        .get(0);
    Ok(serde_json::from_str(&raw)?)
}
