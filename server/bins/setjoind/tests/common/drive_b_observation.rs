//! Owner-side observer, independent from the request executor. No model SQL.
use super::BoxError;
use crate::fixture::Seed;
use serde_json::{json, Value};
pub async fn snapshot(
    c: &tokio_postgres::Client,
    s: &Seed,
    (user, mailbox): (i64, i64),
) -> Result<Value, BoxError> {
    let mut rows = json!({});
    let tables = [
        ("spaces", "drive_spaces", "id=$1"),
        ("nodes", "drive_nodes", "space_id=$1"),
        ("files", "drive_files", "space_id=$1"),
        ("versions", "drive_file_versions", "space_id=$1"),
        ("branches", "drive_file_branches", "space_id=$1"),
        ("changes", "drive_changes", "space_id=$1"),
        ("audit", "drive_audit_log", "space_id=$1"),
        ("grants", "drive_export_grants", "space_id=$1"),
        (
            "alarms",
            "drive_audit_alarms",
            "space_id=$1 OR created_by=(SELECT owner_user_id FROM drive_spaces WHERE id=$1)",
        ),
        (
            "system_alarms",
            "drive_audit_alarms",
            "space_id IS NULL AND created_by IS NULL AND EXISTS(SELECT 1 FROM drive_spaces WHERE id=$1)",
        ),
        ("sessions", "office_editor_sessions", "space_id=$1"),
        ("launches", "office_editor_launches", "space_id=$1"),
        ("locks", "office_wopi_locks", "space_id=$1"),
        ("receipts", "office_save_receipts", "space_id=$1"),
        (
            "labels",
            "drive_version_labels",
            "version_id IN(SELECT id FROM drive_file_versions WHERE space_id=$1)",
        ),
    ];
    for (name, table, filter) in tables {
        let order = match name {
            "files" => "node_id",
            "changes" => "seq",
            "labels" => "version_id,label",
            "locks" => "session_id",
            _ => "id",
        };
        let projection = if name == "audit" {
            "(to_jsonb(t)#-'{after_state,_checksum}')"
        } else {
            "to_jsonb(t)"
        };
        let sql =
            format!("SELECT {projection}::text FROM {table} t WHERE {filter} ORDER BY {order}");
        rows[name] = json!(c
            .query(&sql, &[&s.space])
            .await?
            .iter()
            .map(|r| serde_json::from_str::<Value>(&r.get::<_, String>(0)))
            .collect::<Result<Vec<_>, _>>()?);
    }
    for (name, sql, args) in [
        (
            "version_chunks",
            "SELECT to_jsonb(t)::text FROM drive_version_chunks t JOIN drive_file_versions v ON v.id=t.version_id WHERE v.space_id=$1 ORDER BY version_id,stream,ordinal",
            s.space,
        ),
        ("closure", "SELECT to_jsonb(t)::text FROM drive_node_closure t WHERE space_id=$1", s.space),
        ("generations", "SELECT to_jsonb(t)::text FROM drive_acl_generations t WHERE space_id=$1", s.space),
        ("members", "SELECT to_jsonb(t)::text FROM drive_space_members t WHERE space_id=$1 ORDER BY user_id", s.space),
        ("claims", "SELECT to_jsonb(t)::text FROM drive_upload_claims t WHERE user_id=$1 ORDER BY scope_key,sha256", s.account.user),
        (
            "authorizations",
            "SELECT to_jsonb(t)::text FROM drive_upload_authorizations t WHERE user_id=$1 ORDER BY scope_key,sha256,target_node_id",
            s.account.user,
        ),
        ("mailboxes", "SELECT to_jsonb(t)::text FROM mailboxes t WHERE id=$1", s.account.mailbox),
        ("core_audit", "SELECT (to_jsonb(t)-'checksum')::text FROM admin_audit_log t WHERE user_id=$1 ORDER BY id", s.account.user),
        (
            "other_mailboxes",
            "SELECT to_jsonb(t)::text FROM mailboxes t WHERE id=$1",
            mailbox,
        ),
        (
            "other_alarms",
            "SELECT to_jsonb(t)::text FROM drive_audit_alarms t WHERE created_by=$1",
            user,
        ),
        (
            "other_admin",
            "SELECT to_jsonb(t)::text FROM admin_audit_log t WHERE user_id=$1",
            user,
        ),
        (
            "other_spaces",
            "SELECT to_jsonb(t)::text FROM drive_spaces t WHERE owner_user_id=$1",
            user,
        ),
        (
            "other_claims",
            "SELECT to_jsonb(t)::text FROM drive_upload_claims t WHERE user_id=$1",
            user,
        ),
        (
            "other_grants",
            "SELECT to_jsonb(t)::text FROM drive_export_grants t WHERE grantee=$1",
            user,
        ),
        (
            "other_authorizations",
            "SELECT to_jsonb(t)::text FROM drive_upload_authorizations t WHERE user_id=$1",
            user,
        ),
    ] {
        rows[name] = json!(c.query(sql, &[&args]).await?.iter().map(|r| serde_json::from_str::<Value>(&r.get::<_, String>(0))).collect::<Result<Vec<_>, _>>()?);
    }
    let locks = c
        .query(
            "SELECT to_jsonb(t)::text FROM drive_file_locks t WHERE space_id=$1 ORDER BY node_id",
            &[&s.space],
        )
        .await?;
    if !locks.is_empty() {
        rows["file_locks"] = json!(locks
            .iter()
            .map(|r| serde_json::from_str::<Value>(&r.get::<_, String>(0)))
            .collect::<Result<Vec<_>, _>>()?);
    }
    let chunks = c.query("SELECT to_jsonb(ch)::text,ch.ref_count=(SELECT count(*) FROM drive_version_chunks vc WHERE vc.scope_key=ch.scope_key AND vc.chunk_sha256=ch.sha256) FROM drive_chunks ch WHERE EXISTS(SELECT 1 FROM drive_version_chunks vc JOIN drive_file_versions v ON v.id=vc.version_id WHERE v.space_id=$1 AND vc.scope_key=ch.scope_key AND vc.chunk_sha256=ch.sha256) ORDER BY scope_key,sha256", &[&s.space]).await?;
    if chunks.iter().any(|r| !r.get::<_, bool>(1)) {
        return Err("chunk refcount invariant".into());
    }
    rows["chunks"] = json!(chunks
        .iter()
        .map(|r| serde_json::from_str::<Value>(&r.get::<_, String>(0)))
        .collect::<Result<Vec<_>, _>>()?);
    let invalid: i64 = c
        .query_one(
            "SELECT count(*) FROM verify_drive_audit_chain($1) WHERE NOT valid",
            &[&s.space],
        )
        .await?
        .get(0);
    if invalid != 0 {
        return Err("broken Drive audit chain".into());
    }
    let core_invalid: i64 = c
        .query_one(
            "SELECT count(*) FROM admin_audit_log t CROSS JOIN LATERAL verify_audit_chain(t.id,t.id) v WHERE t.user_id=$1 AND NOT v.valid",
            &[&s.account.user],
        )
        .await?
        .get(0);
    if core_invalid != 0 {
        return Err("broken core audit chain".into());
    }
    Ok(rows)
}
