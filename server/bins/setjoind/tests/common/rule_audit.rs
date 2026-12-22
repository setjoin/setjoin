//! Independent Family 9 metadata oracle for #754 story 27 (2026-12-22).
//! The refusal target is a console operation. No item has been authorized.
use super::BoxError;
use serde_json::{json, Value};
use tokio_postgres::Client;

// Static contract examples, independent of the adapter's classification.
// The integration test checks these against the complete admin registration set.
pub const ADMIN: &[(&str, &str, &str, &str)] = &[
    ("GET", "/admin/rules", "rule", "list"),
    ("POST", "/admin/rules", "rule", "create"),
    ("GET", "/admin/rules/{id}", "rule", "read"),
    ("PUT", "/admin/rules/{id}", "rule", "update"),
    ("DELETE", "/admin/rules/{id}", "rule", "delete"),
    ("PATCH", "/admin/rules/{id}", "rule", "forwarding_update"),
    ("POST", "/admin/rules/replay", "transport_policy", "replay"),
    ("POST", "/admin/dlp/replay", "dlp_policy", "replay"),
    ("GET", "/admin/rule-templates", "rule_template", "list"),
    ("POST", "/admin/rule-templates", "rule_template", "create"),
    ("GET", "/admin/rule-templates/{id}", "rule_template", "read"),
    (
        "PUT",
        "/admin/rule-templates/{id}",
        "rule_template",
        "update",
    ),
    (
        "DELETE",
        "/admin/rule-templates/{id}",
        "rule_template",
        "delete",
    ),
    (
        "GET",
        "/admin/rule-templates/{id}/resolve",
        "rule_template",
        "resolve",
    ),
    (
        "GET",
        "/admin/rule-templates/{id}/visibility",
        "rule_template",
        "visibility_read",
    ),
    (
        "POST",
        "/admin/rule-templates/{id}/visibility",
        "rule_template",
        "visibility_set",
    ),
];

pub fn denied(actor: i64, surface: &str, operation: &str) -> Value {
    json!({
        "user_id": null, "action": "console.denied", "target_type": "console", "target_id": null,
        "before_state": {"actor_id": actor, "surface": surface, "operation": operation},
        "after_state": null, "ip": null, "notes": null
    })
}

pub fn access(actor: i64, action: &str) -> Value {
    json!({
        "user_id": actor, "action": action, "target_type": "mail_policy", "target_id": null,
        "before_state": null, "after_state": null, "ip": "127.0.0.1", "notes": null
    })
}

pub struct Window {
    pub last: i64,
    start: String,
}

impl Window {
    pub async fn open(db: &Client) -> Result<Self, BoxError> {
        let row = db
            .query_one(
                "SELECT COALESCE(max(id), 0), clock_timestamp()::text FROM public.admin_audit_log",
                &[],
            )
            .await?;
        Ok(Self {
            last: row.get(0),
            start: row.get(1),
        })
    }

    // Inspect the entire interval. An actor or action filter could hide an
    // unexpected success, including the old system events with a NULL user.
    pub async fn check(&self, db: &Client, expected: &[Value]) -> Result<(), BoxError> {
        let rows = db
            .query(
                "SELECT id, occurred_at BETWEEN $2::text::timestamptz AND clock_timestamp(),
                        checksum IS NOT NULL, before_state IS NULL, after_state IS NULL,
                        (to_jsonb(a) - 'id' - 'occurred_at' - 'checksum')::text
                   FROM public.admin_audit_log a WHERE id > $1 ORDER BY id",
                &[&self.last, &self.start],
            )
            .await?;
        if rows.len() != expected.len() {
            return Err(format!(
                "expected {} rule events, got {}",
                expected.len(),
                rows.len()
            )
            .into());
        }
        let mut prior = self.last;
        for (row, wanted) in rows.iter().zip(expected) {
            let id: i64 = row.get(0);
            if id <= prior
                || !row.get::<_, bool>(1)
                || !row.get::<_, bool>(2)
                || row.get::<_, bool>(3) != wanted["before_state"].is_null()
                || row.get::<_, bool>(4) != wanted["after_state"].is_null()
            {
                return Err("unexpected rule audit order, time, checksum or SQL NULL".into());
            }
            prior = id;
            let actual = serde_json::from_str(row.get::<_, &str>(5))?;
            setjoin_conformance::check::same("rule audit", wanted, &actual)?;
        }
        if !expected.is_empty() {
            let verified = db
                .query_one(
                    "SELECT count(*), bool_and(valid IS TRUE)
                       FROM public.verify_audit_chain($1::bigint + 1, $2)",
                    &[&self.last, &prior],
                )
                .await?;
            if verified.get::<_, i64>(0) != i64::try_from(expected.len())?
                || !verified.get::<_, bool>(1)
            {
                return Err("invalid chain for rule audit interval".into());
            }
        }
        Ok(())
    }
}

// Only remove this disposable fixture's newly recorded rows. During RED the
// legacy denial has no numeric actor. Never select historical rows by name.
pub async fn remove(
    db: &mut Client,
    after: i64,
    actors: &[i64],
    legacy_actor: &str,
) -> Result<(), BoxError> {
    let tx = db.transaction().await?;
    tx.batch_execute("SET LOCAL session_replication_role=replica")
        .await?;
    tx.execute(
        "DELETE FROM public.admin_audit_log a
         WHERE id > $1 AND (user_id = ANY($2::bigint[]) OR (
             action = 'console.denied' AND target_type = 'console' AND user_id IS NULL
             AND (EXISTS (SELECT FROM unnest($2::bigint[]) AS u(uid)
                          WHERE a.before_state->'actor_id' = to_jsonb(u.uid))
                  OR (before_state->>'actor' = $3 AND notes = before_state->>'target'
                      AND (notes LIKE '/admin/rules%' OR notes LIKE '/admin/rule-templates%'
                           OR notes = '/admin/dlp/replay')))))",
        &[&after, &actors, &legacy_actor],
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
