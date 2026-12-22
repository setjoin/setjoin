//! Independent expected results for the current user's optional migration receipt.
use super::{admin, check, fixture, BoxError};
use serde_json::{json, Value};
use tokio_postgres::Client;

const ENDPOINT: &str = "/auth/me/migration";

pub(super) fn request(label: &str, foreign: i64) -> (&'static str, String) {
    let query = match label {
        "duplicate" => "projection=latest&projection=latest".into(),
        "combined" => format!("projection=latest&user_id={foreign}"),
        "alias" => "Projection=latest".into(),
        _ => "projection=latest".into(),
    };
    let method = if label == "head" { "HEAD" } else { "GET" };
    (method, format!("{ENDPOINT}?{query}"))
}

pub(super) async fn arrange(
    c: &Client,
    a: &fixture::Account,
    b: &fixture::Account,
    label: &str,
    ids: &[(i64, &str)],
) -> Result<(), BoxError> {
    let newest = ids[2].0;
    match label {
        "foreign-only" => {
            c.execute("DELETE FROM migration_jobs WHERE user_id=$1", &[&a.user])
                .await?;
        }
        "same-domain" | "foreign-active" => {
            if label == "same-domain" {
                c.execute(
                    "UPDATE users SET domain_id=$1 WHERE id=$2",
                    &[&a.domain, &b.user],
                )
                .await?;
                c.execute(
                    "UPDATE mailboxes SET domain_id=$1 WHERE id=$2 AND user_id=$3",
                    &[&a.domain, &b.mailbox, &b.user],
                )
                .await?;
            }
            c.execute("UPDATE migration_jobs SET status='fetching', created_at=now()+interval '1 day' WHERE id=$1 AND user_id=$2", &[&ids[1].0, &b.user]).await?;
        }
        "pending" | "testing" | "fetching" | "importing" | "paused" => {
            c.execute(
                "UPDATE migration_jobs SET status=$1 WHERE id=$2 AND user_id=$3",
                &[&label, &ids[0].0, &a.user],
            )
            .await?;
        }
        "tie" => {
            c.execute(
                "UPDATE migration_jobs SET created_at='2026-10-01T10:00:00Z' WHERE user_id=$1",
                &[&a.user],
            )
            .await?;
        }
        "nonpositive" => {
            c.execute(
                "UPDATE migration_jobs SET id=-id WHERE id=$1 AND user_id=$2",
                &[&newest, &a.user],
            )
            .await?;
        }
        "guest" => {
            c.execute("INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status)
                SELECT id,email,'inviter@example.test',$2,'active' FROM users WHERE id=$1",
                &[&a.user,&a.domain]).await?;
        }
        "suspended" => {
            assert_eq!(c.execute("UPDATE mailbox_lifecycle SET access_state='suspended' WHERE mailbox_id=$1 AND EXISTS (SELECT 1 FROM mailboxes m WHERE m.id=$1 AND m.user_id=$2)", &[&a.mailbox, &a.user]).await?,1);
        }
        _ => {}
    }
    let source: Option<String> = match label {
        "canonical" => Some(" vcf | imap | ics | imap ".into()),
        "counts" | "mixed" => Some("imap|ics|vcf".into()),
        "unknown-source" => Some("imap|other".into()),
        "empty-source" => Some("imap||ics".into()),
        "source-case" => Some("IMAP|vcf".into()),
        "long-source" => Some(format!("imap{}|ics", " ".repeat(129))),
        _ => None,
    };
    if let Some(value) = source {
        c.execute(
            "UPDATE migration_jobs SET source_type=$1 WHERE id=$2 AND user_id=$3",
            &[&value, &newest, &a.user],
        )
        .await?;
    }
    let raw = match label {
        "counts" => Some(json!({
            "connector":{"items_done":18,"items_failed":2,"imported":15,"unchanged":1,"current_folder":"must stay private"},
            "ics":{"imported":4,"skipped":1}, "vcf":{"imported":2,"skipped":0},
            "thread_reconcile":{"remaining":5}
        })),
        "mixed" => Some(json!({
            "connector":{"items_done":9_007_199_254_740_992_u64,"items_failed":"7","imported":0},
            "ics":{"imported":-1,"skipped":0.5},
            "vcf":{"imported":9_007_199_254_740_991_u64,"skipped":{"nested":3}}
        })),
        "non-object" => Some(json!([1, null, "private"])),
        "empty-progress" => Some(json!({})),
        _ => None,
    };
    if let Some(value) = raw {
        c.execute(
            "UPDATE migration_jobs SET progress=$1::text::jsonb WHERE id=$2 AND user_id=$3",
            &[&value.to_string(), &newest, &a.user],
        )
        .await?;
    }
    Ok(())
}

pub(super) async fn restore(
    c: &Client,
    a: &fixture::Account,
    b: &fixture::Account,
    label: &str,
) -> Result<(), BoxError> {
    match label {
        "guest" => {
            c.execute(
                "DELETE FROM guest_accounts WHERE user_id=$1 AND host_domain_id=$2",
                &[&a.user, &a.domain],
            )
            .await?;
        }
        "same-domain" => {
            c.execute(
                "UPDATE users SET domain_id=$1 WHERE id=$2",
                &[&b.domain, &b.user],
            )
            .await?;
            c.execute(
                "UPDATE mailboxes SET domain_id=$1 WHERE id=$2 AND user_id=$3",
                &[&b.domain, &b.mailbox, &b.user],
            )
            .await?;
        }
        "suspended" => {
            c.execute("UPDATE mailbox_lifecycle SET access_state='active' WHERE mailbox_id=$1 AND EXISTS (SELECT 1 FROM mailboxes m WHERE m.id=$1 AND m.user_id=$2)",&[&a.mailbox,&a.user]).await?;
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn check(
    reply: &admin::Reply,
    label: &str,
    ids: &[(i64, &str)],
) -> Result<(), BoxError> {
    if label == "head" {
        assert_eq!(reply.status, 200);
        assert!(reply.bytes.is_empty());
        check::header(&reply.headers, "content-type", Some("application/json"))?;
        check::api_headers(&reply.headers, admin::REQUEST, &[])?;
        return Ok(());
    }
    if matches!(label, "empty" | "foreign-only") {
        return reply.expect(200, &json!({"projection":"latest","status":"none"}));
    }
    let (id, status) = match label {
        "pending" | "testing" | "fetching" | "importing" | "paused" => (ids[0].0, label),
        _ => (ids[2].0, "completed"),
    };
    let sources = match label {
        "counts" | "canonical" | "mixed" => json!(["imap", "ics", "vcf"]),
        "unknown-source" | "empty-source" | "source-case" | "long-source" => json!([]),
        _ => json!(["imap"]),
    };
    let progress = match label {
        "counts" => json!({
            "connector":{"items_done":18,"items_failed":2,"imported":15},
            "ics":{"imported":4,"skipped":1},
            "vcf":{"imported":2,"skipped":0}
        }),
        "mixed" => json!({"connector":{"imported":0},"vcf":{"imported":9_007_199_254_740_991_u64}}),
        _ => json!({}),
    };
    reply.expect(200,&json!({"projection":"latest","status":status,"id":id.to_string(),"sources":sources,"progress":progress}))
}
