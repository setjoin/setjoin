use super::*;
use sha2::{Digest, Sha256};

impl Step<'_> {
    pub(super) fn messages(&self, reply: &Reply<'_>, e: &mut Effects) -> Result<()> {
        let case = self.spec.case;
        let status = self.spec.http.ok_or("missing message route")?.status;
        let a = &self.fx.a;
        match case {
            "focus-success" | "focus-repeat" | "focus-focused" => {
                let focused = case == "focus-focused";
                self.focus(e, focused)?;
                reply.json(status, &json!({"focused":focused}))
            }
            "focus-cross-tenant" | "unsubscribe-cross-tenant" | "unsubscribe-invalid-id" => {
                reply.problem(status, "message not found")
            }
            "focus-invalid-body" | "focus-body-quirks" | "focus-positional-body" => {
                reply.problem(status, "invalid request body")
            }
            "focus-invalid-id" | "zip-invalid-id" => reply.problem(status, "invalid message id"),
            "download-cross-tenant" | "download-no-blob" => {
                reply.problem(status, "email not found")
            }
            "download-invalid-id" => reply.problem(status, "invalid email ID"),
            "download-success" | "download-large" => {
                let (filename, expected) = if case == "download-success" {
                    (
                        "Q3_report__draft_final.eml",
                        b"JMAP2 attachment body\n".to_vec(),
                    )
                } else {
                    ("message.eml", cases::large_bytes())
                };
                reply.framed(
                    status,
                    "message/rfc822",
                    &[(
                        "content-disposition",
                        &format!("attachment; filename=\"{filename}\""),
                    )],
                )?;
                if reply.bytes != expected {
                    return Err("message download bytes differ".into());
                }
                Ok(())
            }
            "zip-cross-tenant" | "zip-none" => reply.problem(status, "no attachments"),
            "zip-success" | "zip-large" => {
                reply.framed(
                    status,
                    "application/zip",
                    &[(
                        "content-disposition",
                        "attachment; filename=\"Re__Q3_report___plan-attachments.zip\"",
                    )],
                )?;
                let listing = zip_listing(reply.bytes)?;
                let entries = zip_entries(case == "zip-large");
                check::same(
                    "ZIP",
                    &json!({"entries":entries}),
                    &serde_json::from_str(&listing)?,
                )?;
                Ok(())
            }
            "unsubscribe-no-header" => {
                reply.problem(status, "no unsubscribe URL available for this message")
            }
            "unsubscribe-bad-header" => reply.problem(status, "invalid List-Unsubscribe header"),
            "unsubscribe-private-url" => reply.problem(status, "unsubscribe URL is not allowed"),
            "unsubscribe-mailto" | "unsubscribe-audit-full" | "unsubscribe-post-failed" => {
                // Even if the outbound request fails the blocked-sender row
                // and audit are local. The recipient is never double-blocked.
                let key = json!({"user_id":a.user,"action":"unsubscribe_newsletter","target_type":"message","target_id":a.inbox_only});
                let row = e.allocated("admin_audit_log", key.clone())?;
                let stamp = e.stamp(&row["occurred_at"])?;
                let mut fields = key;
                fields["occurred_at"] = stamp.clone();
                fields["notes"] = json!("List-Unsubscribe POST");
                // Scope::finish recomputes audit checksums over the raw rows.
                fields["checksum"] = row["checksum"].clone();
                e.insert("admin_audit_log", json!({"id":generated_id(&row)?}), fields)?;
                if self.turn == 0 {
                    e.insert("user_sender_list",json!({"user_id":a.user,"sender":"news@news.example","list_type":"blocked"}),
                        json!({"added_at":stamp}))?;
                }
                reply.json(status, &json!({"status":"unsubscribed"}))
            }
            _ => Err(format!("unknown message action {case}").into()),
        }
    }

    fn focus(&self, e: &mut Effects, focused: bool) -> Result<()> {
        let a = &self.fx.a;
        let m = a.mailbox;
        let id = a.inbox_only;
        let other = generated_id(&e.original("tags", json!({"mailbox_id":m,"name":"Other"}))?)?;
        let key = json!({"user_id":a.user,"sender":"sender@oracle.example"});
        let stamp = e.stamp(&e.committed("focus_sender_overrides", key.clone())?["updated_at"])?;
        if self.turn == 0 {
            e.insert(
                "focus_sender_overrides",
                key,
                json!({"focused":focused,"updated_at":stamp}),
            )?;
            if !focused {
                Membership::new(m, id, other).add(e, &stamp, false, "user")?;
            }
        } else {
            e.patch("focus_sender_overrides", key, json!({"updated_at":stamp}))?;
        }
        self.email_change(e, id, "updated", other)?;
        Ok(())
    }
}

/// Verify extraction, CRC, file order, duplicate handling, compression and
/// payload digests. The intentionally missing object becomes an empty entry.
fn zip_entries(large: bool) -> Vec<Value> {
    let entry = |name: &str, body: &[u8]| json!({"name":name,"size":body.len(),"method":8,"sha256":format!("{:x}",Sha256::digest(body))});
    let fixture = b"JMAP2 attachment body\n";
    let mut entries = vec![
        entry("report.pdf", fixture),
        entry("report-2.pdf", fixture),
        entry(".._evil_name.txt", fixture),
        entry("gone.bin", b""),
        entry("attachment", fixture),
        entry("attachment-2", fixture),
    ];
    if large {
        let bytes = cases::large_bytes();
        entries.extend([entry("big.bin", &bytes), entry("big-2.bin", &bytes)]);
    }
    entries
}
