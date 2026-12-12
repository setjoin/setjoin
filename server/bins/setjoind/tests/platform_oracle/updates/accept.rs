//! A successful acceptance links one original quarantine item to one message,
//! its mailbox, attachment and memberships. No other mailbox may change.
use super::*;
const INCIDENT: &str = "45500000-0000-4000-8000-000000000051";
const SESSION: &str = "45500000-0000-4000-8000-000000000052";
const ARTIFACT: &str = "45500000-0000-4000-8000-000000000053";
const QUARANTINE: &str = "mail_recovery_quarantine_artifacts";
const LEDGER: &str = "mail_recovery_ledger";
const MESSAGE: &str = "<plat2b-recovered@example.test>";
const RECEIVED: &str = "2026-10-02T10:00:00+00:00";

pub(super) fn check_messages(snapshot: &Value) -> Result<(), BoxError> {
    for row in snapshot["messages"]
        .as_array()
        .ok_or("missing recovery messages")?
    {
        for field in [
            "reply_parent_id",
            "reply_parent_received_at",
            "submission_handed_off",
        ] {
            if row.get(field) != Some(&Value::Null) {
                return Err(
                    format!("missing or non-null messages.{field} in recovery effects").into(),
                );
            }
        }
    }
    Ok(())
}

fn increment(row: &mut Value, key: &str, amount: i64) -> Result<i64, BoxError> {
    let old = row[key]
        .as_i64()
        .ok_or_else(|| format!("missing numeric {key}"))?;
    row[key] = json!(old + amount);
    Ok(old)
}

fn push(state: &mut Value, table: &str, row: Value) -> Result<(), BoxError> {
    state[table]
        .as_array_mut()
        .ok_or_else(|| format!("{table} snapshot"))?
        .push(row);
    Ok(())
}

impl Attempt<'_> {
    pub(super) async fn accept(
        &self,
        state: &mut Value,
        effects: &mut Effects,
    ) -> Result<(), BoxError> {
        effects.commands.push("mail_recovery_artifact_ingest");
        let mailbox = self.other.mailbox;
        if self.repeat {
            let prior = check::row_mut(&mut state["messages"], "message_id", &json!(MESSAGE))?;
            return self.write_result(200,&json!({"id":ARTIFACT,"status":"accepted","messageId":prior["id"].to_string(),"replayed":true}));
        }

        let message = append_id(state, self.after, "messages")?;
        if message["mailbox_id"] != mailbox || message["message_id"] != MESSAGE {
            return Err("recovered message belongs to the wrong mailbox or MIME input".into());
        }
        let message_id = message["id"].as_i64().ok_or("recovered message id")?;
        let attachment = append_id(state, self.after, "message_attachments")?;
        let label = append_id(state, self.after, "tags")?;
        let label_id = label["id"].as_i64().ok_or("missing recovery label")?;
        let created = self.window.timestamp(&label["created_at"]).await?;
        let transaction_time = created
            .as_str()
            .ok_or("tag creation timestamp")?
            .parse::<jiff::Timestamp>()?;
        let validity = transaction_time.as_second()
            + i64::from(transaction_time.subsec_nanosecond() >= 500_000_000);
        let terminal = self
            .window
            .timestamp(&self.after[QUARANTINE][0]["terminal_at"])
            .await?;
        let q = check::row_mut(&mut state[QUARANTINE], "id", &json!(ARTIFACT))?;
        q["status"] = json!("accepted");
        q["terminal_at"] = terminal.clone();
        let hash = "e5".repeat(32);
        let artifact = "d5".repeat(32);
        push(
            state,
            LEDGER,
            json!({
                "quarantine_id":ARTIFACT,"incident_id":INCIDENT,"mailbox_id":mailbox,
                "artifact_identity":format!("\\x{artifact}"),"outcome":"accepted",
                "recovered_message_id":message_id,"recovered_received_at":RECEIVED,"recorded_at":terminal
            }),
        )?;

        let owner = check::row_mut(&mut state["mailboxes"], "id", &json!(mailbox))?;
        let email_state = increment(owner, "jmap_email_state", 1)? + 1;
        increment(owner, "jmap_tag_state", 1)?;
        let modseq = email_state + 1;
        let inbox = check::row_mut(&mut state["tags"], "id", &json!(self.other.inbox))?;
        // The message and the Inbox membership each claim a UID.
        let uid = increment(inbox, "imap_uid_next", 2)?;
        for field in ["total_count", "unread_count", "jmap_state"] {
            increment(inbox, field, 1)?;
        }
        increment(inbox, "size_bytes", 123)?;
        inbox["imap_modseq"] =
            json!(modseq.max(inbox["imap_modseq"].as_i64().ok_or("inbox modseq")?));
        inbox["updated_at"] = created.clone();
        push(
            state,
            "jmap_changes_journal",
            json!({
                "mailbox_id":mailbox,"datatype":"email","state_seq":email_state,
                "entity_id":message_id,"op":"created","collection_id":self.other.inbox,
                "resource_uid":null,"imap_uid":uid,"created_at":created
            }),
        )?;
        push(
            state,
            "tags",
            json!({
                "id":label_id,"mailbox_id":mailbox,"parent_id":null,"name":"Recovered from device",
                "color":"#b45309","icon":"history","sort_order":900,"tag_type":"user","exclusive_group":null,
                "is_default":false,"total_count":1,"unread_count":1,"size_bytes":123,
                "imap_expose":true,"imap_name":"Recovered from device","imap_uid_validity":validity,
                "imap_uid_next":2,"imap_modseq":modseq,"jmap_state":1,"created_at":created,"updated_at":created
            }),
        )?;
        for (tag, primary, member_uid) in [(self.other.inbox, true, uid + 1), (label_id, false, 1)]
        {
            push(
                state,
                "message_tags",
                json!({
                    "tag_id":tag,"message_id":message_id,"received_at":RECEIVED,"added_at":created,
                    "added_by":"recovery","is_primary":primary,"snooze_until":null,"scheduled_at":null,
                    "imap_uid":member_uid,"imap_modseq":modseq
                }),
            )?;
            push(
                state,
                "imap_membership_uid_ledger",
                json!({
                    "tag_id":tag,"message_id":message_id,"received_at":RECEIVED,"active":true,
                    "allocated_at":created,"retired_at":null,"retired_modseq":null,"imap_uid":member_uid
                }),
            )?;
        }
        let provenance = json!({
            "incidentId":INCIDENT,"artifactIdentity":artifact,"sourceTimeline":"2",
            "sourceBootEpoch":SESSION,"deviceId":SESSION,"authenticationResultsPreserved":false
        });
        let mut restored = json!({
            "id":message_id,"mailbox_id":mailbox,"folder_id":self.other.inbox,"message_id":MESSAGE,
            "subject":"Recovered fixture","from_addr":"sender@example.test",
            "to_addrs":["recipient@example.test"],"cc_addrs":[],"bcc_addrs":[],
            "body_text":"Oracle body","body_html":"","body_tsv":"'body':2 'oracle':1",
            "subject_tsv":"'fixture':2 'recovered':1","from_tsv":"'sender@example.test':1",
            "size_bytes":123,"has_attachments":true,"categories":[],
            "thread_id":"plat2b-recovered@example.test","imap_uid":uid,"imap_modseq":modseq,
            "spam_headers":{"recoveryProvenance":provenance},"raw_ref":"c5".repeat(32),
            "received_at":RECEIVED,"priority":0,"is_first_time":true,
            "is_read":false,"is_flagged":false,"is_answered":false,"is_draft":false,
            "is_deleted":false,"held":false,"read_receipt_requested":false,"delivery_receipt_requested":false,
            "is_external":false,"is_name_spoof":false
        });
        for field in [
            "from_name",
            "reply_to",
            "in_reply_to",
            "references_hdr",
            "spam_score",
            "spf_result",
            "dkim_result",
            "dmarc_result",
            "sent_at",
            "dkim_selector",
            "dkim_domain",
            "crypto_type",
            "sensitivity",
            "vote_options",
            "scheduled_at",
            "deleted_at",
            "pinned_at",
            "vote_response",
            "sender_display_name",
            "list_unsubscribe",
            "list_id",
            "flag_due_at",
            "flag_reminder_at",
            "smime_status",
            "smime_signer_email",
            "smime_signer_cn",
            "smime_issuer_cn",
            "reply_parent_id",
            "reply_parent_received_at",
            "submission_handed_off",
        ] {
            restored[field] = Value::Null;
        }
        push(state, "messages", restored)?;
        push(
            state,
            "message_attachments",
            json!({
                "id":attachment["id"],"message_id":message_id,"received_at":RECEIVED,"blob_sha256":hash,
                "filename":"fixture.txt","content_id":null,"content_type":"application/octet-stream",
                "disposition":"attachment","size_bytes":4
            }),
        )?;
        push(
            state,
            "blobs",
            json!({"sha256":hash,"minio_ref":hash,"size_bytes":4,
            "content_type":"application/octet-stream","created_at":created}),
        )?;
        let mut audit = admin::audit(
            self.actor.user,
            "mail_recovery_artifact_accept",
            "mail_recovery_artifact",
            message_id,
        );
        let request: Value = serde_json::from_str(self.body)?;
        audit["after_state"] = json!({
            "incidentId":INCIDENT,"quarantineId":ARTIFACT,"mailboxId":mailbox.to_string(),
            "artifactIdentity":artifact,"blobCount":1,"resolution":request["resolution"],"reason":request["reason"]
        });
        effects.audit.push(audit);
        effects.notify.push(event(
            "mail_recovery_incident_changed",
            json!({
                "incident_id":INCIDENT,"status":"accepted","message_id":message_id
            }),
        ));
        effects.notify.push(event(
            &format!("tag:{mailbox}"),
            json!({
                "event":"state_change","tag_id":self.other.inbox,"state":email_state
            }),
        ));
        effects
            .notify
            .push(event("sync", format!("mailbox:{mailbox}:0:Email")));
        self.write_result(
            200,
            &json!({
                "id":ARTIFACT,"status":"accepted","messageId":message_id.to_string(),
                "receivedAt":RECEIVED,"replayed":false
            }),
        )
    }
}
