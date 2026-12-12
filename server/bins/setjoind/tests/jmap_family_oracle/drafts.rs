use super::*;

const ID: &str = "11111111-1111-4111-8111-111111111111";
const RECEIVED: &str = "2026-11-01T00:00:00+00:00";

impl<'a> Call<'a> {
    pub(super) fn draft(&self, e: &Effects) -> Result<Value> {
        let m = self.fx.seeds[0];
        let draft = e.original(
            "mail_draft_collaboration",
            json!({"mailbox_id":m,"draft_session_id":ID}),
        )?;
        let text = |key: &str| draft[key].as_i64().unwrap().to_string();
        Ok(
            json!({"id":ID,"messageId":text("message_id"),"receivedAt":draft["received_at"],"contentRevision":text("content_revision"),
            "leaseEpoch":text("lease_epoch"),"leaseHolderUserId":text("lease_holder_user_id"),"leaseExpiresAt":draft["lease_expires_at"],
            "finalSenderAddress":e.mailbox(m)?["email"],"generation":text("generation"),"state":"active","updatedAt":draft["updated_at"]}),
        )
    }

    pub(super) fn drafts(&self, e: &mut Effects) -> Result<Answer<'a>> {
        if self.case.kind == "invalid-input" {
            return self.invalid(match self.method {
                "MailDraft/get" => "ids must contain non-zero UUIDs",
                "MailDraft/open" => "operationId, messageId and receivedAt are required",
                "MailDraft/lease" => "invalid shared draft lease tuple",
                "MailDraft/save" => "invalid shared draft revision tuple",
                "MailDraft/replace" => "draft must be an object",
                "MailComment/get" => "limit must be 1..100",
                "MailComment/set" => "operationId must be a non-zero UUID",
                _ => return Err("missing argument rule".into()),
            });
        }
        let s = &self.fx.seeds;
        let m = s[0];
        let account = m.to_string();
        let state = e.mailbox(m)?["jmap_mailwork_state"].to_string();
        let missing = self.case.kind == "not-found";
        let user = self.fx.a.user;
        match self.method {
            "MailDraft/get" => {
                let (list, not_found) = if missing {
                    (json!([]), self.args["ids"].clone())
                } else {
                    (json!([self.draft(e)?]), json!([]))
                };
                self.ok(json!({"accountId":account,"state":state,"list":list,"notFound":not_found}))
            }
            "MailComment/get" => {
                let list = if missing {
                    json!([])
                } else {
                    let comment =
                        e.original("mail_thread_comments", json!({"mailbox_id":m,"id":ID}))?;
                    json!([{"kind":"comment","id":ID,"threadId":"comment-thread-1","authorUserId":user.to_string(),
                        "authorDisplay":"Author","body":"Private note","edited":false,"tombstoned":false,
                        "createdAt":comment["created_at"],"mentions":[]}])
                };
                self.ok(json!({"accountId":account,"state":state,"threadId":self.args["threadId"],"list":list,"hasMore":false}))
            }
            "MailDraft/open" | "MailDraft/lease" | "MailDraft/save" | "MailDraft/replace" => {
                self.update_draft(e)
            }
            "MailComment/set" => self.thread_event(e, true),
            _ => Err("unknown shared draft call".into()),
        }
    }

    fn update_draft(&self, e: &mut Effects) -> Result<Answer<'a>> {
        let s = &self.fx.seeds;
        let m = s[0];
        let actor = self.fx.a.user;
        let open = self.method == "MailDraft/open";
        let lease = self.method == "MailDraft/lease";
        let handoff = lease && self.args["action"] == "handoff";
        let save = self.method == "MailDraft/save";
        let replace = self.method == "MailDraft/replace";
        let row = e.committed(
            "mail_draft_collaboration",
            json!({"mailbox_id":m,"last_operation_id":self.args["operationId"]}),
        )?;
        let id = if open {
            uuid(&row["draft_session_id"])?
        } else {
            ID
        };
        let stamp = e.stamp(&row["updated_at"])?;
        let expires = &row["lease_expires_at"];
        if instant(expires)?.as_microsecond() != instant(&stamp)?.as_microsecond() + 120_000_000 {
            return Err("expected a two-minute draft lease".into());
        }
        let holder = if handoff { self.fx.f.user } else { actor };
        let epoch = if handoff { 2 } else { 1 };
        let revision = if save || replace { 2 } else { 1 };
        let key = json!({"mailbox_id":m,"draft_session_id":id});
        let (message, received) = if replace {
            self.replacement(e)?
        } else {
            (s[1], json!(RECEIVED))
        };
        let sender = &e.mailbox(m)?["email"];
        let fields = json!({"lease_epoch":epoch,"lease_holder_user_id":holder,"lease_expires_at":expires,
            "message_id":message,"received_at":received,"last_operation_id":self.args["operationId"],"updated_at":stamp,
            "generation":if open{1}else{2},"content_revision":revision,"state":"active","final_sender_address":sender});
        if open {
            e.insert("mail_draft_collaboration", key, fields)?;
        } else {
            e.patch("mail_draft_collaboration", key, fields)?;
        }
        if !lease {
            let (content, attachment) = if save {
                (
                    self.args["contentDigest"].as_str().unwrap().to_owned(),
                    self.args["attachmentDigest"].as_str().unwrap().to_owned(),
                )
            } else {
                let message =
                    effects::one(&e.wanted, "messages", &json!({"mailbox_id":m,"id":message}))?;
                (content_digest(message), sha("empty"))
            };
            e.insert(
                "mail_draft_revisions",
                json!({"draft_session_id":id,"revision":revision}),
                json!({"message_id":message,"received_at":received,"editor_user_id":actor,"accepted_at":stamp,
                    "content_digest":content,"attachment_digest":attachment}),
            )?;
        }
        let state = e.work_state(m, "draft", id, "updated", &stamp)?;
        let mut result = json!({"accountId":m.to_string(),"id":id,"contentRevision":revision.to_string(),"leaseEpoch":epoch.to_string(),
            "leaseExpiresAt":expires,"state":state,"replayed":false});
        if open || lease {
            result["leaseHolderUserId"] = json!(holder.to_string());
        }
        if open {
            result["finalSenderAddress"] = sender.clone();
        }
        if !lease {
            result["messageId"] = json!(message.to_string());
            result["receivedAt"] = received;
        }
        let kind = if open {
            "draft_acquire"
        } else if handoff {
            "draft_handoff"
        } else if lease {
            "draft_renew"
        } else {
            "draft_save"
        };
        self.operation(e, kind, &stamp, result)
    }
}

// Draft revisions hash the eight content fields as PostgreSQL jsonb text.
// These fixture messages have no recipients or attachments.
fn content_digest(message: &Value) -> String {
    let text = format!(
        r#"{{"cc": [], "to": [], "bcc": [], "from": {}, "html": {}, "text": {}, "rawRef": {}, "subject": {}}}"#,
        message["from_addr"],
        message["body_html"],
        message["body_text"],
        message["raw_ref"],
        message["subject"]
    );
    sha(&text)
}

impl Call<'_> {
    fn replacement(&self, e: &mut Effects) -> Result<(i64, Value)> {
        let s = &self.fx.seeds;
        let (m, original, folder) = (s[0], s[1], s[2]);
        let prior = e.delete(
            "messages",
            json!({"mailbox_id":m,"id":original,"is_draft":true}),
        )?;
        let new = e.allocated(
            "messages",
            json!({"mailbox_id":m,"folder_id":folder,"is_draft":true}),
        )?;
        let id = generated_id(&new)?;
        let stamp = e.stamp(&new["received_at"])?;
        let message = new["message_id"].as_str().ok_or("missing RFC message ID")?;
        let root = message
            .strip_prefix('<')
            .and_then(|s| s.strip_suffix('>'))
            .ok_or("invalid RFC message ID")?;
        uuid(&json!(root
            .strip_suffix("@mailserver")
            .ok_or("invalid message domain")?))?;
        let author = prior["from_addr"].as_str().ok_or("missing sender")?;
        let date = instant(&stamp)?.strftime("%a, %d %b %Y %H:%M:%S +0000");
        let raw = format!("Message-ID: {message}\r\nFrom: {author}\r\nTo: \r\nSubject: After replace\r\nDate: {date}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nafter body");
        let tag = json!({"mailbox_id":m,"id":folder,"name":"Drafts"});
        let state = e.bump("mailboxes", json!({"id":m}), "jmap_email_state", 1)?;
        let modseq = state + 1;
        // The compose path allocates the message UID, then its membership.
        let next = e.bump("tags", tag.clone(), "imap_uid_next", 2)?;
        let uid = next - 2;
        let membership = next - 1;
        e.patch(
            "tags",
            tag.clone(),
            json!({"updated_at":stamp,"imap_modseq":modseq}),
        )?;
        for counter in ["total_count", "unread_count", "jmap_state"] {
            e.bump("tags", tag.clone(), counter, 1)?;
        }
        e.bump("tags", tag, "size_bytes", raw.len() as i64)?;
        e.insert("messages",json!({"mailbox_id":m,"id":id}),json!({
            "message_id":message,"thread_id":root,"folder_id":folder,"subject":"After replace","body_text":"after body",
            "body_tsv":"'after':1 'body':2","subject_tsv":"'after':1 'replace':2","from_tsv":prior["from_tsv"],
            "from_addr":author,"to_addrs":[],"cc_addrs":[],"bcc_addrs":[],"raw_ref":raw,"size_bytes":raw.len(),
            "has_attachments":false,"is_read":false,"is_flagged":false,"is_answered":false,"is_draft":true,"is_deleted":false,
            "categories":[],"imap_uid":uid,"imap_modseq":modseq,"held":false,"sent_at":stamp,"received_at":stamp,
            "priority":0,"read_receipt_requested":false,"delivery_receipt_requested":false,"is_external":false,
            "is_name_spoof":false,"is_first_time":true,"submission_handed_off":false
        }))?;
        e.insert("message_tags",json!({"message_id":id,"tag_id":folder}),
            json!({"received_at":stamp,"added_at":stamp,"added_by":"user","is_primary":true,"imap_uid":membership,"imap_modseq":modseq}))?;
        e.insert(
            "imap_membership_uid_ledger",
            json!({"tag_id":folder,"imap_uid":membership}),
            json!({"message_id":id,"received_at":stamp,"allocated_at":stamp,"active":true}),
        )?;
        for (entity, op, imap_uid) in [
            (id, "created", json!(uid)),
            (original, "destroyed", prior["imap_uid"].clone()),
        ] {
            e.insert(
                "jmap_changes_journal",
                json!({"mailbox_id":m,"state_seq":state,"entity_id":entity,"datatype":"email"}),
                json!({"created_at":stamp,"collection_id":folder,"op":op,"imap_uid":imap_uid}),
            )?;
        }
        e.notify(
            format!("tag:{m}"),
            json!({"event":"state_change","tag_id":null,"state":state}),
        );
        Ok((id, stamp))
    }
}
