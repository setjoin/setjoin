//! Content search and purge with cross-mailbox outcomes and JMAP effects.
use super::*;
use chat_contract::{append, audit};

pub(super) async fn purge_time(
    c: &Client,
    window: &Window,
    user: i64,
) -> Result<Option<Value>, BoxError> {
    let row = c
        .query_opt(
            "SELECT to_jsonb(occurred_at)::text FROM admin_audit_log
             WHERE id>$1 AND user_id=$2 AND action='content_purge'",
            &[&window.last, &user],
        )
        .await?;
    row.map(|r| window.generated(&serde_json::from_str(&r.get::<_, String>(0))?))
        .transpose()
}

impl Call<'_> {
    pub(super) fn content(&mut self) -> Result<Expected, BoxError> {
        let expected = match (self.action, self.label) {
            (
                _,
                "bad-json" | "typed" | "null" | "folded" | "alias" | "identity" | "body-cap"
                | "null-entry" | "null-mailbox" | "nul-malformed" | "probe",
            )
            | ("purge", "invalid") => Expected::error(400, "invalid request"),
            ("search", "invalid") => Expected::error(400, "keywords, fromAddr, or kql required"),
            ("search", "nul") => {
                Expected::error(400, "invalid KQL query: query contains a NUL character")
            }
            ("search", "kql-bad") => {
                Expected::error(400, "invalid KQL query: unexpected end of input")
            }
            ("search", "kql-space") => Expected::error(400, "invalid KQL query: empty query"),
            ("search", "kql-unclosed") => {
                Expected::error(400, "invalid KQL query: unterminated quoted string")
            }
            ("search", "kql-length") => Expected::error(
                400,
                "invalid KQL query: query exceeds maximum length of 4096 characters",
            ),
            ("search", "kql-depth") => Expected::error(
                400,
                "invalid KQL query: query exceeds maximum nesting depth of 32",
            ),
            ("search", "kql-terms") => {
                Expected::error(400, "invalid KQL query: query exceeds maximum of 128 terms")
            }
            ("search", "date-invalid") => Expected::error(400, "invalid search filter"),
            ("search", "null-subject") => Expected::error(500, "search failed"),
            ("search", _) => self.matches()?,
            ("purge", "empty" | "null-ids" | "too-many") => {
                Expected::error(400, "1-500 ids required")
            }
            ("purge", "short-reason" | "unicode-reason") => {
                Expected::error(400, "reason required (min 10 chars)")
            }
            ("purge", "audit-failure" | "query-failure") => Expected::error(500, "purge failed"),
            ("purge", _) => self.purge()?,
            _ => return Err("unhandled content command".into()),
        };
        Ok(expected)
    }

    fn matches(&self) -> Result<Expected, BoxError> {
        // Both fixtures contain two messages with identical subject and
        // sender, inserted oldest first within each account.
        let a = self.f.a;
        let b = self.f.other;
        let indices: &[usize] = match self.label {
            "success" | "from-only" | "empty-mailboxes" | "kql" | "kql-mailbox" => &[3, 2, 1, 0],
            "purged" => &[3, 1],
            "mailboxes" => &[1, 0],
            "from-filter" | "date-from" | "date-to" | "kql-negated" => &[],
            _ => return Err("unknown search fixture".into()),
        };
        let ids = [a.two_labels, a.inbox_only, b.two_labels, b.inbox_only];
        let mut rows = Vec::new();
        for &i in indices {
            let mailbox = &self.before["mailboxes"][i / 2]["email"];
            let index = if self.label == "purged" { i / 2 } else { i };
            let time: jiff::Timestamp = self.before["messages"][index]["received_at"]
                .as_str()
                .ok_or("message timestamp")?
                .parse()?;
            let received = jiff::Timestamp::from_second(time.as_second())?.to_string();
            rows.push(json!({"id":ids[i],"subject":"oracle","from":"oracle@example.test","receivedAt":received,"mailbox":mailbox}));
        }
        Ok(Expected::json(
            200,
            json!({"total":rows.len(),"results":rows}),
        ))
    }

    fn purge(&mut self) -> Result<Expected, BoxError> {
        let a = self.f.a;
        let b = self.f.other;
        let (accounts, held, missing, reason) = match self.label {
            // V001 checks OLD.held. Changing only the mailbox flag after
            // delivery leaves the first existing message unheld.
            "success" | "mailbox-held" => (vec![a, b], 1, 1, "Compliance <purge>"),
            "repeat" => (vec![], 1, 3, "Compliance <purge>"),
            "all-held" => (vec![], 3, 1, "Compliance <purge>"),
            "duplicates" => (vec![a], 1, 1, "Valid reason"),
            "missing" => (vec![], 0, 1, "Valid reason"),
            "negative" => (vec![], 0, 2, "Valid reason"),
            _ => return Err("unknown purge fixture".into()),
        };
        let purged_at = self
            .purged_at
            .clone()
            .ok_or("missing purge audit timestamp")?;
        let mut ids = Vec::new();
        let mut mailboxes = Vec::new();
        for account in accounts {
            ids.push(account.two_labels);
            mailboxes.push(account.mailbox);
            self.destroy(account, &purged_at)?;
        }
        let mut log = audit(Some(a.user), "content_purge", "message", None);
        log["before_state"] = json!({
            "admin_user":"x@test","reason":reason,"deleted_ids":ids,"deleted_count":ids.len(),
            "held_count":held,"not_found_count":missing,"mailbox_ids":mailboxes,"purged_at":purged_at
        });
        let body = json!({"deleted":ids.len(),"held":held,"notFound":missing});
        Ok(Expected::json(200, body).audit(log))
    }

    fn destroy(&mut self, account: &fixture::Account, at: &Value) -> Result<(), BoxError> {
        let id = account.two_labels;
        let mailbox = account.mailbox;
        let messages = self.before["messages"]
            .as_array_mut()
            .ok_or("message list")?;
        let index = messages
            .iter()
            .position(|m| m["id"] == id && m["mailbox_id"] == mailbox)
            .ok_or("purged message absent")?;
        let message = messages.remove(index);
        self.before["message_tags"]
            .as_array_mut()
            .ok_or("message tags")?
            .retain(|row| row["message_id"] != id);
        let owner = check::row_mut(&mut self.before["mailboxes"], "id", &json!(mailbox))?;
        let state = owner["jmap_email_state"].as_i64().ok_or("email state")? + 1;
        owner["jmap_email_state"] = json!(state);
        for tag in [account.inbox, account.label] {
            let row = check::row_mut(&mut self.before["tags"], "id", &json!(tag))?;
            for (key, change) in [
                ("total_count", -1),
                ("unread_count", -1),
                ("size_bytes", -10),
                ("jmap_state", 1),
            ] {
                row[key] = json!(row[key].as_i64().ok_or("tag counter")? + change);
            }
            if tag == account.inbox {
                row["imap_modseq"] = json!(row["imap_modseq"].as_i64().unwrap_or(0).max(state + 1));
            }
        }
        let journal = &mut self.before["journal"];
        append(
            journal,
            json!({
                "mailbox_id":mailbox,"state_seq":state,"entity_id":id,"op":"destroyed","created_at":at,
                "datatype":"email","collection_id":account.inbox,"resource_uid":null,"imap_uid":message["imap_uid"]
            }),
        )?;
        journal
            .as_array_mut()
            .ok_or("journal rows")?
            .sort_by_key(|row| {
                (
                    row["mailbox_id"].as_i64(),
                    row["state_seq"].as_i64(),
                    row["entity_id"].as_i64(),
                )
            });
        self.notifications.push((
            format!("tag:{mailbox}"),
            json!({"event":"state_change","tag_id":null,"state":state}),
        ));
        self.notifications
            .push(("sync".into(), json!(format!("mailbox:{mailbox}:0:Email"))));
        Ok(())
    }
}
