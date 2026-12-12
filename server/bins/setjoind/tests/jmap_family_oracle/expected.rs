use super::*;
use effects::Result;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    Setup,
    First,
    Repeat,
    Socket,
}

pub(super) struct Call<'a> {
    pub fx: &'a Fx,
    pub case: &'a Case,
    pub method: &'a str,
    pub args: &'a Value,
    pub raw_args: &'a str,
    pub step: Step,
}

type Answer<'a> = (&'a str, Value, Option<Value>);

impl<'a> Call<'a> {
    fn fail(&self, kind: &str, status: u16, detail: &str) -> Result<Answer<'a>> {
        Ok(("error", wire::problem(kind, status, detail), None))
    }
    fn ok(&self, fields: Value) -> Result<Answer<'a>> {
        Ok((self.method, fields, None))
    }
    fn invalid(&self, detail: &str) -> Result<Answer<'a>> {
        self.fail("invalidArguments", 400, detail)
    }
    pub(super) fn expected(&self, e: &mut Effects, actual: &Value) -> Result<Answer<'a>> {
        if self.step != Step::Setup {
            match self.case.kind {
                "delegate-insufficient" if self.method == "Calendar/shareSet" => {
                    return self.fail("forbidden", 500, "not authorized for this calendar")
                }
                "delegate-personal" | "delegate-insufficient" => {
                    return self.fail(
                        "forbidden",
                        500,
                        "insufficient delegate permission for this method",
                    )
                }
                "cross-tenant" | "delegate-revoked" => {
                    return self.fail(
                        "accountNotFound",
                        400,
                        "accountId does not match authenticated user",
                    )
                }
                "suspended" => {
                    return self.fail("forbidden", 500, "mailbox access is suspended or detached")
                }
                "entitlement-denied" => {
                    let app = match self.case.family {
                        "calendar" | "calendar_event" => "calendar",
                        "contact_card" | "address_book" => "contacts",
                        "tasks" => "tasks",
                        _ => return Err("missing entitlement rule".into()),
                    };
                    let key = json!({"user_id":self.fx.a.user,"action":"app_blocked"});
                    let row = rows(&e.after, "admin_audit_log")?
                        .iter()
                        .find(|r| {
                            effects::matches(r, &key)
                                && !e.before["admin_audit_log"].as_array().unwrap().contains(r)
                        })
                        .ok_or("missing app denial audit")?
                        .clone();
                    let id = generated_id(&row)?;
                    let checksum = row["checksum"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .ok_or("missing audit checksum")?;
                    e.insert("admin_audit_log",json!({"id":id}),json!({"occurred_at":e.stamp(&row["occurred_at"])?,
                        "user_id":self.fx.a.user,"action":"app_blocked","target_type":"app","notes":app,"checksum":checksum}))?;
                    return self.fail("forbidden", 500, "access to this app is not permitted");
                }
                _ => {}
            }
        }
        if self.case.family == "continuity" {
            return self.continuity(e, actual);
        }
        if self.case.family == "calendar_event" {
            return self.calendar_event(e);
        }
        if matches!(self.case.family, "reminder") {
            return self.reminder(e);
        }
        if matches!(self.case.family, "vendor-mail") {
            return self.vendor(e);
        }
        if matches!(self.case.family, "mail-draft" | "mail_work") {
            return self.collaboration(e);
        }
        if matches!(self.case.family, "tasks") {
            return self.tasks(e);
        }
        if matches!(self.case.family, "contact_card" | "address_book") {
            return self.contacts(e);
        }
        if matches!(self.case.family, "calendar") {
            return self.calendar(e);
        }
        Err(format!("no expectation for {} / {}", self.method, self.case.kind).into())
    }
}

#[path = "calendar.rs"]
mod calendar;
#[path = "calendar_event.rs"]
mod calendar_event;
#[path = "collaboration.rs"]
mod collaboration;
#[path = "contacts.rs"]
mod contacts;
#[path = "continuity.rs"]
mod continuity;
#[path = "reminder.rs"]
mod reminder;
#[path = "tasks.rs"]
mod tasks;
#[path = "vendor.rs"]
mod vendor;

impl Effects {
    fn mailbox(&self, mailbox: i64) -> Result<Value> {
        self.original("mailboxes", json!({"id":mailbox}))
    }

    fn seq(&self, mailbox: i64, kind: &str) -> Result<i64> {
        Ok(rows(&self.wanted, "jmap_entity_state")?
            .iter()
            .find(|r| r["mailbox_id"] == mailbox && r["datatype"] == kind)
            .map(|r| r["seq"].as_i64().unwrap())
            .unwrap_or(0))
    }

    /// A satellite journal update has a separate counter from the parent
    /// mailbox session token. Verify both the sequence and the entity key.
    fn journal(
        &mut self,
        mailbox: i64,
        kind: &str,
        id: i64,
        op: &str,
        resource: Option<(i64, &str)>,
    ) -> Result<i64> {
        let seq = self.seq(mailbox, kind)? + 1;
        let key = json!({"mailbox_id":mailbox,"datatype":kind});
        if seq == 1 {
            // A single request can journal more than one operation. Only
            // the last sequence is persisted in the state table.
            self.wanted["jmap_entity_state"]
                .as_array_mut()
                .ok_or("state table")?
                .push(json!({"mailbox_id":mailbox,"datatype":kind,"seq":1}));
        } else {
            self.patch("jmap_entity_state", key, json!({"seq":seq}))?;
        }
        let journal = json!({"mailbox_id":mailbox,"datatype":kind,"state_seq":seq,"entity_id":id});
        let row = self.committed("jmap_changes_journal", journal.clone())?;
        self.insert(
            "jmap_changes_journal",
            journal,
            json!({
                "created_at":self.stamp(&row["created_at"])?,"op":op,
                "collection_id":resource.map(|r|r.0),"resource_uid":resource.map(|r|r.1)
            }),
        )?;
        Ok(seq)
    }

    fn calendar_push(
        &mut self,
        mailbox: i64,
        calendar: i64,
        event: Option<i64>,
        name: &str,
    ) -> Result<i64> {
        let key = json!({"id":calendar,"mailbox_id":mailbox});
        let after = self.committed("calendars", key.clone())?;
        self.patch(
            "calendars",
            key.clone(),
            json!({"updated_at":self.stamp(&after["updated_at"])?}),
        )?;
        let state = self.bump("calendars", key, "jmap_state", 1)?;
        self.journal(mailbox, "Calendar", calendar, "updated", None)?;
        self.notify(
            format!("calendar:{mailbox}"),
            json!({"event":name,"event_id":event,"calendar_id":calendar}),
        );
        Ok(state)
    }
}

fn fresh_etag(before: &Value, after: &Value) -> Result<Value> {
    fresh_hex(&before["etag"], &after["etag"], 64)
}
fn fresh_hex(old: &Value, new: &Value, len: usize) -> Result<Value> {
    let tag = new.as_str().ok_or("missing hex string")?;
    if tag.len() != len
        || !tag
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || old == tag
    {
        return Err("expected a fresh hex string".into());
    }
    Ok(json!(tag))
}

impl<'a> Call<'a> {
    fn created(&self, args: Value, ids: Value) -> Result<Answer<'a>> {
        Ok((self.method, args, Some(ids)))
    }

    fn changes(&self, created: Value, state: i64) -> Result<Answer<'a>> {
        if self.case.kind == "state-mismatch" {
            return self.fail(
                "cannotCalculateChanges",
                400,
                "client must resync (sinceState too old)",
            );
        }
        self.ok(json!({"accountId":self.fx.a.mailbox.to_string(),"oldState":"0","newState":state.to_string(),
            "created":created,"updated":[],"destroyed":[],"hasMoreChanges":false}))
    }
}
