use super::*;

impl<'a> Call<'a> {
    pub(super) fn vendor(&self, e: &mut Effects) -> Result<Answer<'a>> {
        let m = self.fx.a.mailbox;
        let account = m.to_string();
        let s = &self.fx.seeds;
        let args = self.args;
        if self.case.kind == "invalid-input" {
            return self.invalid(match self.method {
                "SavedSearch/list" | "QuickStep/get" | "EmailTemplate/list" => {
                    "accountId must be a string"
                }
                "SavedSearch/delete" | "EmailTemplate/delete" | "QuickStep/apply" => "invalid id",
                "SavedSearch/set" => "saved search name required",
                "EmailTemplate/set" => "email template name required",
                "QuickStep/set" => "quick step action type not allowed: delete",
                _ => return Err("missing vendor argument rule".into()),
            });
        }
        match self.method {
            "SavedSearch/list" => self
                .ok(json!({"accountId":account,"list":[{"id":s[0].to_string(),
                "name":"Own Search","query":"is:unread","position":0}]})),
            "EmailTemplate/list" => self
                .ok(json!({"accountId":account,"list":[{"id":s[0].to_string(),
                "name":"Greeting","subject":"Hello","bodyHtml":"<p>Hi &amp; welcome</p>"}]})),
            "QuickStep/get" => self.ok(json!({"accountId":account,"list":[{"id":s[0].to_string(),
                "name":"Own Step","icon":"Zap","actions":[{"type":"mark_read"}],"position":0}]})),
            "SavedSearch/delete" | "EmailTemplate/delete" => {
                let table = if self.method == "SavedSearch/delete" {
                    "saved_searches"
                } else {
                    "email_templates"
                };
                let deleted = self.step != Step::Repeat;
                if deleted {
                    e.delete(table, json!({"mailbox_id":m,"id":s[0]}))?;
                }
                self.ok(
                    json!({"accountId":account,"result":{"id":s[0].to_string(),"deleted":deleted}}),
                )
            }
            "QuickStep/set" if args["destroy"] == true => {
                e.delete("quick_steps", json!({"mailbox_id":m,"id":s[0]}))?;
                self.ok(json!({"accountId":account,"destroyed":s[0].to_string()}))
            }
            "QuickStep/set" if args.get("id").is_some() => {
                let key = json!({"mailbox_id":m,"id":s[0]});
                let row = e.committed("quick_steps", key.clone())?;
                e.patch(
                    "quick_steps",
                    key,
                    json!({"name":"Flagged","icon":"Flag","actions":[{"type":"flag"}],
                    "updated_at":e.stamp(&row["updated_at"])?}),
                )?;
                self.ok(json!({"accountId":account,"id":s[0].to_string()}))
            }
            "QuickStep/set" | "SavedSearch/set" => {
                let quick = self.method == "QuickStep/set";
                let table = if quick {
                    "quick_steps"
                } else {
                    "saved_searches"
                };
                let position = i32::from(self.step == Step::Repeat);
                let key = json!({"mailbox_id":m,"position":position});
                let row = e.allocated(table, key.clone())?;
                let stamp = e.stamp(&row["created_at"])?;
                let id = generated_id(&row)?;
                if quick {
                    e.insert(table,key,json!({"id":id,"name":args["name"],"icon":args["icon"].as_str().unwrap_or("Zap"),
                        "actions":args["actions"],"created_at":stamp,"updated_at":stamp}))?;
                    self.ok(json!({"accountId":account,"id":id.to_string()}))
                } else {
                    e.insert(table,key,json!({"id":id,"name":args["name"],"query":args["query"],"created_at":stamp}))?;
                    self.ok(json!({"accountId":account,"created":{"id":id.to_string(),"name":args["name"],
                        "query":args["query"],"position":position}}))
                }
            }
            "EmailTemplate/set" => {
                let key = json!({"mailbox_id":m,"name":args["name"]});
                let row = e.committed("email_templates", key.clone())?;
                let stamp = e.stamp(&row["updated_at"])?;
                let id = if self.step == Step::Repeat {
                    // Names are unique per mailbox. This request updates the
                    // same template while searches and steps append new rows.
                    let id = generated_id(&e.original("email_templates", key.clone())?)?;
                    e.patch("email_templates", key, json!({"updated_at":stamp}))?;
                    id
                } else {
                    let id = generated_id(&row)?;
                    e.insert(
                        "email_templates",
                        key,
                        json!({"id":id,"subject":args["subject"],"body_html":args["bodyHtml"],
                        "is_default":false,"created_at":stamp,"updated_at":stamp}),
                    )?;
                    id
                };
                self.ok(
                    json!({"accountId":account,"created":{"id":id.to_string(),"name":args["name"],
                    "subject":args["subject"],"bodyHtml":args["bodyHtml"]}}),
                )
            }
            "QuickStep/apply" if self.case.kind == "not-found" => {
                self.fail("notFound", 500, "message not found")
            }
            "QuickStep/apply" => {
                self.apply(e)?;
                self.ok(json!({"accountId":account,"applied":s[0].to_string()}))
            }
            _ => Err("unknown vendor method".into()),
        }
    }

    fn apply(&self, e: &mut Effects) -> Result<()> {
        let f = &self.fx.a;
        let m = f.mailbox;
        let s = &self.fx.seeds;
        let id = s[1];
        let moving = s.len() == 3;
        if id != f.two_labels {
            return Err("fixture must target the two-label message".into());
        }
        let key = json!({"mailbox_id":m,"id":id});
        let row = e.original("messages", key.clone())?;
        let seq = e.mailbox(m)?["jmap_email_state"].as_i64().unwrap();
        let final_seq = seq + if moving { 3 } else { 2 };
        let modseq = final_seq + 1;
        // Mark read, optional move, then the final precise state change.
        // All journal entries and membership changes share the transaction.
        let first = e.committed(
            "jmap_changes_journal",
            json!({"mailbox_id":m,"entity_id":id,"state_seq":seq+1,"datatype":"email"}),
        )?;
        let stamp = e.stamp(&first["created_at"])?;
        let folder = if moving { s[2] } else { f.inbox };
        for state in seq + 1..=final_seq {
            let tag = if state == seq + 1 { f.inbox } else { folder };
            e.insert("jmap_changes_journal",json!({"mailbox_id":m,"entity_id":id,"state_seq":state,"datatype":"email"}),
                json!({"collection_id":tag,"op":"updated","created_at":stamp,"imap_uid":row["imap_uid"]}))?;
            e.notify(
                format!("tag:{m}"),
                json!({"event":"state_change","state":state,
                "tag_id":(moving && state==seq+2).then_some(folder)}),
            );
        }
        e.patch(
            "mailboxes",
            json!({"id":m}),
            json!({"jmap_email_state":final_seq}),
        )?;
        e.patch(
            "messages",
            key,
            json!({"is_read":true,"folder_id":folder,"imap_modseq":modseq}),
        )?;
        for tag in [f.inbox, f.label] {
            let key = json!({"mailbox_id":m,"id":tag});
            if self.step != Step::Repeat {
                e.bump("tags", key.clone(), "unread_count", -1)?;
                e.bump("tags", key.clone(), "jmap_state", 1)?;
            }
            let change = if moving && tag == f.inbox {
                seq + 2
            } else {
                modseq
            };
            e.patch("tags", key, json!({"imap_modseq":change}))?;
            e.patch(
                "message_tags",
                json!({"tag_id":tag,"message_id":id}),
                json!({"imap_modseq":change}),
            )?;
        }
        if moving {
            e.bump("mailboxes", json!({"id":m}), "jmap_tag_state", 1)?;
            let removed = e.delete(
                "message_tags",
                json!({"tag_id":f.inbox,"message_id":id,"is_primary":true}),
            )?;
            e.patch(
                "imap_membership_uid_ledger",
                json!({"tag_id":f.inbox,"message_id":id,"imap_uid":removed["imap_uid"]}),
                json!({"active":false,"retired_at":stamp,"retired_modseq":seq+3}),
            )?;
            for (tag, delta) in [(folder, 1), (f.inbox, -1)] {
                let key = json!({"mailbox_id":m,"id":tag});
                e.bump("tags", key.clone(), "total_count", delta)?;
                e.bump(
                    "tags",
                    key.clone(),
                    "size_bytes",
                    delta * row["size_bytes"].as_i64().unwrap(),
                )?;
                e.bump("tags", key, "jmap_state", 1)?;
            }
            let archive = json!({"mailbox_id":m,"id":folder,"name":"Archive"});
            let uid = e.bump("tags", archive.clone(), "imap_uid_next", 1)? - 1;
            e.patch(
                "tags",
                archive,
                json!({"updated_at":stamp,"imap_modseq":modseq}),
            )?;
            e.insert(
                "message_tags",
                json!({"tag_id":folder,"message_id":id}),
                json!({"received_at":row["received_at"],"is_primary":true,"imap_uid":uid,
                    "added_by":"rule","added_at":stamp,"imap_modseq":modseq}),
            )?;
            e.insert("imap_membership_uid_ledger",json!({"tag_id":folder,"message_id":id}),
                json!({"received_at":row["received_at"],"active":true,"imap_uid":uid,"allocated_at":stamp}))?;
        }
        Ok(())
    }
}
