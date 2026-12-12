use super::*;

fn mailbox_object(tag: &Value) -> Value {
    let name = tag["name"].as_str().unwrap();
    let role = match name {
        "Inbox" | "Sent" | "Drafts" | "Trash" | "Spam" | "Archive" | "Templates" | "Snoozed"
        | "Scheduled" => Some(name.to_ascii_lowercase()),
        _ => None,
    };
    let can_edit = tag["tag_type"] == "user";
    json!({"id":tag["id"].to_string(),"name":name,"role":role,"parentId":tag["parent_id"].as_i64().map(|id|id.to_string()),
        "sortOrder":tag["sort_order"],"color":tag["color"],"totalEmails":tag["total_count"],"unreadEmails":tag["unread_count"],
        "totalThreads":tag["total_count"],"unreadThreads":tag["unread_count"],"isSubscribed":tag["imap_expose"],
        "myRights":{"mayReadItems":true,"mayAddItems":true,"mayRemoveItems":true,"maySetSeen":true,
            "maySetKeywords":true,"mayCreateChild":true,"mayRename":can_edit,"mayDelete":can_edit,"maySubmit":true}})
}

impl Step<'_> {
    pub(super) fn mailboxes<'a>(&self, e: &mut Effects, method: &'a str) -> Result<Answer<'a>> {
        let case = self.spec.case;
        let a = &self.fx.a;
        let m = a.mailbox;
        let account = m.to_string();
        let state = self.mailbox(e)?["jmap_mailbox_state"]
            .as_i64()
            .ok_or("mailbox state")?
            .to_string();
        let mut tags = rows(&e.before, "tags")?
            .iter()
            .filter(|row| row["mailbox_id"] == m)
            .collect::<Vec<_>>();
        tags.sort_by_key(|tag| (tag["sort_order"].as_i64(), tag["name"].as_str()));
        let value = match case {
            "mailbox-get-cross-tenant"
            | "mailbox-query-cross-tenant"
            | "mailbox-changes-cross-tenant"
            | "mailbox-query-changes-cross-tenant"
            | "mailbox-set-cross-tenant" => return Ok(wrong_account()),
            "mailbox-get-database-fault"
            | "mailbox-set-database-fault"
            | "mailbox-set-rollback" => return Ok(failed()),
            "mailbox-query-changes-invalid" | "mailbox-changes-invalid" => {
                return Ok(problem(
                    "cannotCalculateChanges",
                    400,
                    "client must resync (malformed sinceState)",
                ))
            }
            "mailbox-get" => {
                let list = tags.into_iter().map(mailbox_object).collect::<Vec<_>>();
                json!({"accountId":account,"state":state,"list":list,"notFound":null})
            }
            "mailbox-get-ids" => json!({"accountId":account,"state":state,
                "list":[{"id":a.label.to_string(),"name":"Oracle Label"}],
                "notFound":[self.fx.f.as_ref().unwrap().label.to_string(),"999999999","bad"]}),
            "mailbox-get-invalid" => {
                json!({"accountId":account,"state":state,"list":[],"notFound":["bad","-1"]})
            }
            "mailbox-query" | "mailbox-query-invalid" | "mailbox-query-field-casing" => {
                let ids = if case == "mailbox-query" {
                    vec![a.inbox.to_string()]
                } else {
                    tags.iter().map(|t| t["id"].to_string()).collect()
                };
                json!({"accountId":account,"state":state,"ids":ids,"position":0,"total":ids.len(),"canCalculateChanges":true})
            }
            "mailbox-changes" => {
                json!({"accountId":account,"oldState":"0","newState":state,"created":[],"updated":[],"destroyed":[],"hasMoreChanges":false})
            }
            "mailbox-query-changes" => {
                json!({"accountId":account,"oldQueryState":"0","newQueryState":state,"added":[],"removed":[]})
            }
            "mailbox-set-invalid" => {
                json!({"accountId":account,"oldState":state,"newState":state,"created":{},
                "notCreated":{"x":{"type":"invalidProperties","properties":["name"],"description":"name is required"}}})
            }
            "mailbox-set" | "mailbox-set-repeat" => self.rename_and_create(e)?,
            _ => return Err(format!("missing mailbox case {case}").into()),
        };
        Ok((method, value))
    }

    fn rename_and_create(&self, e: &mut Effects) -> Result<Value> {
        let a = &self.fx.a;
        let m = a.mailbox;
        let label = json!({"mailbox_id":m,"id":a.label});
        let now = e.stamp(&e.committed("tags", label.clone())?["updated_at"])?;
        let (created, not_created) = if self.turn == 0 {
            let work = json!({"mailbox_id":m,"name":"Work"});
            let id = generated_id(&e.allocated("tags", work.clone())?)?;
            // PostgreSQL casts the fractional epoch to bigint by rounding.
            let stamp = now.as_str().unwrap().parse::<jiff::Timestamp>()?;
            let validity = (stamp.as_microsecond() + 500_000) / 1_000_000;
            e.insert("tags",work,json!({"id":id,"tag_type":"user","color":"blue","sort_order":100,"is_default":false,
                "imap_expose":true,"imap_uid_next":1,"imap_uid_validity":validity,"imap_modseq":1,"jmap_state":0,
                "total_count":0,"unread_count":0,"size_bytes":0,"created_at":now,"updated_at":now}))?;
            let next = e.bump("mailboxes", json!({"id":m}), "jmap_mailbox_state", 1)?;
            e.notify(
                format!("tag:{m}"),
                json!({"event":"mailbox_created","state":next}),
            );
            (json!({"work":{"id":id.to_string()}}), json!({}))
        } else {
            (
                json!({}),
                json!({"work":{"type":"invalidProperties","properties":["name"],
                "description":"a mailbox with this name already exists"}}),
            )
        };
        e.patch(
            "tags",
            label,
            json!({"name":"Projects","sort_order":11,"updated_at":now}),
        )?;
        let state = e.bump("mailboxes", json!({"id":m}), "jmap_mailbox_state", 1)?;
        e.notify(
            format!("tag:{m}"),
            json!({"event":"mailbox_updated","state":state}),
        );
        // The destroy phase runs last. Neither the system tag nor the invalid
        // ID can be deleted, so it returns equal old/new states.
        Ok(
            json!({"accountId":m.to_string(),"oldState":state.to_string(),"newState":state.to_string(),
            "created":created,"notCreated":not_created,"updated":[a.label],"notUpdated":{},"destroyed":[],
            "notDestroyed":{self.fx.extra["starred"].to_string():{"type":"forbidden","description":"cannot destroy a system mailbox"},
                "bad":{"type":"notFound"}}}),
        )
    }
}
