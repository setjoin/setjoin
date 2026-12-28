use super::*;

impl<'a> Call<'a> {
    pub(super) fn calendar(&self, e: &mut Effects) -> Result<Answer<'a>> {
        let own = self.fx.a.mailbox;
        let account = own.to_string();
        let other = self.fx.f.mailbox;
        let grantee = self.fx.f.user;
        let external = &e.mailbox(other)?["email"];
        let name = "fam-calendar-foreign";
        if self.case.kind == "invalid-input" {
            return self.invalid(match self.method {
                "Calendar/get" => "ids[0] must be a string",
                "Calendar/changes" => {
                    return self.fail(
                        "cannotCalculateChanges",
                        400,
                        "client must resync (malformed sinceState)",
                    )
                }
                "Calendar/set" | "Calendar/delegateList" => "accountId must be a string",
                "Calendar/getShared" => "ownerEmail is required",
                "Calendar/shareGet" | "Calendar/shareSet" => "invalid calendarId",
                _ => return Err("missing argument rule".into()),
            });
        }
        if self.method == "Calendar/delegateList" {
            return self.ok(json!({"accountId":account,"list":[{"email":external,"name":name,"permission":"manage_calendar"}]}));
        }
        let id = self.fx.seeds[0];
        let key = json!({"id":id});
        let row = e.original("calendars", key.clone())?;
        match self.method {
            "Calendar/get" => {
                let missing = if self.args.get("ids").is_some() {
                    json!([self.fx.seeds[1].to_string(), "bad"])
                } else {
                    Value::Null
                };
                self.ok(json!({"accountId":account,"state":"1","notFound":missing,"list":[{
                    "id":id.to_string(),"name":row["name"],"description":row["description"],"color":row["color"],
                    "timeZone":"UTC","isDefault":true,"isShared":false,
                    "myRights":{"mayReadItems":true,"mayAddItems":true,"mayRemoveItems":true,
                        "mayUpdatePrivate":true,"mayRSVP":true,"mayDelete":false}
                }]}))
            }
            "Calendar/changes" => self.changes(json!([id.to_string()]), 2),
            "Calendar/set" => {
                let Some(update) = self.args.get("update") else {
                    return self.ok(Value::Null);
                };
                // /set lists the submitted numeric key, even when the
                // owner-scoped update sees no row. No journal or push then.
                if row["mailbox_id"] == own {
                    let input = &update[id.to_string()];
                    let mut patch = json!({"name":input["name"]});
                    if input.get("timeZone").is_some() {
                        patch["timezone"] = input["timeZone"].clone();
                        patch["description"] = input["description"].clone();
                        patch["color"] = input["color"].clone();
                    }
                    e.patch("calendars", key, patch)?;
                    e.journal(own, "Calendar", id, "updated", None)?;
                    e.calendar_push(own, id, None, "calendar_updated")?;
                }
                let seq = e.seq(own, "Calendar")?;
                self.ok(json!({"accountId":account,"newState":seq.to_string(),"oldState":(seq-1).to_string(),"updated":[id],"notUpdated":{}}))
            }
            "Calendar/getShared" => {
                let list = if self.case.kind == "foreign-object" {
                    json!([])
                } else {
                    json!([{"id":id.to_string(),"name":"Shared Cal","description":"Shared description","color":"#00aa55",
                        "timeZone":"UTC","isShared":true,"isReadOnly":true,"ownerEmail":external,"shareLevel":"read",
                        "myRights":{"mayReadItems":true,"mayReadFreeBusy":true,"mayReadDetails":true,
                            "mayAddItems":false,"mayRemoveItems":false,"mayRSVP":false,"mayDelete":false}}])
                };
                self.ok(json!({"accountId":self.fx.a.user.to_string(),"ownerEmail":external,"list":list}))
            }
            "Calendar/shareGet" | "Calendar/shareSet" if self.case.kind == "foreign-object" => {
                self.fail("forbidden", 500, "not authorized for this calendar")
            }
            "Calendar/shareGet" => self.ok(json!({"accountId":account,"calendarId":id.to_string(),
                "list":[{"userEmail":external,"name":name,"level":"read"}]})),
            "Calendar/shareSet" => {
                let acl = json!({"calendar_id":id,"user_id":grantee});
                let revoke = self.args.get("revokes").is_some();
                if revoke {
                    e.delete("calendar_acls", acl)?;
                } else if self.step != Step::Repeat {
                    e.insert(
                        "calendar_acls",
                        acl,
                        json!({"permission":self.args["grants"][0]["level"]}),
                    )?;
                }
                let owner = if self.case.name == "calendar-share-set-admin-grantee" {
                    other
                } else {
                    own
                };
                e.patch("calendars", key, json!({"is_shared":!revoke}))?;
                e.journal(owner, "Calendar", id, "updated", None)?;
                let state = e.calendar_push(owner, id, None, "calendar_shared")?;
                self.ok(json!({"ok":true,"calendarId":id.to_string(),"newState":state.to_string()}))
            }
            _ => Err("unknown calendar method".into()),
        }
    }
}
