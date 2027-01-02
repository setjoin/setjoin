use super::*;

impl<'a> Call<'a> {
    pub(super) fn contacts(&self, e: &mut Effects) -> Result<Answer<'a>> {
        let m = self.fx.a.mailbox;
        let account = m.to_string();
        let s = &self.fx.seeds;
        if self.case.kind == "invalid-input" {
            return self.invalid(match self.method {
                "AddressBook/get" => "ids[0] must be a string",
                "AddressBook/set" | "ContactCard/set" => "destroy[0] must be a string",
                "AddressBook/changes" | "ContactCard/changes" => {
                    return self.fail(
                        "cannotCalculateChanges",
                        400,
                        "client must resync (malformed sinceState)",
                    )
                }
                "ContactCard/query" | "ContactCard/galSearch" => "limit must be an integer",
                "ContactCard/merge" => "invalid keepId",
                "ContactCard/directoryMembers" => "departmentId must be an integer",
                "ContactCard/directorySearch" => "query must be a string",
                "ContactGroup/set" => "invalid members.groupId",
                "ContactGroup/expand" => "invalid groupId",
                "ContactCard/get"
                | "ContactCard/findDuplicates"
                | "ContactCard/directoryTree"
                | "ContactGroup/get"
                | "ContactGroup/query" => "accountId must be a string",
                _ => return Err("missing contacts argument rule".into()),
            });
        }
        if self.case.kind == "state-mismatch" {
            return self.changes(json!([]), 0);
        }
        match self.method {
            "AddressBook/get" => self.ok(json!({"accountId":account,"state":"1","notFound":null,"list":[{
                "id":s[0].to_string(),"name":"Contacts","description":"Main","isDefault":true,"isShared":false,
                "myRights":{"mayReadItems":true,"mayAddItems":true,"mayRemoveItems":true,"mayUpdatePrivate":true,"mayDelete":false}
            }]})),
            "AddressBook/changes" => self.changes(json!([s[0].to_string()]), 1),
            "AddressBook/set" => self.create_contact_collection(e, false),
            "ContactGroup/get" => self.ok(json!({"accountId":account,"state":"1","notFound":[s[4].to_string(),"bad"],
                "list":[{"id":s[2].to_string(),"name":"Team","memberCount":1,"members":[{"contactId":s[1].to_string(),
                    "email":"alice@example.test","displayName":"Alice Group"}]}]})),
            "ContactGroup/query" => self.ok(json!({"accountId":account,"state":"1","ids":[s[0].to_string()],"total":1})),
            "ContactGroup/expand" => self.ok(json!({"accountId":account,"list":[
                {"name":"Alice Expand","email":"alice@example.test"},{"name":"","email":"guest@example.test"}]})),
            "ContactGroup/set" if self.args.get("create").is_some() => self.create_contact_collection(e, true),
            "ContactGroup/set" => {
                let group = s[2];
                let key = json!({"mailbox_id":m,"id":group});
                let row = e.committed("contact_groups", key.clone())?;
                e.patch("contact_groups", key, json!({"name":"Team Renamed","jmap_state":3,"updated_at":e.stamp(&row["updated_at"])?}))?;
                for key in [json!({"group_id":group,"contact_id":s[1]}), json!({"group_id":group,"email":"free@example.test"})] {
                    let member = e.allocated("contact_group_members", key.clone())?;
                    e.insert("contact_group_members", key, json!({"id":generated_id(&member)?,"created_at":e.stamp(&member["created_at"])?}))?;
                }
                // The rename and the membership edit are separately committed.
                // The outer state pair belongs to the rename.
                for _ in 0..2 {
                    e.contact_push(m, s[0], "contact_group_changed", None)?;
                }
                self.ok(json!({"accountId":account,"oldState":"1","newState":"2","updated":[group],"notUpdated":{},
                    "members":{"accountId":account,"groupId":group.to_string(),"memberCount":2}}))
            }
            "ContactCard/get" => self.ok(json!({"accountId":account,"state":"1","notFound":[s[3].to_string(),"bad-id"],"list":[{
                "id":s[1].to_string(),"addressbookId":s[0].to_string(),"uid":"uid-a1","firstName":"Alice","lastName":"Own",
                "nickName":null,"displayName":"Alice Own","company":null,"jobTitle":null,"department":null,
                "emails":[{"type":"work","address":"alice@example.test","is_primary":true}],
                "phones":[],"addresses":[],"urls":[],"instantMessengers":[],"notes":null,"birthday":null,
                "anniversary":null,"avatar":null,"categories":[]
            }]})),
            "ContactCard/query" => self.ok(json!({"accountId":account,"state":"2","canCalculateChanges":false,
                "position":0,"total":1,"ids":[s[1].to_string()]})),
            "ContactCard/changes" => self.changes(json!([s[1].to_string()]), 1),
            "ContactCard/set" if self.args.get("create").is_none() => self.ok(json!({})),
            "ContactCard/set" => self.ok(json!({
                "accountId":account,"oldState":"0","newState":"0","created":{},
                "notCreated":{"k1":{"type":"invalidArguments",
                    "description":"no addressbook specified and no default exists"}}
            })),
            "ContactCard/findDuplicates" => self.ok(json!([{"email":"dup@example.test","contactIds":[s[1],s[2]]}])),
            "ContactCard/merge" => self.merge_contacts(e),
            "ContactCard/directoryTree" => self.ok(json!({"accountId":"-1","list":[{
                "id":s[0].to_string(),"name":"Engineering","parentId":null,"path":"/jmap370-eng","depth":0,"memberCount":1,"hasManagers":false}]})),
            "ContactCard/directoryMembers" | "ContactCard/galSearch" | "ContactCard/directorySearch" => {
                let members = self.method == "ContactCard/directoryMembers";
                let (actor, label) = if members {
                    (&self.fx.a, "fam-contact_card")
                } else {
                    (&self.fx.f, "fam-contact_card-foreign")
                };
                let email = &e.mailbox(actor.mailbox)?["email"];
                let mut entry = json!({"id":actor.user.to_string(),"email":email,"addresses":[{"email":email,"type":"primary","isPrimary":true}],
                    "displayName":label,"firstName":null,"lastName":null,"phone":null,"jobTitle":null,
                    "department":members.then_some("Platform"),"avatar":null});
                if self.method != "ContactCard/galSearch" {
                    entry["isManager"] = json!(false);
                } else {
                    entry["source"] = json!("directory");
                    entry["visibility"] = json!("org");
                }
                if members {
                    self.ok(json!({"accountId":account,"departmentId":s[0].to_string(),"list":[entry],"total":1,"offset":0}))
                } else {
                    self.ok(json!({"accountId":account,"list":[entry]}))
                }
            }
            _ => Err("unknown contact method".into()),
        }
    }

    fn create_contact_collection(&self, e: &mut Effects, group: bool) -> Result<Answer<'a>> {
        let m = self.fx.a.mailbox;
        let account = m.to_string();
        let input = &self.args["create"]["k1"];
        if group && self.step == Step::Repeat {
            return self.ok(json!({"accountId":account,"oldState":"1","newState":"1","created":{},
                "notCreated":{"k1":{"type":"invalidArguments","description":"group name already in use"}}}));
        }
        let table = if group {
            "contact_groups"
        } else {
            "addressbooks"
        };
        let mut key = json!({"mailbox_id":m,"name":input["name"]});
        let row = e.allocated(table, key.clone())?;
        let id = generated_id(&row)?;
        key["id"] = json!(id);
        let stamp = e.stamp(&row["created_at"])?;
        let mut fields = json!({"jmap_state":1,"created_at":stamp,"updated_at":stamp});
        let mut created = json!({"id":id.to_string()});
        let seq = if group {
            created["memberCount"] = json!(0);
            e.contact_push(m, self.fx.seeds[0], "contact_group_changed", None)?;
            1
        } else {
            fields["description"] = input["description"].clone();
            fields["is_default"] = json!(false);
            fields["is_shared"] = json!(false);
            e.journal(m, "AddressBook", id, "created", None)?
        };
        e.insert(table, key, fields)?;
        self.created(
            json!({"accountId":account,"oldState":(seq-1).to_string(),"newState":seq.to_string(),
            "created":{"k1":created},"notCreated":{}}),
            json!({"k1":id.to_string()}),
        )
    }

    fn merge_contacts(&self, e: &mut Effects) -> Result<Answer<'a>> {
        if self.step == Step::Repeat {
            return self.fail("notFound", 500, "notFound");
        }
        let m = self.fx.a.mailbox;
        let s = &self.fx.seeds;
        let key = json!({"addressbook_id":s[0],"id":s[1]});
        let keep = e.original("contacts", key.clone())?;
        let row = e.committed("contacts", key.clone())?;
        let dropped = e.delete("contacts", json!({"addressbook_id":s[0],"id":s[2]}))?;
        let mut email = dropped["emails"][0].clone();
        email["is_primary"] = json!(false);
        e.patch(
            "contacts",
            key,
            json!({"updated_at":e.stamp(&row["updated_at"])?,
            "etag":fresh_hex(&keep["etag"],&row["etag"],32)?,
            "emails":[keep["emails"][0],email],"first_name":dropped["first_name"],
            "phones":dropped["phones"],"categories":if s.len()>3{json!(["team","vip"])}else{json!([])}}),
        )?;
        if s.len() > 3 {
            e.patch(
                "contact_group_members",
                json!({"group_id":s[3],"contact_id":s[2]}),
                json!({"contact_id":s[1]}),
            )?;
        }
        for (op, id, contact) in [("updated", s[1], keep), ("destroyed", s[2], dropped)] {
            e.journal(
                m,
                "ContactCard",
                id,
                op,
                Some((s[0], contact["vcard_uid"].as_str().unwrap())),
            )?;
            e.contact_push(m, s[0], &format!("contact_{op}"), Some(id))?;
        }
        self.ok(json!({"merged":s[1]}))
    }
}

impl Effects {
    fn contact_push(&mut self, m: i64, book: i64, event: &str, id: Option<i64>) -> Result<()> {
        self.bump(
            "addressbooks",
            json!({"mailbox_id":m,"id":book}),
            "jmap_state",
            1,
        )?;
        self.journal(m, "AddressBook", book, "updated", None)?;
        self.notify(
            format!("contact:{m}"),
            json!({"event":event,"contact_id":id}),
        );
        Ok(())
    }
}
