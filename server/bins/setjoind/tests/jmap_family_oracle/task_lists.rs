use super::*;

impl<'a> Call<'a> {
    fn member(&self, e: &Effects, own: bool, role: &str) -> Result<Value> {
        let actor = if own { &self.fx.a } else { &self.fx.f };
        let name = if own {
            "fam-tasks"
        } else {
            "fam-tasks-foreign"
        };
        Ok(
            json!({"userId":actor.user.to_string(),"email":e.mailbox(actor.mailbox)?["email"],"displayName":name,"role":role}),
        )
    }

    pub(super) fn task_lists(&self, e: &Effects) -> Result<Answer<'a>> {
        let s = &self.fx.seeds;
        let mut lists = vec![];
        if self.step == Step::Setup {
            lists.push(json!({"id":s[1].to_string(),"name":"Helper Lookup","color":null,"state":"0","role":"member",
                "memberCount":2,"openCount":0,"members":[self.member(e,true,"member")?,self.member(e,false,"owner")?]}));
        }
        let name = if self.step == Step::Setup {
            "Roster List"
        } else {
            "Own List"
        };
        lists.push(json!({"id":s[0].to_string(),"name":name,"color":(self.step!=Step::Setup).then_some("#2563eb"),
            "state":"0","role":"owner","memberCount":1,"openCount":0,"members":[self.member(e,true,"owner")?]}));
        self.ok(json!({"lists":lists}))
    }

    pub(super) fn task_list_set(&self, e: &mut Effects) -> Result<Answer<'a>> {
        let s = &self.fx.seeds;
        let user = self.fx.a.user;
        let mut response = json!({"created":{},"notCreated":{},"updated":null,"notUpdated":{},"destroyed":null,"notDestroyed":{}});
        if self.case.kind == "invalid-input" {
            response["notCreated"] = json!({"c1":{"type":"invalidArguments","description":"task list name is required"}});
        } else if self.case.kind == "foreign-object" {
            let failed = json!({s[0].to_string():{"type":"notFound","description":"notFound"}});
            response["notUpdated"] = failed.clone();
            response["notDestroyed"] = failed;
        } else if self.args.get("create").is_some() {
            let key = json!({"owner_user_id":user,"name":"Team Board","color":"#2563eb"});
            let row = e.allocated("task_lists", key.clone())?;
            let id = generated_id(&row)?;
            let stamp = e.stamp(&row["created_at"])?;
            e.insert(
                "task_lists",
                json!({"id":id}),
                json!({"owner_user_id":user,"name":"Team Board","color":"#2563eb",
                "created_at":stamp,"updated_at":stamp,"state_seq":0}),
            )?;
            e.insert(
                "task_list_members",
                json!({"list_id":id,"user_id":user}),
                json!({"role":"owner","added_by_user_id":user,"added_at":stamp}),
            )?;
            response["created"] = json!({"c1":{"id":id.to_string(),"name":"Team Board","color":"#2563eb","state":"0"}});
            return self.created(response, json!({"c1":id.to_string()}));
        } else {
            e.patch(
                "task_lists",
                json!({"owner_user_id":user,"id":s[0]}),
                json!({"name":"Renamed","color":null}),
            )?;
            self.list_push(e, s[0], None)?;
            e.delete("task_lists", json!({"owner_user_id":user,"id":s[1]}))?;
            e.delete("task_list_members", json!({"list_id":s[1],"user_id":user}))?;
            e.task_list_event(self.fx.a.mailbox, s[1], 1, None);
            let error = wire::problem("invalidArguments", 400, "invalid list id");
            response["updated"] = json!([s[0].to_string()]);
            response["destroyed"] = json!([s[1].to_string()]);
            response["notUpdated"] = json!({"bad-u":error});
            response["notDestroyed"] = json!({"bad-d":error});
        }
        self.ok(response)
    }

    pub(super) fn members(&self, e: &mut Effects) -> Result<Answer<'a>> {
        let list = self.fx.seeds[0];
        let leave = self.args.get("remove").is_some();
        let members = json!([
            self.member(e, leave, "member")?,
            self.member(e, !leave, "owner")?
        ]);
        if leave {
            // A leaving member receives the roster and push before removal.
            self.list_push(e, list, None)?;
            e.delete(
                "task_list_members",
                json!({"list_id":list,"user_id":self.fx.a.user,"role":"member"}),
            )?;
        } else if self.step != Step::Repeat {
            let key = json!({"list_id":list,"user_id":self.fx.f.user});
            let member = e.committed("task_list_members", key.clone())?;
            e.insert(
                "task_list_members",
                key,
                json!({"role":"member","added_by_user_id":self.fx.a.user,
                "added_at":e.stamp(&member["added_at"])?}),
            )?;
            self.list_push(e, list, None)?;
        }
        self.ok(json!({"listId":list.to_string(),"members":members,"notAdded":{},"notRemoved":{}}))
    }

    pub(super) fn list_push(&self, e: &mut Effects, id: i64, task: Option<i64>) -> Result<i64> {
        let key = json!({"id":id});
        let row = e.committed("task_lists", key.clone())?;
        e.patch(
            "task_lists",
            key.clone(),
            json!({"updated_at":e.stamp(&row["updated_at"])?}),
        )?;
        let seq = e.bump("task_lists", key, "state_seq", 1)?;
        for actor in [&self.fx.a, &self.fx.f] {
            if rows(&e.wanted, "task_list_members")?
                .iter()
                .any(|r| r["list_id"] == id && r["user_id"] == actor.user)
            {
                e.task_list_event(actor.mailbox, id, seq, task);
            }
        }
        Ok(seq)
    }
}

impl Effects {
    fn task_list_event(&mut self, mailbox: i64, list: i64, state: i64, task: Option<i64>) {
        self.notify(format!("task:{mailbox}"),json!({"event":"tasklist_changed","list_id":list,"list_state":state.to_string(),"task_id":task}));
    }
}
