use super::*;

#[path = "task_lists.rs"]
mod task_lists;

impl<'a> Call<'a> {
    pub(super) fn tasks(&self, e: &mut Effects) -> Result<Answer<'a>> {
        let m = self.fx.a.mailbox;
        let account = m.to_string();
        let s = &self.fx.seeds;
        if self.case.kind == "invalid-input" {
            return self.invalid(match self.method {
                "Task/get" => "properties must be an array of strings",
                "Task/query" => "limit must be an integer",
                "Task/changes" => "sinceState must be a string",
                "Task/set" if self.args["create"].is_object() => "dueAt must be RFC 3339",
                "Task/set" => "destroy[0] must be a string",
                "TaskComment/get" => "invalid taskId",
                "TaskComment/set" => "comment body is required",
                "TaskListMember/set" | "TaskList/tasks" | "TaskList/taskSet" => "invalid listId",
                "TaskAssigned/setStatus" => "invalid task status bogus",
                "TaskList/set" => return self.task_list_set(e),
                "TaskList/get" | "TaskAssigned/get" => "args must be a JSON object",
                _ => return Err("missing task argument rule".into()),
            });
        }
        if self.case.kind == "foreign-object" {
            return match self.method {
                "TaskList/get" => self.ok(json!({"lists":[]})),
                "TaskAssigned/get" => self.ok(json!({"list":[]})),
                "TaskList/set" => self.task_list_set(e),
                "TaskListMember/set"
                | "TaskList/tasks"
                | "TaskList/taskSet"
                | "TaskAssigned/setStatus" => self.fail("notFound", 500, "notFound"),
                _ => Err("missing task visibility rule".into()),
            };
        }
        match self.method {
            "Task/get" | "TaskList/tasks" => {
                let shared = self.method == "TaskList/tasks";
                let id = s[usize::from(shared)];
                let row = e.original("tasks", json!({"mailbox_id":m,"id":id}))?;
                let mut task = json!({"id":id.to_string(),"title":row["title"],"description":null,
                    "status":"needs-action","priority":0,"startAt":null,"dueAt":null,"reminderAt":null,"completedAt":null,
                    "assigneeUserId":null,"assigneeEmail":null,"assigneeName":null,"parentId":null,
                    "linkedMessageId":null,"linkedMessageReceivedAt":null,"linkedEventId":null,"categories":[],"recurrenceRule":null,
                    "sortOrder":0,"checklist":[],"createdAt":row["created_at"],"updatedAt":row["updated_at"]});
                if shared {
                    let owner = e.mailbox(m)?;
                    task["listId"] = json!(s[0].to_string());
                    task["creatorEmail"] = owner["email"].clone();
                    task["creatorName"] = owner["display_name"].clone();
                    self.ok(json!({"listId":s[0].to_string(),"state":"0","list":[task]}))
                } else {
                    let missing = if self.args["ids"].is_null() {
                        Value::Null
                    } else {
                        json!([s[1].to_string(), "bad-id"])
                    };
                    self.ok(
                        json!({"accountId":account,"state":"1","list":[task],"notFound":missing}),
                    )
                }
            }
            "Task/query" => self.ok(
                json!({"accountId":account,"state":"3","canCalculateChanges":false,
                "position":0,"total":1,"ids":[s[0].to_string()]}),
            ),
            "Task/changes" => {
                if self.case.kind == "state-mismatch" {
                    return self.changes(json!([]), 0);
                }
                let task = e.original("tasks", json!({"mailbox_id":m,"title":"Delta task"}))?;
                self.changes(json!([generated_id(&task)?.to_string()]), 1)
            }
            "Task/set" | "TaskList/taskSet" if self.args.get("create").is_some() => {
                self.create_task(e)
            }
            "Task/set" | "TaskList/taskSet" => self.complete_and_remove(e),
            "TaskComment/get" => {
                let comment = e.original("task_activity", json!({"task_id":s[0],"id":s[1]}))?;
                self.ok(json!({"accountId":account,"list":[{"id":s[1].to_string(),"kind":"comment","body":"Own comment",
                    "meta":null,"authorName":"fam-tasks","authorEmail":e.mailbox(m)?["email"],
                    "mentionedUserIds":[],"createdAt":comment["created_at"]}]}))
            }
            "TaskComment/set" => {
                let id = e.activity(m, self.fx.a.user, s[0], Some("Hello team"), Value::Null)?;
                e.task_push(m, s[0], "task_commented");
                self.ok(json!({"id":id.to_string()}))
            }
            "TaskAssigned/get" => {
                let foreign = e.mailbox(self.fx.f.mailbox)?;
                let task = e.original("tasks", json!({"mailbox_id":self.fx.f.mailbox,"id":s[0],"assignee_user_id":self.fx.a.user}))?;
                self.ok(json!({"list":[{"id":s[0].to_string(),"title":"Assigned To Me","description":null,"status":"needs-action",
                    "priority":0,"startAt":null,"dueAt":null,"completedAt":null,"checklist":[],"listId":null,"listName":null,
                    "ownerEmail":foreign["email"],"ownerName":foreign["display_name"],"updatedAt":task["updated_at"]}]}))
            }
            "TaskAssigned/setStatus" => {
                let owner = self.fx.f.mailbox;
                e.change_status(owner, self.fx.a.user, s[0], true)?;
                e.task_push(owner, s[0], "task_updated");
                self.ok(json!({"id":s[0].to_string(),"status":"in-progress"}))
            }
            "TaskList/get" => self.task_lists(e),
            "TaskList/set" => self.task_list_set(e),
            "TaskListMember/set" => self.members(e),
            _ => Err("unknown task method".into()),
        }
    }

    fn create_task(&self, e: &mut Effects) -> Result<Answer<'a>> {
        let mailbox = self.fx.a.mailbox;
        let list = (self.method == "TaskList/taskSet").then(|| self.fx.seeds[0]);
        let title = &self.args["create"]["c1"]["title"];
        let key = json!({"mailbox_id":mailbox,"title":title,"list_id":list});
        let task = e.allocated("tasks", key.clone())?;
        let id = generated_id(&task)?;
        let timestamp = e.stamp(&task["created_at"])?;
        let n = if self.step == Step::Repeat { 2 } else { 1 };
        let mut fields = json!({"mailbox_id":mailbox,"list_id":list,
            "title":title,"status":"needs-action","priority":0,"categories":[],"checklist":[],
            "jmap_state":n,"sort_order":n,"created_at":timestamp,"updated_at":timestamp});
        if self.case.name == "task-set-offsets" {
            fields["start_at"] = json!("2019-02-02T00:00:00+00:00");
            fields["due_at"] = json!("2019-02-02T02:00:00+00:00");
            fields["reminder_at"] = json!("2019-02-02T01:00:00+00:00");
        }
        e.insert("tasks", json!({"id":id}), fields)?;
        let state = e.journal(mailbox, "Task", id, "created", None)?;
        let result = if let Some(list) = list {
            let seq = self.list_push(e, list, Some(id))?;
            json!({"listId":list.to_string(),"oldState":(seq-1).to_string(),"newState":seq.to_string(),
                "created":{"c1":{"id":id.to_string()}},"notCreated":{},"updated":[],"notUpdated":{},"destroyed":[],"notDestroyed":{}})
        } else {
            e.task_push(mailbox, id, "task_created");
            json!({"accountId":mailbox.to_string(),"oldState":(state-1).to_string(),"newState":state.to_string(),
                "created":{"c1":{"id":id.to_string()}},"notCreated":{}})
        };
        // Only methods ending in /set export createdIds to later calls.
        if list.is_some() {
            self.ok(result)
        } else {
            self.created(result, json!({"c1":id.to_string()}))
        }
    }

    fn complete_and_remove(&self, e: &mut Effects) -> Result<Answer<'a>> {
        let s = &self.fx.seeds;
        let shared = self.method == "TaskList/taskSet";
        let (mailbox, changed, removed) = if shared {
            (self.fx.f.mailbox, s[1], s[2])
        } else {
            (self.fx.a.mailbox, s[0], s[1])
        };
        e.change_status(mailbox, self.fx.a.user, changed, false)?;
        e.delete("tasks", json!({"mailbox_id":mailbox,"id":removed}))?;
        let state = e.journal(mailbox, "Task", removed, "destroyed", None)?;
        let mut result = json!({"updated":[changed],"notUpdated":{},"destroyed":[removed],"notDestroyed":{"bad-id":{"type":"notFound"}}});
        if shared {
            self.list_push(e, s[0], Some(changed))?;
            let seq = self.list_push(e, s[0], Some(removed))?;
            result["listId"] = json!(s[0].to_string());
            result["oldState"] = json!("0");
            result["newState"] = json!(seq.to_string());
            result["created"] = json!({});
            result["notCreated"] = json!({});
        } else {
            e.task_push(mailbox, changed, "task_updated");
            e.task_push(mailbox, removed, "task_destroyed");
            result["accountId"] = json!(mailbox.to_string());
            result["oldState"] = json!((state - 1).to_string());
            result["newState"] = json!(state.to_string());
        }
        self.ok(result)
    }
}

impl Effects {
    fn task_push(&mut self, mailbox: i64, id: i64, event: &str) {
        self.notify(
            format!("task:{mailbox}"),
            json!({"event":event,"task_id":id}),
        );
    }
    fn activity(
        &mut self,
        mailbox: i64,
        user: i64,
        task: i64,
        body: Option<&str>,
        meta: Value,
    ) -> Result<i64> {
        let kind = if body.is_some() {
            "comment"
        } else {
            "status_change"
        };
        let key = json!({"mailbox_id":mailbox,"author_user_id":user,"task_id":task,"kind":kind});
        let row = self.allocated("task_activity", key.clone())?;
        let id = generated_id(&row)?;
        self.insert(
            "task_activity",
            json!({"id":id}),
            json!({"mailbox_id":mailbox,"author_user_id":user,"task_id":task,"kind":kind,
            "created_at":self.stamp(&row["created_at"])?,"body":body,"meta":meta,"mentioned_user_ids":[]}),
        )?;
        Ok(id)
    }
    fn change_status(&mut self, mailbox: i64, user: i64, id: i64, assigned: bool) -> Result<()> {
        let key = json!({"mailbox_id":mailbox,"id":id});
        let task = self.committed("tasks", key.clone())?;
        let stamp = self.stamp(&task["updated_at"])?;
        let new = if assigned { "in-progress" } else { "completed" };
        self.patch(
            "tasks",
            key.clone(),
            json!({"updated_at":stamp,"completed_at":(!assigned).then_some(&stamp),"status":new}),
        )?;
        self.bump("tasks", key, "jmap_state", 1)?;
        self.journal(mailbox, "Task", id, "updated", None)?;
        self.activity(
            mailbox,
            user,
            id,
            None,
            json!({"old":(!assigned).then_some("needs-action"),"new":new}),
        )?;
        Ok(())
    }
}
