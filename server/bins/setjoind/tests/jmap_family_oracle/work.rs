use super::*;

impl<'a> Call<'a> {
    pub(super) fn work(&self, e: &mut Effects) -> Result<Answer<'a>> {
        let actor = self.fx.a.user;
        if self.case.kind == "invalid-input" {
            return self.invalid(match self.method {
                "MailWork/get" => "ids must be an array of strings",
                "MailWork/changes" => "maxChanges must be an integer",
                "MailWork/set" | "MailWorkNotificationPreferences/set" => {
                    "operationId must be a non-zero UUID"
                }
                "MailWork/action" => "targetId is required only for chat and drive",
                "MailWorkCollaborators/get" => "limit must be between 1 and 50",
                "MailWorkPolicy/get" | "MailWorkNotificationPreferences/get" => {
                    "accountId must be a string"
                }
                "MailWorkPolicy/set" => "invalid SLA policy bounds",
                "MailWorkMetrics/get" => "to must be YYYY-MM-DD, on or after from, within 366 days",
                _ => return Err("missing MailWork argument rule".into()),
            });
        }
        let m = self.fx.seeds[0];
        let account = m.to_string();
        let reader = e.original("mailbox_delegates", json!({"mailbox_id":m,"user_id":actor}))?
            ["permission"]
            == "read";
        match self.method {
            "MailWork/get" => {
                let id = if self.step == Step::Setup {
                    if self.case.method != "MailWork/action" {
                        return self.ok(json!({"accountId":account,"state":"0","notFound":[],"list":[]}));
                    }
                    "mw-action-1"
                } else if reader {
                    "mw-read"
                } else {
                    "mw-own"
                };
                let at = "2026-10-01T10:00:00+00:00";
                self.ok(json!({"accountId":account,"state":"0","notFound":if reader{json!(["mw-missing"])}else{json!([])},
                    "list":[{"id":id,"threadId":id,"status":"owned","assigneeUserId":actor.to_string(),
                        "dueAt":null,"slaMinutes":(self.step!=Step::Setup).then_some(480),"generation":"1","firstActivityAt":at,"firstResponseAt":null,
                        "lastActivityAt":at,"completedAt":null,"slaBreachedAt":null,"lastEventId":null}]}))
            }
            "MailWork/changes" => {
                if self.step == Step::Setup {
                    return self.ok(json!({"accountId":account,"oldState":"0","newState":"0","hasMoreChanges":false,
                        "created":[],"updated":[],"destroyed":[]}));
                }
                let (state, created, updated) = if reader {
                    ("1", "mw-read", json!([]))
                } else {
                    ("2", "mw-1", json!(["mw-2"]))
                };
                self.ok(json!({"accountId":account,"oldState":"0","newState":state,
                    "hasMoreChanges":false,"created":[created],"updated":updated,"destroyed":[]}))
            }
            "MailWork/set" => self.thread_event(e, false),
            "MailWork/action" => self.enqueue(e),
            "MailWorkCollaborators/get" => self.ok(json!({"accountId":account,"list":[{"id":actor.to_string(),
                "displayName":"fam-mail_work","email":e.mailbox(self.fx.a.mailbox)?["email"],
                "capability":if reader{"view_only"}else{"comment"}}]})),
            "MailWorkPolicy/get" => self.ok(json!({"accountId":account,"canManage":!reader,"policy":default_policy(),"updatedAt":null,"updatedBy":null})),
            "MailWorkPolicy/set" => self.policy(e),
            "MailWorkNotificationPreferences/get" => {
                let list = ["assignment", "handoff", "mention", "comment", "due", "breach", "priority", "mailbox_rule"]
                    .into_iter()
                    .enumerate()
                    .map(|(i, category)| {
                        json!({"category":category,"delivery":if i<4{"immediate"}else{"digest"},
                        "timezone":"UTC","digestHour":9,"generation":"0"})
                    })
                    .collect::<Vec<_>>();
                self.ok(json!({"accountId":account,"list":list}))
            }
            "MailWorkNotificationPreferences/set" => {
                let input = self.args;
                let key = json!({"mailbox_id":m,"user_id":actor,"category":input["category"]});
                e.insert(
                    "mail_work_notification_preferences",
                    key,
                    json!({"delivery":input["delivery"],
                    "timezone":input["timezone"],"digest_hour":9,"generation":1}),
                )?;
                let op = e.committed("mail_work_operations", json!({"mailbox_id":m,"operation_id":input["operationId"]}))?;
                let stamp = e.stamp(&op["created_at"])?;
                self.operation(
                    e,
                    "outbox_action",
                    &stamp,
                    json!({"accountId":account,"category":input["category"],
                    "delivery":input["delivery"],"timezone":input["timezone"],"digestHour":9,"generation":"1",
                    "operationId":input["operationId"],"replayed":false}),
                )
            }
            "MailWorkMetrics/get" if self.step == Step::Setup => self.ok(json!({"accountId":account,"available":false,
                "reason":"cohort_floor","minimumActors":5,"minimumConversations":20})),
            "MailWorkMetrics/get" => self.ok(json!({"accountId":account,"available":true,"policyVersion":1,"list":[{
                "metric_day":"2026-10-01","policy_version":1,"conversation_count":20,"first_response_count":10,
                "first_response_seconds":300,"completed_count":15,"breached_count":1,"actor_cohort_count":5,
                "rebuilt_at":"2026-10-01T12:00:00+00:00"}]})),
            _ => Err("unknown MailWork call".into()),
        }
    }

    fn policy(&self, e: &mut Effects) -> Result<Answer<'a>> {
        let m = self.fx.seeds[0];
        let key = json!({"mailbox_id":m});
        let row = e.committed("mail_work_sla_policies", key.clone())?;
        let stamp = e.stamp(&row["updated_at"])?;
        let a = self.args;
        let end = format!("{}:00", a["workdayEnd"].as_str().unwrap());
        let policy = json!({"version":1,"timezone":a["timezone"],"weekdayMask":62,"workdayStart":"09:00:00",
            "workdayEnd":end,"holidays":a["holidays"],"slaMinutes":a["slaMinutes"],"generation":"1","source":"mailbox"});
        e.insert(
            "mail_work_sla_policies",
            key,
            json!({"timezone":a["timezone"],"weekday_mask":62,"workday_start":"09:00:00",
            "workday_end":end,"holidays":a["holidays"],"sla_minutes":a["slaMinutes"],"generation":1,
            "updated_at":stamp,"updated_by":self.fx.a.user}),
        )?;
        e.work_state(m, "policy", "sla", "updated", &stamp)?;
        self.work_audit(
            e,
            "mail_work_sla_policy_set",
            default_policy(),
            &policy,
            "Future work adopts the new policy generation; existing snapshots are unchanged",
        )?;
        self.operation(
            e,
            "sla_policy_set",
            &stamp,
            json!({"accountId":m.to_string(),"canManage":true,
            "policy":policy,"operationId":a["operationId"],"replayed":false}),
        )
    }

    fn enqueue(&self, e: &mut Effects) -> Result<Answer<'a>> {
        let m = self.fx.seeds[0];
        let actor = self.fx.a.user;
        let thread = "mw-action-1";
        let key = json!({"mailbox_id":m,"thread_id":thread});
        let row = e.committed("mail_thread_work", key.clone())?;
        let event = uuid(&row["last_event_id"])?;
        let stamp = e.stamp(&row["last_activity_at"])?;
        e.patch(
            "mail_thread_work",
            key,
            json!({"generation":2,"last_activity_at":stamp,"last_event_id":event}),
        )?;
        e.insert(
            "mail_thread_work_events",
            json!({"mailbox_id":m,"thread_id":thread,"id":event}),
            json!({
            "generation":2,"event_type":"action_requested","actor_user_id":actor,"actor_display_snapshot":"fam-mail_work",
            "before_state":{},"after_state":{"actionKind":"task","targetId":null},"reason":"Approved internal action requested",
            "occurred_at":stamp}),
        )?;
        let out = e.outbox(
            &stamp,
            event,
            "task",
            json!({"version":1,"mailboxId":m.to_string(),"threadId":thread,
            "actorUserId":actor.to_string(),"actionKind":"task","targetId":null}),
        )?;
        let state = e.work_state(m, "work", thread, "updated", &stamp)?;
        self.operation(
            e,
            "outbox_action",
            &stamp,
            json!({"accountId":m.to_string(),"threadId":thread,
            "eventId":event,"outboxId":out.to_string(),"actionKind":"task","targetId":null,"generation":"2","state":state,"replayed":false}),
        )
    }

    fn work_audit(
        &self,
        e: &mut Effects,
        action: &str,
        before: Value,
        after: &Value,
        reason: &str,
    ) -> Result<()> {
        let key = json!({"user_id":self.fx.a.user,"action":action,"target_type":"mailbox","target_id":self.fx.seeds[0]});
        let row = e.allocated("admin_audit_log", key.clone())?;
        e.insert(
            "admin_audit_log",
            key,
            json!({"id":generated_id(&row)?,"occurred_at":e.stamp(&row["occurred_at"])?,
            "before_state":before,"after_state":after,"notes":reason,"checksum":row["checksum"]}),
        )?;
        Ok(())
    }
}

impl Effects {
    fn outbox(&mut self, stamp: &Value, event: &str, kind: &str, payload: Value) -> Result<i64> {
        let key = json!({"event_id":event,"consumer_kind":kind});
        let row = self.allocated("mail_work_outbox", key.clone())?;
        let id = generated_id(&row)?;
        self.insert(
            "mail_work_outbox",
            key,
            json!({"id":id,"dedupe_key":format!("{event}:{kind}"),"payload_version":1,
            "payload":payload,"state":"pending","attempts":0,"created_at":stamp}),
        )?;
        Ok(id)
    }
}

fn default_policy() -> Value {
    json!({"version":1,"timezone":"UTC","weekdayMask":62,"workdayStart":"09:00:00",
        "workdayEnd":"17:00:00","holidays":[],"slaMinutes":480,"source":"organization_default"})
}

impl<'a> Call<'a> {
    pub(super) fn thread_event(&self, e: &mut Effects, comment: bool) -> Result<Answer<'a>> {
        let actor = self.fx.a.user;
        let m = self.fx.seeds[0];
        let thread = self.args["threadId"].as_str().unwrap();
        let key = json!({"mailbox_id":m,"thread_id":thread});
        let row = e.committed("mail_thread_work", key.clone())?;
        let event = uuid(&row["last_event_id"])?;
        let stamp = e.stamp(&row["first_activity_at"])?;
        let due = &row["due_at"];
        if instant(due)? != next_due(instant(&stamp)?)? {
            return Err("incorrect business deadline".into());
        }
        let mut after = json!({"thread_id":thread,"status":"unassigned","assignee_user_id":null,"due_at":due,"sla_minutes":480,
            "sla_policy_snapshot":default_policy(),"generation":1,"first_activity_at":stamp,"first_response_at":null,
            "last_activity_at":stamp,"completed_at":null,"last_event_id":null,"sla_breached_at":null});
        let before = if comment { after.clone() } else { Value::Null };
        after["last_event_id"] = json!(event);
        if !comment {
            after["status"] = json!("owned");
            after["assignee_user_id"] = json!(actor);
        }
        let (kind, reason) = if comment {
            ("commented", "Private comment added")
        } else {
            ("claimed", "triage")
        };
        let display = format!("fam-{}", self.case.family);
        e.insert("mail_thread_work", key, after.clone())?;
        e.insert(
            "mail_thread_work_events",
            json!({"mailbox_id":m,"thread_id":thread,"id":event}),
            json!({
            "generation":1,"event_type":kind,"actor_user_id":actor,"actor_display_snapshot":display,
            "before_state":before,"after_state":after,"reason":reason,"occurred_at":stamp}),
        )?;

        let mut payload = json!({"version":1,"mailboxId":m.to_string(),"threadId":thread,"eventId":event,"eventType":kind});
        let operation = &self.args["operationId"];
        let mut result =
            json!({"accountId":m.to_string(),"eventId":event,"generation":"1","replayed":false});
        let operation_kind = if comment {
            let key = json!({"mailbox_id":m,"thread_id":thread,"operation_id":operation});
            let comment = e.committed("mail_thread_comments", key.clone())?;
            let comment_id = uuid(&comment["id"])?;
            e.insert(
                "mail_thread_comments",
                key,
                json!({"id":comment_id,"author_user_id":actor,
                "author_display_snapshot":display,"body":self.args["body"],"created_at":stamp}),
            )?;
            if self.args.get("mentionUserIds").is_some() {
                let user = self.fx.f.user;
                e.insert(
                    "mail_thread_comment_mentions",
                    json!({"comment_id":comment_id,"user_id":user}),
                    json!({"capability":"view_only"}),
                )?;
                payload["recipientUserIds"] = json!([user.to_string()]);
            } else {
                payload["recipientUserIds"] = json!([]);
            }
            result["state"] = json!(e.work_state(m, "comment", comment_id, "created", &stamp)?);
            result["threadId"] = json!(thread);
            result["commentId"] = json!(comment_id);
            "comment_set"
        } else {
            payload["generation"] = json!("1");
            payload["recipientUserIds"] = json!([actor.to_string()]);
            result["id"] = json!(thread);
            result["state"] = json!(e.work_state(m, "work", thread, "created", &stamp)?);
            result["operationId"] = operation.clone();
            result["status"] = json!("owned");
            result["assigneeUserId"] = json!(actor.to_string());
            result["dueAt"] = due.clone();
            self.work_audit(e, "mail_work_claimed", before, &after, reason)?;
            for which in ["metric", "webhook"] {
                e.outbox(&stamp, event, which, payload.clone())?;
            }
            "work_set"
        };
        for which in ["push", "digest"] {
            e.outbox(&stamp, event, which, payload.clone())?;
        }
        self.operation(e, operation_kind, &stamp, result)
    }
}

/// A full 8-hour SLA under the fixture's UTC weekday calendar. Arrivals
/// during business hours consume whole seconds of that day's capacity.
fn next_due(start: jiff::Timestamp) -> Result<jiff::Timestamp> {
    use jiff::{civil::Weekday, tz::TimeZone, SignedDuration};
    let mut day = start.to_zoned(TimeZone::UTC).date();
    let mut seconds = 8 * 3600;
    for _ in 0..5 {
        if !matches!(day.weekday(), Weekday::Saturday | Weekday::Sunday) {
            let open = day.at(9, 0, 0, 0).to_zoned(TimeZone::UTC)?.timestamp();
            let close = day.at(17, 0, 0, 0).to_zoned(TimeZone::UTC)?.timestamp();
            let cursor = open.max(start);
            if cursor < close {
                let available = (close.as_microsecond() - cursor.as_microsecond()) / 1_000_000;
                if seconds <= available {
                    return Ok(cursor + SignedDuration::from_secs(seconds));
                }
                seconds -= available;
            }
        }
        day = day.tomorrow()?;
    }
    Err("business week has too few work hours".into())
}
