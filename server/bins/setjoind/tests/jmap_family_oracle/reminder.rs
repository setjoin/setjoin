use super::*;

impl<'a> Call<'a> {
    pub(super) fn reminder(&self, e: &mut Effects) -> Result<Answer<'a>> {
        let m = self.fx.a.mailbox;
        let s = &self.fx.seeds;
        if self.case.kind == "invalid-input" {
            return self.invalid(match self.method {
                "Reminder/get" => "limit must be an integer",
                "Reminder/snooze" if self.args["until"] == "2000-01-01T00:00:00Z" => {
                    "snooze time must be in the future"
                }
                _ => "invalid reminderId",
            });
        }
        if self.case.kind == "foreign-object" {
            return self.fail("notFound", 500, "reminder not found");
        }
        let id = s[0].to_string();
        if self.method == "Reminder/get" {
            let when = "2026-01-01T00:00:00+00:00";
            let row = e.original("reminders", json!({"mailbox_id":m,"id":s[0]}))?;
            return self.ok(json!({"accountId":m.to_string(),"state":"0","list":[{"id":id,
                "sourceType":"flag","sourceId":row["source_id"].to_string(),"fireAt":when,"firedAt":when,"snoozedUntil":null,"title":"Own reminder","body":null}]}));
        }
        if self.method == "Reminder/snooze" && self.step == Step::Repeat {
            return self
                .ok(json!({"snoozed":true,"reminderId":id,"until":"2099-01-01T00:00:00+00:00"}));
        }
        let state = e.bump("mailboxes", json!({"id":m}), "jmap_reminder_state", 1)?;
        e.notify(
            format!("tag:{m}"),
            json!({"event":"reminder_changed","state":state}),
        );
        let key = json!({"mailbox_id":m,"id":s[0]});
        match self.method {
            "Reminder/dismiss" => {
                let row = e.committed("reminders", key.clone())?;
                let stamp = e.stamp(&row["dismissed_at"])?;
                e.patch("reminders", key, json!({"dismissed_at":stamp}))?;
                if self.args["all"] == true {
                    e.patch(
                        "reminders",
                        json!({"mailbox_id":m,"id":s[1]}),
                        json!({"dismissed_at":stamp}),
                    )?;
                    self.ok(json!({"dismissed":2}))
                } else {
                    self.ok(json!({"dismissed":true,"reminderId":id}))
                }
            }
            "Reminder/snooze" => {
                let until = "2099-01-01T00:00:00+00:00";
                e.patch("reminders", key, json!({"snoozed_until":until}))?;
                self.ok(json!({"snoozed":true,"reminderId":id,"until":until}))
            }
            _ => Err("unknown reminder method".into()),
        }
    }
}
