//! Policy writes, paginated audit rows, chain verification and CSV.
use super::*;
use chat_contract::audit;

fn timestamp(row: &Value) -> Result<String, BoxError> {
    let time: jiff::Timestamp = row["occurred_at"]
        .as_str()
        .ok_or("audit timestamp")?
        .parse()?;
    Ok(jiff::Timestamp::from_second(time.as_second())?.to_string())
}

impl Call<'_> {
    pub(super) fn audit(&mut self) -> Result<Expected, BoxError> {
        let current = json!({"level":"lean","reasonRequiredAreas":["audit"]});
        let expected = match (self.action, self.label) {
            ("audit_policy", "invalid" | "success" | "probe") => Expected::json(200, current),
            ("audit_policy", "updated") => Expected::json(
                200,
                json!({"level":"full","reasonRequiredAreas":["roles","audit"]}),
            ),
            ("audit_policy", "empty-areas") => {
                Expected::json(200, json!({"level":"lean","reasonRequiredAreas":[]}))
            }
            (
                "audit_set" | "audit_policy",
                "missing-policy" | "invalid-storage" | "audit-failure",
            ) => Expected::error(500, "database error"),
            (
                "audit_set",
                "invalid" | "typed" | "folded" | "null" | "null-entry" | "alias" | "identity"
                | "probe",
            ) => Expected::error(400, "invalid JSON"),
            ("audit_set", "missing-header") => {
                let mut log = audit(
                    Some(self.f.a.user),
                    "sensitive_action.reason_missing",
                    "",
                    None,
                );
                log["ip"] = json!("127.0.0.1");
                log["notes"] = json!("audit.export");
                Expected::error(400, "reason_required").audit(log)
            }
            ("audit_set", "body-reason") => Expected::error(400, "reason_required"),
            ("audit_set", "level") => Expected::error(400, "level must be 'lean' or 'full'"),
            ("audit_set", "success" | "repeat") => {
                let user = self.f.a.user;
                let next = json!({"level":"full","reasonRequiredAreas":["roles","audit"]});
                let row = &mut self.before["audit_policy"][0];
                row["level"] = json!("full");
                row["reason_required_areas"] = json!(["roles", "audit"]);
                row["updated_at"] = self
                    .window
                    .generated(&self.after["audit_policy"][0]["updated_at"])?;
                row["updated_by"] = json!(user);
                let mut log = audit(Some(user), "audit_policy_change", "", None);
                log["before_state"] = if self.label == "repeat" {
                    next.clone()
                } else {
                    current
                };
                log["after_state"] = next.clone();
                log["ip"] = json!("127.0.0.1");
                log["notes"] = json!("Policy <change>");
                Expected::json(200, next).audit(log)
            }
            ("audit_list", "invalid-utf8") => Expected::error(400, "invalid URL encoding"),
            ("audit_list", "invalid") => Expected::error(400, "invalid user_id"),
            ("audit_list", _) => self.audit_list()?,
            ("audit_verify", _) => self.verify()?,
            ("audit_csv", "success" | "rows" | "invalid" | "ignored-filter" | "probe") => {
                Expected::artifact()
            }
            _ => return Err("unhandled audit operation".into()),
        };
        Ok(expected)
    }

    fn audit_list(&self) -> Result<Expected, BoxError> {
        let rows = &self.before["log"];
        let a = self.f.a;
        let build = |index: usize| -> Result<Value, BoxError> {
            let row = &rows[index];
            let mut entry = json!({
                "id":row["id"],"occurredAt":timestamp(row)?,"userId":a.user,"userEmail":self.before["mailboxes"][0]["email"]
            });
            if index == 0 {
                entry["ip"] = json!("127.0.0.1/32");
                entry["action"] = json!("compl2.seed");
                entry["targetType"] = json!("message");
                entry["targetId"] = json!(42);
                entry["beforeState"] = json!({"old":1,"a":"<note>","nullable":null});
                entry["afterState"] = json!({"new":2});
                entry["notes"] = json!("=formula, \"line\"\nnext");
            } else {
                entry["ip"] = json!("");
                entry["action"] = json!("compl2.null");
            }
            Ok(entry)
        };
        let body = match self.label {
            "probe" | "empty" => json!({"total":0,"items":null}),
            "success" | "filter" => json!({"total":1,"items":[build(0)?]}),
            "pagination" => json!({"total":2,"items":[build(0)?]}),
            "all" => json!({"total":2,"items":[build(1)?,build(0)?]}),
            _ => return Err("unhandled audit list query".into()),
        };
        Ok(Expected::json(200, body))
    }

    fn verify(&self) -> Result<Expected, BoxError> {
        let mut chain = Vec::new();
        for (index, row) in self.before["log"]
            .as_array()
            .ok_or("audit log")?
            .iter()
            .enumerate()
        {
            let id = row["id"].as_i64().ok_or("audit id")?;
            match self.label {
                "one-row" if index != 0 => continue,
                "one-row" => {}
                "range" if id != 2 => continue,
                "empty" if id < 99999999 => continue,
                "success" | "invalid" | "keyed" | "range" | "empty" | "tampered" => {}
                _ => return Err("unhandled audit verification query".into()),
            }
            let action = if index == 0 {
                "compl2.seed"
            } else {
                "compl2.null"
            };
            let valid = self.label != "tampered" || index != 0;
            chain.push(json!({"id":id,"action":action,"occurredAt":timestamp(row)?,"valid":valid}));
        }
        let body = if chain.is_empty() {
            Value::Null
        } else {
            Value::Array(chain)
        };
        Ok(Expected::json(200, json!({"chain":body})))
    }

    pub(super) fn csv(&self, reply: &Reply) -> Result<(), BoxError> {
        let mut body = "ID,Timestamp,User,IP,Action,Target Type,Target ID,Notes\n".to_owned();
        if self.label != "probe" {
            let rows = &self.before["log"];
            let user = self.before["mailboxes"][0]["email"]
                .as_str()
                .ok_or("fixture email")?;
            if self.label != "rows" {
                let row = &rows[1];
                body += &format!(
                    "{},{},{user},,compl2.null,,0,\n",
                    row["id"],
                    timestamp(row)?
                );
            }
            let row = &rows[0];
            body+=&format!("{},{},{user},127.0.0.1/32,compl2.seed,message,42,\"'=formula, \"\"line\"\"\nnext\"\n",
                row["id"],timestamp(row)?);
        }
        if reply.bytes != body.as_bytes() {
            return Err("CSV bytes differ".into());
        }
        let name = reply.header("content-disposition")?;
        let filename = |time: jiff::Timestamp| {
            format!(
                "attachment; filename=audit-log-{}.csv",
                time.to_zoned(jiff::tz::TimeZone::system())
                    .strftime("%Y%m%d")
            )
        };
        if name != filename(self.window.since) && name != filename(jiff::Timestamp::now()) {
            return Err("unexpected audit CSV filename".into());
        }
        reply.api(
            REQUEST_ID,
            200,
            Some("text/csv"),
            &[("content-disposition", name)],
        )
    }
}
