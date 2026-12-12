//! The policy table includes global defaults. Use the pre-request rows
//! for reads and construct write and audit expectations from the inputs.
use super::*;
use chat_contract::{append, audit, fresh_id};

fn policy(row: &Value) -> Value {
    json!({
        "id":row["id"],"name":row["name"],"description":row["description"],
        "retainDays":row["retain_days"],"action":row["action"],
        "isDefault":row["is_default"],"domainId":row["domain_id"]
    })
}

impl Call<'_> {
    pub(super) fn policy(&mut self) -> Result<Expected, BoxError> {
        let expected = match (self.action, self.label) {
            (
                "policies",
                "success" | "foreign" | "invalid" | "bad-query" | "null-description" | "probe",
            ) => self.list()?,
            ("create", "invalid") => self.error(400, "name is required"),
            ("create", "foreign") => {
                self.error(403, "cannot create a retention policy for another domain")
            }
            ("create", "success" | "archive" | "scoped") => self.create()?,
            ("update" | "delete", "invalid" | "probe") => self.error(400, "invalid policy id"),
            (
                "create" | "update",
                "bad-json" | "folded" | "typed" | "null" | "alias" | "identity" | "duplicate",
            )
            | ("create", "probe") => self.error(400, "invalid JSON"),
            ("update", "empty") => self.error(400, "no fields to update"),
            // A missing scoped row rolls back the audited reducer's no-op.
            ("update", "foreign") => self.error(404, "policy not found"),
            ("update", "success" | "repeat" | "scoped" | "null-patch") => self.update()?,
            ("delete", "foreign" | "repeat") => self.error(404, "policy not found"),
            ("delete", "success" | "scoped") => self.delete()?,
            // Retention policy names are unique.
            ("create", "repeat") | ("create" | "update" | "delete", "audit-failure" | "range") => {
                self.error(500, "database error")
            }
            _ => return Err("unhandled retention policy input".into()),
        };
        Ok(expected)
    }

    fn list(&self) -> Result<Expected, BoxError> {
        let mut data = Vec::new();
        for row in self.before["policies"]
            .as_array()
            .ok_or("missing policies")?
        {
            if self.label == "foreign"
                && !row["domain_id"].is_null()
                && row["domain_id"] != self.f.other.domain
            {
                continue;
            }
            let mut entry = policy(row);
            let fields = entry.as_object_mut().ok_or("policy object")?;
            if row["description"].as_str().is_none_or(str::is_empty) {
                fields.remove("description");
            }
            if row["domain_id"].is_null() {
                fields.remove("domainId");
            }
            let time: jiff::Timestamp = row["created_at"]
                .as_str()
                .ok_or("policy creation date")?
                .parse()?;
            entry["createdAt"] = json!(time.to_string());
            data.push(entry);
        }
        data.sort_by_key(|row| (row["isDefault"] != true, row["id"].as_i64()));
        Ok(Expected::json(200, Value::Array(data)))
    }

    fn create(&mut self) -> Result<Expected, BoxError> {
        let policies = &mut self.before["policies"];
        let entries = policies.as_array().ok_or("policies list")?;
        let row = self.after["policies"]
            .as_array()
            .ok_or("policy creation")?
            .iter()
            .find(|r| !entries.iter().any(|e| e["id"] == r["id"]))
            .ok_or("missing new retention policy")?;
        let id = fresh_id(policies, "id", &row["id"])?;
        let (name, description, days, action) = if self.label == "archive" {
            ("Archive wave4b", "Archive test", 90, "archive")
        } else {
            ("New <policy>", "Evidence", 14, "delete")
        };
        let record = json!({
            "id":id,"name":name,"description":description,"retain_days":days,
            "action":action,"is_default":false,"created_at":self.window.generated(&row["created_at"])?,
            "domain_id":(self.label=="scoped").then_some(self.f.a.domain)
        });
        let mut log = audit(
            Some(self.f.a.user),
            "retention_policy_create",
            "retention_policy",
            Some(id),
        );
        log["after_state"] = policy(&record);
        log["ip"] = json!("127.0.0.1");
        log["notes"] = json!("");
        append(policies, record)?;
        policies
            .as_array_mut()
            .unwrap()
            .sort_by_key(|item| item["id"].as_i64());
        Ok(Expected::json(201, json!({"id":id}))
            .command("retention.create")
            .audit(log))
    }

    fn update(&mut self) -> Result<Expected, BoxError> {
        let mut log = audit(
            Some(self.f.a.user),
            "retention_policy_update",
            "retention_policy",
            Some(960002),
        );
        let entry = check::row_mut(&mut self.before["policies"], "id", &json!(960002))?;
        log["before_state"] = policy(entry);
        if self.label == "null-patch" {
            entry["name"] = json!("New name");
        } else {
            entry["name"] = json!("Renamed <policy>");
            entry["description"] = json!("");
            entry["retain_days"] = json!(60);
            entry["action"] = json!("archive");
            entry["is_default"] = json!(true);
        }
        log["after_state"] = policy(entry);
        log["ip"] = json!("127.0.0.1");
        log["notes"] = json!("");
        Ok(Expected::empty("retention.update").audit(log))
    }

    fn delete(&mut self) -> Result<Expected, BoxError> {
        let records = self.before["policies"]
            .as_array_mut()
            .ok_or("retention policies list")?;
        let index = records
            .iter()
            .position(|row| row["id"] == 960002)
            .ok_or("policy not found in fixture")?;
        records.remove(index);
        let mut log = audit(
            Some(self.f.a.user),
            "retention_policy_delete",
            "retention_policy",
            Some(960002),
        );
        log["before_state"] = json!({"name":"Domain policy","domainId":self.f.a.domain});
        log["ip"] = json!("127.0.0.1");
        log["notes"] = json!("");
        Ok(Expected::empty("retention.delete").audit(log))
    }
}
