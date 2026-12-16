//! Case lifecycle and message holds. A well-formed command can commit a
//! negative result, for example deleting an already absent case.
use super::*;
use chat_contract::{append, audit, fresh_id};
use results::timestamp;

impl Call<'_> {
    fn denied(&self) -> Expected {
        let f = self.fixture;
        let path = f.input.path.split('?').next().unwrap();
        let permission = if self.label == "foreign" {
            format!(
                "org-wide-only surface (domain-scoped principal; domain={})",
                f.account.domain
            )
        } else if f.action == "export" {
            "mail.export".into()
        } else {
            "domains.read|queue.read|reports.read|mail.pipeline|mail.security".into()
        };
        let mut row = audit(None, "console.denied", "console", None);
        row["before_state"] =
            json!({"actor":"discovery@test","target":path,"missingPermission":permission});
        row["notes"] = json!(path);
        Expected::error(403, "Forbidden").audit(row)
    }

    fn read_cases(&self) -> Result<Expected, BoxError> {
        let f = self.fixture;
        let rows = &self.before["cases"];
        let build = |index: usize| -> Result<Value, BoxError> {
            let row = &rows[index];
            let mut entry = json!({
                "id":970001+index,"createdBy":f.account.user,"status":"active",
                "createdAt":timestamp(&row["created_at"])?,"updatedAt":timestamp(&row["updated_at"])?,
                "searchCount":0
            });
            match index {
                0 => {
                    entry["name"] = json!("Investigation");
                    entry["description"] = if matches!(self.label, "large-json" | "large-head") {
                        json!("L".repeat(5000))
                    } else {
                        json!("Scope <42>")
                    };
                    if self.label == "with-search" {
                        entry["searchCount"] = json!(1);
                    }
                }
                1 => {
                    entry["name"] = json!("Closed investigation");
                    entry["status"] = json!("closed");
                    entry["closedBy"] = json!(f.account.user);
                    entry["closedAt"] = json!(timestamp(&row["closed_at"])?);
                }
                2 => entry["name"] = json!("Null description"),
                _ => return Err("unknown case fixture".into()),
            }
            Ok(entry)
        };
        let body = match (f.action, self.label) {
            ("list", "readback") => {
                // Project the independently checked case rows in newest-first order.
                let searches = self.before["searches"].as_array().ok_or("searches")?;
                let mut ordered = rows.as_array().ok_or("cases")?.iter().collect::<Vec<_>>();
                ordered.sort_by_key(|row| std::cmp::Reverse(row["created_at"].as_str()));
                let mut list = Vec::new();
                for row in ordered {
                    let mut case = json!({
                        "id":row["id"], "name":row["name"], "createdBy":f.account.user,
                        "status":row["status"], "createdAt":timestamp(&row["created_at"])?,
                        "updatedAt":timestamp(&row["updated_at"])?,
                        "searchCount":searches.iter().filter(|s| s["case_id"] == row["id"]).count()
                    });
                    if row["description"].as_str().is_some_and(|s| !s.is_empty()) {
                        case["description"] = row["description"].clone();
                    }
                    if !row["closed_at"].is_null() {
                        case["closedBy"] = json!(f.account.user);
                        case["closedAt"] = json!(timestamp(&row["closed_at"])?);
                    }
                    list.push(case);
                }
                Value::Array(list)
            }
            ("list", "success" | "invalid" | "large-head" | "head" | "large-json") => {
                json!([build(0)?, build(1)?])
            }
            ("list", "null-description") => json!([build(0)?, build(1)?, build(2)?]),
            ("get", "null-description") => json!({"case":build(2)?,"searches":[]}),
            ("get", "success" | "head") => json!({"case":build(0)?,"searches":[]}),
            ("get", "with-search") => json!({"case":build(0)?,"searches":[{
                "id":980001,"name":"Case search","status":"complete","resultCount":5,
                "createdAt":timestamp(&self.before["searches"][0]["created_at"])?
            }]}),
            _ => return Err("unhandled case listing".into()),
        };
        Ok(Expected::json(200, body))
    }

    pub(super) fn expected(&mut self) -> Result<Expected, BoxError> {
        let f = self.fixture;
        let user = f.account.user;
        let label = self.label;
        let expected = match (f.action, label) {
            (_, "foreign" | "denied") => self.denied(),
            ("start", _) => self.search_start()?,
            ("export", _) => self.export()?,
            (
                "hold" | "release",
                "invalid" | "folded" | "huge" | "null-body" | "null-entry" | "extra-hold",
            ) => Expected::error(400, "invalid request"),
            (
                _,
                "bad-json" | "typed" | "folded" | "alias-create" | "alias-patch" | "identity"
                | "alias-close" | "extra-associate" | "duplicate-key" | "unpaired",
            )
            | ("create" | "update" | "close", "null") => Expected::error(400, "invalid JSON"),
            ("delete" | "get" | "update" | "close", "invalid") => {
                Expected::error(400, "invalid case id")
            }
            ("create", "invalid") => Expected::error(400, "name is required"),
            ("get", "missing") => Expected::error(404, "case not found"),
            ("list" | "get", _) => self.read_cases()?,
            ("search", "out-of-range" | "nonintegral" | "invalid-list" | "mixed-mailboxes") => {
                Expected::error(500, "database error")
            }
            ("search", "null-subject") => Expected::error(500, "database error"),
            ("search", "bad-kql") => {
                Expected::error(400, "invalid KQL query: unexpected end of input")
            }
            ("search", "invalid" | "missing") => Expected::error(404, "not found"),
            ("search", _) => Expected::json(200, results::page(f.account, label, self.before)?),
            ("associate", "invalid") => Expected::error(400, "searchId and caseId required"),
            ("associate", "missing-search" | "repeat") => {
                Expected::error(404, "search not found or already associated with a case")
            }
            ("associate", "missing-case") | (_, "audit-failure" | "query-failure") => {
                Expected::error(500, "database error")
            }
            ("associate", "success" | "closed") => {
                self.before["searches"][0]["case_id"] =
                    json!(if label == "closed" { 970002 } else { 970001 });
                Expected::empty()
            }
            ("create", "success" | "repeat") => {
                let cases = &mut self.before["cases"];
                let records = cases.as_array().ok_or("case list")?;
                let stored = self.after["cases"]
                    .as_array()
                    .ok_or("created cases")?
                    .iter()
                    .find(|x| !records.iter().any(|row| row["id"] == x["id"]))
                    .ok_or("missing created case")?;
                let id = fresh_id(cases, "id", &stored["id"])?;
                let at = self.window.generated(&stored["created_at"])?;
                append(
                    cases,
                    json!({
                        "id":id,"name":"New <Case>","description":"Evidence","status":"active","created_by":user,
                        "created_at":at,"updated_at":at,"closed_by":null,"closed_at":null
                    }),
                )?;
                cases
                    .as_array_mut()
                    .unwrap()
                    .sort_by_key(|v| v["id"].as_i64());
                Expected::json(201, json!({"id":id}))
            }
            ("update", "empty" | "empty-name") => Expected::error(400, "no fields to update"),
            ("update", "missing") => Expected::error(404, "case not found"),
            ("update", "success" | "repeat" | "closed" | "clear") => {
                let target = if label == "closed" { 970002 } else { 970001 };
                let index = self.before["cases"]
                    .as_array()
                    .and_then(|items| items.iter().position(|row| row["id"] == target))
                    .ok_or("case to update")?;
                let row = &mut self.before["cases"][index];
                if label != "clear" {
                    row["name"] = json!("Renamed <Case>");
                }
                row["description"] = json!("");
                row["updated_at"] = self
                    .window
                    .generated(&self.after["cases"][index]["updated_at"])?;
                Expected::empty()
            }
            ("delete", "missing" | "associated" | "repeat") => {
                Expected::error(409, "case not found or has associated searches")
            }
            ("delete", "success") => {
                self.before["cases"]
                    .as_array_mut()
                    .ok_or("case list")?
                    .remove(0);
                Expected::empty()
            }
            ("close", "missing" | "closed" | "repeat") => {
                Expected::error(404, "case not found or already closed")
            }
            ("close", "success" | "empty") => {
                let reason = if label == "empty" {
                    ""
                } else {
                    "Investigation <complete>"
                };
                let row = &mut self.before["cases"][0];
                row["status"] = json!("closed");
                row["closed_by"] = json!(user);
                row["closed_at"] = self
                    .window
                    .generated(&self.after["cases"][0]["closed_at"])?;
                row["updated_at"] = row["closed_at"].clone();
                let mut log = audit(
                    Some(user),
                    "ediscovery_case_close",
                    "ediscovery_case",
                    Some(970001),
                );
                log["before_state"] = json!({"reason":reason});
                log["ip"] = json!("127.0.0.1");
                log["notes"] = json!("");
                Expected::empty().audit(log)
            }
            ("hold" | "release", _) => self.hold()?,
            _ => return Err(format!("unhandled eDiscovery operation {} {label}", f.action).into()),
        };
        Ok(expected)
    }

    fn hold(&mut self) -> Result<Expected, BoxError> {
        let f = self.fixture;
        let a = f.account;
        let on = f.action == "hold";
        let (ids, changed) = match self.label {
            "success" => (json!([a.two_labels, a.inbox_only]), 2),
            "repeat" => (json!([a.two_labels, a.inbox_only]), 0),
            "empty" | "null" => (Value::Null, 0),
            "empty-list" => (json!([]), 0),
            "negative" => (json!([-1]), 0),
            "mixed" => (json!([a.two_labels, 99999999]), 1),
            "duplicates" => (json!([a.two_labels, a.two_labels]), 1),
            _ => return Err("unknown message hold".into()),
        };
        let total = ids.as_array().map_or(0, Vec::len);
        for index in 0..changed {
            self.before["messages"][index]["held"] = json!(on);
        }
        let (action, body) = if on {
            (
                "ediscovery_hold",
                json!({"held":changed,"total":total,"legal_hold_objects":0}),
            )
        } else {
            (
                "ediscovery_release",
                json!({"released":changed,"total":total}),
            )
        };
        let mut row = audit(Some(a.user), action, "message", None);
        row["before_state"] = ids;
        row["ip"] = json!("127.0.0.1");
        row["notes"] = json!("");
        Ok(Expected::json(200, body).audit(row))
    }
}
