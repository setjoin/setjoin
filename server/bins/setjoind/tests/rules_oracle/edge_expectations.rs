//! Public rules HTTP contracts, using committed fixtures for identifiers and clocks.
use super::{fixture, REQUEST_ID};
use crate::calendar_mail_checks::{increment, row, Reply, Window};
use crate::common::{rule_audit, BoxError};
use serde_json::{json, Value};
use setjoin_conformance::check::{self, row_mut};
use tokio_postgres::Client;

pub(super) struct Call<'a> {
    pub action: &'a str,
    pub label: &'a str,
    pub owner: &'a fixture::Account,
    pub path: &'a str,
    pub body: &'a str,
    pub attempt: i64,
    pub fault: Option<&'a str>,
}

#[derive(Default)]
pub(super) struct Changes {
    pub audit: Vec<Value>,
    pub sync: Vec<String>,
    pub rules: Vec<Value>,
    pub sweep: Option<String>,
}

fn rows(v: &mut Value) -> Result<&mut Vec<Value>, BoxError> {
    Ok(v.as_array_mut().ok_or("expected row set")?)
}
fn items(v: &Value) -> Result<&[Value], BoxError> {
    Ok(v.as_array().ok_or("expected row list")?)
}

pub(super) fn audit(
    actor: i64,
    action: &str,
    target: &str,
    id: i64,
    before: Value,
    after: Value,
) -> Value {
    json!({"user_id":actor,"action":action,"target_type":target,"target_id":id,
        "before_state":before,"after_state":after,"ip":null,"notes":null})
}

fn rule_projection(v: &Value, full: bool) -> Value {
    let mut out = json!({"mailbox_id":v["mailbox_id"],"is_transport_rule":v["is_transport_rule"]});
    if full {
        out["enabled"] = v["enabled"].clone();
        out["priority"] = v["priority"].clone();
    }
    out
}

fn template_projection(v: &Value) -> Value {
    json!({"enabled":v["enabled"],"sort_order":v["sort_order"]})
}

struct Problem(u16, &'static str, &'static str);
impl Problem {
    fn value(&self, path: &str) -> Value {
        let mut v = check::problem(self.0, path, self.2);
        v["type"] = json!(format!("https://setjoin.com/errors/{}", self.1));
        if self.0 == 429 {
            v["title"] = json!("Too many active rule sweeps");
        }
        v
    }
    fn check(&self, reply: &Reply, path: &str) -> Result<(), BoxError> {
        let extra = [("content-language", "en")];
        if reply.headers.contains_key("x-operation-id") {
            return Err("rule operation exposed a receipt handle".into());
        }
        reply.json(REQUEST_ID, self.0, &self.value(path), &extra)
    }
}

impl Call<'_> {
    fn rejected(&self) -> Option<Problem> {
        let malformed = Problem(400, "invalid-json", "invalid JSON");
        let invalid = |detail| Problem(400, "validation-failed", detail);
        let missing = |detail| Problem(404, "not-found", detail);
        let template = self.action.starts_with("template-");
        Some(match (self.action,self.label) {
            ("retro-status","invalid"|"foreign")=>missing("apply job not found"),
            ("retro-status","bad-payload")=>Problem(503,"service-unavailable","service unavailable"),
            ("retro-apply","bad-window")=>invalid("window must be 90d, 1y, or all"),
            ("retro-apply","inflight-limit")=>Problem(429,"rate-limited","this mailbox already has the maximum number of rule sweeps in progress; wait for one to finish"),
            ("personal-update"|"personal-delete"|"retro-apply","foreign"|"missing"|"transport")=>missing("rule not found"),
            ("admin-update"|"admin-delete"|"admin-get","foreign-rule"|"missing")=>missing("rule not found"),
            ("personal-delete"|"admin-delete","repeat") if self.attempt!=0=>missing("rule not found"),
            ("admin-get"|"personal-delete"|"admin-delete","invalid")=>invalid("invalid rule id"),
            ("template-get"|"template-delete"|"template-resolve"|"template-visibility-get","invalid")|("admin-create","from-template-bad-id")=>invalid("invalid template id"),
            ("template-delete","missing"|"system")|("template-delete","repeat") if self.label!="repeat"||self.attempt!=0=>Problem(403,"forbidden","cannot delete system template or template not found"),
            ("template-get"|"template-resolve"|"template-update","missing")|("template-resolve","disabled")|("admin-create","from-template-missing"|"from-template-disabled")=>missing("template not found"),
            ("template-visibility-set","missing"|"unknown-user")=>Problem(500,"internal-error","database error"),
            ("admin-test","missing")=>malformed,
            (_,"positional"|"control-byte"|"positional-action"|"positional-leaf"|"positional-child"|"positional-parameter")=>malformed,
            (_,"duplicate-key"|"from-template-duplicate-key"|"bad-escape"|"invalid-utf8"|"second-value"|"broken-array")=>malformed,
            ("personal-list"|"admin-list"|"template-list"|"template-personal-list","invalid")=>return None,
            (_,"invalid"|"bad-type"|"trailing"|"duplicate"|"raw-surrogate"|"string-surrogate"|"huge-priority"|"bad-run-on"|"sort-overflow")=>malformed,
            (_,"empty-body"|"folded") if self.action.ends_with("-create")=>malformed,
            (_,"null-body") if !matches!(self.action,"retro-apply"|"template-visibility-set")=>malformed,
            (_,"null-entry"|"null-program"|"missing-program"|"object-actions"|"object-conditions"|"many-conditions"|"scalar-entry"|"type-number"|"from-template-invalid"|"from-template-type")=>malformed,
            (_,"body-size")=>Problem(413,"too-large","request body exceeds the allowed size"),
            (_,"name-long"|"name-utf8")=>invalid("name is too long"),
            (_,"program-size")=>invalid("conditions is too long"),
            (_,"actions-size")=>invalid("actions is too long"),
            (_,"many-actions")=>invalid("actions has too many entries"),
            (_,"rule-limit")=>invalid("rule limit reached for this mailbox"),
            (_,"bad-priority")=>invalid("invalid rule configuration"),
            (_,l) if l.starts_with("block-")=>invalid("send-time action is not allowed on personal rules (organize-only)"),
            ("admin-create","blank-name")=>invalid("name is required"),
            ("admin-create","missing-mailbox")=>invalid("mailbox not found"),
            ("admin-create","from-template-null"|"from-template-unresolved")=>invalid("unresolved template placeholder"),
            (_,"bad-category") if template=>invalid("invalid template category"),
            ("template-update","folded")=>invalid("invalid rule program or operand"),
            _=>return None,
        })
    }

    pub(super) async fn verify(
        &self,
        c: &Client,
        reply: &Reply,
        s: &mut Value,
        after: &Value,
        window: &Window,
    ) -> Result<Changes, BoxError> {
        let mut changes = Changes::default();
        let path = setjoin_http_wire::query::segment_path(self.path);
        let admin = self.path.starts_with("/admin/");
        if admin
            && (self.label.starts_with("denied")
                || matches!(
                    self.label,
                    "expired" | "revoked" | "scoped" | "foreign" | "read-console"
                ))
        {
            let (method, registration) = super::route(self.action);
            let &(_, _, surface, default) = rule_audit::ADMIN
                .iter()
                .find(|&&(m, p, _, _)| (m, p) == (method, registration))
                .ok_or("unclassified admin rules registration")?;
            let operation = match self.label {
                "denied-forwarding" => "forwarding_create",
                "denied-copy" => "instantiate",
                _ => default,
            };
            if self.fault != Some("denial-insert") || self.attempt != 0 {
                changes
                    .audit
                    .push(rule_audit::denied(self.owner.user, surface, operation));
            }
            Problem(403, "forbidden", "Forbidden").check(reply, &path)?;
            return Ok(changes);
        }
        if let Some(error) = self.rejected() {
            error.check(reply, &path)?;
            return Ok(changes);
        }
        let lost = matches!(self.fault, Some("commit-before" | "commit-after"));
        if lost {
            Problem(
                503,
                "operation-outcome-unknown",
                "operation outcome unknown",
            )
            .check(reply, &path)?;
            if self.fault == Some("commit-before") {
                return Ok(changes);
            }
        }
        let (status, body) = match self.action {
            "personal-list" | "admin-list" | "admin-get" => (200, self.rule_read(s)?),
            "admin-test" => {
                changes.audit.push(json!({"user_id":self.owner.user,"action":"rules.admin_replay","target_type":"mail_policy",
                    "target_id":null,"before_state":null,"after_state":null,"ip":"127.0.0.1","notes":null}));
                (200, self.transport(s)?)
            }
            "personal-create" | "admin-create" | "personal-update" | "admin-update"
            | "personal-delete" | "admin-delete" => {
                self.write_rule(s, after, window, &mut changes)?
            }
            "retro-status" => {
                let value = if self.label == "pending" {
                    json!({"status":"pending"})
                } else {
                    json!({"status":"done","processed":12,"truncated":true})
                };
                (200, value)
            }
            "retro-apply" => {
                let handle = self.enqueue(c, s, after, window, &mut changes).await?;
                if !lost {
                    changes.sweep = Some(handle.clone());
                }
                (202, json!({"actionId":handle,"status":"queued"}))
            }
            "template-get"
            | "template-list"
            | "template-resolve"
            | "template-personal-list"
            | "template-visibility-get" => (200, self.read_template(s)?),
            "template-create"
            | "template-update"
            | "template-delete"
            | "template-visibility-set" => self.write_template(s, after, window, &mut changes)?,
            _ => return Err("unexpected rules action".into()),
        };
        if !lost {
            if status == 204 {
                reply.api(REQUEST_ID, 204, None, &[])?;
            } else {
                reply.json(REQUEST_ID, status, &body, &[])?;
            }
        }
        Ok(changes)
    }

    fn rule_read(&self, s: &Value) -> Result<Value, BoxError> {
        let ids = match (self.action, self.label) {
            ("personal-list", "other-account") => vec![961002],
            ("personal-list", _) => vec![961001],
            ("admin-list", "mailbox-own") => vec![961001],
            ("admin-list", "mailbox-other") => vec![961002],
            ("admin-list", "invalid") => vec![],
            ("admin-list", "transport") => vec![961003, 961001, 961002],
            ("admin-list", _) => vec![961001, 961002],
            ("admin-get", "transport") => vec![961003],
            ("admin-get", _) => vec![961001],
            _ => return Err("unrecognized rule read".into()),
        };
        let mut rules = ids
            .into_iter()
            .map(|id| rule(s, id))
            .collect::<Result<Vec<_>, _>>()?;
        if self.action == "admin-get" {
            Ok(rules.remove(0))
        } else {
            Ok(Value::Array(rules))
        }
    }

    fn transport(&self, s: &Value) -> Result<Value, BoxError> {
        let mut headers = vec![];
        for m in items(&s["messages"])? {
            let stamp: jiff::Timestamp = m["received_at"]
                .as_str()
                .ok_or("missing receipt time")?
                .parse()?;
            headers.push(json!({"messageId":m["id"],"receivedAt":format!("{stamp:.6}"),"fromAddr":m["from_addr"],"subject":m["subject"]}));
        }
        if headers.len() != 4 {
            return Err("expected four seeded messages".into());
        }
        Ok(
            json!({"totalScanned":4,"matchCount":4,"hurtCount":0,"hurtBreakdown":{"replied":0,"marked":0,"trusted":0,"rescued":0},
            "sampleMatches":headers,"hurtMatches":[]}),
        )
    }

    fn read_template(&self, s: &Value) -> Result<Value, BoxError> {
        let id = match self.label {
            "system" => 961012,
            "disabled" => 961013,
            "missing" => 99999999,
            _ => 961011,
        };
        let template = |id: i64| -> Result<Value, BoxError> {
            let row = row(&s["templates"], "id", &json!(id))?;
            let mut body = json!({"id":id,"name":row["name"],"category":row["category"],"conditions":row["conditions"],
                "actions":row["actions"],"parameters":row["parameters"]});
            if self.action != "template-resolve" {
                body["description"] = json!(row["description"].as_str().unwrap_or_default());
                body["isSystem"] = row["is_system"].clone();
                body["sortOrder"] = row["sort_order"].clone();
            }
            if self.action == "template-get" {
                body["enabled"] = row["enabled"].clone();
            }
            Ok(body)
        };
        Ok(match self.action {
            "template-list" | "template-personal-list" if self.label == "empty-list" => json!([]),
            "template-personal-list" if self.label != "admin-view" => json!([]),
            "template-list" | "template-personal-list" => {
                json!([template(961011)?, template(961012)?])
            }
            "template-visibility-get" => {
                let visibility = items(&s["visibility"])?
                    .iter()
                    .filter(|r| r["template_id"] == id)
                    .map(|r| json!({"userId":r["user_id"],"hidden":r["hidden"]}))
                    .collect();
                Value::Array(visibility)
            }
            _ => template(id)?,
        })
    }

    fn owner_mutation(
        &self,
        s: &mut Value,
        after: &Value,
        window: &Window,
        changes: &mut Changes,
        action: &str,
        details: Value,
    ) -> Result<(), BoxError> {
        self.mailbox_mutation(
            s,
            after,
            window,
            changes,
            self.owner.mailbox,
            action,
            details,
        )
    }

    fn mailbox_mutation(
        &self,
        s: &mut Value,
        after: &Value,
        window: &Window,
        changes: &mut Changes,
        mailbox: i64,
        action: &str,
        details: Value,
    ) -> Result<(), BoxError> {
        let state = row_mut(&mut s["states"], "mailbox_id", &json!(mailbox))?;
        increment(&mut state["rule_seq"])?;
        let next_idx = items(&s["mailbox_audit"])?.len();
        let audit = items(&after["mailbox_audit"])?
            .get(next_idx)
            .ok_or("missing mailbox audit")?;
        let id = audit["id"]
            .as_i64()
            .filter(|n| *n > 0)
            .ok_or("invalid mailbox audit id")?;
        rows(&mut s["mailbox_audit"])?.push(json!({"id":id,"occurred_at":window.stamp(&audit["occurred_at"])?,
            "mailbox_id":mailbox,"actor_user_id":self.owner.user,"message_id":null,"action":action,"details":details}));
        changes.sync.push(format!("mailbox:{mailbox}:0:Rule"));
        Ok(())
    }

    fn write_rule(
        &self,
        s: &mut Value,
        after: &Value,
        window: &Window,
        changes: &mut Changes,
    ) -> Result<(u16, Value), BoxError> {
        let body: Value = if self.body.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(self.body)?
        };
        let personal = self.action.starts_with("personal-");
        let from_template = self.label.starts_with("from-template");
        let actor = self.owner.user;
        let creating = self.action.ends_with("-create");
        let deleting = self.action.ends_with("-delete");
        let id = if creating {
            962001 + self.attempt
        } else if self.label == "transport" {
            961003
        } else {
            961001
        };
        let mut response = Value::Null;
        let mut old = Value::Null;
        let mut new = Value::Null;
        let name = match (personal, creating, deleting) {
            (true, true, _) => "rule.create",
            (true, _, true) => "rule.delete",
            (true, _, _) => "rule.update",
            (false, true, _) if from_template => "rule_config_template_create",
            (false, true, _) => "rule_config_create",
            (false, _, true) => "rule_config_delete",
            _ => "rule_config_update",
        };
        if creating {
            let created = window.stamp(&row(&after["rules"], "id", &json!(id))?["created_at"])?;
            let mut stored = json!({"id":id,"mailbox_id":self.owner.mailbox,"enabled":true,"priority":0,"run_on":"server",
                "is_transport_rule":false,"stop_processing":false,"match_count":0,"last_matched_at":null,"rescue_count":0,"created_at":created,"updated_at":created});
            response = json!({"id":id});
            if from_template {
                let template = row(&s["templates"], "id", &json!(961011))?;
                stored["name"] = template["name"].clone();
                stored["conditions"] = template["conditions"].clone();
                stored["conditions"][0]["value"] = body["word"].clone();
                stored["actions"] = template["actions"].clone();
                response["category"] = template["category"].clone();
                response["name"] = template["name"].clone();
                new = json!({"mailbox_id":self.owner.mailbox,"source":"template"});
            } else {
                if !personal {
                    // Admin POST supplies false on omission. A template copy is enabled.
                    stored["enabled"] = json!(false);
                    stored["mailbox_id"] = body["mailboxId"].clone();
                    stored["is_transport_rule"] = body["isTransportRule"].clone();
                }
                patch(&mut stored, &body);
                new = rule_projection(&stored, true);
            }
            rows(&mut s["rules"])?.push(stored);
        } else {
            let stored = row_mut(&mut s["rules"], "id", &json!(id))?;
            old = rule_projection(stored, !deleting);
            if deleting {
                rows(&mut s["rules"])?.retain(|r| r["id"] != id);
            } else {
                if !personal {
                    if let Some(mb) = body.get("mailboxId") {
                        if mb.is_number()
                            || (mb.is_null() && body.get("isTransportRule") == Some(&json!(true)))
                        {
                            stored["mailbox_id"] = mb.clone();
                        }
                    }
                    if let Some(tr) = body.get("isTransportRule") {
                        stored["is_transport_rule"] = tr.clone();
                    }
                }
                patch(stored, &body);
                stored["updated_at"] =
                    window.stamp(&row(&after["rules"], "id", &json!(id))?["updated_at"])?;
                new = rule_projection(stored, true);
            }
        }
        let binding = |v: &Value| -> Option<i64> {
            if v["is_transport_rule"] == true {
                None
            } else {
                v["mailbox_id"].as_i64()
            }
        };
        let old_mailbox = if creating { None } else { binding(&old) };
        let new_mailbox = if deleting {
            None
        } else {
            binding(row(&s["rules"], "id", &json!(id))?)
        };
        let mailbox = if deleting {
            &old["mailbox_id"]
        } else {
            &row(&s["rules"], "id", &json!(id))?["mailbox_id"]
        };
        let op = if creating {
            "insert"
        } else if deleting {
            "delete"
        } else {
            "update"
        };
        changes
            .rules
            .push(json!({"op":op,"mailbox_id":mailbox,"rule_id":id}));
        if !personal && self.fault != Some("no-audit") {
            changes.audit.push(audit(actor, name, "rule", id, old, new));
        }
        let details = json!({"rule_id":id});
        if creating {
            if let Some(mb) = new_mailbox {
                self.mailbox_mutation(s, after, window, changes, mb, "rule.create", details)?;
            }
        } else if deleting {
            if let Some(old_mb) = old_mailbox {
                self.mailbox_mutation(s, after, window, changes, old_mb, "rule.delete", details)?;
            }
        } else {
            if let Some(mb) = new_mailbox {
                self.mailbox_mutation(
                    s,
                    after,
                    window,
                    changes,
                    mb,
                    "rule.update",
                    details.clone(),
                )?;
            }
            if let Some(old_mb) = old_mailbox {
                if new_mailbox != Some(old_mb) {
                    self.mailbox_mutation(
                        s,
                        after,
                        window,
                        changes,
                        old_mb,
                        "rule.delete",
                        details,
                    )?;
                }
            }
        }
        if self.fault == Some("double-bump") {
            let owner = row_mut(&mut s["states"], "mailbox_id", &json!(self.owner.mailbox))?;
            increment(&mut owner["jmap_email_state"])?;
        }
        Ok((if creating { 201 } else { 204 }, response))
    }

    fn write_template(
        &self,
        s: &mut Value,
        after: &Value,
        window: &Window,
        changes: &mut Changes,
    ) -> Result<(u16, Value), BoxError> {
        let body: Value = if self.body.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(self.body)?
        };
        let id = match self.label {
            _ if self.action == "template-create" => 962011 + self.attempt,
            "system" | "system-order" | "system-enabled" | "global-show" => 961012,
            "disabled" => 961013,
            _ => 961011,
        };
        let mut old = Value::Null;
        let mut new = Value::Null;
        let mut response = Value::Null;
        let name = match self.action {
            "template-create" => {
                let ts =
                    window.stamp(&row(&after["templates"], "id", &json!(id))?["created_at"])?;
                let mut v = json!({
                    "id":id, "created_at":ts, "updated_at":ts, "is_system":false,
                    "enabled":true, "sort_order":0
                });
                patch(&mut v, &body);
                new = template_projection(&v);
                rows(&mut s["templates"])?.push(v);
                response = json!({"id":id});
                "rule_template_create"
            }
            "template-update" => {
                let t = row_mut(&mut s["templates"], "id", &json!(id))?;
                old = template_projection(t);
                if t["is_system"] == true {
                    // A built-in template can be disabled or reordered. The
                    // template's program and descriptive fields stay intact.
                    if let Some(enabled) = body["enabled"].as_bool() {
                        t["enabled"] = json!(enabled);
                    }
                    if let Some(order) = body["sortOrder"].as_i64() {
                        t["sort_order"] = json!(order);
                    }
                } else {
                    patch(t, &body);
                }
                t["updated_at"] =
                    window.stamp(&row(&after["templates"], "id", &json!(id))?["updated_at"])?;
                new = template_projection(t);
                "rule_template_update"
            }
            "template-delete" => {
                old = template_projection(row(&s["templates"], "id", &json!(id))?);
                rows(&mut s["templates"])?.retain(|r| r["id"] != id);
                rows(&mut s["visibility"])?.retain(|r| r["template_id"] != id);
                "rule_template_delete"
            }
            "template-visibility-set" => {
                let user = &body["userId"];
                let hidden = body["hidden"].as_bool().unwrap_or_default();
                let visibility = rows(&mut s["visibility"])?;
                visibility.retain(|r| r["template_id"] != id || &r["user_id"] != user);
                if hidden {
                    visibility.push(json!({"template_id":id,"user_id":user,"hidden":true}));
                    visibility.sort_by_key(|r| (r["template_id"].as_i64(), r["user_id"].as_i64()));
                }
                new = json!({"user_id":user,"hidden":hidden});
                "rule_template_visibility_set"
            }
            _ => return Err("unknown template operation".into()),
        };
        changes
            .audit
            .push(audit(self.owner.user, name, "rule_template", id, old, new));
        Ok((
            if self.action == "template-create" {
                201
            } else {
                204
            },
            response,
        ))
    }

    async fn enqueue(
        &self,
        c: &Client,
        s: &mut Value,
        after: &Value,
        window: &Window,
        changes: &mut Changes,
    ) -> Result<String, BoxError> {
        let mb = self.owner.mailbox;
        if self.attempt != 0 {
            return Ok(row(&s["sweeps"], "mailbox_id", &json!(mb))?["id"]
                .as_str()
                .ok_or("missing queued handle")?
                .to_owned());
        }
        let sweep = row(&after["sweeps"], "mailbox_id", &json!(mb))?;
        let id = sweep["id"].as_str().ok_or("missing sweep id")?;
        if setjoin_contracts::ids::parse_nonzero_uuid(id).as_deref() != Some(id) {
            return Err("invalid sweep id".into());
        }
        let now = window.stamp(&sweep["created_at"])?;
        let period = match self.label {
            "window-1y" => "1y",
            "window-all" => "all",
            _ => "90d",
        };
        let cutoff = if period == "all" {
            Value::Null
        } else {
            let age = if period == "1y" { "1 year" } else { "90 days" };
            let raw: String = c
                .query_one(
                    "SELECT to_jsonb($1::text::timestamptz-$2::text::interval)::text",
                    &[&now.as_str().ok_or("missing timestamp")?, &age],
                )
                .await?
                .get(0);
            serde_json::from_str(&raw)?
        };
        rows(&mut s["sweeps"])?.push(json!({"id":id,"mailbox_id":mb,"apply_all":false,"target_rule_id":961001,
            "window_name":period,"cutoff_at":cutoff,"upper_bound_at":now,"status":"pending","total_estimate":2,"processed":0,
            "truncated":false,"next_chunk_seq":0,"cursor_received_at":null,"cursor_message_id":null,
            "dedup_key":format!("rules_retro:{mb}:961001"),"error_message":null,"created_at":now,"updated_at":now,"completed_at":null}));
        rows(&mut s["chunks"])?.push(json!({"kind":"rules.retro_chunk","status":"pending","max_attempts":5,
            "payload":{"sweep_id":id,"chunk_seq":0},"idempotency_key":format!("rules_retro:{id}:0")}));
        self.owner_mutation(
            s,
            after,
            window,
            changes,
            "rule.retro_apply",
            json!({"sweep_id":id,"rule_id":961001,"window":period}),
        )?;
        Ok(id.to_owned())
    }
}

pub(super) fn rule(s: &Value, id: i64) -> Result<Value, BoxError> {
    let v = row(&s["rules"], "id", &json!(id))?;
    let date = |field: &str| -> Result<String, BoxError> {
        Ok(v[field]
            .as_str()
            .ok_or("rule date")?
            .parse::<jiff::Timestamp>()?
            .to_string())
    };
    let mut body = json!({"id":id,"name":v["name"],"enabled":v["enabled"],"priority":v["priority"],"runOn":v["run_on"],
        "isTransportRule":v["is_transport_rule"],"conditions":v["conditions"],"actions":v["actions"],
        "stopProcessing":v["stop_processing"],"createdAt":date("created_at")?,"updatedAt":date("updated_at")?});
    if !v["mailbox_id"].is_null() {
        body["mailboxId"] = v["mailbox_id"].clone();
    }
    Ok(body)
}

fn patch(r: &mut Value, body: &Value) {
    for field in [
        "name",
        "enabled",
        "priority",
        "conditions",
        "actions",
        "description",
        "parameters",
        "category",
    ] {
        if let Some(v) = body.get(field) {
            r[field] = v.clone();
        }
    }
    for (field, column) in [
        ("runOn", "run_on"),
        ("stopProcessing", "stop_processing"),
        ("sortOrder", "sort_order"),
    ] {
        if let Some(v) = body.get(field) {
            r[column] = v.clone();
        }
    }
}
