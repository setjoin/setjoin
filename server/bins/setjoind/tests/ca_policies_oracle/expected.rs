//! Expected policy rows and audit history for a single HTTP transaction.
use super::*;
pub fn rejection(action: &str, label: &str) -> Option<Value> {
    let invalid = (400, "invalid JSON");
    let (status,message)=match (action,label){
    (_,"denied")=>(403,"Forbidden"),
    ("create","foreign")=>(403,"policy scope is outside your administrative scope"),
    (a,"foreign") if a!="list"=>(404,"policy not found"),
    ("delete"|"update"|"restore","missing")|("promote","missing-confirm")=>(404,"policy not found"),
    ("restore-from-audit","missing-audit")=>(404,"policy audit entry not found"),
    ("restore-from-audit","required")=>(400,"audit_id is required"),
    ("reorder","empty")=>(400,"at least one policy ID required"),
    ("reorder","bad-element"|"invalid"|"null"|"null-element")=>(400,"invalid JSON: expected array of policy IDs"),
    ("update"|"delete"|"restore"|"promote","invalid")=>(400,"invalid policy ID"),
    ("create"|"restore-from-audit","invalid")=>invalid,
    (_,"bad-json"|"bad-priority"|"bad-type"|"empty-body"|"folded"|"unknown"|"null-name"|"wrapper"|"duplicate"|"null-confirm"|"bad-exclusion"|"bad-group")=>invalid,
    ("create"|"update","empty"|"empty-name")=>(400,"name is required"),
    (_,"big-priority")=>(400,"priority must be a 32-bit integer"),
    (_,"mismatch")=>(400,"action does not match policy grants"),
    (_,"bad-scope")=>(400,"invalid policy scope"),
    (_,"bad-state")=>(400,"invalid policy state"),
    (_,"bad-session")=>(400,"invalid session control"),
    (_,"bad-actions")=>(400,"actions: invalid JSON object"),
    (_,"bad-conditions"|"null-docs")=>(400,"conditions: invalid JSON object"),
    (_,"bad-key")=>(400,"invalid policy document: unknown condition key [key=auth_strength] allowed: auth_method,client_type,country_in,device_bound,device_platform,device_trust,geo_risk_tier,ip_reputation,location_in,location_trusted,require_approved_client_app,time_of_day,user_group"),
    (_,"bad-enum")=>(400,"invalid policy document: value out of enum domain [key=client_type value=browser]"),
    (_,"bad-grant")=>(400,"invalid policy document: value out of grant-action domain [key=action value=nope]"),
    (_,"bad-int")=>(400,"invalid policy document: want an integer, got non-integral float64 1.5 [key=user_group]"),
    (_,"bad-time")=>(400,"invalid policy document: time-range 'start' must be strict 24-hour HH:MM (or empty for no bound) [key=time_of_day value=9am]"),
    (_,"dup-on"|"conflict")=>(409,"another active policy already uses this priority"),
    (_,"lockout")=>(409,"policy would lock out administrators"),
    _=>return None
  };
    Some(check::problem(status, "", message))
}

pub fn list(rows: &Value, label: &str) -> Result<Value, BoxError> {
    let mut items = vec![];
    for row in rows.as_array().ok_or("policy rows")? {
        if label == "foreign" || (!row["deleted_at"].is_null() && label != "deleted") {
            continue;
        }
        let mut v = row.clone();
        v.as_object_mut()
            .ok_or("policy object")?
            .remove("created_from_template");
        v["created_at"] = json!("2026-10-01 12:00:00+00");
        v["updated_at"] = json!("2026-10-01 12:00:00.5+00");
        if !row["deleted_at"].is_null() {
            v["deleted_at"] = json!("2026-10-01 12:30:00+00");
        }
        items.push(v);
    }
    items.sort_by_key(|v| (v["priority"].as_i64(), v["id"].as_i64()));
    Ok(json!(items))
}

pub fn impact(
    action: &str,
    admin: i64,
    admin_email: String,
    other: Option<(i64, String)>,
) -> (u16, Value) {
    let mut users = vec![json!({"id":admin,"address":admin_email,"is_admin":true})];
    if let Some((id, address)) = other {
        users.push(json!({"id":id,"address":address,"is_admin":false}));
    }
    let total = users.len();
    let admins = json!([{"id":admin,"address":admin_email}]);
    if action == "impact" {
        return (
            200,
            json!({"shown":total,"total":total,"users":users,"admin_users":admins}),
        );
    }
    let mut conflict = check::problem(409, "", "policy would block users");
    conflict["code"] = json!("policy_impact");
    conflict["would_block_users"] = json!(total);
    conflict["would_block_admins"] = json!(1);
    conflict["self_locked_out"] = json!(true);
    conflict["blocked_users"] = Value::Array(users);
    conflict["admin_users"] = admins;
    conflict["shown"] = json!(total);
    conflict["total"] = json!(total);
    conflict["window"] = json!("7d");
    (409, conflict)
}

fn audit(user: i64, action: &str, target: i64) -> Value {
    admin::audit(user, action, "conditional_access_policy", target)
}

pub struct Change<'a> {
    pub action: &'a str,
    pub label: &'a str,
    pub user: i64,
    pub source: i64,
    pub audited: &'a Value,
    pub after: &'a Value,
    pub window: &'a admin::Window<'a>,
}

impl Change<'_> {
    pub async fn apply(
        &self,
        rows: &mut Value,
        audits: &mut Vec<Value>,
        reasons: &mut Vec<&'static str>,
    ) -> Result<(u16, Value), BoxError> {
        let action = self.action;
        let label = self.label;
        let user = self.user;
        let changed = |id: i64| -> Result<&Value, BoxError> {
            self.after
                .as_array()
                .ok_or("policy array")?
                .iter()
                .find(|v| v["id"] == id)
                .ok_or_else(|| "missing changed policy".into())
        };
        let before = rows.as_array().ok_or("policy rows")?;
        let new = || -> Result<i64, BoxError> {
            let id = self
                .after
                .as_array()
                .ok_or("policy rows")?
                .iter()
                .find(|v| !before.iter().any(|old| old["id"] == v["id"]))
                .and_then(|v| v["id"].as_i64())
                .ok_or("missing new policy ID")?;
            if id <= 0 {
                return Err("invalid new policy ID".into());
            }
            Ok(id)
        };
        Ok(match action {
            "create" | "update" | "restore-from-audit" => {
                let update = action == "update";
                let restore = action == "restore-from-audit";
                let id = if update { ALPHA } else { new()? };
                let prior = if update {
                    before
                        .iter()
                        .find(|r| r["id"] == ALPHA)
                        .ok_or("original policy")?
                        .clone()
                } else if restore {
                    self.audited.clone()
                } else {
                    Value::Null
                };
                let timestamp = self.window.timestamp(&changed(id)?["updated_at"]).await?;
                let priority = if update {
                    9401
                } else if restore {
                    9498
                } else if label == "priority" {
                    9500
                } else {
                    before
                        .iter()
                        .filter_map(|v| v["priority"].as_i64())
                        .max()
                        .ok_or("priority")?
                        + 10
                };
                let mut row = json!({"id":id,"priority":priority,"name":"ca1-new","description":"","state":"off","scope_type":"global","scope_target":"","conditions":{},"actions":{"action":"allow"},"exclude_groups":[],"exclude_users":[],"session_control":{},"created_at":if update{&prior["created_at"]}else{&timestamp},"created_from_template":"","deleted_at":null,"updated_at":timestamp});
                match label {
                    _ if restore => {
                        row["name"] = json!("ca1-audited");
                        row["description"] = json!("from <audit>");
                        row["conditions"] = json!({"client_type":"web"});
                    }
                    "priority" => {
                        row["name"] = json!("ca1-prio");
                        row["state"] = json!("report_only");
                    }
                    "session" => row["name"] = json!("ca1-session"),
                    "default-state" | "explicit-off" => row["name"] = json!("ca1-default"),
                    _ => {
                        row["state"] = json!("report_only");
                        row["description"] = json!("made <here> & now");
                        row["conditions"] = json!({"client_type":"web"});
                        row["actions"] = json!({"operator":"all","grants":[{"type":"allow"}]});
                    }
                }
                let kind = if update {
                    "ca_policy_update"
                } else if restore {
                    "ca_policy_restore_from_audit"
                } else {
                    "ca_policy_create"
                };
                let mut entry = audit(user, kind, id);
                if restore {
                    entry["notes"] = json!(format!("restored from audit_log id {}", self.source));
                } else {
                    entry["ip"] = json!("127.0.0.1");
                }
                entry["before_state"] = prior;
                entry["after_state"] = row.clone();
                audits.push(entry);
                reasons.push(kind);
                let response = if restore {
                    json!({"id":id})
                } else {
                    row.clone()
                };
                if label == "session" {
                    let mut entry = audit(user, "ca_session_control_update", id);
                    entry["ip"] = json!("127.0.0.1");
                    let mut state = row.clone();
                    state["enabled"] = json!(row["state"] == "on");
                    entry["before_state"] = state.clone();
                    state["session_control"] = json!({"cae":"enabled"});
                    entry["after_state"] = state.clone();
                    row["session_control"] = state["session_control"].clone();
                    audits.push(entry);
                    reasons.push("session_control_update");
                }
                if update {
                    *check::row_mut(rows, "id", &json!(id))? = row;
                } else {
                    let rows = rows.as_array_mut().ok_or("policy rows")?;
                    rows.push(row);
                    rows.sort_by_key(|v| v["id"].as_i64());
                }
                (if action == "create" { 201 } else { 200 }, response)
            }
            "delete" | "restore" => {
                let id = if action == "delete" || label == "repeat" {
                    ALPHA
                } else {
                    GAMMA
                };
                let kind = if action == "delete" {
                    "ca_policy_soft_delete"
                } else {
                    "ca_policy_restore"
                };
                let mut entry = audit(user, kind, id);
                let row = check::row_mut(rows, "id", &json!(id))?;
                entry["before_state"] = row.clone();
                row["updated_at"] = self.window.timestamp(&changed(id)?["updated_at"]).await?;
                row["deleted_at"] = if action == "delete" {
                    row["updated_at"].clone()
                } else {
                    Value::Null
                };
                audits.push(entry);
                reasons.push(kind);
                (204, Value::Null)
            }
            "promote" => {
                let id = if label == "already-on" { DELTA } else { BETA };
                let row = check::row_mut(rows, "id", &json!(id))?;
                let count = if row["state"] == "on" { 0 } else { 2 };
                if count > 0 {
                    let mut entry = audit(user, "ca_policy_promote", id);
                    entry["before_state"] = row.clone();
                    row["state"] = json!("on");
                    row["updated_at"] = self.window.timestamp(&changed(id)?["updated_at"]).await?;
                    entry["after_state"] = row.clone();
                    entry["after_state"]["would_block_snapshot"] = json!(4);
                    audits.push(entry);
                    reasons.push("ca_policy_promote");
                }
                (
                    200,
                    json!({"id":id,"state":"on","promoted_from":"report_only","would_block_users":count}),
                )
            }
            "reorder" => {
                let ids = if label == "missing-ids" {
                    vec![MISSING]
                } else {
                    vec![DELTA, ALPHA, BETA]
                };
                let mut entry = audit(user, "ca_policy_reorder", 0);
                entry["target_id"] = Value::Null;
                entry["ip"] = json!("127.0.0.1");
                let mut order = vec![];
                for (i, id) in ids.into_iter().enumerate() {
                    let priority = (i + 1) * 10;
                    if id != MISSING {
                        let row = check::row_mut(rows, "id", &json!(id))?;
                        row["priority"] = json!(priority);
                        row["updated_at"] =
                            self.window.timestamp(&changed(id)?["updated_at"]).await?;
                    }
                    order.push(json!({"id":id,"priority":priority}));
                }
                entry["after_state"] = json!(order);
                audits.push(entry);
                reasons.push("ca_policy_reorder");
                (204, Value::Null)
            }
            _ => return Err("unknown policy operation".into()),
        })
    }
}
