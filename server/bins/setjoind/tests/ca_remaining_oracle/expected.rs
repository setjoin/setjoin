//! Console response and transaction expectations. The business fields come from
//! the seeded principals, the posted command and the independently observed prior rows.
use super::*;
use reports::Fixture;
pub fn is_read(action: &str) -> bool {
    matches!(
        action,
        "gate"
            | "loc-list"
            | "str-list"
            | "tpl-list"
            | "doctor"
            | "principals"
            | "bg-get"
            | "sessions-log"
            | "signin"
            | "why"
            | "impact"
            | "simulate"
            | "diff"
            | "coverage"
            | "export"
            | "risk-list"
    )
}
fn gate(label: &str) -> Option<Value> {
    let (status,title,detail)=match label{
 "cae-deny"|"cae-notify"=>(403,"access_blocked","authzgates block"),
 "cae-fail-closed"=>(403,"access_blocked","eval error (fail closed — cache never loaded)"),
 "cae-revoked"=>(401,"session_revoked","Session has been revoked. Sign in again."),
 "cae-step-up"=>(401,"step_up_required","authzgates step up"),
 "cae-sif-expired"=>(401,"sign_in_frequency","Session expired — re-authenticate."),
 "cae-dpop-missing"|"cae-dpop-replay"=>(401,"token_binding_failed","Token binding verification failed."),
 "trust-missing"=>(403,"device_compliance_unverifiable","Device compliance could not be verified from this token. Sign in again from your device."),
 "trust-quarantine"=>(403,"Forbidden","Device is quarantined. Check compliance status in device settings."),
 "trust-revoked"=>(403,"Forbidden","This device's access has been revoked. Contact your administrator."),
 "trust-wipe"=>(403,"Forbidden","Device has been wiped. Contact your administrator."),
 "lockdown-deny"|"lockdown-foreign"|"lockdown-invalid"|"lockdown-unapproved"|"lockdown-revoked"=>(403,"Forbidden","device not enrolled — contact your administrator"),
 _=>return None
 };
    let mut v = check::problem(status, "", detail);
    v["title"] = json!(title);
    if title == "access_blocked" {
        v["remediation"] = json!("");
    }
    if title == "token_binding_failed" {
        v["code"] = json!("dpop_admission");
    }
    if label.starts_with("lockdown-") {
        v["code"] = json!("BZ095");
    }
    Some(v)
}

pub fn failure(action: &str, label: &str, repeat: bool) -> Option<Value> {
    let (status, detail) = match (action, label) {
        ("gate", _) => return gate(label),
        (
            "str-list" | "sessions-log" | "tpl-list" | "coverage" | "doctor" | "export" | "bg-get"
            | "risk-list",
            "invalid",
        ) => (400, "invalid URL encoding"),
        ("diff", "null-component") | ("import", "bad-shape") => (400, "invalid JSON"),
        (_, "denied") => (403, "Forbidden"),
        ("impact", "foreign") => (404, "policy not found"),
        ("risk-reset", "foreign" | "missing") => (404, "user_risk not found"),
        ("signin" | "revoke", "foreign") => {
            (403, "target user is outside your administrative scope")
        }
        ("risk-list" | "sessions-log", "foreign") => return None,
        (_, "foreign") => (403, "organization-wide access.policy grant required"),
        ("str-update", "missing") => (404, "authentication strength not found"),
        ("loc-delete" | "loc-update", "missing") => (404, "location not found"),
        ("loc-restore" | "loc-delete", "repeat") if repeat => (404, "location not found"),
        ("loc-create" | "str-create", "repeat") if repeat => (500, "request failed"),
        ("loc-update" | "loc-delete" | "loc-restore", "invalid") => (400, "invalid location ID"),
        ("loc-create" | "loc-update", "empty-name") => (400, "name is required"),
        ("loc-create", "bad-cidr" | "bare-ip") => (
            400,
            "cidrs must contain valid CIDR ranges (e.g. 10.0.0.0/8)",
        ),
        ("loc-restore", "conflict") => (409, "another active location already uses this name"),
        ("str-update" | "str-delete", "invalid") => (400, "invalid strength ID"),
        ("str-update", "builtin") => (400, "built-in auth strengths cannot be modified"),
        ("str-delete", "builtin") => (400, "built-in auth strengths cannot be deleted"),
        ("str-create", "no-slug") => (400, "slug is required"),
        ("simulate", "missing-signin") => (400, "from_signin: row not found or invalid"),
        ("diff" | "import" | "loc-create" | "simulate" | "str-create", "invalid")
        | (_, "folded" | "unknown" | "bad-combinations" | "bad-element") => (400, "invalid JSON"),
        ("bg-set", "invalid" | "null-element") => (400, "invalid JSON: expected array of user IDs"),
        ("bg-set", "empty") => (400, "at least one user ID required"),
        ("impact", "invalid") => (400, "invalid policy ID"),
        ("impact", "bad-window") => (400, "request failed"),
        ("import", "bad-mode") => (422, "mode must be merge, replace or prune"),
        ("import", "bad-version") => (422, "unsupported policy schema version"),
        ("tpl-instantiate", "invalid") => (400, "unknown policy template"),
        ("risk-reset" | "revoke", "invalid") => (400, "invalid user id"),
        ("why", "invalid") => (400, "since must be one of: 24h, 7d, 30d"),
        ("why", "required") => (400, "user or correlation_id is required"),
        ("why", "notfound") => (404, "user not found"),
        ("signin", "invalid") => (400, "user_id or correlation_id required"),
        _ => return None,
    };
    Some(check::problem(status, "", detail))
}

#[derive(Default)]
pub struct Evidence {
    pub audits: Vec<Value>,
    reasons: Vec<String>,
    sessions: Vec<Value>,
}
impl Evidence {
    pub async fn check(
        &self,
        window: &admin::Window<'_>,
        events: Vec<String>,
        revocations: Vec<String>,
    ) -> Result<(), BoxError> {
        if self.reasons.len() != events.len() {
            return Err(format!(
                "wanted {} change events, got {}",
                self.reasons.len(),
                events.len()
            )
            .into());
        }
        for (text, reason) in events.iter().zip(&self.reasons) {
            let v: Value = serde_json::from_str(text)?;
            let at = window.timestamp(&v["at"]).await?;
            check::same("policy change", &json!({"at":at,"reason":reason}), &v)?;
        }
        let sessions = revocations
            .iter()
            .map(|v| serde_json::from_str::<Value>(v))
            .collect::<Result<Vec<_>, _>>()?;
        check::same(
            "session notifications",
            &json!(self.sessions),
            &json!(sessions),
        )?;
        Ok(())
    }
}

pub async fn device_events(
    label: &str,
    before: &mut Value,
    after: &Value,
    window: &admin::Window<'_>,
) -> Result<(), BoxError> {
    if matches!(
        label,
        "lockdown-allow" | "lockdown-external" | "lockdown-unapproved"
    ) {
        let v = &after["device_auth_nonces"][0];
        let claimed = window.timestamp(&v["claimed_at"]).await?;
        let lifetime = window
            .db
            .query_one(
                "SELECT ($1::text::timestamptz + interval '660 seconds')=$2::text::timestamptz",
                &[&claimed.as_str(), &v["expires_at"].as_str()],
            )
            .await?
            .get::<_, bool>(0);
        if !lifetime {
            return Err("device expiry".into());
        }
        before["device_auth_nonces"] = json!([{"device_id":946010,"nonce":format!("authzgates-{label}"),"claimed_at":claimed,"expires_at":v["expires_at"]}]);
    }
    Ok(())
}

pub struct Change<'a> {
    pub f: &'a Fixture<'a>,
    pub window: &'a admin::Window<'a>,
    pub rows: &'a mut Value,
    pub after: &'a Value,
    pub evidence: &'a mut Evidence,
}

fn find<'a>(rows: &'a Value, key: &str, id: &Value) -> Result<&'a Value, BoxError> {
    rows.as_array()
        .ok_or("rows")?
        .iter()
        .find(|row| row[key] == *id)
        .ok_or_else(|| format!("missing {key}").into())
}

impl Change<'_> {
    fn new_id(&self, table: &str) -> Result<i64, BoxError> {
        let prior = self.rows[table].as_array().ok_or("prior rows")?;
        let mut new = self.after[table]
            .as_array()
            .ok_or("current rows")?
            .iter()
            .filter(|r| !prior.iter().any(|v| v["id"] == r["id"]));
        let id = new
            .next()
            .and_then(|row| row["id"].as_i64())
            .filter(|v| *v > 0)
            .ok_or_else(|| format!("missing new {table} ID"))?;
        if new.next().is_some() {
            return Err(format!("more than one added {table} row").into());
        }
        Ok(id)
    }
    fn record(&mut self, table: &str, value: Value, insert: bool) -> Result<(), BoxError> {
        if insert {
            let rows = self.rows[table].as_array_mut().ok_or("prior rows")?;
            rows.push(value);
            rows.sort_by_key(|v| v["id"].as_i64());
        } else {
            let id = value["id"].clone();
            *check::row_mut(&mut self.rows[table], "id", &id)? = value;
        }
        Ok(())
    }
    async fn settings(&mut self, action: &str, label: &str) -> Result<(u16, Value), BoxError> {
        let (family, op) = action.split_once('-').ok_or("setting")?;
        let location = family == "loc";
        let entity = if location {
            "named_location"
        } else {
            "auth_strength"
        };
        let table = if location {
            "named_locations"
        } else {
            "auth_strengths"
        };
        let create = op == "create";
        let id = if create {
            self.new_id(table)?
        } else {
            match action {
                "loc-update" => LOC_B,
                "loc-delete" => LOC_A,
                "loc-restore" => LOC_T,
                _ => STR_X,
            }
        };
        let operation = if action == "str-delete" {
            "delete_noop"
        } else {
            op
        };
        let reason = format!("ca_{entity}_{operation}");
        let mut entry = admin::audit(self.f.a, &reason, entity, id);
        entry["ip"] = json!("127.0.0.1");
        let mut row = if create {
            json!({"id":id})
        } else {
            find(&self.rows[table], "id", &json!(id))?.clone()
        };
        if !create {
            entry["before_state"] = row.clone();
        }
        if action != "str-delete" {
            let changed = find(&self.after[table], "id", &json!(id))?;
            row["updated_at"] = self.window.timestamp(&changed["updated_at"]).await?;
            if create {
                row["created_at"] = self.window.timestamp(&changed["created_at"]).await?;
            }
        }
        match action {
            "loc-create" | "loc-update" => {
                let bare = label == "no-arrays";
                row["deleted_at"] = Value::Null;
                row["name"] = json!(if bare { "ca2-bare" } else { "ca2-new" });
                row["is_trusted"] = json!(!bare);
                row["ip_ranges"] = if bare {
                    json!([])
                } else {
                    json!(["198.51.100.0/24"])
                };
                row["countries"] = if bare { json!([]) } else { json!(["US", "CA"]) };
                row["description"] = json!(if bare { "" } else { "made <here> & now" });
            }
            "loc-delete" => row["deleted_at"] = row["updated_at"].clone(),
            "loc-restore" => row["deleted_at"] = Value::Null,
            "str-create" => {
                let empty = label == "raw-null";
                row["builtin"] = json!(false);
                row["description"] = json!("");
                row["name"] = json!(if empty { "n" } else { "New <one>" });
                row["slug"] = json!(if empty { "ca2-null" } else { "ca2-new" });
                row["min_acr"] = json!(if empty { "aal1" } else { "aal2" });
                row["requirement"] = if empty {
                    json!([])
                } else {
                    json!([["password", "totp"], ["webauthn"]])
                };
            }
            "str-update" if matches!(label, "partial" | "raw-null") => {
                row["name"] = json!("only-name")
            }
            "str-update" => {
                row["name"] = json!("Renamed");
                row["min_acr"] = json!("aal3");
                row["requirement"] = json!([["totp"]]);
            }
            "str-delete" => {}
            _ => return Err("unexpected location or strength operation".into()),
        }
        entry["after_state"] = row.clone();
        self.record(table, row, create)?;
        self.evidence.audits.push(entry);
        self.evidence.reasons.push(reason);
        Ok(if op == "delete" {
            (204, Value::Null)
        } else {
            (200, json!({"id":id}))
        })
    }

    async fn add_policy(&mut self, import: bool, second: bool) -> Result<(u16, Value), BoxError> {
        let table = "conditional_access_policies";
        let create = !(import && second);
        let id = if create {
            self.new_id(table)?
        } else {
            let existing = find(&self.rows[table], "name", &json!("ca2-imp"))?;
            existing["id"].as_i64().ok_or("import id")?
        };
        let persisted = find(&self.after[table], "id", &json!(id))?;
        let created = if create {
            self.window.timestamp(&persisted["created_at"]).await?
        } else {
            find(&self.rows[table], "id", &json!(id))?["created_at"].clone()
        };
        let updated = self.window.timestamp(&persisted["updated_at"]).await?;
        let mut row = json!({"id":id,"name":"ca2-imp","priority":9760,"description":"imported <x>","scope_type":"global","scope_target":"","state":"report_only","conditions":{"client_type":"web"},"actions":{"operator":"all","grants":[{"type":"allow"}]},"exclude_users":[],"exclude_groups":[],"session_control":{},"deleted_at":null,"created_from_template":"","created_at":created,"updated_at":updated});
        let (reason, status, body) = if import {
            (
                "ca_policy_import",
                200,
                json!({"mode":"merge","applied":1,"created":usize::from(create),"updated":usize::from(!create),"pruned":0}),
            )
        } else {
            row["name"] = json!("Require MFA for admins");
            row["description"]=json!("Require multi-factor authentication for all members of the Super Admin role group.");
            row["priority"] = json!(20);
            row["scope_type"] = json!("role");
            row["scope_target"] = json!("1");
            row["conditions"] = json!({});
            row["actions"] = json!({"operator":"all","grants":[{"action":"step_up","methods":["totp","webauthn","push"]}],"reason":"MFA required for admin access"});
            row["created_from_template"] = json!("mfa-for-admins");
            row["exclude_users"] = json!([self.f.a, self.f.t]);
            ("ca_template_instantiate", 201, row.clone())
        };
        let mut entry = admin::audit(self.f.a, reason, "conditional_access_policy", id);
        if import {
            entry["target_id"] = Value::Null;
        }
        entry["after_state"] = body.clone();
        self.evidence.reasons.push(reason.into());
        self.evidence.audits.push(entry);
        self.record(table, row, create)?;
        Ok((status, body))
    }

    async fn revoke(&mut self) -> Result<(u16, Value), BoxError> {
        let table = "session_revocations";
        let id = self.new_id(table)?;
        let persisted = find(&self.after[table], "id", &json!(id))?;
        let from = self.window.timestamp(&persisted["not_before"]).await?;
        let created = self.window.timestamp(&persisted["created_at"]).await?;
        let expires = &persisted["expires_at"];
        let expires_in_window:bool=self.window.db.query_one("SELECT ($1::text::timestamptz - interval '31 days') BETWEEN $2::text::timestamptz AND clock_timestamp()",&[&expires.as_str(),&self.window.started]).await?.get(0);
        if !expires_in_window {
            return Err("unexpected revocation expiry".into());
        }
        let payload = json!({"scope":"all","user_id":self.f.t,"jti":null,"family_id":null,"not_before":from,"expires_at":expires});
        let mut row = payload.clone();
        row["id"] = json!(id);
        row["reason"] = json!("admin_revoke_all");
        row["created_at"] = created;
        row["created_by"] = json!(self.f.a);
        // A later all-sessions revocation supersedes the prior one for that user only.
        self.rows[table]
            .as_array_mut()
            .ok_or("revocations")?
            .retain(|r| r["user_id"] != self.f.t || r["scope"] != "all");
        self.record(table, row, true)?;
        let mut entry = admin::audit(self.f.a, "revoke_user_sessions", "user", self.f.t);
        entry["after_state"] = payload.clone();
        self.evidence.audits.push(entry);
        self.evidence.sessions.push(payload);
        Ok((200, json!({"revocation_id":id})))
    }

    pub async fn apply(
        &mut self,
        action: &str,
        label: &str,
        second: bool,
    ) -> Result<(u16, Value), BoxError> {
        match action {
            "tpl-instantiate" | "import" => {
                return self.add_policy(action == "import", second).await
            }
            "revoke" => return self.revoke().await,
            "risk-reset" => {
                let target = if label == "scoped-own" {
                    self.f.b
                } else {
                    self.f.t
                };
                let mut entry = admin::audit(self.f.a, "user_risk.reset", "user_risk", target);
                entry["ip"] = json!("127.0.0.1");
                entry["notes"] = json!("");
                entry["after_state"] = json!({"action":"risk_reset","user_id":target});
                self.evidence.audits.push(entry);
                let snapshot = find(&self.after["user_risk"], "user_id", &json!(target))?;
                let now = self.window.timestamp(&snapshot["updated_at"]).await?;
                let row = check::row_mut(&mut self.rows["user_risk"], "user_id", &json!(target))?;
                *row = json!({"user_id":target,"level":"none","score":0,"signals":[],"remediated_at":now,"updated_at":now});
            }
            "bg-set" => {
                let key = json!("ca_break_glass_user_ids");
                let changed = find(&self.after["system_config"], "key", &key)?;
                let row = check::row_mut(&mut self.rows["system_config"], "key", &key)?;
                let mut entry = admin::audit(self.f.a, "ca_break_glass_set", "system_config", 0);
                entry["ip"] = json!("127.0.0.1");
                entry["target_id"] = Value::Null;
                entry["before_state"] = row["value"].clone();
                row["value"] = json!([self.f.a, self.f.t]);
                row["updated_by"] = json!(self.f.a);
                row["updated_at"] = self.window.timestamp(&changed["updated_at"]).await?;
                entry["after_state"] = row["value"].clone();
                self.evidence.audits.push(entry);
                self.evidence.reasons.push("break_glass_set".into());
            }
            _ => return self.settings(action, label).await,
        }
        Ok((204, Value::Null))
    }
}
