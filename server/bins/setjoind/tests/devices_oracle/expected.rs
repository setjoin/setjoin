//! Request outcomes and state transitions computed from the seeded devices.
use super::{admin, check, json, plan::*, BoxError, Value};
use tokio_postgres::Client;

pub fn rejection(action: &str, label: &str, second: bool) -> Option<Value> {
    let invalid = (400, "invalid JSON");
    let (status, detail) = match (action, label) {
        (_, "denied" | "wrong-perm")
        | ("policy-create" | "policy-update" | "policy-delete" | "policy-reorder", "foreign") => {
            (403, "Forbidden")
        }
        (
            _,
            "bad-json" | "trailing" | "case-key" | "case-keys" | "unknown-keys" | "typed"
            | "duplicate" | "oversized" | "reason" | "reason-typed" | "null-body" | "empty-body"
            | "array-body" | "typed-int" | "typed-bool" | "typed-scope-id" | "float-int"
            | "float-id" | "typed-id" | "null-ids" | "null-id" | "not-array" | "eof",
        ) => invalid,
        ("transition", "invalid-id") => (400, "invalid device id"),
        ("transition", "unknown-action") => (400, "unknown action; want enroll|approve|revoke"),
        ("transition", "illegal") => (409, "illegal device transition"),
        ("transition", "repeat") if second => (409, "illegal device transition"),
        ("transition", "missing" | "foreign-target" | "zero-id") => (409, "device not found"),
        ("devices-list", "invalid" | "negative" | "no-user" | "zero") => (400, "user_id required"),
        ("mdm-devices", "ignored-query") => (400, "invalid user_id"),
        ("mdm-device", "read-error") => (500, "failed to read device"),
        ("mdm-device" | "mdm-wipe", "invalid" | "wrapper") => (400, "invalid device_id"),
        ("mdm-device" | "mdm-wipe", "missing" | "foreign") => (404, "device not found"),
        ("mdm-wipe", "bad-level") => (400, "level must be 'account' or 'device'"),
        ("policy-delete" | "policy-update", "invalid") => (400, "invalid policy id"),
        ("policy-delete" | "policy-update", "missing") => (404, "policy not found"),
        ("policy-delete", "repeat") if second => (404, "policy not found"),
        ("policy-delete", "last-global") => (409, "cannot delete the last global policy"),
        ("policy-create", "no-name" | "empty-name") => (400, "name is required"),
        ("policy-reorder", "no-ids") => invalid,
        ("policy-reorder", "empty-list") => (400, "ids array is required"),
        _ => {
            let range = "must fit a signed 32-bit integer";
            let (status, field, message) = match label {
                "overflow" if matches!(action, "policy-create" | "policy-update") => {
                    (400, "priority", range)
                }
                "check-fail" if action == "policy-create" => (400, "grace_period_mins", range),
                "check-fail" if action == "policy-update" => (400, "passcode_min_length", range),
                "bad-scope" => (400, "scope_type", "must be 'global', 'group', or 'user'"),
                "bad-complexity" => (
                    400,
                    "passcode_complexity",
                    "must be 'none', 'numeric', 'alphanumeric', or 'complex'",
                ),
                "bad-jailbreak" => (
                    400,
                    "jailbreak_action",
                    "must be 'block', 'quarantine', 'warn_log', or 'none'",
                ),
                "negative-length" => (400, "passcode_min_length", "must be >= 0"),
                "empty-name" => (400, "name", "name cannot be empty"),
                "conflict-level" => (
                    409,
                    "wipe_level",
                    "wipe already in progress at level 'account'",
                ),
                "executed" if action == "mdm-wipe" => (409, "wipe", "wipe already executed"),
                _ => return None,
            };
            let mut v = check::problem(status, "", message);
            v["invalid-params"] = json!([{"field":field,"message":message}]);
            return Some(v);
        }
    };
    Some(check::problem(status, "", detail))
}

fn stamp(row: &tokio_postgres::Row, n: usize) -> Result<Value, BoxError> {
    let raw: String = row.try_get(n)?;
    Ok(json!(raw.parse::<jiff::Timestamp>()?.to_string()))
}

async fn device(db: &Client, fx: &Fx, id: &str) -> Result<Value, BoxError> {
    let row=db.query_one("SELECT to_jsonb(last_checkin_at)#>>'{}',to_jsonb(created_at)#>>'{}',to_jsonb(updated_at)#>>'{}',to_jsonb(wipe_requested_at)#>>'{}',to_jsonb(wipe_acked_at)#>>'{}',to_jsonb(grace_until)#>>'{}' FROM mdm_device_state WHERE device_id::text=$1",&[&id]).await?;
    let status = match id {
        D2 => "non_compliant",
        D4 => "grace",
        _ => "compliant",
    };
    let mut v = json!({"device_id":id,"user_id":if id==D2{fx.b.user}else{fx.a.user},"platform":if matches!(id,D1|D3){"ios"}else{"android"},"device_name":format!("dev-{}",&id[id.len()-4..]),"os_version":"17.2","app_version":"1.4","passcode_set":true,"passcode_compliant":true,"encryption_enabled":true,"jailbroken":false,"jailbreak_method":"","compliance_status":status,"non_compliance_reasons":[],"wipe_requested":"none","last_checkin_at":stamp(&row,0)?,"created_at":stamp(&row,1)?,"updated_at":stamp(&row,2)?});
    if matches!(id, D2 | D3) {
        v["completion"] = json!("client-attested");
        v["wipe_requested_at"] = stamp(&row, 3)?;
        if id == D2 {
            v["non_compliance_reasons"] = json!(["passcode <weak>", "jailbreak & root"]);
            v["wipe_requested"] = json!("pending");
            v["wipe_level"] = json!("device");
        } else {
            v["wipe_requested"] = json!("executed");
            v["wipe_level"] = json!("account");
            v["wipe_acked_at"] = stamp(&row, 4)?;
        }
    }
    if id == D4 {
        v["grace_until"] = stamp(&row, 5)?;
    }
    Ok(v)
}

async fn enrollment(db: &Client, fx: &Fx, id: i64, queue: bool) -> Result<Value, BoxError> {
    let (name, platform, state) = match id {
        L1 => ("laptop", "macos", "enrolled"),
        L2 => ("phone <p>", "ios", "approved"),
        L3 => ("tablet", "android", "unenrolled"),
        L4 => ("old", "windows", "revoked"),
        _ => return Err("fixture device".into()),
    };
    let own = matches!(id, L1 | L3);
    let user = if own { fx.a.user } else { fx.b.user };
    let mut v =
        json!({"id":id,"user_id":user,"device_name":name,"platform":platform,"enroll_state":state});
    let row=db.query_one("SELECT to_jsonb(approved_at)#>>'{}',to_jsonb(revoked_at)#>>'{}',(SELECT to_jsonb(max(created_at))#>>'{}' FROM device_enroll_events WHERE device_id=$1) FROM devices WHERE id=$1",&[&id]).await?;
    if id == L4 {
        v["revoked_at"] = stamp(&row, 1)?;
    }
    if queue {
        let email = format!("dev1-admin@{}", fx.a_domain);
        v["user_email"] = json!(if own {
            email.clone()
        } else {
            format!("dev1-other@{}", fx.b_domain)
        });
        v["user_display_name"] = json!(if own { "dev1-admin" } else { "dev1-other" });
        if matches!(id, L1 | L2) {
            v["enrolled_by"] = json!(fx.a.user);
            v["enrolled_by_email"] = json!(email);
        }
        if id == L2 {
            v["approved_by"] = json!(fx.a.user);
            v["approved_by_email"] = json!(email);
            v["approved_at"] = stamp(&row, 0)?;
        }
        if id != L3 {
            v["last_seen_at"] = stamp(&row, 2)?;
            v["requested_at"] = stamp(&row, 2)?;
        }
    }
    Ok(v)
}

fn policy(id: i64, name: &str) -> Value {
    json!({"id":id,"name":name,"description":"","priority":0,"scope_type":"global","scope_id":null,"enabled":true,"passcode_min_length":6,"passcode_complexity":"numeric","passcode_max_age_days":90,"passcode_history_count":5,"max_failed_attempts":10,"inactivity_lock_mins":5,"block_screenshots":false,"block_copy_paste":false,"require_device_encryption":true,"min_os_version_ios":"","min_os_version_android":"","jailbreak_action":"quarantine","heartbeat_interval_secs":3600,"grace_period_mins":60})
}

pub async fn read(db: &Client, fx: &Fx, action: &str, label: &str) -> Result<Value, BoxError> {
    Ok(match action {
        "mdm-devices" => {
            let mut values = vec![];
            for id in [D1, D4, D3, D2] {
                if id != D2 || label != "foreign" {
                    values.push(device(db, fx, id).await?);
                }
            }
            json!({"devices":values,"total":values.len()})
        }
        "mdm-device" => {
            device(
                db,
                fx,
                match label {
                    "reasons" | "pending" => D2,
                    "executed" => D3,
                    "grace" => D4,
                    _ => D1,
                },
            )
            .await?
        }
        "devices-list" => {
            let devices = match label {
                "missing" | "foreign-target" => vec![],
                "other-user" => vec![L2, L4],
                _ => vec![L1, L3],
            };
            let mut rows = vec![];
            for id in devices {
                rows.push(enrollment(db, fx, id, false).await?);
            }
            json!(rows)
        }
        "queue" => match label {
            "empty" | "q-email" | "foreign-target" => json!([]),
            _ => {
                let id = match label {
                    "success" | "rls" | "foreign" | "head" => L1,
                    "revoked" => L4,
                    "unenrolled" => L3,
                    _ => L2,
                };
                json!([enrollment(db, fx, id, true).await?])
            }
        },
        "policies" => {
            let mut values = vec![];
            if label != "empty" {
                for (id, name, priority) in [
                    (P3, "Contractors", 30),
                    (P2, "Executive <&> \"team\"", 20),
                    (P1, "Baseline", 10),
                ] {
                    let mut v = policy(id, name);
                    v["description"] = json!(format!("d-{id}"));
                    v["priority"] = json!(priority);
                    v["scope_id"] = json!(0);
                    if id == P3 {
                        v["enabled"] = json!(false);
                        v["scope_type"] = json!("group");
                        v["scope_id"] = json!(5);
                    }
                    values.push(v);
                }
            }
            json!({"policies":values,"total":values.len()})
        }
        _ => return Err("unrecognized device query".into()),
    })
}

pub fn mutate_policy(
    p: &Plan,
    action: &str,
    label: &str,
    second: bool,
    rows: &mut Value,
) -> Result<(u16, Value), BoxError> {
    let input: Value = if p.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&p.body)?
    };
    let apply = |v: &mut Value| -> Result<(), BoxError> {
        for (key, value) in input.as_object().ok_or("policy fields")? {
            if !value.is_null() {
                v[key] = value.clone();
            }
        }
        v["touched"] = json!(true);
        Ok(())
    };
    Ok(match action {
        "policy-create" => {
            let id = NEXT_POLICY + i64::from(second);
            let mut v = policy(id, "");
            apply(&mut v)?;
            rows.as_array_mut().ok_or("policies")?.push(v);
            (201, json!({"id":id,"message":"policy created"}))
        }
        "policy-update" => {
            let id = match label {
                "full" => P2,
                "scope-reset" => P3,
                _ => P1,
            };
            apply(check::row_mut(rows, "id", &json!(id))?)?;
            (200, json!({"message":"policy updated"}))
        }
        "policy-delete" => {
            let id = if label == "disabled-global" { P1 } else { P2 };
            rows.as_array_mut()
                .ok_or("policies")?
                .retain(|v| v["id"] != id);
            (200, json!({"message":"policy deleted"}))
        }
        "policy-reorder" => {
            let ids = input["ids"].as_array().ok_or("policy ids")?;
            for (pos, id) in ids.iter().enumerate() {
                if [P1, P2, P3].into_iter().any(|key| key == *id) {
                    let row = check::row_mut(rows, "id", id)?;
                    row["priority"] = json!(ids.len() - pos);
                    row["touched"] = json!(true);
                }
            }
            (200, json!({"message":"policies reordered"}))
        }
        _ => return Err("unexpected policy mutation".into()),
    })
}

pub fn arm(
    fx: &Fx,
    label: &str,
    second: bool,
    rows: &mut Value,
    audit: &mut Vec<Value>,
    notifications: &mut Vec<Value>,
) -> Result<Value, BoxError> {
    let level = if label == "device-level" {
        "device"
    } else {
        "account"
    };
    if !second {
        let state = check::row_mut(&mut rows["mdm_state"], "device_id", &json!(D1))?;
        state["wipe"] = json!("pending");
        state["level"] = json!(level);
        state["requested"] = json!(true);
        state["touched"] = json!(true);
        let scope = if label == "foreign-own" {
            fx.a.domain
        } else {
            0
        };
        rows["device_events"].as_array_mut().ok_or("wipe events")?.push(json!({"type":"wipe_requested","severity":"critical","details":{"armed_by":fx.a.user,"domain_scope":scope,"mdm_device_id":D1,"registry_device_id":null,"wipe_level":level}}));
        audit.push(json!({"user_id":fx.a.user,"action":"mdm_device_wipe_arm","target_type":"mdm_device","target_id":null,"notes":D1,"ip":"127.0.0.1","before_state":{"device_id":D1,"wipe_level":null,"wipe_requested":"none"},"after_state":{"device_id":D1,"owner_user_id":fx.a.user,"wipe_level":level,"wipe_requested":"pending"}}));
        notifications.push(json!({"action":"wipe_armed","device_id":0,"version":0}));
    }
    Ok(json!({"completion":"client-attested","device_id":D1,"level":level,"status":"pending"}))
}

pub fn transition(
    fx: &Fx,
    label: &str,
    rows: &mut Value,
    audit: &mut Vec<Value>,
) -> Result<Value, BoxError> {
    let (id, from, to, reason) = match label {
        "enroll" => (L3, "unenrolled", "enrolled", "onboarding"),
        "revoke" => (L2, "approved", "revoked", "lost <phone> & stolen"),
        "rls" => (L2, "approved", "revoked", "row security"),
        "revoke-enrolled" => (L1, "enrolled", "revoked", ""),
        _ => (
            L1,
            "enrolled",
            "approved",
            match label {
                "no-body" => "",
                "repeat" => "first",
                "rls-own" => "own device row security",
                "valid-reason" => "inspected",
                _ => "looks fine",
            },
        ),
    };
    let actor = fx.a.user;
    let row = check::row_mut(&mut rows["devices"], "id", &json!(id))?;
    check::same("prior enrollment state", &json!(from), &row["state"])?;
    row["state"] = json!(to);
    row["touched"] = json!(true);
    match to {
        "approved" => {
            row["approved"] = json!(true);
            row["approved_by"] = json!(actor);
        }
        "enrolled" => row["enrolled_by"] = json!(actor),
        "revoked" => {
            row["revoked"] = json!(true);
            row["secret_rotated"] = json!(true);
        }
        _ => return Err("unrecognized transition".into()),
    }
    let mut entry = admin::audit(actor, "device_enroll_transition", "device", id);
    entry["notes"] = json!(reason);
    entry["before_state"] = json!({"enroll_state":from});
    entry["after_state"] = json!({"enroll_state":to,"reason":reason});
    audit.push(entry);
    rows["enroll_events"].as_array_mut().ok_or("enrollment events")?.push(json!({"device_id":id,"actor_user_id":actor,"from":from,"to":to,"reason":reason,"new":true}));
    Ok(json!({"device_id":id,"state":to}))
}
