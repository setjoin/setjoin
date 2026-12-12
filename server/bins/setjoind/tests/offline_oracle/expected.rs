//! Offline policy, state transition and sync notification contracts.
use super::{plan::Plan, Fx, REQUEST_ID};
use crate::calendar_mail_checks::{denied, jsonb, row, Reply, Window};
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::check;
use tokio_postgres::Client;

fn reducer(status: u16, path: &str, code: &str, detail: &str) -> Value {
    let remediation = match status {
        409 => "Refresh current state, resolve the conflict, and retry.",
        403 => "Complete the required authorization, approval, or recovery step before retrying.",
        404 => "Refresh the target identifier and retry only if the resource still exists.",
        400 => "Correct the invalid policy field and retry.",
        _ => panic!("unsupported offline refusal"),
    };
    let mut problem = check::problem(status, path, detail);
    problem["type"] = json!(format!(
        "https://setjoin.com/problems/reducer/{}",
        code.to_ascii_lowercase()
    ));
    problem["code"] = json!(code);
    problem["retryable"] = json!(false);
    problem["remediation"] = json!(remediation);
    problem
}

fn refusal(action: &str, label: &str, path: &str, repeated: bool) -> Option<Value> {
    let plain = |status, detail| check::problem(status, "", detail);
    let transition = |detail: &str| {
        if action == "wipe" {
            check::problem(409, "", detail)
        } else {
            reducer(409, path, "BZ100", detail)
        }
    };
    Some(match (action, label) {
        (_, "denied") => plain(403, "Forbidden"),
        ("preview", "read-error") => plain(500, "preview failed"),
        (_, "read-error") => plain(500, "database error"),
        ("approve", "audit-error" | "notify-error") => plain(500, "device action failed"),
        ("ack", "audit-error" | "notify-error") => plain(500, "ack failed"),
        ("create", "audit-error" | "notify-error" | "write-error" | "int32-overflow") => {
            plain(400, "failed to save policy")
        }
        ("policy" | "update" | "delete" | "approve" | "deny" | "revoke", "invalid") => {
            plain(400, "invalid id")
        }
        ("wipe", "invalid") => plain(400, "invalid device id"),
        ("policy", "missing") => plain(404, "policy not found"),
        ("delete", "last-global") => reducer(
            409,
            path,
            "BZ099",
            "cannot delete the last global offline policy",
        ),
        ("delete", "repeat") if repeated => reducer(404, path, "BZ099", "policy not found"),
        ("delete" | "update", "missing") => reducer(404, path, "BZ099", "policy not found"),
        ("create", "bad-scope") => reducer(400, path, "BZ099", "invalid offline policy scope"),
        ("create", "negative-days" | "no-name") => {
            reducer(400, path, "BZ099", "invalid offline policy value")
        }
        ("preview", "bad-target") => plain(400, "invalid targetUserId"),
        ("preview", "bad-device") => plain(400, "invalid deviceId"),
        ("preview", "foreign" | "missing") => reducer(403, path, "BZ002", "access denied"),
        (
            "create" | "update" | "preview",
            "null" | "duplicate-null" | "unknown-field" | "trailing" | "partial-qos" | "too-large"
            | "typed" | "fraction" | "invalid",
        ) => plain(400, "invalid JSON"),
        ("ack", "spoofed-owner" | "typed" | "trailing" | "invalid" | "zero-id") => {
            plain(400, "device_id required")
        }
        ("approve" | "deny" | "revoke" | "wipe", "foreign") => {
            transition("device 986002 not found")
        }
        ("approve", "missing") => transition("device 9999999 not found"),
        ("approve", "approved") => transition("illegal transition approved \u{2192} approved"),
        ("deny", "approved") => transition("illegal transition approved \u{2192} denied"),
        ("revoke" | "wipe", "pending") => transition("illegal transition pending \u{2192} revoked"),
        ("approve", "repeat") if repeated => {
            transition("illegal transition approved \u{2192} approved")
        }
        ("deny", "repeat") if repeated => transition("illegal transition denied \u{2192} denied"),
        ("revoke" | "wipe", "repeat") if repeated => {
            transition("illegal transition revoked \u{2192} revoked")
        }
        _ => return None,
    })
}

fn size(label: &str) -> Value {
    // Two primary messages each contain 2 UTF-8 text bytes and 9 HTML
    // bytes. The secondary mailbox contributes one 5-byte text message.
    let windows = ["7d", "30d", "90d", "180d", "365d", "all"];
    let primary = match label {
        "empty" => {
            return json!({"buckets":windows.map(|w|json!({"window":w,"messageCount":0,"bodyBytes":0}))})
        }
        "windows" => [0, 1, 1, 2, 2, 2],
        "deleted" => [1; 6],
        _ => [2; 6],
    };
    let buckets = windows
        .into_iter()
        .zip(primary)
        .map(|(window, n)| json!({"window":window,"messageCount":n+1,"bodyBytes":n*11+5}))
        .collect::<Vec<_>>();
    json!({"buckets":buckets})
}

fn read(action: &str, label: &str, fx: &Fx, initial: &Value) -> Result<Value, BoxError> {
    Ok(match action {
        "policies" => {
            let mut items = initial["policies"].as_array().unwrap().clone();
            items.sort_by_key(|p| std::cmp::Reverse(p["priority"].as_i64()));
            Value::Array(items)
        }
        "policy" => row(&initial["policies"], "id", &json!(985001))?.clone(),
        "enabled" => json!({"enabled":true}),
        "size" => size(label),
        "pending" if matches!(label, "foreign" | "populated") => json!([{
            "id":986001,"user_id":fx.a.user,"platform":"desktop","device_name":"Own desktop","offline_approval":"pending","last_seen_at":"2026-01-02T00:00:00+00:00"
        }]),
        "pending" => json!([]),
        "preview" => {
            let source = json!({"policyId":"985001","scope":"global"});
            json!({"mailboxId":fx.a.mailbox.to_string(),"deviceId":"986001","projection":{
                "allowed":false,"approvalState":"pending","maxOfflineDays":30,"wipeOnLogout":"admin_default","requireApproval":true,
                "syncQoS":{"schemaVersion":1,"backgroundAllowed":false,
                    "requested":{"optIn":false,"backgroundSyncEnabled":true,"automaticNetwork":"unmetered","attachmentPrefetch":"never"},
                    "effective":{"automaticNetwork":"never","attachmentPrefetch":"never"},
                    "sources":{"automaticNetwork":source,"attachmentPrefetch":source}}
            }})
        }
        _ => return Err("missing offline read".into()),
    })
}

#[derive(Default)]
pub(super) struct Changes {
    pub receipt: Option<&'static str>,
    pub audit: Vec<Value>,
    pub global: Vec<Value>,
    pub own: Vec<Value>,
}
impl Changes {
    fn audit(&mut self, user: i64, action: &str, target: i64, before: Value, after: Value) {
        let kind = if action.starts_with("offline_policy") {
            "offline_policy"
        } else {
            "user_device"
        };
        self.audit.push(
            json!({"user_id":user,"action":action,"target_type":kind,"target_id":target,
            "before_state":before,"after_state":after,"ip":null,"notes":null}),
        );
    }
}
pub(super) struct Call<'a> {
    pub action: &'a str,
    pub label: &'a str,
    pub p: &'a Plan,
    pub fx: &'a Fx,
    pub attempt: usize,
}

impl Call<'_> {
    pub async fn verify(
        &self,
        c: &Client,
        reply: &Reply,
        expected: &mut Value,
        after: &Value,
        window: &Window,
    ) -> Result<Changes, BoxError> {
        let Self {
            action,
            label,
            p,
            fx,
            attempt,
        } = *self;
        let mut changes = Changes::default();
        let repeated = attempt != 0;
        if let Some(problem) = refusal(action, label, &p.path, repeated) {
            let status = problem["status"].as_u64().unwrap() as u16;
            let headers = if problem["instance"] != "" {
                &[("content-language", "en")][..]
            } else {
                &[]
            };
            reply.json(REQUEST_ID, status, &problem, headers)?;
            if label == "denied" {
                let permission = match action {
                    "approve" | "deny" | "revoke" | "wipe" => "mam.write",
                    "pending" => "mam.read",
                    _ => "mail.offline_policy",
                };
                changes.audit.push(denied(&p.path, permission));
                changes.receipt = Some("console.denied");
            }
            return Ok(changes);
        }
        if p.method == "GET" || action == "preview" {
            let value = read(action, label, fx, expected)?;
            let body = if action == "size" || action == "enabled" {
                format!("{value}\n")
            } else {
                jsonb(c, &value).await?
            };
            reply.json_stream(REQUEST_ID, 200, &body, p.head, body.len() > 2048)?;
            if !p.head && !matches!(action, "enabled" | "size") && reply.body != body {
                return Err("offline JSONB rendering changed".into());
            }
            return Ok(changes);
        }
        // A real cut has its wire response checked by the harness. It either
        // commits the normal change once or leaves no trace.
        if label == "commit-before" {
            return Ok(changes);
        }
        changes.receipt = Some("offline.command");
        let bell = json!({"type":"capsChanged"});
        let ok = || json!({"status":"ok"});
        let (status, response) = match action {
            "create" | "update" => {
                let creating = action == "create";
                let id = if creating {
                    985100 + attempt as i64
                } else {
                    985001
                };
                let stored = row(&after["policies"], "id", &json!(id))?;
                let stamp = window.stamp(&stored["updated_at"])?;
                let qos = label == "qos";
                let before = if creating {
                    Value::Null
                } else {
                    row(&expected["policies"], "id", &json!(id))?.clone()
                };
                let created = if creating {
                    stamp.clone()
                } else {
                    before["created_at"].clone()
                };
                let mut policy = json!({"id":id,"name":"New <policy> & value","scope_type":"global","scope_id":null,
                    "enabled":true,"max_offline_days":60,"require_approval":false,"priority":8,
                    "wipe_on_logout":"admin_default","background_sync_allowed":!qos,
                    "automatic_network_max":if qos {"any"}else{"unmetered"},
                    "attachment_prefetch_max":if qos {"always"}else{"never"},
                    "created_at":created,"updated_at":stamp});
                if label != "no-audit" {
                    changes.audit(fx.a.user, "offline_policy_set", id, before, policy.clone());
                }
                if label != "no-notify" {
                    changes.global.push(bell);
                }
                if label == "double-bump" {
                    // The injected second update follows the ordinary audit.
                    policy["priority"] = json!(9);
                }
                if creating {
                    expected["policies"].as_array_mut().unwrap().push(policy);
                } else {
                    *check::row_mut(&mut expected["policies"], "id", &json!(id))? = policy;
                }
                (if creating { 201 } else { 200 }, json!({"id":id}))
            }
            "delete" => {
                let prior = row(&expected["policies"], "id", &json!(985001))?.clone();
                expected["policies"]
                    .as_array_mut()
                    .unwrap()
                    .retain(|p| p["id"] != 985001);
                changes.audit(
                    fx.a.user,
                    "offline_policy_delete",
                    985001,
                    prior,
                    Value::Null,
                );
                changes.global.push(bell);
                (200, json!({"status":"deleted"}))
            }
            "ack" => {
                // Missing and foreign device IDs get the same public response,
                // but the BZ101 rollback leaves no receipt or state change.
                if matches!(label, "missing" | "negative-id" | "foreign") {
                    changes.receipt = None;
                } else {
                    let (actor, id, device) = if label == "peer-ack" {
                        (fx.b.user, 986002, 985011)
                    } else {
                        (fx.a.user, 986001, 985010)
                    };
                    let record = row(&after["devices"], "id", &json!(id))?;
                    let when = window.stamp(&record["wipe_acked_at"])?;
                    check::row_mut(&mut expected["devices"], "id", &json!(id))?["wipe_acked_at"] =
                        when.clone();
                    changes.audit(
                        actor,
                        "offline_device_wipe_ack",
                        device,
                        Value::Null,
                        json!({"wipe_acked_at":when}),
                    );
                    changes.own.push(bell);
                }
                (200, ok())
            }
            "approve" | "deny" | "revoke" | "wipe" => {
                let record = row(&after["devices"], "id", &json!(986001))?;
                let device = check::row_mut(&mut expected["devices"], "id", &json!(986001))?;
                let when = window.stamp(&record["offline_approval_at"])?;
                let (state, event) = match action {
                    "approve" => ("approved", "offline_device_approve"),
                    "deny" => ("denied", "offline_device_deny"),
                    _ => ("revoked", "offline_device_revoke"),
                };
                device["offline_approval"] = json!(state);
                device["offline_approval_at"] = when.clone();
                device["offline_approval_by"] = json!(fx.a.user);
                let mut details = json!({"offline_approval":state});
                if state == "revoked" {
                    device["wipe_requested"] = json!(true);
                    device["wipe_type"] = json!("selective");
                    device["wipe_at"] = when;
                    details["wipe_requested"] = json!(true);
                    changes
                        .own
                        .push(json!({"type":"offline.wipe","deviceId":985010}));
                } else {
                    changes.own.push(bell);
                }
                changes.audit(fx.a.user, event, 986001, Value::Null, details);
                if action == "wipe" {
                    (202, json!({"device_id":986001,"status":"wipe_requested"}))
                } else {
                    (200, ok())
                }
            }
            _ => return Err("missing offline write expectation".into()),
        };
        if label != "commit-after" {
            reply.json(REQUEST_ID, status, &response, &[])?;
        }
        Ok(changes)
    }
}
