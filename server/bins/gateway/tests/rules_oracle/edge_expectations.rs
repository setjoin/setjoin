//! #833 changes to the frozen Family 9 observations.
use crate::common::BoxError;
use serde_json::{json, Value};

pub fn assert_raw_framing(headers: &serde_json::Map<String, Value>, raw: &str) {
    if !raw.is_empty() {
        assert!(raw.ends_with('\n'), "JSON response must end with a newline");
        assert_eq!(
            headers.get("content-length"),
            Some(&json!([raw.len().to_string()])),
            "Content-Length must match the unredacted wire body"
        );
    } else if let Some(length) = headers.get("content-length") {
        assert_eq!(length, &json!(["0"]), "an empty body has zero bytes");
    }
}

pub fn apply(
    action: &str,
    label: &str,
    instance: &str,
    expected: &mut Value,
    observed: &mut Value,
) -> Result<(), BoxError> {
    let expected = &mut expected["observation"];
    // These frozen cases configure or enqueue rules without applying them.
    // Compare the entire live row, including all three V322 defaults.
    for phase in ["before", "after"] {
        if let Some(rules) = expected["effects"][0][phase]["rules"].as_array_mut() {
            for rule in rules {
                rule["match_count"] = json!(0);
                rule["last_matched_at"] = Value::Null;
                rule["rescue_count"] = json!(0);
            }
        }
    }
    let original_status = expected["response"]["status"]
        .as_u64()
        .ok_or("frozen HTTP status")? as u16;

    if action == "retro-apply" {
        project_retro_workqueue(&mut expected["effects"][0])?;
    }

    if action == "admin-test" {
        replay_expectation(label, instance, expected, observed)?;
    } else if let Some((status, kind, detail)) = rejected(action, label) {
        problem(&mut expected["response"], status, kind, detail, instance);
        expected["effects"][0]["after"] = expected["effects"][0]["before"].clone();
        expected["audit"] = if status == 403 {
            let permission = if matches!(
                action,
                "template-list" | "template-get" | "template-resolve" | "template-visibility-get"
            ) {
                "domains.read|queue.read|reports.read|mail.pipeline|mail.security"
            } else {
                "mail.pipeline"
            };
            json!([audit(
                "console.denied",
                "console",
                Value::Null,
                Value::Null,
                json!({"actor":"x@test","missingPermission":permission,"target":instance}),
                Value::Null,
                json!(instance),
            )])
        } else {
            json!([])
        };
    } else if original_status >= 400 && !action.starts_with("retro-") {
        let old: Value = serde_json::from_str(
            expected["response"]["body"]
                .as_str()
                .ok_or("frozen problem")?,
        )?;
        let detail = old["detail"].as_str().ok_or("frozen problem detail")?;
        let kind = match (original_status, detail) {
            (400, "invalid JSON") => "invalid-json",
            (400, _) => "validation-failed",
            (403, _) => "forbidden",
            (404, _) => "not-found",
            (500, _) => "internal-error",
            _ => {
                return Err(format!("missing EdgeContract expectation for {action}/{label}").into())
            }
        };
        problem(
            &mut expected["response"],
            original_status,
            kind,
            detail,
            instance,
        );
    } else if original_status < 300 {
        preserve_omitted_fields(expected, action, label);
        append_template_audit(expected, action, instance)?;
    }

    // Compare JSON values while retaining all headers and the body framing.
    // The old encoder escaped HTML-sensitive characters and ordered fields differently.
    for response in [&mut expected["response"], &mut observed["response"]] {
        if let Some(raw) = response["body"].as_str().filter(|raw| !raw.is_empty()) {
            let body: Value = serde_json::from_str(raw)?;
            let canonical = format!("{body}\n");
            if response["headers"].get("content-length").is_some() {
                response["headers"]["content-length"] = json!([canonical.len().to_string()]);
            }
            response["body"] = json!(canonical);
        }
    }
    Ok(())
}

// #769 replaces the saved-id operation. Preserve the frozen before/after
// images, notification assertions, wire framing and status-mutant checks.
fn replay_expectation(
    label: &str,
    instance: &str,
    expected: &mut Value,
    observed: &mut Value,
) -> Result<(), BoxError> {
    assert_eq!(instance, "/admin/rules/replay");
    expected["request"] = json!({
        "method":"POST", "path":instance,
        "body": match label {
            "invalid" => "{",
            "missing" => "{}",
            _ => r#"{"conditions":[],"actions":[]}"#,
        },
    });
    let response = &mut expected["response"];
    match label {
        "foreign" | "denied" | "read-console" => {
            problem(response, 403, "forbidden", "Forbidden", instance);
            let permission = if label == "foreign" {
                "org-wide-only surface (domain-scoped principal; domain=<scope-domain>)"
            } else {
                "mail.pipeline"
            };
            expected["audit"] = json!([audit(
                "console.denied",
                "console",
                Value::Null,
                Value::Null,
                json!({"actor":"x@test","missingPermission":permission,"target":instance}),
                Value::Null,
                json!(instance)
            )]);
        }
        "invalid" | "missing" => {
            problem(response, 400, "invalid-json", "invalid JSON", instance);
            expected["audit"] = json!([]);
        }
        "success" | "transport" | "encoded-suffix" => {
            let mut actual: Value = serde_json::from_str(
                observed["response"]["body"]
                    .as_str()
                    .ok_or("missing transport replay")?,
            )?;
            let matches = actual["sampleMatches"]
                .as_array_mut()
                .ok_or("missing replay samples")?;
            let mut ids = std::collections::BTreeSet::new();
            for row in matches {
                let id = row["messageId"].as_i64().ok_or("missing sample id")?;
                assert!(id > 0 && ids.insert(id), "positive, distinct message IDs");
                row["messageId"] = json!("<message>");
            }
            observed["response"]["body"] = json!(format!("{actual}\n"));
            let header = json!({"fromAddr":"oracle@example.test","messageId":"<message>",
                "receivedAt":"<timestamp>","subject":"oracle"});
            let result = json!({
                "totalScanned":4, "matchCount":4, "hurtCount":0,
                "hurtBreakdown":{"replied":0,"marked":0,"trusted":0,"rescued":0},
                "sampleMatches":vec![header;4],"hurtMatches":[]
            });
            response["status"] = json!(200);
            response["body"] = json!(format!("{result}\n"));
            response["headers"]["content-type"] = json!(["application/json"]);
            let mut row = audit(
                "rules.admin_replay",
                "mail_policy",
                Value::Null,
                json!("<actor>"),
                Value::Null,
                Value::Null,
                Value::Null,
            );
            row["ip"] = json!("127.0.0.1");
            expected["audit"] = json!([row]);
        }
        _ => return Err(format!("missing transport replay expectation for {label}").into()),
    }
    Ok(())
}

// #834: Keep the frozen response and legacy seeds. The row created by apply
// now comes with a first chunk, mailbox audit and Rule state in the same commit.
fn project_retro_workqueue(effects: &mut Value) -> Result<(), BoxError> {
    for snapshot in ["before", "after"] {
        let rows = effects[snapshot]["scheduled_actions"]
            .as_array_mut()
            .ok_or("frozen scheduled-action rows")?;
        let mut sweeps = Vec::new();
        if let Some(index) = rows
            .iter()
            .position(|row| row["payload"]["rule_id"] == 961001)
        {
            let row = rows.remove(index);
            sweeps.push(json!({
                "id": row["id"],
                "mailbox_id": row["mailbox_id"],
                "target_rule_id": row["payload"]["rule_id"],
                "window": row["payload"]["window"],
                "dedup_key": row["dedup_key"],
                "status": "pending",
                "processed": 0,
                "total_estimate": 2,
                "rule_state": 1,
                "audit_rows": 1,
                "initial_chunks": 1,
            }));
        }
        effects[snapshot]["rules_retro_sweeps"] = json!(sweeps);
    }
    Ok(())
}

fn rejected(action: &str, label: &str) -> Option<(u16, &'static str, &'static str)> {
    if action == "retro-status" && label == "bad-payload" {
        return Some((503, "service-unavailable", "service unavailable"));
    }
    if action.starts_with("template-") && label == "scoped" {
        return Some((403, "forbidden", "Forbidden"));
    }
    if action == "personal-create" && label == "body-size" {
        return Some((413, "too-large", "request body exceeds the allowed size"));
    }
    if action == "admin-create"
        && matches!(label, "from-template-null" | "from-template-unresolved")
    {
        return Some((400, "validation-failed", "unresolved template placeholder"));
    }
    if action == "admin-create" && label == "blank-name" {
        return Some((400, "validation-failed", "name is required"));
    }
    if matches!(action, "template-create" | "template-update") && label == "bad-category" {
        return Some((400, "validation-failed", "invalid template category"));
    }
    if action == "template-update" && label == "folded" {
        // The supplied empty parameter list cannot orphan a placeholder in the
        // omitted program. The differently cased condition key is ignored.
        return Some((400, "validation-failed", "invalid rule program or operand"));
    }
    if action == "personal-create" && label == "bad-priority" {
        return Some((400, "validation-failed", "invalid rule configuration"));
    }
    if action == "personal-create" && label.starts_with("block-") {
        return Some((
            400,
            "validation-failed",
            "send-time action is not allowed on personal rules (organize-only)",
        ));
    }
    if label.starts_with("from-template-")
        && matches!(label, "from-template-invalid" | "from-template-type")
    {
        return Some((400, "invalid-json", "invalid JSON"));
    }
    if matches!(
        action,
        "personal-create"
            | "personal-update"
            | "admin-create"
            | "admin-update"
            | "template-create"
            | "template-update"
    ) && (matches!(
        label,
        "bad-run-on"
            | "huge-priority"
            | "sort-overflow"
            | "duplicate"
            | "null-entry"
            | "null-program"
            | "null-body"
            | "missing-program"
            | "trailing"
            | "raw-surrogate"
            | "string-surrogate"
            | "object-actions"
            | "object-conditions"
            | "many-conditions"
            | "scalar-entry"
            | "type-number"
    ) || (action.ends_with("create") && matches!(label, "empty-body" | "folded")))
    {
        return Some((400, "invalid-json", "invalid JSON"));
    }
    None
}

fn problem(response: &mut Value, status: u16, kind: &str, detail: &str, instance: &str) {
    let body = format!(
        "{}\n",
        json!({
            "type": format!("https://setjoin.com/errors/{kind}"),
            "title": setjoin_http_wire::problem::title(status),
            "status": status,
            "detail": detail,
            "instance": instance,
        })
    );
    response["status"] = json!(status);
    response["headers"]["content-type"] = json!(["application/problem+json"]);
    response["headers"]["content-language"] = json!(["en"]);
    response["headers"]["content-length"] = json!([body.len().to_string()]);
    response["body"] = json!(body);
}

fn preserve_omitted_fields(expected: &mut Value, action: &str, label: &str) {
    let effects = &mut expected["effects"][0];
    let (table, id, fields): (&str, i64, &[&str]) = match (action, label) {
        ("personal-update" | "admin-update", "empty-body") => {
            ("rules", 961001, &["enabled", "priority"])
        }
        ("personal-update", "folded") => ("rules", 961001, &["name"]),
        ("template-update", "empty-body") => ("templates", 961011, &["description"]),
        _ => return,
    };
    let Some(before) = find(&effects["before"][table], id).cloned() else {
        return;
    };
    if let Some(after) = effects["after"][table]
        .as_array_mut()
        .into_iter()
        .flatten()
        .find(|row| row["id"] == id)
    {
        for field in fields {
            after[*field] = before[*field].clone();
        }
    }
    if action == "admin-update" {
        for field in fields {
            expected["audit"][0]["after_state"][*field] = before[*field].clone();
        }
    }
}

fn find(rows: &Value, id: i64) -> Option<&Value> {
    rows.as_array()?.iter().find(|row| row["id"] == id)
}

fn append_template_audit(
    expected: &mut Value,
    action: &str,
    instance: &str,
) -> Result<(), BoxError> {
    let effects = &expected["effects"][0];
    let before = &effects["before"]["templates"];
    let after = &effects["after"]["templates"];
    let id = match action {
        "template-create" => {
            let response: Value = serde_json::from_str(
                expected["response"]["body"]
                    .as_str()
                    .ok_or("create response")?,
            )?;
            response["id"].as_i64().ok_or("created template id")?
        }
        "template-update" | "template-delete" | "template-visibility-set" => instance
            .split('/')
            .nth(3)
            .ok_or("template path id")?
            .parse()?,
        _ => return Ok(()),
    };
    let metadata = |row: &Value| {
        json!({
            "name": row["name"], "category": row["category"], "enabled": row["enabled"],
            "sort_order": row["sort_order"],
        })
    };
    let (action, before, after) = match action {
        "template-create" => {
            let row = find(after, id).ok_or("created template row")?;
            (
                "rule_template_create",
                Value::Null,
                json!({"name":row["name"],"category":row["category"]}),
            )
        }
        "template-update" => (
            "rule_template_update",
            metadata(find(before, id).ok_or("template before update")?),
            metadata(find(after, id).ok_or("template after update")?),
        ),
        "template-delete" => (
            "rule_template_delete",
            json!({"name": find(before, id).ok_or("deleted template row")?["name"]}),
            Value::Null,
        ),
        _ => {
            let body: Value = serde_json::from_str(
                expected["request"]["body"]
                    .as_str()
                    .ok_or("visibility request")?,
            )?;
            let hidden = body["hidden"].as_bool().unwrap_or(false);
            (
                "rule_template_visibility_set",
                Value::Null,
                json!({"user_id":body["userId"],"hidden":hidden}),
            )
        }
    };
    expected["audit"] = json!([audit(
        action,
        "rule_template",
        json!(id),
        json!("<actor>"),
        before,
        after,
        Value::Null,
    )]);
    Ok(())
}

fn audit(
    action: &str,
    target_type: &str,
    target_id: Value,
    user_id: Value,
    before: Value,
    after: Value,
    notes: Value,
) -> Value {
    json!({
        "action":action,"after_state":after,"before_state":before,"checksum":"<checksum>",
        "id":"<audit>","ip":null,"notes":notes,"occurred_at":"<timestamp>","target_id":target_id,
        "target_type":target_type,"user_id":user_id,
    })
}
