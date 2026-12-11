//! Rule template queries, parameter binding, and audited instantiation.
use super::{admin_envelope, deadline, done, invalid, project_text0, s, user_envelope};
use serde::Deserialize;
use serde_json::Value;
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_pg::{CommandOutcome, ReceiptCommand, Row, StatementFailure};
use std::collections::HashMap;

pub(super) fn raw(text: &str) -> String {
    let (mut out, mut quoted, mut escaped) = (String::new(), false, false);
    for c in text.chars() {
        if quoted {
            out.push(c);
            if escaped {
                escaped = false
            } else if c == '\\' {
                escaped = true
            } else if c == '"' {
                quoted = false
            }
        } else if !matches!(c, ' ' | '\t' | '\r' | '\n') {
            out.push(c);
            if c == '"' {
                quoted = true
            }
        }
    }
    out
}

fn item(r: &Row, detail: bool) -> Result<String, StatementFailure> {
    let enabled = if detail {
        format!(
            ",\"enabled\":{}",
            r.try_get::<_, bool>(9).map_err(|_| invalid())?
        )
    } else {
        String::new()
    };
    let id: i64 = r.try_get(0).map_err(|_| invalid())?;
    let desc = r
        .try_get::<_, Option<String>>(2)
        .map_err(|_| invalid())?
        .unwrap_or_default();
    Ok(format!(
        "{{\"actions\":{},\"category\":{},\"conditions\":{},\"description\":{}{enabled},\"id\":{id},\"isSystem\":{},\"name\":{},\"parameters\":{},\"sortOrder\":{}}}",
        raw(r.try_get(5).map_err(|_| invalid())?),
        s(r.try_get(3).map_err(|_| invalid())?),
        raw(r.try_get(4).map_err(|_| invalid())?),
        s(&desc),
        r.try_get::<_, bool>(7).map_err(|_| invalid())?,
        s(r.try_get(1).map_err(|_| invalid())?),
        raw(r.try_get(6).map_err(|_| invalid())?),
        r.try_get::<_, i32>(8).map_err(|_| invalid())?
    ))
}

pub async fn list(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    admin_view: bool,
) -> Result<String, StatementFailure> {
    let mut tx = tx_factory.begin_user_read(user).await?;
    let rows = if admin_view {
        tx.query_iterated_contract(&crate::sql::TEMPLATE_LIST_ADMIN, &[])
            .await?
    } else {
        let uid = user.user().get();
        tx.query_iterated_contract(&crate::sql::TEMPLATE_LIST_USER, &[&uid])
            .await?
    };
    tx.finish().await?;
    Ok(done(format!(
        "[{}]",
        rows.iter()
            .filter_map(|r| item(r, false).ok())
            .collect::<Vec<_>>()
            .join(",")
    )))
}

pub async fn get(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    id: i64,
) -> Result<Option<String>, StatementFailure> {
    let rows = tx_factory
        .run_user_read_contract(user, &crate::sql::TEMPLATE_GET, &[&id])
        .await?;
    rows.first().map(|r| item(r, true).map(done)).transpose()
}

pub struct Resolved {
    pub name: String,
    pub category: String,
    pub conditions: String,
    pub actions: String,
    pub parameters: String,
}

fn decode_resolved(rows: &[Row]) -> Result<Option<Resolved>, StatementFailure> {
    let Some(r) = rows.first() else {
        return Ok(None);
    };
    Ok(Some(Resolved {
        name: r.try_get(0).map_err(|_| invalid())?,
        category: r.try_get(1).map_err(|_| invalid())?,
        conditions: r.try_get(2).map_err(|_| invalid())?,
        actions: r.try_get(3).map_err(|_| invalid())?,
        parameters: r.try_get(4).map_err(|_| invalid())?,
    }))
}

pub async fn load(
    tx_factory: &TxFactory,
    proof: &AdminPermissionProof,
    id: i64,
) -> Result<Option<Resolved>, StatementFailure> {
    let rows = tx_factory
        .run_admin_read_contract(proof, &crate::sql::TEMPLATE_LOAD, &[&id])
        .await?;
    decode_resolved(&rows)
}

pub async fn resolve(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    id: i64,
) -> Result<Option<String>, StatementFailure> {
    let rows = tx_factory
        .run_user_read_contract(user, &crate::sql::TEMPLATE_LOAD_USER, &[&id])
        .await?;
    Ok(decode_resolved(&rows)?.map(|t| {
        done(format!(
            "{{\"actions\":{},\"category\":{},\"conditions\":{},\"id\":{id},\"name\":{},\"parameters\":{}}}",
            raw(&t.actions),
            s(&t.category),
            raw(&t.conditions),
            s(&t.name),
            raw(&t.parameters)
        ))
    }))
}

pub async fn create(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    t: &super::input::Template,
    op: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let enabled = t.enabled.unwrap_or(true);
    let sort = t.sort.unwrap_or(0);
    let digest = format!(
        "{}:{:?}:{}:{:?}:{:?}:{:?}:{enabled}:{sort}",
        t.name, t.description, t.category, t.conditions.0, t.actions.0, t.parameters.0
    );
    let envelope = user_envelope(user, op, "template.create", &digest);
    tx_factory
        .run_user_write_contract_pipelined(
            user,
            &envelope,
            deadline(),
            &crate::sql::TEMPLATE_CREATE,
            &[
                &t.name,
                &t.description,
                &t.category,
                &t.conditions.0,
                &t.actions.0,
                &t.parameters.0,
                &enabled,
                &sort,
            ],
            Some(ReceiptCommand {
                family: "F09",
                command: "template.create",
            }),
            project_text0,
        )
        .await
}

pub async fn update(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    id: i64,
    t: &super::input::Template,
    op: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let digest = format!(
        "{id}:{}:{:?}:{}:{:?}:{:?}:{:?}:{:?}:{:?}",
        t.name,
        t.description,
        t.category,
        t.conditions.0,
        t.actions.0,
        t.parameters.0,
        t.enabled,
        t.sort
    );
    let envelope = user_envelope(user, op, "template.update", &digest);
    tx_factory
        .run_user_write_contract_pipelined(
            user,
            &envelope,
            deadline(),
            &crate::sql::TEMPLATE_UPDATE,
            &[
                &id,
                &t.name,
                &t.description,
                &t.category,
                &t.conditions.0,
                &t.actions.0,
                &t.parameters.0,
                &t.enabled,
                &t.sort,
            ],
            Some(ReceiptCommand {
                family: "F09",
                command: "template.update",
            }),
            project_text0,
        )
        .await
}

pub async fn delete(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    id: i64,
    op: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let envelope = user_envelope(user, op, "template.delete", &id.to_string());
    tx_factory
        .run_user_write_contract_pipelined(
            user,
            &envelope,
            deadline(),
            &crate::sql::TEMPLATE_DELETE,
            &[&id],
            Some(ReceiptCommand {
                family: "F09",
                command: "template.delete",
            }),
            project_text0,
        )
        .await
}

pub async fn visibility(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    id: i64,
) -> Result<String, StatementFailure> {
    let mut tx = tx_factory.begin_user_read(user).await?;
    let rows = tx
        .query_iterated_contract(&crate::sql::TEMPLATE_VISIBILITY_LIST, &[&id])
        .await?;
    tx.finish().await?;
    let items = rows
        .iter()
        .filter_map(|r| {
            let user = r
                .try_get::<_, Option<i64>>(0)
                .ok()?
                .map(|v| v.to_string())
                .unwrap_or("null".into());
            let hidden = r.try_get::<_, bool>(1).ok()?;
            Some(format!("{{\"hidden\":{hidden},\"userId\":{user}}}"))
        })
        .collect::<Vec<_>>();
    Ok(done(format!("[{}]", items.join(","))))
}

pub async fn set_visibility(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    id: i64,
    t: &super::input::Visibility,
    op: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let contract = if t.hidden {
        &crate::sql::TEMPLATE_VISIBILITY_HIDE
    } else {
        &crate::sql::TEMPLATE_VISIBILITY_SHOW
    };
    let envelope = user_envelope(
        user,
        op,
        "template.visibility",
        &format!("{id}:{:?}:{}", t.user_id, t.hidden),
    );
    tx_factory
        .run_user_write_contract_pipelined(
            user,
            &envelope,
            deadline(),
            contract,
            &[&id, &t.user_id],
            Some(ReceiptCommand {
                family: "F09",
                command: "template.visibility",
            }),
            project_text0,
        )
        .await
}

#[derive(Deserialize)]
struct Parameter {
    key: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    required: bool,
}

fn valid_email(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    address.len() <= 254
        && local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&byte)
                })
        })
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn contains_placeholder(text: &str) -> bool {
    text.split_inclusive("}}").any(|part| {
        part.strip_suffix("}}")
            .and_then(|prefix| prefix.rsplit_once("{{"))
            .is_some_and(|(_, key)| !key.is_empty() && !key.contains(['{', '}']))
    })
}

fn bind_leaves(value: &mut Value, bindings: &HashMap<&str, &str>) -> Result<(), &'static str> {
    match value {
        Value::Array(items) => {
            for item in items {
                bind_leaves(item, bindings)?;
            }
        }
        Value::Object(fields) => {
            for field in fields.values_mut() {
                bind_leaves(field, bindings)?;
            }
        }
        Value::String(text) => {
            if let Some(replacement) = text
                .strip_prefix("{{")
                .and_then(|key| key.strip_suffix("}}"))
                .and_then(|key| bindings.get(key))
            {
                *text = (*replacement).to_owned();
            }
            // Inspect the resulting leaf without substituting it a second time.
            if contains_placeholder(text) {
                return Err("unresolved template placeholder");
            }
        }
        _ => {}
    }
    Ok(())
}

fn bind_programs(
    mailbox_id: i64,
    template: &Resolved,
    params: &HashMap<String, Option<String>>,
) -> Result<(Value, Value), &'static str> {
    if mailbox_id <= 0 {
        return Err("a primary mailbox is required");
    }

    let parameters: Vec<Parameter> = serde_json::from_str(&template.parameters)
        .map_err(|_| "invalid template parameter declarations")?;
    let mut bindings = HashMap::new();
    for parameter in &parameters {
        let value = params.get(&parameter.key).and_then(Option::as_deref);
        if parameter.required && value.is_none_or(|value| value.trim().is_empty()) {
            return Err("missing required template parameter");
        }
        if let Some(value) = value {
            if parameter.kind == "email" && !valid_email(value) {
                return Err("invalid email template parameter");
            }
            bindings.insert(parameter.key.as_str(), value);
        }
    }

    let mut conditions =
        serde_json::from_str(&template.conditions).map_err(|_| "invalid template conditions")?;
    let mut actions =
        serde_json::from_str(&template.actions).map_err(|_| "invalid template actions")?;
    bind_leaves(&mut conditions, &bindings)?;
    bind_leaves(&mut actions, &bindings)?;
    Ok((conditions, actions))
}

pub async fn instantiate(
    tx_factory: &TxFactory,
    proof: &AdminPermissionProof,
    mailbox_id: i64,
    t: &Resolved,
    params: &HashMap<String, Option<String>>,
    op: [u8; 16],
) -> Result<CommandOutcome<String, StatementFailure>, &'static str> {
    let (conditions, actions) = bind_programs(mailbox_id, t, params)?;
    let (conditions, actions) = (conditions.to_string(), actions.to_string());
    let digest = format!("{mailbox_id}:{}:{conditions}:{actions}", t.name);
    let envelope = admin_envelope(proof, op, "admin.from-template", &digest);
    let outcome = tx_factory
        .run_admin_audited_reducer_contract(
            proof,
            &envelope,
            deadline(),
            &crate::sql::TEMPLATE_INSTANTIATE,
            &[&mailbox_id, &t.name, &conditions, &actions],
            Some(ReceiptCommand {
                family: "F09",
                command: "admin.from-template",
            }),
            |rows, _| project_text0(rows),
        )
        .await;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn template(name: &str, conditions: Value, actions: Value, parameters: Value) -> Resolved {
        Resolved {
            name: name.into(),
            category: "general".into(),
            conditions: conditions.to_string(),
            actions: actions.to_string(),
            parameters: parameters.to_string(),
        }
    }

    fn parameter(key: &str, kind: &str) -> Value {
        json!({"key": key, "type": kind, "required": true})
    }

    fn inputs(entries: &[(&str, &str)]) -> HashMap<String, Option<String>> {
        entries
            .iter()
            .map(|&(k, v)| (k.into(), Some(v.into())))
            .collect()
    }

    #[test]
    fn binds_all_builtin_program_shapes() {
        let forward = |address| json!({"type": "forward_to", "params": {"address": address}});
        let category = |label| json!({"type": "categorize", "params": {"category": label}});
        let sender = |value| json!([{"field": "from_addr", "op": "equals", "value": value}]);
        let subject = |value| json!([{"field": "subject", "op": "contains", "value": value}]);
        let mute = |list_id, address| {
            json!({
                "operator": "AND", "conditions": [
                    {"field": "list_id", "op": "equals", "value": list_id},
                    {"operator": "NOT", "conditions": [
                        {"field": "to_or_cc", "op": "equals", "value": address}
                    ]}
                ]
            })
        };
        let nonspam = json!([{"field": "spam_score", "op": "lt", "value": "5.0"}]);
        let spam = json!([{"field": "spam_score", "op": "gt", "value": "7.0"}]);
        let mute_action = json!([{"type": "mute_thread"}]);
        let archive = json!([{"type": "archive"}]);
        let trash = json!([{"type": "delete"}]);
        let discard = json!({"type": "discard"});
        let read = json!({"type": "mark_read"});
        let address_param = json!([parameter("address", "email")]);
        let sender_param = json!([parameter("sender", "email")]);
        let address = "desk+test@sub.target.test";
        let from = "sender@source.test";
        let list = "announce.list.test";
        let label = "Project news";
        let keyword = "Weekly report";
        let args = inputs(&[
            ("address", address),
            ("sender", from),
            ("list_id", list),
            ("my_address", address),
            ("label", label),
            ("keyword", keyword),
        ]);

        let cases = [
            (
                template(
                    "Auto-forward all mail",
                    json!([]),
                    json!([forward("{{address}}")]),
                    address_param.clone(),
                ),
                (json!([]), json!([forward(address)])),
            ),
            (
                template(
                    "Forward non-spam only",
                    nonspam.clone(),
                    json!([forward("{{address}}")]),
                    address_param.clone(),
                ),
                (nonspam, json!([forward(address)])),
            ),
            (
                template(
                    "Forward & keep copy",
                    json!([]),
                    json!([forward("{{address}}"), category("Forwarded")]),
                    address_param.clone(),
                ),
                (json!([]), json!([forward(address), category("Forwarded")])),
            ),
            (
                template(
                    "Forward only (skip inbox)",
                    json!([]),
                    json!([forward("{{address}}"), discard]),
                    address_param,
                ),
                (json!([]), json!([forward(address), discard])),
            ),
            (
                template(
                    "Smart Mute",
                    mute("{{list_id}}", "{{my_address}}"),
                    mute_action.clone(),
                    json!([
                        parameter("list_id", "text"),
                        parameter("my_address", "email")
                    ]),
                ),
                (mute(list, address), mute_action),
            ),
            (
                template(
                    "Auto-archive from sender",
                    sender("{{sender}}"),
                    archive.clone(),
                    sender_param.clone(),
                ),
                (sender(from), archive),
            ),
            (
                template(
                    "Auto-label by sender",
                    sender("{{sender}}"),
                    json!([category("{{label}}")]),
                    json!([parameter("sender", "email"), parameter("label", "text")]),
                ),
                (sender(from), json!([category(label)])),
            ),
            (
                template(
                    "Move to Trash from sender",
                    sender("{{sender}}"),
                    trash.clone(),
                    sender_param,
                ),
                (sender(from), trash),
            ),
            (
                template(
                    "Auto-delete spam",
                    spam.clone(),
                    json!([discard]),
                    json!([]),
                ),
                (spam, json!([discard])),
            ),
            (
                template(
                    "Mark newsletters as read",
                    subject("{{keyword}}"),
                    json!([read, category("{{label}}")]),
                    json!([parameter("keyword", "text"), parameter("label", "text")]),
                ),
                (subject(keyword), json!([read, category(label)])),
            ),
        ];
        for (template, expected) in cases {
            assert_eq!(
                bind_programs(1, &template, &args),
                Ok(expected),
                "{}",
                template.name
            );
        }
    }

    #[test]
    fn rejects_missing_null_and_blank_required_parameters() {
        let template = template(
            "Required even when unused",
            json!([]),
            json!([]),
            json!([parameter("label", "text")]),
        );
        let cases = [
            HashMap::new(),
            HashMap::from([("label".into(), None)]),
            inputs(&[("label", " \t\n")]),
        ];
        for params in cases {
            assert_eq!(
                bind_programs(1, &template, &params),
                Err("missing required template parameter")
            );
        }
    }

    #[test]
    fn rejects_placeholder_shaped_input_without_binding_it_again() {
        let template = template(
            "Newsletter",
            json!([{"value": "{{keyword}}"}]),
            json!([{"category": "{{label}}"}]),
            json!([parameter("keyword", "text"), parameter("label", "text")]),
        );
        for keyword in ["{{label}}", "prefix {{label}}", "{{{label}}}"] {
            let params = inputs(&[("keyword", keyword), ("label", "News")]);
            assert_eq!(
                bind_programs(1, &template, &params),
                Err("unresolved template placeholder")
            );
        }
    }

    #[test]
    fn only_binds_declared_exact_string_values() {
        let declarations = json!([{"key": "word", "type": "text"}]);
        let params = inputs(&[("word", "News"), ("unknown", "ignored")]);
        for text in ["prefix {{word}}", "{{unknown}}"] {
            let template = template(
                "Unbound",
                json!([{"value": text}]),
                json!([]),
                declarations.clone(),
            );
            assert_eq!(
                bind_programs(1, &template, &params),
                Err("unresolved template placeholder")
            );
        }
        let template = template(
            "Object key",
            json!({"{{word}}": "{{word}}"}),
            json!([]),
            declarations,
        );
        assert_eq!(
            bind_programs(1, &template, &params),
            Ok((json!({"{{word}}": "News"}), json!([])))
        );
    }

    #[test]
    fn treats_quotes_and_json_metacharacters_as_literal_text() {
        let template = template(
            "Custom",
            json!([]),
            json!([{"category": "{{label}}"}]),
            json!([parameter("label", "text")]),
        );
        let label = "News \"quoted\" \\ {\"priority\":1}\n& more";
        let (_, bound) = bind_programs(1, &template, &inputs(&[("label", label)])).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&bound.to_string()).unwrap(),
            json!([{"category": label}])
        );
    }

    #[test]
    fn rejects_invalid_email_parameters() {
        let template = template(
            "Forward",
            json!([]),
            json!([{"address": "{{address}}"}]),
            json!([parameter("address", "email")]),
        );
        for address in [
            "@target.test",
            "desk@",
            "desk@@target.test",
            "desk @target.test",
            "desk@target.test\n",
            "desk\u{7f}@target.test",
            "desk..a@target.test",
            "desk@target..test",
            "desk@-target.test",
            "desk@target_.test",
            "<desk@target.test>",
        ] {
            assert_eq!(
                bind_programs(1, &template, &inputs(&[("address", address)])),
                Err("invalid email template parameter"),
                "{address:?}"
            );
        }
    }

    #[test]
    fn rejects_nonpositive_mailboxes() {
        let template = template("Mailbox required", json!([]), json!([]), json!([]));
        for mailbox_id in [0, -1] {
            assert_eq!(
                bind_programs(mailbox_id, &template, &HashMap::new()),
                Err("a primary mailbox is required")
            );
        }
    }
}
