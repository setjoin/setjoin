//! Platform settings. Compare all applicable table rows across each request,
//! including untouched settings and both mailboxes on a welcome-mail send.
use super::{admin, check, fixture::Account, rows, system, BoxError, Client, Effects};
use serde_json::{json, Value};
use setjoin_schema::feature_registry::{COMPILED_REGISTRY_DIGEST, DEFINITIONS};
use std::collections::BTreeMap;

type Records = BTreeMap<String, Value>;

#[derive(Default)]
pub(super) struct Snapshot {
    toggles: Records,
    registry: Value,
    auth: Records,
    mail: Vec<Value>,
    history: Vec<Value>,
    violations: Vec<Value>,
    readiness: Value,
}

impl Snapshot {
    pub(super) async fn read(
        db: &Client,
        a: &Account,
        b: &Account,
        action: &str,
    ) -> Result<Self, BoxError> {
        let mut data = Self::default();
        let sod = action.starts_with("sod-");
        if sod || action.starts_with("features-") {
            for r in rows(db, "SELECT to_jsonb(f)::text FROM feature_toggles f").await? {
                data.toggles
                    .insert(r["key"].as_str().ok_or("toggle key")?.into(), r);
            }
            data.registry = rows(
                db,
                "SELECT to_jsonb(s)::text FROM feature_toggle_registry_state s",
            )
            .await?
            .pop()
            .ok_or("registry singleton")?;
            data.readiness = rows(db, "SELECT admin_switch_readiness()::text")
                .await?
                .pop()
                .ok_or("readiness")?;
            if sod {
                data.violations=rows(db,"SELECT jsonb_build_object('violationType',violation_type,'subject',subject,'detail',detail)::text FROM admin_sod_precheck()").await?;
            }
        }
        match action{
  "admin-health"=>data.history=rows(db,"SELECT to_jsonb(h)::text FROM health_history h ORDER BY id").await?,
  "auth-list"|"auth-update"=>{
   for r in rows(db,"SELECT to_jsonb(m)::text FROM auth_methods m").await?{
    data.auth.insert(r["slug"].as_str().ok_or("slug")?.into(),r);
   }
  },
  "welcome-test"=>data.mail=db.query("SELECT jsonb_build_object('mailbox',mailbox_id,'subject',subject,'body_text',body_text,'body_html',body_html,'from_addr',from_addr,'from_name',from_name,'to',to_addrs,'raw_ref',raw_ref,'message_id',message_id,'size_bytes',size_bytes,'has_attachments',has_attachments)::text FROM messages WHERE mailbox_id IN ($1,$2) ORDER BY id",&[&a.mailbox,&b.mailbox]).await?.into_iter().map(|r|serde_json::from_str(&r.get::<_,String>(0))).collect::<Result<Vec<_>,_>>()?,
  _=>{}
 }
        Ok(data)
    }
    fn value(&self) -> Value {
        json!({"toggles":self.toggles,"registry":self.registry,"auth":self.auth,"messages":self.mail,"history":self.history,"readiness":self.readiness})
    }
}

fn audit(
    a: &Account,
    action: &str,
    kind: &str,
    before: &Value,
    after: &Value,
    reason: &str,
) -> Value {
    json!({"user_id":a.user,"action":action,"ip":"127.0.0.1","target_type":kind,"target_id":null,"before_state":before,"after_state":after,"notes":reason})
}

fn change(e: &mut Effects, payload: Value) {
    e.notify
        .push(json!({"channel":"config_changed","payload":payload}));
}

fn features(snap: &Snapshot) -> Value {
    let mut keys: BTreeMap<_, _> = DEFINITIONS
        .into_iter()
        .map(|(name, default)| (name, Some(default)))
        .collect();
    for key in snap.toggles.keys() {
        keys.entry(key).or_default();
    }
    let mode = &snap.registry["mode"];
    let mut list = vec![];
    for (key, default) in keys {
        let db = snap.toggles.get(key);
        let stored = db.and_then(|r| r["enabled"].as_bool());
        let enabled = stored.unwrap_or(default.unwrap_or(true));
        let (effective, source) = match key {
            "feature.kerberos" | "feature.ad_sync" => (false, "environment"),
            "feature.dnssec" => (false, "environment"),
            _ if default.is_none() && mode == "enforce" => (false, "default"),
            _ if stored.is_some() => (enabled, "database"),
            _ => (enabled, "default"),
        };
        let (change_mode, disable, requires, confirm) = match key {
            "feature.imap"
            | "feature.smtp_inbound"
            | "feature.smtp_submission"
            | "feature.ldap_gal"
            | "feature.caldav"
            | "feature.carddav" => ("disconnect-live-clients", "immediate", vec![], false),
            "feature.conditional_access"
            | "feature.device_trust_enforcement"
            | "feature.device_lockdown"
            | "feature.require_mfa"
            | "feature.disable_basic_auth"
            | "feature.token_binding"
            | "feature.user_risk" => ("live", "immediate", vec![], true),
            "feature.meet_recording"
            | "feature.meet_captions"
            | "feature.meet_semantic_recording"
            | "feature.meet_local_recording" => (
                "live",
                "stop-admission-drain-existing",
                vec!["feature.meet"],
                false,
            ),
            "feature.meet_document_presentation" => (
                "live",
                "stop-admission-drain-existing",
                vec!["feature.meet", "feature.drive"],
                false,
            ),
            _ => ("", "", vec![], false),
        };
        list.push(json!({"key":key,"enabled":enabled,"storedEnabled":stored,"defaultEnabled":default.unwrap_or(true),
    "description":db.and_then(|r|r["description"].as_str()).unwrap_or_default(),
    "classification":if default.is_some(){"known"}else{"unknown"},"registryMode":mode,"gatewayEffective":effective,"gatewaySource":source,
    "authserverEffective":null,"authserverSource":"not_reported","changeMode":change_mode,"disableBehavior":disable,
    "dependencies":requires,"confirmationRequired":confirm}));
    }
    Value::Array(list)
}

fn feature_error(
    reply: &admin::Reply,
    status: u16,
    path: &str,
    code: &str,
    detail: &str,
) -> Result<(), BoxError> {
    let mut problem = check::problem(status, path, detail);
    problem["type"] = json!(format!(
        "https://setjoin.com/problems/feature-registry/{code}"
    ));
    problem["code"] = json!(code);
    reply.problem(&problem)
}

#[allow(clippy::too_many_arguments)]
async fn feature_write(
    a: &Account,
    action: &str,
    label: &str,
    path: &str,
    key: &str,
    win: &admin::Window<'_>,
    reply: &admin::Reply,
    snap: &mut Snapshot,
    now: &Snapshot,
    e: &mut Effects,
) -> Result<(), BoxError> {
    let bad = |code, message| feature_error(reply, 400, path, code, message);
    let conflict = |code| feature_error(reply, 409, path, code, "conflict");
    match label {
        "scoped" if action == "features-set" => {
            e.denied(path, "system.config");
            return reply.problem(&check::problem(403, "", "Forbidden"));
        }
        "invalid-key" => {
            return bad(
                "invalid_feature_key",
                "feature key must use dotted lowercase segments",
            )
        }
        "sod-key" => {
            return feature_error(
                reply,
                403,
                path,
                "protected_feature_key",
                "use the dedicated SoD mode endpoint",
            )
        }
        "no-reason" => return bad("reason_required", "X-Audit-Reason is required"),
        "long-reason" => {
            return bad(
                "invalid_audit_reason",
                "audit reason must be at most 1024 UTF-8 bytes and contain no control characters",
            )
        }
        "bad-json" | "unknown-field" | "typed" | "array" | "oversize" | "folded" | "empty-mode" => {
            return bad(
                "invalid_request",
                "request must be bounded JSON with only documented fields",
            )
        }
        "trailing" | "trailing-garbage" => {
            return bad("invalid_request", "request must contain one JSON object")
        }
        "no-enabled" | "null-enabled" => return bad("invalid_request", "enabled is required"),
        "invalid-mode" => return bad("invalid_registry_mode", "mode must be observe or enforce"),
        "known" => return conflict("known_feature_delete_forbidden"),
        "enforce-unknown" => {
            return conflict(if action == "features-mode" {
                "feature_registry_unknown_rows"
            } else {
                "unknown_feature_forbidden"
            })
        }
        "enforce-skew" => return conflict("feature_registry_skew"),
        _ => {}
    }
    let reason = "operator request";
    match action {
        "features-set" => {
            let enabled = label != "off";
            e.commands.push("admin_switch_update");
            let before = snap.toggles.get(key).cloned().unwrap_or_default();
            let updated = win
                .timestamp(&now.toggles.get(key).ok_or("missing feature")?["updated_at"])
                .await?;
            let mut after = json!({"key":key,"enabled":enabled,"description":before["description"],"updated_at":updated});
            snap.toggles.insert(key.to_owned(), after.clone());
            after["sidecarReadiness"] = snap.readiness.clone();
            e.audit.push(audit(
                a,
                "feature_toggle.set",
                "feature_toggle",
                &before,
                &after,
                reason,
            ));
            change(e, json!({"key":key,"enabled":enabled}));
            change(
                e,
                json!({"key":key,"enabled":enabled,"classification":if label=="new-key"{"unknown"}else{"known"}}),
            );
            reply.empty(204)
        }
        "features-delete" => {
            e.commands.push("feature_toggle_delete_unknown");
            if let Some(before) = snap.toggles.remove(key) {
                e.audit.push(audit(
                    a,
                    "feature_toggle.delete_unknown",
                    "feature_toggle",
                    &before,
                    &Value::Null,
                    reason,
                ));
                change(e, json!({"key":key,"deleted":true,"reload":true}));
            }
            reply.empty(204)
        }
        "features-mode" => {
            let mode = if label == "enforce" {
                "enforce"
            } else {
                "observe"
            };
            e.commands.push("feature_toggle_registry_mode_set");
            let after = json!({"mode":mode,"registry_digest":COMPILED_REGISTRY_DIGEST});
            e.audit.push(audit(
                a,
                "feature_registry.mode_set",
                "feature_toggle_registry",
                &snap.registry,
                &after,
                reason,
            ));
            snap.registry["mode"] = json!(mode);
            snap.registry["updated_at"] = win.timestamp(&now.registry["updated_at"]).await?;
            change(e, json!({"registryMode":mode,"reload":true}));
            reply.expect(
                200,
                &json!({"mode":mode,"registryDigest":COMPILED_REGISTRY_DIGEST}),
            )
        }
        _ => Err("invalid feature action".into()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn sod(
    a: &Account,
    action: &str,
    label: &str,
    path: &str,
    win: &admin::Window<'_>,
    reply: &admin::Reply,
    before: &mut Snapshot,
    now: &Snapshot,
    e: &mut Effects,
) -> Result<(), BoxError> {
    let key = "dengbao.sod_mode";
    let toggle = before.toggles.get_mut(key).ok_or("missing SoD toggle")?;
    if matches!(label, "bad-json" | "typed" | "empty-object" | "folded") {
        return reply.problem(&check::problem(
            400,
            path,
            "request body must be JSON with an 'enabled' boolean",
        ));
    }
    if action == "sod-set" && label != "enable-violations" {
        e.commands.push("sod_mode_set");
    }
    if action == "sod-get" || label == "enable-violations" {
        let clean = matches!(label, "clean" | "on");
        if before.violations.is_empty() != clean {
            return Err("separation of duties fixture mismatch".into());
        }
        let (status, body) = if action == "sod-get" {
            (
                200,
                json!({"enabled":toggle["enabled"],"violations":before.violations}),
            )
        } else {
            // The Edge contract specifies Admin.SodModeConflictBody for this 409.
            (
                409,
                json!({"error":"等保三级 SoD mode cannot be enabled: unresolved separation-of-duties violations","violations":before.violations}),
            )
        };
        // The precheck may emit violations in any order. Compare every field in
        // the multiset before checking the complete response and headers.
        let mut actual = reply.json()?;
        let expected = body["violations"].as_array().ok_or("violations")?;
        let mut sorted = expected.clone();
        sorted.sort_by_key(Value::to_string);
        let values = actual["violations"]
            .as_array_mut()
            .ok_or("missing violations")?;
        values.sort_by_key(Value::to_string);
        check::same("violations", &json!(sorted), &json!(values))?;
        let mut want = body;
        want["violations"] = reply.json()?["violations"].clone();
        if status == 409 {
            check::reply(
                reply.status,
                &reply.headers,
                &reply.bytes,
                status,
                Some("application/json"),
            )?;
            check::api_headers(&reply.headers, admin::REQUEST, &[])?;
            check::same("mode conflict", &want, &reply.json()?)?;
            return Ok(());
        }
        return reply.expect(status, &want);
    }
    let enabled = label == "enable-clean";
    let after = json!({"key":key,"enabled":enabled,"sidecarReadiness":before.readiness});
    e.audit.push(audit(
        a,
        if enabled {
            "sod_mode_enable"
        } else {
            "sod_mode_disable"
        },
        "feature_toggle",
        &json!({"key":key,"enabled":toggle["enabled"]}),
        &after,
        "",
    ));
    toggle["enabled"] = json!(enabled);
    toggle["updated_at"] = win.timestamp(&now.toggles[key]["updated_at"]).await?;
    change(e, json!({"key":key,"enabled":enabled}));
    reply.expect(200, &json!({"enabled":enabled}))
}

fn health(label: &str, reply: &admin::Reply) -> Result<(), BoxError> {
    let mut checks = vec![];
    if label != "empty" {
        checks.push(json!({"check_name":"big","status":"ok","value":12345678901234567000u64,"threshold":1e-7,"details":"wide","checked_at":"2026-10-01T12:00:00Z"}));
        checks.push(json!({"check_name":"db","status":"warn","value":13,"threshold":20,"details":"newer <&>","checked_at":"2026-10-01T10:00:00.123456Z"}));
        checks.push(json!({"check_name":"disk","status":"ok","value":0,"threshold":0,"details":"","checked_at":"2026-10-01T11:00:00Z"}));
        if label == "null-details" {
            checks.push(json!({"check_name":"nulldetails","status":"ok","value":1,"details":"","checked_at":"2026-10-01T11:00:00Z"}));
        }
        checks.push(json!({"check_name":"queue","status":"ok","details":"idle","checked_at":"2026-10-01T10:00:00Z"}));
        if label == "error" {
            checks.push(json!({"check_name":"smtp","status":"error","details":"refused","checked_at":"2026-10-01T13:00:00Z"}));
        }
    }
    let status = match label {
        "error" => "error",
        "empty" => "ok",
        _ => "warn",
    };
    let body = json!({"checks":checks,"status":status});
    if label == "error" {
        // A failed probe is still a health document.
        check::reply(
            reply.status,
            &reply.headers,
            &reply.bytes,
            503,
            Some("application/json"),
        )?;
        check::api_headers(&reply.headers, admin::REQUEST, &[])?;
        check::same("health", &body, &reply.json()?)?;
        Ok(())
    } else {
        reply.expect(200, &body)
    }
}

async fn welcome_message(
    a: &Account,
    label: &str,
    win: &admin::Window<'_>,
    snap: &mut Snapshot,
    now: &Snapshot,
) -> Result<(), BoxError> {
    let email: String = win
        .db
        .query_one(
            "SELECT email FROM mailboxes WHERE id=$1 AND user_id=$2",
            &[&a.mailbox, &a.user],
        )
        .await?
        .get(0);
    let domain = email
        .strip_prefix("plat1-admin@")
        .ok_or("mailbox address")?;
    let (subject, text, html) = if label == "placeholders" {
        (
            format!("Hi plat1-admin at {domain} {{{{Nope}}}}"),
            format!("{email} {email} https://{domain} {{{{displayname}}}}"),
            "<b>plat1-admin</b> & co",
        )
    } else {
        ("Test plat1-admin".to_owned(), format!("Body {email}"), "")
    };
    let id = now.mail.last().ok_or("missing test mail")?["message_id"]
        .as_str()
        .ok_or("message id")?;
    let stamp = id
        .strip_prefix(&format!("welcome-{}-", a.user))
        .and_then(|s| s.strip_suffix("@setjoin"))
        .ok_or("invalid message id")?
        .parse::<i64>()?;
    if !win.db.query_one("SELECT $1::bigint/1e9 BETWEEN extract(epoch FROM $2::text::timestamptz) AND extract(epoch FROM clock_timestamp())",&[&stamp,&win.started]).await?.get::<_,bool>(0){return Err("unexpected message generation time".into())}
    snap.mail.push(json!({"mailbox":a.mailbox,"subject":subject,"body_text":text,"body_html":html,
 "from_addr":format!("noreply@{domain}"),"from_name":"SetJoin Team","to":[{"email":email,"name":""}],"raw_ref":format!("system:welcome:{}",a.user),"message_id":id,"size_bytes":text.len()+html.len(),"has_attachments":false}));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn verify_group(
    a: &Account,
    b: &Account,
    action: &str,
    label: &str,
    path: &str,
    key: &str,
    _again: bool,
    win: &admin::Window<'_>,
    reply: &admin::Reply,
    mut snap: Snapshot,
    e: &mut Effects,
    state: &mut system::State,
) -> Result<(), BoxError> {
    let now = Snapshot::read(win.db, a, b, action).await?;
    let problem = |status, detail: &str| reply.problem(&check::problem(status, "", detail));
    let detailed = |status, detail: &str| reply.problem(&check::problem(status, path, detail));
    match (action, label) {
        (_, "ignored-query") => problem(400, "invalid URL encoding"),
        (_, "denied") => {
            e.denied(
                path,
                match action {
                    "features-list" | "welcome-get" => {
                        "system.config|system.upgrade|backup.read|mail.offline_policy"
                    }
                    "admin-health" => {
                        "domains.read|queue.read|reports.read|mail.pipeline|mail.security"
                    }
                    "sod-get" | "sod-set" => "security.write",
                    "jit-get" | "jit-put" => "roles.manage",
                    "auth-list" => {
                        "users.read|identity.write|access.policy_read|access.policy_write"
                    }
                    "auth-update" => "identity.write",
                    _ => "system.config",
                },
            );
            problem(403, "Forbidden")
        }
        (_, "reason-area") => {
            let reason = if action == "sod-set" {
                "security.write"
            } else {
                "system.config"
            };
            e.audit.push(audit(
                a,
                "sensitive_action.reason_missing",
                "",
                &Value::Null,
                &Value::Null,
                reason,
            ));
            e.commands.push("reason_missing");
            problem(400, "reason_required")
        }
        ("admin-health", _) => health(label, reply),
        ("features-list", _) => reply.expect(200, &features(&snap)),
        ("features-set" | "features-mode" | "features-delete", _) => {
            feature_write(a, action, label, path, key, win, reply, &mut snap, &now, e).await
        }
        ("sod-get" | "sod-set", _) => {
            sod(a, action, label, path, win, reply, &mut snap, &now, e).await
        }
        ("welcome-get", "shell") => reply.expect(
            200,
            &json!({"enabled":false,"default_locale":"en","locales":{}}),
        ),
        ("welcome-get", _) => reply.expect(200, &state.config["welcome_email"]["value"]),
        (
            "welcome-put" | "welcome-test" | "auth-update",
            "bad-json" | "array" | "typed" | "float" | "oversize" | "folded" | "full"
            | "duplicate-config",
        ) => problem(400, "invalid JSON"),
        ("welcome-put", "bad-default") => problem(400, "default_locale must be one of en, zh, de"),
        ("welcome-put", "no-en" | "empty-subject" | "empty-text" | "null-locales") => problem(
            400,
            "the en locale must have a non-empty subject and plain-text body",
        ),
        ("welcome-put", "unknown-locale") => {
            problem(400, "unknown locale \"fr\" (allowed: en, zh, de)")
        }
        ("welcome-put", _) => {
            e.commands.push("welcome_email_set");
            let new = if label == "localized" {
                json!({"enabled":true,"default_locale":"en","locales":{"en":{"subject":"Hi {{DisplayName}} <&>","body_text":"Text\u{2028} é","body_html":"<p>x</p>"},"zh":{"subject":"你好","body_text":"文本","body_html":""}}})
            } else {
                json!({"enabled":true,"default_locale":"en","locales":{"en":{"subject":"Welcome","body_text":"Hello","body_html":""}}})
            };
            state
                .put(win, "welcome_email", new, Value::Null, None, e)
                .await?;
            state.config.get_mut("welcome_email").ok_or("welcome")?["updated_by"] = json!(a.user);
            reply.empty(204)
        }
        ("welcome-test", "no-subject" | "no-text") => {
            problem(400, "subject and plain-text body are required")
        }
        ("welcome-test", _) => {
            e.commands.push("welcome_email_test_send");
            welcome_message(a, label, win, &mut snap, &now).await?;
            reply.empty(202)
        }
        ("jit-get", _) => {
            let (mins, required) = if label == "defaults" {
                (480, false)
            } else {
                (45, true)
            };
            reply.expect(
                200,
                &json!({"defaultMaxDurationMinutes":mins,"defaultRequireJustification":required}),
            )
        }
        (
            "jit-put",
            "bad-json" | "typed" | "float" | "oversize" | "folded" | "no-justification"
            | "negative",
        ) => detailed(400, "invalid JSON"),
        ("jit-put", "zero") => detailed(400, "defaultMaxDurationMinutes must be positive"),
        ("jit-put", "overflow") => detailed(400, "invalid JSON"),
        ("jit-put", _) => {
            e.commands.push("jit_defaults_set");
            state
                .put(
                    win,
                    "jit.default_max_minutes",
                    json!(90),
                    Value::Null,
                    None,
                    e,
                )
                .await?;
            state
                .put(
                    win,
                    "jit.default_require_justification",
                    json!(true),
                    Value::Null,
                    None,
                    e,
                )
                .await?;
            reply.expect(
                200,
                &json!({"defaultMaxDurationMinutes":90,"defaultRequireJustification":true}),
            )
        }
        ("auth-list", _) => {
            let mut methods:Vec<_>=snap.auth.values().map(|row|json!({"slug":row["slug"],"name":row["name"],"enabled":row["enabled"],"priority":row["priority"],"config":row["config_json"]})).collect();
            methods.sort_by_key(|r| (r["priority"].as_i64(), r["slug"].to_string()));
            reply.expect(200, &json!(methods))
        }
        ("auth-update", "overflow") => problem(400, "invalid JSON"),
        ("auth-update", "empty" | "null-fields") => problem(400, "no fields to update"),
        ("auth-update", "missing-slug") => {
            e.commands.push("auth_method_update");
            problem(404, "auth method not found")
        }
        ("auth-update", _) => {
            e.commands.push("auth_method_update");
            let row = snap.auth.get_mut("saml").ok_or("SAML method")?;
            match label {
                "priority" => row["priority"] = json!(35),
                "config" => row["config_json"] = json!({"b":[1,2],"a":"<&>"}),
                "config-null" => row["config_json"] = Value::Null,
                "all" => {
                    row["priority"] = json!(5);
                    row["config_json"] = json!({"k":1});
                    row["enabled"] = json!(true);
                }
                _ => row["enabled"] = json!(true),
            }
            change(
                e,
                json!({"key":"auth_methods","slug":"saml","enabled":row["enabled"]}),
            );
            reply.empty(204)
        }
        _ => Err("unrecognized administration endpoint".into()),
    }?;
    check::same("settings table state", &snap.value(), &now.value())?;
    Ok(())
}
