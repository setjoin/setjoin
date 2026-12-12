//! Write contracts for lifecycle, job cancellation and conflict decisions.
use super::{
    admin_token, ALPHA_KEY, BETA_KEY, C1, C2, C3, GAMMA_KEY, J_DONE, J_OTHER, J_RUNNING, J_UPGRADE,
    MISSING_UUID,
};
use crate::common::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_conformance::check;
use setjoin_conformance::harness::Db;

pub const DELTA_KEY: &str = "admin7-delta";
const IDEM: &str = "95300000-0000-4000-8000-000000000001";
const IDEM_OTHER: &str = "95300000-0000-4000-8000-000000000002";
const REASON: &str = "admin7 reason <&>";

pub fn is_write(action: &str) -> bool {
    matches!(
        action,
        "pause" | "resume" | "retire" | "activate" | "cancel" | "decision"
    ) || super::write2::is_write(action)
}

pub struct Ctx<'a> {
    pub codec: &'a setjoin_config_secret::ConfigSecretCodec,
    pub address: std::net::SocketAddr,
    pub db: &'a Db,
    pub owner: &'a tokio_postgres::Client,
    pub other: i64,
    pub third: i64,
    pub admin: i64,
    pub other_domain: i64,
    pub action: &'a str,
    pub label: &'a str,
}

pub fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "pause" => ("POST", "/admin/identity/v2/sources/{sourceKey}/pause"),
        "resume" => ("POST", "/admin/identity/v2/sources/{sourceKey}/resume"),
        "retire" => ("POST", "/admin/identity/v2/sources/{sourceKey}/retire"),
        "activate" => ("POST", "/admin/identity/v2/sources/{sourceKey}/activate"),
        "cancel" => ("POST", "/admin/identity/v2/jobs/{id}/cancel"),
        "decision" => ("POST", "/admin/identity/v2/conflicts/{id}/decision"),
        other => super::write2::route(other),
    }
}

/// Permissions of the governing role for a case.
pub fn permissions(action: &str, label: &str) -> Vec<&'static str> {
    if action == "mappings-put" {
        return match label {
            "denied" => vec!["users.read"],
            "with-role" | "unknown-role" => vec![
                "users.read",
                "audit.read",
                "identity.write",
                "roles.manage",
                "reports.read",
            ],
            "role-perm-missing" => {
                vec!["users.read", "audit.read", "identity.write", "roles.manage"]
            }
            _ => vec!["users.read", "audit.read", "identity.write"],
        };
    }
    if super::write2::is_write(action) && label != "denied" {
        return vec!["users.read", "audit.read", "identity.write"];
    }
    match label {
        "denied" => vec!["users.read"],
        _ if action == "cancel" => vec!["users.read", "audit.read", "audit.export"],
        _ => vec!["users.read", "audit.read", "identity.write"],
    }
}

/// The fixtures every write case adds on top of the read fixture (jobs, a validated source).
pub async fn fixtures(
    owner: &tokio_postgres::Client,
    a: i64,
    b: i64,
    alpha: i64,
) -> Result<(), BoxError> {
    owner
        .execute(
            "INSERT INTO identity_sources(source_key,display_name,kind,capabilities,state,generation,mapping_version) VALUES \
             ('admin7-delta','Admin7 Delta','scim','{\"authenticate\": false, \"provision_lifecycle\": true, \"stable_immutable_subject\": true}'::jsonb,'validated',2,1)",
            &[],
        )
        .await?;
    for (id, kind, state, actor, source, key) in [
        (J_DONE, "diagnostics", "completed", a, Some(alpha), 1u8),
        (J_RUNNING, "diagnostics", "queued", a, Some(alpha), 2),
        (J_OTHER, "diagnostics", "completed", b, Some(alpha), 3),
        (J_UPGRADE, "upgrade_backfill", "completed", a, None, 4),
    ] {
        owner
            .execute(
                "INSERT INTO identity_jobs(id,kind,state,actor_user_id,source_id,snapshot_id,idempotency_key,request_digest,request,progress,next_action,reason,cancel_requested,created_at,updated_at,completed_at,expires_at) \
                 VALUES($1::text::uuid,$2,$3,$4,$5,$1::text::uuid,('95200000-0000-4000-8000-00000000000'||$6::text)::uuid,decode(repeat('0e',32),'hex'),'{\"sourceKey\": \"admin7-alpha\"}'::jsonb,'{\"failed\": 0, \"processed\": 7}'::jsonb,'wait','seeded',false,\
                 '2026-10-01T00:00:00Z','2026-10-01T00:00:00Z',CASE WHEN $3='queued' THEN NULL ELSE '2026-10-02T00:00:00.5Z'::timestamptz END,'2026-10-07T00:00:00Z')",
                &[&id, &kind, &state, &actor, &source, &key.to_string()],
            )
            .await?;
    }
    Ok(())
}

async fn rows(c: &tokio_postgres::Client, sql: &str) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}

/// Every row a write route can change, for the fixture only.
async fn snapshot(
    c: &tokio_postgres::Client,
    codec: &setjoin_config_secret::ConfigSecretCodec,
    mappings: bool,
    with_envelopes: bool,
) -> Result<Value, BoxError> {
    let mut envelopes = Vec::new();
    for row in c.query("SELECT source_key, config_key_version, config_envelope FROM identity_sources WHERE source_key LIKE 'admin7-%' AND config_envelope IS NOT NULL AND octet_length(config_envelope) > 0 ORDER BY source_key", &[]).await? {
        let key: String = row.get(0);
        let sealed: Vec<u8> = row.get(2);
        let plain = match codec.decrypt(&format!("identity_source.{key}"), &sealed) {
            Ok(bytes) => serde_json::from_slice::<Value>(&bytes).unwrap_or_else(|_| json!("<not json>")),
            Err(_) => json!("<undecryptable>"),
        };
        envelopes.push(json!({"key": key, "key_version": row.get::<_, i64>(1), "plaintext": plain}));
    }
    let mut out = json!({
        "envelopes": envelopes,
        "sources": rows(c, "SELECT jsonb_build_object('key',source_key,'state',state,'generation',generation,'mapping_version',mapping_version,'updated_by',updated_by,'config_key_version',config_key_version)::text FROM identity_sources WHERE source_key LIKE 'admin7-%' ORDER BY source_key").await?,
        "events": rows(c, "SELECT jsonb_build_object('action',e.action,'reason',e.reason,'actor_user_id',e.actor_user_id,'user_id',e.user_id,'source',s.source_key,'has_link',e.link_id IS NOT NULL,'generation',e.metadata->'generation')::text FROM identity_link_events e JOIN identity_sources s ON s.id=e.source_id WHERE s.source_key LIKE 'admin7-%' ORDER BY e.id").await?,
        "operations": rows(c, "SELECT jsonb_build_object('key',o.idempotency_key,'source',s.source_key,'actor_user_id',o.actor_user_id,'operation',o.operation,'result',o.result)::text FROM identity_source_operations o JOIN identity_sources s ON s.id=o.source_id WHERE s.source_key LIKE 'admin7-%' ORDER BY o.idempotency_key").await?,
        "candidates": rows(c, "SELECT jsonb_build_object('id',id,'status',status,'generation',generation,'decided_by',decided_by,'reason',decision_reason,'decided',decided_at IS NOT NULL)::text FROM identity_match_candidates WHERE id::text LIKE '95000000-%' ORDER BY id").await?,
        "decisions": rows(c, "SELECT jsonb_build_object('candidate',candidate_id,'decision',decision,'reason',reason,'decided_by',decided_by,'has_person',person_id IS NOT NULL,'has_link',link_id IS NOT NULL)::text FROM identity_match_decisions WHERE candidate_id::text LIKE '95000000-%' ORDER BY occurred_at,id").await?,
        "links": rows(c, "SELECT jsonb_build_object('user_id',l.user_id,'source',s.source_key,'state',l.state,'subject',l.external_subject)::text FROM user_identity_links l JOIN identity_sources s ON s.id=l.source_id WHERE s.source_key LIKE 'admin7-%' ORDER BY s.source_key,l.external_subject").await?,
        "jobs": rows(c, "SELECT jsonb_build_object('id',id,'state',state,'cancel_requested',cancel_requested,'next_action',next_action,'terminal',completed_at IS NOT NULL)::text FROM identity_jobs WHERE id::text LIKE '95100000-%' ORDER BY id").await?,
    });
    if !with_envelopes {
        out.as_object_mut().expect("snapshot").remove("envelopes");
    }
    if mappings {
        out["saml"] = json!(rows(c, "SELECT jsonb_build_object('idp',idp_entity_id,'group_mappings',group_mappings)::text FROM saml_sp_registrations WHERE idp_entity_id LIKE 'admin7-%' ORDER BY idp_entity_id").await?);
        out["oidc"] = json!(rows(c, "SELECT jsonb_build_object('key',key,'value',value)::text FROM system_config WHERE key LIKE 'oidc_provider_admin7%' ORDER BY key").await?);
        out["authority"] = json!(rows(c, "SELECT jsonb_build_object('value',value)::text FROM system_config WHERE key='sso_admin_role_grant_authority'").await?);
    }
    Ok(out)
}

pub struct Plan {
    pub method: &'static str,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub repeat: bool,
    /// Headers added to the second request of a `repeat`.
    pub repeat_headers: Vec<(String, String)>,
}

fn plan(c: &Ctx<'_>) -> Plan {
    if super::write2::is_write(c.action) {
        return super::write2::plan(c);
    }
    let (action, label) = (c.action, c.label);
    let lifecycle = matches!(action, "pause" | "resume" | "retire" | "activate");
    let (_, pattern) = route(action);
    let mut headers: Vec<(String, String)> = vec![
        ("content-type".into(), "application/json".into()),
        ("x-audit-reason".into(), REASON.into()),
        ("idempotency-key".into(), IDEM.into()),
    ];
    let mut repeat = false;
    let target = match (action, label) {
        (_, "missing-source") => "admin7-nothing".to_string(),
        (_, "bad-source-key") => "-bad".to_string(),
        ("pause", "illegal") => GAMMA_KEY.to_string(),
        ("pause", _) => ALPHA_KEY.to_string(),
        ("resume", _) => BETA_KEY.to_string(),
        ("retire", _) => GAMMA_KEY.to_string(),
        ("activate", _) => DELTA_KEY.to_string(),
        ("cancel", l) => match l {
            "other-actor" => J_OTHER.to_string(),
            "missing" => "95100000-0000-4000-8000-0000000000ff".to_string(),
            "bad-id" => "bad".to_string(),
            "kind-denied" => J_UPGRADE.to_string(),
            "terminal" => J_DONE.to_string(),
            _ => J_RUNNING.to_string(),
        },
        ("decision", l) => match l {
            "foreign" => C3.to_string(),
            "no-user" | "soft-link" => C2.to_string(),
            "missing" => MISSING_UUID.to_string(),
            "bad-conflict-id" => "bad".to_string(),
            _ => C1.to_string(),
        },
        _ => String::new(),
    };
    let generation = match (action, label) {
        (_, "stale") => "999".to_string(),
        ("pause", "illegal") => "1".to_string(),
        ("pause", _) => "3".to_string(),
        ("resume", _) => "5".to_string(),
        ("retire", _) => "1".to_string(),
        ("activate", _) => "2".to_string(),
        _ => "3".to_string(),
    };
    if lifecycle || action == "decision" {
        headers.push(("if-match".into(), format!("\"{generation}\"")));
    }
    let mut body = if lifecycle {
        json!({"expectedGeneration": generation, "idempotencyKey": IDEM, "reason": REASON})
            .to_string()
    } else if action == "decision" {
        let decision = match label {
            "defer" => "defer",
            "bad-decision" => "approve",
            "link-no-person" | "soft-link" => "link",
            _ => "reject",
        };
        let mut v = json!({"decision": decision, "expectedGeneration": generation, "idempotencyKey": IDEM, "reason": REASON});
        match label {
            "soft-link" | "bad-person-zero" => {
                v["personId"] = json!(if label == "soft-link" {
                    c.admin.to_string()
                } else {
                    "0".into()
                });
            }
            "person-on-reject" => {
                v["personId"] = json!("7");
            }
            "bad-person" => {
                v["personId"] = json!("x");
            }
            _ => {}
        }
        v.to_string()
    } else {
        String::new()
    };
    match label {
        "repeat" => repeat = true,
        "bad-json" => {
            body = "{\"expectedGeneration\":".into();
        }
        "unknown-field" => {
            body = body.replacen('{', "{\"extra\":1,", 1);
        }
        "typed" => {
            body = body.replace(&format!("\"{generation}\""), &generation);
        }
        "trailing" => {
            body.push_str(" {}");
        }
        "null-body" => {
            body = "null".into();
        }
        "oversize" => {
            body = format!("{{\"reason\":\"{}\"}}", "x".repeat(70000));
        }
        "bad-generation" => {
            body = body.replace(&format!("\"{generation}\""), "\"0\"");
        }
        "no-if-match" => {
            headers.retain(|(k, _)| k != "if-match");
        }
        "key-mismatch" => {
            headers.retain(|(k, _)| k != "idempotency-key");
            headers.push(("idempotency-key".into(), IDEM_OTHER.into()));
        }
        "bad-key" => {
            headers.retain(|(k, _)| k != "idempotency-key");
            headers.push(("idempotency-key".into(), "not-a-uuid".into()));
            body = body.replace(IDEM, "not-a-uuid");
        }
        "reason-mismatch" => {
            headers.retain(|(k, _)| k != "x-audit-reason");
            headers.push(("x-audit-reason".into(), "another reason".into()));
        }
        "reason-required" | "policy-error" | "audit-error" => {
            headers.retain(|(k, _)| k != "x-audit-reason");
        }
        "etag-match" => {
            headers.push(("if-none-match".into(), "\"4\"".into()));
        }
        _ => {}
    }
    if action == "cancel" {
        body.clear();
        headers.retain(|(k, _)| k == "content-type" || k == "if-none-match");
    }
    let path = pattern
        .replace("{sourceKey}", &target)
        .replace("{id}", &target);
    Plan {
        method: "POST",
        path,
        headers,
        body,
        repeat,
        repeat_headers: vec![],
    }
}

pub async fn case(c: Ctx<'_>) -> Result<(), BoxError> {
    // The mint-authority record is seeded configuration: put it back after every case.
    let saved: Option<(String, bool, Option<String>)> = c
        .owner
        .query(
            "SELECT value::text,encrypted,description FROM system_config WHERE key='sso_admin_role_grant_authority'",
            &[],
        )
        .await?
        .first()
        .map(|r| (r.get(0), r.get(1), r.get(2)));

    // Only the disposable suite database sees these failures. Restore the
    // contract before checking the result, including on assertion failures.
    let failure = match c.label {
   "policy-error" => Some(("ALTER TABLE audit_policy RENAME COLUMN reason_required_areas TO fixture_unavailable_areas",
                            "ALTER TABLE audit_policy RENAME COLUMN fixture_unavailable_areas TO reason_required_areas")),
   "audit-error" => Some(("ALTER TABLE admin_audit_log ADD CONSTRAINT fixture_missing_reason CHECK (action <> 'sensitive_action.reason_missing') NOT VALID",
                          "ALTER TABLE admin_audit_log DROP CONSTRAINT fixture_missing_reason")),
   _ => None
 };
    if let Some((break_query, _)) = failure {
        c.owner.batch_execute(break_query).await?;
    }
    let result = case_inner(Ctx { ..c }).await;
    if let Some((_, restore)) = failure {
        c.owner.batch_execute(restore).await?;
    }

    // Cleanup of per-case policy changes.
    if matches!(c.label, "reason-required" | "audit-error") {
        c.owner.batch_execute("UPDATE audit_policy SET reason_required_areas = array_remove(reason_required_areas,'identity') WHERE id=1").await?;
    }
    c.owner
        .execute(
            "DELETE FROM system_config WHERE key='sso_admin_role_grant_authority'",
            &[],
        )
        .await?;
    if let Some((value, encrypted, description)) = saved {
        c.owner
            .execute("INSERT INTO system_config(key,value,encrypted,description) VALUES('sso_admin_role_grant_authority',$1::text::jsonb,$2,$3)", &[&value, &encrypted, &description])
            .await?;
    }
    result
}

async fn case_inner(c: Ctx<'_>) -> Result<(), BoxError> {
    let p = plan(&c);
    let method = p.method;
    // Per-case database setup.
    match (c.action, c.label) {
        (_, "reason-required" | "audit-error") => {
            c.owner.batch_execute("UPDATE audit_policy SET reason_required_areas = reason_required_areas || ARRAY['identity']::text[] WHERE id=1 AND NOT ('identity'=ANY(reason_required_areas))").await?;
        }
        ("pause", "idem-reuse") => {
            c.owner.batch_execute(&format!("INSERT INTO identity_source_operations(idempotency_key,source_id,actor_user_id,operation,request_digest,result) SELECT '{IDEM}'::uuid,id,{},'retire',decode(repeat('0f',32),'hex'),'{{}}'::jsonb FROM identity_sources WHERE source_key='admin7-alpha'", c.admin)).await?;
        }
        ("cancel", "running-job") => {
            c.owner.batch_execute("UPDATE identity_jobs SET state='running',worker_id=gen_random_uuid(),lease_expires_at=now()+interval '1 hour',started_at='2026-10-01T00:00:01Z' WHERE id::text='95100000-0000-4000-8000-000000000002'").await?;
        }
        _ => {}
    }
    super::write2::seal_fixtures(c.owner, c.codec, c.action, c.label).await?;
    super::write2::mapping_fixtures(c.owner, c.action).await?;

    let mut notify_listener = c.db.listen("config_changed").await?;
    let send = |extra: Vec<(String, String)>| {
        let token = admin_token(c.admin);
        let uri = format!("/api{}", p.path);
        let mut headers = p.headers.clone();
        headers.extend(extra);
        let body = p.body.clone();
        async move {
            let mut request = Request::builder()
                .method(method)
                .uri(uri)
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("x-request-id", admin::REQUEST)
                .header("authorization", format!("Bearer {token}"));
            for (k, v) in headers {
                request = request.header(k, v);
            }
            Ok::<_, BoxError>(common::send(c.address, request.body(common::full(body))?).await)
        }
    };
    let mut prior = receipts(c.owner).await?;
    let state = || snapshot(c.owner, c.codec, c.action == "mappings-put", true);
    for index in 0..=usize::from(p.repeat) {
        let again = index == 1;
        let mut expected = state().await?;
        let window = admin::Window::open(c.db, c.owner).await?;
        let response = admin::Reply::read(
            send(if again {
                p.repeat_headers.clone()
            } else {
                vec![]
            })
            .await?,
        )
        .await?;
        let window = window.collect().await?;
        let after = state().await?;
        let mut notes = vec![];
        let mut audits = vec![];
        let mut commands = vec![];
        if let Some(problem) = refusal(&c, &p, again) {
            if problem["detail"] == "Forbidden" {
                let perm = if c.action == "cancel" {
                    "audit.export|system.upgrade&identity.write"
                } else {
                    "identity.write"
                };
                let perm = if c.label == "scoped" {
                    format!(
                        "{} (domain-scoped principal; org-wide-only surface, domain={})",
                        perm.replace('&', "|"),
                        c.other_domain
                    )
                } else {
                    perm.to_owned()
                };
                audits.push(admin::denied(&p.path, &perm));
                commands.push("console.denied")
            }
            if c.label == "reason-required" {
                audits.push(json!({"user_id":c.admin,"action":"sensitive_action.reason_missing","ip":"127.0.0.1","target_type":"","target_id":null,"before_state":null,"after_state":null,"notes":"identity.write"}));
                commands.push("reason_missing")
            }
            response.problem(&problem)?;
            if matches!(
                c.label,
                "unknown-role"
                    | "role-perm-missing"
                    | "role-no-manage"
                    | "oidc-missing"
                    | "saml-missing"
                    | "invalid-type"
            ) {
                commands.push("idv2.group_mappings.put")
            }
            if c.action == "decision" && matches!(c.label, "foreign" | "missing" | "no-user") {
                commands.push("idv2.conflict.decide")
            }
            if c.action == "cancel" && matches!(c.label, "missing" | "other-actor" | "kind-denied")
            {
                commands.push("identity_job_cancel")
            }
        } else {
            match c.action {
                "plan" => preview(&p, c.label, &response)?,
                "cancel" => {
                    cancel(c.label, &mut expected, &response)?;
                    commands.push("identity_job_cancel")
                }
                "decision" => {
                    decide(&c, &mut expected, &response, again)?;
                    commands.push("idv2.conflict.decide")
                }
                "mappings-put" => {
                    response.empty(204)?;
                    mappings(&c, &p, &mut expected, &after, &window, &mut notes).await?;
                    commands.push("idv2.group_mappings.put")
                }
                _ => {
                    source(&c, &p, again, &mut expected, &mut notes, &response).await?;
                    if !notes.is_empty() || again {
                        commands.push(match c.action {
                            "secret-set" | "secret-rotate" => "identity_source_secret_set",
                            "create" | "put" => "identity_source_config_apply",
                            _ => "identity_source_lifecycle",
                        })
                    }
                }
            }
        }
        window.verify(&audits, &[])?;
        check::same("write state", &expected, &after)?;
        let notified: Vec<Value> = notify_listener
            .drain(c.owner)
            .await?
            .iter()
            .map(|s| serde_json::from_str(s))
            .collect::<Result<_, _>>()?;
        check::same("config_changed", &json!(notes), &json!(notified))?;
        let receipts = receipts(c.owner).await?;
        let mut observed: Vec<_> = receipts
            .iter()
            .filter(|(id, _)| !prior.contains_key(*id))
            .map(|(_, command)| command.as_str())
            .collect();
        observed.sort();
        commands.sort();
        if observed != commands {
            return Err(format!("expected receipt commands {commands:?}, got {observed:?}").into());
        }
        prior = receipts;
    }
    let metrics = common::send(
        c.address,
        Request::get("/_gateway/metrics").body(common::full(""))?,
    )
    .await;
    if !setjoin_conformance::active_metrics(&String::from_utf8(
        common::body_bytes(metrics).await.to_vec(),
    )?) {
        return Err("invalid host metrics".into());
    }
    Ok(())
}
pub async fn receipts(
    db: &tokio_postgres::Client,
) -> Result<std::collections::BTreeMap<String, String>, BoxError> {
    Ok(db
        .query(
            "SELECT operation_id::text,command FROM rust_operation_receipts WHERE family='F01'",
            &[],
        )
        .await?
        .into_iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect())
}
fn refusal(c: &Ctx<'_>, p: &Plan, again: bool) -> Option<Value> {
    let (a, l) = (c.action, c.label);
    let classified = |status, code, reason| {
        let mut error = admin::reducer(status, &p.path, code, reason);
        let tip = match (a, l) {
            ("decision", "stale") => "refresh the conflict before deciding",
            ("decision", "soft-link") => {
                "supply immutable proof or choose create, reject, or defer"
            }
            ("put", "not-draft") => {
                "pause or retire through the explicit lifecycle; retired sources are terminal"
            }
            _ => return Some(error),
        };
        error["remediation"] = json!(tip);
        Some(error)
    };
    let (status, detail) = match (a, l) {
        (_, "denied") | ("cancel", "scoped") => (403, "Forbidden"),
        ("decision", "scoped") => return None,
        (_, "scoped" | "no-user") => (
            403,
            "source-wide identity operations require a live unscoped permission grant",
        ),
        (_, "key-mismatch") => (
            400,
            "body idempotencyKey must exactly match Idempotency-Key",
        ),
        (_, "reason-mismatch") => (400, "body reason must exactly match X-Audit-Reason"),
        (_, "reason-required") => (400, "reason_required"),
        (_, "policy-error") => (500, "reason policy read failed"),
        (_, "audit-error") => (500, "reason audit failed"),
        ("pause", "bad-key") | (_, "bad-idem") => (400, "invalid Idempotency-Key"),
        ("secret-set" | "secret-rotate", "oversize") => {
            (413, "identity source secret exceeds 65536 bytes")
        }
        (_, "oversize") => (413, "identity request body exceeds 65536 bytes"),
        ("dry-run", "stale") | ("dry-run", "repeat") if again || l == "stale" => {
            (412, "identity source generation is stale")
        }
        ("put" | "secret-set" | "secret-rotate", "stale") | (_, "no-if-match") => {
            (412, "If-Match must be the strong current generation ETag")
        }
        ("put" | "secret-set" | "secret-rotate", "repeat") if again => {
            (412, "If-Match must be the strong current generation ETag")
        }
        (_, "stale") => return classified(409, "BZ229", "conflict"),
        (_, "illegal" | "not-draft") => return classified(409, "BZ238", "conflict"),
        (_, "idem-reuse") => return classified(409, "BZ240", "conflict"),
        ("create", "repeat") if again => return classified(409, "BZ240", "conflict"),
        ("pause", "missing-source") => return classified(400, "BZ228", "invalidArguments"),
        (_, "missing-source") => (404, "identity source not found"),
        (_, "bad-source-key") => (400, "invalid identity source key"),
        (_, "bad-generation") => (400, "invalid expectedGeneration"),
        ("cancel", "bad-id") => (400, "invalid identity job id"),
        ("cancel", "kind-denied") => (403, "identity job permission is no longer held"),
        ("cancel", "other-actor" | "missing") => (404, "identity job not found"),
        ("decision", "bad-conflict-id") => (400, "invalid conflict id"),
        ("decision", "bad-decision" | "bad-json") => (400, "invalid identity conflict decision"),
        ("decision", "bad-person" | "bad-person-zero") => (400, "invalid personId"),
        ("decision", "link-no-person" | "person-on-reject") => {
            (400, "personId is required only for link decisions")
        }
        ("decision", "foreign" | "missing") => (404, "identity conflict not found"),
        ("decision", "soft-link") => return classified(422, "BZ231", "unprocessable"),
        ("mappings-put", v) => match v {
            "control-char" => (
                400,
                "SSO group mapping entry 0 contains a control character",
            ),
            "long-group" => (400, "SSO group mapping entry 0 exceeds 1024 bytes"),
            "empty-group" => (400, "SSO group mapping entry 0 has an empty IdP group"),
            "too-many" => (400, "SSO group mapping has 101 entries; maximum is 100"),
            "invalid-type" => (400, "invalid provider type"),
            "unknown-role" => (400, "unknown admin role label: root"),
            "role-perm-missing" => (
                403,
                "cannot map a role granting a permission you do not hold: domains.read",
            ),
            "role-no-manage" => (
                403,
                "roles.manage required to map IdP groups to admin roles",
            ),
            "oidc-missing" | "saml-missing" => (404, "provider not found"),
            "bad-json" | "bad-type" | "not-array" | "null-body" | "trailing" | "folded"
            | "duplicate" => (400, "invalid JSON"),
            _ => return None,
        },
        ("secret-set" | "secret-rotate", "bad-media") => (
            415,
            "identity source secrets require application/octet-stream",
        ),
        (_, "not-configured") => (
            409,
            "cannot rotate an identity source secret that is not configured",
        ),
        (_, "bad-key") => (400, "invalid identity source secret path"),
        (_, "bad-name") => (400, "secret name is not valid for this source kind"),
        (_, "empty") => (400, "identity source secret must be non-empty"),
        (_, "invalid-doc") => (409, "stored identity source document is invalid"),
        ("dry-run", "bad-json") => (400, "invalid identity source dry-run request"),
        ("create" | "put", "bad-json" | "unknown-field") => {
            (400, "invalid identity source apply request")
        }
        (_, "bad-json" | "unknown-field" | "trailing" | "typed" | "null-body") => {
            (400, "invalid identity source lifecycle request")
        }
        (_, "bad-ad-subject") => (
            400,
            "AD subjectAttribute must be objectGUID or msDS-ConsistencyGuid",
        ),
        (_, "if-match-new") => (412, "new identity source must not send If-Match"),
        (_, "doc-missing") => (400, "identity source document must be 1..65536 bytes"),
        (_, "bad-endpoint") => (
            400,
            "identity source endpoint requires bounded host, port, and tls",
        ),
        (_, "spec-no-type") => (400, "identity source spec.type is required"),
        (_, "bad-metadata") => (400, "invalid identity source metadata"),
        (_, "path-mismatch") => (400, "path sourceKey must match document metadata.sourceKey"),
        (_, "bad-api-version") => (400, "unsupported identity source apiVersion or kind"),
        (_, "bad-capability") => (400, r#"unsupported identity source capability "fly""#),
        (_, "spec-unknown-field") => (400, r#"unsupported identity source spec field "endpoint""#),
        (_, "unknown-type") => (400, "unsupported identity source type"),
        (_, "unknown-field-doc") => (400, "invalid identity source document"),
        (_, v) if v.starts_with("doc-") => (400, "invalid identity source document"),
        _ => return None,
    };
    Some(check::problem(status, "", detail))
}

fn append(list: &mut Value, value: Value) -> Result<(), BoxError> {
    list.as_array_mut()
        .ok_or("expected array of rows")?
        .push(value);
    Ok(())
}
fn digest(reply: &admin::Reply, status: u16, value: &Value) -> Result<(), BoxError> {
    use sha2::{Digest, Sha256};
    let tag = format!("\"{:x}\"", Sha256::digest(&reply.bytes));
    reply.with_headers(status, value, &[("etag", &tag)])
}
fn cancel(l: &str, state: &mut Value, reply: &admin::Reply) -> Result<(), BoxError> {
    let (id, name, next, terminal, requested) = match l {
        "terminal" => (J_DONE, "completed", "wait", true, false),
        "running-job" => (J_RUNNING, "running", "wait for current batch", false, true),
        _ => (J_RUNNING, "cancelled", "none", true, true),
    };
    *check::row_mut(&mut state["jobs"], "id", &json!(id))? = json!({"id":id,"state":name,"next_action":next,"terminal":terminal,"cancel_requested":requested});
    digest(
        reply,
        202,
        &json!({"jobId":id,"snapshotId":id,"kind":"diagnostics","sourceKey":ALPHA_KEY,"state":name,"nextAction":next,"terminal":terminal,"cancelRequested":requested,"progress":{"failed":0,"processed":7},"createdAt":"2026-10-01T00:00:00+00:00","expiresAt":"2026-10-07T00:00:00+00:00"}),
    )
}
fn decide(
    c: &Ctx<'_>,
    state: &mut Value,
    reply: &admin::Reply,
    again: bool,
) -> Result<(), BoxError> {
    let (decision, status) = if c.label == "defer" {
        ("defer", "deferred")
    } else {
        ("reject", "rejected")
    };
    let person = c.other;
    if !again {
        *check::row_mut(&mut state["candidates"], "id", &json!(C1))? = json!({"decided":true,"decided_by":c.admin,"generation":3,"id":C1,"reason":REASON,"status":status});
        append(
            &mut state["decisions"],
            json!({"candidate":C1,"decided_by":c.admin,"decision":decision,"has_link":false,"has_person":true,"reason":REASON}),
        )?;
        append(
            &mut state["events"],
            json!({"action":"conflict_decided","actor_user_id":c.admin,"generation":null,"has_link":false,"reason":REASON,"source":ALPHA_KEY,"user_id":person}),
        )?;
    }
    reply.with_headers(200,&json!({"id":C1,"state":status,"linkId":null,"personId":person.to_string(),"replayed":again,"generation":"3"}),&[("etag","\"3\"")])
}
async fn mappings(
    c: &Ctx<'_>,
    p: &Plan,
    state: &mut Value,
    after: &Value,
    window: &admin::Window<'_>,
    notify: &mut Vec<Value>,
) -> Result<(), BoxError> {
    let mappings: Value = serde_json::from_str(&p.body)?;
    if c.label == "oidc" {
        let key = "oidc_provider_admin7a_config";
        check::row_mut(&mut state["oidc"], "key", &json!(key))?["value"]["group_mappings"] =
            mappings;
        notify.push(json!({"key":key,"operation":"update","encrypted":false}));
    } else {
        check::row_mut(&mut state["saml"], "idp", &json!("admin7-idp-a"))?["group_mappings"] =
            mappings;
        notify.push(json!({"key":"saml_sp","operation":"update"}));
        if c.label == "with-role" {
            let timestamp = after["authority"][0]["value"]["auditor"]["authorized_at"]
                .as_str()
                .ok_or("role grant time")?;
            if !window.db.query_one("SELECT $1::text::timestamptz BETWEEN date_trunc('second',$2::text::timestamptz) AND clock_timestamp() AND $1::text=to_char($1::text::timestamptz AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",&[&timestamp,&window.started]).await?.get::<_,bool>(0){return Err("invalid authorization time".into())}
            state["authority"][0]["value"]["auditor"] = json!({"authorized_at":timestamp,"authorized_by":c.admin,"authorized_perms":["audit.read","reports.read"]});
            notify.push(json!({"key":"sso_admin_role_grant_authority","operation":"update","encrypted":false}));
        }
    }
    Ok(())
}
fn preview(p: &Plan, label: &str, reply: &admin::Reply) -> Result<(), BoxError> {
    let desired: Value = serde_json::from_str(&p.body)?;
    let body = match label {
        "success" => {
            json!({"sourceKey":"admin7-new","create":true,"changed":true,"desired":desired,"operations":["create_draft"]})
        }
        "changed" => {
            json!({"sourceKey":ALPHA_KEY,"create":false,"changed":true,"currentGeneration":"3","desired":desired,"operations":["update_draft_config","increment_generation"]})
        }
        "unchanged" => {
            json!({"sourceKey":ALPHA_KEY,"create":false,"changed":false,"currentGeneration":"3","desired":desired,"operations":[]})
        }
        _ => return Err("unhandled plan".into()),
    };
    digest(reply, 200, &body)
}
fn probe(label: &str) -> Value {
    let (key, transport, secret, blockers) = match label {
        "blockers" => (
            GAMMA_KEY,
            "not_required",
            json!({"bearerToken":false}),
            vec!["secret_missing:bearerToken"],
        ),
        "probe-bad-password" => (
            BETA_KEY,
            "reachable",
            json!({"bindPassword":true}),
            vec!["credential_rejected"],
        ),
        "probe-bad-secret" => (
            BETA_KEY,
            "failed",
            json!({"bindPassword":true}),
            vec!["runtime_configuration_invalid"],
        ),
        "probe-down" | "probe-search-failure" => (
            BETA_KEY,
            "failed",
            json!({"bindPassword":true}),
            vec!["directory_probe_failed"],
        ),
        "probe-ad" => (
            "admin7-probead",
            "reachable",
            json!({"bindPassword":true}),
            vec![],
        ),
        "probe-reachable" => (BETA_KEY, "reachable", json!({"bindPassword":true}), vec![]),
        _ => (
            GAMMA_KEY,
            "not_required",
            json!({"bearerToken":true}),
            vec![],
        ),
    };
    json!({"sourceKey":key,"transport":transport,"secretConfigured":secret,"personWrites":0,"valid":blockers.is_empty(),"blockers":blockers})
}
async fn source(
    c: &Ctx<'_>,
    p: &Plan,
    again: bool,
    state: &mut Value,
    notify: &mut Vec<Value>,
    reply: &admin::Reply,
) -> Result<(), BoxError> {
    let (a, l) = (c.action, c.label);
    let test = probe(l);
    if a == "dry-run" && test["valid"] == false {
        return digest(reply, 200, &test);
    }
    let (key, g, status, op, event, http) = match (a, l) {
        ("pause", _) => (ALPHA_KEY, 4, "paused", a, "source_paused", 202),
        ("resume", _) => (BETA_KEY, 6, "active", a, "source_resumed", 202),
        ("retire", _) => (GAMMA_KEY, 2, "retired", a, "source_retired", 202),
        ("activate", _) => (DELTA_KEY, 3, "active", a, "source_activated", 202),
        ("create", "exists") | ("put", _) => {
            (GAMMA_KEY, 2, "draft", "apply", "source_updated", 200)
        }
        ("create", _) => ("admin7-new", 1, "draft", "apply", "source_created", 201),
        ("secret-set", "set-gamma") => (
            GAMMA_KEY,
            2,
            "draft",
            "set_secret",
            "source_secret_set",
            202,
        ),
        ("secret-set", _) => (
            BETA_KEY,
            6,
            "paused",
            "set_secret",
            "source_secret_set",
            202,
        ),
        ("secret-rotate", _) => (
            BETA_KEY,
            6,
            "paused",
            "rotate_secret",
            "source_secret_rotated",
            202,
        ),
        ("dry-run", _) => (
            test["sourceKey"].as_str().ok_or("probe key")?,
            2,
            "validated",
            "validate",
            "source_validated",
            202,
        ),
        _ => return Err("unhandled source action".into()),
    };
    let id: i64 = c
        .owner
        .query_one(
            "SELECT id FROM identity_sources WHERE source_key=$1",
            &[&key],
        )
        .await?
        .get(0);
    let mut result = json!({"generation":g.to_string(),"sourceKey":key,"state":status,"sourceId":id.to_string()});
    if !again {
        if g == 1 {
            append(
                &mut state["sources"],
                json!({"key":key,"mapping_version":1,"config_key_version":1}),
            )?;
            append(
                &mut state["envelopes"],
                json!({"key":key,"key_version":1,"plaintext":{"secrets":{}}}),
            )?;
        }
        let row = check::row_mut(&mut state["sources"], "key", &json!(key))?;
        row["state"] = json!(status);
        row["generation"] = json!(g);
        row["updated_by"] = json!(c.admin);
        if op == "apply" {
            row["mapping_version"] = json!(1);
            let body: Value = serde_json::from_str(&p.body)?;
            check::row_mut(&mut state["envelopes"], "key", &json!(key))?["plaintext"]["document"] =
                body["document"].clone();
        }
        if a.starts_with("secret-") {
            let name = if key == GAMMA_KEY {
                "bearerToken"
            } else {
                "bindPassword"
            };
            use base64::{engine::general_purpose::STANDARD, Engine};
            check::row_mut(&mut state["envelopes"], "key", &json!(key))?["plaintext"]["secrets"]
                [name] = json!(STANDARD.encode(&p.body));
            result["secretName"] = json!(name);
            result["secretConfigured"] = json!(true);
        }
        append(
            &mut state["events"],
            json!({"action":event,"actor_user_id":c.admin,"generation":g,"has_link":false,"reason":REASON,"source":key,"user_id":null}),
        )?;
        append(
            &mut state["operations"],
            json!({"actor_user_id":c.admin,"key":IDEM,"operation":op,"source":key,"result":result}),
        )?;
        notify.push(json!({"key":format!("identity.source.{id}"),"source_id":id,"generation":g}));
    }
    result["replayed"] = json!(again);
    if a == "dry-run" {
        result
            .as_object_mut()
            .ok_or("source result")?
            .extend(test.as_object().ok_or("probe body")?.clone());
    }
    let tag = format!("\"{g}\"");
    let location = format!("/api/admin/identity/v2/sources/{key}");
    let mut extra = vec![("etag", tag.as_str())];
    if http == 202 && !a.starts_with("secret-") {
        extra.push(("location", location.as_str()))
    }
    reply.with_headers(http, &result, &extra)
}
