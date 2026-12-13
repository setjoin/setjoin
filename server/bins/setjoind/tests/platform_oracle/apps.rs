//! Curated apps report provider readiness, active operations and installed
//! revisions. An install request is idempotent and recovery is generation-fenced.
use super::terms::Case;
use super::{terms::RequestCheck, Effects};
use crate::common::{admin_cases as admin, BoxError};
use serde_json::{json, Value};
use setjoin_conformance::check;

const EFFECTS: &str = "SELECT j FROM (
 SELECT 1 k, created_at c, jsonb_build_object('id',id,'actor',requested_by,'key',idempotency_key,
 'kind',kind,'state',state,'generation',state_generation,'phase',phase,'reason',reason,'digest',request_digest,'request',request,'progress',progress,'created',created_at,'updated',updated_at)::text j FROM office_app_operations
 UNION ALL SELECT 2,created_at, jsonb_build_object('id',id,'revision',revision,'state',state,'provider',provider_id,'created',created_at,'updated',updated_at)::text FROM office_app_revisions) x ORDER BY k,c,j";
const PROVIDER: &str = "INSERT INTO office_provider_policies(provider_id,generation,route_state,config,config_sha256,updated_at) VALUES ('collabora',3,'connected_inactive','{\"wopiPublicBaseUrl\":\"https://setjoin.example\"}',repeat('a',64),'2026-10-01 10:00:00+00')";
const REVISION: &str = "INSERT INTO office_app_revisions(id,app_id,revision,provider_id,state,image_reference,image_digest,artifact_receipt,runtime_config,created_at,updated_at) VALUES ('00000000-0000-4000-8000-0000000000a1','collabora-code',1,'collabora','installed_inactive','registry.example/code:1','sha256:0000000000000000000000000000000000000000000000000000000000000001','{}','{}',now() - interval '2 days',now() - interval '2 days')";
const KEY: &str = "6f1c1c0e-5b7e-4c3a-9d0a-1d2f3a4b5c6d";
const OP: &str = "11111111-2222-4333-8444-555555555555";
const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const PAUSED: &str = "INSERT INTO office_app_operations(id,app_id,kind,state,state_generation,requested_by,reason,idempotency_key,request_digest,request,phase,executor_id,lease_id,lease_expires_at,last_heartbeat_at,created_at,updated_at) VALUES ('11111111-2222-4333-8444-555555555555','collabora-code','install','paused_recoverable',2,{a_user},'seed','7f1c1c0e-5b7e-4c3a-9d0a-1d2f3a4b5c6d','0000000000000000000000000000000000000000000000000000000000000001','{\"providerId\":\"collabora\"}','paused','exec','22222222-2222-4222-8222-222222222222',now() + interval '1 hour',now() - interval '1 minute',now() - interval '1 hour',now() - interval '1 hour')";
const REQUESTED: &str = "INSERT INTO office_app_operations(id,app_id,kind,state,state_generation,requested_by,reason,idempotency_key,request_digest,request,phase,created_at,updated_at) VALUES ('11111111-2222-4333-8444-555555555555','collabora-code','install','requested',2,{a_user},'seed','7f1c1c0e-5b7e-4c3a-9d0a-1d2f3a4b5c6d','0000000000000000000000000000000000000000000000000000000000000001','{\"providerId\":\"collabora\"}','requested',now() - interval '1 hour',now() - interval '1 hour')";

fn base(method: &'static str, pattern: &'static str, perm: &'static str) -> Case {
    Case {
        method,
        pattern,
        fill: vec![],
        query: String::new(),
        perm,
        body: String::new(),
        headers: vec![],
        seed: vec![],
        cleanup: vec![
            "UPDATE feature_toggles SET enabled=false WHERE key='feature.office_managed_delivery'".into(),
            "UPDATE audit_policy SET reason_required_areas=array_remove(reason_required_areas,'apps') WHERE id=1".into(),
            "DELETE FROM office_app_revisions WHERE app_id='collabora-code'".into(),
            "DELETE FROM office_app_operations WHERE app_id='collabora-code'".into(),
            "DELETE FROM office_provider_policies WHERE provider_id='collabora'".into(),
        ],
        effects: EFFECTS,
        table: "office_app_operations",
        channels: vec!["office_app_operation_changed"],
    }
}

fn install(request: &str) -> String {
    format!("{{\"kind\":\"install\",\"providerId\":\"collabora\",\"expectedProviderGeneration\":3,\"idempotencyKey\":\"{KEY}\",\"request\":{request}}}")
}
const REQUEST: &str = r#"{"profile":"managed-wildcard","ingress":{"hostname":"office.example"},"catalogRevision":"code-v1"}"#;

pub fn specs(action: &str, label: &str) -> Option<Case> {
    let mut c = match action {
        "apps-list" => base("GET", "/admin/apps", "apps.view"),
        "apps-request" => base("POST", "/admin/apps/{appId}/operations", "apps.manage"),
        "apps-recover" => base(
            "POST",
            "/admin/apps/{appId}/operations/{operationId}/recover",
            "apps.manage",
        ),
        _ => return None,
    };
    match action {
        "apps-list" => {
            match label {
            "success" | "denied" | "scoped" => {
                c.seed = vec![PROVIDER.into(), REVISION.into(), PAUSED.into()];
            }
            "empty" => {}
            "provider-only" => c.seed = vec![PROVIDER.into()],
            "manage-only" => {
                c.seed = vec![PROVIDER.into()];
                c.perm = "apps.manage";
            }
            "not-ready" => c.seed = vec!["INSERT INTO office_provider_policies(provider_id,generation,route_state,updated_at) VALUES ('collabora',1,'disconnected','2026-10-01 10:00:00+00')".into()],
            "delivery-off" => c.seed = vec![PROVIDER.into(), "UPDATE feature_toggles SET enabled=false WHERE key='feature.office_managed_delivery'".into()],
            "active-operation" => c.seed = vec![PROVIDER.into(), PAUSED.into()],
            "installed" => c.seed = vec![PROVIDER.into(), REVISION.into()],
            "ignored-query" => {
                c.seed = vec![PROVIDER.into()];
                c.query = "?x=%zz".into();
            }
            _ => return None,
            }
        }
        "apps-request" => {
            c.fill = vec!["collabora-code".into()];
            c.seed = vec![PROVIDER.into()];
            c.headers = vec![("idempotency-key", KEY.into()), ("x-audit-reason", "install it".into())];
            c.body = install(REQUEST);
            match label {
                "success" | "denied" | "scoped" => {}
                "repeat" => {}
                "no-reason-not-required" => c.headers.retain(|(n, _)| *n != "x-audit-reason"),
                "reason-required" => {
                    c.seed.push("UPDATE audit_policy SET reason_required_areas=array_append(reason_required_areas,'apps') WHERE id=1".into());
                    c.headers.retain(|(n, _)| *n != "x-audit-reason");
                }
                "reason-required-present" => c.seed.push("UPDATE audit_policy SET reason_required_areas=array_append(reason_required_areas,'apps') WHERE id=1".into()),
                "unknown-app" => c.fill = vec!["other-app".into()],
                "unknown-app-bad-body" => {
                    c.fill = vec!["other-app".into()];
                    c.body = "{".into();
                }
                "bad-json" => c.body = "{\"kind\":".into(),
                "empty-body" => c.body = String::new(),
                "null-body" => c.body = "null".into(),
                "array-body" => c.body = "[1]".into(),
                "unknown-field" => c.body = install(REQUEST).replace("\"kind\"", "\"extra\":1,\"kind\""),
                "folded-keys" => c.body = install(REQUEST).replace("\"kind\"", "\"KIND\"").replace("\"providerId\"", "\"PROVIDERID\""),
                "trailing-data" => c.body = format!("{} {{\"x\":1}}", install(REQUEST)),
                "trailing-space" => c.body = format!("{}  \n", install(REQUEST)),
                "oversize" => c.body = format!("{{\"kind\":\"{}\"}}", "a".repeat(70_000)),
                "kind-number" => c.body = install(REQUEST).replace("\"install\"", "5"),
                "generation-float" => c.body = install(REQUEST).replace("3,", "3.5,"),
                "generation-string" => c.body = install(REQUEST).replace(":3,", ":\"3\","),
                "key-mismatch" => c.headers = vec![("idempotency-key", "00000000-0000-4000-8000-000000000000".into()), ("x-audit-reason", "r".into())],
                "key-missing-header" => c.headers = vec![("x-audit-reason", "r".into())],
                "key-uppercase" => {
                    let upper = KEY.to_uppercase();
                    c.body = install(REQUEST).replace(KEY, &upper);
                    c.headers = vec![("idempotency-key", upper), ("x-audit-reason", "r".into())];
                }
                "key-urn" => {
                    let urn = format!("urn:uuid:{KEY}");
                    c.body = install(REQUEST).replace(KEY, &urn);
                    c.headers = vec![("idempotency-key", urn), ("x-audit-reason", "r".into())];
                }
                "key-empty" => c.body = install(REQUEST).replace(KEY, ""),
                "request-missing" => c.body = format!("{{\"kind\":\"install\",\"providerId\":\"collabora\",\"expectedProviderGeneration\":3,\"idempotencyKey\":\"{KEY}\"}}"),
                "request-null" => c.body = install("null"),
                "request-array" => c.body = install("[1]"),
                "request-string" => c.body = install("\"x\""),
                "request-extra-key" => c.body = install(r#"{"profile":"managed-wildcard","ingress":{},"command":"sh"}"#),
                "request-bad-profile" => c.body = install(r#"{"profile":"bogus","ingress":{}}"#),
                "request-no-ingress" => c.body = install(r#"{"profile":"managed-wildcard"}"#),
                "request-spaced" => c.body = install("{ \"profile\" : \"managed-wildcard\" ,  \"ingress\":{ } }"),
                "bad-kind" => c.body = install(REQUEST).replace("\"install\"", "\"uninstall\""),
                "missing-kind" => c.body = install(REQUEST).replace("\"kind\":\"install\",", ""),
                "provider-missing" => c.seed.clear(),
                "provider-other" => c.body = install(REQUEST).replace("\"collabora\"", "\"other\""),
                "generation-mismatch" => c.body = install(REQUEST).replace(":3,", ":9,"),
                "provider-active" => c.seed = vec!["INSERT INTO office_provider_policies(provider_id,generation,route_state,config,config_sha256,updated_at) VALUES ('collabora',3,'active_for_scope','{}',repeat('a',64),'2026-10-01 10:00:00+00')".into()],
                "already-installed" => c.seed.push(REVISION.into()),
                "operation-active" => c.seed.push(PAUSED.into()),
                "delivery-off" => c.seed.push("UPDATE feature_toggles SET enabled=false WHERE key='feature.office_managed_delivery'".into()),
                "replay-changed-input" => {
                    c.seed.push(format!("INSERT INTO office_app_operations(id,app_id,kind,state,state_generation,requested_by,reason,idempotency_key,request_digest,request,phase,created_at,updated_at) VALUES ('{OP}','collabora-code','install','completed',1,{{a_user}},'seed','{KEY}','different','{{}}','done',now() - interval '1 hour',now() - interval '1 hour')").replace("'different'", &format!("'{DIGEST}'")).replace("'completed'", "'removed'"));
                }
                "reason-whitespace" => c.headers = vec![("idempotency-key", KEY.into()), ("x-audit-reason", "   ".into())],
                _ => return None,
            }
        }
        "apps-recover" => {
            c.fill = vec!["collabora-code".into(), OP.into()];
            c.seed = vec![PROVIDER.into(), PAUSED.into()];
            c.headers = vec![("x-audit-reason", "recover it".into())];
            c.body = r#"{"expectedGeneration":2}"#.into();
            match label {
                "success" | "denied" | "scoped" | "repeat" => {}
                "operation-upper" => c.fill[1] = OP.to_uppercase(),
                "operation-plain" => c.fill[1] = OP.replace('-', ""),
                "operation-urn" => c.fill[1] = format!("urn:uuid:{OP}"),
                "operation-braced" => c.fill[1] = format!("%7B{OP}%7D"),
                "operation-wrapped" => c.fill[1]=format!("%5B{OP}%5D"),
            "operation-bad" => c.fill[1] = "not-a-uuid".into(),
                "operation-bad-bad-body" => {
                    c.fill[1] = "not-a-uuid".into();
                    c.body = "{".into();
                }
                "unknown-app" => c.fill[0] = "other-app".into(),
                "unknown-app-bad-operation" => {
                    c.fill = vec!["other-app".into(), "bad".into()];
                }
                "no-reason-not-required" => c.headers.clear(),
                "reason-required" => {
                    c.seed.push("UPDATE audit_policy SET reason_required_areas=array_append(reason_required_areas,'apps') WHERE id=1".into());
                    c.headers.clear();
                }
                "bad-json" => c.body = "{\"expectedGeneration\":".into(),
                "empty-body" => c.body = String::new(),
                "null-body" => c.body = "null".into(),
                "array-body" => c.body = "[1]".into(),
                "empty-object" => c.body = "{}".into(),
                "unknown-field" => c.body = r#"{"expectedGeneration":2,"kind":"install"}"#.into(),
                "folded" => c.body = r#"{"EXPECTEDGENERATION":2}"#.into(),
                "generation-float" => c.body = r#"{"expectedGeneration":2.5}"#.into(),
                "generation-string" => c.body = r#"{"expectedGeneration":"2"}"#.into(),
                "generation-null" => c.body = r#"{"expectedGeneration":null}"#.into(),
                "generation-zero" => c.body = r#"{"expectedGeneration":0}"#.into(),
                "generation-negative" => c.body = r#"{"expectedGeneration":-1}"#.into(),
                "generation-mismatch" => c.body = r#"{"expectedGeneration":9}"#.into(),
                "trailing-data" => c.body = r#"{"expectedGeneration":2} {"x":1}"#.into(),
                "trailing-space" => c.body = "{\"expectedGeneration\":2}  \n".into(),
                "operation-missing" => c.fill[1] = "99999999-9999-4999-8999-999999999999".into(),
                "not-recoverable" => {
                    c.seed = vec![PROVIDER.into(), REQUESTED.into()];
                }
                "failed-rollback" => {
                    c.seed = vec![PROVIDER.into(), "INSERT INTO office_app_operations(id,app_id,kind,state,state_generation,requested_by,reason,idempotency_key,request_digest,request,phase,error,executor_id,lease_id,created_at,updated_at) VALUES ('11111111-2222-4333-8444-555555555555','collabora-code','install','failed_terminal',2,{a_user},'seed','7f1c1c0e-5b7e-4c3a-9d0a-1d2f3a4b5c6d','0000000000000000000000000000000000000000000000000000000000000001','{}','failed','{\"code\":\"ROLLBACK_FAILED\"}','exec','22222222-2222-4222-8222-222222222222',now() - interval '1 hour',now() - interval '1 hour')".into()];
                }
                _ => return None,
            }
        }
        _ => return None,
    }
    c.seed.insert(
        0,
        "UPDATE feature_toggles SET enabled=true WHERE key='feature.office_managed_delivery'"
            .into(),
    );
    Some(c)
}

fn catalog(label: &str, rows: &[Value]) -> Result<Value, BoxError> {
    let enabled = label != "delivery-off";
    let ready = match label {
        "empty" => Value::Null,
        "not-ready" => {
            json!({"providerId":"collabora","state":"disconnected","ready":false,"generation":1,
 "remedy":"Configure an inactive Office provider before installing Collabora CODE"})
        }
        _ => {
            json!({"providerId":"collabora","state":"connected_inactive","ready":true,"generation":3,"remedy":null})
        }
    };
    let install = matches!(label, "provider-only" | "manage-only");
    let app = json!({"name":"Collabora CODE","appId":"collabora-code","channel":"test","providerReadiness":ready,
 "managedDeliveryEnabled":enabled,"allowedActions":if install{vec!["install"]}else{vec![]}});
    let mut revisions = vec![];
    let mut operations = vec![];
    if matches!(label, "success" | "scoped" | "installed") {
        let row = rows
            .iter()
            .find(|r| r["revision"] == 1)
            .ok_or("missing test revision")?;
        revisions.push(json!({"revision":1,"revisionId":"00000000-0000-4000-8000-0000000000a1","providerId":"collabora",
      "state":"installed_inactive","imageReference":"registry.example/code:1","imageDigest":format!("sha256:{DIGEST}"),"runtimeConfig":{},"artifactReceipt":{},
      "createdAt":row["created"],"updatedAt":row["updated"]}));
    }
    if matches!(label, "success" | "scoped" | "active-operation") {
        let row = rows
            .iter()
            .find(|r| r["id"] == OP)
            .ok_or("missing paused operation")?;
        operations.push(json!({"operationId":OP,"kind":"install","phase":"paused","state":"paused_recoverable","stateGeneration":2,
       "progress":{},"error":null,"providerId":"collabora","createdAt":row["created"],"updatedAt":row["updated"],
       "allowedActions":["recover"],"recovery":{"effect":"No new launch is enabled and foreign resources remain untouched",
       "remedy":"Restore Docker and database access, then recover this operation","problem":"Managed application state is uncertain after interruption"}}));
    }
    Ok(json!({"app":app,"revisions":revisions,"operations":operations}))
}

impl RequestCheck<'_> {
    fn app_error(&self, code: &str) -> Result<(), BoxError> {
        let (status, detail, slug) = match code {
            "BZ322" => (400, "invalidArguments", "invalid-arguments"),
            "BZ324" => (409, "stateMismatch", "state-mismatch"),
            "BZ326" => (409, "stateMismatch", "replay-conflict"),
            "BZ327" => (409, "conflict", "provider-unavailable"),
            _ => return Err("unmapped app error".into()),
        };
        let mut problem = check::problem(status, self.path, detail);
        problem["type"] = json!(format!("https://setjoin.com/problems/office/{slug}"));
        problem["code"] = json!(code);
        self.reply.problem(&problem)
    }
    pub(super) async fn apps(&self, state: &mut Value, e: &mut Effects) -> Result<(), BoxError> {
        let rows = state.as_array_mut().ok_or("app records")?;
        let user = self.actor.a_user;
        let recover = self.action == "apps-recover";
        if self.action == "apps-list" {
            return self.reply.expect(200, &catalog(self.label, rows)?);
        }
        match self.label {
            "reason-required" => {
                let mut row = admin::audit(user, "sensitive_action.reason_missing", "", 0);
                row["target_id"] = Value::Null;
                row["ip"] = json!("127.0.0.1");
                row["notes"] = json!("apps.manage");
                e.audit.push(row);
                e.commands.push("reason_missing");
                return self.fail(400, "reason_required");
            }
            "unknown-app" | "unknown-app-bad-body" | "unknown-app-bad-operation" => {
                return self.fail(404, "unknown curated application")
            }
            "operation-bad" | "operation-bad-bad-body" | "operation-wrapped" => {
                return self.fail(400, "operationId must be a UUID")
            }
            "trailing-data" => return self.fail(400, "exactly one JSON value is required"),
            "key-mismatch" | "key-missing-header" | "key-uppercase" | "key-urn" | "key-empty" => {
                return self.fail(
                    400,
                    "one canonical Idempotency-Key must match body idempotencyKey",
                )
            }
            "request-missing" | "request-null" => return self.fail(400, "request is required"),
            "bad-json" | "empty-body" | "null-body" | "array-body" | "unknown-field"
            | "oversize" | "kind-number" | "generation-float" | "generation-string"
            | "generation-null" | "folded-keys" | "folded" => {
                return self.fail(400, "invalid JSON body")
            }
            "no-reason-not-required"
            | "request-array"
            | "request-string"
            | "request-extra-key"
            | "request-bad-profile"
            | "request-no-ingress"
            | "bad-kind"
            | "missing-kind"
            | "reason-whitespace"
            | "empty-object"
            | "generation-zero"
            | "generation-negative" => return self.app_error("BZ322"),
            "provider-missing"
            | "provider-other"
            | "generation-mismatch"
            | "provider-active"
            | "operation-missing"
            | "not-recoverable" => return self.app_error("BZ324"),
            "already-installed" | "operation-active" | "delivery-off" => {
                return self.app_error("BZ327")
            }
            "replay-changed-input" => return self.app_error("BZ326"),
            "repeat" if self.again && recover => return self.app_error("BZ324"),
            _ => {}
        }
        let (id, phase, generation) = if recover {
            let rollback = self.label == "failed-rollback";
            let state = if rollback {
                "rolling_back"
            } else {
                "paused_recoverable"
            };
            let row = rows.first_mut().ok_or("missing operation")?;
            let time = self.window.timestamp(&self.after[0]["updated"]).await?;
            row["updated"] = time.clone();
            row["state"] = json!(state);
            row["generation"] = json!(3);
            row["phase"] = json!("recovery_requested");
            row["progress"]["recoveryRequestedAt"] = time;
            if rollback {
                row["progress"]["recoveryKind"] = json!("rollback_cleanup_retry");
            }
            self.reply.expect(202,&json!({"operationId":OP,"recoveryRequested":true,"phase":"recovery_requested","state":state,"stateGeneration":3}))?;
            let mut audit = admin::audit(
                user,
                "office.app.operation.recovery_requested",
                "office_app_operation",
                0,
            );
            audit["target_id"] = Value::Null;
            audit["notes"] = json!("recover it");
            audit["after_state"] = json!({"generation":3,"operationId":OP,"recoveredState":state});
            e.audit.push(audit);
            e.commands.push("office_app_operation_recover_request");
            (OP, state, 3)
        } else {
            let saved = &self.after[0];
            let id = saved["id"].as_str().ok_or("no app id")?;
            if setjoin_contracts::ids::parse_nonzero_uuid(id).as_deref() != Some(id) {
                return Err("noncanonical persisted operation".into());
            }
            self.reply.expect(202,&json!({"operationId":id,"replayed":self.again,"phase":"requested","state":"requested","stateGeneration":1}))?;
            if self.again {
                return Ok(());
            }
            e.commands.push("office_app_operation_request");
            let input: Value = serde_json::from_str(&self.case.body)?;
            let mut request = input["request"].clone();
            request["providerId"] = json!("collabora");
            request["providerGeneration"] = json!(3);
            request["transportMode"] = json!("https");
            request["wopiPublicBaseUrl"] = json!("https://setjoin.example");
            request["providerConfigSha256"] = json!("a".repeat(64));
            // Audit and row must bind the canonical JSONB command to the same digest.
            let cmd = json!({"kind":"install","appId":"collabora-code","request":request});
            let digest: String = self
                .window
                .db
                .query_one(
                    "SELECT encode(digest(($1::text)::jsonb::text,'sha256'),'hex')",
                    &[&cmd.to_string()],
                )
                .await?
                .get(0);
            let ts = self.window.timestamp(&saved["created"]).await?;
            rows.push(json!({"id":id,"actor":user,"key":KEY,"kind":"install","state":"requested","phase":"requested",
      "request":request,"reason":"install it","digest":digest,"progress":{},"generation":1,"created":ts,"updated":ts}));
            let mut audit = admin::audit(user, "office.app.operation.requested", "office_app", 0);
            audit["target_id"] = Value::Null;
            audit["notes"] = json!("install it");
            audit["after_state"] = json!({"kind":"install","providerId":"collabora","operationId":id,"requestDigest":digest});
            e.audit.push(audit);
            (id, "requested", 1)
        };
        e.notify.push(json!({"channel":"office_app_operation_changed","payload":{"operation_id":id,"generation":generation,"state":phase}}));
        Ok(())
    }
}
