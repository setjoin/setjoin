//! Curated apps report provider readiness and historical revisions/operations
//! read-only; managed install and recovery mutations return 410 Gone.
use super::terms::Case;
use super::{terms::RequestCheck, Effects};
use crate::common::{admin_cases as admin, BoxError};
use serde_json::{json, Value};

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
        "apps-list" => match label {
            "success" | "denied" | "scoped" => {
                c.seed = vec![PROVIDER.into(), REVISION.into(), PAUSED.into()];
            }
            "empty" => {}
            "provider-only" => c.seed = vec![PROVIDER.into()],
            "manage-only" => {
                c.seed = vec![PROVIDER.into()];
                c.perm = "apps.manage";
            }
            "not-ready" => {
                c.seed = vec!["INSERT INTO office_provider_policies(provider_id,generation,route_state,updated_at) VALUES ('collabora',1,'disconnected','2026-10-01 10:00:00+00')".into()];
            }
            "delivery-off" => {
                c.seed = vec![
                    PROVIDER.into(),
                    "UPDATE feature_toggles SET enabled=false WHERE key='feature.office_managed_delivery'".into(),
                ];
            }
            "active-operation" => c.seed = vec![PROVIDER.into(), PAUSED.into()],
            "installed" => c.seed = vec![PROVIDER.into(), REVISION.into()],
            "ignored-query" => {
                c.seed = vec![PROVIDER.into()];
                c.query = "?x=%zz".into();
            }
            _ => return None,
        },
        "apps-request" => {
            c.fill = vec!["collabora-code".into()];
            c.seed = vec![PROVIDER.into()];
            c.headers = vec![
                ("idempotency-key", KEY.into()),
                ("x-audit-reason", "install it".into()),
            ];
            c.body = install(REQUEST);
            match label {
                "success" | "denied" | "scoped" | "repeat" => {}
                "delivery-off" => {
                    c.seed.push("UPDATE feature_toggles SET enabled=false WHERE key='feature.office_managed_delivery'".into());
                }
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
    let ready = match label {
        "empty" => Value::Null,
        "not-ready" => {
            json!({"providerId":"collabora","state":"disconnected","ready":false,"generation":1,
 "remedy":"Configure an inactive Office provider under Admin > System > Office"})
        }
        _ => {
            json!({"providerId":"collabora","state":"connected_inactive","ready":true,"generation":3,"remedy":null})
        }
    };
    let app = json!({"name":"Collabora CODE","appId":"collabora-code","channel":"test","providerReadiness":ready,
 "managedDeliveryEnabled":false,"allowedActions":[]});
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
       "allowedActions":[],"recovery":null}));
    }
    Ok(json!({"app":app,"revisions":revisions,"operations":operations}))
}

impl RequestCheck<'_> {
    pub(super) async fn apps(&self, state: &mut Value, _e: &mut Effects) -> Result<(), BoxError> {
        let rows = state.as_array_mut().ok_or("app records")?;
        if self.action == "apps-list" {
            return self.reply.expect(200, &catalog(self.label, rows)?);
        }
        let mut expected = admin::typed(
            410,
            self.path,
            "managed-office-delivery-retired",
            "Managed Office delivery retired",
            "Managed Collabora CODE installation and recovery are retired because in-gateway container management is no longer supported.",
        );
        expected["remediation"] = json!(
            "Provision Collabora CODE externally and configure the Office provider under Admin > System > Office."
        );
        self.reply.problem(&expected)
    }
}
