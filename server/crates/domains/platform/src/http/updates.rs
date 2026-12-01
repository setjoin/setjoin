//! F08 updates, deploy wizard, air-gapped bundles, recovery admin, and server upgrades (#684).
use super::{
    airgap, bare, deploy, language,
    recovery_admin::{self, Kind as RecoveryKind, RecoveryAdminStore},
    render, segment_path, unknown_outcome,
    upgrades::{self, Kind},
    Body, BoxFuture, RequestContext,
};
use crate::{airgap::Store as AirgapStore, deploy::Wizard, updates};
use hyper::{Method, Request, Response};
use serde::de::{MapAccess, Visitor};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_authz::Authorized;
use setjoin_http_wire::Problem;
use setjoin_pg::{CommandOutcome, StatementFailure};
use std::sync::Arc;

pub trait PlatformUpdatesWorkerPort: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    fn updates_push_notify<'a>(
        &'a self,
        admin: &'a AdminPermissionProof,
        actor_id: i64,
        device_ids: &'a [i64],
        version: &'a str,
        message: &'a str,
        count_str: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, Result<CommandOutcome<(), StatementFailure>, ()>>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    AutoUpdateGet,
    AutoUpdatePut,
    MaintenanceGet,
    MaintenancePut,
    UpgradeCheck,
    UpgradeApply,
    UpgradeRollback,
    UpgradeHistory,
    UpdatesSummary,
    UpdatesDevices,
    UpdatesPush,
    Upgrade(Kind),
    Recovery(RecoveryKind),
    Appcast,
    AirgapFile,
    AirgapUpload,
    DeployStatus,
    DeployStart,
    DeployCancel,
}

pub fn action(method: &Method, path: &str) -> Option<Action> {
    let reads = matches!(*method, Method::GET | Method::HEAD);
    let (post, put) = (*method == Method::POST, *method == Method::PUT);
    let table: [(bool, &str, Action); 24] = [
        (post, "/api/admin/deploy/start", Action::DeployStart),
        (post, "/api/admin/deploy/cancel", Action::DeployCancel),
        (reads, "/api/admin/deploy/status", Action::DeployStatus),
        (
            post,
            "/api/admin/updates/airgap/upload",
            Action::AirgapUpload,
        ),
        (reads, "/api/updates/appcast", Action::Appcast),
        (reads, "/api/updates/{slug}/{filename}", Action::AirgapFile),
        (
            reads,
            "/api/admin/system/auto-update",
            Action::AutoUpdateGet,
        ),
        (put, "/api/admin/system/auto-update", Action::AutoUpdatePut),
        (
            reads,
            "/api/admin/system/maintenance-window",
            Action::MaintenanceGet,
        ),
        (
            put,
            "/api/admin/system/maintenance-window",
            Action::MaintenancePut,
        ),
        (
            post,
            "/api/admin/system/upgrade/check",
            Action::UpgradeCheck,
        ),
        (
            post,
            "/api/admin/system/upgrade/apply",
            Action::UpgradeApply,
        ),
        (
            post,
            "/api/admin/system/upgrade/rollback",
            Action::UpgradeRollback,
        ),
        (
            reads,
            "/api/admin/system/upgrade/status",
            Action::UpgradeHistory,
        ),
        (
            reads,
            "/api/admin/system/recovery/incidents",
            Action::Recovery(RecoveryKind::List),
        ),
        (
            reads,
            "/api/admin/system/recovery/signals",
            Action::Recovery(RecoveryKind::Signals),
        ),
        (
            reads,
            "/api/admin/system/recovery/incidents/{id}/artifacts",
            Action::Recovery(RecoveryKind::Artifacts),
        ),
        (
            post,
            "/api/admin/system/recovery/incidents/{id}/approve",
            Action::Recovery(RecoveryKind::Approve),
        ),
        (
            post,
            "/api/admin/system/recovery/incidents/{id}/close",
            Action::Recovery(RecoveryKind::Close),
        ),
        (
            post,
            "/api/admin/system/recovery/artifacts/{id}/accept",
            Action::Recovery(RecoveryKind::Accept),
        ),
        (
            post,
            "/api/admin/system/recovery/incidents",
            Action::Recovery(RecoveryKind::Open),
        ),
        (reads, "/api/admin/updates/summary", Action::UpdatesSummary),
        (reads, "/api/admin/updates/devices", Action::UpdatesDevices),
        (post, "/api/admin/updates/push", Action::UpdatesPush),
    ];
    let console = upgrades::TABLE.iter().map(|(m, pattern, kind)| {
        let ok = if *m == "GET" { reads } else { post };
        (ok, *pattern, Action::Upgrade(*kind))
    });
    table
        .iter()
        .copied()
        .chain(console)
        .filter(|(ok, pattern, _)| {
            *ok && setjoin_edge_contract::routes::path_score(pattern, path).is_some()
        })
        .max_by_key(|(_, pattern, _)| setjoin_edge_contract::routes::path_score(pattern, path))
        .map(|(_, _, action)| action)
}

pub fn gate(what: Action) -> &'static [&'static str] {
    match what {
        Action::Appcast | Action::AirgapFile => &[],
        Action::Recovery(_) => &["system.recovery"],
        Action::AutoUpdatePut | Action::MaintenancePut => &crate::SYSTEM_CONFIG,
        Action::UpgradeCheck
        | Action::UpgradeApply
        | Action::UpgradeRollback
        | Action::UpdatesPush
        | Action::AirgapUpload
        | Action::DeployStatus
        | Action::DeployStart
        | Action::DeployCancel
        | Action::Upgrade(_) => &crate::SYSTEM_UPGRADE,
        Action::AutoUpdateGet
        | Action::MaintenanceGet
        | Action::UpgradeHistory
        | Action::UpdatesSummary
        | Action::UpdatesDevices => &crate::SYSTEM_CONSOLE,
    }
}

pub async fn serve_public(
    what: Action,
    r: &Request<Body>,
    c: &RequestContext<'_>,
    id: &str,
    airgap_store: Option<&Arc<AirgapStore>>,
) -> Response<Body> {
    if r.method() != Method::GET {
        return airgap::plain(405, "method not allowed", c, id);
    }
    let Some(store) = airgap_store else {
        return airgap::plain(404, "404 page not found", c, id);
    };
    if what == Action::AirgapFile {
        return airgap::file(store, r, c, id).await;
    }
    setjoin_http_wire::json_response(store.appcast(), hyper::StatusCode::OK, c.scheme, id)
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_authorized(
    what: Action,
    mut r: Request<Body>,
    c: RequestContext<'_>,
    factory: &TxFactory,
    worker: &dyn PlatformUpdatesWorkerPort,
    recovery: Option<&dyn RecoveryAdminStore>,
    airgap_store: Option<Arc<AirgapStore>>,
    deploy_wizard: Option<Arc<Wizard>>,
    user_principal: &UserPrincipal,
    admin: &AdminPermissionProof,
    auth: &Authorized,
    domain_scope: i64,
    operation: [u8; 16],
    id: &str,
    go_path: &str,
) -> Response<Body> {
    let ip = c.client_ip.to_string();
    let org_wide_route = match what {
        Action::DeployStart => Some("deploy-start"),
        Action::DeployCancel => Some("deploy-cancel"),
        Action::DeployStatus => Some("deploy-status"),
        Action::AirgapUpload => Some("airgap-upload"),
        _ => None,
    };
    if let Some(route) = org_wide_route {
        if !matches!(
            crate::upgrade_org_wide(factory, admin, route).await,
            Ok(true)
        ) {
            let detail = format!(
                "{} (organization-wide grant required)",
                gate(what).join("|")
            );
            let _ =
                crate::console_denied(factory, user_principal, go_path, &detail, operation).await;
            return bare(403, "Forbidden", &c, id);
        }
    }
    if matches!(what, Action::DeployStart | Action::DeployCancel) {
        let Some(wizard) = deploy_wizard else {
            return bare(
                500,
                "Deploy failed. Check the server logs for details.",
                &c,
                id,
            );
        };
        return deploy::serve(
            what == Action::DeployStart,
            &wizard,
            &mut r,
            user_principal.clone(),
            admin,
            &c,
            id,
        )
        .await;
    }
    if what == Action::DeployStatus {
        let Some(wizard) = deploy_wizard else {
            return bare(
                500,
                "Deploy failed. Check the server logs for details.",
                &c,
                id,
            );
        };
        return setjoin_http_wire::json_response(
            wizard.status().await,
            hyper::StatusCode::OK,
            c.scheme,
            id,
        );
    }
    if what == Action::AirgapUpload {
        let Some(store) = airgap_store else {
            return airgap::plain(404, "404 page not found", &c, id);
        };
        return airgap::upload(store, &mut r, &c, id).await;
    }
    if let Action::Recovery(kind) = what {
        if matches!(
            kind,
            RecoveryKind::Approve | RecoveryKind::Close | RecoveryKind::Open | RecoveryKind::Accept
        ) && crate::upgrades::reason_required(factory, admin, "system").await
            && r.headers()
                .get("x-audit-reason")
                .is_none_or(|v| v.as_bytes().is_empty())
        {
            crate::upgrades::missing_reason(
                factory,
                user_principal,
                &ip,
                "system.recovery",
                operation,
            )
            .await;
            return bare(400, "reason_required", &c, id);
        }
        return recovery_admin::serve(kind, recovery, &mut r, auth, &c, operation, id).await;
    }
    if let Action::Upgrade(kind) = what {
        if upgrades::reason_wrapped(kind)
            && crate::upgrades::reason_required(factory, admin, "system").await
            && r.headers()
                .get("x-audit-reason")
                .is_none_or(|v| v.as_bytes().is_empty())
        {
            crate::upgrades::missing_reason(
                factory,
                user_principal,
                &ip,
                "system.upgrade",
                operation,
            )
            .await;
            return bare(400, "reason_required", &c, id);
        }
        return upgrades::serve(kind, r, &c, factory, admin, auth, operation, id, go_path).await;
    }
    let reach = if domain_scope > 0 {
        auth.context().user_id()
    } else {
        0
    };
    let head = r.method() == Method::HEAD;
    let reply = |body: String, status: u16| {
        let chunked = body.len() > 2048 && !head;
        let mut response = setjoin_http_wire::json_response(
            body,
            hyper::StatusCode::from_u16(status).expect("status"),
            c.scheme,
            id,
        );
        if chunked {
            response.headers_mut().insert(
                "transfer-encoding",
                hyper::header::HeaderValue::from_static("chunked"),
            );
        }
        response
    };
    match what {
        Action::UpgradeHistory => reply(updates::history(factory, admin).await, 200),
        Action::UpdatesSummary => reply(updates::summary(factory, admin, reach).await, 200),
        Action::UpdatesDevices => {
            let number = |name: &str| {
                setjoin_http_wire::query_param(r.uri().query(), name)
                    .and_then(|v| v.parse::<i64>().ok())
                    .unwrap_or(0)
            };
            let limit = number("limit");
            let limit = if limit <= 0 || limit > 100 { 50 } else { limit };
            let offset = number("offset").clamp(0, 1_000_000);
            match updates::devices(factory, admin, reach, limit, offset).await {
                Ok(body) => reply(body, 200),
                Err(_) => bare(500, "database error", &c, id),
            }
        }
        Action::UpdatesPush => {
            let Ok(body) = decode_push::<PushBody>(&mut r).await else {
                return bare(400, "invalid JSON", &c, id);
            };
            if body.device_ids.is_empty() {
                return bare(400, "device_ids is required", &c, id);
            }
            let actor_id = user_principal.user().get();
            let count_str = body.device_ids.len().to_string();
            match worker
                .updates_push_notify(
                    admin,
                    actor_id,
                    &body.device_ids,
                    &body.version,
                    &body.message,
                    &count_str,
                    operation,
                )
                .await
            {
                Ok(CommandOutcome::Committed(_)) => {
                    let mut response = reply(String::new(), 204);
                    response.headers_mut().remove("content-type");
                    response
                }
                Ok(CommandOutcome::RolledBack(_)) | Err(()) => bare(500, "database error", &c, id),
                Ok(CommandOutcome::Unknown { operation }) => unknown_outcome(operation, &c, id),
            }
        }
        Action::Appcast
        | Action::AirgapFile
        | Action::AirgapUpload
        | Action::DeployStatus
        | Action::DeployStart
        | Action::DeployCancel
        | Action::Upgrade(_)
        | Action::Recovery(_) => unreachable!("served above"),
        Action::AutoUpdateGet
        | Action::AutoUpdatePut
        | Action::MaintenanceGet
        | Action::MaintenancePut => retired(
            "https://setjoin.com/errors/legacy-auto-update-retired",
            "Legacy auto-update configuration retired",
            "Path-based auto-update and its separate maintenance-window configuration are retired because they bypass signed releases, application recovery points, and transactional rollback.",
            go_path,
            &r,
            &c,
            id,
        ),
        Action::UpgradeCheck | Action::UpgradeApply | Action::UpgradeRollback => retired(
            "https://setjoin.com/errors/legacy-upgrade-retired",
            "Legacy server upgrade retired",
            "Gateway-managed server upgrades are retired because they cannot provide a complete application recovery point or crash-safe rollback.",
            go_path,
            &r,
            &c,
            id,
        ),
    }
}

const RETIRED_REMEDIATION: &str = "Open /admin/updates/server to preview or schedule a signed release. Use mailctl upgrade status --json for read-only host status and follow docs/guides/UPGRADE.md for operator recovery.";

fn retired(
    kind: &str,
    title: &str,
    detail: &str,
    path: &str,
    r: &Request<Body>,
    c: &RequestContext<'_>,
    id: &str,
) -> Response<Body> {
    let _ = segment_path;
    render(
        Problem::new(410, detail)
            .kind(kind)
            .title(title)
            .instance(path)
            .remediation(RETIRED_REMEDIATION),
        Some(&language(r)),
        c,
        id,
    )
}

#[derive(Default)]
struct PushBody {
    device_ids: Vec<i64>,
    version: String,
    message: String,
}

impl<'de> serde::Deserialize<'de> for PushBody {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = PushBody;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<PushBody, E> {
                Ok(PushBody::default())
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<PushBody, M::Error> {
                let mut body = PushBody::default();
                while let Some(key) = map.next_key::<String>()? {
                    match setjoin_http_wire::fold(&key).as_str() {
                        "device_ids" => {
                            body.device_ids = map
                                .next_value::<Option<Vec<Option<i64>>>>()?
                                .unwrap_or_default()
                                .into_iter()
                                .map(|id| id.unwrap_or(0))
                                .collect();
                        }
                        "version" => {
                            if let Some(v) = map.next_value::<Option<String>>()? {
                                body.version = v;
                            }
                        }
                        "message" => {
                            if let Some(m) = map.next_value::<Option<String>>()? {
                                body.message = m;
                            }
                        }
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(body)
            }
        }
        decoder.deserialize_any(Fields)
    }
}

async fn decode_push<T: serde::de::DeserializeOwned>(r: &mut Request<Body>) -> Result<T, ()> {
    use http_body_util::BodyExt;
    const CAP: usize = 16 << 20;
    let mut bytes = Vec::new();
    while bytes.len() < CAP {
        let Some(frame) = r.body_mut().frame().await else {
            break;
        };
        if let Ok(data) = frame.map_err(|_| ())?.into_data() {
            bytes.extend_from_slice(&data[..data.len().min(CAP - bytes.len())]);
        }
    }
    let fixed = setjoin_http_wire::go_json_bytes(&bytes);
    match serde_json::Deserializer::from_slice(&fixed)
        .into_iter::<T>()
        .next()
    {
        Some(Ok(value)) => Ok(value),
        _ => Err(()),
    }
}
