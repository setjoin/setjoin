//! F01 slice `idv2-upgrade` HTTP adapter: the identity v2 upgrade, doctor and
//! diagnostics routes. Each route keeps Go's gate order (audited live permission
//! gates, `RequireReason`, the handler's own decode and source-wide gates), strict
//! request bodies and bare problem documents. Every statement is one existing reducer
//! on the worker executor, as Go's `workerPool` calls it. See the crate DOX.
use crate::admin_identity_v2::{
    body_refusal, header_text, parse_generation, positive_generation, raw_json, raw_json_as,
    read_body, reason_matches, refusal, rejection, segment, unknown_outcome, SourceSecrets, LIVE,
    UNSCOPED,
};
use crate::{Body, BoxFuture, Intercept, RequestContext};
use base64::Engine as _;
use hyper::{Method, Request, Response};
use serde_json::Value;
use setjoin_admin_identity::idv2 as db;
use setjoin_admin_identity::idv2_ops as ops;
use setjoin_admin_identity::idv2_upgrade as up;
use setjoin_admin_identity::idv2_writes as wr;
use setjoin_authz::token::KeySource;
use setjoin_pg::{AppPool, CommandOutcome, StatementFailure, WorkerPool};
use std::sync::Arc;

pub struct AdminIdentityV2UpgradeRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: WorkerPool,
    pub keys: Arc<K>,
    pub issuer: String,
    pub secrets: SourceSecrets,
    pub runtime: up::Runtime,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Status,
    Preflight,
    Backfill,
    Shadow,
    Canary,
    Rollback,
    Retirement,
    Doctor,
    DiagCreate,
    DiagStatus,
    DiagDownload,
    DiagDelete,
}

const BASE: &str = "/api/admin/identity/v2";

const TABLE: [(&str, Action); 6] = [
    ("/api/admin/identity/v2/upgrade/status", Action::Status),
    ("/api/admin/identity/v2/upgrade/shadow", Action::Shadow),
    (
        "/api/admin/identity/v2/upgrade/retirement-check",
        Action::Retirement,
    ),
    ("/api/admin/identity/v2/doctor", Action::Doctor),
    (
        "/api/admin/identity/v2/diagnostics/{id}",
        Action::DiagStatus,
    ),
    (
        "/api/admin/identity/v2/diagnostics/{id}/download",
        Action::DiagDownload,
    ),
];

const WRITES: [(&str, Action); 5] = [
    (
        "/api/admin/identity/v2/upgrade/preflight",
        Action::Preflight,
    ),
    ("/api/admin/identity/v2/upgrade/backfill", Action::Backfill),
    ("/api/admin/identity/v2/upgrade/canary", Action::Canary),
    ("/api/admin/identity/v2/upgrade/rollback", Action::Rollback),
    ("/api/admin/identity/v2/diagnostics", Action::DiagCreate),
];

const DELETES: [(&str, Action); 1] = [(
    "/api/admin/identity/v2/diagnostics/{id}",
    Action::DiagDelete,
)];

fn action(method: &Method, path: &str) -> Option<Action> {
    let table: &[(&str, Action)] = match *method {
        Method::GET | Method::HEAD => &TABLE,
        Method::POST => &WRITES,
        Method::DELETE => &DELETES,
        _ => return None,
    };
    table
        .iter()
        .filter(|(pattern, _)| crate::routes::path_score(pattern, path).is_some())
        .max_by_key(|(pattern, _)| crate::routes::path_score(pattern, path))
        .map(|(_, action)| *action)
}

/// The audited permission gates Go chains in front of the handler, in order.
fn gates(what: Action) -> &'static [&'static str] {
    match what {
        Action::Status
        | Action::Preflight
        | Action::Backfill
        | Action::Shadow
        | Action::Canary
        | Action::Rollback
        | Action::Retirement => &["system.upgrade", "identity.write"],
        Action::Doctor => &["identity.write"],
        Action::DiagCreate | Action::DiagStatus | Action::DiagDownload | Action::DiagDelete => {
            &["audit.export"]
        }
    }
}

/// `RequireReason(perm)` where Go wraps the route: the permission it names.
fn reason_perm(what: Action) -> Option<&'static str> {
    match what {
        Action::Canary | Action::Rollback => Some("identity.write"),
        Action::DiagCreate | Action::DiagDelete => Some("audit.export"),
        _ => None,
    }
}

/// A reducer statement that failed: its classified refusal, or Go's 500 for the route.
fn failed(
    e: &StatementFailure,
    fallback: &str,
    path: &str,
    c: &RequestContext,
    id: &str,
) -> Response<Body> {
    match ops::classify(e) {
        Some(r) => refusal(r, path, c, id),
        None => c.problem(500, fallback, id),
    }
}

/// An error Go answers with a fixed 500 (it does not classify these).
fn flat(e: &StatementFailure, fallback: &str, c: &RequestContext, id: &str) -> Response<Body> {
    let _ = e;
    c.problem(500, fallback, id)
}

/// `json.Unmarshal` of the member `name` as a string field of a decoded struct.
fn string_of(raw: &Value) -> Option<String> {
    match raw {
        Value::Null => Some(String::new()),
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

/// Go's `identityIfMatch`: empty passes, else the strong ETag must be listed.
fn if_match(r: &Request<Body>, version: &str) -> bool {
    let fields = r.headers().get_all("if-match");
    let Some(first) = fields.iter().next() else {
        return true;
    };
    let first = first.as_bytes().trim_ascii();
    if (first.is_empty() || first == b"*") && fields.iter().count() == 1 {
        return true;
    }
    let etag = format!("\"{version}\"");
    let mut matched = false;
    for field in fields.iter() {
        let mut quoted = false;
        let tags = field.as_bytes().split(|&b| {
            if b == b'"' {
                quoted = !quoted;
            }
            b == b',' && !quoted
        });
        for tag in tags {
            let tag = tag.trim_ascii();
            if tag == b"*" {
                return false;
            }
            matched |= tag == etag.as_bytes();
        }
    }
    matched
}

/// Go's `validIdentityDigest`.
fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn nonzero_uuid(text: &str) -> Option<String> {
    db::parse_uuid(text).filter(|u| u != "00000000-0000-0000-0000-000000000000")
}

/// `result.<name>` (a string member), the way Go decodes a reducer's JSON object.
fn member_text(raw: &str, name: &str) -> Option<String> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let object = v.as_object()?;
    let member = object.get(name).or_else(|| {
        object
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    });
    match member {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

impl<K: KeySource + 'static> Intercept for AdminIdentityV2UpgradeRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        action(r.method(), r.uri().path()).is_some()
    }
    fn admits_member(&self, headers: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_request(&exec, &keys, &issuer, &headers, scheme)
                .await
                .is_some()
        })
    }
    fn handle(&self, mut r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, worker, keys, issuer) = (
            self.exec.clone(),
            self.worker.clone(),
            self.keys.clone(),
            self.issuer.clone(),
        );
        let (secrets, runtime, factory) = (
            self.secrets.clone(),
            self.runtime.clone(),
            self.tx_factory.clone(),
        );
        Box::pin(async move {
            let Some(what) = action(r.method(), r.uri().path()) else {
                return c.problem(404, "not found", "");
            };
            let verdict =
                crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::Member).await;
            let auth = match verdict {
                Ok(auth) => auth,
                Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
            };
            let Some(operation) = crate::jmap::random() else {
                return c.problem(503, "service unavailable", "");
            };
            let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), operation);
            let actor = auth.context();
            let ip = c.identity.client_ip.to_string();
            let Ok(user_principal) = factory.mint_user_from_authorized(&auth, &ip).await else {
                return c.problem(503, "service unavailable", &id);
            };
            let admin_principal = if actor.signed_admin() {
                factory.mint_admin_from_authorized(&auth, &ip).await.ok()
            } else {
                None
            };
            let path = r.uri().path().to_owned();
            let go_path = path.strip_prefix("/api").unwrap_or(&path).to_owned();
            let go_path = setjoin_http_wire::query::path_text(&go_path);
            let query = r.uri().query().unwrap_or("").to_owned();
            // `r.URL.Query()` is read before the gate by the shadow handler's key check
            // only; every route resolves its query lazily below.
            let Some(authority) = admin_principal else {
                if let Some(perm) = gates(what).first() {
                    let _ = setjoin_admin_identity::console_denied(
                        &factory,
                        &user_principal,
                        &go_path,
                        perm,
                        operation,
                    )
                    .await;
                }
                return c.problem(403, "Forbidden", &id);
            };
            let scope = authority.enforced_domain_scope().unwrap_or(0);
            // Go's audited route guards (`RequirePermAudited`), one per permission.
            for perm in gates(what) {
                if !authority.allows_any(&[perm]) {
                    let _ = setjoin_admin_identity::console_denied(
                        &factory,
                        &user_principal,
                        &go_path,
                        perm,
                        operation,
                    )
                    .await;
                    return c.problem(403, "Forbidden", &id);
                }
                if authority.refused_for_scope(&[perm]) {
                    let detail = format!(
                        "{perm} (domain-scoped principal; org-wide-only surface, domain={})",
                        scope
                    );
                    let _ = setjoin_admin_identity::console_denied(
                        &factory,
                        &user_principal,
                        &go_path,
                        &detail,
                        operation,
                    )
                    .await;
                    return c.problem(403, "Forbidden", &id);
                }
            }
            let Ok(admin_proof) = authority.require_any_permission(gates(what)) else {
                return c.problem(403, "Forbidden", &id);
            };
            if let Some(perm) = reason_perm(what) {
                if crate::admin_identity::missing_audit_reason(r.headers()) {
                    if let Err(failure) = setjoin_admin_identity::check_missing_reason(
                        &factory,
                        &admin_proof,
                        &user_principal,
                        &ip,
                        perm,
                        operation,
                    )
                    .await
                    {
                        return crate::admin_identity::reason_problem(failure, &c, &id);
                    }
                }
            }
            // `requireUnscopedIdentityAdmin(perms...)`: every permission live and global,
            // then no domain scope.
            let unscoped = |perms: &[&str]| -> Option<&'static str> {
                if !perms.iter().all(|p| authority.global_any(&[p])) {
                    Some(LIVE)
                } else if scope != 0 {
                    Some(UNSCOPED)
                } else {
                    None
                }
            };
            let upgrade = ["identity.write", "system.upgrade"];
            let user = actor.user_id();
            let secrets_ok = || async { secrets.codec(&worker).await.is_some() };
            match what {
                Action::Status | Action::Preflight | Action::Retirement => {
                    if let Some(detail) = unscoped(&upgrade) {
                        return c.problem(403, detail, &id);
                    }
                    let (result, fallback) = match what {
                        Action::Status => (
                            up::status(&factory, &admin_proof).await,
                            "identity upgrade status failed",
                        ),
                        Action::Preflight => {
                            let ok = secrets_ok().await;
                            (
                                up::preflight(&factory, &admin_proof, &runtime, ok).await,
                                "identity upgrade preflight failed",
                            )
                        }
                        _ => (
                            up::retirement_check(&factory, &admin_proof).await,
                            "identity retirement check failed",
                        ),
                    };
                    match result {
                        Ok(raw) => {
                            raw_json(raw, r.method(), r.headers().get("if-none-match"), &c, &id)
                        }
                        Err(e) => flat(&e, fallback, &c, &id),
                    }
                }
                Action::Shadow => {
                    let Ok(pairs) = db::query_first(&query) else {
                        return c.problem(400, "invalid identity query", &id);
                    };
                    let key = pairs
                        .get("sourceKey")
                        .map(|k| k.trim().to_owned())
                        .unwrap_or_default();
                    if !db::valid_source_key(&key) {
                        return c.problem(
                            400,
                            "identity shadow check requires a valid sourceKey",
                            &id,
                        );
                    }
                    if let Some(detail) = unscoped(&upgrade) {
                        return c.problem(403, detail, &id);
                    }
                    match up::shadow(&factory, &admin_proof, &key).await {
                        Ok(raw) => {
                            raw_json(raw, r.method(), r.headers().get("if-none-match"), &c, &id)
                        }
                        Err(e) => failed(&e, "identity shadow check failed", &go_path, &c, &id),
                    }
                }
                Action::Doctor => {
                    if let Some(detail) = unscoped(&["identity.write"]) {
                        return c.problem(403, detail, &id);
                    }
                    let Ok(pairs) = db::query_first(&query) else {
                        return c.problem(400, "invalid identity query", &id);
                    };
                    let key = pairs
                        .get("source")
                        .map(|k| k.trim().to_owned())
                        .unwrap_or_default();
                    if !key.is_empty() && !db::valid_source_key(&key) {
                        return c.problem(400, "invalid identity source key", &id);
                    }
                    let ok = secrets_ok().await;
                    let source = (!key.is_empty()).then_some(key.as_str());
                    match up::doctor(&factory, &admin_proof, &runtime, ok, source).await {
                        Ok(raw) => {
                            raw_json(raw, r.method(), r.headers().get("if-none-match"), &c, &id)
                        }
                        Err(e) => failed(&e, "identity doctor failed", &go_path, &c, &id),
                    }
                }
                Action::Backfill => {
                    let Some(bytes) = read_body(&mut r).await else {
                        return c.problem(400, "invalid identity backfill request", &id);
                    };
                    let members = match wr::strict_object(
                        &bytes,
                        &["action", "preflightChecksum", "reason", "idempotencyKey"],
                    ) {
                        Ok(m) => m,
                        Err(e) => {
                            return body_refusal(e, "invalid identity backfill request", &c, &id)
                        }
                    };
                    let (Ok(act), Ok(checksum), Ok(reason), Ok(key_text)) = (
                        wr::text(&members, "action"),
                        wr::text(&members, "preflightChecksum"),
                        wr::text(&members, "reason"),
                        wr::text(&members, "idempotencyKey"),
                    ) else {
                        return c.problem(400, "invalid identity backfill request", &id);
                    };
                    if act == "plan" {
                        if let Some(detail) = unscoped(&upgrade) {
                            return c.problem(403, detail, &id);
                        }
                        let ok = secrets_ok().await;
                        return match up::preflight(&factory, &admin_proof, &runtime, ok).await {
                            Ok(raw) => {
                                raw_json(raw, r.method(), r.headers().get("if-none-match"), &c, &id)
                            }
                            Err(e) => flat(&e, "identity backfill plan failed", &c, &id),
                        };
                    }
                    if act != "start" {
                        return c.problem(
                            400,
                            "identity backfill action must be plan or start",
                            &id,
                        );
                    }
                    if let Err((status, detail)) = reason_matches(&r, &reason) {
                        return c.problem(status, detail, &id);
                    }
                    let header_key = header_text(&r, "idempotency-key");
                    let header_key = header_key.trim();
                    if !header_key.is_empty() && !key_text.is_empty() && header_key != key_text {
                        return c.problem(
                            400,
                            "Idempotency-Key must match body idempotencyKey",
                            &id,
                        );
                    }
                    let key_text = if header_key.is_empty() {
                        key_text
                    } else {
                        header_key.to_owned()
                    };
                    let (Some(key), true) = (nonzero_uuid(&key_text), valid_digest(&checksum))
                    else {
                        return c.problem(
                            400,
                            "identity backfill start requires checksum and idempotency UUID",
                            &id,
                        );
                    };
                    if let Some(detail) = unscoped(&upgrade) {
                        return c.problem(403, detail, &id);
                    }
                    let ok = secrets_ok().await;
                    let raw = match up::backfill_start(
                        &factory,
                        &user_principal,
                        &admin_proof,
                        &checksum,
                        &key,
                        &reason,
                        &runtime,
                        ok,
                        operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(raw) => raw.unwrap_or_default(),
                        CommandOutcome::RolledBack(e) => {
                            return rejection(
                                &e,
                                "identity backfill start failed",
                                &go_path,
                                &c,
                                &id,
                            )
                        }
                        CommandOutcome::Unknown { .. } => return unknown_outcome(&c, &id),
                    };
                    let Some(job) = member_text(&raw, "jobId") else {
                        return c.problem(
                            500,
                            "identity backfill returned an invalid response",
                            &id,
                        );
                    };
                    accepted(raw, &format!("{BASE}/jobs/{job}"), &r, &c, &id)
                }
                Action::Canary => {
                    let Some(bytes) = read_body(&mut r).await else {
                        return c.problem(400, "invalid identity canary request", &id);
                    };
                    let members = match wr::strict_object(
                        &bytes,
                        &[
                            "sourceKey",
                            "expectedGeneration",
                            "enabled",
                            "userIds",
                            "reason",
                        ],
                    ) {
                        Ok(m) => m,
                        Err(e) => {
                            return body_refusal(e, "invalid identity canary request", &c, &id)
                        }
                    };
                    let decode = || -> Option<(String, String, bool, Vec<String>, String)> {
                        let enabled = match members.get("enabled") {
                            None => false,
                            Some(raw) => match serde_json::from_str::<Value>(raw.get()).ok()? {
                                Value::Null => false,
                                Value::Bool(b) => b,
                                _ => return None,
                            },
                        };
                        let users = match members.get("userIds") {
                            None => Vec::new(),
                            Some(raw) => match serde_json::from_str::<Value>(raw.get()).ok()? {
                                Value::Null => Vec::new(),
                                Value::Array(items) => {
                                    items.iter().map(string_of).collect::<Option<Vec<_>>>()?
                                }
                                _ => return None,
                            },
                        };
                        Some((
                            wr::text(&members, "sourceKey").ok()?,
                            wr::text(&members, "expectedGeneration").ok()?,
                            enabled,
                            users,
                            wr::text(&members, "reason").ok()?,
                        ))
                    };
                    let Some((source, generation_text, enabled, user_texts, reason)) = decode()
                    else {
                        return c.problem(400, "invalid identity canary request", &id);
                    };
                    if let Err((status, detail)) = reason_matches(&r, &reason) {
                        return c.problem(status, detail, &id);
                    }
                    let generation = parse_generation(&generation_text);
                    let (Some(generation), true) = (generation, db::valid_source_key(&source))
                    else {
                        return c.problem(400, "invalid identity canary request", &id);
                    };
                    if !if_match(&r, &generation_text) {
                        return c.problem(
                            412,
                            "identity resource version does not match If-Match",
                            &id,
                        );
                    }
                    if user_texts.len() > 500 {
                        return c.problem(400, "identity canary cohort exceeds 500 users", &id);
                    }
                    let mut users: Vec<i64> = Vec::with_capacity(user_texts.len());
                    for text in &user_texts {
                        let Some(n) = text.parse::<i64>().ok().filter(|n| *n > 0) else {
                            return c.problem(400, "invalid identity canary user id", &id);
                        };
                        if users.contains(&n) {
                            return c.problem(400, "identity canary user ids must be unique", &id);
                        }
                        users.push(n);
                    }
                    if enabled && users.is_empty() {
                        return c.problem(400, "invalid identity canary request", &id);
                    }
                    if let Some(detail) = unscoped(&upgrade) {
                        return c.problem(403, detail, &id);
                    }
                    let raw = match up::canary(
                        &factory,
                        &user_principal,
                        &admin_proof,
                        &source,
                        generation,
                        enabled,
                        &users,
                        &reason,
                        operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(raw) => raw.unwrap_or_default(),
                        CommandOutcome::RolledBack(e) => {
                            return rejection(&e, "identity canary failed", &go_path, &c, &id)
                        }
                        CommandOutcome::Unknown { .. } => return unknown_outcome(&c, &id),
                    };
                    let Some(next) = positive_generation(&raw, "generation") else {
                        return c.problem(500, "identity canary returned an invalid response", &id);
                    };
                    raw_json_as(
                        raw,
                        200,
                        Some(next),
                        r.method(),
                        r.headers().get("if-none-match"),
                        &c,
                        &id,
                    )
                }
                Action::Rollback => {
                    let Some(bytes) = read_body(&mut r).await else {
                        return c.problem(400, "invalid identity rollback request", &id);
                    };
                    let members = match wr::strict_object(&bytes, &["readPath", "reason"]) {
                        Ok(m) => m,
                        Err(e) => {
                            return body_refusal(e, "invalid identity rollback request", &c, &id)
                        }
                    };
                    let (Ok(read_path), Ok(reason)) =
                        (wr::text(&members, "readPath"), wr::text(&members, "reason"))
                    else {
                        return c.problem(400, "invalid identity rollback request", &id);
                    };
                    if let Err((status, detail)) = reason_matches(&r, &reason) {
                        return c.problem(status, detail, &id);
                    }
                    if read_path != "legacy" {
                        return c.problem(400, "identity rollback readPath must be legacy", &id);
                    }
                    if let Some(detail) = unscoped(&upgrade) {
                        return c.problem(403, detail, &id);
                    }
                    match up::rollback(&factory, &user_principal, &admin_proof, &reason, operation)
                        .await
                    {
                        CommandOutcome::Committed(raw) => raw_json(
                            raw.unwrap_or_default(),
                            r.method(),
                            r.headers().get("if-none-match"),
                            &c,
                            &id,
                        ),
                        CommandOutcome::RolledBack(e) => {
                            rejection(&e, "identity rollback failed", &go_path, &c, &id)
                        }
                        CommandOutcome::Unknown { .. } => unknown_outcome(&c, &id),
                    }
                }
                Action::DiagCreate => {
                    let Some(bytes) = read_body(&mut r).await else {
                        return c.problem(400, "invalid identity diagnostic request", &id);
                    };
                    let members = match wr::strict_object(
                        &bytes,
                        &[
                            "sourceKey",
                            "transitionId",
                            "sinceSeconds",
                            "reason",
                            "idempotencyKey",
                        ],
                    ) {
                        Ok(m) => m,
                        Err(e) => {
                            return body_refusal(e, "invalid identity diagnostic request", &c, &id)
                        }
                    };
                    let since = match members.get("sinceSeconds") {
                        None => Some(0i64),
                        Some(raw) if raw.get() == "null" => Some(0),
                        Some(raw) => raw.get().parse::<i64>().ok(),
                    };
                    let (Ok(source), Ok(transition_text), Ok(reason), Ok(key_text), Some(since)) = (
                        wr::text(&members, "sourceKey"),
                        wr::text(&members, "transitionId"),
                        wr::text(&members, "reason"),
                        wr::text(&members, "idempotencyKey"),
                        since,
                    ) else {
                        return c.problem(400, "invalid identity diagnostic request", &id);
                    };
                    if let Err((status, detail)) = reason_matches(&r, &reason) {
                        return c.problem(status, detail, &id);
                    }
                    let header_key = header_text(&r, "idempotency-key");
                    let header_key = header_key.trim();
                    if !header_key.is_empty() && !key_text.is_empty() && header_key != key_text {
                        return c.problem(
                            400,
                            "Idempotency-Key must match body idempotencyKey",
                            &id,
                        );
                    }
                    let key_text = if header_key.is_empty() {
                        key_text
                    } else {
                        header_key.to_owned()
                    };
                    let key = nonzero_uuid(&key_text);
                    let mut transition: Option<String> = None;
                    if !transition_text.is_empty() {
                        match nonzero_uuid(&transition_text) {
                            Some(t) => transition = Some(t),
                            None => return c.problem(400, "invalid identity transition id", &id),
                        }
                    }
                    let Some(key) = key.filter(|_| {
                        source.is_empty() != transition.is_none()
                            && (source.is_empty() || db::valid_source_key(&source))
                            && (1..=86400).contains(&since)
                    }) else {
                        return c.problem(400, "diagnostics requires one source or transition and a 1..86400 second range", &id);
                    };
                    if let Some(detail) = unscoped(&["audit.export"]) {
                        return c.problem(403, detail, &id);
                    }
                    let request = format!("{{\"sinceSeconds\":{since}}}");
                    let source = (!source.is_empty()).then_some(source.as_str());
                    let raw = match up::diagnostic_create(
                        &factory,
                        &admin_proof,
                        &key,
                        source,
                        transition.as_deref(),
                        &request,
                        &reason,
                        operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(raw) => raw.unwrap_or_default(),
                        CommandOutcome::RolledBack(e) => {
                            return rejection(
                                &e,
                                "identity diagnostic creation failed",
                                &go_path,
                                &c,
                                &id,
                            )
                        }
                        CommandOutcome::Unknown { .. } => return unknown_outcome(&c, &id),
                    };
                    let Some(job) = member_text(&raw, "jobId") else {
                        return c.problem(
                            500,
                            "identity diagnostic creation returned an invalid response",
                            &id,
                        );
                    };
                    accepted(raw, &format!("{BASE}/diagnostics/{job}"), &r, &c, &id)
                }
                Action::DiagStatus => {
                    // Go's `IdentityJob`: any of the three job permissions, unscoped.
                    if scope != 0 {
                        return c.problem(403, UNSCOPED, &id);
                    }
                    if !authority.global_any(&["audit.export", "identity.write", "system.upgrade"])
                    {
                        return c.problem(403, LIVE, &id);
                    }
                    let Some(job) = nonzero_uuid(&segment(&path, 6)) else {
                        return c.problem(400, "invalid identity job id", &id);
                    };
                    let raw = match ops::job(&factory, &admin_proof, user, &job).await {
                        Ok(raw) => raw,
                        Err(_) => return c.problem(500, "identity job read failed", &id),
                    };
                    if raw.is_empty() || raw == "null" {
                        return c.problem(404, "identity job not found", &id);
                    }
                    let Some((kind, terminal)) = job_state(&raw) else {
                        return c.problem(500, "identity job returned an invalid response", &id);
                    };
                    let held = match kind.as_str() {
                        "diagnostics" => authority.global_any(&["audit.export"]),
                        "upgrade_backfill" | "cohort_preview" => {
                            authority.global_any(&["system.upgrade"])
                                && authority.global_any(&["identity.write"])
                        }
                        _ => false,
                    };
                    if !held {
                        return c.problem(403, "identity job permission is no longer held", &id);
                    }
                    let mut response =
                        raw_json(raw, r.method(), r.headers().get("if-none-match"), &c, &id);
                    if !terminal {
                        response
                            .headers_mut()
                            .insert("retry-after", hyper::header::HeaderValue::from_static("2"));
                    }
                    response
                }
                Action::DiagDownload => {
                    if let Some(detail) = unscoped(&["audit.export"]) {
                        return c.problem(403, detail, &id);
                    }
                    let Some(job) = nonzero_uuid(&segment(&path, 6)) else {
                        return c.problem(400, "invalid identity job id", &id);
                    };
                    let raw = match ops::job(&factory, &admin_proof, user, &job).await {
                        Ok(raw) => raw,
                        Err(_) => return c.problem(500, "identity diagnostic status failed", &id),
                    };
                    if raw.is_empty() || raw == "null" {
                        return c.problem(404, "identity diagnostic bundle not found", &id);
                    }
                    let fields = serde_json::from_str::<Value>(&raw).ok().and_then(|v| {
                        let object = v.as_object()?.clone();
                        let field = |name: &str| -> Option<String> {
                            let member = object.get(name).or_else(|| {
                                object
                                    .iter()
                                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                                    .map(|(_, v)| v)
                            });
                            member.map_or(Some(String::new()), string_of)
                        };
                        Some((field("kind")?, field("state")?, field("expiresAt")?))
                    });
                    let Some((_kind, state, expires)) = fields.filter(|f| f.0 == "diagnostics")
                    else {
                        return c.problem(500, "identity diagnostic status is invalid", &id);
                    };
                    let Ok(expires) = expires.parse::<jiff::Timestamp>() else {
                        return c.problem(500, "identity diagnostic expiry is invalid", &id);
                    };
                    if state == "expired" || expires <= jiff::Timestamp::now() {
                        return c.problem(410, "identity diagnostic bundle has expired", &id);
                    }
                    if state != "completed" {
                        return c.problem(409, "identity diagnostic bundle is not ready", &id);
                    }
                    let outcome = up::diagnostic_download(
                        &factory,
                        &user_principal,
                        &admin_proof,
                        &job,
                        operation,
                    )
                    .await;
                    let bundle = match download_result(outcome, &go_path, &c, &id) {
                        Ok(bundle) => bundle,
                        Err(response) => return response,
                    };
                    let chunked = bundle.artifact.len() > 2048;
                    let mut response =
                        crate::jmap::reply::response(String::new(), c.identity.proto, id.clone());
                    {
                        use http_body_util::BodyExt;
                        *response.body_mut() =
                            http_body_util::Full::new(hyper::body::Bytes::from(bundle.artifact))
                                .map_err(|n| match n {})
                                .boxed();
                    }
                    let headers = response.headers_mut();
                    let put = |h: &mut hyper::HeaderMap, k: &'static str, v: String| {
                        h.insert(k, v.parse().expect("header"));
                    };
                    put(headers, "content-type", "application/zip".into());
                    put(
                        headers,
                        "content-disposition",
                        format!("attachment; filename=\"setjoin-identity-diagnostic-{job}.zip\""),
                    );
                    put(
                        headers,
                        "x-setjoin-manifest-version",
                        bundle.manifest_version,
                    );
                    put(
                        headers,
                        "digest",
                        format!(
                            "sha-256={}",
                            base64::engine::general_purpose::STANDARD.encode(bundle.digest)
                        ),
                    );
                    if chunked {
                        put(headers, "transfer-encoding", "chunked".into());
                    }
                    response
                }
                Action::DiagDelete => {
                    let Some(bytes) = read_body(&mut r).await else {
                        return c.problem(400, "invalid diagnostic deletion request", &id);
                    };
                    let members = match wr::strict_object(&bytes, &["reason"]) {
                        Ok(m) => m,
                        Err(e) => {
                            return body_refusal(e, "invalid diagnostic deletion request", &c, &id)
                        }
                    };
                    let Ok(reason) = wr::text(&members, "reason") else {
                        return c.problem(400, "invalid diagnostic deletion request", &id);
                    };
                    if let Err((status, detail)) = reason_matches(&r, &reason) {
                        return c.problem(status, detail, &id);
                    }
                    if let Some(detail) = unscoped(&["audit.export"]) {
                        return c.problem(403, detail, &id);
                    }
                    let Some(job) = nonzero_uuid(&segment(&path, 6)) else {
                        return c.problem(400, "invalid identity job id", &id);
                    };
                    match up::diagnostic_delete(&factory, &admin_proof, &job, &reason, operation)
                        .await
                    {
                        CommandOutcome::Committed(_) => {
                            setjoin_http_wire::response::no_content(c.identity.proto, &id)
                        }
                        CommandOutcome::RolledBack(e) => {
                            rejection(&e, "identity diagnostic deletion failed", &go_path, &c, &id)
                        }
                        CommandOutcome::Unknown { .. } => unknown_outcome(&c, &id),
                    }
                }
            }
        })
    }
}

fn download_result<T>(
    outcome: CommandOutcome<Option<T>, StatementFailure>,
    path: &str,
    c: &RequestContext,
    id: &str,
) -> Result<T, Response<Body>> {
    match outcome {
        CommandOutcome::Committed(Some(bundle)) => Ok(bundle),
        CommandOutcome::Committed(None) => {
            Err(c.problem(404, "identity diagnostic bundle not found", id))
        }
        CommandOutcome::RolledBack(e) => Err(rejection(
            &e,
            "identity diagnostic download failed",
            path,
            c,
            id,
        )),
        CommandOutcome::Unknown { .. } => Err(unknown_outcome(c, id)),
    }
}

/// A 202 with the job's `Location` and `Retry-After: 2` (writes never return 304, #180).
fn accepted(
    raw: String,
    location: &str,
    r: &Request<Body>,
    c: &RequestContext,
    id: &str,
) -> Response<Body> {
    let mut response = raw_json_as(
        raw,
        202,
        None,
        r.method(),
        r.headers().get("if-none-match"),
        c,
        id,
    );
    let headers = response.headers_mut();
    headers.insert("location", location.parse().expect("location"));
    headers.insert("retry-after", hyper::header::HeaderValue::from_static("2"));
    response
}

/// `kind` and `terminal` of a job document as Go decodes `struct{Kind string; Terminal bool}`.
fn job_state(raw: &str) -> Option<(String, bool)> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let object = v.as_object()?;
    let field = |name: &str| {
        object.get(name).or_else(|| {
            object
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
        })
    };
    let kind = match field("kind") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(k)) => k.clone(),
        Some(_) => return None,
    };
    let terminal = match field("terminal") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return None,
    };
    Some((kind, terminal))
}

#[cfg(test)]
mod response_projection {
    use super::{accepted, download_result, flat, if_match, job_state, member_text};
    use crate::admin_identity_v2::{json_reply, rejection, unknown_outcome};
    use crate::problems::response_projection::*;
    use http_body_util::BodyExt;
    use serde_json::json;
    use setjoin_pg::{CommandOutcome, Rejection};

    #[tokio::test]
    async fn diagnostic_download_distinguishes_rollback_from_missing_bundle() {
        let ctx = context();
        let render = |outcome| download_result::<()>(outcome, "/download", &ctx, REQUEST_ID);
        for error in [
            Rejection::Unavailable,
            Rejection::Statement(failure("XX000")),
            Rejection::Body(failure("XX000")),
        ] {
            assert_problem(
                render(CommandOutcome::RolledBack(error)).unwrap_err(),
                500,
                "identity diagnostic download failed",
                "",
                None,
                json!({}),
            )
            .await;
        }
        assert_problem(
            render(CommandOutcome::Committed(None)).unwrap_err(),
            404,
            "identity diagnostic bundle not found",
            "",
            None,
            json!({}),
        )
        .await;
    }

    #[test]
    fn canary_if_match_requires_strong_tag_or_lone_wildcard() -> Result<(), crate::BoxError> {
        for (condition, matches) in [
            ("*", true),
            (r#""6", "7""#, true),
            (r#"W/"7""#, false),
            (r#""other,*,tag""#, false),
            (r#""other,*,tag", "7""#, true),
            (r#""6", *"#, false),
            (r#""7", *"#, false),
        ] {
            let req = hyper::Request::builder()
                .header("if-match", condition)
                .body(Default::default())?;
            assert_eq!(if_match(&req, "7"), matches, "{condition}");
        }
        let req = hyper::Request::builder()
            .header("if-match", r#""6""#)
            .header("if-match", r#""7""#)
            .body(Default::default())?;
        assert!(if_match(&req, "7"));
        Ok(())
    }

    #[test]
    fn job_documents_keep_typed_flags_and_nonempty_result_fields() {
        let raw = r#"{"Kind":"export","Terminal":true,"JobID":"job-7"}"#;
        assert_eq!(job_state(raw), Some(("export".into(), true)));
        assert_eq!(member_text(raw, "jobId").as_deref(), Some("job-7"));
        assert_eq!(
            job_state(r#"{"kind":null,"terminal":null}"#),
            Some((String::new(), false))
        );
        assert_eq!(job_state("{}"), Some((String::new(), false)));
        for invalid in [r#"{"kind":2}"#, r#"{"terminal":"false"}"#, "[]", "{"] {
            assert_eq!(job_state(invalid), None);
        }
        for missing in [
            r#"{"jobId":""}"#,
            r#"{"jobId":false}"#,
            r#"{"jobId":null}"#,
            "{}",
            "[]",
        ] {
            assert_eq!(member_text(missing, "jobId"), None);
        }
    }

    #[tokio::test]
    async fn accepted_job_retains_location_and_body_with_a_matching_condition() {
        // #180. A successful submission must still carry the polling response.
        let req = hyper::Request::builder()
            .method("POST")
            .header("if-none-match", "*")
            .body(Default::default())
            .unwrap();
        let raw = r#"{"jobId":"job-7","terminal":false}"#;
        let location = "/api/admin/identity/v2/diagnostics/job-7";
        let response = accepted(raw.into(), location, &req, &context(), REQUEST_ID);
        assert_eq!(response.status(), 202);
        assert_eq!(response.headers()["location"], location);
        assert_eq!(response.headers()["retry-after"], "2");
        assert_eq!(response.headers()["x-request-id"], REQUEST_ID);
        assert_eq!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            raw.as_bytes()
        );
    }

    #[tokio::test]
    async fn encoded_job_result_uses_chunked_framing_only_beyond_the_buffer() {
        for size in [2048, 2049] {
            let raw = format!("\"{}\"\n", "a".repeat(size - 3));
            let reply = json_reply(raw.clone(), &context(), REQUEST_ID);
            assert_eq!(reply.status(), 200);
            assert!(!reply.headers().contains_key("etag"));
            assert_eq!(
                reply
                    .headers()
                    .get("transfer-encoding")
                    .map(|s| s.to_str().unwrap()),
                (size > 2048).then_some("chunked")
            );
            assert_eq!(
                reply
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .as_ref(),
                raw.as_bytes()
            );
        }
    }

    #[tokio::test]
    async fn job_failures_preserve_public_context_without_inventing_a_lookup() {
        let ctx = context();
        let detail = "job status unavailable";
        for response in [
            flat(&failure("XX000"), detail, &ctx, REQUEST_ID),
            rejection(
                &Rejection::Body(failure("XX000")),
                detail,
                "/jobs",
                &ctx,
                REQUEST_ID,
            ),
            rejection(&Rejection::Unavailable, detail, "/jobs", &ctx, REQUEST_ID),
        ] {
            assert_problem(response, 500, detail, "", None, json!({})).await;
        }
        assert_problem(
            unknown_outcome(&ctx, REQUEST_ID),
            503,
            "operation outcome unknown",
            "",
            None,
            json!({}),
        )
        .await;
    }
}
