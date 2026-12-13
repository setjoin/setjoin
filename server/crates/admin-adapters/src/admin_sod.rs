//! F01 slice `sod` HTTP adapter: just-in-time role activation (`/admin/me/roles*`,
//! authenticated users only; the actor is always the verified token's user) and the
//! role activation policy (`/admin/roles/{id}/activation-policy`, gated by live
//! `roles.manage`). Activation calls Go's own reducers; the policy write is one
//! statement. See the crate DOX for the contract.
use crate::problems::{problem, reducer};
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Method, Request, Response};
use setjoin_admin_identity::sod as db;
use setjoin_authz::token::KeySource;
use setjoin_pg::{AppPool, CommandOutcome, Rejection};
use std::sync::Arc;

pub struct AdminSodRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub keys: Arc<K>,
    pub issuer: String,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    MyRoles,
    Activate,
    Deactivate,
    Policy,
    PutPolicy,
}

fn action(method: &Method, path: &str) -> Option<Action> {
    let reads = matches!(*method, Method::GET | Method::HEAD);
    let post = *method == Method::POST;
    let table: [(bool, &str, Action); 5] = [
        (reads, "/api/admin/me/roles", Action::MyRoles),
        (post, "/api/admin/me/roles/{id}/activate", Action::Activate),
        (
            post,
            "/api/admin/me/roles/{id}/deactivate",
            Action::Deactivate,
        ),
        (
            reads,
            "/api/admin/roles/{id}/activation-policy",
            Action::Policy,
        ),
        (
            *method == Method::PUT,
            "/api/admin/roles/{id}/activation-policy",
            Action::PutPolicy,
        ),
    ];
    table
        .iter()
        .filter(|(ok, pattern, _)| *ok && crate::routes::path_score(pattern, path).is_some())
        .max_by_key(|(_, pattern, _)| crate::routes::path_score(pattern, path))
        .map(|(_, _, action)| *action)
}

/// Go's `r.PathValue`: the percent-decoded segment at `index` of the full path.
fn segment(path: &str, index: usize) -> String {
    setjoin_http_wire::query::path_text(path.split('/').nth(index).unwrap_or(""))
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ActivateBody {
    #[serde(rename = "durationMinutes")]
    duration_minutes: i64,
    justification: Option<String>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PolicyBody {
    #[serde(rename = "maxDurationMinutes")]
    max_duration_minutes: i64,
    #[serde(rename = "requireJustification")]
    require_justification: bool,
}

async fn json_body<T: serde::de::DeserializeOwned>(r: &mut Request<Body>) -> Result<T, ()> {
    setjoin_http_wire::input::read_json_object(r, 4096).await
}

impl<K: KeySource + 'static> Intercept for AdminSodRoute<K> {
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
        let (exec, keys, issuer, factory) = (
            self.exec.clone(),
            self.keys.clone(),
            self.issuer.clone(),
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
            let path = r.uri().path().to_owned();
            let go_path = segment_path(&path);
            // Policy routes need live `roles.manage` (Go's `requireRolesManage`);
            // the self-service routes are open to any authenticated user.
            let mut admin_proof: Option<setjoin_authz::principals::AdminPermissionProof> = None;
            if matches!(what, Action::Policy | Action::PutPolicy) {
                let required: &[&str] = &db::ROLES_MANAGE;
                let admin_principal = if actor.signed_admin() {
                    factory.mint_admin_from_authorized(&auth, &ip).await.ok()
                } else {
                    None
                };
                let Some(admin_principal) = admin_principal else {
                    let _ = setjoin_admin_identity::console_denied(
                        &factory,
                        &user_principal,
                        &go_path,
                        &required.join("|"),
                        operation,
                    )
                    .await;
                    return c.problem(403, "Forbidden", &id);
                };
                if !admin_principal.allows_any(required) {
                    let _ = setjoin_admin_identity::console_denied(
                        &factory,
                        &user_principal,
                        &go_path,
                        &required.join("|"),
                        operation,
                    )
                    .await;
                    return c.problem(403, "Forbidden", &id);
                }
                if admin_principal.refused_for_scope(required) {
                    let detail = format!(
                        "{} (domain-scoped principal; org-wide-only surface, domain={})",
                        required.join("|"),
                        admin_principal.enforced_domain_scope().unwrap_or(0)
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
                let Ok(proof) = admin_principal.require_any_permission(required) else {
                    let _ = setjoin_admin_identity::console_denied(
                        &factory,
                        &user_principal,
                        &go_path,
                        &required.join("|"),
                        operation,
                    )
                    .await;
                    return c.problem(403, "Forbidden", &id);
                };
                admin_proof = Some(proof);
            }
            let reply =
                |body: String| crate::jmap::reply::response(body, c.identity.proto, id.clone());
            let full = |status: u16, detail: &str| problem(status, detail, &go_path, &c, &id);
            let database = || full(500, "database error");
            let unknown = |operation| {
                let mut response = c.problem(503, "operation outcome unknown", &id);
                response.headers_mut().insert(
                    "x-operation-id",
                    setjoin_pg::operation_hex(operation)
                        .parse()
                        .expect("operation"),
                );
                response
            };
            // Go's `httputil.ParseIDPath` on the `{id}` segment.
            let Some(role) = (match what {
                Action::MyRoles => Some(0),
                Action::Activate | Action::Deactivate => segment(&path, 5).parse::<i64>().ok(),
                Action::Policy | Action::PutPolicy => segment(&path, 4).parse::<i64>().ok(),
            }) else {
                return full(400, "invalid role id");
            };
            match what {
                Action::MyRoles => match db::my_roles(&factory, &user_principal).await {
                    Ok(body) => reply(body),
                    Err(_) => database(),
                },
                Action::Activate => {
                    let Ok(body) = json_body::<ActivateBody>(&mut r).await else {
                        return full(400, "invalid JSON");
                    };
                    if body.duration_minutes <= 0 {
                        return full(400, "durationMinutes must be positive");
                    }
                    // pgx refuses an int4 parameter out of range before any SQL runs.
                    let Ok(minutes) = i32::try_from(body.duration_minutes) else {
                        return database();
                    };
                    let justification = body.justification.filter(|j| !j.is_empty());
                    match db::activate(
                        &factory,
                        &user_principal,
                        role,
                        minutes,
                        justification.as_deref(),
                        operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(db::Activation::Active(until)) => {
                            // D6 cold start: the token predates the eligible assignment.
                            let refresh = if actor.signed_admin() {
                                ""
                            } else {
                                ",\"tokenRefreshRequired\":true"
                            };
                            reply(format!("{{\"activatedUntil\":\"{until}\"{refresh}}}\n"))
                        }
                        CommandOutcome::Committed(db::Activation::PendingApproval) => {
                            let mut response = reply(
                                "{\"status\":\"pending_approval\",\"pendingApproval\":true}\n"
                                    .into(),
                            );
                            *response.status_mut() = hyper::StatusCode::ACCEPTED;
                            response
                        }
                        CommandOutcome::RolledBack(e) => {
                            let (Rejection::Statement(f) | Rejection::Body(f)) = &e else {
                                return database();
                            };
                            match f.sqlstate.as_deref() {
                                Some(code @ ("BZ104" | "BZ105")) => reducer(
                                    400,
                                    code,
                                    &f.message,
                                    "Correct the request fields and retry.",
                                    &go_path,
                                    &c,
                                    &id,
                                ),
                                _ => database(),
                            }
                        }
                        CommandOutcome::Unknown { operation } => unknown(operation),
                    }
                }
                Action::Deactivate => {
                    match db::deactivate(&factory, &user_principal, role, operation).await {
                        CommandOutcome::Committed(()) => reply("{}\n".into()),
                        CommandOutcome::RolledBack(_) => database(),
                        CommandOutcome::Unknown { operation } => unknown(operation),
                    }
                }
                Action::Policy => {
                    let Some(proof) = admin_proof.as_ref() else {
                        return c.problem(403, "Forbidden", &id);
                    };
                    // Owner-approved security fix 2026-11-05 (#393): role ownership.
                    if !db::role_in_scope(&factory, proof, role).await {
                        return full(404, "role not found");
                    }
                    match db::policy(&factory, proof, role).await {
                        Ok(body) => reply(body),
                        Err(_) => database(),
                    }
                }
                Action::PutPolicy => {
                    let Some(proof) = admin_proof.as_ref() else {
                        return c.problem(403, "Forbidden", &id);
                    };
                    if !db::role_in_scope(&factory, proof, role).await {
                        return full(404, "role not found");
                    }
                    let Ok(body) = json_body::<PolicyBody>(&mut r).await else {
                        return full(400, "invalid JSON");
                    };
                    if body.max_duration_minutes <= 0 {
                        return full(400, "maxDurationMinutes must be positive");
                    }
                    let Ok(minutes) = i32::try_from(body.max_duration_minutes) else {
                        return database();
                    };
                    match db::put_policy(
                        &factory,
                        &user_principal,
                        proof,
                        role,
                        minutes,
                        body.require_justification,
                        operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(text) => reply(text),
                        CommandOutcome::RolledBack(_) => database(),
                        CommandOutcome::Unknown { operation } => unknown(operation),
                    }
                }
            }
        })
    }
}
/// Go sees the `/api`-stripped request path, decoded.
fn segment_path(path: &str) -> String {
    setjoin_http_wire::query::path_text(path.strip_prefix("/api").unwrap_or(path))
}
