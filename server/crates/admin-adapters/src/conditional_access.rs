//! Conditional access console. Every request checks current grants.
//! Policy writes are transactional. Preview is read-only.
use crate::admin_identity_input::query;
use crate::mailboxes::unknown_outcome;
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Method, Request, Response};
use serde::Deserialize;
use serde_json::value::RawValue;
use setjoin_authz::token::KeySource;
use setjoin_conditional_access::policies as db;
use setjoin_conditional_access::policy;
use setjoin_pg::{AppPool, CommandOutcome, WorkerPool};

use std::sync::Arc;

pub struct ConditionalAccessRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    /// Used for cross-user log and risk operations.
    pub worker: Option<WorkerPool>,
    pub keys: Arc<K>,
    pub issuer: String,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Action {
    PolicyList,
    PolicyCreate,
    PolicyUpdate,
    PolicyDelete,
    PolicyRestore,
    PolicyPromote,
    PolicyRestoreFromAudit,
    PolicyReorder,
    More(crate::conditional_access_more::More),
}

/// Method/pattern table; the first column is the method predicate. The `remaining` slice
/// appends rows.
pub(crate) fn action(method: &Method, path: &str) -> Option<Action> {
    let reads = matches!(*method, Method::GET | Method::HEAD);
    let post = *method == Method::POST;
    let table: [(bool, &str, Action); 8] = [
        (
            reads,
            "/api/admin/conditional-access/policies",
            Action::PolicyList,
        ),
        (
            post,
            "/api/admin/conditional-access/policies",
            Action::PolicyCreate,
        ),
        (
            *method == Method::PUT,
            "/api/admin/conditional-access/policies/{id}",
            Action::PolicyUpdate,
        ),
        (
            *method == Method::DELETE,
            "/api/admin/conditional-access/policies/{id}",
            Action::PolicyDelete,
        ),
        (
            post,
            "/api/admin/conditional-access/policies/{id}/restore",
            Action::PolicyRestore,
        ),
        (
            post,
            "/api/admin/conditional-access/policies/{id}/promote",
            Action::PolicyPromote,
        ),
        (
            post,
            "/api/admin/conditional-access/policies/restore-from-audit",
            Action::PolicyRestoreFromAudit,
        ),
        (
            post,
            "/api/admin/conditional-access/policies/reorder",
            Action::PolicyReorder,
        ),
    ];
    table
        .iter()
        .filter(|(ok, pattern, _)| *ok && crate::routes::path_score(pattern, path).is_some())
        .max_by_key(|(_, pattern, _)| crate::routes::path_score(pattern, path))
        .map(|(_, _, action)| *action)
        .or_else(|| crate::conditional_access_more::action(method, path).map(Action::More))
}

/// Permission required at dispatch for the selected policy operation.
fn gate(what: Action) -> &'static [&'static str] {
    match what {
        Action::PolicyList => &setjoin_conditional_access::POLICY_READ,
        Action::More(more) if more.reads() => &setjoin_conditional_access::POLICY_READ,
        _ => &setjoin_conditional_access::POLICY_WRITE,
    }
}

fn segment_path(path: &str) -> String {
    crate::mail_security::segment_path(path)
}
fn segment(path: &str, index: usize) -> String {
    crate::mail_security::segment(path, index)
}

// Preserve explicit JSON null in raw fields for shape validation and distinguish
// it from an omitted field. The shared reader already rejects repeated keys.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PolicyBody {
    #[serde(deserialize_with = "present")]
    priority: Option<i64>,
    name: String,
    description: String,
    state: String,
    scope_type: String,
    scope_target: String,
    // Webmail includes the first grant type alongside the full grant document.
    #[serde(deserialize_with = "present")]
    action: Option<String>,
    #[serde(deserialize_with = "present")]
    conditions: Option<Box<RawValue>>,
    #[serde(deserialize_with = "present")]
    actions: Option<Box<RawValue>>,
    #[serde(deserialize_with = "present")]
    exclude_users: Option<Vec<i64>>,
    #[serde(deserialize_with = "present")]
    exclude_groups: Option<Vec<i64>>,
    #[serde(deserialize_with = "present")]
    session_control: Option<Box<RawValue>>,
}
fn raw_text(raw: &Option<Box<RawValue>>) -> Option<&str> {
    raw.as_deref().map(RawValue::get)
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct AuditBody {
    audit_id: i64,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ConfirmBody {
    confirm: bool,
}

#[derive(serde::Serialize)]
struct PolicyImpact<'a> {
    #[serde(flatten)]
    problem: &'a crate::problem::Problem,
    #[serde(flatten)]
    preview: serde_json::Value,
}
impl<K: KeySource + 'static> Intercept for ConditionalAccessRoute<K> {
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
        let worker = self.worker.clone();
        Box::pin(async move {
            let what = action(r.method(), r.uri().path()).expect("matched route");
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
            let ip = c.identity.client_ip.to_string();
            let Ok(user_principal) = factory.mint_user_from_authorized(&auth, &ip).await else {
                return c.problem(500, "database error", &id);
            };
            let actor = auth.context();
            let required = gate(what);
            let admin_opt = if actor.signed_admin() {
                factory.mint_admin_from_authorized(&auth, &ip).await.ok()
            } else {
                None
            };
            let Some(admin_principal) = admin_opt.filter(|a| a.allows_any(required)) else {
                let _ = setjoin_conditional_access::console_denied(
                    &factory,
                    &user_principal,
                    &segment_path(r.uri().path()),
                    &required.join("|"),
                    operation,
                )
                .await;
                return c.problem(403, "Forbidden", &id);
            };
            let domain_scope = admin_principal.enforced_domain_scope().unwrap_or(0);
            if admin_principal.refused_for_scope(required) {
                let detail = format!(
                    "{} (domain-scoped principal; org-wide-only surface, domain={})",
                    required.join("|"),
                    domain_scope
                );
                let _ = setjoin_conditional_access::console_denied(
                    &factory,
                    &user_principal,
                    &segment_path(r.uri().path()),
                    &detail,
                    operation,
                )
                .await;
                return c.problem(403, "Forbidden", &id);
            }
            let Ok(admin) = admin_principal.require_any_permission(required) else {
                let _ = setjoin_conditional_access::console_denied(
                    &factory,
                    &user_principal,
                    &segment_path(r.uri().path()),
                    &required.join("|"),
                    operation,
                )
                .await;
                return c.problem(403, "Forbidden", &id);
            };
            let head = r.method() == Method::HEAD;
            let reply = |body: String, status: u16| {
                setjoin_http_wire::response::chunked_json_response(
                    body,
                    status,
                    head,
                    c.identity.proto,
                    &id,
                )
            };
            let no_content = || setjoin_http_wire::response::no_content(c.identity.proto, &id);
            let failed = |p: db::Projected| c.problem(p.status, &p.detail, &id);
            let refused = |e: &setjoin_pg::Rejection<setjoin_pg::StatementFailure>| {
                failed(db::project_rejection(e))
            };
            let path = r.uri().path().to_owned();
            let user = actor.user_id();
            let policy_id = || segment(&path, 5).parse::<i64>().ok();
            match what {
                Action::More(more) => {
                    let x = crate::conditional_access_more::Ctx {
                        exec: &exec,
                        worker: worker.as_ref(),
                        factory: &factory,
                        admin: &admin,
                        c: &c,
                        id: &id,
                        operation,
                        ip: &ip,
                        path: &path,
                        head,
                    };
                    crate::conditional_access_more::serve(more, &mut r, &x).await
                }
                Action::PolicyList => {
                    let include = query(r.uri(), "include_deleted").as_deref() == Some("1");
                    match db::list(&factory, &admin, include).await {
                        Ok(body) => reply(body, 200),
                        Err(_) => c.problem(500, "database error", &id),
                    }
                }
                Action::PolicyCreate | Action::PolicyUpdate => {
                    let update = what == Action::PolicyUpdate;
                    let target = if update {
                        let Some(target) = policy_id() else {
                            return c.problem(400, "invalid policy ID", &id);
                        };
                        Some(target)
                    } else {
                        None
                    };
                    let Ok(body) =
                        crate::admin_identity_input::first::<PolicyBody>(&mut r, 1 << 20).await
                    else {
                        return c.problem(400, "invalid JSON", &id);
                    };
                    if body.name.is_empty() {
                        return c.problem(400, "name is required", &id);
                    }
                    // #249: reject out-of-range priorities before PostgreSQL integer cast (22003 -> 500).
                    if body.priority.is_some_and(|p| i32::try_from(p).is_err()) {
                        return c.problem(400, "priority must be a 32-bit integer", &id);
                    }
                    // F6 + #249: validate policy document shape before the reducer; reject explicit
                    // JSON `null` for conditions/actions rather than failing a DB NOT NULL/object CHECK.
                    let parse = |raw: &Option<Box<RawValue>>| match raw {
                        Some(raw) if !raw.get().is_empty() => {
                            if raw.get().trim() == "null" {
                                Err(())
                            } else {
                                policy::parse_object(raw.get())
                            }
                        }
                        _ => Ok(None),
                    };
                    let Ok(conditions) = parse(&body.conditions) else {
                        return c.problem(400, "conditions: invalid JSON object", &id);
                    };
                    let Ok(actions) = parse(&body.actions) else {
                        return c.problem(400, "actions: invalid JSON object", &id);
                    };
                    if let Err(e) = policy::validate_document(conditions.as_ref(), actions.as_ref())
                    {
                        return c.problem(400, &e.to_string(), &id);
                    }
                    if !matches!(body.state.as_str(), "" | "off" | "on" | "report_only") {
                        return c.problem(400, "invalid policy state", &id);
                    }
                    if !matches!(
                        body.scope_type.as_str(),
                        "" | "global" | "group" | "user" | "role" | "guests"
                    ) {
                        return c.problem(400, "invalid policy scope", &id);
                    }
                    if let Some(summary) = body.action.as_deref() {
                        let first = actions
                            .as_ref()
                            .and_then(|m| {
                                m.get("grants")
                                    .and_then(|g| g.get(0))
                                    .and_then(|g| g.get("type"))
                                    .or_else(|| m.get("action"))
                            })
                            .and_then(|v| v.as_str());
                        if first != Some(summary) {
                            return c.problem(400, "action does not match policy grants", &id);
                        }
                    }
                    let user_ids = body
                        .exclude_users
                        .as_ref()
                        .map(|ids| serde_json::json!(ids).to_string());
                    let group_ids = body
                        .exclude_groups
                        .as_ref()
                        .map(|ids| serde_json::json!(ids).to_string());
                    let request = db::Policy {
                        name: &body.name,
                        description: &body.description,
                        state: &body.state,
                        scope_type: &body.scope_type,
                        scope_target: &body.scope_target,
                        priority: body.priority,
                        conditions: raw_text(&body.conditions),
                        actions: raw_text(&body.actions),
                        exclude_users: user_ids.as_deref(),
                        exclude_groups: group_ids.as_deref(),
                        session_control: raw_text(&body.session_control),
                    };
                    // Owner-approved security fix 2026-11-05 (#467): the stored policy and the
                    // scope being written must both be in the caller's reach.
                    let scope_type = if body.scope_type.is_empty() {
                        "global"
                    } else {
                        body.scope_type.as_str()
                    };
                    match db::gate(
                        &factory,
                        &admin,
                        target,
                        None,
                        Some((scope_type, body.scope_target.as_str())),
                        false,
                    )
                    .await
                    {
                        Ok(db::Gate::Allowed) => {}
                        Ok(db::Gate::NotFound) => return failed(db::not_found()),
                        Ok(db::Gate::Forbidden) => {
                            return c.problem(
                                403,
                                "policy scope is outside your administrative scope",
                                &id,
                            )
                        }
                        Err(_) => return c.problem(500, "database error", &id),
                    }
                    // Owner decision 2026-11-06: a domain-limited admin's policy cannot take
                    // effect before an org-wide policy.
                    match db::priority_allowed(&factory, &admin, body.priority, None).await {
                        Ok(true) => {}
                        Ok(false) => {
                            return c.problem(
                                403,
                                "priority must come after every organization-wide policy",
                                &id,
                            )
                        }
                        Err(_) => return c.problem(500, "database error", &id),
                    }
                    match db::save(&factory, &admin, &ip, target, &request, operation).await {
                        CommandOutcome::Committed(out) => {
                            reply(out, if update { 200 } else { 201 })
                        }
                        CommandOutcome::RolledBack(e) => refused(&e),
                        CommandOutcome::Unknown { operation } => {
                            unknown_outcome(operation, &c, &id)
                        }
                    }
                }
                Action::PolicyDelete | Action::PolicyRestore => {
                    let Some(target) = policy_id() else {
                        return c.problem(400, "invalid policy ID", &id);
                    };
                    match db::gate(&factory, &admin, Some(target), None, None, false).await {
                        Ok(db::Gate::Allowed) => {}
                        Ok(_) => return failed(db::not_found()),
                        Err(_) => return c.problem(500, "database error", &id),
                    }
                    let outcome = if what == Action::PolicyDelete {
                        db::soft_delete(&factory, &admin, target, operation).await
                    } else {
                        db::restore(&factory, &admin, target, operation).await
                    };
                    match outcome {
                        CommandOutcome::Committed(()) => no_content(),
                        CommandOutcome::RolledBack(e) => refused(&e),
                        CommandOutcome::Unknown { operation } => {
                            unknown_outcome(operation, &c, &id)
                        }
                    }
                }
                Action::PolicyRestoreFromAudit => {
                    let Ok(body) =
                        crate::admin_identity_input::first::<AuditBody>(&mut r, 1 << 16).await
                    else {
                        return c.problem(400, "invalid JSON", &id);
                    };
                    if body.audit_id == 0 {
                        return c.problem(400, "audit_id is required", &id);
                    }
                    match db::gate(&factory, &admin, None, Some(body.audit_id), None, false).await {
                        Ok(db::Gate::Allowed) => {}
                        Ok(_) => return failed(db::not_found()),
                        Err(_) => return c.problem(500, "database error", &id),
                    }
                    match db::priority_allowed(&factory, &admin, None, Some(body.audit_id)).await {
                        Ok(true) => {}
                        Ok(false) => {
                            return c.problem(
                                403,
                                "priority must come after every organization-wide policy",
                                &id,
                            )
                        }
                        Err(_) => return c.problem(500, "database error", &id),
                    }
                    match db::restore_from_audit(&factory, &admin, body.audit_id, operation).await {
                        CommandOutcome::Committed(new) => reply(
                            setjoin_conditional_access::done(format!("{{\"id\":{new}}}")),
                            200,
                        ),
                        CommandOutcome::RolledBack(e) => refused(&e),
                        CommandOutcome::Unknown { operation } => {
                            unknown_outcome(operation, &c, &id)
                        }
                    }
                }
                Action::PolicyReorder => {
                    let Ok(ids) =
                        setjoin_http_wire::input::read_json_body::<Vec<i64>>(&mut r, 1 << 20).await
                    else {
                        return c.problem(400, "invalid JSON: expected array of policy IDs", &id);
                    };
                    if ids.is_empty() {
                        return c.problem(400, "at least one policy ID required", &id);
                    }
                    for policy in &ids {
                        match db::gate(&factory, &admin, Some(*policy), None, None, false).await {
                            Ok(db::Gate::Allowed) => {}
                            Ok(_) => return failed(db::not_found()),
                            Err(_) => return c.problem(500, "database error", &id),
                        }
                    }
                    match db::reorder(&factory, &admin, &ip, &ids, operation).await {
                        CommandOutcome::Committed(()) => no_content(),
                        CommandOutcome::RolledBack(e) => refused(&e),
                        CommandOutcome::Unknown { operation } => {
                            unknown_outcome(operation, &c, &id)
                        }
                    }
                }
                Action::PolicyPromote => {
                    let Some(target) = policy_id() else {
                        return c.problem(400, "invalid policy ID", &id);
                    };
                    let Ok(body) =
                        crate::admin_identity_input::first::<ConfirmBody>(&mut r, 1 << 16).await
                    else {
                        return c.problem(400, "invalid JSON", &id);
                    };
                    match db::gate(&factory, &admin, Some(target), None, None, false).await {
                        Ok(db::Gate::Allowed) => {}
                        Ok(_) => return failed(db::not_found()),
                        Err(_) => return c.problem(500, "database error", &id),
                    }
                    // Step 1: the 7d impact summary, read before any decision.
                    let summary = match db::impact(&factory, &admin, target, None).await {
                        Ok(text) => text,
                        Err(e) => return failed(db::project(&e)),
                    };
                    let Some((would_block, admins, window)) = db::parse_summary(&summary) else {
                        return c.problem(500, "impact read failed", &id);
                    };
                    if !body.confirm {
                        // Preview only: a read, never a mutation.
                        if would_block > 0 {
                            let list =
                                match db::impact(&factory, &admin, target, Some("blocked_users"))
                                    .await
                                {
                                    Ok(text) => text,
                                    Err(e) => return failed(db::project(&e)),
                                };
                            let Some(mut preview) = db::parse_list(&list) else {
                                return c.problem(500, "impact read failed", &id);
                            };
                            preview.would_block_users = would_block;
                            preview.would_block_admins = admins;
                            preview.window = window;
                            preview.self_locked_out = preview.blocked.iter().any(|u| u.0 == user)
                                || preview.admins.iter().any(|u| u.0 == user);
                            let problem =
                                crate::problem::Problem::new(409, "policy would block users")
                                    .code("policy_impact");
                            let impact = PolicyImpact {
                                problem: &problem,
                                preview: preview.fields(),
                            };
                            let Ok(mut body) = serde_json::to_string(&impact) else {
                                return c.problem(500, "impact read failed", &id);
                            };
                            body.push('\n');
                            return setjoin_http_wire::response::problem_response(
                                body,
                                problem.status(),
                                None,
                                c.identity.proto,
                                &id,
                            );
                        }
                        return reply(
                            setjoin_conditional_access::done(
                                db::Preview::zeroed(window).fields().to_string(),
                            ),
                            200,
                        );
                    }
                    match db::promote(&factory, &admin, target, operation).await {
                        CommandOutcome::Committed(out) => reply(out, 200),
                        CommandOutcome::RolledBack(e) => refused(&e),
                        CommandOutcome::Unknown { operation } => {
                            unknown_outcome(operation, &c, &id)
                        }
                    }
                }
            }
        })
    }
}
