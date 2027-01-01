//! F01 slice `roles` HTTP adapter: decoding, Go's validation order and the
//! problem shapes. Database work lives in `setjoin_admin_identity::roles`.
use super::*;
use setjoin_admin_identity::roles::{self as db, Problem};
use setjoin_authz::principals::{AdminPermissionProof, AdminPrincipal, TxFactory, UserPrincipal};

pub(super) fn is_write(what: Action) -> bool {
    matches!(
        what,
        Action::CreateRole
            | Action::UpdateRole
            | Action::DeleteRole
            | Action::AssignMember
            | Action::RemoveMember
            | Action::BulkAssign
            | Action::BulkRevoke
    )
}

fn problem_for(p: u16, detail: &str) -> Option<Problem> {
    Some(Problem {
        status: p,
        detail: detail.to_owned(),
    })
}

/// Go's `permissions.IsValid` loop, then Rule A (grant-only-what-you-hold).
fn grant_problem(authority: &AdminPrincipal, wanted: &[String], rule_a: &str) -> Option<Problem> {
    if let Some(unknown) = wanted.iter().find(|p| !db::is_known(p)) {
        return problem_for(400, &format!("unknown permission: {unknown}"));
    }
    wanted
        .iter()
        .find(|p| !authority.has_permission(p))
        .and_then(|p| problem_for(403, &format!("{rule_a}{p}")))
}

/// Go's scope-type validation shared by assign and bulk assign.
fn scope_problem(scope_type: &Option<String>, scope_id: Option<i64>) -> Option<Problem> {
    match scope_type.as_deref() {
        Some(t @ ("ou" | "set")) => scope_id
            .is_none()
            .then(|| format!("scopeId is required when scopeType is '{t}'"))
            .and_then(|d| problem_for(400, &d)),
        Some("group" | "user") => problem_for(400, "group/user scope is retired; use a scope-set"),
        Some(_) => problem_for(400, "invalid scopeType"),
        None => scope_id
            .is_some()
            .then(|| problem_for(400, "scopeId requires scopeType"))
            .flatten(),
    }
}

fn shown_problem(p: &Problem, go_path: &str, c: &RequestContext, id: &str) -> Response<Body> {
    if p.status == 409 {
        typed(409, "conflict", "Conflict", &p.detail, go_path, c, id)
    } else {
        problem(p.status, &p.detail, go_path, c, id)
    }
}

/// A rolled-back command: Go's problem, a protection denial, or a 500.
#[allow(clippy::too_many_arguments)]
async fn failed(
    factory: &TxFactory,
    user: &UserPrincipal,
    error: &Rejection<setjoin_pg::StatementFailure>,
    target: Option<i64>,
    ip: &str,
    operation: [u8; 16],
    go_path: &str,
    c: &RequestContext,
    id: &str,
) -> Response<Body> {
    if let Some(p) = db::problem_of(error) {
        return shown_problem(&p, go_path, c, id);
    }
    let database = || problem(500, "database error", go_path, c, id);
    let (Rejection::Statement(e) | Rejection::Body(e)) = error else {
        return database();
    };
    let remediation =
        "Complete the required authorization, approval, or recovery step before retrying.";
    let (status, class, remediation) = match e.sqlstate.as_deref() {
        Some("BZ064") => (
            409,
            "BZ064",
            "Refresh current state, resolve the conflict, and retry.",
        ),
        Some("BZ065") => (403, "BZ065", remediation),
        Some("BZ066") => (403, "BZ066", remediation),
        _ => return database(),
    };
    let denied = || reducer(status, class, &e.message, remediation, go_path, c, id);
    if let Some(target) = target {
        let audit = db::protection_denied(factory, user, target, class, ip, operation).await;
        protection_response(audit, c, id, denied)
    } else {
        denied()
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve(
    factory: &TxFactory,
    what: Action,
    mut r: Request<Body>,
    user_principal: &UserPrincipal,
    authority: &AdminPrincipal,
    admin_proof: &AdminPermissionProof,
    c: &RequestContext,
    id: &str,
    path: &str,
    go_path: &str,
    operation: [u8; 16],
) -> Response<Body> {
    let scope = authority.enforced_domain_scope().unwrap_or(0);
    let ip = c.identity.client_ip.to_string();
    let head = r.method() == hyper::Method::HEAD;
    let reply = |body: String| {
        // net/http buffers 2 KiB of a handler's output; a larger single write
        // is flushed before the handler returns and is sent chunked.
        let chunked = body.len() > 2048 && !head;
        let mut response = crate::jmap::reply::response(body, c.identity.proto, id.to_owned());
        if chunked {
            response.headers_mut().insert(
                "transfer-encoding",
                hyper::header::HeaderValue::from_static("chunked"),
            );
        }
        response
    };
    let full = |status: u16, detail: &str| problem(status, detail, go_path, c, id);
    let db_failed = || full(500, "database error");
    let created = |key: &str, value: i64, status: hyper::StatusCode| {
        let mut response = reply(format!("{{\"{key}\":{value}}}\n"));
        *response.status_mut() = status;
        response
    };
    let unknown = || c.problem(503, "operation outcome unknown", id);
    let shown = |p: &Problem| shown_problem(p, go_path, c, id);
    let role_id = |index: usize| segment(path, index).parse::<i64>().ok();
    match what {
        Action::Roles => match db::roles(factory, admin_proof, scope).await {
            Ok(body) => reply(body),
            Err(_) => db_failed(),
        },
        Action::Permissions => match db::catalog(factory, admin_proof).await {
            Ok(body) => reply(body),
            Err(_) => db_failed(),
        },
        Action::Role => {
            let Some(role) = role_id(4) else {
                return full(400, "invalid role id");
            };
            match db::role(
                factory,
                admin_proof,
                user_principal.user().get(),
                scope,
                role,
            )
            .await
            {
                Ok(Some(body)) => reply(body),
                Ok(None) => full(404, "role not found"),
                Err(_) => db_failed(),
            }
        }
        Action::EffectivePermissions => {
            let Some(user) = role_id(4) else {
                return full(400, "invalid user id");
            };
            match db::effective_permissions(factory, admin_proof, scope, user).await {
                Ok(Some(body)) => reply(body),
                Ok(None) => full(404, "user not found"),
                Err(_) => db_failed(),
            }
        }
        Action::CreateRole => {
            let Ok(body) = input::first::<input::RoleCreate>(&mut r, 1 << 20).await else {
                return full(400, "invalid JSON");
            };
            if body.name.is_empty() {
                return full(400, "role name is required");
            }
            if let Some(reason) = db::resource_name_problem(&body.name) {
                return full(400, reason);
            }
            let wanted = body.permissions;
            if wanted.is_empty() {
                return full(400, "at least one permission is required");
            }
            if let Some(p) = grant_problem(
                authority,
                &wanted,
                "cannot grant a permission you do not hold: ",
            ) {
                return shown(&p);
            }
            if scope > 0 && body.domain_scope != Some(scope) {
                return full(
                    403,
                    "scoped admin cannot create a role outside their domain",
                );
            }
            let new = db::NewRole {
                name: &body.name,
                description: &body.description,
                permissions: &wanted,
                domain_scope: body.domain_scope,
            };
            match db::create_role(factory, admin_proof, &new, &ip, operation).await {
                CommandOutcome::Committed(role) => created("id", role, hyper::StatusCode::CREATED),
                CommandOutcome::RolledBack(e) => {
                    failed(
                        factory,
                        user_principal,
                        &e,
                        None,
                        &ip,
                        operation,
                        go_path,
                        c,
                        id,
                    )
                    .await
                }
                CommandOutcome::Unknown { .. } => unknown(),
            }
        }
        Action::UpdateRole | Action::DeleteRole => {
            let Some(role) = role_id(4) else {
                return full(400, "invalid role id");
            };
            let outcome = if what == Action::DeleteRole {
                db::delete_role(factory, admin_proof, scope, role, &ip, operation).await
            } else {
                let patch = match input::first::<input::RoleUpdate>(&mut r, 1 << 20).await {
                    Err(()) => db::RolePatch {
                        name: None,
                        description: None,
                        permissions: None,
                        domain_scope: None,
                        sod_class: None,
                        problem: problem_for(400, "invalid JSON"),
                    },
                    Ok(body) => {
                        let wanted = body.permissions;
                        let problem = body
                            .name
                            .as_ref()
                            .and_then(|n| {
                                if n.is_empty() {
                                    problem_for(400, "role name must not be empty")
                                } else {
                                    db::resource_name_problem(n)
                                        .and_then(|reason| problem_for(400, reason))
                                }
                            })
                            .or_else(|| {
                                (!wanted.is_empty())
                                    .then(|| {
                                        grant_problem(
                                            authority,
                                            &wanted,
                                            "cannot grant a permission you do not hold: ",
                                        )
                                    })
                                    .flatten()
                            })
                            .or_else(|| {
                                (scope > 0 && body.domain_scope.is_some_and(|d| d != scope))
                                    .then(|| {
                                        problem_for(
                                            403,
                                            "scoped admin cannot move a role outside their domain",
                                        )
                                    })
                                    .flatten()
                            });
                        db::RolePatch {
                            name: body.name,
                            description: body.description,
                            permissions: (!wanted.is_empty()).then_some(wanted),
                            domain_scope: body.domain_scope,
                            sod_class: body.sod_class,
                            problem,
                        }
                    }
                };
                db::update_role(factory, admin_proof, scope, role, &patch, &ip, operation).await
            };
            match outcome {
                CommandOutcome::Committed(_) => no_content(c, id),
                CommandOutcome::RolledBack(e) => {
                    failed(
                        factory,
                        user_principal,
                        &e,
                        None,
                        &ip,
                        operation,
                        go_path,
                        c,
                        id,
                    )
                    .await
                }
                CommandOutcome::Unknown { .. } => unknown(),
            }
        }
        Action::AssignMember => {
            let Some(role) = role_id(4) else {
                return full(400, "invalid role id");
            };
            let assignment = input::first::<input::RoleAssign>(&mut r, 1 << 20)
                .await
                .ok();
            let mut a = db::Assignment {
                user: 0,
                domain_override: None,
                expires_at: None,
                expires_bad: false,
                scope_type: None,
                scope_id: None,
                eligible: None,
                problem: None,
            };
            match assignment {
                None => a.problem = problem_for(400, "invalid JSON"),
                Some(body) => {
                    a.user = body.user_id;
                    a.domain_override = body.domain_override;
                    a.eligible = body.eligible;
                    a.problem = if body.user_id <= 0 {
                        problem_for(400, "userId is required")
                    } else {
                        scope_problem(&body.scope_type, body.scope_id)
                    };
                    a.scope_type = body.scope_type;
                    a.scope_id = body.scope_id;
                    if let Some(raw) = body.expires_at.filter(|raw| !raw.is_empty()) {
                        match input::rfc3339(&raw) {
                            Some(at) => a.expires_at = Some(input::timestamptz(at)),
                            None => a.expires_bad = true,
                        }
                    }
                }
            }
            let permissions: Vec<String> = authority.permissions().iter().cloned().collect();
            match db::assign_member(
                factory,
                admin_proof,
                scope,
                &permissions,
                role,
                &a,
                &ip,
                operation,
            )
            .await
            {
                CommandOutcome::Committed(reply) => created(
                    "id",
                    reply.id.unwrap_or_default(),
                    hyper::StatusCode::CREATED,
                ),
                CommandOutcome::RolledBack(e) => {
                    failed(
                        factory,
                        user_principal,
                        &e,
                        Some(a.user),
                        &ip,
                        operation,
                        go_path,
                        c,
                        id,
                    )
                    .await
                }
                CommandOutcome::Unknown { .. } => unknown(),
            }
        }
        Action::RemoveMember => {
            let (role, user) = (role_id(4), role_id(6));
            let (Some(role), Some(user)) = (role, user) else {
                return full(400, "invalid role id or user id");
            };
            match db::remove_member(factory, admin_proof, scope, role, user, &ip, operation).await {
                CommandOutcome::Committed(_) => no_content(c, id),
                CommandOutcome::RolledBack(e) => {
                    failed(
                        factory,
                        user_principal,
                        &e,
                        Some(user),
                        &ip,
                        operation,
                        go_path,
                        c,
                        id,
                    )
                    .await
                }
                CommandOutcome::Unknown { .. } => unknown(),
            }
        }
        Action::BulkAssign | Action::BulkRevoke => {
            let assign = what == Action::BulkAssign;
            let Some(role) = role_id(4) else {
                return full(400, "invalid role id");
            };
            let (held, role_domain_scope) =
                match db::role_permissions(factory, admin_proof, role).await {
                    Ok(Some(found)) => found,
                    Ok(None) => return full(404, "role not found"),
                    Err(_) => return db_failed(),
                };
            if let Some(missing) = held.iter().find(|p| !authority.has_permission(p)) {
                return full(
                    403,
                    &format!(
                        "cannot assign a role granting a permission you do not hold: {missing}"
                    ),
                );
            }
            let Ok(body) = input::first::<input::RoleBulk>(&mut r, 1 << 20).await else {
                return full(400, "invalid JSON");
            };
            if assign {
                if let Some(p) = scope_problem(&body.scope_type, body.scope_id) {
                    return shown(&p);
                }
            }
            let mut users: Vec<i64> = Vec::new();
            for user in body.user_ids {
                if !users.contains(&user) {
                    users.push(user);
                }
            }
            if users.is_empty() || users.len() > 1000 {
                return full(400, "userIds must have 1\u{2013}1000 entries");
            }
            let mut expires_at = None;
            if assign {
                if let Some(raw) = body.expires_at.as_deref() {
                    let Some(at) = input::rfc3339(raw) else {
                        return full(400, "expiresAt must be RFC3339");
                    };
                    if at < jiff::Timestamp::now() {
                        return full(400, "expiresAt must be in the future");
                    }
                    expires_at = Some(input::timestamptz(at));
                }
            }
            if scope > 0 {
                if assign && role_domain_scope != Some(scope) {
                    return full(403, "cannot assign a role outside your domain");
                }
                match db::users_all_in_domain(factory, admin_proof, &users, scope).await {
                    Ok(true) => {}
                    Ok(false) => return full(403, "cannot target users outside your domain"),
                    Err(_) => return db_failed(),
                }
            }
            let job = db::BulkJob {
                op: if assign { "assign" } else { "revoke" },
                role,
                users: &users,
                expires_at,
                scope_type: if assign { body.scope_type } else { None },
                scope_id: if assign { body.scope_id } else { None },
                eligible: assign && body.eligible.unwrap_or(false),
            };
            match db::enqueue_bulk(factory, user_principal, admin_proof, &job, operation).await {
                CommandOutcome::Committed(job) => {
                    created("jobId", job, hyper::StatusCode::ACCEPTED)
                }
                CommandOutcome::RolledBack(e) => {
                    failed(
                        factory,
                        user_principal,
                        &e,
                        None,
                        &ip,
                        operation,
                        go_path,
                        c,
                        id,
                    )
                    .await
                }
                CommandOutcome::Unknown { .. } => unknown(),
            }
        }
        _ => full(404, "not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::{protection_response, CommandOutcome, Rejection};
    use crate::problems::response_projection::{assert_problem, context, failure, REQUEST_ID};

    #[tokio::test]
    async fn protection_audit_statement_failure_replaces_the_denial() {
        let ctx = context();
        let audit = CommandOutcome::<(), setjoin_pg::StatementFailure>::RolledBack(
            Rejection::Statement(failure("42501")),
        );
        let response = protection_response(audit, &ctx, REQUEST_ID, || {
            ctx.problem(403, "protected", REQUEST_ID)
        });
        assert_problem(
            response,
            500,
            "protection audit failed",
            "",
            None,
            serde_json::json!({}),
        )
        .await;
    }
}
