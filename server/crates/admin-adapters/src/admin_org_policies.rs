//! Departments, email address policies and distribution group lookup.
//! Every request uses the current permission and scope for its operation.
//! This surface audits denied permissions and has no required-reason policy.
use crate::problems::{conflict, problem};
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_admin_identity::org_policies::{self as db, DepartmentPatch, PolicyInput};
use setjoin_authz::token::KeySource;
use setjoin_pg::{AppPool, CommandOutcome, Rejection, WorkerPool};
use std::sync::Arc;

pub struct AdminOrgPoliciesRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: Option<WorkerPool>,
    pub keys: Arc<K>,
    pub issuer: String,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    DeptList,
    DeptTree,
    DeptCreate,
    DeptUpdate,
    DeptDelete,
    DeptAssign,
    PolicyList,
    PolicyCreate,
    PolicyUpdate,
    PolicyDelete,
    PolicyReorder,
    PolicyPreview,
    PolicyMatchCount,
    PolicyApply,
    PolicyApplyStatus,
    Groups,
}

fn action(method: &Method, path: &str) -> Option<Action> {
    let reads = matches!(*method, Method::GET | Method::HEAD);
    let post = *method == Method::POST;
    let put = *method == Method::PUT;
    let delete = *method == Method::DELETE;
    let table: [(bool, &str, Action); 16] = [
        (reads, "/api/admin/departments", Action::DeptList),
        (reads, "/api/admin/departments/tree", Action::DeptTree),
        (post, "/api/admin/departments", Action::DeptCreate),
        (put, "/api/admin/departments/{id}", Action::DeptUpdate),
        (delete, "/api/admin/departments/{id}", Action::DeptDelete),
        (
            post,
            "/api/admin/departments/assign-user",
            Action::DeptAssign,
        ),
        (
            reads,
            "/api/admin/email-address-policies-list",
            Action::PolicyList,
        ),
        (
            post,
            "/api/admin/email-address-policies",
            Action::PolicyCreate,
        ),
        (
            put,
            "/api/admin/email-address-policies/{id}",
            Action::PolicyUpdate,
        ),
        (
            delete,
            "/api/admin/email-address-policies/{id}",
            Action::PolicyDelete,
        ),
        (
            post,
            "/api/admin/email-address-policies/reorder",
            Action::PolicyReorder,
        ),
        (
            post,
            "/api/admin/email-address-policies/{id}/preview",
            Action::PolicyPreview,
        ),
        (
            post,
            "/api/admin/email-address-policies/match-count",
            Action::PolicyMatchCount,
        ),
        (
            post,
            "/api/admin/email-address-policies/apply",
            Action::PolicyApply,
        ),
        (
            reads,
            "/api/admin/email-address-policies/apply/{jobId}",
            Action::PolicyApplyStatus,
        ),
        (reads, "/api/admin/distribution-groups", Action::Groups),
    ];
    table
        .iter()
        .filter(|(ok, pattern, _)| *ok && crate::routes::path_score(pattern, path).is_some())
        .max_by_key(|(_, pattern, _)| crate::routes::path_score(pattern, path))
        .map(|(_, _, action)| *action)
}

/// Required route permissions (any of the listed grants).
fn required(what: Action) -> &'static [&'static str] {
    match what {
        Action::DeptList
        | Action::DeptTree
        | Action::PolicyList
        | Action::PolicyPreview
        | Action::PolicyMatchCount
        | Action::PolicyApplyStatus => &db::MAIL_CONSOLE,
        Action::DeptCreate | Action::DeptUpdate | Action::DeptDelete | Action::DeptAssign => {
            &setjoin_admin_identity::USERS_CREATE
        }
        Action::PolicyCreate
        | Action::PolicyUpdate
        | Action::PolicyDelete
        | Action::PolicyReorder
        | Action::PolicyApply => &db::IDENTITY_WRITE,
        Action::Groups => &setjoin_admin_identity::scope_sets::SCOPE_SETS_MANAGE,
    }
}

/// Percent-decoded segment at `index` of the full path.
fn segment(path: &str, index: usize) -> String {
    setjoin_http_wire::query::path_text(path.split('/').nth(index).unwrap_or(""))
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DeptCreate {
    name: String,
    #[serde(rename = "parentId")]
    parent_id: Option<i64>,
    #[serde(rename = "ldapOu")]
    ldap_ou: String,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DeptUpdate {
    name: String,
    #[serde(rename = "parentId")]
    parent_id: Option<i64>,
    #[serde(rename = "ldapOu")]
    ldap_ou: String,
    #[serde(rename = "sortOrder")]
    sort_order: Option<i64>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Assign {
    #[serde(rename = "userId")]
    user_id: i64,
    #[serde(rename = "departmentId")]
    department_id: Option<i64>,
}

// An absent key keeps the saved value on PUT. A supplied key must be an
// array, including [] to clear the value. Reject JSON null as before.
fn policy_list<'de, D: serde::Deserializer<'de>, T: serde::Deserialize<'de>>(
    decoder: D,
) -> Result<Option<Vec<T>>, D::Error> {
    serde::Deserialize::deserialize(decoder).map(Some)
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Policy {
    priority: Option<i64>,
    name: String,
    enabled: Option<bool>,
    #[serde(rename = "overwriteDirectoryAddress")]
    overwrite: Option<bool>,
    #[serde(rename = "condDepartment", deserialize_with = "policy_list")]
    departments: Option<Vec<String>>,
    #[serde(rename = "condDomainIds", deserialize_with = "policy_list")]
    domains: Option<Vec<i64>>,
    #[serde(rename = "condMailboxType", deserialize_with = "policy_list")]
    mailbox_types: Option<Vec<String>>,
    #[serde(rename = "condAdOu", deserialize_with = "policy_list")]
    ad_ous: Option<Vec<String>>,
    #[serde(rename = "primaryTemplate")]
    primary: String,
    #[serde(rename = "additionalTemplates", deserialize_with = "policy_list")]
    additional: Option<Vec<String>>,
    #[serde(rename = "duplicateResolution")]
    duplicate: Option<String>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Reorder {
    order: Vec<i64>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Preview {
    #[serde(rename = "policyId")]
    policy: i64,
    #[serde(rename = "userId")]
    user: i64,
    #[serde(rename = "mailboxId")]
    mailbox: i64,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Conditions {
    #[serde(rename = "condDepartment")]
    departments: Vec<String>,
    #[serde(rename = "condDomainIds")]
    domains: Vec<i64>,
    #[serde(rename = "condMailboxType")]
    mailbox_types: Vec<String>,
    #[serde(rename = "condAdOu")]
    ad_ous: Vec<String>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Apply {
    #[serde(rename = "policyId")]
    policy: Option<i64>,
}

/// For create and match count, both absent and empty filters mean unrestricted.
fn filter_values<T>(values: Vec<T>) -> Option<Vec<T>> {
    (!values.is_empty()).then_some(values)
}

fn present(text: &str) -> Option<&str> {
    (!text.is_empty()).then_some(text)
}

async fn json_body<T: serde::de::DeserializeOwned>(
    r: &mut Request<Body>,
    cap: usize,
) -> Result<T, ()> {
    crate::admin_identity_input::first(r, cap).await
}

async fn department_body<T: serde::de::DeserializeOwned>(r: &mut Request<Body>) -> Result<T, ()> {
    json_body(r, 64 * 1024).await
}

impl<K: KeySource + 'static> Intercept for AdminOrgPoliciesRoute<K> {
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
        let (exec, worker, keys, issuer, factory) = (
            self.exec.clone(),
            self.worker.clone(),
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
            let admin_principal = if actor.signed_admin() {
                factory.mint_admin_from_authorized(&auth, &ip).await.ok()
            } else {
                None
            };
            let path = r.uri().path().to_owned();
            let go_path = segment_path(&path);
            let wanted = required(what);
            let Some(admin_principal) = admin_principal else {
                let _ = setjoin_admin_identity::console_denied(
                    &factory,
                    &user_principal,
                    &go_path,
                    &wanted.join("|"),
                    operation,
                )
                .await;
                return c.problem(403, "Forbidden", &id);
            };
            let Ok(admin_proof) = admin_principal.require_any_permission(wanted) else {
                let _ = setjoin_admin_identity::console_denied(
                    &factory,
                    &user_principal,
                    &go_path,
                    &wanted.join("|"),
                    operation,
                )
                .await;
                return c.problem(403, "Forbidden", &id);
            };
            // Owner-approved security fix 2026-11-05 (#510): email-address policy writes are
            // organization-wide; a domain-scoped identity.write holder is refused.
            if matches!(
                what,
                Action::PolicyCreate
                    | Action::PolicyUpdate
                    | Action::PolicyDelete
                    | Action::PolicyReorder
                    | Action::PolicyApply
            ) && !db::org_wide(&factory, &admin_proof).await
            {
                let _ = setjoin_admin_identity::console_denied(
                    &factory,
                    &user_principal,
                    &go_path,
                    "identity.write (organization-wide grant required)",
                    operation,
                )
                .await;
                return c.problem(403, "Forbidden", &id);
            }
            // Global actors have no domain restriction.
            let grant_domain = admin_principal.enforced_domain_scope().filter(|d| *d > 0);
            let actor_id = actor.user_id();
            let head = r.method() == Method::HEAD;
            let reply = |body: String| {
                // net/http buffers 2 KiB of a handler's output; a larger single
                // write is flushed before the handler returns and sent chunked.
                let chunked = body.len() > 2048 && !head;
                let mut response = crate::jmap::reply::response(body, c.identity.proto, id.clone());
                if chunked {
                    response.headers_mut().insert(
                        "transfer-encoding",
                        hyper::header::HeaderValue::from_static("chunked"),
                    );
                }
                response
            };
            let with_status = |status: StatusCode, body: String| {
                let mut response = reply(body);
                *response.status_mut() = status;
                response
            };
            let full = |status: u16, detail: &str| problem(status, detail, &go_path, &c, &id);
            let plain = |status: u16, detail: &str| c.problem(status, detail, &id);
            let database = || full(500, "database error");
            let unknown = || c.problem(503, "operation outcome unknown", &id);
            let no_content = || {
                let mut response =
                    crate::jmap::reply::response(String::new(), c.identity.proto, id.clone());
                *response.status_mut() = StatusCode::NO_CONTENT;
                response.headers_mut().remove("content-type");
                response
            };
            // A refusal decided by a reducer, or the database failing.
            let failed = |e: &Rejection<setjoin_pg::StatementFailure>| match db::problem_of(e) {
                Some(p) if p.status == 409 => conflict(&p.detail, &go_path, &c, &id),
                Some(p) => full(p.status, &p.detail),
                None => database(),
            };
            // Department handlers: `id, _ := strconv.ParseInt`, then `id <= 0`.
            let dept_id = || crate::admin_identity_input::atoi(&segment(&path, 4));
            match what {
                Action::DeptList => match db::departments(&factory, &admin_proof).await {
                    Ok(body) => reply(body),
                    Err(_) => database(),
                },
                Action::DeptTree => match db::department_tree(&factory, &admin_proof).await {
                    Ok(body) => reply(body),
                    Err(_) => database(),
                },
                Action::Groups => match db::distribution_groups(&factory, &admin_proof).await {
                    Ok(body) => reply(body),
                    Err(_) => database(),
                },
                Action::DeptCreate => {
                    let Ok(body) = department_body::<DeptCreate>(&mut r).await else {
                        return full(400, "invalid JSON");
                    };
                    let name = body.name.trim().to_owned();
                    let mut ldap_ou = body.ldap_ou.trim().to_owned();
                    if name.is_empty() {
                        return full(400, "name required");
                    }
                    if let Some(reason) =
                        setjoin_admin_identity::roles::resource_name_problem(&name)
                    {
                        return full(400, reason);
                    }
                    if ldap_ou.is_empty() {
                        ldap_ou = name.clone();
                    }
                    let Some(worker_exec) = worker.as_ref() else {
                        return full(500, "database error");
                    };
                    match crate::mailboxes::worker_write_contract(
                        worker_exec,
                        &admin_proof,
                        &setjoin_admin_identity::sql::DEPARTMENT_CREATE,
                        &[&actor_id, &name, &body.parent_id, &ldap_ou, &grant_domain],
                        operation,
                        db::parse_department_create,
                    )
                    .await
                    {
                        CommandOutcome::Committed(new) => reply(format!("{{\"id\":{new}}}\n")),
                        CommandOutcome::RolledBack(e) => failed(&e),
                        CommandOutcome::Unknown { .. } => unknown(),
                    }
                }
                Action::DeptUpdate => {
                    let department = dept_id();
                    if department <= 0 {
                        return full(400, "invalid id");
                    }
                    let Ok(body) = department_body::<DeptUpdate>(&mut r).await else {
                        return full(400, "invalid JSON");
                    };
                    let patch = DepartmentPatch {
                        name: &body.name,
                        parent: body.parent_id,
                        ldap_ou: &body.ldap_ou,
                        sort: body.sort_order,
                    };
                    let Some(worker_exec) = worker.as_ref() else {
                        return full(500, "database error");
                    };
                    match crate::mailboxes::worker_write_contract(
                        worker_exec,
                        &admin_proof,
                        &setjoin_admin_identity::sql::DEPARTMENT_UPDATE,
                        &[
                            &actor_id,
                            &department,
                            &patch.name,
                            &patch.parent,
                            &patch.ldap_ou,
                            &patch.sort,
                            &grant_domain,
                        ],
                        operation,
                        db::parse_department_update,
                    )
                    .await
                    {
                        CommandOutcome::Committed(()) => no_content(),
                        CommandOutcome::RolledBack(e) => failed(&e),
                        CommandOutcome::Unknown { .. } => unknown(),
                    }
                }
                Action::DeptDelete => {
                    let department = dept_id();
                    if department <= 0 {
                        return full(400, "invalid id");
                    }
                    let Some(worker_exec) = worker.as_ref() else {
                        return full(500, "database error");
                    };
                    match crate::mailboxes::worker_write_contract(
                        worker_exec,
                        &admin_proof,
                        &setjoin_admin_identity::sql::DEPARTMENT_DELETE,
                        &[&actor_id, &department, &grant_domain],
                        operation,
                        db::parse_department_mut,
                    )
                    .await
                    {
                        CommandOutcome::Committed(()) => no_content(),
                        CommandOutcome::RolledBack(e) => failed(&e),
                        CommandOutcome::Unknown { .. } => unknown(),
                    }
                }
                Action::DeptAssign => {
                    let Ok(body) = department_body::<Assign>(&mut r).await else {
                        return full(400, "invalid JSON");
                    };
                    if body.user_id <= 0 {
                        return full(400, "userId required");
                    }
                    let dept = body.department_id.filter(|d| *d > 0);
                    let Some(worker_exec) = worker.as_ref() else {
                        return full(500, "database error");
                    };
                    match crate::mailboxes::worker_write_contract(
                        worker_exec,
                        &admin_proof,
                        &setjoin_admin_identity::sql::DEPARTMENT_ASSIGN_USER,
                        &[&actor_id, &body.user_id, &dept, &grant_domain],
                        operation,
                        db::parse_department_mut,
                    )
                    .await
                    {
                        CommandOutcome::Committed(()) => no_content(),
                        CommandOutcome::RolledBack(e) => failed(&e),
                        CommandOutcome::Unknown { .. } => unknown(),
                    }
                }
                Action::PolicyList => match db::policies(&factory, &admin_proof).await {
                    Ok(body) => reply(body),
                    Err(_) => plain(500, "database error"),
                },
                Action::PolicyCreate => {
                    let Ok(body) = json_body::<Policy>(&mut r, 1 << 20).await else {
                        return plain(400, "invalid JSON");
                    };
                    if body.name.is_empty() {
                        return plain(400, "name is required");
                    }
                    if let Some(reason) = db::template_problem(&body.primary) {
                        return plain(400, &format!("primaryTemplate: {reason}"));
                    }
                    let input = PolicyInput {
                        priority: body.priority,
                        name: Some(&body.name),
                        enabled: body.enabled,
                        overwrite: body.overwrite,
                        departments: body.departments.and_then(filter_values),
                        domains: body.domains.and_then(filter_values),
                        mailbox_types: body.mailbox_types.and_then(filter_values),
                        ad_ous: body.ad_ous.and_then(filter_values),
                        primary: Some(&body.primary),
                        additional: body.additional.and_then(filter_values),
                        duplicate: body.duplicate.as_deref(),
                    };
                    match db::policy_create(
                        &factory,
                        &user_principal,
                        &admin_proof,
                        &input,
                        operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(row) => with_status(StatusCode::CREATED, row),
                        CommandOutcome::RolledBack(e) => {
                            if db::sqlstate(&e).as_deref() == Some("23505") {
                                plain(
                                    409,
                                    "a policy with this priority already exists (unique enabled-priority)",
                                )
                            } else {
                                plain(500, "failed to create policy")
                            }
                        }
                        CommandOutcome::Unknown { .. } => unknown(),
                    }
                }
                Action::PolicyUpdate => {
                    let Ok(policy) = segment(&path, 4).parse::<i64>() else {
                        return plain(400, "invalid policy ID");
                    };
                    let Ok(body) = json_body::<Policy>(&mut r, 1 << 20).await else {
                        return plain(400, "invalid JSON");
                    };
                    if !body.primary.is_empty() {
                        if let Some(reason) = db::template_problem(&body.primary) {
                            return plain(400, &format!("primaryTemplate: {reason}"));
                        }
                    }
                    let input = PolicyInput {
                        priority: body.priority,
                        name: present(&body.name),
                        enabled: body.enabled,
                        overwrite: body.overwrite,
                        departments: body.departments,
                        domains: body.domains,
                        mailbox_types: body.mailbox_types,
                        ad_ous: body.ad_ous,
                        primary: present(&body.primary),
                        additional: body.additional,
                        duplicate: body.duplicate.as_deref(),
                    };
                    match db::policy_update(
                        &factory,
                        &user_principal,
                        &admin_proof,
                        policy,
                        &input,
                        operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(Some(row)) => with_status(StatusCode::OK, row),
                        CommandOutcome::Committed(None) => plain(404, "policy not found"),
                        CommandOutcome::RolledBack(e) => match db::sqlstate(&e).as_deref() {
                            Some("23505") => plain(409, "priority already in use"),
                            _ => plain(500, "update failed"),
                        },
                        CommandOutcome::Unknown { .. } => unknown(),
                    }
                }
                Action::PolicyDelete => {
                    let Ok(policy) = segment(&path, 4).parse::<i64>() else {
                        return plain(400, "invalid policy ID");
                    };
                    match db::policy_delete(
                        &factory,
                        &user_principal,
                        &admin_proof,
                        policy,
                        operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(true) => no_content(),
                        CommandOutcome::Committed(false) => plain(404, "policy not found"),
                        CommandOutcome::RolledBack(_) => plain(500, "delete failed"),
                        CommandOutcome::Unknown { .. } => unknown(),
                    }
                }
                Action::PolicyReorder => {
                    let Ok(body) = json_body::<Reorder>(&mut r, 1 << 20).await else {
                        return plain(400, "invalid JSON: expected {\"order\":[ids]}");
                    };
                    if body.order.is_empty() {
                        return plain(400, "at least one policy ID required");
                    }
                    let order = body.order;
                    match db::policy_reorder(
                        &factory,
                        &user_principal,
                        &admin_proof,
                        &order,
                        operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(()) => no_content(),
                        CommandOutcome::RolledBack(e) => match db::sqlstate(&e).as_deref() {
                            Some("23505") => plain(409, "priority already in use"),
                            _ => plain(500, "reorder update failed"),
                        },
                        CommandOutcome::Unknown { .. } => unknown(),
                    }
                }
                Action::PolicyPreview => {
                    let Ok(body) = json_body::<Preview>(&mut r, 1 << 20).await else {
                        return plain(400, "invalid JSON");
                    };
                    if body.policy <= 0 || body.user <= 0 || body.mailbox <= 0 {
                        return plain(400, "policyId, userId, and mailboxId must be positive");
                    }
                    match db::preview(&factory, &admin_proof, body.policy, body.user, body.mailbox)
                        .await
                    {
                        Ok(text) => reply(text),
                        Err(e) => match e.sqlstate.as_deref() {
                            Some("BZ076") => {
                                plain(422, "email address policy rendered an empty local-part")
                            }
                            Some("BZ075") => {
                                plain(409, "email address policy collision suffix exhausted")
                            }
                            Some(code) if code.starts_with("22") => {
                                plain(400, "invalid preview input")
                            }
                            _ => plain(500, "preview failed"),
                        },
                    }
                }
                Action::PolicyMatchCount => {
                    let Ok(body) = json_body::<Conditions>(&mut r, 1 << 20).await else {
                        return plain(400, "invalid JSON");
                    };
                    let domains = filter_values(body.domains);
                    if domains
                        .as_ref()
                        .is_some_and(|ids| ids.iter().any(|id| *id <= 0))
                    {
                        return plain(400, "condDomainIds must contain positive domain IDs");
                    }
                    let mailbox_types = filter_values(body.mailbox_types);
                    if mailbox_types.as_ref().is_some_and(|types| {
                        types.iter().any(|t| {
                            !matches!(
                                t.as_str(),
                                "personal" | "shared" | "room" | "equipment" | "distribution"
                            )
                        })
                    }) {
                        return plain(400, "invalid mailbox type in condMailboxType");
                    }
                    match db::match_count(
                        &factory,
                        &admin_proof,
                        &filter_values(body.departments),
                        &domains,
                        &mailbox_types,
                        &filter_values(body.ad_ous),
                    )
                    .await
                    {
                        Ok(text) => reply(text),
                        Err(e) => match e.sqlstate.as_deref() {
                            Some(code) if code.starts_with("22") => {
                                plain(400, "invalid match-count filter")
                            }
                            _ => plain(500, "match-count failed"),
                        },
                    }
                }
                Action::PolicyApply => {
                    let Ok(body) = json_body::<Apply>(&mut r, 1 << 20).await else {
                        return plain(400, "invalid JSON");
                    };
                    match db::policy_apply(
                        &factory,
                        &user_principal,
                        &admin_proof,
                        body.policy,
                        operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(job) => {
                            with_status(StatusCode::ACCEPTED, format!("{{\"jobId\":{job}}}\n"))
                        }
                        CommandOutcome::RolledBack(_) => plain(500, "failed to enqueue apply job"),
                        CommandOutcome::Unknown { .. } => unknown(),
                    }
                }
                Action::PolicyApplyStatus => {
                    let Ok(job) = segment(&path, 5).parse::<i64>() else {
                        return plain(400, "invalid job ID");
                    };
                    match db::apply_status(&factory, &admin_proof, job).await {
                        Some(text) => reply(text),
                        None => plain(404, "job not found"),
                    }
                }
            }
        })
    }
}

/// Decode the request path after stripping `/api`.
fn segment_path(path: &str) -> String {
    setjoin_http_wire::query::path_text(path.strip_prefix("/api").unwrap_or(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};

    #[tokio::test]
    async fn department_bodies_reject_more_than_64_kib() {
        async fn check<T: serde::de::DeserializeOwned>(json: &str) {
            // JSON whitespace keeps both documents valid and changes only the byte count.
            for size in [65_536, 65_537] {
                let mut data = json.as_bytes().to_vec();
                data.resize(size, b' ');
                let body = Full::new(Bytes::from(data)).map_err(|e| match e {}).boxed();
                let result = department_body::<T>(&mut Request::new(body)).await;
                assert_eq!(result.is_ok(), size == 65_536, "{json} at {size} bytes");
            }
        }

        check::<DeptCreate>(r#"{"name":"Operations"}"#).await;
        check::<DeptUpdate>(r#"{"sortOrder":2}"#).await;
        check::<Assign>(r#"{"userId":1,"departmentId":2}"#).await;
    }
}
