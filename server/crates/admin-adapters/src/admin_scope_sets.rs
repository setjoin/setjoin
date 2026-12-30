//! F01 slice `scope-sets` HTTP adapter: named admin scope containers and their
//! members. Every route is gated by `scope_sets.manage` (Go's
//! `requireScopeSetsManage`), writes additionally by Go's `RequireReason`.
//! Each write is one reducer call; see the crate DOX for the contract.
use crate::problems::{conflict, problem};
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Method, Request, Response};
use setjoin_admin_identity::scope_sets as db;
use setjoin_authz::token::KeySource;
use setjoin_pg::{AppPool, CommandOutcome, Rejection};
use std::sync::Arc;

pub struct AdminScopeSetsRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub keys: Arc<K>,
    pub issuer: String,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    List,
    Create,
    Get,
    Update,
    Delete,
    AddMember,
    RemoveMember,
}

fn action(method: &Method, path: &str) -> Option<Action> {
    let reads = matches!(*method, Method::GET | Method::HEAD);
    let table: [(bool, &str, Action); 7] = [
        (reads, "/api/admin/scope-sets", Action::List),
        (
            *method == Method::POST,
            "/api/admin/scope-sets",
            Action::Create,
        ),
        (reads, "/api/admin/scope-sets/{id}", Action::Get),
        (
            *method == Method::PUT,
            "/api/admin/scope-sets/{id}",
            Action::Update,
        ),
        (
            *method == Method::DELETE,
            "/api/admin/scope-sets/{id}",
            Action::Delete,
        ),
        (
            *method == Method::POST,
            "/api/admin/scope-sets/{id}/members",
            Action::AddMember,
        ),
        (
            *method == Method::DELETE,
            "/api/admin/scope-sets/{id}/members/{memberType}/{memberId}",
            Action::RemoveMember,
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
struct CreateBody {
    name: String,
    #[serde(rename = "domainId")]
    domain_id: Option<i64>,
    description: String,
    #[serde(default, deserialize_with = "initial_members")]
    members: Option<Vec<MemberBody>>,
}

// Require named fields even inside the array. A derived struct alone also
// accepts positional arrays, which would bypass the reducer's object check.
fn initial_members<'de, D>(decoder: D) -> Result<Option<Vec<MemberBody>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    use setjoin_http_wire::input::Object;

    let members = Option::<Vec<Object<MemberBody>>>::deserialize(decoder)?;
    let Some(items) = members.filter(|items| !items.is_empty()) else {
        return Ok(None);
    };
    // PostgreSQL jsonb cannot represent an embedded NUL.
    if items.iter().any(|item| item.0.member_type.contains('\0')) {
        return Err(serde::de::Error::custom("invalid memberType"));
    }
    Ok(Some(items.into_iter().map(|item| item.0).collect()))
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct UpdateBody {
    name: Option<String>,
    description: Option<String>,
}

#[derive(Default, serde::Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
struct MemberBody {
    #[serde(rename = "memberType")]
    member_type: String,
    #[serde(rename = "memberId")]
    member_id: i64,
}

async fn json_body<T: serde::de::DeserializeOwned>(r: &mut Request<Body>) -> Result<T, ()> {
    crate::admin_identity_input::first(r, 1 << 20).await
}

impl<K: KeySource + 'static> Intercept for AdminScopeSetsRoute<K> {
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
            let admin_principal = if actor.signed_admin() {
                factory.mint_admin_from_authorized(&auth, &ip).await.ok()
            } else {
                None
            };
            let path = r.uri().path().to_owned();
            let go_path = segment_path(&path);
            let required: &[&str] = &db::SCOPE_SETS_MANAGE;
            let Some(admin_proof) = admin_principal
                .as_ref()
                .and_then(|ap| ap.require_any_permission(required).ok())
            else {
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
            if !matches!(what, Action::List | Action::Get)
                && crate::admin_identity::missing_audit_reason(r.headers())
            {
                if let Err(failure) = setjoin_admin_identity::check_missing_reason(
                    &factory,
                    &admin_proof,
                    &user_principal,
                    &ip,
                    "scope_sets.manage",
                    operation,
                )
                .await
                {
                    return crate::admin_identity::reason_problem(failure, &c, &id);
                }
            }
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
            let full = |status: u16, detail: &str| problem(status, detail, &go_path, &c, &id);
            let database = || full(500, "database error");
            let unknown = || c.problem(503, "operation outcome unknown", &id);
            let status_only = |status: u16| {
                let Ok(status) = hyper::StatusCode::from_u16(status) else {
                    return database();
                };
                let mut response =
                    crate::jmap::reply::response(String::new(), c.identity.proto, id.clone());
                *response.status_mut() = status;
                response.headers_mut().remove("content-type");
                response
            };
            let number = |index: usize| segment(&path, index).parse::<i64>().ok();
            // A refusal decided by a reducer, or the database failing.
            let failed = |e: &Rejection<setjoin_pg::StatementFailure>| match db::problem_of(e) {
                Some(p) if p.status == 409 => conflict(&p.detail, &go_path, &c, &id),
                Some(p) => full(p.status, &p.detail),
                None => database(),
            };
            let code = |e: &Rejection<setjoin_pg::StatementFailure>| match e {
                Rejection::Statement(e) | Rejection::Body(e) => e.sqlstate.clone(),
                _ => None,
            };
            match what {
                Action::List => match db::list(&factory, &admin_proof).await {
                    Ok(body) => reply(body),
                    Err(_) => database(),
                },
                Action::Get => {
                    let Some(set) = number(4) else {
                        return full(400, "invalid scope set id");
                    };
                    match db::get(&factory, &admin_proof, set).await {
                        Ok(Some(body)) => reply(body),
                        Ok(None) => full(404, "scope set not found"),
                        Err(_) => database(),
                    }
                }
                Action::Create => {
                    let Ok(body) = json_body::<CreateBody>(&mut r).await else {
                        return full(400, "invalid JSON");
                    };
                    if body.name.is_empty() {
                        return full(400, "name is required");
                    }
                    let outcome = if let Some(members) = body.members {
                        let Ok(members) = serde_json::to_string(&members) else {
                            return database();
                        };
                        db::create_with_members(
                            &factory,
                            &admin_proof,
                            &body.name,
                            body.domain_id,
                            &body.description,
                            &members,
                            &ip,
                            operation,
                        )
                        .await
                    } else {
                        db::create(
                            &factory,
                            &admin_proof,
                            &body.name,
                            body.domain_id,
                            &body.description,
                            &ip,
                            operation,
                        )
                        .await
                    };
                    match outcome {
                        CommandOutcome::Committed(set) => {
                            let mut response = reply(format!("{{\"id\":{set}}}\n"));
                            *response.status_mut() = hyper::StatusCode::CREATED;
                            response
                        }
                        CommandOutcome::RolledBack(e) => {
                            if code(&e).as_deref() == Some("23505") {
                                conflict(
                                    &format!(
                                        "a set named {} already exists in this domain",
                                        setjoin_http_wire::json_string(&body.name)
                                    ),
                                    &go_path,
                                    &c,
                                    &id,
                                )
                            } else if code(&e).as_deref() == Some("23503") {
                                full(400, "domain not found")
                            } else {
                                failed(&e)
                            }
                        }
                        CommandOutcome::Unknown { .. } => unknown(),
                    }
                }
                Action::Update => {
                    let Some(set) = number(4) else {
                        return full(400, "invalid scope set id");
                    };
                    let Ok(body) = json_body::<UpdateBody>(&mut r).await else {
                        return full(400, "invalid JSON");
                    };
                    if body.name.as_deref().is_some_and(|n| n.trim().is_empty()) {
                        return full(400, "name must not be empty");
                    }
                    match db::update(
                        &factory,
                        &admin_proof,
                        set,
                        body.name.as_deref(),
                        body.description.as_deref(),
                        &ip,
                        operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(()) => status_only(204),
                        CommandOutcome::RolledBack(e) => {
                            if code(&e).as_deref() == Some("23505") {
                                conflict(
                                    "a set with that name already exists in this domain",
                                    &go_path,
                                    &c,
                                    &id,
                                )
                            } else if code(&e).as_deref() == Some("22023") {
                                full(400, "name must not be empty")
                            } else {
                                failed(&e)
                            }
                        }
                        CommandOutcome::Unknown { .. } => unknown(),
                    }
                }
                Action::Delete => {
                    let Some(set) = number(4) else {
                        return full(400, "invalid scope set id");
                    };
                    match db::delete(&factory, &admin_proof, set, &ip, operation).await {
                        CommandOutcome::Committed(()) => status_only(204),
                        CommandOutcome::RolledBack(e) => failed(&e),
                        CommandOutcome::Unknown { .. } => unknown(),
                    }
                }
                Action::AddMember => {
                    let Some(set) = number(4) else {
                        return full(400, "invalid scope set id");
                    };
                    let Ok(body) = json_body::<MemberBody>(&mut r).await else {
                        return full(400, "invalid JSON");
                    };
                    if body.member_type.is_empty() || body.member_id == 0 {
                        return full(400, "memberType and memberId are required");
                    }
                    match db::add_member(
                        &factory,
                        &admin_proof,
                        set,
                        &body.member_type,
                        body.member_id,
                        &ip,
                        operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(status) => status_only(status),
                        CommandOutcome::RolledBack(e) => failed(&e),
                        CommandOutcome::Unknown { .. } => unknown(),
                    }
                }
                Action::RemoveMember => {
                    let Some(set) = number(4) else {
                        return full(400, "invalid scope set id");
                    };
                    let member_type = segment(&path, 6);
                    if !matches!(member_type.as_str(), "ou" | "user" | "group") {
                        return full(400, "invalid memberType");
                    }
                    let Some(member) = number(7) else {
                        return full(400, "invalid member id");
                    };
                    match db::remove_member(
                        &factory,
                        &admin_proof,
                        set,
                        &member_type,
                        member,
                        &ip,
                        operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(()) => status_only(204),
                        CommandOutcome::RolledBack(e) => failed(&e),
                        CommandOutcome::Unknown { .. } => unknown(),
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

#[cfg(test)]
mod tests {
    use super::CreateBody;
    use setjoin_http_wire::input::parse_json;

    #[test]
    fn create_preserves_named_members_and_legacy_empty_requests() -> serde_json::Result<()> {
        for body in [r#"{"name":"A"}"#, r#"{"name":"A","members":[]}"#] {
            assert!(parse_json::<CreateBody>(body.as_bytes())?.members.is_none());
        }
        let body = br#"{"name":"A","members":[{"memberType":"ou","memberId":17}]}"#;
        let create = parse_json::<CreateBody>(body)?;
        assert_eq!(
            serde_json::to_value(create.members)?,
            serde_json::json!([{"memberType":"ou","memberId":17}])
        );
        Ok(())
    }

    #[test]
    fn create_rejects_malformed_initial_members() {
        for members in [
            r#"{}"#,
            r#"[["user",1]]"#,
            r#"[{"memberType":"user","memberId":"1"}]"#,
            r#"[{"memberType":"user","memberId":1,"label":"extra"}]"#,
            r#"[{"memberType":"user\u0000","memberId":1}]"#,
        ] {
            let body = format!(r#"{{"name":"A","members":{members}}}"#);
            assert!(parse_json::<CreateBody>(body.as_bytes()).is_err());
        }
    }
}
