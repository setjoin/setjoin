//! F04 chat compliance administration, oversight and evidence export.
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response, StatusCode};
use setjoin_authz::principals::{AdminPermissionProof, AdminPrincipal};
use setjoin_authz::token::KeySource;
use setjoin_contracts::rfc3339;
use setjoin_http_wire::input::read_json_object;
use setjoin_pg::{AppPool, WorkerPool};
use std::sync::Arc;

const BODY_LIMIT: usize = 1 << 20;

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct Policy {
    name: String,
    applies_to: String,
    duration_days: i64,
    enabled: bool,
}

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct Hold {
    case_id: i64,
    custodian_user_id: Option<i64>,
    channel_id: Option<i64>,
    reason: String,
}

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Release {
    reason: String,
}

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct Search {
    case_id: i64,
    terms: String,
    channel_ids: Option<Vec<i64>>,
    author_id: Option<i64>,
    date_from: Option<String>,
    date_to: Option<String>,
    before_id: Option<i64>,
    limit: Option<i64>,
}

fn require_chat_admin(
    principal: Option<&AdminPrincipal>,
    required: &[&str],
) -> Result<AdminPermissionProof, StatusCode> {
    let admin_principal = principal.ok_or(StatusCode::FORBIDDEN)?;
    admin_principal
        .require_global_permission(required)
        .map_err(|_| StatusCode::FORBIDDEN)
}

pub struct ChatComplianceRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: WorkerPool,
    pub keys: Arc<K>,
    pub issuer: String,
    pub database: setjoin_pg::WorkerPool,
    pub store: Option<Arc<crate::blob_store::S3Store>>,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}
impl<K: KeySource + 'static> Intercept for ChatComplianceRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        let method = if r.method() == hyper::Method::HEAD {
            "GET"
        } else {
            r.method().as_str()
        };
        [
            ("GET", "/admin/chat-retention-policies"),
            ("POST", "/admin/chat-retention-policies"),
            ("PUT", "/admin/chat-retention-policies/{id}"),
            ("DELETE", "/admin/chat-retention-policies/{id}"),
            ("GET", "/admin/chat-ediscovery/cases"),
            ("GET", "/admin/chat-ediscovery/export"),
            ("GET", "/admin/chat-ediscovery/holds"),
            ("POST", "/admin/chat-ediscovery/holds"),
            ("POST", "/admin/chat-ediscovery/holds/{id}/release"),
            ("POST", "/admin/chat-ediscovery/search"),
            ("GET", "/admin/chat-ediscovery/channels/{id}/messages"),
            ("GET", "/admin/chat-purge/preview"),
            ("GET", "/admin/chat-compliance/overview"),
        ]
        .iter()
        .any(|(m, p)| {
            method == *m && crate::routes::path_score(&format!("/api{p}"), r.uri().path()).is_some()
        })
    }
    fn admits_member(&self, h: hyper::HeaderMap, s: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_request(&exec, &keys, &issuer, &h, s)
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
        let database = self.database.clone();
        let store = self.store.clone();
        Box::pin(async move {
            let mut nonce = [0; 16];
            if getrandom::getrandom(&mut nonce).is_err() {
                let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), [0; 16]);
                return c.problem(503, "service unavailable", &id);
            }
            let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), nonce);
            let mount = r.uri().path().split('/').nth(1).unwrap_or("");
            if mount != "api" && crate::routes::unescape(mount) == b"api" {
                let mut reply = crate::jmap::reply::response(
                    "404 page not found\n".into(),
                    c.identity.proto,
                    id,
                );
                *reply.status_mut() = StatusCode::NOT_FOUND;
                reply.headers_mut().insert(
                    "content-type",
                    hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                return reply;
            }
            let decoded = setjoin_http_wire::query::path_text(r.uri().path());
            let path = decoded.strip_prefix("/api").unwrap_or(&decoded).to_owned();
            let verdict =
                crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::Member).await;
            let auth = match verdict {
                Ok(auth) => auth,
                Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
            };
            let ip = c.identity.client_ip.to_string();
            let Ok(user_principal) = factory.mint_user_from_authorized(&auth, &ip).await else {
                let mut reply = crate::chat::problem(500, "database error", "", &c, id);
                reply.headers_mut().remove("content-language");
                return reply;
            };
            let write = !matches!(r.method().as_str(), "GET" | "HEAD");
            let required: &[&str] = if path == "/admin/chat-ediscovery/export"
                || path == "/admin/chat-ediscovery/search"
                || path.starts_with("/admin/chat-ediscovery/channels/")
            {
                &["chat.ediscovery"]
            } else if write {
                &["chat.compliance_manage"]
            } else {
                &["chat.compliance_view", "chat.compliance_manage"]
            };
            let admin_opt = if auth.context().signed_admin() {
                factory.mint_admin_from_authorized(&auth, &ip).await.ok()
            } else {
                None
            };
            let admin = match require_chat_admin(admin_opt.as_ref(), required) {
                Ok(admin) => admin,
                Err(status) => {
                    let _ = setjoin_compliance::console_denied(
                        &factory,
                        &user_principal,
                        &path,
                        &required.join("|"),
                        nonce,
                    )
                    .await;
                    let mut reply = crate::chat::problem(status.as_u16(), "Forbidden", "", &c, id);
                    reply.headers_mut().remove("content-language");
                    return reply;
                }
            };
            let signed_non_admin = !auth.context().signed_admin();
            match exec
                .run_public_read_pipelined(
                    "SELECT COALESCE((SELECT enabled FROM feature_toggles WHERE key='feature.chat_compliance'),false)",
                    &[],
                )
                .await
            {
                Ok(v) if v.first().and_then(|r| r.try_get::<_, bool>(0).ok()) == Some(true) => {}
                Ok(_) | Err(_) => {
                    let mut reply = crate::chat::problem(404, "not found", "", &c, id);
                    reply.headers_mut().remove("content-language");
                    return reply;
                }
            }
            let language = crate::chat_channels::problem_language(r.headers());
            let run_oversight = |action: &'static str, data: &serde_json::Value| {
                let worker = worker.clone();
                let actor_id = admin.actor().get();
                let data_str = data.to_string();
                let ip = ip.clone();
                let admin = &admin;
                async move {
                    crate::mailboxes::worker_write_contract(
                        &worker,
                        admin,
                        &setjoin_compliance::sql::CHAT_COMMAND,
                        &[&actor_id, &signed_non_admin, &action, &data_str, &ip],
                        nonce,
                        setjoin_compliance::chat::parse_command_result,
                    )
                    .await
                }
            };
            let mut response = async {
                if path == "/admin/chat-ediscovery/export" {
                    let raw = crate::chat::query(&r, "caseId").unwrap_or_default();
                    if raw.is_empty() {
                        return crate::chat::problem(400, "caseId is required", &path, &c, id);
                    }
                    let Ok(case) = raw.parse::<i64>() else {
                        return crate::chat::problem(400, "invalid caseId", &path, &c, id);
                    };
                    let raw = crate::chat::query(&r, "channels").unwrap_or_default();
                    let mut channels = Vec::new();
                    for channel in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        let Ok(id_num) = channel.parse::<i64>() else {
                            return crate::chat::problem(400, "invalid channel id", &path, &c, id);
                        };
                        channels.push(id_num);
                    }
                    if channels.is_empty() {
                        return crate::chat::problem(400, "channels is required", &path, &c, id);
                    }
                    let include = crate::chat::query(&r, "includeAttachments").as_deref() == Some("1");
                let query = serde_json::json!({"channels":channels, "includeAttachments":include});
                    let result =
                        run_oversight("export", &serde_json::json!({"caseId":case,"query":query})).await;
                    if let setjoin_pg::CommandOutcome::Committed(v) = &result {
                        if v["status"] == 200 {
                            if let Some(begin) = v["raw"].as_str().and_then(|s| serde_json::from_str(s).ok()) {
                                let selection = crate::chat_compliance_export::Selection {
                                    head: r.method() == hyper::Method::HEAD,
                                    case,
                                    actor: auth.context().user_id(),
                                    query,
                                    begin,
                                };
                                return crate::chat_compliance_export::response(
                                    database, store, selection, &c, id,
                                )
                                .await;
                            }
                            return crate::chat::problem(500, "database error", &path, &c, id);
                        }
                    }
                    return command(result, &path, &c, id);
                }
                if path.starts_with("/admin/chat-ediscovery/channels/") {
                    let Some(channel) = path
                        .strip_prefix("/admin/chat-ediscovery/channels/")
                        .and_then(|s| s.strip_suffix("/messages"))
                        .and_then(|s| s.parse::<i64>().ok())
                    else {
                        return crate::chat::problem(400, "invalid channel id", &path, &c, id);
                    };
                    let case = crate::chat::query(&r, "caseId").unwrap_or_default();
                    if case.is_empty() {
                        return crate::chat::problem(400, "caseId is required", &path, &c, id);
                    }
                    let Ok(case) = case.parse::<i64>() else {
                        return crate::chat::problem(400, "invalid caseId", &path, &c, id);
                    };
                    let before = match optional_query(&r, "beforeId") {
                        Ok(v) => v,
                        Err(_) => return crate::chat::problem(400, "invalid beforeId", &path, &c, id),
                    };
                    let limit = match optional_query(&r, "limit") {
                        Ok(v) => v.unwrap_or(100),
                        Err(_) => return crate::chat::problem(400, "invalid limit", &path, &c, id),
                    };
                    let data =
                        serde_json::json!({"caseId":case,"channelId":channel,"beforeId":before,"limit":limit});
                    return command(run_oversight("read", &data).await, &path, &c, id);
                }
                if path == "/admin/chat-ediscovery/search" {
                    let Ok(search) = read_json_object(&mut r, BODY_LIMIT).await else {
                        return crate::chat::problem(400, "invalid JSON", &path, &c, id);
                    };
                    let data = match search_input(search) {
                        Ok(v) => v,
                        Err(detail) => return crate::chat::problem(400, detail, &path, &c, id),
                    };
                    return command(run_oversight("search", &data).await, &path, &c, id);
                }
                if r.method() == hyper::Method::POST && path == "/admin/chat-ediscovery/holds" {
                    let Ok(Hold {
                        case_id,
                        custodian_user_id,
                        channel_id,
                        reason,
                    }) = read_json_object(&mut r, BODY_LIMIT).await
                    else {
                        return crate::chat::problem(400, "invalid JSON", &path, &c, id);
                    };
                    let data = serde_json::json!({
                        "caseId":case_id,"custodianUserId":custodian_user_id,
                        "channelId":channel_id,"reason":reason
                    });
                    return command(run_oversight("hold", &data).await, &path, &c, id);
                }
                if r.method() == hyper::Method::POST
                    && path.starts_with("/admin/chat-ediscovery/holds/")
                    && path.ends_with("/release")
                {
                    let Some(hold) = path
                        .strip_prefix("/admin/chat-ediscovery/holds/")
                        .and_then(|s| s.strip_suffix("/release"))
                        .and_then(|s| s.parse::<i64>().ok())
                    else {
                        return crate::chat::problem(400, "invalid hold id", &path, &c, id);
                    };
                    let Ok(Release { reason }) = read_json_object(&mut r, BODY_LIMIT).await else {
                        return crate::chat::problem(400, "invalid JSON", &path, &c, id);
                    };
                    let data = serde_json::json!({"holdId":hold,"reason":reason});
                    return command(run_oversight("release", &data).await, &path, &c, id);
                }
                if write {
                    let action = match r.method().as_str() {
                        "PUT" => "update",
                        "DELETE" => "delete",
                        _ => "create",
                    };
                    let target = if action != "create" {
                        match path
                            .strip_prefix("/admin/chat-retention-policies/")
                            .and_then(|s| s.parse::<i64>().ok())
                        {
                            Some(n) => n,
                            None => return crate::chat::problem(400, "invalid policy id", &path, &c, id),
                        }
                    } else {
                        0
                    };
                    if action == "delete" {
                        let confirm = crate::chat::query(&r, "confirm").unwrap_or_default();
                        let result = setjoin_compliance::chat::policy(
                            &factory,
                            &user_principal,
                            &admin,
                            signed_non_admin,
                            action,
                            target,
                            &serde_json::json!({}),
                            &confirm,
                            &ip,
                            nonce,
                        )
                        .await;
                        return command(result, &path, &c, id);
                    }
                    let Ok(Policy {
                        name,
                        applies_to,
                        duration_days,
                        enabled,
                    }) = read_json_object(&mut r, BODY_LIMIT).await
                    else {
                        return crate::chat::problem(400, "invalid JSON", &path, &c, id);
                    };
                    if !matches!(applies_to.as_str(), "channel" | "dm" | "group_dm" | "all") {
                        return crate::chat::problem(
                            422,
                            "appliesTo must be one of channel, dm, group_dm, all",
                            &path,
                            &c,
                            id,
                        );
                    }
                    if duration_days <= 0 {
                        return crate::chat::problem(
                            422,
                            "durationDays must be a positive integer",
                            &path,
                            &c,
                            id,
                        );
                    }
                    if action == "create" && name.is_empty() {
                        return crate::chat::problem(422, "name is required", &path, &c, id);
                    }
                    let data = serde_json::json!({
                        "name":name,"appliesTo":applies_to,"durationDays":duration_days,"enabled":enabled
                    });
                    let result = setjoin_compliance::chat::policy(
                        &factory,
                        &user_principal,
                        &admin,
                        signed_non_admin,
                        action,
                        target,
                        &data,
                        "",
                        &ip,
                        nonce,
                    )
                    .await;
                    return command(result, &path, &c, id);
                }
                if path == "/admin/chat-ediscovery/holds" {
                    let value = crate::chat::query(&r, "caseId").unwrap_or_default();
                    if value.is_empty() {
                        return crate::chat::problem(400, "caseId is required", &path, &c, id);
                    }
                    let Ok(case) = value.parse::<i64>() else {
                        return crate::chat::problem(400, "invalid caseId", &path, &c, id);
                    };
                    let body = match setjoin_compliance::chat::holds(
                        &factory,
                        &user_principal,
                        &admin,
                        case,
                        &ip,
                        nonce,
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(_) => return crate::chat::problem(500, "database error", &path, &c, id),
                    };
                    return crate::compliance::json_response(200, body, &c, id);
                }
                if path == "/admin/chat-compliance/overview" {
                    let Ok(next) = next_purge() else {
                        return crate::chat::problem(500, "invalid purge time", &path, &c, id);
                    };
                    let next_rfc3339 = if next.offset().seconds() == 0 {
                        format!("{}Z", next.strftime("%Y-%m-%dT%H:%M:%S"))
                    } else {
                        next.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string()
                    };
                    let result = setjoin_compliance::chat::overview(&factory, &admin, &next_rfc3339).await;
                    return match result {
                        Ok(raw) => match crate::jmap::reply::compact_json(&raw) {
                            Some(raw) => crate::compliance::json_response(200, raw + "\n", &c, id),
                            None => crate::chat::problem(500, "database error", &path, &c, id),
                        },
                        Err(_) => crate::chat::problem(500, "database error", &path, &c, id),
                    };
                }
                let result = if path == "/admin/chat-purge/preview" {
                    setjoin_compliance::chat::preview(&factory, &admin).await
                } else if path == "/admin/chat-ediscovery/cases" {
                    setjoin_compliance::chat::cases(&factory, &admin).await
                } else {
                    setjoin_compliance::chat::policies(&factory, &admin).await
                };
                match result {
                    Ok(body) => crate::compliance::json_response(200, body, &c, id),
                    Err(_) => crate::chat::problem(500, "database error", &path, &c, id),
                }
            }
            .await;
            if let Some(header) = response.headers_mut().get_mut("content-language") {
                *header = language
                    .parse()
                    .unwrap_or_else(|_| hyper::header::HeaderValue::from_static("en"));
            }
            response
        })
    }
}

fn next_purge() -> Result<jiff::Zoned, jiff::Error> {
    let tz = jiff::tz::TimeZone::system();
    let now = jiff::Timestamp::now().to_zoned(tz.clone());
    let local = now.date().at(2, 50, 0, 0);
    let naive = jiff::tz::Offset::UTC.to_timestamp(local)?;
    // Recheck the offset at the candidate instant across time zone transitions.
    let candidate = tz.to_offset(naive).to_timestamp(local)?;
    let mut next = tz.to_offset(candidate).to_timestamp(local)?;
    if next <= now.timestamp() {
        next = next.checked_add(jiff::SignedDuration::from_hours(24))?;
    }
    Ok(next.to_zoned(tz))
}

fn command(
    result: setjoin_pg::CommandOutcome<serde_json::Value, setjoin_pg::StatementFailure>,
    path: &str,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    match result {
        setjoin_pg::CommandOutcome::Committed(v) => {
            let status = v["status"].as_u64().unwrap_or(500) as u16;
            if let Some(error) = v["error"].as_str() {
                return crate::chat::problem(status, error, path, c, id);
            }
            if status == 403 {
                let mut r = crate::chat::problem(403, "Forbidden", "", c, id);
                r.headers_mut().remove("content-language");
                return r;
            }
            if let Some(raw) = v["raw"].as_str() {
                return match crate::jmap::reply::compact_json(raw) {
                    Some(raw) => crate::compliance::json_response(
                        status,
                        setjoin_compliance::finish(raw),
                        c,
                        id,
                    ),
                    None => crate::chat::problem(500, "database error", path, c, id),
                };
            }
            if status == 204 {
                return setjoin_http_wire::response::no_content(c.identity.proto, &id);
            }
            crate::compliance::json_response(
                status,
                setjoin_compliance::finish(v["body"].to_string()),
                c,
                id,
            )
        }
        setjoin_pg::CommandOutcome::Unknown { .. } => crate::compliance::unknown(c, &id),
        setjoin_pg::CommandOutcome::RolledBack(error) => rejected(&error, path, c, id),
    }
}

fn rejected(
    error: &setjoin_pg::Rejection<setjoin_pg::StatementFailure>,
    path: &str,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    let code = match error {
        setjoin_pg::Rejection::Statement(e) | setjoin_pg::Rejection::Body(e) => {
            e.sqlstate.as_deref()
        }
        _ => None,
    };
    let Some(code) = code else {
        return crate::chat::problem(500, "database error", path, c, id);
    };
    let (status, detail, remediation) = match code {
        "BZ191" | "BZ195" | "BZ197" | "BZ210" => (
            422,
            "unprocessable",
            "Correct the requested operation using the documented runbook and retry.",
        ),
        "BZ192" | "BZ193" | "BZ198" => (
            409,
            "conflict",
            "Refresh current state, resolve the conflict, and retry.",
        ),
        "BZ194" => (
            403,
            "forbidden",
            "Complete the required authorization, approval, or recovery step before retrying.",
        ),
        _ => return crate::chat::problem(500, "database error", path, c, id),
    };
    let kind = format!(
        "https://setjoin.com/problems/reducer/{}",
        code.to_ascii_lowercase()
    );
    let body = crate::problem::Problem::new(status, detail)
        .kind(&kind)
        .instance(path)
        .remediation(remediation)
        .code(code)
        .retryable(false)
        .body();
    let mut response = crate::chat::problem(status, detail, path, c, id);
    crate::problem::set_body(&mut response, body);
    response
}

fn search_input(search: Search) -> Result<serde_json::Value, &'static str> {
    let terms = search.terms;
    if terms.trim().is_empty() {
        return Err("terms is required");
    }
    let mut query = serde_json::json!({"terms":terms});
    if let Some(ids) = search.channel_ids.filter(|ids| !ids.is_empty()) {
        query["channelIds"] = serde_json::json!(ids);
    }
    if let Some(author) = search.author_id {
        query["authorId"] = serde_json::json!(author);
    }
    for (key, value, detail) in [
        (
            "dateFrom",
            search.date_from,
            "invalid dateFrom (want RFC3339 or YYYY-MM-DD)",
        ),
        (
            "dateTo",
            search.date_to,
            "invalid dateTo (want RFC3339 or YYYY-MM-DD)",
        ),
    ] {
        if let Some(value) = value {
            let bare = value.len() == 10
                && value.as_bytes().get(4) == Some(&b'-')
                && value.as_bytes().get(7) == Some(&b'-')
                && value.parse::<jiff::civil::Date>().is_ok();
            if !rfc3339::is_strict(&value) && !bare {
                return Err(detail);
            }
            query[key] = serde_json::json!(value);
        }
    }
    Ok(
        serde_json::json!({"caseId":search.case_id,"query":query,"beforeId":search.before_id,"limit":search.limit.unwrap_or(50),"han":terms.chars().any(setjoin_contracts::han::contains)}),
    )
}

fn optional_query(r: &Request<Body>, key: &str) -> Result<Option<i64>, ()> {
    crate::chat::query(r, key)
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<i64>().map_err(|_| ()))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_conformance::fixture;
    use setjoin_conformance::harness::{request_tx, BoxError, Db};

    #[test]
    fn missing_chat_admin_is_forbidden() {
        for required in [
            &["chat.ediscovery"][..],
            &["chat.compliance_manage"],
            &["chat.compliance_view", "chat.compliance_manage"],
        ] {
            assert!(matches!(
                require_chat_admin(None, required),
                Err(StatusCode::FORBIDDEN)
            ));
        }
    }

    #[tokio::test]
    async fn domain_scoped_chat_admin_is_forbidden() -> Result<(), BoxError> {
        let Some(db) = Db::for_case("chat-compliance-scope") else {
            return Ok(());
        };
        let owner = db.connect().await?;
        let factory = request_tx(db.app_dsn(), 2)?;
        let account = fixture::account(&owner, "chat-scope").await?;
        let role = format!("chat-scope-{}", account.user);
        let principal: Result<AdminPrincipal, BoxError> = async {
            owner
                .execute(
                    "WITH role_group AS (
                         INSERT INTO admin_role_groups(name, permissions, domain_scope)
                         VALUES ($1, ARRAY['chat.ediscovery','chat.compliance_manage'], $2)
                         RETURNING id
                     )
                     INSERT INTO admin_role_assignments(role_group_id, user_id)
                     SELECT id, $3 FROM role_group",
                    &[&role, &account.domain, &account.user],
                )
                .await?;
            let auth = setjoin_authz::authorize_basic_member(
                factory.app_pool(),
                account.user,
                "chat-scope@example.test".into(),
            )
            .await
            .map_err(|_| "fixture member admission failed")?;
            Ok(factory.mint_admin_from_authorized(&auth, "").await?)
        }
        .await;
        owner
            .execute(
                "DELETE FROM admin_role_groups WHERE name = $1 AND domain_scope = $2",
                &[&role, &account.domain],
            )
            .await?;
        fixture::remove(&owner, &account).await?;

        let admin = principal?;
        assert_eq!(admin.enforced_domain_scope(), Some(account.domain));
        for permission in ["chat.ediscovery", "chat.compliance_manage"] {
            assert!(admin.has_permission(permission));
            assert_eq!(
                require_chat_admin(Some(&admin), &[permission]),
                Err(StatusCode::FORBIDDEN)
            );
        }
        Ok(())
    }
}
