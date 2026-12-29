//! #275 Drive sub-router B. Transport translation; reducers own decisions.
#![forbid(unsafe_code)]
use super::*;
use setjoin_pg::StatementFailure;
pub(super) fn matches(r: &Request<Body>) -> bool {
    super::content::matches(r)
        || simple_match(r)
        || (r.method() == hyper::Method::POST
            && crate::routes::path_score("/api/drive/files/{id}/branches", r.uri().path())
                .is_some())
        || matches!(r.method().as_str(), "GET" | "HEAD")
            && ["/api/drive/spaces/{id}/activity", "/api/drive/search"]
                .iter()
                .any(|p| crate::routes::path_score(p, r.uri().path()).is_some())
}
pub(super) async fn handle<K: KeySource + 'static>(
    mut r: Request<Body>,
    c: RequestContext,
    exec: AppPool,
    worker: WorkerPool,
    factory: setjoin_authz::principals::TxFactory,
    keys: Arc<K>,
    issuer: String,
    store: Option<Arc<crate::blob_store::S3Store>>,
) -> Response<Body> {
    let scope = if *r.method() == hyper::Method::GET
        && crate::routes::path_score("/api/drive/versions/{id}/content", r.uri().path()).is_some()
    {
        crate::deny::Scope::DriveUser
    } else {
        crate::deny::Scope::Drive
    };
    let verdict = crate::deny::admit(&exec, &keys, &issuer, &r, scope).await;
    let auth = match verdict {
        Ok(auth) => auth,
        Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
    };
    let Some(random) = crate::jmap::random() else {
        let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), [0; 16]);
        return problem(503, "service unavailable", None, &c, id);
    };
    let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), random);
    let path = setjoin_http_wire::query::path_text(r.uri().path())
        .strip_prefix("/api")
        .unwrap_or("")
        .to_owned();
    match setjoin_drive::feature_enabled(&factory, "feature.drive").await {
        Ok(true) => {}
        Ok(false) | Err(_) => return problem(404, "not found", None, &c, id),
    }
    let client_ip = c.identity.client_ip.to_string();
    let Ok(user) = factory.mint_user_from_authorized(&auth, &client_ip).await else {
        return problem(500, "database error", None, &c, id);
    };
    if super::content::matches(&r) {
        return super::content::serve(r, &path, factory, user, store, random, c, id).await;
    }
    if simple_match(&r) {
        return simple(r, &path, &factory, &worker, store, &user, random, &c, id).await;
    }
    if r.method() == hyper::Method::POST {
        let node = match path_value(&r, 4).parse::<i64>() {
            Ok(v) => v,
            Err(_) => return problem(400, "invalid file id", Some(&path), &c, id),
        };
        let body = match structured_body(
            &mut r,
            &[("name", false), ("fromVersionId", true)],
            16 << 10,
            false,
        )
        .await
        {
            Ok(v) => v,
            Err(_) => return problem(400, "invalid JSON", Some(&path), &c, id),
        };
        return command_response(
            setjoin_drive::part_b::create_branch(&factory, &user, node, &body, random).await,
            201,
            &path,
            &c,
            id,
        );
    }
    if path == "/drive/search" {
        return search(&r, &path, &factory, &user, &c, id).await;
    }
    let value = path_value(&r, 4);
    let Ok(space) = value.parse::<i64>() else {
        return problem(400, "invalid space id", Some(&path), &c, id);
    };
    let optional = |key: &str| -> Result<Option<i64>, Response<Body>> {
        match query(&r, key).filter(|s| !s.is_empty()) {
            Some(s) => s
                .parse()
                .map(Some)
                .map_err(|_| problem(400, &format!("invalid {key}"), Some(&path), &c, id.clone())),
            None => Ok(None),
        }
    };
    let node = match optional("node") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let before = match optional("beforeId") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let max = match optional("max") {
        Ok(v) => v,
        Err(r) => return r,
    };
    match setjoin_drive::part_b::activity(&factory, &user, space, node, max, before).await {
        Ok(v) => crate::jmap::reply::response(v.to_string(), c.identity.proto, id),
        Err(e) => reducer_problem(&e, &path, &c, id),
    }
}
pub(super) fn reducer_problem(
    e: &StatementFailure,
    path: &str,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    if e.sqlstate.as_deref() == Some("D403") {
        let mut r = problem(403, &e.message, Some(path), c, id);
        let text = crate::problem::Problem::new(403, &e.message)
            .kind("https://setjoin.com/errors/forbidden")
            .instance(path)
            .body();
        crate::problem::set_body(&mut r, text);
        return r;
    }
    if e.sqlstate.as_deref() == Some("D404") {
        return problem(404, "file not found", Some(path), c, id);
    }
    drive_problem(e.sqlstate.as_deref(), e.hint.as_deref(), path, c, id)
}

pub(super) fn drive_problem(
    code: Option<&str>,
    hint: Option<&str>,
    path: &str,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    let (status, detail, slug) = match code {
        Some("BZ139") => (404, "notFound", "not-found"),
        Some("BZ140") => (403, "forbidden", "forbidden"),
        Some("BZ141") => (422, "unprocessable", "invalid-arguments"),
        Some("BZ142") => (409, "conflict", "no-downgrade"),
        Some("BZ143") => (409, "conflict", "cross-space"),
        Some("BZ144") => (422, "unprocessable", "chunk-not-proven"),
        Some("BZ145") => (409, "conflict", "immutable"),
        Some("BZ146") => (409, "conflict", "invalid-grant"),
        Some("BZ147") => (409, "conflict", "duplicate-name"),
        Some("BZ148") => (413, "overQuota", "quota-exceeded"),
        Some("BZ149") => (423, "conflict", "locked"),
        Some("BZ150") => (409, "conflict", "branch-error"),
        Some("BZ175") => (403, "forbidden", "immutable-record"),
        Some("BZ260") => (409, "conflict", "name-unavailable"),
        Some("BZ321") => (404, "notFound", "office-not-found"),
        Some("BZ322") => (400, "invalidArguments", "office-invalid-arguments"),
        Some("BZ323") => (403, "forbidden", "office-forbidden"),
        Some("BZ324") => (409, "stateMismatch", "office-session-stale"),
        Some("BZ325") => (409, "conflict", "office-lock-conflict"),
        Some("BZ326") => (409, "stateMismatch", "office-replay-conflict"),
        Some("BZ327") => (409, "conflict", "office-provider-unavailable"),
        Some("BZ215") => (403, "forbidden", ""),
        _ => (500, "request failed", ""),
    };
    let mut r = problem(status, detail, Some(path), c, id);
    if !slug.is_empty() {
        let kind = format!("https://setjoin.com/problems/drive/{slug}");
        let mut p = crate::problem::Problem::new(status, detail)
            .kind(&kind)
            .instance(path);
        if let Some(code) = code {
            p = p.code(code);
        }
        if code == Some("BZ149") {
            if let Some(holder) = hint
                .and_then(|h| serde_json::from_str::<Value>(h).ok())
                .and_then(|v| v["holderId"].as_i64())
            {
                p = p.holder_id(holder);
            }
        }
        crate::problem::set_body(&mut r, p.body());
    }
    r
}

async fn search(
    r: &Request<Body>,
    path: &str,
    factory: &setjoin_authz::principals::TxFactory,
    user: &setjoin_authz::principals::UserPrincipal,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    let optional = |key: &str| -> Result<Option<i64>, Response<Body>> {
        match query(r, key).filter(|s| !s.is_empty()) {
            Some(s) => s
                .parse()
                .map(Some)
                .map_err(|_| problem(400, &format!("invalid {key}"), Some(path), c, id.clone())),
            None => Ok(None),
        }
    };
    let space = match optional("space") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let max = match optional("max") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let q = query(r, "q").unwrap_or_default();
    if let Some(facade) = r
        .extensions()
        .get::<Arc<crate::search_facade::GatewaySearchFacade>>()
    {
        if let Some(v) = facade
            .try_drive_search_actor(user.user(), space, &q, max)
            .await
        {
            return crate::jmap::reply::response(
                json!({"items":v}).to_string() + "\n",
                c.identity.proto,
                id,
            );
        }
    }
    match setjoin_drive::part_b::search(factory, user, space, &q, max).await {
        Ok(v) => crate::jmap::reply::response(
            json!({"items":v}).to_string() + "\n",
            c.identity.proto,
            id,
        ),
        Err(e) => reducer_problem(&e, path, c, id),
    }
}

async fn structured_body(
    r: &mut Request<Body>,
    fields: &[(&str, bool)],
    limit: usize,
    allow_empty: bool,
) -> Result<Value, ()> {
    let bytes = setjoin_http_wire::input::read_body(r, limit)
        .await
        .map_err(|_| ())?;
    if allow_empty
        && bytes
            .iter()
            .all(|b| matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
    {
        return Ok(json!({}));
    }
    structured_decode(&bytes, fields)
}
pub(super) fn command_response(
    out: setjoin_pg::CommandOutcome<Value, StatementFailure>,
    status: u16,
    path: &str,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    match out {
        setjoin_pg::CommandOutcome::Committed(v) => {
            if status == 204 {
                return empty(204, c, id);
            }
            let mut r = crate::jmap::reply::response(v.to_string() + "\n", c.identity.proto, id);
            *r.status_mut() = hyper::StatusCode::from_u16(status)
                .unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
            r
        }
        setjoin_pg::CommandOutcome::Unknown { .. } => unknown(c, id),
        setjoin_pg::CommandOutcome::RolledBack(e) => {
            let f = match e {
                setjoin_pg::Rejection::Statement(e) | setjoin_pg::Rejection::Body(e) => e,
                _ => StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: String::new(),
                },
            };
            reducer_problem(&f, path, c, id)
        }
    }
}

struct Simple {
    name: &'static str,
    method: &'static str,
    path: &'static str,
    detail: &'static str,
    fields: &'static [(&'static str, bool)],
    status: u16,
}
const SIMPLE: &[Simple] = &[
    Simple {
        name: "list_versions",
        method: "GET",
        path: "/api/drive/files/{id}/versions",
        detail: "invalid node id",
        fields: &[],
        status: 200,
    },
    Simple {
        name: "list_branches",
        method: "GET",
        path: "/api/drive/files/{id}/branches",
        detail: "invalid file id",
        fields: &[],
        status: 200,
    },
    Simple {
        name: "set_delete_protection",
        method: "POST",
        path: "/api/drive/versions/{id}/delete-protection",
        detail: "invalid version id",
        fields: &[],
        status: 200,
    },
    Simple {
        name: "set_label",
        method: "POST",
        path: "/api/drive/versions/{id}/labels",
        detail: "invalid version id",
        fields: &[("label", false)],
        status: 204,
    },
    Simple {
        name: "remove_label",
        method: "DELETE",
        path: "/api/drive/versions/{id}/labels/{label}",
        detail: "invalid version id",
        fields: &[],
        status: 204,
    },
    Simple {
        name: "resolve_branch",
        method: "POST",
        path: "/api/drive/branches/{id}/resolve",
        detail: "invalid branch id",
        fields: &[("verb", false), ("newName", false)],
        status: 200,
    },
    Simple {
        name: "audit_actions",
        method: "GET",
        path: "/api/drive/audit-actions",
        detail: "",
        fields: &[],
        status: 200,
    },
    Simple {
        name: "create_alarm",
        method: "POST",
        path: "/api/drive/audit-alarms",
        detail: "",
        fields: &[
            ("spaceId", true),
            ("actionPattern", false),
            ("threshold", true),
            ("windowMinutes", true),
        ],
        status: 201,
    },
    Simple {
        name: "delete_alarm",
        method: "DELETE",
        path: "/api/drive/audit-alarms/{id}",
        detail: "invalid alarm id",
        fields: &[],
        status: 204,
    },
    Simple {
        name: "patch_branch",
        method: "PATCH",
        path: "/api/drive/branches/{id}",
        detail: "invalid branch id",
        fields: &[("name", false)],
        status: 204,
    },
    Simple {
        name: "update_alarm",
        method: "PATCH",
        path: "/api/drive/audit-alarms/{id}",
        detail: "invalid alarm id",
        fields: &[("threshold", true)],
        status: 204,
    },
    Simple {
        name: "list_alarms",
        method: "GET",
        path: "/api/drive/audit-alarms",
        detail: "",
        fields: &[],
        status: 200,
    },
    Simple {
        name: "verify_audit",
        method: "GET",
        path: "/api/drive/spaces/{id}/audit/verify",
        detail: "invalid space id",
        fields: &[],
        status: 200,
    },
    Simple {
        name: "trash",
        method: "GET",
        path: "/api/drive/spaces/{id}/trash",
        detail: "invalid space id",
        fields: &[],
        status: 200,
    },
    Simple {
        name: "purge_restore",
        method: "POST",
        path: "/api/drive/nodes/{id}/purge-restore",
        detail: "invalid node id",
        fields: &[],
        status: 204,
    },
    Simple {
        name: "office_choices",
        method: "GET",
        path: "/api/drive/files/{id}/office/choices",
        detail: "invalid file id",
        fields: &[],
        status: 200,
    },
    Simple {
        name: "office_local_open",
        method: "POST",
        path: "/api/drive/files/{id}/office/local-open",
        detail: "invalid file id",
        fields: &[("appId", false), ("deviceId", false)],
        status: 200,
    },
    Simple {
        name: "office_revoke",
        method: "DELETE",
        path: "/api/drive/files/{id}/office/launches/{launchId}",
        detail: "invalid file id",
        fields: &[],
        status: 200,
    },
    Simple {
        name: "history",
        method: "GET",
        path: "/api/drive/files/{id}/history",
        detail: "invalid file id",
        fields: &[],
        status: 200,
    },
    Simple {
        name: "audit",
        method: "GET",
        path: "/api/drive/audit",
        detail: "",
        fields: &[],
        status: 200,
    },
    Simple {
        name: "put_version",
        method: "POST",
        path: "/api/drive/files/{id}/versions",
        detail: "invalid node id",
        fields: &[
            ("contentSha256", false),
            ("size", true),
            ("contentType", false),
            ("baseVersionId", true),
            ("manifest", false),
            ("note", false),
            ("deviceLabel", false),
            ("branchId", true),
        ],
        status: 201,
    },
    Simple {
        name: "restore_version",
        method: "POST",
        path: "/api/drive/files/{id}/versions/{versionId}/restore",
        detail: "invalid node id",
        fields: &[
            ("baseVersionId", true),
            ("note", false),
            ("deviceLabel", false),
            ("branchId", true),
        ],
        status: 201,
    },
    Simple {
        name: "office_launch",
        method: "POST",
        path: "/api/drive/files/{id}/office/launches",
        detail: "invalid file id",
        fields: &[
            ("baseVersionId", true),
            ("providerId", false),
            ("deviceId", false),
            ("cohortKey", false),
        ],
        status: 201,
    },
    Simple {
        name: "request_export",
        method: "POST",
        path: "/api/drive/export",
        detail: "",
        fields: &[("versionId", true), ("action", false), ("ttlMinutes", true)],
        status: 200,
    },
    // SIMPLE ROUTES
];
fn simple_spec(r: &Request<Body>) -> Option<&'static Simple> {
    SIMPLE.iter().find(|s| {
        (r.method().as_str() == s.method
            || (r.method() == hyper::Method::HEAD && s.method == "GET"))
            && crate::routes::path_score(s.path, r.uri().path()).is_some()
    })
}

fn protection_flag(Fields(fields): Fields) -> Option<bool> {
    match fields.as_slice() {
        [(key, raw)] if key == "deleteProtected" => serde_json::from_str(raw.get()).ok(),
        _ => None,
    }
}

fn simple_match(r: &Request<Body>) -> bool {
    simple_spec(r).is_some()
}
#[allow(clippy::too_many_arguments)]
async fn simple(
    mut r: Request<Body>,
    path: &str,
    factory: &setjoin_authz::principals::TxFactory,
    worker: &WorkerPool,
    store: Option<Arc<crate::blob_store::S3Store>>,
    user: &setjoin_authz::principals::UserPrincipal,
    operation: [u8; 16],
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    let Some(spec) = simple_spec(&r) else {
        return problem(404, "not found", None, c, id);
    };
    let gate = match spec.name {
        "office_choices" => Some(("feature.office_editing", Some("feature.office_local_open"))),
        "office_local_open" => Some(("feature.office_local_open", None)),
        "office_launch" | "office_revoke" => Some(("feature.office_editing", None)),
        _ => None,
    };
    if let Some((key, alternate)) = gate {
        match setjoin_drive::feature_any_enabled(factory, key, alternate).await {
            Ok(true) => {}
            Ok(false) | Err(_) => return problem(404, "not found", None, c, id),
        }
    }
    let target = if spec.detail.is_empty() {
        0
    } else {
        let value = path_value(&r, 4);
        match value.parse::<i64>() {
            Ok(v) => v,
            Err(_) => return problem(400, spec.detail, Some(path), c, id),
        }
    };
    if spec.name == "set_delete_protection" {
        let Some(protected) = setjoin_http_wire::input::read_json_body(&mut r, 16 << 10)
            .await
            .ok()
            .and_then(protection_flag)
        else {
            return problem(400, "deleteProtected boolean required", Some(path), c, id);
        };
        let outcome = setjoin_drive::part_b::set_version_delete_protection(
            factory, user, target, protected, operation,
        )
        .await;
        return command_response(outcome, spec.status, path, c, id);
    }
    if spec.name == "trash" && query(&r, "tier").as_deref() != Some("2") {
        return problem(
            400,
            "tier=2 required (tier-1 member trash is GET .../tree?deleted=1)",
            Some(path),
            c,
            id,
        );
    }
    if spec.name == "remove_label"
        && std::str::from_utf8(&crate::routes::unescape(
            r.uri().path().rsplit('/').next().unwrap_or(""),
        ))
        .is_err()
    {
        return problem(500, "request failed", Some(path), c, id);
    }
    let restore_source = if spec.name == "restore_version" {
        let raw = r.uri().path().split('/').nth(6).unwrap_or("");
        let raw = setjoin_http_wire::query::path_text(raw);
        let source = match raw.parse::<i64>() {
            Ok(v) => v,
            Err(_) => return problem(400, "invalid version id", Some(path), c, id),
        };
        Some(source)
    } else {
        None
    };
    let mut body = if spec.name == "update_alarm" {
        match alarm_patch_body(&mut r).await {
            Ok(v) => v,
            Err(_) => return problem(400, "invalid JSON", Some(path), c, id),
        }
    } else if spec.name == "patch_branch" {
        match branch_patch_body(&mut r).await {
            Ok(v) => v,
            Err(PatchError::Json) => return problem(400, "invalid JSON", Some(path), c, id),
            Err(PatchError::Field) => {
                return problem(400, "invalid patch field", Some(path), c, id)
            }
            Err(PatchError::Choice) => {
                return input_problem(
                    422,
                    "exactly one of name or status is required",
                    "invalid-arguments",
                    "BZ141",
                    path,
                    c,
                    id,
                )
            }
        }
    } else if spec.name == "purge_restore" {
        json!({})
    } else if matches!(spec.method, "POST" | "PATCH") {
        match structured_body(
            &mut r,
            spec.fields,
            if spec.name == "put_version" {
                1 << 20
            } else if spec.name == "request_export" {
                1 << 10
            } else if spec.name.starts_with("office_") {
                32 << 10
            } else {
                16 << 10
            },
            spec.name == "restore_version",
        )
        .await
        {
            Ok(v) => v,
            Err(_) => {
                return problem(
                    400,
                    "invalid JSON",
                    if spec.name == "office_local_open" {
                        None
                    } else {
                        Some(path)
                    },
                    c,
                    id,
                )
            }
        }
    } else {
        json!({"label":setjoin_http_wire::query::path_text(r.uri().path().rsplit('/').next().unwrap_or("")),"space":query(&r,"space"),"all":query(&r,"all").as_deref()==Some("1")})
    };
    if spec.name == "history" {
        let limit = match query(&r, "limit").filter(|s| !s.is_empty()) {
            None => 100,
            Some(raw) => match raw.parse::<i64>() {
                Ok(v) if (1..=100).contains(&v) => v,
                _ => {
                    return input_problem(
                        422,
                        "limit must be between 1 and 100",
                        "invalid-arguments",
                        "BZ141",
                        path,
                        c,
                        id,
                    )
                }
            },
        };
        body["limit"] = json!(limit);
        if let Some(raw) = query(&r, "cursor").filter(|s| !s.is_empty()) {
            let Some(cursor) = history_cursor(&raw) else {
                return input_problem(
                    400,
                    "history cursor is invalid or expired",
                    "invalid-cursor",
                    "BZ141",
                    path,
                    c,
                    id,
                );
            };
            if let Some(obj) = cursor.as_object() {
                for (k, v) in obj {
                    body[k] = v.clone();
                }
            }
        }
    }
    if let Some(source) = restore_source {
        body["sourceVersionId"] = json!(source);
    }
    if spec.name == "office_revoke" {
        let raw =
            setjoin_http_wire::query::path_text(r.uri().path().rsplit('/').next().unwrap_or(""));
        let Some(uuid) = launch_uuid(&raw) else {
            return problem(400, "invalid launch id", None, c, id);
        };
        body["label"] = json!(uuid);
    }
    if spec.name == "office_choices" {
        body["platform"] = json!(query(&r, "platform")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "web".into()));
    }
    if spec.name == "audit" {
        let Some(space) = query(&r, "space").and_then(|v| v.parse::<i64>().ok()) else {
            return problem(400, "space is required", Some(path), c, id);
        };
        body["space"] = json!(space);
        for key in ["actor", "beforeId"] {
            let value = match query(&r, key).filter(|v| !v.is_empty()) {
                Some(v) => match v.parse::<i64>() {
                    Ok(n) => Some(n),
                    Err(_) => return problem(400, &format!("invalid {key}"), Some(path), c, id),
                },
                None => None,
            };
            body[key] = json!(value);
        }
        for key in ["action", "q"] {
            body[key] = json!(query(&r, key).filter(|v| !v.is_empty()));
        }
        for key in ["from", "to"] {
            let value = query(&r, key).filter(|v| !v.is_empty());
            if value
                .as_deref()
                .is_some_and(|v| v.parse::<jiff::Timestamp>().is_err())
            {
                return problem(400, &format!("invalid {key}"), Some(path), c, id);
            }
            body[key] = json!(value);
        }
        let max = match query(&r, "max").filter(|v| !v.is_empty()) {
            Some(v) => match v.parse::<i64>() {
                Ok(n) => Some(n),
                Err(_) => return problem(400, "invalid max", Some(path), c, id),
            },
            None => None,
        };
        body["max"] = json!(max);
    }
    if spec.name == "audit" && query(&r, "format").as_deref() == Some("csv") {
        return audit_csv(factory.clone(), user.clone(), body, c, id);
    }
    let secret = if matches!(spec.name, "office_launch" | "request_export") {
        use base64::Engine;
        use sha2::Digest;
        let mut bytes = [0; 32];
        if getrandom::getrandom(&mut bytes).is_err() {
            return problem(500, "token mint failed", None, c, id);
        }
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        body["tokenHash"] = json!(format!("{:x}", sha2::Sha256::digest(token.as_bytes())));
        if spec.name == "office_launch"
            && body["cohortKey"].as_str().unwrap_or("").trim().is_empty()
        {
            body["cohortKey"] = json!(format!("file-{}", path.split('/').nth(3).unwrap_or("")));
        }
        Some(token)
    } else {
        None
    };
    if spec.method == "GET" {
        match setjoin_drive::part_b::simple_read(factory, user, spec.name, target, &body).await {
            Ok(mut v) => {
                if spec.name == "history" {
                    let next = v
                        .as_object_mut()
                        .and_then(|o| o.remove("next"))
                        .unwrap_or(Value::Null);
                    v["nextCursor"] = if v["hasMore"] == true && !next.is_null() {
                        json!(sign_history_cursor(&next))
                    } else {
                        Value::Null
                    };
                }
                crate::jmap::reply::response(v.to_string() + "\n", c.identity.proto, id)
            }
            Err(e) => reducer_problem(&e, path, c, id),
        }
    } else {
        let mut outcome = if spec.name == "restore_version" {
            setjoin_drive::part_b::restore_version(
                factory,
                user,
                target,
                &body,
                operation,
                &RestoreObjects(store.as_deref()),
            )
            .await
        } else {
            setjoin_drive::part_b::simple_write(factory, user, spec.name, target, &body, operation)
                .await
        };
        if let setjoin_pg::CommandOutcome::Committed(ref mut value) = outcome {
            if matches!(spec.name, "put_version" | "restore_version") {
                // On replay the request manifest may have nothing in common
                // with the previously accepted content.
                let pending = apply_worm(
                    factory,
                    worker,
                    store.as_deref(),
                    user,
                    target,
                    value["versionId"].as_i64(),
                )
                .await;
                value["wormPending"] = json!(pending);
            }
        }
        if let (Some(token), setjoin_pg::CommandOutcome::Committed(ref mut v)) =
            (secret, &mut outcome)
        {
            if spec.name == "office_launch" {
                v["accessToken"] = json!(token);
                let wopi = format!(
                    "{}/api/office/wopi/files/{}",
                    v["wopiPublicBaseUrl"]
                        .as_str()
                        .unwrap_or("")
                        .trim_end_matches('/'),
                    path.split('/').nth(3).unwrap_or("")
                );
                let Some(editor) = editor_url(
                    v["editorUrl"].as_str().unwrap_or(""),
                    v["testTransport"] == true,
                    &wopi,
                ) else {
                    return problem(409, "Office provider launch URL is invalid", None, c, id);
                };
                v["editorUrl"] = json!(editor);
                v["wopiSrc"] = json!(wopi);
                if let Some(obj) = v.as_object_mut() {
                    obj.remove("wopiPublicBaseUrl");
                }
            } else {
                v["token"] = json!(token);
            }
        }
        command_response(outcome, spec.status, path, c, id)
    }
}

fn structured_decode(bytes: &[u8], known: &[(&str, bool)]) -> Result<Value, ()> {
    let Fields(fields) = setjoin_http_wire::input::parse_json::<Fields>(bytes).map_err(|_| ())?;
    let mut out = serde_json::Map::new();
    for (key, raw) in fields {
        if let Some((name, integer)) = known.iter().find(|(name, _)| **name == key) {
            if *name == "manifest" {
                out.insert("manifestRaw".into(), json!(raw.get()));
                continue;
            }
            if raw.get() == "null" {
                continue;
            }
            let value = if *integer {
                json!(serde_json::from_str::<i64>(raw.get()).map_err(|_| ())?)
            } else {
                json!(serde_json::from_str::<String>(raw.get()).map_err(|_| ())?)
            };
            out.insert((*name).into(), value);
        } else {
            return Err(());
        }
    }
    Ok(Value::Object(out))
}
fn editor_url(raw: &str, test: bool, wopi: &str) -> Option<String> {
    if wopi.contains(['?', '#']) {
        return None;
    }
    fn escapes(raw: &str) -> bool {
        let bytes = raw.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if i + 2 >= bytes.len()
                    || !bytes[i + 1].is_ascii_hexdigit()
                    || !bytes[i + 2].is_ascii_hexdigit()
                {
                    return false;
                }
                i += 3;
            } else {
                i += 1;
            }
        }
        true
    }
    let (prefix, fragment) = raw
        .split_once('#')
        .map_or((raw, None), |(a, b)| (a, Some(b)));
    if !escapes(prefix.split('?').next().unwrap_or("")) || fragment.is_some_and(|v| !escapes(v)) {
        return None;
    }
    let scheme = raw.split_once(':')?.0;
    let parsed = reqwest::Url::parse(raw).ok()?;
    if scheme != "https" && !(test && scheme == "http" && parsed.host_str() == Some("127.0.0.1")) {
        return None;
    }
    let (prefix, fragment) = raw
        .split_once('#')
        .map_or((raw, None), |(a, b)| (a, Some(b)));
    let (base, query) = prefix.split_once('?').unwrap_or((prefix, ""));
    let mut pairs: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for item in query.split('&') {
        if item.is_empty() || item.contains(';') {
            continue;
        }
        let (k, v) = item.split_once('=').unwrap_or((item, ""));
        if let (Some(k), Some(v)) = (decode_query(k), decode_query(v)) {
            pairs.entry(k).or_default().push(v)
        }
    }
    pairs.insert("WOPISrc".into(), vec![wopi.into()]);
    let encode = |raw: &str| {
        let mut out = String::new();
        for byte in raw.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(byte as char)
                }
                b' ' => out.push('+'),
                _ => out.push_str(&format!("%{byte:02X}")),
            }
        }
        out
    };
    let encoded = pairs
        .into_iter()
        .flat_map(|(k, vs)| vs.into_iter().map(move |v| (k.clone(), v)))
        .map(|(k, v)| format!("{}={}", encode(&k), encode(&v)))
        .collect::<Vec<_>>()
        .join("&");
    Some(format!(
        "{base}?{encoded}{}",
        fragment.map(|f| format!("#{f}")).unwrap_or_default()
    ))
}

enum PatchError {
    Json,
    Choice,
    Field,
}
async fn branch_patch_body(r: &mut Request<Body>) -> Result<Value, PatchError> {
    let Fields(fields) = setjoin_http_wire::input::read_json_body(r, 16 << 10)
        .await
        .map_err(|_| PatchError::Json)?;
    let fields: std::collections::BTreeMap<_, _> = fields.into_iter().collect();
    let name = fields.contains_key("name");
    if name == fields.contains_key("status") {
        return Err(PatchError::Choice);
    }
    if fields.len() != 1 {
        return Err(PatchError::Json);
    }
    let key = if name { "name" } else { "status" };
    let raw = fields[key].get();
    let value = if raw == "null" {
        String::new()
    } else {
        serde_json::from_str::<String>(raw).map_err(|_| PatchError::Field)?
    };
    let mut out = json!({});
    out[key] = json!(value);
    Ok(out)
}
fn input_problem(
    status: u16,
    detail: &str,
    slug: &str,
    code: &str,
    path: &str,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    let mut r = problem(status, detail, Some(path), c, id);
    let kind = format!("https://setjoin.com/problems/drive/{slug}");
    let text = crate::problem::Problem::new(status, detail)
        .kind(&kind)
        .instance(path)
        .code(code)
        .body();
    crate::problem::set_body(&mut r, text);
    r
}

async fn alarm_patch_body(r: &mut Request<Body>) -> Result<Value, ()> {
    let bytes = setjoin_http_wire::input::read_body(r, 16 << 10)
        .await
        .map_err(|_| ())?;
    let Fields(fields) = setjoin_http_wire::input::parse_json::<Fields>(&bytes).map_err(|_| ())?;
    if fields.iter().any(|(key, _)| {
        !matches!(
            key.as_str(),
            "spaceId" | "threshold" | "enabled" | "windowMinutes" | "actionPattern"
        )
    }) {
        return Err(());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| ())?;
    Ok(json!({"_rawPatch":text}))
}

use setjoin_contracts::ids::parse_uuid as launch_uuid;

static HISTORY_KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
fn history_key() -> ring::hmac::Key {
    let bytes = HISTORY_KEY.get_or_init(|| {
        let mut bytes = [0; 32];
        getrandom::getrandom(&mut bytes).expect("initialize process-local history cursor key");
        bytes
    });
    ring::hmac::Key::new(ring::hmac::HMAC_SHA256, bytes)
}
fn history_cursor(raw: &str) -> Option<Value> {
    use base64::Engine;
    let mut parts = raw.split('.');
    let decode = |s: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.replace(['\r', '\n'], ""))
    };
    let payload = decode(parts.next()?).ok()?;
    let signature = decode(parts.next()?).ok()?;
    if parts.next().is_some() || ring::hmac::verify(&history_key(), &payload, &signature).is_err() {
        return None;
    }
    let fields = decode_body(
        &payload,
        &[
            ("occurredAt", false),
            ("sourceRank", true),
            ("sourceId", true),
        ],
    )
    .ok()?;
    let at = fields["occurredAt"].as_str()?;
    at.parse::<jiff::Timestamp>().ok()?;
    let rank = fields["sourceRank"].as_i64().unwrap_or(0);
    let id = fields["sourceId"].as_i64()?;
    if rank < 0 || id < 1 {
        return None;
    }
    Some(json!({"beforeAt":at,"beforeRank":rank,"beforeId":id}))
}
fn sign_history_cursor(next: &Value) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B, Engine};
    let payload = format!(
        "{{\"occurredAt\":{},\"sourceRank\":{},\"sourceId\":{}}}",
        serde_json::to_string(&next["occurredAt"]).unwrap_or_else(|_| "null".to_owned()),
        next["sourceRank"],
        next["sourceId"]
    );
    format!(
        "{}.{}",
        B.encode(payload.as_bytes()),
        B.encode(ring::hmac::sign(&history_key(), payload.as_bytes()).as_ref())
    )
}

fn path_value(r: &Request<Body>, index: usize) -> String {
    setjoin_http_wire::query::path_text(r.uri().path().split('/').nth(index).unwrap_or(""))
}

fn audit_csv(
    factory: setjoin_authz::principals::TxFactory,
    user: setjoin_authz::principals::UserPrincipal,
    mut body: Value,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    let Some(space) = body["space"].as_i64() else {
        return problem(400, "invalid space", None, c, id);
    };
    body["max"] = json!(1000);
    let mut response = crate::jmap::reply::response(String::new(), c.identity.proto, id);
    response.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    if let Ok(cd) = format!(
        "attachment; filename=drive-audit-{space}-{}.csv",
        jiff::Timestamp::now()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y%m%d")
    )
    .parse()
    {
        response.headers_mut().insert("content-disposition", cd);
    }
    let pages = futures_util::stream::unfold(
        (factory, user, body, 0usize, false, false),
        |mut state| async move {
            if state.5 {
                return None;
            }
            if !state.4 {
                state.4 = true;
                return Some((
                    Ok(hyper::body::Frame::data(bytes::Bytes::from_static(
                        b"ID,Timestamp,User,IP,Action,Target Type,Target ID,Notes\n",
                    ))),
                    state,
                ));
            }
            let page =
                match setjoin_drive::part_b::simple_read(&state.0, &state.1, "audit", 0, &state.2)
                    .await
                {
                    Ok(v) => v,
                    Err(_) => return None,
                };
            let items = page["items"].as_array()?;
            if items.is_empty() {
                return None;
            }
            let mut output = String::new();
            for item in items {
                let text = |key: &str| item[key].as_str().unwrap_or("");
                let escaped = |key: &str| setjoin_contracts::csv::escape_formula(text(key));
                let cells = vec![
                    item["id"].as_i64().unwrap_or(0).to_string(),
                    text("occurredAt").into(),
                    escaped("userEmail"),
                    escaped("ip"),
                    escaped("action"),
                    escaped("targetType"),
                    item["targetId"]
                        .as_i64()
                        .map(|v| v.to_string())
                        .unwrap_or_default(),
                    escaped("notes"),
                ];
                output.push_str(&setjoin_contracts::csv::record(&cells));
                state.2["beforeId"] = item["id"].clone();
                state.3 += 1;
            }
            state.5 = page["hasMore"] != true || state.3 >= 50000;
            Some((
                Ok(hyper::body::Frame::data(bytes::Bytes::from(output))),
                state,
            ))
        },
    );
    *response.body_mut() = super::content::frames(pages);
    response
}

struct RestoreObjects<'a>(Option<&'a crate::blob_store::S3Store>);

fn restore_storage_failure() -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: "Drive restore storage unavailable".into(),
    }
}

impl setjoin_drive::part_b::RestoreStore for RestoreObjects<'_> {
    async fn read(&self, key: &str, size: usize) -> Result<Option<Vec<u8>>, StatementFailure> {
        use futures_util::StreamExt;
        let store = self.0.ok_or_else(restore_storage_failure)?;
        let bucket = store
            .bucket()
            .await
            .map_err(|_| restore_storage_failure())?;
        let mut response = bucket
            .get_object_stream(key)
            .await
            .map_err(|_| restore_storage_failure())?;
        match response.status_code {
            404 => return Ok(None),
            200 => (),
            _ => return Err(restore_storage_failure()),
        }
        let mut bytes = Vec::with_capacity(size);
        while let Some(part) = response.bytes.next().await {
            let part = part.map_err(|_| restore_storage_failure())?;
            if part.len() > size - bytes.len() {
                return Err(restore_storage_failure());
            }
            bytes.extend_from_slice(&part);
        }
        Ok(Some(bytes))
    }

    async fn create(&self, key: &str, bytes: &[u8]) -> Result<(), StatementFailure> {
        let store = self.0.ok_or_else(restore_storage_failure)?;
        let mut bucket = store
            .bucket()
            .await
            .map_err(|_| restore_storage_failure())?;
        bucket.extra_headers.insert(
            "if-none-match",
            "*".parse().map_err(|_| restore_storage_failure())?,
        );
        let response = bucket
            .put_object_with_content_type(key, bytes, "application/octet-stream")
            .await
            .map_err(|_| restore_storage_failure())?;
        if response.status_code() != 200 {
            return Err(restore_storage_failure());
        }
        Ok(())
    }
}

async fn apply_worm(
    factory: &setjoin_authz::principals::TxFactory,
    worker: &WorkerPool,
    store: Option<&crate::blob_store::S3Store>,
    user: &setjoin_authz::principals::UserPrincipal,
    node: i64,
    version: Option<i64>,
) -> bool {
    use setjoin_drive::part_b::{worm_config, WormConfig};
    let Some(version) = version else { return true };
    let chunks = match worm_config(factory, user, node, version).await {
        Err(_) => return true,
        Ok(WormConfig::Ordinary) => return false,
        Ok(WormConfig::Governed(chunks)) => chunks,
    };
    if chunks.is_empty() {
        return false;
    }
    let Some(store) = store else { return true };
    let mut pending = false;
    for (scope, sha) in chunks {
        if retain_chunk(
            worker,
            store,
            [user.user().get(), node, version],
            &scope,
            &sha,
        )
        .await
        .is_err()
        {
            pending = true;
        }
    }
    // Another contributor may have promoted the policy during a multi-key
    // apply. Do not clear an uncertain acknowledgement by rereading it.
    pending
        || !matches!(worm_config(factory,user,node,version).await,
        Ok(WormConfig::Governed(keys)) if keys.is_empty())
}

async fn retain_chunk(
    worker: &WorkerPool,
    store: &crate::blob_store::S3Store,
    [actor, node, version]: [i64; 3],
    scope: &str,
    sha: &str,
) -> Result<(), ()> {
    use setjoin_drive::sql;
    use std::time::Duration;
    let mut tx = worker
        .begin_read_committed_write_bounded_with(
            Duration::from_secs(15),
            Some(Duration::from_secs(8)),
            Some(Duration::from_secs(3)),
        )
        .await
        .map_err(|_| ())?;
    let result = async {
        tx.query_contract(&sql::WORM_KEY_LOCK, &[&scope, &sha])
            .await
            .map_err(|_| ())?;
        let locked = tx
            .query_contract(
                &sql::WORM_CHUNK_LOCK,
                &[&actor, &node, &version, &scope, &sha],
            )
            .await
            .map_err(|_| ())?;
        let [row] = locked.as_slice() else {
            return Err(());
        };
        if !row.try_get::<_, bool>(0).map_err(|_| ())? {
            return Ok(());
        }
        // New statement after the row lock, so a policy increase committed
        // while we waited is visible under READ COMMITTED.
        let policy = tx
            .query_contract(&sql::WORM_POLICY, &[&scope, &sha])
            .await
            .map_err(|_| ())?;
        let [row] = policy.as_slice() else {
            return Err(());
        };
        let mode: &str = row.try_get(0).map_err(|_| ())?;
        let until: &str = row.try_get(1).map_err(|_| ())?;
        if !matches!(mode, "governance" | "compliance") || until.parse::<jiff::Timestamp>().is_err()
        {
            return Err(());
        }
        store
            .retain(&format!("drive/{scope}/{sha}"), mode, until)
            .await
            .map_err(|_| ())?;
        let rows = tx
            .query_contract(
                &sql::WORM_APPLIED,
                &[&actor, &node, &version, &scope, &sha, &mode, &until],
            )
            .await
            .map_err(|_| ())?;
        match rows.as_slice() {
            [row] if row.try_get::<_, bool>(0).ok() == Some(true) => Ok(()),
            _ => Err(()),
        }
    }
    .await;
    if result.is_err() {
        let _ = tx.rollback().await;
        return Err(());
    }
    tx.commit().await.map_err(|_| ())
}

#[cfg(test)]
mod response_projection {
    use super::{command_response, reducer_problem};
    use crate::response_projection::*;
    use http_body_util::BodyExt;
    use serde_json::json;
    use setjoin_pg::{CommandOutcome, Rejection};

    #[test]
    fn office_launch_requires_the_wopi_file_id_in_the_path() {
        let editor = "https://editor.example/edit?mode=write";
        for suffix in ["?", "?view=1", "#", "#section"] {
            let wopi = format!("https://files.example/prefix{suffix}/api/office/wopi/files/7");
            assert!(super::editor_url(editor, false, &wopi).is_none());
        }
        let wopi = "https://files.example/prefix%23a/api/office/wopi/files/7";
        assert_eq!(
            super::editor_url(editor, false, wopi).as_deref(),
            Some(concat!(
                "https://editor.example/edit?WOPISrc=https%3A%2F%2Ffiles.example",
                "%2Fprefix%2523a%2Fapi%2Foffice%2Fwopi%2Ffiles%2F7&mode=write"
            ))
        );
    }

    #[test]
    fn version_protection_requires_one_boolean_and_no_actor() {
        let decode = |body: &str| {
            setjoin_http_wire::input::parse_json(body.as_bytes())
                .ok()
                .and_then(super::protection_flag)
        };
        assert_eq!(decode(r#"{"deleteProtected":true}"#), Some(true));
        assert_eq!(decode(r#"{"deleteProtected":false}"#), Some(false));
        for body in [
            "{}",
            r#"{"deleteProtected":null}"#,
            r#"{"deleteProtected":"false"}"#,
            r#"{"deleteProtected":false,"userId":7}"#,
            r#"{"deleteProtected":true,"deleteProtected":false}"#,
        ] {
            assert_eq!(decode(body), None);
        }
    }

    #[tokio::test]
    async fn drive_conflicts_and_office_results_keep_their_specific_problem_types() {
        let path = "/drive/files";
        let ctx = context();
        for (code, status, detail, slug) in [
            ("BZ139", 404, "notFound", "not-found"),
            ("BZ142", 409, "conflict", "no-downgrade"),
            ("BZ143", 409, "conflict", "cross-space"),
            ("BZ144", 422, "unprocessable", "chunk-not-proven"),
            ("BZ145", 409, "conflict", "immutable"),
            ("BZ147", 409, "conflict", "duplicate-name"),
            ("BZ150", 409, "conflict", "branch-error"),
            ("BZ175", 403, "forbidden", "immutable-record"),
            ("BZ321", 404, "notFound", "office-not-found"),
            ("BZ324", 409, "stateMismatch", "office-session-stale"),
            ("BZ325", 409, "conflict", "office-lock-conflict"),
            ("BZ326", 409, "stateMismatch", "office-replay-conflict"),
            ("BZ327", 409, "conflict", "office-provider-unavailable"),
        ] {
            let reply = reducer_problem(&failure(code), path, &ctx, REQUEST_ID.into());
            assert_problem(
                reply,
                status,
                detail,
                path,
                Some("en"),
                json!({
                    "type":format!("https://setjoin.com/problems/drive/{slug}"),"code":code
                }),
            )
            .await;
        }
    }

    #[tokio::test]
    async fn lock_reply_projects_only_an_integer_holder_from_the_hint() {
        let path = "/drive/versions";
        for (hint, holder) in [
            (r#"{"holderId":17,"note":"extra"}"#, Some(17)),
            (r#"{"holderId":"17"}"#, None),
            ("unavailable", None),
        ] {
            let mut locked = failure("BZ149");
            locked.hint = Some(hint.into());
            let mut fields =
                json!({"type":"https://setjoin.com/problems/drive/locked","code":"BZ149"});
            if let Some(id) = holder {
                fields["holderId"] = json!(id);
            }
            let response = reducer_problem(&locked, path, &context(), REQUEST_ID.into());
            assert_problem(response, 423, "conflict", path, Some("en"), fields).await;
        }
    }

    #[tokio::test]
    async fn drive_no_content_and_unavailable_results_cannot_return_a_saved_document() {
        let path = "/drive/files";
        let ctx = context();
        let empty = command_response(
            CommandOutcome::Committed(json!({"version":3})),
            204,
            path,
            &ctx,
            REQUEST_ID.into(),
        );
        assert_eq!(empty.status(), 204);
        assert!(!empty.headers().contains_key("content-type"));
        assert!(empty
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
        let result = CommandOutcome::RolledBack(Rejection::Unavailable);
        let failed = command_response(result, 201, path, &ctx, REQUEST_ID.into());
        assert_problem(failed, 500, "request failed", path, Some("en"), json!({})).await;
    }
}
