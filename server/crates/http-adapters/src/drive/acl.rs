//! #276 Drive ACL governance, access requests, locks, folder admins, watches and
//! as-of routes. Transport translation only; the reducers own every decision.
use super::*;
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_drive::{part_c as dc, sql as dsql};
use setjoin_pg::{CommandOutcome, StatementFailure};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Op {
    NodeAccess,
    Subjects,
    GrantPreview,
    Grant,
    Revoke,
    InheritancePreview,
    InheritanceSet,
    QuickViews,
    RequestPreview,
    RequestCreate,
    FolderAdmins,
    FolderAdminGrant,
    FolderAdminRevoke,
    LockPut,
    LockDelete,
    LockList,
    WatchPut,
    WatchDelete,
    AsOf,
    Watches,
}

fn op(r: &Request<Body>) -> Option<Op> {
    let p = r.uri().path();
    let is = |pattern: &str| crate::routes::path_score(pattern, p).is_some();
    Some(match r.method().as_str() {
        "GET" | "HEAD" => {
            if is("/api/drive/nodes/{id}/access") {
                Op::NodeAccess
            } else if is("/api/drive/acl-subjects") {
                Op::Subjects
            } else if is("/api/drive/quick-views") {
                Op::QuickViews
            } else if is("/api/drive/nodes/{id}/folder-admins") {
                Op::FolderAdmins
            } else if is("/api/drive/spaces/{id}/locks") {
                Op::LockList
            } else if is("/api/drive/spaces/{id}/asof") {
                Op::AsOf
            } else if is("/api/drive/watches") {
                Op::Watches
            } else {
                return None;
            }
        }
        "POST" => {
            if is("/api/drive/nodes/{id}/acl/preview") {
                Op::GrantPreview
            } else if is("/api/drive/nodes/{id}/acl") {
                Op::Grant
            } else if is("/api/drive/nodes/{id}/inheritance/preview") {
                Op::InheritancePreview
            } else if is("/api/drive/nodes/{id}/access-requests/preview") {
                Op::RequestPreview
            } else if is("/api/drive/nodes/{id}/access-requests") {
                Op::RequestCreate
            } else {
                return None;
            }
        }
        "PUT" => {
            if is("/api/drive/nodes/{id}/inheritance") {
                Op::InheritanceSet
            } else if is("/api/drive/nodes/{id}/folder-admins/{userId}") {
                Op::FolderAdminGrant
            } else if is("/api/drive/files/{id}/lock") {
                Op::LockPut
            } else if is("/api/drive/nodes/{id}/watch") {
                Op::WatchPut
            } else {
                return None;
            }
        }
        "DELETE" => {
            if is("/api/drive/acl-grants/{id}") {
                Op::Revoke
            } else if is("/api/drive/nodes/{id}/folder-admins/{userId}") {
                Op::FolderAdminRevoke
            } else if is("/api/drive/files/{id}/lock") {
                Op::LockDelete
            } else if is("/api/drive/nodes/{id}/watch") {
                Op::WatchDelete
            } else {
                return None;
            }
        }
        _ => return None,
    })
}
pub(super) fn matches(r: &Request<Body>) -> bool {
    op(r).is_some()
}

fn segment(r: &Request<Body>, index: usize) -> String {
    setjoin_http_wire::query::path_text(r.uri().path().split('/').nth(index).unwrap_or(""))
}

fn acl_problem(
    status: u16,
    detail: &str,
    path: Option<&str>,
    slug: &str,
    code: &str,
    holder: Option<i64>,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    let mut p = crate::problem::Problem::new(status, detail)
        .instance(path.unwrap_or(""))
        .code(code);
    if slug.ends_with("/validation-failed") {
        p = p.title("Validation Failed");
    }
    if slug.starts_with("https://") {
        p = p.kind(slug);
    } else if !slug.is_empty() {
        p = p.kind(&format!("https://setjoin.com/problems/drive/{slug}"));
    }
    if let Some(holder) = holder {
        p = p.holder_id(holder);
    }
    setjoin_http_wire::response::render_problem(&p, path.map(|_| "en"), c.identity.proto, &id)
}

/// Everything the response helpers need, so each arm stays short.
struct Ctx<'a> {
    path: &'a str,
    c: &'a RequestContext,
    id: String,
}
impl Ctx<'_> {
    fn problem(&self, status: u16, detail: &str) -> Response<Body> {
        acl_problem(
            status,
            detail,
            Some(self.path),
            "",
            "",
            None,
            self.c,
            self.id.clone(),
        )
    }
    fn wire(&self) -> Response<Body> {
        self.problem(422, "invalid Drive access input")
    }
    fn json(&self) -> Response<Body> {
        self.problem(400, "invalid JSON")
    }
    fn raw(&self, body: String) -> Response<Body> {
        crate::jmap::reply::response(body, self.c.identity.proto, self.id.clone())
    }
    fn status(&self, status: u16, body: String) -> Response<Body> {
        let mut r = self.raw(body);
        *r.status_mut() =
            hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
        r
    }
    fn no_content(&self) -> Response<Body> {
        empty(204, self.c, self.id.clone())
    }
    /// Map Drive reducer codes and preserve the BZ149 checkout holder.
    fn failure(&self, e: &StatementFailure) -> Response<Body> {
        let (status, detail, slug) = match e.sqlstate.as_deref() {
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
            Some("BZ252") => (400, "invalidArguments", ""),
            Some("BZ253") => (403, "forbidden", ""),
            Some("BZ254" | "BZ256") => (409, "conflict", ""),
            _ => (500, "request failed", ""),
        };
        let code = if slug.is_empty() {
            ""
        } else {
            e.sqlstate.as_deref().unwrap_or("")
        };
        let holder = (e.sqlstate.as_deref() == Some("BZ149"))
            .then(|| {
                e.hint
                    .as_deref()
                    .and_then(|h| serde_json::from_str::<Value>(h).ok())
                    .and_then(|v| v["holderId"].as_i64())
                    .filter(|n| *n != 0)
            })
            .flatten();
        acl_problem(
            status,
            detail,
            Some(self.path),
            slug,
            code,
            holder,
            self.c,
            self.id.clone(),
        )
    }
    fn read(&self, out: Result<Option<String>, StatementFailure>) -> Response<Body> {
        match out {
            Ok(Some(text)) => self.raw(text),
            Ok(None) => self.raw(String::new()),
            Err(e) => self.failure(&e),
        }
    }
    fn outcome(
        &self,
        out: CommandOutcome<Option<String>, StatementFailure>,
        reply: Reply,
    ) -> Response<Body> {
        match out {
            CommandOutcome::Committed(text) => match reply {
                Reply::Raw => self.raw(text.unwrap_or_default()),
                Reply::NoContent => self.no_content(),
            },
            CommandOutcome::Unknown { operation } => unknown(operation, self.c, self.id.clone()),
            CommandOutcome::RolledBack(e) => match e {
                setjoin_pg::Rejection::Statement(f) | setjoin_pg::Rejection::Body(f) => {
                    self.failure(&f)
                }
                _ => self.failure(&StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: String::new(),
                }),
            },
        }
    }
}
#[derive(Clone, Copy)]
enum Reply {
    Raw,
    NoContent,
}

pub(super) async fn handle<K: KeySource + 'static>(
    mut r: Request<Body>,
    c: RequestContext,
    exec: AppPool,
    worker: WorkerPool,
    factory: setjoin_authz::principals::TxFactory,
    keys: Arc<K>,
    issuer: String,
) -> Response<Body> {
    let verdict = crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::Drive).await;
    let auth = match verdict {
        Ok(auth) => auth,
        Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
    };
    let (Some(random), Some(second)) = (crate::jmap::random(), crate::jmap::random()) else {
        let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), [0; 16]);
        return problem(503, "service unavailable", None, &c, id);
    };
    let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), random);
    let path = setjoin_http_wire::query::path_text(r.uri().path())
        .strip_prefix("/api")
        .unwrap_or("")
        .to_owned();
    let ctx = Ctx {
        path: &path,
        c: &c,
        id: id.clone(),
    };
    let flag = |key: &'static str| {
        let factory = factory.clone();
        async move { setjoin_drive::feature_enabled(&factory, key).await }
    };
    match flag("feature.drive").await {
        Ok(true) => {}
        Ok(false) | Err(_) => return acl_problem(404, "not found", None, "", "", None, &c, id),
    }
    let client_ip = c.identity.client_ip.to_string();
    let Ok(user) = factory.mint_user_from_authorized(&auth, &client_ip).await else {
        return ctx.problem(500, "request failed");
    };
    let op = op(&r).expect("matched route");
    let numeric = |index: usize, detail: &str| -> Result<i64, Response<Body>> {
        segment(&r, index)
            .parse::<i64>()
            .map_err(|_| ctx.problem(400, detail))
    };
    match op {
        Op::NodeAccess => {
            let node = match numeric(4, "invalid node id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            ctx.read(dc::read_text(&factory, &user, &dsql::ACL_NODE_DETAIL, &[&node]).await)
        }
        Op::Subjects => {
            let node = decimal(query(&r, "node").as_deref().unwrap_or(""));
            let q = query(&r, "q").unwrap_or_default();
            let q = q.trim();
            let (Some(node), true) = (node, (2..=128).contains(&q.len())) else {
                return ctx.wire();
            };
            let groups = match flag("feature.drive_access_governance").await {
                Ok(v) => v,
                Err(_) => return ctx.problem(500, "request failed"),
            };
            let actor = user.user().get();
            let result = match worker.begin_repeatable_read_only().await {
                Ok(mut tx) => {
                    let rows = tx
                        .query_contract(&dsql::ACL_SUBJECTS, &[&actor, &node, &q, &groups])
                        .await;
                    let _ = tx.rollback().await;
                    rows.and_then(|rows| dc::parse_subjects(&rows))
                }
                Err(e) => Err(e),
            };
            match result {
                Ok(rows) => ctx.status(200, subjects_json(&rows)),
                Err(e) => ctx.failure(&e),
            }
        }
        Op::GrantPreview | Op::Grant => {
            let node = match numeric(4, "invalid node id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Ok(body) = strict_fields(&mut r, GRANT_FIELDS).await else {
                return ctx.json();
            };
            let advanced = match flag("feature.drive_access_governance").await {
                Ok(v) => v,
                Err(_) => return ctx.problem(500, "request failed"),
            };
            let Some(grant) = Grant::new(&body, advanced) else {
                return ctx.wire();
            };
            if op == Op::GrantPreview {
                return ctx.read(
                    dc::read_text(
                        &factory,
                        &user,
                        &dsql::ACL_GRANT_PREVIEW,
                        &[
                            &node,
                            &grant.kind,
                            &grant.subject,
                            &grant.preset,
                            &grant.scope,
                            &grant.starts,
                            &grant.expires,
                            &grant.max_uses,
                            &grant.reason,
                        ],
                    )
                    .await,
                );
            }
            let (Some(epoch), true) = (
                epoch(&body.expected_epoch),
                idempotent(&r, &body.idempotency),
            ) else {
                return ctx.wire();
            };
            if let Some(stop) = throttle(&factory, &user, &ctx, random).await {
                return stop;
            }
            if grant.max_uses.is_some_and(|v| i32::try_from(v).is_err()) {
                return ctx.problem(500, "request failed");
            }
            let digest = format!("grant:{node}:{}", body.idempotency);
            ctx.outcome(
                dc::write_text(
                    &factory,
                    &user,
                    "drive_acl_grant",
                    &digest,
                    &dsql::ACL_GRANT,
                    &[
                        &node,
                        &grant.kind,
                        &grant.subject,
                        &grant.preset,
                        &grant.scope,
                        &grant.starts,
                        &grant.expires,
                        &grant.max_uses,
                        &grant.reason,
                        &epoch,
                        &body.idempotency,
                    ],
                    second,
                )
                .await,
                Reply::Raw,
            )
        }
        Op::Revoke => {
            let grant = match numeric(4, "invalid grant id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Ok(body) = strict_fields(&mut r, REVOKE_FIELDS).await else {
                return ctx.json();
            };
            let reason = body.text("reason");
            let (Some(epoch), true) = (
                epoch(&body.expected_epoch),
                (1..=1000).contains(&reason.len()) && reason == reason.trim(),
            ) else {
                return ctx.wire();
            };
            if let Some(stop) = throttle(&factory, &user, &ctx, random).await {
                return stop;
            }
            ctx.outcome(
                dc::write_text(
                    &factory,
                    &user,
                    "drive_acl_revoke",
                    &format!("revoke:{grant}"),
                    &dsql::ACL_REVOKE,
                    &[&grant, &epoch, &reason],
                    second,
                )
                .await,
                Reply::Raw,
            )
        }
        Op::InheritancePreview | Op::InheritanceSet => {
            let node = match numeric(4, "invalid node id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Ok(body) = strict_fields(&mut r, INHERITANCE_FIELDS).await else {
                return ctx.json();
            };
            let breaking = body.flag("break");
            if op == Op::InheritancePreview {
                return ctx.read(
                    dc::read_text(
                        &factory,
                        &user,
                        &dsql::ACL_INHERITANCE_PREVIEW,
                        &[&node, &breaking],
                    )
                    .await,
                );
            }
            let Some(epoch) = epoch(&body.expected_epoch) else {
                return ctx.wire();
            };
            if let Some(stop) = throttle(&factory, &user, &ctx, random).await {
                return stop;
            }
            ctx.outcome(
                dc::write_text(
                    &factory,
                    &user,
                    "drive_acl_inheritance_set",
                    &format!("inheritance:{node}:{breaking}"),
                    &dsql::ACL_INHERITANCE_SET,
                    &[&node, &breaking, &epoch],
                    second,
                )
                .await,
                Reply::Raw,
            )
        }
        Op::QuickViews => {
            let view = query(&r, "view").unwrap_or_default();
            let max = match page_size(query(&r, "max"), 100, 200) {
                Ok(v) => v,
                Err(()) => return ctx.problem(422, "invalid max"),
            };
            if !matches!(view.as_str(), "shared" | "shares" | "requests") {
                return ctx.wire();
            }
            ctx.read(dc::read_text(&factory, &user, &dsql::ACL_QUICK_VIEW, &[&view, &max]).await)
        }
        Op::RequestPreview | Op::RequestCreate => {
            let node = match numeric(4, "invalid node id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Ok(body) = strict_fields(&mut r, REQUEST_FIELDS).await else {
                return ctx.json();
            };
            let subject = decimal(&body.text("subjectId"));
            let kind = body.text("subjectKind");
            let caps = body.list("capabilities");
            let propagation = body.text("propagation");
            let minutes = body.int("durationMinutes");
            let reason = body.text("reason");
            let (Some(subject), true) = (
                subject,
                matches!(kind.as_str(), "user" | "group")
                    && capabilities_valid(&caps)
                    && matches!(propagation.as_str(), "self" | "children" | "subtree")
                    && (1..=525_600).contains(&minutes)
                    && (8..=1000).contains(&reason.len()),
            ) else {
                return ctx.wire();
            };
            let caps = caps.unwrap_or_default();
            let max_uses = body.optional_int("maxUses");
            let emergency = body.flag("emergency");
            let mfa = body.optional_text("mfaSessionId");
            if op == Op::RequestPreview {
                if [max_uses, Some(minutes)]
                    .iter()
                    .flatten()
                    .any(|v| i32::try_from(*v).is_err())
                {
                    return ctx.problem(500, "request failed");
                }
                return ctx.read(
                    dc::read_text(
                        &factory,
                        &user,
                        &dsql::ACL_REQUEST_PREVIEW,
                        &[
                            &node,
                            &kind,
                            &subject,
                            &caps,
                            &propagation,
                            &minutes,
                            &max_uses,
                            &emergency,
                            &mfa,
                            &reason,
                        ],
                    )
                    .await,
                );
            }
            let key = body.text("idempotencyKey");
            if !idempotent(&r, &key) {
                return ctx.wire();
            }
            if let Some(stop) = throttle(&factory, &user, &ctx, random).await {
                return stop;
            }
            if [max_uses, Some(minutes)]
                .iter()
                .flatten()
                .any(|v| i32::try_from(*v).is_err())
            {
                return ctx.problem(500, "request failed");
            }
            ctx.outcome(
                dc::write_text(
                    &factory,
                    &user,
                    "drive_access_request",
                    &format!("request:{node}:{key}"),
                    &dsql::ACL_REQUEST_CREATE,
                    &[
                        &node,
                        &kind,
                        &subject,
                        &caps,
                        &propagation,
                        &minutes,
                        &max_uses,
                        &emergency,
                        &mfa,
                        &reason,
                        &key,
                    ],
                    second,
                )
                .await,
                Reply::Raw,
            )
        }
        Op::FolderAdmins => {
            let node = match numeric(4, "invalid node id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let actor = user.user().get();
            let result = match worker.begin_repeatable_read_only().await {
                Ok(mut tx) => {
                    let rows = tx
                        .query_contract(&dsql::FOLDER_ADMINS, &[&actor, &node])
                        .await;
                    let _ = tx.rollback().await;
                    rows.and_then(|rows| dc::parse_folder_admins(&rows))
                }
                Err(e) => Err(e),
            };
            match result {
                Ok(Some(rows)) => ctx.status(200, folder_admins_json(&rows)),
                Ok(None) => ctx.problem(404, "node not found"),
                Err(e) => ctx.failure(&e),
            }
        }
        Op::FolderAdminGrant | Op::FolderAdminRevoke => {
            let node = match numeric(4, "invalid node id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let grantee = match numeric(6, "invalid user id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let (name, contract) = if op == Op::FolderAdminGrant {
                ("drive_folder_admin_grant", &dsql::FOLDER_ADMIN_GRANT)
            } else {
                ("drive_folder_admin_revoke", &dsql::FOLDER_ADMIN_REVOKE)
            };
            ctx.outcome(
                dc::write_void(
                    &factory,
                    &user,
                    name,
                    &format!("{name}:{node}:{grantee}"),
                    contract,
                    &[&node, &grantee],
                    random,
                )
                .await,
                Reply::NoContent,
            )
        }
        Op::LockPut => {
            let node = match numeric(4, "invalid file id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Ok(body) = optional_fields(&mut r, LOCK_FIELDS).await else {
                return ctx.json();
            };
            let mode = body.optional_text("mode").unwrap_or_else(|| "soft".into());
            let ttl = body.optional_int("ttlMinutes").unwrap_or(480);
            if i32::try_from(ttl).is_err() {
                return ctx.problem(500, "request failed");
            }
            let (branch, version, device) = (
                body.optional_int("branchId"),
                body.optional_int("versionId"),
                body.optional_text("deviceLabel"),
            );
            ctx.outcome(
                dc::write_text(
                    &factory,
                    &user,
                    "drive_file_lock",
                    &format!("lock:{node}:{mode}"),
                    &dsql::LOCK_PUT,
                    &[&node, &mode, &branch, &version, &device, &ttl],
                    random,
                )
                .await,
                Reply::Raw,
            )
        }
        Op::LockDelete => {
            let node = match numeric(4, "invalid file id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let breaking = query(&r, "break").as_deref() == Some("1");
            ctx.outcome(
                dc::write_void(
                    &factory,
                    &user,
                    "drive_file_unlock",
                    &format!("unlock:{node}:{breaking}"),
                    &dsql::LOCK_DELETE,
                    &[&node, &breaking],
                    random,
                )
                .await,
                Reply::NoContent,
            )
        }
        Op::LockList => {
            let space = match numeric(4, "invalid space id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            ctx.read(dc::read_text(&factory, &user, &dsql::LOCK_LIST, &[&space]).await)
        }
        Op::WatchPut => {
            let node = match numeric(4, "invalid node id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Ok(body) = optional_fields(&mut r, WATCH_FIELDS).await else {
                return ctx.json();
            };
            let ops = body.list("ops");
            ctx.outcome(
                dc::write_void(
                    &factory,
                    &user,
                    "drive_watch_set",
                    &format!("watch:{node}:{ops:?}"),
                    &dsql::WATCH_PUT,
                    &[&node, &ops],
                    random,
                )
                .await,
                Reply::NoContent,
            )
        }
        Op::WatchDelete => {
            let node = match numeric(4, "invalid node id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            ctx.outcome(
                dc::write_void(
                    &factory,
                    &user,
                    "drive_watch_remove",
                    &format!("unwatch:{node}"),
                    &dsql::WATCH_DELETE,
                    &[&node],
                    random,
                )
                .await,
                Reply::NoContent,
            )
        }
        Op::AsOf => {
            let space = match numeric(4, "invalid space id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Some(at) = query(&r, "at").and_then(|v| rfc3339(&v)) else {
                return acl_problem(
                    422,
                    "at must be an RFC3339 timestamp",
                    Some(&path),
                    "https://setjoin.com/errors/validation-failed",
                    "",
                    None,
                    &c,
                    id.clone(),
                );
            };
            match dc::read_text(&factory, &user, &dsql::SPACE_AS_OF, &[&space, &at]).await {
                Ok(items) => match items
                    .as_deref()
                    .and_then(setjoin_http_wire::input::compact_json)
                {
                    Some(items) => ctx.status(200, format!("{{\"items\":{items}}}\n")),
                    None => ctx.problem(500, "request failed"),
                },
                Err(e) => ctx.failure(&e),
            }
        }
        Op::Watches => match dc::watches(&factory, &user).await {
            Ok(rows) => ctx.status(200, watches_json(&rows)),
            Err(e) => ctx.failure(&e),
        },
    }
}

/// A user with remaining mutation budget can continue.
async fn throttle(
    factory: &TxFactory,
    user: &UserPrincipal,
    ctx: &Ctx<'_>,
    operation: [u8; 16],
) -> Option<Response<Body>> {
    match dc::acl_rate(factory, user, operation).await {
        CommandOutcome::Committed(Some(v)) if v == "true" => None,
        CommandOutcome::Committed(_) => {
            let mut r = ctx.problem(429, "too many permission changes; retry later");
            r.headers_mut()
                .insert("retry-after", hyper::header::HeaderValue::from_static("60"));
            Some(r)
        }
        other => Some(ctx.outcome(other, Reply::Raw)),
    }
}

const GRANT_FIELDS: &[&str] = &[
    "subjectKind",
    "subjectId",
    "preset",
    "scope",
    "startsAt",
    "expiresAt",
    "maxUses",
    "reason",
    "expectedEpoch",
    "idempotencyKey",
];
const REVOKE_FIELDS: &[&str] = &["expectedEpoch", "reason"];
const INHERITANCE_FIELDS: &[&str] = &["break", "expectedEpoch"];
const REQUEST_FIELDS: &[&str] = &[
    "subjectKind",
    "subjectId",
    "capabilities",
    "propagation",
    "durationMinutes",
    "maxUses",
    "emergency",
    "mfaSessionId",
    "reason",
    "idempotencyKey",
];

const LOCK_FIELDS: &[&str] = &["mode", "branchId", "versionId", "deviceLabel", "ttlMinutes"];
const WATCH_FIELDS: &[&str] = &["ops"];

/// Exact, validated top-level ACL fields.
struct Doc {
    fields: Fields,
    expected_epoch: String,
    idempotency: String,
}
impl Doc {
    fn new(fields: Fields) -> Self {
        let mut body = Doc {
            fields,
            expected_epoch: String::new(),
            idempotency: String::new(),
        };
        body.expected_epoch = body.text("expectedEpoch");
        body.idempotency = body.text("idempotencyKey");
        body
    }
    fn raw(&self, name: &str) -> Option<&str> {
        self.fields
            .0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.get())
    }
    fn text(&self, name: &str) -> String {
        self.optional_text(name).unwrap_or_default()
    }
    fn optional_text(&self, name: &str) -> Option<String> {
        serde_json::from_str(self.raw(name)?).ok()
    }
    fn int(&self, name: &str) -> i64 {
        self.optional_int(name).unwrap_or_default()
    }
    fn optional_int(&self, name: &str) -> Option<i64> {
        self.raw(name)?.parse().ok()
    }
    fn flag(&self, name: &str) -> bool {
        self.raw(name) == Some("true")
    }
    /// Missing and null lists use the default. An empty list stays empty.
    fn list(&self, name: &str) -> Option<Vec<String>> {
        serde_json::from_str::<Vec<Option<String>>>(self.raw(name)?)
            .ok()
            .map(|v| v.into_iter().map(Option::unwrap_or_default).collect())
    }
}

fn valid_field(name: &str, raw: &str) -> bool {
    if raw == "null" {
        return true;
    }
    match name {
        "maxUses" | "durationMinutes" | "branchId" | "versionId" | "ttlMinutes" => {
            raw.parse::<i64>().is_ok()
        }
        "break" | "emergency" => matches!(raw, "true" | "false"),
        "capabilities" | "ops" => serde_json::from_str::<Vec<Option<String>>>(raw).is_ok(),
        _ => serde_json::from_str::<String>(raw).is_ok(),
    }
}

fn validate_fields(fields: Fields, known: &[&str]) -> Result<Doc, ()> {
    for (key, value) in &fields.0 {
        if !known.contains(&key.as_str()) || !valid_field(key, value.get()) {
            return Err(());
        }
    }
    Ok(Doc::new(fields))
}
async fn strict_fields(r: &mut Request<Body>, known: &[&str]) -> Result<Doc, ()> {
    let fields = setjoin_http_wire::input::read_json_object(r, 16 << 10).await?;
    validate_fields(fields, known)
}

/// A missing body is optional. A supplied body must be one complete object.
async fn optional_fields(r: &mut Request<Body>, known: &[&str]) -> Result<Doc, ()> {
    use setjoin_http_wire::input::{parse_json, read_body};
    let bytes = read_body(r, 16 << 10).await.map_err(|_| ())?;
    if bytes
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return Ok(Doc::new(Fields(Vec::new())));
    }
    let fields = parse_json(&bytes).map_err(|_| ())?;
    validate_fields(fields, known)
}

struct Grant {
    kind: String,
    subject: i64,
    preset: String,
    scope: String,
    starts: Option<String>,
    expires: Option<String>,
    max_uses: Option<i64>,
    reason: Option<String>,
}
impl Grant {
    /// `validateGrantWire`.
    fn new(body: &Doc, advanced: bool) -> Option<Self> {
        let subject = decimal(&body.text("subjectId"))?;
        let preset = body.text("preset");
        let scope = body.text("scope");
        if !matches!(
            preset.as_str(),
            "viewer" | "contributor" | "editor" | "folder_manager"
        ) || !matches!(scope.as_str(), "self" | "subtree")
        {
            return None;
        }
        let kind = body.text("subjectKind");
        if kind != "user" && !(advanced && kind == "group") {
            return None;
        }
        let when = |name: &str| -> Result<Option<String>, ()> {
            body.optional_text(name)
                .map(|v| rfc3339(&v).ok_or(()))
                .transpose()
        };
        let starts = when("startsAt").ok()?;
        let expires = when("expiresAt").ok()?;
        let max_uses = body.optional_int("maxUses");
        if !advanced && (starts.is_some() || expires.is_some() || max_uses.is_some()) {
            return None;
        }
        Some(Grant {
            kind,
            subject,
            preset,
            scope,
            starts,
            expires,
            max_uses,
            reason: body.optional_text("reason"),
        })
    }
}

fn decimal(raw: &str) -> Option<i64> {
    if raw.is_empty() || raw != raw.trim() {
        return None;
    }
    raw.parse::<i64>().ok().filter(|v| *v > 0)
}
fn epoch(raw: &str) -> Option<i64> {
    if raw.is_empty() || raw != raw.trim() {
        return None;
    }
    raw.parse::<i64>().ok().filter(|v| *v >= 0)
}
fn idempotent(r: &Request<Body>, body: &str) -> bool {
    let values: Vec<_> = r.headers().get_all("idempotency-key").iter().collect();
    if values.len() != 1
        || values[0].as_bytes().is_empty()
        || values[0].as_bytes() != body.as_bytes()
        || body.len() != 36
    {
        return false;
    }
    body.bytes().enumerate().all(|(i, b)| match i {
        8 | 13 | 18 | 23 => b == b'-',
        _ => b.is_ascii_hexdigit(),
    })
}
fn capabilities_valid(caps: &Option<Vec<String>>) -> bool {
    let Some(caps) = caps else { return false };
    if caps.is_empty() || caps.len() > 15 {
        return false;
    }
    let mut seen = std::collections::HashSet::new();
    caps.iter()
        .all(|c| !c.is_empty() && c.len() <= 64 && seen.insert(c.as_str()))
}
/// `parseBoundedPageSize`.
fn page_size(raw: Option<String>, fallback: i64, maximum: i64) -> Result<i64, ()> {
    let raw = raw.unwrap_or_default();
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(fallback);
    }
    match raw.parse::<i64>() {
        Ok(v) if (1..=maximum).contains(&v) => Ok(v),
        _ => Err(()),
    }
}
/// Normalize an RFC 3339 timestamp to a UTC instant.
fn rfc3339(raw: &str) -> Option<String> {
    let b = raw.as_bytes();
    if b.len() < 20 || b[10] != b'T' || !raw.is_ascii() {
        return None;
    }
    let zone_ok = raw.ends_with('Z') || {
        let z = &b[b.len() - 6..];
        matches!(z[0], b'+' | b'-') && z[3] == b':'
    };
    if !zone_ok || raw.ends_with('z') {
        return None;
    }
    let parsed = raw.parse::<jiff::Timestamp>().ok()?;
    Some(
        parsed
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y-%m-%dT%H:%M:%S%.6fZ")
            .to_string(),
    )
}

// Response encoding

use setjoin_http_wire::json_string;
fn subjects_json(rows: &[[String; 4]]) -> String {
    let items: Vec<String> = rows
        .iter()
        .map(|[kind, id, label, secondary]| {
            let mut item = format!(
                "{{\"kind\":{},\"id\":{},\"label\":{}",
                json_string(kind),
                json_string(id),
                json_string(label)
            );
            if !secondary.is_empty() {
                item += &format!(",\"secondary\":{}", json_string(secondary));
            }
            item + "}"
        })
        .collect();
    format!("[{}]\n", items.join(","))
}
fn folder_admins_json(rows: &[(i64, String, i64, String)]) -> String {
    let items: Vec<String> = rows
        .iter()
        .map(|(user, name, by, at)| {
            format!(
                "{{\"userId\":{user},\"displayName\":{},\"grantedBy\":{by},\"grantedAt\":{}}}",
                json_string(name),
                json_string(at)
            )
        })
        .collect();
    format!("[{}]\n", items.join(","))
}
fn watches_json(rows: &[(i64, String, String, Option<Vec<String>>)]) -> String {
    let items: Vec<String> = rows
        .iter()
        .map(|(node, name, kind, ops)| {
            let ops = match ops {
                None => "null".to_owned(),
                Some(v) => format!(
                    "[{}]",
                    v.iter()
                        .map(|s| json_string(s))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
            };
            format!(
                "{{\"nodeId\":{node},\"nodeName\":{},\"kind\":{},\"ops\":{ops}}}",
                json_string(name),
                json_string(kind)
            )
        })
        .collect();
    format!("[{}]\n", items.join(","))
}
