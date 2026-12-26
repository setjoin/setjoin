//! Notes HTTP adapter (E03 / #999). Routes live under `/api/notes/*` and are
//! feature-gated by `feature.notes` (default OFF -> 404) and an explicit
//! fail-closed `notes` entitlement (app-level 403 + best-effort `app_blocked`
//! audit before any resource lookup). Resource-level misses/foreign ids use
//! one uniform 404 `notes_not_found` body.
mod transfers;
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Method, Request, Response, StatusCode};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use setjoin_authz::token::KeySource;
use setjoin_http_wire::input::{read_bounded_json, JsonBodyError, Object};
use setjoin_notes::outlook_import::{self, Action as ImportAction, IMPORT_BODY_LIMIT};
use setjoin_notes::{
    canonical::decimal,
    sharing::{self, Collection, Grant, Mutation, Share},
};
use setjoin_pg::{AppPool, CommandOutcome, Rejection, StatementFailure};
use std::collections::BTreeMap;
use std::sync::Arc;
pub use transfers::Transfers;

const BODY_LIMIT: usize = 512 * 1024;
const NO_STORE: &str = "no-store";
const RESERVED_PAGE_SEGMENTS: [&str; 6] = [
    "notebooks",
    "sections",
    "search",
    "quick",
    "by-mail",
    "imports",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TitleBody {
    title: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CreatePageBody {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    content: Option<Value>,
    #[serde(default)]
    parent_page_id: Option<String>,
    #[serde(default)]
    before_page_id: Option<String>,
    #[serde(default)]
    after_page_id: Option<String>,
}

fn double_opt_string<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SavePageBody {
    base_revision: i64,
    title: String,
    content: Value,
    categories: Vec<String>,
    #[serde(default, deserialize_with = "double_opt_string")]
    color: Option<Option<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct MovePageBody {
    target_section_id: String,
    #[serde(default)]
    target_parent_page_id: Option<String>,
    #[serde(default)]
    before_page_id: Option<String>,
    #[serde(default)]
    after_page_id: Option<String>,
    #[serde(default)]
    expected_tree_version: Option<i64>,
    #[serde(default)]
    expected_source_tree_version: Option<i64>,
    #[serde(default)]
    expected_target_tree_version: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CopyPageBody {
    share: Option<Object<ShareBody>>,
    target_section_id: String,
    #[serde(default)]
    target_parent_page_id: Option<String>,
    #[serde(default)]
    title: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CreateQuickPageBody {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    content: Option<Value>,
    #[serde(default)]
    categories: Option<Vec<String>>,
    #[serde(default)]
    color: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct QuickPageFromMailBody {
    mailbox_id: i64,
    message_id: i64,
    received_at: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    content: Option<Value>,
    #[serde(default)]
    categories: Option<Vec<String>>,
    #[serde(default)]
    color: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AttachMailRefBody {
    mailbox_id: i64,
    message_id: i64,
    received_at: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CreateNotebookBody {
    title: String,
    #[serde(default)]
    is_shared: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct MemberBody {
    user_id: String,
    role: String,
    can_download_attachments: bool,
    expected_acl_version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ShareBody {
    confirmed: bool,
    source_revision: i64,
    expected_acl_version: String,
    attachment_ids: Vec<String>,
}

pub struct NotesRoute<K: KeySource + 'static> {
    pub transfers: Option<Transfers>,
    pub exec: AppPool,
    pub keys: Arc<K>,
    pub issuer: String,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Import(ImportAction),
    ListMembers,
    SetMember,
    RevokeMember,
    ListAttachments,
    AddAttachments,
    RemoveAttachment,
    Download,
    CreateAttached,
    ListNotebooks,
    CreateNotebook,
    RenameNotebook,
    DeleteNotebook,
    CreateSection,
    Tree,
    RenameSection,
    DeleteSection,
    CreatePage,
    Search,
    ListQuick,
    CreateQuickPage,
    QuickPageFromMail,
    GetPageByMail,
    AttachMailRef,
    DetachMailRef,
    GetPage,
    SavePage,
    MovePage,
    CopyPage,
    DeletePage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MethodKind {
    Get,
    Post,
    Patch,
    Delete,
}

fn method_kind(method: &Method) -> Option<MethodKind> {
    match *method {
        Method::GET | Method::HEAD => Some(MethodKind::Get),
        Method::POST => Some(MethodKind::Post),
        Method::PATCH => Some(MethodKind::Patch),
        Method::DELETE => Some(MethodKind::Delete),
        _ => None,
    }
}

/// Decode each path segment independently so `%2F` cannot create segments.
fn decoded_segments(raw_path: &str) -> Vec<String> {
    raw_path
        .split('/')
        .map(setjoin_http_wire::query::path_text)
        .collect()
}

fn is_page_segment(segment: &str) -> bool {
    !segment.is_empty() && !RESERVED_PAGE_SEGMENTS.contains(&segment)
}

fn classify(raw_path: &str, method: MethodKind) -> Option<Action> {
    let segments = decoded_segments(raw_path);
    // Gateway mounts both `/api/...` and (for a few surfaces) root paths; the
    // Notes API is mounted under /api only.
    if segments.first().map(String::as_str) != Some("")
        || segments.get(1).map(String::as_str) != Some("api")
    {
        return None;
    }
    let rest: Vec<&str> = segments[2..].iter().map(String::as_str).collect();
    if rest.first().copied() != Some("notes") {
        return None;
    }
    match (method, rest.as_slice()) {
        (MethodKind::Post, ["notes", "imports"]) => Some(Action::Import(ImportAction::BatchCreate)),
        (MethodKind::Get, ["notes", "imports"]) => Some(Action::Import(ImportAction::BatchesList)),
        (MethodKind::Get, ["notes", "imports", _]) => Some(Action::Import(ImportAction::BatchGet)),
        (MethodKind::Post, ["notes", "imports", _, "run"]) => {
            Some(Action::Import(ImportAction::BatchRun))
        }
        (MethodKind::Post, ["notes", "imports", _, "cancel"]) => {
            Some(Action::Import(ImportAction::BatchCancel))
        }
        (MethodKind::Get, ["notes", "imports", _, "items"]) => {
            Some(Action::Import(ImportAction::ItemsList))
        }
        (MethodKind::Patch, ["notes", "imports", _, "items", _]) => {
            Some(Action::Import(ImportAction::ItemCorrect))
        }
        (MethodKind::Post, ["notes", "imports", _, "items", _, "resolve"]) => {
            Some(Action::Import(ImportAction::ItemResolve))
        }
        (MethodKind::Get, ["notes", "notebooks", _, "members"]) => Some(Action::ListMembers),
        (MethodKind::Post, ["notes", "notebooks", _, "members"]) => Some(Action::SetMember),
        (MethodKind::Delete, ["notes", "notebooks", _, "members", _]) => Some(Action::RevokeMember),
        (MethodKind::Get, ["notes", p, "attachments"]) if is_page_segment(p) => {
            Some(Action::ListAttachments)
        }
        (MethodKind::Post, ["notes", p, "attachments"]) if is_page_segment(p) => {
            Some(Action::AddAttachments)
        }
        (MethodKind::Delete, ["notes", p, "attachments", _]) if is_page_segment(p) => {
            Some(Action::RemoveAttachment)
        }
        (MethodKind::Get, ["notes", p, "attachments", _, "content", _]) if is_page_segment(p) => {
            Some(Action::Download)
        }
        (MethodKind::Post, ["notes", "sections", _, "pages-with-attachments"]) => {
            Some(Action::CreateAttached)
        }
        (MethodKind::Get, ["notes", "notebooks"]) => Some(Action::ListNotebooks),
        (MethodKind::Post, ["notes", "notebooks"]) => Some(Action::CreateNotebook),
        (MethodKind::Patch, ["notes", "notebooks", _]) => Some(Action::RenameNotebook),
        (MethodKind::Delete, ["notes", "notebooks", _]) => Some(Action::DeleteNotebook),
        (MethodKind::Post, ["notes", "notebooks", _, "sections"]) => Some(Action::CreateSection),
        (MethodKind::Get, ["notes", "notebooks", _, "tree"]) => Some(Action::Tree),
        (MethodKind::Patch, ["notes", "sections", _]) => Some(Action::RenameSection),
        (MethodKind::Delete, ["notes", "sections", _]) => Some(Action::DeleteSection),
        (MethodKind::Post, ["notes", "sections", _, "pages"]) => Some(Action::CreatePage),
        (MethodKind::Get, ["notes", "search"]) => Some(Action::Search),
        (MethodKind::Get, ["notes", "quick"]) => Some(Action::ListQuick),
        (MethodKind::Post, ["notes", "quick"]) => Some(Action::CreateQuickPage),
        (MethodKind::Post, ["notes", "quick", "from-mail"]) => Some(Action::QuickPageFromMail),
        (MethodKind::Get, ["notes", "by-mail"]) => Some(Action::GetPageByMail),
        (MethodKind::Post, ["notes", page, "mail-refs"]) if is_page_segment(page) => {
            Some(Action::AttachMailRef)
        }
        (MethodKind::Delete, ["notes", page, "mail-refs", _]) if is_page_segment(page) => {
            Some(Action::DetachMailRef)
        }
        (MethodKind::Get, ["notes", page]) if is_page_segment(page) => Some(Action::GetPage),
        (MethodKind::Patch, ["notes", page]) if is_page_segment(page) => Some(Action::SavePage),
        (MethodKind::Delete, ["notes", page]) if is_page_segment(page) => Some(Action::DeletePage),
        (MethodKind::Post, ["notes", page, "move"]) if is_page_segment(page) => {
            Some(Action::MovePage)
        }
        (MethodKind::Post, ["notes", page, "copy"]) if is_page_segment(page) => {
            Some(Action::CopyPage)
        }
        _ => None,
    }
}

/// `/api/notes/{pageId}` or `/api/notes/{pageId}/...` target.
fn page_id_from_path(raw_path: &str) -> Option<String> {
    let segments = decoded_segments(raw_path);
    if segments.get(1).map(String::as_str) != Some("api")
        || segments.get(2).map(String::as_str) != Some("notes")
    {
        return None;
    }
    segments.get(3).cloned()
}

/// `/api/notes/{pageId}/mail-refs/{refId}` target.
fn ref_id_from_path(raw_path: &str) -> Option<String> {
    let segments = decoded_segments(raw_path);
    if segments.get(1).map(String::as_str) != Some("api")
        || segments.get(2).map(String::as_str) != Some("notes")
        || segments.get(4).map(String::as_str) != Some("mail-refs")
    {
        return None;
    }
    segments.get(5).cloned()
}

/// `/api/notes/notebooks/{id}` or `/api/notes/sections/{id}` collection target.
fn collection_id_from_path(raw_path: &str) -> Option<String> {
    let segments = decoded_segments(raw_path);
    if segments.get(1).map(String::as_str) != Some("api")
        || segments.get(2).map(String::as_str) != Some("notes")
    {
        return None;
    }
    segments.get(4).cloned()
}

fn uuid_bytes(canonical: &str) -> Option<[u8; 16]> {
    let hex: String = canonical.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        let start = index * 2;
        let pair = hex.get(start..start + 2)?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

fn if_match(r: &Request<Body>, prefix: &str) -> Option<i64> {
    let tags = r.headers().get_all("if-match");
    let mut values = tags.iter();
    let tag = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let digits = tag
        .strip_prefix('"')?
        .strip_suffix('"')?
        .strip_prefix(prefix)?;
    decimal(digits)
}

fn idempotency_key(r: &Request<Body>) -> Option<[u8; 16]> {
    let headers = r.headers().get_all("idempotency-key");
    let mut keys = headers.iter();
    let raw = keys.next()?.to_str().ok()?;
    if keys.next().is_some() {
        return None;
    }
    let canonical = setjoin_contracts::ids::parse_nonzero_uuid(raw.trim())?;
    uuid_bytes(&canonical)
}

fn json_response(status: u16, value: &Value, c: &RequestContext, id: String) -> Response<Body> {
    let mut response =
        crate::jmap::reply::response(setjoin_http_wire::json_line(value), c.identity.proto, id);
    *response.status_mut() =
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    response.headers_mut().insert(
        "cache-control",
        hyper::header::HeaderValue::from_static(NO_STORE),
    );
    response
}

fn problem(
    status: u16,
    detail: &str,
    kind: Option<&str>,
    code: Option<&str>,
    path: &str,
    c: &RequestContext,
    id: String,
    extra: Option<&Value>,
) -> Response<Body> {
    let mut builder = crate::problem::Problem::new(status, detail).instance(path);
    if let Some(kind) = kind {
        builder = builder.kind(kind);
    }
    if let Some(code) = code {
        builder = builder.code(code);
    }
    let mut raw = builder.body();
    if let Some(extra) = extra {
        if let Ok(mut base) = serde_json::from_str::<Value>(&raw) {
            if let (Some(base_obj), Some(extra_obj)) = (base.as_object_mut(), extra.as_object()) {
                for (key, value) in extra_obj {
                    base_obj.insert(key.clone(), value.clone());
                }
                raw = base.to_string();
            }
        }
    }
    let mut response = crate::jmap::reply::response(raw, c.identity.proto, id);
    *response.status_mut() =
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    response.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("application/problem+json"),
    );
    response.headers_mut().insert(
        "cache-control",
        hyper::header::HeaderValue::from_static(NO_STORE),
    );
    response
}

fn notes_problem(
    status: u16,
    detail: &str,
    slug: &str,
    path: &str,
    c: &RequestContext,
    id: String,
    extra: Option<&Value>,
) -> Response<Body> {
    let kind = if slug.is_empty() {
        "about:blank".to_owned()
    } else {
        format!("https://setjoin.com/problems/notes/{slug}")
    };
    problem(
        status,
        detail,
        Some(&kind),
        if slug.is_empty() { None } else { Some(slug) },
        path,
        c,
        id,
        extra,
    )
}

fn conflict_extras(failure: &StatementFailure) -> Value {
    let mut out = serde_json::Map::new();
    if let Some(hint) = failure
        .hint
        .as_deref()
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
    {
        for key in [
            "currentSourceTreeVersion",
            "currentTargetTreeVersion",
            "currentRevision",
            "conflictCopyId",
            "conflictCopyRevision",
        ] {
            if let Some(value) = hint.get(key) {
                out.insert(key.to_owned(), value.clone());
            }
        }
    }
    Value::Object(out)
}

fn failure_response(
    failure: &StatementFailure,
    path: &str,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    let hint_slug = failure
        .hint
        .as_deref()
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|value| value.get("slug").and_then(Value::as_str).map(str::to_owned));
    let code = failure.sqlstate.as_deref().unwrap_or("");
    match code {
        "BZ344" => notes_problem(
            412,
            "precondition failed",
            "notes_precondition_failed",
            path,
            c,
            id,
            None,
        ),
        "BZ345" => notes_problem(
            503,
            "attachment unavailable",
            "notes_blob_unavailable",
            path,
            c,
            id,
            None,
        ),
        "BZ334" => notes_problem(404, "not found", "notes_not_found", path, c, id, None),
        "BZ335" | "BZ040" => notes_problem(
            400,
            "invalid request",
            hint_slug.as_deref().unwrap_or("notes_invalid_request"),
            path,
            c,
            id,
            None,
        ),
        "BZ336" => notes_problem(
            413,
            "document too large",
            "notes_document_too_large",
            path,
            c,
            id,
            None,
        ),
        "BZ337" => notes_problem(
            409,
            "revision conflict",
            "notes_revision_conflict",
            path,
            c,
            id,
            Some(&conflict_extras(failure)),
        ),
        "BZ338" => {
            let slug = hint_slug.as_deref().unwrap_or("notes_tree_conflict");
            let detail = if slug == "notes_mail_ref_conflict" {
                "mail reference conflict"
            } else {
                "tree version conflict"
            };
            notes_problem(
                409,
                detail,
                slug,
                path,
                c,
                id,
                Some(&conflict_extras(failure)),
            )
        }
        "BZ339" => notes_problem(
            409,
            "idempotency key conflict",
            "notes_idempotency_conflict",
            path,
            c,
            id,
            None,
        ),
        "BZ340" => notes_problem(
            409,
            "notebook is not empty",
            "notes_notebook_not_empty",
            path,
            c,
            id,
            None,
        ),
        "BZ341" => notes_problem(
            409,
            "section is not empty",
            "notes_section_not_empty",
            path,
            c,
            id,
            None,
        ),
        "BZ342" => notes_problem(
            409,
            "quick notes container is protected",
            "notes_quick_container_protected",
            path,
            c,
            id,
            None,
        ),
        "BZ343" => notes_problem(
            409,
            "notes tree limit exceeded",
            "notes_subtree_limit",
            path,
            c,
            id,
            None,
        ),
        _ => notes_problem(500, "request failed", "", path, c, id, None),
    }
}

fn committed_json(
    outcome: CommandOutcome<Value, StatementFailure>,
    status: u16,
    path: &str,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    match outcome {
        CommandOutcome::Committed(value) => json_response(status, &value, c, id),
        CommandOutcome::Unknown { .. } => notes_problem(
            503,
            "service unavailable",
            "notes_outcome_unknown",
            path,
            c,
            id,
            None,
        ),
        CommandOutcome::RolledBack(Rejection::Body(failure))
        | CommandOutcome::RolledBack(Rejection::Statement(failure)) => {
            failure_response(&failure, path, c, id)
        }
        CommandOutcome::RolledBack(_) => notes_problem(
            503,
            "service unavailable",
            "notes_outcome_unknown",
            path,
            c,
            id,
            None,
        ),
    }
}

fn committed_no_content(
    outcome: CommandOutcome<Value, StatementFailure>,
    path: &str,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    match outcome {
        CommandOutcome::Committed(_) => {
            setjoin_http_wire::response::no_content(c.identity.proto, &id)
        }
        CommandOutcome::Unknown { .. } => notes_problem(
            503,
            "service unavailable",
            "notes_outcome_unknown",
            path,
            c,
            id,
            None,
        ),
        CommandOutcome::RolledBack(Rejection::Body(failure))
        | CommandOutcome::RolledBack(Rejection::Statement(failure)) => {
            failure_response(&failure, path, c, id)
        }
        CommandOutcome::RolledBack(_) => notes_problem(
            503,
            "service unavailable",
            "notes_outcome_unknown",
            path,
            c,
            id,
            None,
        ),
    }
}

fn read_failure(err: JsonBodyError, path: &str, c: &RequestContext, id: String) -> Response<Body> {
    match err {
        JsonBodyError::TooLarge => notes_problem(
            413,
            "document too large",
            "notes_document_too_large",
            path,
            c,
            id,
            None,
        ),
        JsonBodyError::Invalid | JsonBodyError::Trailing => notes_problem(
            400,
            "invalid request",
            "notes_invalid_request",
            path,
            c,
            id,
            None,
        ),
    }
}

async fn read_body<T: DeserializeOwned>(r: &mut Request<Body>) -> Result<T, JsonBodyError> {
    read_bounded_json::<Object<T>>(r, BODY_LIMIT)
        .await
        .map(|Object(value)| value)
}

async fn not_entitled(
    c: &RequestContext,
    factory: &setjoin_authz::principals::TxFactory,
    user: &setjoin_authz::principals::UserPrincipal,
    path: &str,
    id: String,
) -> Response<Body> {
    let ip = c.identity.client_ip.to_string();
    let _ = tokio::time::timeout(
        setjoin_authz::precheck_timeout(),
        factory.audit_app_blocked(user, "notes", &ip),
    )
    .await;
    let detail = "Access to this application is not permitted for your account.";
    let mut response = notes_problem(403, detail, "forbidden", path, c, id, None);
    crate::problem::set_body(
        &mut response,
        crate::problem::Problem::new(403, detail)
            .kind("https://setjoin.com/errors/forbidden")
            .instance(path)
            .body(),
    );
    response
}

impl<K: KeySource + 'static> Intercept for NotesRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }

    fn matches(&self, r: &Request<Body>) -> bool {
        let Some(method) = method_kind(r.method()) else {
            return false;
        };
        classify(r.uri().path(), method).is_some()
    }

    fn admits_member(&self, h: hyper::HeaderMap, s: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_user_request(&exec, &keys, &issuer, &h, s)
                .await
                .is_some()
        })
    }

    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let download = method_kind(r.method()).and_then(|m| classify(r.uri().path(), m))
            == Some(Action::Download);
        let response = self.dispatch(r, c);
        Box::pin(async move {
            let mut response = response.await;
            if download {
                response.headers_mut().insert(
                    "cache-control",
                    hyper::header::HeaderValue::from_static("private, no-store"),
                );
            }
            response
        })
    }
}

impl<K: KeySource + 'static> NotesRoute<K> {
    fn dispatch(&self, mut r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let transfers = self.transfers.clone();
        let (exec, keys, issuer, factory) = (
            self.exec.clone(),
            self.keys.clone(),
            self.issuer.clone(),
            self.tx_factory.clone(),
        );
        Box::pin(async move {
            let Some(method) = method_kind(r.method()) else {
                return notes_problem(
                    404,
                    "not found",
                    "notes_not_found",
                    &setjoin_http_wire::query::segment_path(r.uri().path()),
                    &c,
                    crate::jmap::reply::request_id(r.headers().get("x-request-id"), [0; 16]),
                    None,
                );
            };
            let Some(action) = classify(r.uri().path(), method) else {
                return notes_problem(
                    404,
                    "not found",
                    "notes_not_found",
                    &setjoin_http_wire::query::segment_path(r.uri().path()),
                    &c,
                    crate::jmap::reply::request_id(r.headers().get("x-request-id"), [0; 16]),
                    None,
                );
            };
            let Some(operation) = crate::jmap::random() else {
                let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), [0; 16]);
                return notes_problem(
                    503,
                    "service unavailable",
                    "notes_outcome_unknown",
                    &setjoin_http_wire::query::segment_path(r.uri().path()),
                    &c,
                    id,
                    None,
                );
            };
            let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), operation);
            let path_text = setjoin_http_wire::query::segment_path(r.uri().path());
            let verdict =
                crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::User).await;
            let auth = match verdict {
                Ok(auth) => auth,
                Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
            };
            match setjoin_notes::feature_enabled(&factory).await {
                Ok(true) => {}
                Ok(false) => {
                    return notes_problem(
                        404,
                        "not found",
                        "notes_not_found",
                        &path_text,
                        &c,
                        id,
                        None,
                    )
                }
                Err(_) => {
                    return problem(
                        503,
                        "service unavailable",
                        None,
                        None,
                        &path_text,
                        &c,
                        id,
                        None,
                    )
                }
            }
            let client_ip = c.identity.client_ip.to_string();
            let Ok(user) = factory.mint_user_from_authorized(&auth, &client_ip).await else {
                return notes_problem(500, "request failed", "", &path_text, &c, id, None);
            };
            match setjoin_notes::app_entitled(&factory, &user).await {
                Ok(true) => {}
                Ok(false) => return not_entitled(&c, &factory, &user, &path_text, id).await,
                Err(_) => {
                    return problem(
                        503,
                        "service unavailable",
                        None,
                        None,
                        &path_text,
                        &c,
                        id,
                        None,
                    )
                }
            }
            let request_header = setjoin_http_wire::input::header_text(&r, "x-request-id");
            let trimmed_header = request_header.trim();
            let request_param = if trimmed_header.is_empty() {
                None
            } else {
                Some(trimmed_header)
            };
            let ip_param = Some(client_ip.as_str());
            let invalid = || read_failure(JsonBodyError::Invalid, &path_text, &c, id.clone());
            let mutation = |operation| Mutation {
                operation,
                request_id: request_param,
                ip: ip_param,
            };
            match action {
                Action::Import(import) => {
                    let segments = decoded_segments(r.uri().path());
                    let batch = segments.get(4).map(String::as_str);
                    let item = segments.get(6).map(String::as_str);
                    if method == MethodKind::Get {
                        let (pairs, malformed) =
                            setjoin_http_wire::query::parse_query(r.uri().query());
                        let mut params = BTreeMap::new();
                        let bad_query = || {
                            notes_problem(
                                400,
                                "invalid request",
                                "notes_invalid_query",
                                &path_text,
                                &c,
                                id.clone(),
                                None,
                            )
                        };
                        if malformed {
                            return bad_query();
                        }
                        for (key, value) in pairs {
                            if import == ImportAction::BatchGet
                                || !(matches!(key.as_str(), "limit" | "cursor")
                                    || (import == ImportAction::ItemsList && key == "state"))
                                || params.insert(key, value).is_some()
                            {
                                return bad_query();
                            }
                        }
                        let Ok(limit) = params.get("limit").map(|v| v.parse::<i32>()).transpose()
                        else {
                            return bad_query();
                        };
                        let query = outlook_import::Query {
                            action: import,
                            batch,
                            limit: limit.unwrap_or(50),
                            state: params.get("state").map(String::as_str),
                            cursor: params.get("cursor").map(String::as_str),
                        };
                        return match outlook_import::read(&factory, &user, query).await {
                            Ok(value) => json_response(200, &value, &c, id),
                            Err(error) => failure_response(&error, &path_text, &c, id),
                        };
                    }
                    let Some(operation) = idempotency_key(&r) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let create = import == ImportAction::BatchCreate;
                    let cap = if create {
                        IMPORT_BODY_LIMIT
                    } else {
                        BODY_LIMIT
                    };
                    let raw = match setjoin_http_wire::input::read_body(&mut r, cap).await {
                        Ok(raw) => raw,
                        Err(413) => {
                            return read_failure(JsonBodyError::TooLarge, &path_text, &c, id)
                        }
                        Err(_) => return read_failure(JsonBodyError::Invalid, &path_text, &c, id),
                    };
                    let cmd = outlook_import::Write {
                        action: import,
                        batch,
                        item,
                        raw: &raw,
                        operation,
                        ip: &client_ip,
                    };
                    committed_json(
                        outlook_import::write(&factory, &user, cmd).await,
                        if create { 201 } else { 200 },
                        &path_text,
                        &c,
                        id,
                    )
                }
                Action::ListMembers | Action::ListAttachments => {
                    let (kind, target) = if action == Action::ListMembers {
                        (Collection::Members, collection_id_from_path(r.uri().path()))
                    } else {
                        (Collection::Attachments, page_id_from_path(r.uri().path()))
                    };
                    let Some(target) = target else {
                        return invalid();
                    };
                    match sharing::list(&factory, &user, kind, &target).await {
                        Ok(value) => json_response(200, &value, &c, id),
                        Err(e) => failure_response(&e, &path_text, &c, id),
                    }
                }
                Action::SetMember => {
                    let (Some(idem), Some(notebook)) =
                        (idempotency_key(&r), collection_id_from_path(r.uri().path()))
                    else {
                        return invalid();
                    };
                    let body: MemberBody = match read_body(&mut r).await {
                        Ok(body) => body,
                        Err(e) => return read_failure(e, &path_text, &c, id),
                    };
                    let (Some(user_id), Some(acl)) =
                        (decimal(&body.user_id), decimal(&body.expected_acl_version))
                    else {
                        return invalid();
                    };
                    let grant = Grant {
                        user_id,
                        role: &body.role,
                        download: body.can_download_attachments,
                        acl,
                    };
                    let outcome = mutation(idem)
                        .member_set(&factory, &user, &notebook, grant)
                        .await;
                    committed_json(outcome, 200, &path_text, &c, id)
                }
                Action::RevokeMember | Action::RemoveAttachment => {
                    let Some(idem) = idempotency_key(&r) else {
                        return invalid();
                    };
                    let segments = decoded_segments(r.uri().path());
                    let outcome = if action == Action::RevokeMember {
                        let (Some(acl), Some(member)) =
                            (if_match(&r, "acl-"), decimal(&segments[6]))
                        else {
                            return invalid();
                        };
                        mutation(idem)
                            .member_revoke(&factory, &user, &segments[4], member, acl)
                            .await
                    } else {
                        let Some(revision) = if_match(&r, "page-") else {
                            return invalid();
                        };
                        mutation(idem)
                            .attachment_remove(
                                &factory,
                                &user,
                                &segments[3],
                                &segments[5],
                                revision,
                            )
                            .await
                    };
                    committed_no_content(outcome, &path_text, &c, id)
                }
                Action::Download | Action::CreateAttached | Action::AddAttachments => {
                    let Some(transfers) = transfers else {
                        return notes_problem(
                            503,
                            "attachment unavailable",
                            "notes_blob_unavailable",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let context = transfers::TransferContext {
                        factory: &factory,
                        user: &user,
                        request: &c,
                        path: &path_text,
                        id: &id,
                    };
                    if action == Action::Download {
                        return transfers.download(&context, &r, &auth).await;
                    }
                    let Some(idem) = idempotency_key(&r) else {
                        return invalid();
                    };
                    transfers
                        .upload(
                            &context,
                            r,
                            action == Action::CreateAttached,
                            mutation(idem),
                        )
                        .await
                }
                Action::ListNotebooks => match setjoin_notes::notebooks_list(&factory, &user).await
                {
                    Ok(value) => json_response(200, &value, &c, id),
                    Err(error) => failure_response(&error, &path_text, &c, id),
                },
                Action::CreateNotebook => {
                    let Some(idem) = idempotency_key(&r) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let body: CreateNotebookBody = match read_body(&mut r).await {
                        Ok(body) => body,
                        Err(error) => return read_failure(error, &path_text, &c, id),
                    };
                    if body.is_shared {
                        let outcome = mutation(idem)
                            .shared_notebook(&factory, &user, &body.title)
                            .await;
                        return committed_json(outcome, 201, &path_text, &c, id);
                    }
                    let outcome = setjoin_notes::notebook_create(
                        &factory,
                        &user,
                        &body.title,
                        idem,
                        request_param,
                        ip_param,
                    )
                    .await;
                    committed_json(outcome, 201, &path_text, &c, id)
                }
                Action::RenameNotebook => {
                    let Some(idem) = idempotency_key(&r) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let Some(target) = collection_id_from_path(r.uri().path())
                    /* notebook_rename */
                    else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let body: TitleBody = match read_body(&mut r).await {
                        Ok(body) => body,
                        Err(error) => return read_failure(error, &path_text, &c, id),
                    };
                    let outcome = setjoin_notes::notebook_rename(
                        &factory,
                        &user,
                        &target,
                        &body.title,
                        idem,
                        request_param,
                        ip_param,
                    )
                    .await;
                    committed_json(outcome, 200, &path_text, &c, id)
                }
                Action::DeleteNotebook => {
                    let Some(idem) = idempotency_key(&r) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let Some(target) = collection_id_from_path(r.uri().path())
                    /* notebook_delete */
                    else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let outcome = setjoin_notes::notebook_delete(
                        &factory,
                        &user,
                        &target,
                        idem,
                        request_param,
                        ip_param,
                    )
                    .await;
                    committed_no_content(outcome, &path_text, &c, id)
                }
                Action::CreateSection => {
                    let Some(idem) = idempotency_key(&r) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let Some(notebook) = collection_id_from_path(r.uri().path())
                    /* section_create */
                    else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let body: TitleBody = match read_body(&mut r).await {
                        Ok(body) => body,
                        Err(error) => return read_failure(error, &path_text, &c, id),
                    };
                    let outcome = setjoin_notes::section_create(
                        &factory,
                        &user,
                        &notebook,
                        &body.title,
                        idem,
                        request_param,
                        ip_param,
                    )
                    .await;
                    committed_json(outcome, 201, &path_text, &c, id)
                }
                Action::Tree => {
                    let Some(notebook) = collection_id_from_path(r.uri().path())
                    /* tree */
                    else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    match setjoin_notes::tree(&factory, &user, &notebook).await {
                        Ok(Some(value)) => json_response(200, &value, &c, id),
                        Ok(None) => notes_problem(
                            404,
                            "not found",
                            "notes_not_found",
                            &path_text,
                            &c,
                            id,
                            None,
                        ),
                        Err(error) => failure_response(&error, &path_text, &c, id),
                    }
                }
                Action::RenameSection => {
                    let Some(idem) = idempotency_key(&r) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let Some(section) = collection_id_from_path(r.uri().path())
                    /* section_rename */
                    else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let body: TitleBody = match read_body(&mut r).await {
                        Ok(body) => body,
                        Err(error) => return read_failure(error, &path_text, &c, id),
                    };
                    let outcome = setjoin_notes::section_rename(
                        &factory,
                        &user,
                        &section,
                        &body.title,
                        idem,
                        request_param,
                        ip_param,
                    )
                    .await;
                    committed_json(outcome, 200, &path_text, &c, id)
                }
                Action::DeleteSection => {
                    let Some(idem) = idempotency_key(&r) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let Some(section) = collection_id_from_path(r.uri().path())
                    /* section_delete */
                    else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let outcome = setjoin_notes::section_delete(
                        &factory,
                        &user,
                        &section,
                        idem,
                        request_param,
                        ip_param,
                    )
                    .await;
                    committed_no_content(outcome, &path_text, &c, id)
                }
                Action::CreatePage => {
                    let Some(idem) = idempotency_key(&r) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let Some(section) = collection_id_from_path(r.uri().path())
                    /* page_create */
                    else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let body: CreatePageBody = match read_body(&mut r).await {
                        Ok(body) => body,
                        Err(error) => return read_failure(error, &path_text, &c, id),
                    };
                    let outcome = setjoin_notes::page_create(
                        &factory,
                        &user,
                        &section,
                        body.title.as_deref(),
                        body.content.as_ref(),
                        body.parent_page_id.as_deref(),
                        body.before_page_id.as_deref(),
                        body.after_page_id.as_deref(),
                        idem,
                        request_param,
                        ip_param,
                    )
                    .await;
                    committed_json(outcome, 201, &path_text, &c, id)
                }
                Action::Search => {
                    let (pairs, malformed) = setjoin_http_wire::query::parse_query(r.uri().query());
                    if malformed {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_query",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    }
                    let mut params = BTreeMap::new();
                    for (key, value) in pairs {
                        if !matches!(
                            key.as_str(),
                            "q" | "notebookId" | "sectionId" | "category" | "limit" | "cursor"
                        ) || params.insert(key, value).is_some()
                        {
                            return notes_problem(
                                400,
                                "invalid request",
                                "notes_invalid_query",
                                &path_text,
                                &c,
                                id,
                                None,
                            );
                        }
                    }
                    let raw_q = params.get("q").map(String::as_str).unwrap_or("");
                    let normalized_cat = match setjoin_notes::canonical::validate_category_filter(
                        params.get("category").map(String::as_str),
                    ) {
                        Ok(value) => value,
                        Err(error) => {
                            return failure_response(
                                &error.failure(error.slug()),
                                &path_text,
                                &c,
                                id,
                            )
                        }
                    };
                    if setjoin_notes::canonical::trim_ws(raw_q).is_empty()
                        && normalized_cat.is_none()
                    {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_query",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    }
                    let limit = match params.get("limit") {
                        None => setjoin_notes::canonical::SEARCH_LIMIT_DEFAULT,
                        Some(raw) => match raw.trim().parse::<i32>() {
                            Ok(value)
                                if (1..=setjoin_notes::canonical::SEARCH_LIMIT_MAX)
                                    .contains(&value) =>
                            {
                                value
                            }
                            _ => {
                                return notes_problem(
                                    400,
                                    "invalid request",
                                    "notes_invalid_query",
                                    &path_text,
                                    &c,
                                    id,
                                    None,
                                )
                            }
                        },
                    };
                    let query = setjoin_notes::SearchQuery {
                        q: raw_q,
                        notebook_id: params.get("notebookId").map(String::as_str),
                        section_id: params.get("sectionId").map(String::as_str),
                        category: normalized_cat.as_deref(),
                        limit,
                        cursor: params.get("cursor").map(String::as_str),
                    };
                    match setjoin_notes::search(&factory, &user, &query).await {
                        Ok(value) => json_response(200, &value, &c, id),
                        Err(error) => failure_response(&error, &path_text, &c, id),
                    }
                }
                Action::ListQuick => {
                    let (pairs, malformed) = setjoin_http_wire::query::parse_query(r.uri().query());
                    if malformed {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_query",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    }
                    let mut params = BTreeMap::new();
                    for (key, value) in pairs {
                        if !matches!(key.as_str(), "category" | "limit" | "cursor")
                            || params.insert(key, value).is_some()
                        {
                            return notes_problem(
                                400,
                                "invalid request",
                                "notes_invalid_query",
                                &path_text,
                                &c,
                                id,
                                None,
                            );
                        }
                    }
                    let limit = match params.get("limit") {
                        None => setjoin_notes::canonical::SEARCH_LIMIT_DEFAULT,
                        Some(raw) => match raw.trim().parse::<i32>() {
                            Ok(value)
                                if (1..=setjoin_notes::canonical::SEARCH_LIMIT_MAX)
                                    .contains(&value) =>
                            {
                                value
                            }
                            _ => {
                                return notes_problem(
                                    400,
                                    "invalid request",
                                    "notes_invalid_query",
                                    &path_text,
                                    &c,
                                    id,
                                    None,
                                )
                            }
                        },
                    };
                    let query = setjoin_notes::QuickListQuery {
                        category: params.get("category").map(String::as_str),
                        limit,
                        cursor: params.get("cursor").map(String::as_str),
                    };
                    match setjoin_notes::quick_list(&factory, &user, &query).await {
                        Ok(value) => json_response(200, &value, &c, id),
                        Err(error) => failure_response(&error, &path_text, &c, id),
                    }
                }
                Action::CreateQuickPage => {
                    let Some(idem) = idempotency_key(&r) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let body: CreateQuickPageBody = match read_body(&mut r).await {
                        Ok(body) => body,
                        Err(error) => return read_failure(error, &path_text, &c, id),
                    };
                    let title = body.title.unwrap_or_default();
                    let content = body
                        .content
                        .unwrap_or_else(setjoin_notes::canonical::empty_document);
                    let categories = body.categories.unwrap_or_default();
                    let outcome = setjoin_notes::quick_page_create(
                        &factory,
                        &user,
                        &title,
                        &content,
                        &categories,
                        body.color.as_deref(),
                        idem,
                        request_param,
                        ip_param,
                    )
                    .await;
                    committed_json(outcome, 201, &path_text, &c, id)
                }
                Action::QuickPageFromMail => {
                    let Some(idem) = idempotency_key(&r) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let body: QuickPageFromMailBody = match read_body(&mut r).await {
                        Ok(body) => body,
                        Err(error) => return read_failure(error, &path_text, &c, id),
                    };
                    let title = body.title.unwrap_or_default();
                    let content = body
                        .content
                        .unwrap_or_else(setjoin_notes::canonical::empty_document);
                    let categories = body.categories.unwrap_or_default();
                    let outcome = setjoin_notes::quick_page_from_mail(
                        &factory,
                        &user,
                        body.mailbox_id,
                        body.message_id,
                        &body.received_at,
                        &title,
                        &content,
                        &categories,
                        body.color.as_deref(),
                        idem,
                        request_param,
                        ip_param,
                    )
                    .await;
                    match outcome {
                        CommandOutcome::Committed(value)
                            if value.get("outcome").and_then(Value::as_str) == Some("existing") =>
                        {
                            json_response(200, &value, &c, id)
                        }
                        other => committed_json(other, 201, &path_text, &c, id),
                    }
                }
                Action::GetPageByMail => {
                    let (pairs, malformed) = setjoin_http_wire::query::parse_query(r.uri().query());
                    if malformed {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_query",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    }
                    let mut params = BTreeMap::new();
                    for (key, value) in pairs {
                        if !matches!(key.as_str(), "mailboxId" | "messageId" | "receivedAt")
                            || params.insert(key, value).is_some()
                        {
                            return notes_problem(
                                400,
                                "invalid request",
                                "notes_invalid_query",
                                &path_text,
                                &c,
                                id,
                                None,
                            );
                        }
                    }
                    let (Some(mb_raw), Some(msg_raw), Some(ts_raw)) = (
                        params.get("mailboxId"),
                        params.get("messageId"),
                        params.get("receivedAt"),
                    ) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_query",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let (Ok(mailbox_id), Ok(message_id)) =
                        (mb_raw.trim().parse::<i64>(), msg_raw.trim().parse::<i64>())
                    else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_query",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    match setjoin_notes::page_get_by_mail(
                        &factory, &user, mailbox_id, message_id, ts_raw,
                    )
                    .await
                    {
                        Ok(Some(value)) => json_response(200, &value, &c, id),
                        Ok(None) => notes_problem(
                            404,
                            "not found",
                            "notes_not_found",
                            &path_text,
                            &c,
                            id,
                            None,
                        ),
                        Err(error) => failure_response(&error, &path_text, &c, id),
                    }
                }
                Action::AttachMailRef => {
                    let Some(idem) = idempotency_key(&r) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let Some(page) = page_id_from_path(r.uri().path()) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let body: AttachMailRefBody = match read_body(&mut r).await {
                        Ok(body) => body,
                        Err(error) => return read_failure(error, &path_text, &c, id),
                    };
                    let outcome = setjoin_notes::page_mail_ref_attach(
                        &factory,
                        &user,
                        &page,
                        body.mailbox_id,
                        body.message_id,
                        &body.received_at,
                        idem,
                        request_param,
                        ip_param,
                    )
                    .await;
                    match outcome {
                        CommandOutcome::Committed(value)
                            if value.get("outcome").and_then(Value::as_str)
                                == Some("unchanged") =>
                        {
                            json_response(200, &value, &c, id)
                        }
                        other => committed_json(other, 201, &path_text, &c, id),
                    }
                }
                Action::DetachMailRef => {
                    let Some(idem) = idempotency_key(&r) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let (Some(page), Some(ref_id)) = (
                        page_id_from_path(r.uri().path()),
                        ref_id_from_path(r.uri().path()),
                    ) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let outcome = setjoin_notes::page_mail_ref_detach(
                        &factory,
                        &user,
                        &page,
                        &ref_id,
                        idem,
                        request_param,
                        ip_param,
                    )
                    .await;
                    committed_json(outcome, 200, &path_text, &c, id)
                }
                Action::GetPage => {
                    let Some(page) = page_id_from_path(r.uri().path())
                    /* page_get */
                    else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    match setjoin_notes::page_get(&factory, &user, &page).await {
                        Ok(Some(value)) => json_response(200, &value, &c, id),
                        Ok(None) => notes_problem(
                            404,
                            "not found",
                            "notes_not_found",
                            &path_text,
                            &c,
                            id,
                            None,
                        ),
                        Err(error) => failure_response(&error, &path_text, &c, id),
                    }
                }
                Action::SavePage => {
                    let Some(idem) = idempotency_key(&r) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let Some(page) = page_id_from_path(r.uri().path())
                    /* page_save */
                    else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let body: SavePageBody = match read_body(&mut r).await {
                        Ok(body) => body,
                        Err(error) => return read_failure(error, &path_text, &c, id),
                    };
                    let Some(color) = body.color else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let outcome = setjoin_notes::page_save(
                        &factory,
                        &user,
                        &page,
                        body.base_revision,
                        &body.title,
                        &body.content,
                        &body.categories,
                        color.as_deref(),
                        idem,
                        request_param,
                        ip_param,
                    )
                    .await;
                    match outcome {
                        CommandOutcome::Committed(value)
                            if value.get("outcome").and_then(Value::as_str)
                                == Some("conflict_copy") =>
                        {
                            let extras = json!({
                                "currentRevision": value.get("currentRevision").cloned().unwrap_or(Value::Null),
                                "conflictCopyId": value.get("conflictCopyId").cloned().unwrap_or(Value::Null),
                                "conflictCopyRevision": value.get("conflictCopyRevision").cloned().unwrap_or(Value::Null),
                            });
                            notes_problem(
                                409,
                                "revision conflict",
                                "notes_revision_conflict",
                                &path_text,
                                &c,
                                id,
                                Some(&extras),
                            )
                        }
                        other => committed_json(other, 200, &path_text, &c, id),
                    }
                }
                Action::MovePage => {
                    let Some(idem) = idempotency_key(&r) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let Some(page) = page_id_from_path(r.uri().path())
                    /*  */
                    else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let body: MovePageBody = match read_body(&mut r).await {
                        Ok(body) => body,
                        Err(error) => return read_failure(error, &path_text, &c, id),
                    };
                    let outcome = setjoin_notes::page_move(
                        &factory,
                        &user,
                        &page,
                        &body.target_section_id,
                        body.target_parent_page_id.as_deref(),
                        body.before_page_id.as_deref(),
                        body.after_page_id.as_deref(),
                        body.expected_tree_version,
                        body.expected_source_tree_version,
                        body.expected_target_tree_version,
                        idem,
                        request_param,
                        ip_param,
                    )
                    .await;
                    committed_json(outcome, 200, &path_text, &c, id)
                }
                Action::CopyPage => {
                    let Some(idem) = idempotency_key(&r) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let Some(page) = page_id_from_path(r.uri().path())
                    /* page_copy */
                    else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let body: CopyPageBody = match read_body(&mut r).await {
                        Ok(body) => body,
                        Err(error) => return read_failure(error, &path_text, &c, id),
                    };
                    if let Some(Object(share)) = body.share {
                        if body.target_parent_page_id.is_some() || body.title.is_some() {
                            return invalid();
                        }
                        let Some(acl) = decimal(&share.expected_acl_version) else {
                            return invalid();
                        };
                        let share = Share {
                            section: &body.target_section_id,
                            source_revision: share.source_revision,
                            acl,
                            confirmed: share.confirmed,
                            attachments: &share.attachment_ids,
                        };
                        let outcome = mutation(idem)
                            .share_copy(&factory, &user, &page, share)
                            .await;
                        return committed_json(outcome, 201, &path_text, &c, id);
                    }
                    let outcome = setjoin_notes::page_copy(
                        &factory,
                        &user,
                        &page,
                        &body.target_section_id,
                        body.target_parent_page_id.as_deref(),
                        body.title.as_deref(),
                        idem,
                        request_param,
                        ip_param,
                    )
                    .await;
                    committed_json(outcome, 201, &path_text, &c, id)
                }
                Action::DeletePage => {
                    let Some(idem) = idempotency_key(&r) else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let Some(page) = page_id_from_path(r.uri().path())
                    /* page_delete */
                    else {
                        return notes_problem(
                            400,
                            "invalid request",
                            "notes_invalid_request",
                            &path_text,
                            &c,
                            id,
                            None,
                        );
                    };
                    let outcome = setjoin_notes::page_delete(
                        &factory,
                        &user,
                        &page,
                        idem,
                        request_param,
                        ip_param,
                    )
                    .await;
                    committed_json(outcome, 200, &path_text, &c, id)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_routes_and_body_limits() {
        assert_eq!(
            classify("/api/notes/imports", MethodKind::Post),
            Some(Action::Import(ImportAction::BatchCreate))
        );
        assert_eq!(
            classify("/api/notes/imports", MethodKind::Get),
            Some(Action::Import(ImportAction::BatchesList))
        );
        assert_eq!(
            classify("/api/notes/imports/b", MethodKind::Get),
            Some(Action::Import(ImportAction::BatchGet))
        );
        assert_eq!(
            classify("/api/notes/imports/b/run", MethodKind::Post),
            Some(Action::Import(ImportAction::BatchRun))
        );
        assert_eq!(
            classify("/api/notes/imports/b/cancel", MethodKind::Post),
            Some(Action::Import(ImportAction::BatchCancel))
        );
        assert_eq!(
            classify("/api/notes/imports/b/items", MethodKind::Get),
            Some(Action::Import(ImportAction::ItemsList))
        );
        assert_eq!(
            classify("/api/notes/imports/b/items/i", MethodKind::Patch),
            Some(Action::Import(ImportAction::ItemCorrect))
        );
        assert_eq!(
            classify("/api/notes/imports/b/items/i/resolve", MethodKind::Post),
            Some(Action::Import(ImportAction::ItemResolve))
        );
        assert_eq!(BODY_LIMIT, 512 * 1024);
        assert_eq!(IMPORT_BODY_LIMIT, 2 * 1024 * 1024);
    }

    #[test]
    fn sharing_targets_and_strong_preconditions_are_unambiguous() {
        for (method, path, action) in [
            (MethodKind::Get, "notebooks/1/members", Action::ListMembers),
            (MethodKind::Post, "notebooks/1/members", Action::SetMember),
            (
                MethodKind::Delete,
                "notebooks/1/members/7",
                Action::RevokeMember,
            ),
            (MethodKind::Get, "2/attachments", Action::ListAttachments),
            (MethodKind::Post, "2/attachments", Action::AddAttachments),
            (
                MethodKind::Delete,
                "2/attachments/3",
                Action::RemoveAttachment,
            ),
            (
                MethodKind::Get,
                "2/attachments/3/content/owner",
                Action::Download,
            ),
            (
                MethodKind::Post,
                "sections/1/pages-with-attachments",
                Action::CreateAttached,
            ),
        ] {
            assert_eq!(
                classify(&format!("/api/notes/{path}"), method),
                Some(action)
            );
        }
        assert_eq!(
            classify("/api/notes/quick/attachments", MethodKind::Get),
            None
        );
        assert_eq!(
            classify(
                "/api/notes/2/attachments/3%2Fcontent/owner",
                MethodKind::Get
            ),
            None
        );
        let mut req = empty_req("/api/notes/notebooks/1/members/7", Method::DELETE);
        assert_eq!(if_match(&req, "acl-"), None);
        for invalid in [
            "*",
            "acl-1",
            r#"W/"acl-1""#,
            r#""acl-01""#,
            r#""acl--1""#,
            r#""acl-9223372036854775808""#,
            r#""page-1""#,
            r#""acl-1","acl-2""#,
        ] {
            req.headers_mut()
                .insert("if-match", invalid.parse().expect("header"));
            assert_eq!(if_match(&req, "acl-"), None);
        }
        req.headers_mut()
            .insert("if-match", r#""acl-12""#.parse().expect("header"));
        assert_eq!(if_match(&req, "acl-"), Some(12));
        req.headers_mut()
            .append("if-match", r#""acl-12""#.parse().expect("header"));
        assert_eq!(if_match(&req, "acl-"), None);
    }

    #[test]
    fn classify_maps_the_e03_route_set() {
        assert_eq!(
            classify("/api/notes/notebooks", MethodKind::Get),
            Some(Action::ListNotebooks)
        );
        assert_eq!(
            classify("/api/notes/notebooks", MethodKind::Post),
            Some(Action::CreateNotebook)
        );
        assert_eq!(
            classify("/api/notes/search", MethodKind::Get),
            Some(Action::Search)
        );
        assert_eq!(
            classify(
                "/api/notes/notebooks/00000000-0000-4000-8000-000000000001/tree",
                MethodKind::Get
            ),
            Some(Action::Tree)
        );
        assert_eq!(
            classify(
                "/api/notes/00000000-0000-4000-8000-000000000001",
                MethodKind::Patch
            ),
            Some(Action::SavePage)
        );
        assert_eq!(
            classify(
                "/api/notes/00000000-0000-4000-8000-000000000001/move",
                MethodKind::Post
            ),
            Some(Action::MovePage)
        );
        assert_eq!(
            classify(
                "/api/notes/00000000-0000-4000-8000-000000000001/copy",
                MethodKind::Post
            ),
            Some(Action::CopyPage)
        );
        assert_eq!(classify("/api/notes", MethodKind::Get), None);
        assert_eq!(classify("/notes/notebooks", MethodKind::Get), None);
        // Encoded slash inside a path segment cannot be misread as a separator.
        assert_eq!(
            classify("/api/notes/search%2Fextra", MethodKind::Get),
            Some(Action::GetPage)
        );
        for (path, method) in [
            ("/api/notes/", MethodKind::Get),
            ("/api/notes/", MethodKind::Patch),
            ("/api/notes/", MethodKind::Delete),
            ("/api/notes/notebooks", MethodKind::Patch),
            ("/api/notes/notebooks", MethodKind::Delete),
            ("/api/notes/sections", MethodKind::Get),
            ("/api/notes/sections", MethodKind::Patch),
            ("/api/notes/sections", MethodKind::Delete),
            ("/api/notes/search", MethodKind::Patch),
            ("/api/notes/search", MethodKind::Delete),
            ("/api/notes/notebooks/move", MethodKind::Post),
            ("/api/notes/sections/move", MethodKind::Post),
            ("/api/notes/search/copy", MethodKind::Post),
            ("/api/notes/quick", MethodKind::Patch),
            ("/api/notes/quick", MethodKind::Delete),
            ("/api/notes/by-mail", MethodKind::Patch),
            ("/api/notes/by-mail", MethodKind::Delete),
            ("/api/notes/quick/mail-refs", MethodKind::Post),
            ("/api/notes/by-mail/mail-refs", MethodKind::Post),
        ] {
            assert_eq!(classify(path, method), None, "{method:?} {path}");
        }
        assert_eq!(
            classify("/api/notes/quick", MethodKind::Get),
            Some(Action::ListQuick)
        );
        assert_eq!(
            classify("/api/notes/quick", MethodKind::Post),
            Some(Action::CreateQuickPage)
        );
        assert_eq!(
            classify("/api/notes/quick/from-mail", MethodKind::Post),
            Some(Action::QuickPageFromMail)
        );
        assert_eq!(
            classify("/api/notes/by-mail", MethodKind::Get),
            Some(Action::GetPageByMail)
        );
        assert_eq!(
            classify(
                "/api/notes/00000000-0000-4000-8000-000000000001/mail-refs",
                MethodKind::Post
            ),
            Some(Action::AttachMailRef)
        );
        assert_eq!(
            classify(
                "/api/notes/00000000-0000-4000-8000-000000000001/mail-refs/00000000-0000-4000-8000-000000000002",
                MethodKind::Delete
            ),
            Some(Action::DetachMailRef)
        );
        assert_eq!(
            ref_id_from_path(
                "/api/notes/00000000-0000-4000-8000-000000000001/mail-refs/00000000-0000-4000-8000-000000000002"
            )
            .as_deref(),
            Some("00000000-0000-4000-8000-000000000002")
        );
    }

    #[tokio::test]
    async fn bz338_honors_mail_ref_conflict_slug() {
        use http_body_util::BodyExt as _;
        let failure = StatementFailure {
            sqlstate: Some("BZ338".into()),
            message: "mail reference is already attached to another page".into(),
            hint: Some(r#"{"type":"conflict","slug":"notes_mail_ref_conflict"}"#.into()),
        };
        let resp = failure_response(
            &failure,
            "/api/notes/00000000-0000-4000-8000-000000000001/mail-refs",
            &RequestContext {
                identity: crate::ClientIdentity {
                    client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
                    proto: "https",
                },
            },
            "req-1".into(),
        );
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["code"], "notes_mail_ref_conflict");
        assert_eq!(
            body["type"],
            "https://setjoin.com/problems/notes/notes_mail_ref_conflict"
        );
        let fallback = StatementFailure {
            sqlstate: Some("BZ338".into()),
            message: "tree version conflict".into(),
            hint: None,
        };
        let resp2 = failure_response(
            &fallback,
            "/api/notes/00000000-0000-4000-8000-000000000001/move",
            &RequestContext {
                identity: crate::ClientIdentity {
                    client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
                    proto: "https",
                },
            },
            "req-2".into(),
        );
        assert_eq!(resp2.status(), StatusCode::CONFLICT);
        let bytes2 = resp2.into_body().collect().await.unwrap().to_bytes();
        let body2: Value = serde_json::from_slice(&bytes2).unwrap();
        assert_eq!(body2["code"], "notes_tree_conflict");
    }

    #[test]
    fn path_targets_extract_the_owner_id_segment() {
        assert_eq!(
            collection_id_from_path("/api/notes/notebooks/abc").as_deref(),
            Some("abc")
        );
        assert_eq!(
            collection_id_from_path("/api/notes/sections/00000000-0000-4000-8000-000000000001")
                .as_deref(),
            Some("00000000-0000-4000-8000-000000000001")
        );
        assert_eq!(
            page_id_from_path("/api/notes/00000000-0000-4000-8000-000000000001").as_deref(),
            Some("00000000-0000-4000-8000-000000000001")
        );
        assert_eq!(
            page_id_from_path("/api/notes/00000000-0000-4000-8000-000000000001/move").as_deref(),
            Some("00000000-0000-4000-8000-000000000001")
        );
    }

    #[test]
    fn create_page_route_extracts_the_section_id_and_covers_every_route_shape() {
        let page = "00000000-0000-4000-8000-000000000001";
        let notebook = "00000000-0000-4000-8000-000000000002";
        let section = "00000000-0000-4000-8000-000000000003";

        let cases = [
            (
                "/api/notes/notebooks",
                MethodKind::Get,
                Action::ListNotebooks,
            ),
            (
                "/api/notes/notebooks",
                MethodKind::Post,
                Action::CreateNotebook,
            ),
            ("/api/notes/search", MethodKind::Get, Action::Search),
            (
                "/api/notes/sections/11111111-1111-4111-8111-111111111111/pages",
                MethodKind::Post,
                Action::CreatePage,
            ),
            (
                "/api/notes/00000000-0000-4000-8000-000000000001",
                MethodKind::Get,
                Action::GetPage,
            ),
            (
                "/api/notes/00000000-0000-4000-8000-000000000001",
                MethodKind::Patch,
                Action::SavePage,
            ),
            (
                "/api/notes/00000000-0000-4000-8000-000000000001",
                MethodKind::Delete,
                Action::DeletePage,
            ),
            (
                "/api/notes/00000000-0000-4000-8000-000000000001/move",
                MethodKind::Post,
                Action::MovePage,
            ),
            (
                "/api/notes/00000000-0000-4000-8000-000000000001/copy",
                MethodKind::Post,
                Action::CopyPage,
            ),
        ];
        for (path, method, action) in cases {
            assert_eq!(classify(path, method), Some(action), "{path}");
        }

        let create_path = format!("/api/notes/sections/{section}/pages");
        assert_eq!(
            classify(&create_path, MethodKind::Post),
            Some(Action::CreatePage)
        );
        assert_eq!(
            collection_id_from_path(&create_path).as_deref(),
            Some(section)
        );

        let notebook_id_cases = [
            (
                format!("/api/notes/notebooks/{notebook}"),
                MethodKind::Patch,
                Action::RenameNotebook,
            ),
            (
                format!("/api/notes/notebooks/{notebook}"),
                MethodKind::Delete,
                Action::DeleteNotebook,
            ),
            (
                format!("/api/notes/notebooks/{notebook}/sections"),
                MethodKind::Post,
                Action::CreateSection,
            ),
            (
                format!("/api/notes/notebooks/{notebook}/tree"),
                MethodKind::Get,
                Action::Tree,
            ),
        ];
        for (path, method, action) in notebook_id_cases {
            assert_eq!(classify(&path, method), Some(action), "{path}");
            assert_eq!(
                collection_id_from_path(&path).as_deref(),
                Some(notebook),
                "{path}"
            );
        }

        let section_id_cases = [
            (
                format!("/api/notes/sections/{section}"),
                MethodKind::Patch,
                Action::RenameSection,
            ),
            (
                format!("/api/notes/sections/{section}"),
                MethodKind::Delete,
                Action::DeleteSection,
            ),
        ];
        for (path, method, action) in section_id_cases {
            assert_eq!(classify(&path, method), Some(action), "{path}");
            assert_eq!(
                collection_id_from_path(&path).as_deref(),
                Some(section),
                "{path}"
            );
        }

        for (path, method) in [
            (format!("/api/notes/{page}"), MethodKind::Get),
            (format!("/api/notes/{page}"), MethodKind::Patch),
            (format!("/api/notes/{page}"), MethodKind::Delete),
            (format!("/api/notes/{page}/move"), MethodKind::Post),
            (format!("/api/notes/{page}/copy"), MethodKind::Post),
        ] {
            assert_eq!(page_id_from_path(&path).as_deref(), Some(page), "{path}");
            assert!(classify(&path, method).is_some(), "{path}");
        }
    }

    #[test]
    fn move_body_carries_optional_tree_version_expectations() {
        let body: MovePageBody = serde_json::from_value(json!({
            "targetSectionId": "00000000-0000-4000-8000-000000000002",
            "expectedTreeVersion": 4
        }))
        .expect("deserialize move body");
        assert_eq!(body.expected_tree_version, Some(4));
        assert_eq!(body.expected_source_tree_version, None);
        assert_eq!(body.expected_target_tree_version, None);
    }

    #[test]
    fn uuid_bytes_round_trips_the_operation_id() {
        let canonical = "91000100-0000-4000-8000-000000000001";
        let bytes = uuid_bytes(canonical).expect("valid uuid");
        assert_eq!(setjoin_notes::uuid_text(bytes), canonical);
        assert_eq!(uuid_bytes("not-a-uuid"), None);
    }

    #[test]
    fn failure_mapping_covers_the_notes_bz_band() {
        let cases = [
            ("BZ334", 404, "notes_not_found"),
            ("BZ335", 400, "notes_invalid_document"),
            ("BZ336", 413, "notes_document_too_large"),
            ("BZ337", 409, "notes_revision_conflict"),
            ("BZ338", 409, "notes_tree_conflict"),
            ("BZ339", 409, "notes_idempotency_conflict"),
            ("BZ340", 409, "notes_notebook_not_empty"),
            ("BZ341", 409, "notes_section_not_empty"),
            ("BZ342", 409, "notes_quick_container_protected"),
            ("BZ343", 409, "notes_subtree_limit"),
            ("BZ344", 412, "notes_precondition_failed"),
            ("BZ345", 503, "notes_blob_unavailable"),
        ];
        for (code, status, slug) in cases {
            let failure = StatementFailure {
                sqlstate: Some(code.into()),
                message: "ignored".into(),
                hint: Some(
                    json!({"type":"invalidArguments","slug":slug,"currentSourceTreeVersion":7})
                        .to_string(),
                ),
            };
            let c = RequestContext {
                identity: crate::ClientIdentity {
                    client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
                    proto: "https",
                },
            };
            let response = failure_response(&failure, "/notes/x", &c, "test-request".into());
            assert_eq!(response.status().as_u16(), status, "{code}");
            assert_eq!(
                response
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok()),
                Some("application/problem+json")
            );
            assert_eq!(
                response
                    .headers()
                    .get("cache-control")
                    .and_then(|v| v.to_str().ok()),
                Some("no-store")
            );
        }
        let failure = StatementFailure {
            sqlstate: Some("XX000".into()),
            message: "secret table value".into(),
            hint: None,
        };
        let c = RequestContext {
            identity: crate::ClientIdentity {
                client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
                proto: "https",
            },
        };
        let response = failure_response(&failure, "/notes/x", &c, "test-request".into());
        assert_eq!(response.status().as_u16(), 500);
    }

    #[test]
    fn privilege_errors_map_to_internal_error_not_forbidden() {
        let failure = StatementFailure {
            sqlstate: Some("42501".into()),
            message: "permission denied".into(),
            hint: None,
        };
        let c = RequestContext {
            identity: crate::ClientIdentity {
                client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
                proto: "https",
            },
        };
        let response = failure_response(&failure, "/notes/x", &c, "test-request".into());
        assert_eq!(response.status().as_u16(), 500);
        assert_eq!(
            response
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json")
        );
    }

    fn test_ctx() -> RequestContext {
        RequestContext {
            identity: crate::ClientIdentity {
                client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
                proto: "https",
            },
        }
    }

    fn empty_req(uri: &str, method: Method) -> Request<Body> {
        use http_body_util::BodyExt;
        Request::builder()
            .method(method)
            .uri(uri)
            .body(
                http_body_util::Empty::<bytes::Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .expect("request")
    }

    #[test]
    fn method_kind_and_path_helpers_reject_non_notes_inputs() {
        assert_eq!(method_kind(&Method::GET), Some(MethodKind::Get));
        assert_eq!(method_kind(&Method::HEAD), Some(MethodKind::Get));
        assert_eq!(method_kind(&Method::POST), Some(MethodKind::Post));
        assert_eq!(method_kind(&Method::PATCH), Some(MethodKind::Patch));
        assert_eq!(method_kind(&Method::DELETE), Some(MethodKind::Delete));
        assert_eq!(method_kind(&Method::PUT), None);
        assert_eq!(method_kind(&Method::OPTIONS), None);

        assert!(is_page_segment("00000000-0000-4000-8000-000000000001"));
        assert!(!is_page_segment(""));
        for reserved in RESERVED_PAGE_SEGMENTS {
            assert!(!is_page_segment(reserved));
        }

        assert_eq!(page_id_from_path("/notes/abc"), None);
        assert_eq!(page_id_from_path("/api/chat/abc"), None);
        assert_eq!(collection_id_from_path("/notes/notebooks/abc"), None);
        assert_eq!(collection_id_from_path("/api/drive/notebooks/abc"), None);
    }

    #[test]
    fn idempotency_key_validates_nonzero_uuid_header() {
        let missing = empty_req("/api/notes/notebooks", Method::POST);
        assert_eq!(idempotency_key(&missing), None);

        let mut bad = empty_req("/api/notes/notebooks", Method::POST);
        bad.headers_mut()
            .insert("idempotency-key", "not-a-uuid".parse().unwrap());
        assert_eq!(idempotency_key(&bad), None);

        let mut zero = empty_req("/api/notes/notebooks", Method::POST);
        zero.headers_mut().insert(
            "idempotency-key",
            "00000000-0000-0000-0000-000000000000".parse().unwrap(),
        );
        assert_eq!(idempotency_key(&zero), None);

        let mut valid = empty_req("/api/notes/notebooks", Method::POST);
        valid.headers_mut().insert(
            "idempotency-key",
            " 91000100-0000-4000-8000-000000000001 ".parse().unwrap(),
        );
        assert_eq!(
            idempotency_key(&valid).map(setjoin_notes::uuid_text),
            Some("91000100-0000-4000-8000-000000000001".to_owned())
        );
        valid.headers_mut().append(
            "idempotency-key",
            "91000100-0000-4000-8000-000000000002".parse().unwrap(),
        );
        assert_eq!(idempotency_key(&valid), None);
    }

    #[test]
    fn body_deserializers_handle_double_option_color_and_unknown_fields() {
        let title: TitleBody = serde_json::from_value(json!({"title": "Work"})).unwrap();
        assert_eq!(title.title, "Work");
        assert!(serde_json::from_value::<TitleBody>(json!({"title": "Work", "x": 1})).is_err());

        let create: CreatePageBody = serde_json::from_value(json!({})).unwrap();
        assert!(create.title.is_none());
        assert!(create.content.is_none());
        assert!(create.parent_page_id.is_none());
        assert!(create.before_page_id.is_none());
        assert!(create.after_page_id.is_none());

        let omitted: SavePageBody = serde_json::from_value(json!({
            "baseRevision": 1,
            "title": "T",
            "content": {"type": "doc", "content": []},
            "categories": []
        }))
        .unwrap();
        assert_eq!(omitted.color, None);

        let cleared: SavePageBody = serde_json::from_value(json!({
            "baseRevision": 1,
            "title": "T",
            "content": {"type": "doc", "content": []},
            "categories": ["a"],
            "color": null
        }))
        .unwrap();
        assert_eq!(cleared.color, Some(None));

        let set: SavePageBody = serde_json::from_value(json!({
            "baseRevision": 2,
            "title": "T",
            "content": {"type": "doc", "content": []},
            "categories": [],
            "color": "yellow"
        }))
        .unwrap();
        assert_eq!(set.color, Some(Some("yellow".to_owned())));
        assert!(serde_json::from_value::<SavePageBody>(json!({
            "baseRevision": 1,
            "title": "T",
            "content": {"type": "doc", "content": []},
            "categories": [],
            "color": 42
        }))
        .is_err());

        let copy: CopyPageBody = serde_json::from_value(json!({
            "targetSectionId": "00000000-0000-4000-8000-000000000002",
            "title": "Copy"
        }))
        .unwrap();
        assert_eq!(copy.title.as_deref(), Some("Copy"));
        assert!(copy.target_parent_page_id.is_none());
    }

    #[tokio::test]
    async fn response_helpers_map_outcomes_conflicts_and_read_errors() {
        use http_body_util::BodyExt;
        let c = test_ctx();

        let ok = json_response(201, &json!({"id": "1"}), &c, "req-1".into());
        assert_eq!(ok.status().as_u16(), 201);
        assert_eq!(
            ok.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some(NO_STORE)
        );

        let blank = notes_problem(500, "err", "", "/api/notes/x", &c, "req-2".into(), None);
        let blank_body: Value =
            serde_json::from_slice(&blank.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(blank_body["type"], "about:blank");

        let conflict_failure = StatementFailure {
            sqlstate: Some("BZ337".into()),
            message: "conflict".into(),
            hint: Some(
                json!({
                    "slug": "notes_revision_conflict",
                    "currentSourceTreeVersion": 1,
                    "currentTargetTreeVersion": 2,
                    "currentRevision": 3,
                    "conflictCopyId": "abc",
                    "conflictCopyRevision": 1
                })
                .to_string(),
            ),
        };
        let extras = conflict_extras(&conflict_failure);
        assert_eq!(extras["currentSourceTreeVersion"], 1);
        assert_eq!(extras["currentTargetTreeVersion"], 2);
        assert_eq!(extras["currentRevision"], 3);
        assert_eq!(extras["conflictCopyId"], "abc");
        assert_eq!(extras["conflictCopyRevision"], 1);

        let bz040 = failure_response(
            &StatementFailure {
                sqlstate: Some("BZ040".into()),
                message: "bad".into(),
                hint: None,
            },
            "/api/notes/x",
            &c,
            "req-3".into(),
        );
        assert_eq!(bz040.status().as_u16(), 400);

        // committed_json branches
        assert_eq!(
            committed_json(
                CommandOutcome::Committed(json!({"ok": true})),
                200,
                "/api/notes/x",
                &c,
                "r".into()
            )
            .status()
            .as_u16(),
            200
        );
        assert_eq!(
            committed_json(
                CommandOutcome::Unknown {
                    operation: setjoin_contracts::ids::OperationId([1; 16]),
                },
                200,
                "/api/notes/x",
                &c,
                "r".into()
            )
            .status()
            .as_u16(),
            503
        );
        assert_eq!(
            committed_json(
                CommandOutcome::RolledBack(Rejection::Statement(StatementFailure {
                    sqlstate: Some("BZ334".into()),
                    message: "nf".into(),
                    hint: None,
                })),
                200,
                "/api/notes/x",
                &c,
                "r".into()
            )
            .status()
            .as_u16(),
            404
        );
        assert_eq!(
            committed_json(
                CommandOutcome::RolledBack(Rejection::Body(StatementFailure {
                    sqlstate: Some("BZ339".into()),
                    message: "idem".into(),
                    hint: None,
                })),
                200,
                "/api/notes/x",
                &c,
                "r".into()
            )
            .status()
            .as_u16(),
            409
        );
        assert_eq!(
            committed_json(
                CommandOutcome::RolledBack(Rejection::Unavailable),
                200,
                "/api/notes/x",
                &c,
                "r".into()
            )
            .status()
            .as_u16(),
            503
        );

        // committed_no_content branches
        assert_eq!(
            committed_no_content(
                CommandOutcome::Committed(json!({})),
                "/api/notes/x",
                &c,
                "r".into()
            )
            .status()
            .as_u16(),
            204
        );
        assert_eq!(
            committed_no_content(
                CommandOutcome::Unknown {
                    operation: setjoin_contracts::ids::OperationId([2; 16]),
                },
                "/api/notes/x",
                &c,
                "r".into()
            )
            .status()
            .as_u16(),
            503
        );
        assert_eq!(
            committed_no_content(
                CommandOutcome::RolledBack(Rejection::Body(StatementFailure {
                    sqlstate: Some("BZ340".into()),
                    message: "not empty".into(),
                    hint: None,
                })),
                "/api/notes/x",
                &c,
                "r".into()
            )
            .status()
            .as_u16(),
            409
        );
        assert_eq!(
            committed_no_content(
                CommandOutcome::RolledBack(Rejection::Unavailable),
                "/api/notes/x",
                &c,
                "r".into()
            )
            .status()
            .as_u16(),
            503
        );

        // read_failure branches
        assert_eq!(
            read_failure(JsonBodyError::TooLarge, "/api/notes/x", &c, "r".into())
                .status()
                .as_u16(),
            413
        );
        assert_eq!(
            read_failure(JsonBodyError::Invalid, "/api/notes/x", &c, "r".into())
                .status()
                .as_u16(),
            400
        );
        assert_eq!(
            read_failure(JsonBodyError::Trailing, "/api/notes/x", &c, "r".into())
                .status()
                .as_u16(),
            400
        );
    }
}
