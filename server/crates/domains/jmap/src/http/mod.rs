//! Native JMAP commands, HTTP peripherals and submission (#215/#216/#315/#316/#317).
//!
//! Claims qualified `POST /jmap` shapes and mounted undo/recall actions through
//! one shared security chain:
//! CSRF, ES256/JWKS verification, guest/session checks, security gates and
//! verified mailbox scope. Retired `feature.rust_mark_read` and
//! `feature.rust_inbox_list` flags do not affect command dispatch. The
//! specialized mark-read and inbox-list adapters remain qualified native paths;
//! general Email/set and Email/query use their JMAP1 adapters.
//!
//! `accountId` selects a mailbox. Authority comes from verified ownership
//! or a live delegation. Each admitted batch executes its calls in order.

mod account;
pub mod batch;
pub mod blob;
pub mod changes;
pub mod discovery;
mod download;
pub mod envelope;
mod errors;
pub mod family;
pub mod get;
pub mod hub;
mod identity;
pub mod imip;
pub mod limit;
pub mod list;
pub mod mailbox_set;
mod messages;
pub mod messages_zip;
pub mod other;
pub mod presence;
pub mod push;
pub mod query;
pub mod reply;
pub mod seen;
pub mod set;
mod smime_decrypt;
mod smime_outbound;
pub mod sse;
pub mod submission;
mod submission_actions;
mod submission_input;
pub use crate::sync_hub;
pub mod transfer;
mod upload;
pub mod ws_request;
pub use setjoin_authz::{csrf, jwks, token};

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::ports::{
    BoundContract, CalendarEgress, JmapAdmissionPort, JmapScope, JmapSearchPort, ScopedStatement,
    Worker,
};
use crate::{
    email_batch, email_changes, email_get, nudge_dismiss, query_email, query_email_list,
    read_paged, ChangesError, EmailBatch, EmailGet, GetOutcome, SetOutcome,
};
use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::{Method, Request, Response};
use serde_json::value::RawValue;
use setjoin_authz::principals::{MailboxAuthority, ReadCapability};
use setjoin_contracts::command::CommandEnvelope;
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, OperationId};
use setjoin_pg::{CommandOutcome, Rejection};
use sha2::{Digest as _, Sha256};

use crate::set_seen::SeenResult;
use crate::{Body, BoxFuture, RequestContext};

/// The focus endpoint has a separate 64 KiB body limit.
pub(super) const FOCUS_BODY_CAP: usize = 64 * 1024;
const JMAP_BODY_CAP: usize = 10_000_000;
const MAX_CALLS_IN_REQUEST: usize = 32;
const MAX_SIZE_METHOD_ARGUMENTS: usize = 2_000_000;
const COMMAND_DEADLINE: Duration = Duration::from_secs(10);
/// Each pre-command database read (security gates, caller) gets at most this
/// long. Timeout never grants access.
/// The executor's own bounds (`setjoin_pg::Timeouts`) apply inside it.
/// Default bound; the effective one is `setjoin_authz::precheck_timeout()`.
pub const PRECHECK_TIMEOUT: Duration = setjoin_authz::PRECHECK_TIMEOUT;

/// Default for request metadata built before resolving a mailbox principal.
/// The Seen command copies the generation from its resolved principal.
const REQUEST_AUTHORITY_GENERATION: Generation = Generation(1);

pub struct JmapServices {
    pub worker: Worker,
    pub store: Option<Arc<dyn crate::ports::JmapObjectStore>>,
    pub attachment_signer: Option<Arc<transfer::Signer>>,
    pub grace: i32,
    pub quota: i64,
    pub hostname: String,
    pub max_upload: i64,
    pub decrypt_limiter: Option<Arc<limit::Limiter>>,
    pub encrypt_algorithm: setjoin_smtp::smime::EncryptAlgorithm,
    pub search_facade: Option<Arc<dyn JmapSearchPort>>,
}

pub struct JmapCommands {
    /// MIME preparation stays available even if the object store is offline.
    pub calendar: Arc<dyn CalendarEgress>,
    pub services: Option<Arc<JmapServices>>,
    pub admission: Arc<dyn JmapAdmissionPort>,
    pub sync_store: Arc<dyn sync_hub::SyncStore>,
    /// Cross-mailbox submission fan-out uses DB_WORKER_DSN (fallback DB_DSN).
    pub worker: Option<Worker>,
    /// Go's `JWT_ISSUER` (default `mailserver`).
    pub issuer: String,
    /// Optional process-local worker mirror; absence retains per-request DB admission.
    pub denylist: Option<Arc<setjoin_authz::session_denylist::SessionDenylist>>,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}

/// Run a 1-RTT `BEGIN READ ONLY` query on `Worker` (`DB_WORKER_DSN` /
/// `setjoin_worker`, `BYPASSRLS`) carrying the authenticated mailbox/actor
/// GUCs and deployment encryption/audit keys (for cross-user S/MIME directory
/// and key lookups).
pub(super) async fn worker_mailbox_read(
    worker_pool: &Worker,
    auth: &crate::ports::JmapScope,
    sql: &'static str,
    params: &[setjoin_pg::Param<'_>],
) -> Result<Vec<setjoin_pg::Row>, setjoin_pg::StatementFailure> {
    worker_pool
        .scoped_read(ScopedStatement {
            actor: auth.actor(),
            mailbox: Some(auth.require_mailbox().map_err(|error| {
                setjoin_pg::StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: error.to_string(),
                }
            })?),
            sql,
            params,
        })
        .await
}

/// The route-table entry; cheap to clone.
pub struct JmapRoute(pub Arc<JmapCommands>);

/// Host check on the verified HTTP session. The same admission covers every
/// method in a validated batch. Account grants are still resolved per method.
pub type HttpPreflight = for<'a> fn(
    &'a setjoin_authz::principals::TxFactory,
    &'a setjoin_authz::Authorized,
    &'a Request<Body>,
    &'a RequestContext,
) -> crate::ports::BoxFuture<
    'a,
    Result<setjoin_authz::principals::UserPrincipal, Box<Response<Body>>>,
>;

/// Member commands and message actions share one admission boundary.
pub fn matches_command(method: &Method, path: &str) -> bool {
    (method == Method::POST && (path == "/jmap" || submission_actions::target(path).is_some()))
        || messages::target(method, path).is_some()
}

impl JmapRoute {
    pub fn matches(&self, req: &Request<Body>) -> bool {
        matches_command(req.method(), req.uri().path())
            || (self.0.services.is_some() && discovery::matches(req.method(), req.uri().path()))
    }

    pub fn handle(&self, req: Request<Body>, ctx: RequestContext) -> BoxFuture<Response<Body>> {
        self.handle_with_preflight(req, ctx, None)
    }

    pub fn handle_with_preflight(
        &self,
        req: Request<Body>,
        ctx: RequestContext,
        preflight: Option<HttpPreflight>,
    ) -> BoxFuture<Response<Body>> {
        let route = self.0.clone();
        Box::pin(async move { route.serve(req, ctx, preflight).await })
    }
}

pub(super) enum BatchOutcome {
    Response(BatchResponse),
    ServerFail,
}

pub(super) struct BatchResponse {
    calls: Vec<ws_request::Call>,
    unknown_submissions: Vec<OperationId>,
}

impl BatchResponse {
    fn http(&self, session: &str, scheme: &str, request_id: String) -> Response<Body> {
        let body = reply::http_batch_response(session, &self.calls);
        let mut response = reply::response(body, scheme, request_id);
        // Independent uncertain commits can only be identified per method.
        if let [operation] = self.unknown_submissions.as_slice() {
            if let Ok(value) = setjoin_pg::operation_hex(*operation).parse() {
                response.headers_mut().insert("x-operation-id", value);
            }
        }
        response
    }
}

/// A request-level refusal has no method responses. Both transports use
/// the same RFC 8620 §3.6.1 limit extension.
enum RequestError {
    Invalid(&'static str, String),
    Limit(serde_json::Value),
}

impl RequestError {
    fn limit(name: &'static str, detail: impl AsRef<str>) -> Self {
        Self::Limit(serde_json::json!({
            "type":"urn:ietf:params:jmap:error:limit",
            "status":400,
            "limit":name,
            "detail":detail.as_ref()
        }))
    }

    fn too_large() -> Self {
        Self::limit("maxSizeRequest", "request exceeds 10,000,000 bytes")
    }

    fn http(self, scheme: &str, id: String) -> Response<Body> {
        match self {
            Self::Invalid(kind, detail) => reply::problem_response(400, kind, &detail, scheme, id),
            Self::Limit(problem) => setjoin_http_wire::response::problem_response(
                problem.to_string() + "\n",
                hyper::StatusCode::BAD_REQUEST,
                None,
                scheme,
                &id,
            ),
        }
    }

    fn websocket(self, id: Option<&str>) -> String {
        match self {
            Self::Invalid(kind, detail) => ws_request::request_error(id, kind, &detail),
            Self::Limit(mut problem) => {
                problem["@type"] = "RequestError".into();
                if let Some(id) = id {
                    problem["requestId"] = id.into();
                }
                problem.to_string()
            }
        }
    }
}

/// RFC 8620 §3.6.1 distinguishes invalid I-JSON from a valid document
/// with the wrong request shape. Keep raw method arguments intact.
fn decode_request<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T, RequestError> {
    use setjoin_http_wire::input::{json_text, Object};
    if data.len() > JMAP_BODY_CAP {
        return Err(RequestError::too_large());
    }
    let text = json_text(data)
        .map_err(|_| RequestError::Invalid("notJSON", "invalid JSON in request body".into()))?;
    serde_json::from_str::<Object<T>>(text)
        .map(|Object(request)| request)
        .map_err(|_| RequestError::Invalid("notRequest", "invalid JMAP request".into()))
}

/// Unrecognized extension properties are allowed. A missing array is
/// distinct from an empty one.
#[derive(serde::Deserialize)]
struct HttpBatchRequest {
    using: Option<Vec<String>>,
    #[serde(rename = "methodCalls")]
    calls: Option<Vec<ws_request::Call>>,
    #[serde(default, rename = "createdIds")]
    _created_ids: BTreeMap<String, String>,
}

struct Batch<'a> {
    vendor_mail: bool,
    calls: &'a [ws_request::Call],
}

impl<'a> Batch<'a> {
    fn permits(&self, authorized: &setjoin_authz::Authorized) -> bool {
        authorized.context().actor_id().is_none()
            || self
                .calls
                .iter()
                .all(|call| matches!(call.name.as_str(), "Email/query" | "Core/echo"))
    }

    fn validate(
        using: &[String],
        calls: Option<&'a [ws_request::Call]>,
    ) -> Result<Self, RequestError> {
        if using.is_empty() {
            return Err(RequestError::Invalid(
                "notRequest",
                "'using' array must not be empty".into(),
            ));
        }
        let Some(calls) = calls else {
            return Err(RequestError::Invalid(
                "notRequest",
                "'methodCalls' array is required".into(),
            ));
        };
        if using.iter().any(|cap| !discovery::supports(cap)) {
            return Err(RequestError::Invalid(
                "unknownCapability",
                "Unsupported capability in 'using'".into(),
            ));
        }
        if calls.len() > MAX_CALLS_IN_REQUEST {
            return Err(RequestError::limit(
                "maxCallsInRequest",
                format!(
                    "maxCallsInRequest of {MAX_CALLS_IN_REQUEST} exceeded ({} calls)",
                    calls.len()
                ),
            ));
        }
        // Validate every call before any method can commit, preserving
        // the first error in wire order.
        for call in calls {
            if call.args.get().len() > MAX_SIZE_METHOD_ARGUMENTS {
                return Err(RequestError::limit(
                    "maxSizeMethodArguments",
                    "method arguments exceed 2,000,000 bytes",
                ));
            }
            // Unregistered names yield an ordered unknownMethod response.
            let Some(cap) = ws_request::metadata(&call.name) else {
                continue;
            };
            if !using.iter().any(|s| s == cap) {
                return Err(RequestError::Invalid(
                    "unknownCapability",
                    format!("Capability not declared in 'using': {cap}"),
                ));
            }
        }
        Ok(Self {
            calls,
            vendor_mail: using.iter().any(|c| c == "urn:setjoin:params:jmap:mail"),
        })
    }
}

/// Count resolved objects before a classifier can split phases, discard bad IDs
/// or deduplicate them. A limit error belongs to this call in the ordered batch.
fn validate_resolved_args(method: &str, raw: &str) -> Result<(), String> {
    use serde_json::Value;

    let args = match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(args)) => args,
        Ok(Value::Null) => serde_json::Map::new(),
        _ => {
            return Err(ws_request::method_error(
                "invalidArguments",
                "args must be a JSON object",
            ))
        }
    };
    let array_len = |key: &str| args.get(key).and_then(Value::as_array).map_or(0, Vec::len);
    match method {
        "Email/changes" | "Mailbox/changes" | "Thread/changes" | "Identity/changes"
        | "Mailbox/queryChanges" => {
            let cursor = if method == "Mailbox/queryChanges" {
                "sinceQueryState"
            } else {
                "sinceState"
            };
            if !args.get(cursor).is_some_and(Value::is_string) {
                return Err(ws_request::method_error(
                    "invalidArguments",
                    &format!("{cursor} must be a string"),
                ));
            }
            if let Some(value) = args.get("maxChanges").filter(|v| !v.is_null()) {
                // Email/changes passes the bound to the reducer as an INT4.
                let max = if method == "Email/changes" {
                    i32::MAX as u64
                } else {
                    9_007_199_254_740_991
                };
                if !value.as_u64().is_some_and(|n| (1..=max).contains(&n)) {
                    return Err(ws_request::method_error(
                        "invalidArguments",
                        "maxChanges must be a positive integer in range",
                    ));
                }
            }
        }
        "Email/set" | "Mailbox/set" | "EmailSubmission/set" | "Identity/set" | "Calendar/set"
        | "CalendarEvent/set" | "AddressBook/set" | "ContactCard/set" | "ContactGroup/set"
        | "Task/set" | "TaskList/set" | "TaskList/taskSet" => {
            let map_len = |key: &str| {
                args.get(key)
                    .and_then(Value::as_object)
                    .map_or(0, |items| items.len())
            };
            let count = if method == "Calendar/set" {
                map_len("update")
            } else {
                map_len("create") + map_len("update") + array_len("destroy")
            };
            if count > crate::email_set_batch_cap_guard::MAX_OBJECTS {
                return Err(ws_request::method_error(
                    "requestTooLarge",
                    "too many objects in set",
                ));
            }
        }
        // Email/get and Mailbox/get already check after account resolution.
        "Thread/get" | "SearchSnippet/get" | "EmailSubmission/get" | "Identity/get" | "Blob/get"
        | "Calendar/get" | "CalendarEvent/get" | "AddressBook/get" | "ContactCard/get"
        | "ContactGroup/get" | "Task/get" | "MailDraft/get" => {
            let key = if method == "SearchSnippet/get" {
                "emailIds"
            } else {
                "ids"
            };
            if array_len(key) > get::MAX_IDS {
                return Err(ws_request::method_error(
                    "requestTooLarge",
                    "too many ids requested",
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

// Keep the legacy state field, but expose the RFC 8620 cursor before later
// calls resolve /queryState against this response.
fn mail_query_result(raw: &str) -> Option<String> {
    let fields = envelope::struct_arguments(raw, &["queryState", "state"])?;
    let token = fields.get("queryState").or_else(|| fields.get("state"))?;
    let state = serde_json::from_str::<String>(token.get()).ok()?;
    if !(1..=256).contains(&state.len()) || !state.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    if fields.contains_key("queryState") {
        return Some(raw.to_owned());
    }
    let prefix = raw.trim_end().strip_suffix('}')?;
    Some(format!(r#"{prefix},"queryState":{}}}"#, token.get()))
}

/// The command a single JMAP call is expressible as.
enum Claimed {
    Echo {
        raw_args: String,
    },
    Identity(identity::Request),
    Blob(blob::Request),
    Other(other::OtherRequest),
    MailboxSet(mailbox_set::Request),
    Seen(seen::SeenBatch),
    List(list::ListRequest),
    /// #315: no feature toggle; the inventory entry is the switch.
    Changes(changes::ChangesRequest),
    Get(get::GetRequest),
    Query(query::QueryRequest),
    Set(set::SetRequest),
    Batch(batch::BatchRequest),
    Paged(batch::PagedRequest),
    Dismiss(batch::DismissRequest),
    Submission(submission::SubmissionRequest),
    /// #369-#377: a registered per-family method; it resolves `accountId` itself, in Go's order.
    Family(family::Request),
}

fn claim_call(name: &str, raw_args: &str, client_id: &str) -> Option<Claimed> {
    match name {
        "Core/echo" => Some(Claimed::Echo {
            raw_args: raw_args.to_owned(),
        }),
        "Identity/get" | "Identity/changes" => {
            identity::classify_call(name, raw_args, client_id).map(Claimed::Identity)
        }
        "Mailbox/set" | "Identity/set" => {
            mailbox_set::classify_locked_call(name, raw_args, client_id).map(Claimed::MailboxSet)
        }
        "Email/set" => seen::classify_batch(raw_args)
            .map(Claimed::Seen)
            .or_else(|| set::classify_locked_call(raw_args, client_id).map(Claimed::Set)),
        "Email/query" => list::classify_call(name, raw_args, client_id)
            .map(Claimed::List)
            .or_else(|| query::classify_call(raw_args, client_id).map(Claimed::Query)),
        "Email/changes" => changes::classify_call(raw_args, client_id).map(Claimed::Changes),
        "Email/get" => get::classify_call(raw_args, client_id).map(Claimed::Get),
        "Email/recover" | "Email/purge" => {
            batch::classify_batch_call(name, raw_args, client_id).map(Claimed::Batch)
        }
        "Email/deletedQuery" | "Email/bundles" | "Email/nudges" => {
            batch::classify_paged_call(name, raw_args, client_id).map(Claimed::Paged)
        }
        "Email/nudgeDismiss" => {
            batch::classify_dismiss_call(name, raw_args, client_id).map(Claimed::Dismiss)
        }
        "EmailSubmission/get"
        | "EmailSubmission/query"
        | "EmailSubmission/cancel"
        | "EmailSubmission/set" => {
            submission::classify_call(name, raw_args, client_id).map(Claimed::Submission)
        }
        "Blob/get" | "Blob/copy" | "Blob/lookup" => {
            blob::classify_call(name, raw_args, client_id).map(Claimed::Blob)
        }
        "Mailbox/get"
        | "Mailbox/query"
        | "Mailbox/changes"
        | "Mailbox/queryChanges"
        | "Thread/get"
        | "Thread/changes"
        | "SearchSnippet/get" => {
            other::classify_call(name, raw_args, client_id).map(Claimed::Other)
        }
        _ => family::classify_call(name, raw_args, client_id).map(Claimed::Family),
    }
}

// Mailbox/get exposes rights even to send-only delegates, with
// counts suppressed. All content reads require an independent mail grant.
fn mail_read_allowed(authority: &MailboxAuthority, method: &str) -> bool {
    authority.can_read() || (method == "Mailbox/get" && authority.can_submit())
}

impl JmapCommands {
    async fn resolve_mail_read(
        &self,
        authorized: &setjoin_authz::Authorized,
        client_ip: &str,
        method: &str,
        account_id: &str,
    ) -> Result<(account::ResolvedPrincipal, ReadCapability), account::AccountError> {
        let forbidden = account::AccountError {
            kind: "forbidden",
            detail: "insufficient delegate permission for this method",
        };
        let resolve = |gate| {
            account::resolve_principal(&self.tx_factory, authorized, account_id, gate, client_ip)
        };
        // Retry only the grant mismatch for rights discovery. Account lookup
        // errors and lifecycle denials remain terminal.
        let resolved = match resolve(family::Gate::Read).await {
            Err(e) if method == "Mailbox/get" && e == forbidden => {
                resolve(family::Gate::Submit).await?
            }
            result => result?,
        };
        if !mail_read_allowed(resolved.principal.authority(), method) {
            return Err(forbidden);
        }
        let cap = resolved
            .principal
            .require_read()
            .or_else(|_| {
                resolved
                    .principal
                    .require_submit()
                    .map(|s| s.metadata_read())
            })
            .map_err(|_| forbidden)?;
        Ok((resolved, cap))
    }

    async fn serve(
        &self,
        req: Request<Body>,
        ctx: RequestContext,
        preflight: Option<HttpPreflight>,
    ) -> Response<Body> {
        use crate::ports::AdmissionScope;
        // Auth-first, including message actions and blob transfers. Only the
        // session document supports discovery without a primary mailbox.
        let peripheral = discovery::matches(req.method(), req.uri().path());
        let scope = if peripheral && req.uri().path() == "/.well-known/jmap" {
            AdmissionScope::User
        } else {
            AdmissionScope::Member
        };
        let (mut req, authorized) = match self.admission.admit_http(req, &ctx, scope).await {
            Ok(ok) => ok,
            Err(response) => return response,
        };
        let user = if let (AdmissionScope::Member, Some(check)) = (scope, preflight) {
            match check(&self.tx_factory, &authorized, &req, &ctx).await {
                Ok(user) => Some(user),
                Err(response) => return *response,
            }
        } else {
            None
        };
        if peripheral {
            return self.try_http(req, &ctx, authorized, user).await;
        }
        if submission_actions::target(req.uri().path()).is_some() {
            return self.serve_action(req, ctx, &authorized).await;
        }
        if let Some((route, id)) = messages::target(req.method(), req.uri().path()) {
            return self.serve_message(route, id, req, ctx, &authorized).await;
        }
        let header = req.headers().get("x-request-id").cloned();
        let problem = |error: RequestError| {
            let id = reply::request_id(header.as_ref(), random_bytes().unwrap_or([0; 16]));
            error.http(ctx.identity.proto, id)
        };
        let bytes = match setjoin_http_wire::input::read_body(&mut req, JMAP_BODY_CAP).await {
            Ok(bytes) => bytes,
            Err(413) => return problem(RequestError::too_large()),
            Err(_) => {
                return problem(RequestError::Invalid(
                    "notJSON",
                    "invalid JSON in request body".into(),
                ))
            }
        };
        let decoded = match decode_request::<HttpBatchRequest>(&bytes) {
            Ok(req) => req,
            Err(error) => return problem(error),
        };
        let batch = match Batch::validate(
            decoded.using.as_deref().unwrap_or_default(),
            decoded.calls.as_deref(),
        ) {
            Ok(batch) => batch,
            Err(error) => return problem(error),
        };
        if !batch.permits(&authorized) {
            let id = reply::request_id(header.as_ref(), random_bytes().unwrap_or_default());
            return reply::problem_response(403, "forbidden", "", ctx.identity.proto, id);
        }
        let client_ip = ctx.identity.client_ip.to_string();
        let (request_random, outcome) = self
            .execute_batch_verified(&authorized, &client_ip, batch, true)
            .await;
        let request_id = reply::request_id(header.as_ref(), request_random.unwrap_or([0; 16]));
        match outcome {
            BatchOutcome::ServerFail => reply::problem_response(
                500,
                "serverFail",
                "internal error",
                ctx.identity.proto,
                request_id,
            ),
            BatchOutcome::Response(batch) => batch.http(
                &authorized.session_state().encode(),
                ctx.identity.proto,
                request_id,
            ),
        }
    }

    /// Shared RNG reservation + batch execution engine for HTTP & WS.
    async fn execute_batch_verified(
        &self,
        authorized: &setjoin_authz::Authorized,
        client_ip: &str,
        batch: Batch<'_>,
        need_request_random: bool,
    ) -> (Option<[u8; 16]>, BatchOutcome) {
        let Batch { calls, vendor_mail } = batch;
        let request_random = if need_request_random {
            let Ok(r) = random_bytes() else {
                return (None, BatchOutcome::ServerFail);
            };
            Some(r)
        } else {
            None
        };
        let mut operations = Vec::with_capacity(calls.len());
        for _ in 0..calls.len() {
            let Ok(op) = random_bytes() else {
                return (request_random, BatchOutcome::ServerFail);
            };
            operations.push(op);
        }
        let outcome = self
            .execute_batch(authorized, client_ip, calls, &operations, vendor_mail)
            .await;
        (request_random, outcome)
    }

    async fn execute_batch(
        &self,
        authorized: &setjoin_authz::Authorized,
        client_ip: &str,
        calls: &[ws_request::Call],
        operations: &[[u8; 16]],
        vendor_mail: bool,
    ) -> BatchOutcome {
        // Method errors are individual results. References can depend on a
        // previous result and must still resolve in execution order.
        let mut responses: Vec<ws_request::Call> = Vec::with_capacity(calls.len());
        let mut unknown_submissions = Vec::new();
        let primary = JmapScope::from_authorized(authorized);
        for (idx, call) in calls.iter().enumerate() {
            // Check the verified actor before resolving references or delegated accounts.
            let resolved = if ws_request::requires_mail(&call.name)
                && (authorized.context().is_guest()
                    || !family::seam::app_allowed(&self.tx_factory, &primary, "mail").await)
            {
                Err(family::app_forbidden().json())
            } else {
                ws_request::references(call.args.get(), &responses)
                    .map_err(|(kind, detail)| ws_request::method_error(kind, &detail))
            };
            let (name, args) = match resolved {
                Err(error) => ("error".to_owned(), error),
                Ok(resolved_args) => {
                    if call.name.is_empty() || call.name.len() > 128 {
                        (
                            "error".into(),
                            ws_request::method_error("unknownMethod", "invalid method name"),
                        )
                    } else if call.name != "Core/echo" && !ws_request::registered(&call.name) {
                        (
                            "error".into(),
                            ws_request::method_error("unknownMethod", ""),
                        )
                    } else if let Err(error) = validate_resolved_args(&call.name, &resolved_args) {
                        ("error".into(), error)
                    } else if call.name == "EmailSubmission/set"
                        && !vendor_mail
                        && submission::uses_inline(&resolved_args)
                    {
                        (
                            "error".into(),
                            ws_request::method_error(
                                "unknownCapability",
                                "Inline submission requires the vendor mail capability",
                            ),
                        )
                    } else if call.name == "Core/echo" {
                        (
                            "Core/echo".into(),
                            reply::compact_json(&resolved_args).unwrap_or_else(|| "null".into()),
                        )
                    } else {
                        self.execute_call(
                            authorized,
                            client_ip,
                            &call.name,
                            &resolved_args,
                            &call.id,
                            operations[idx],
                            &mut unknown_submissions,
                        )
                        .await
                    }
                }
            };
            let (name, args) = match name.as_str() {
                "Email/query" | "Mailbox/query" | "EmailSubmission/query" => {
                    match mail_query_result(&args) {
                        Some(result) => (name, result),
                        None => ("error".into(), ws_request::server_fail()),
                    }
                }
                _ => (name, args),
            };
            let args = reply::compact_json(&args).unwrap_or(args);
            responses.push(ws_request::Call {
                name,
                args: RawValue::from_string(args).expect("response JSON"),
                id: call.id.clone(),
            });
        }
        BatchOutcome::Response(BatchResponse {
            calls: responses,
            unknown_submissions,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_call(
        &self,
        authorized: &setjoin_authz::Authorized,
        client_ip: &str,
        method_name: &str,
        raw_args: &str,
        client_id: &str,
        operation: [u8; 16],
        unknown_submissions: &mut Vec<OperationId>,
    ) -> (String, String) {
        let identity = authorized.context();
        let user_id = identity.user_id();
        let primary_mailbox = identity.mailbox_id();
        let email = identity.email();
        let Some(claimed) = claim_call(method_name, raw_args, client_id) else {
            return ("error".into(), ws_request::server_fail());
        };
        let Ok(actor_id) = ActorId::new(user_id) else {
            return ("error".into(), ws_request::server_fail());
        };
        let primary_auth = match MailboxId::new(primary_mailbox) {
            Ok(primary_mailbox_id) => {
                JmapScope::for_mailbox(actor_id, primary_mailbox_id, REQUEST_AUTHORITY_GENERATION)
            }
            Err(_) => JmapScope::for_user(actor_id, REQUEST_AUTHORITY_GENERATION),
        };
        let tx = &self.tx_factory;
        let digest_bytes: [u8; 32] = Sha256::digest(raw_args.as_bytes()).into();
        let digest = Digest(digest_bytes);

        let seen = match claimed {
            Claimed::Identity(request) => {
                if let identity::Args::Invalid(msg) = &request.args {
                    return (
                        "error".into(),
                        reply::jmap_error_json("invalidArguments", 400, msg),
                    );
                }
                if let Err(e) = account::resolve_principal(
                    tx,
                    authorized,
                    &request.raw_account_id,
                    family::Gate::Personal,
                    client_ip,
                )
                .await
                {
                    return ("error".into(), e.json());
                }
                let Ok(user) = tx.mint_user_from_authorized(authorized, client_ip).await else {
                    return ("error".into(), ws_request::server_fail());
                };
                let (m, json) = identity::response_call(tx, &user, &request).await;
                return (m.into(), json);
            }
            Claimed::Blob(request) => {
                let Some(services) = self.services.as_ref() else {
                    return ("error".into(), ws_request::server_fail());
                };
                let (m, json) =
                    blob::response_call(&services.worker, primary_auth.actor(), &request).await;
                return (m.into(), json);
            }
            Claimed::Echo { raw_args } => {
                let compact = reply::compact_json(&raw_args).unwrap_or(raw_args);
                return ("Core/echo".into(), compact);
            }
            Claimed::Family(request) => {
                let cx = family::Cx::new(
                    self.tx_factory.clone(),
                    self.services.as_deref(),
                    &primary_auth,
                    user_id,
                    primary_mailbox,
                    request.method,
                    &request.args,
                )
                .with_email(email)
                .with_calendar(self.calendar.as_ref());
                let (m, json) = family::serve_call(&cx).await;
                return (m.into(), json);
            }
            Claimed::MailboxSet(request) => {
                if request.method == "Mailbox/set" {
                    return request
                        .execute_locked(self, authorized, client_ip, operation, digest)
                        .await;
                }
                let (create, update, destroy, bad) = match request.args {
                    mailbox_set::MailboxSetArgs::Invalid(msg) => {
                        return (
                            "error".into(),
                            reply::jmap_error_json("invalidArguments", 400, &msg),
                        );
                    }
                    mailbox_set::MailboxSetArgs::Valid {
                        create,
                        update,
                        destroy,
                        bad,
                    } => (create, update, destroy, bad),
                };
                // Identity/set is always personal, even with full mailbox access.
                let resolved = match account::resolve_principal(
                    tx,
                    authorized,
                    &request.raw_account_id,
                    family::Gate::Personal,
                    client_ip,
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) => return ("error".into(), e.json()),
                };
                let envelope = CommandEnvelope {
                    operation: OperationId(operation),
                    authority: resolved.auth.authority(),
                    binding: setjoin_db::lifecycle::accepted_contract(),
                    payload_digest: digest,
                    command: (),
                };
                let Ok(owner_cap) = resolved.principal.require_owner() else {
                    return ("error".into(), ws_request::server_fail());
                };
                let outcome =
                    crate::identity::set(tx, &owner_cap, &envelope, &create, &update, &destroy)
                        .await;
                return match outcome {
                    SetOutcome::Done(raw) => {
                        let Some(merged) = set::merged(&raw) else {
                            return ("error".into(), ws_request::server_fail());
                        };
                        let Some(result) = set::add_not_destroyed(&merged, &bad) else {
                            return ("error".into(), ws_request::server_fail());
                        };
                        (request.method.into(), result)
                    }
                    SetOutcome::Failed(f) => ("error".into(), reply::failure_or_server_fail(f)),
                    SetOutcome::Forward => (
                        "error".into(),
                        reply::jmap_error_json("serverFail", 500, "database error"),
                    ),
                    SetOutcome::Unknown { .. } => (
                        "error".into(),
                        reply::jmap_error_json("serverFail", 500, "commit outcome unknown"),
                    ),
                };
            }
            Claimed::Other(request) => {
                let (read, bad, too_many) = match request.args {
                    other::OtherArgs::Invalid(msg) => {
                        return (
                            "error".into(),
                            reply::jmap_error_json("invalidArguments", 400, &msg),
                        );
                    }
                    other::OtherArgs::Valid {
                        read,
                        bad,
                        too_many,
                    } => (read, bad, too_many),
                };
                let (_, read_cap) = match self
                    .resolve_mail_read(authorized, client_ip, method_name, &request.raw_account_id)
                    .await
                {
                    Ok(r) => r,
                    Err(e) => return ("error".into(), e.json()),
                };
                if too_many {
                    return (
                        "error".into(),
                        reply::jmap_error_json("requestTooLarge", 400, "too many ids requested"),
                    );
                }
                if !other::valid_since_state(&read) {
                    return (
                        "error".into(),
                        reply::jmap_error_json(
                            "cannotCalculateChanges",
                            400,
                            "client must resync (malformed sinceState)",
                        ),
                    );
                }
                let raw = crate::mailbox::read(tx, &read_cap, &read).await;
                return match raw {
                    Ok(raw) => {
                        if let Err(error) = other::check_change_limit(&raw, request.max_changes) {
                            return ("error".into(), error);
                        }
                        match get::add_not_found(&raw, &bad) {
                            Some(result) => (request.method.into(), result),
                            None => ("error".into(), ws_request::server_fail()),
                        }
                    }
                    Err(e) if e.sqlstate.as_deref() == Some("BZ040") => (
                        "error".into(),
                        reply::jmap_error_json("invalidArguments", 400, &e.message),
                    ),
                    Err(e) => (
                        "error".into(),
                        reply::failure_or_server_fail(crate::classify_failure(&e)),
                    ),
                };
            }
            Claimed::Submission(request) => {
                if let Some(err) = request.early_error() {
                    return (
                        "error".into(),
                        reply::jmap_error_json(err.kind, err.status, &err.detail),
                    );
                }
                let resolved = match account::resolve_principal(
                    tx,
                    authorized,
                    &request.raw_account_id,
                    family::Gate::Submit,
                    client_ip,
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) => return ("error".into(), e.json()),
                };
                let Ok(submit_cap) = resolved.principal.require_submit() else {
                    return ("error".into(), ws_request::server_fail());
                };
                let owner = resolved.principal.require_owner().ok();
                let Some(worker) = self.worker.as_ref() else {
                    return ("error".into(), ws_request::server_fail());
                };
                let (m, json) = submission::response_call(
                    tx,
                    owner.as_ref(),
                    &submit_cap,
                    &resolved.auth,
                    worker,
                    self.services.as_deref(),
                    request,
                    operation,
                    digest_bytes,
                    unknown_submissions,
                )
                .await;
                return (m.into(), json);
            }
            Claimed::Changes(request) => {
                let (raw_account_id, since_state, max_changes) = match request.args {
                    changes::ChangesArgs::Invalid(msg) => {
                        return (
                            "error".into(),
                            reply::jmap_error_json("invalidArguments", 400, &msg),
                        );
                    }
                    changes::ChangesArgs::Valid {
                        raw_account_id,
                        since_state,
                        max_changes,
                    } => (raw_account_id, since_state, max_changes),
                };
                let (_, read_cap) = match self
                    .resolve_mail_read(authorized, client_ip, method_name, &raw_account_id)
                    .await
                {
                    Ok(r) => r,
                    Err(e) => return ("error".into(), e.json()),
                };
                if !changes::since_state_is_well_formed(&since_state) {
                    return (
                        "error".into(),
                        reply::jmap_error_json(
                            "cannotCalculateChanges",
                            400,
                            "client must resync (malformed sinceState)",
                        ),
                    );
                }
                return match email_changes(tx, &read_cap, &since_state, max_changes).await {
                    Ok(raw) => ("Email/changes".into(), raw),
                    Err(ChangesError::CannotCalculateChanges) => (
                        "error".into(),
                        reply::jmap_error_json(
                            "cannotCalculateChanges",
                            400,
                            "client must resync (sinceState too old)",
                        ),
                    ),
                    Err(ChangesError::AccountNotFound) => (
                        "error".into(),
                        reply::jmap_error_json(
                            "accountNotFound",
                            400,
                            "accountId does not match an existing account",
                        ),
                    ),
                    Err(ChangesError::Other) => ("error".into(), ws_request::server_fail()),
                };
            }
            Claimed::Set(request) => {
                return request
                    .execute_locked(self, authorized, client_ip, operation, digest)
                    .await;
            }
            Claimed::Batch(request) => {
                let (ids, bad) = match &request.args {
                    batch::BatchArgs::Invalid(msg) => {
                        return (
                            "error".into(),
                            reply::jmap_error_json("invalidArguments", 400, msg),
                        );
                    }
                    batch::BatchArgs::Valid { ids, bad } => (ids.clone(), bad.clone()),
                };
                let resolved = match account::resolve_principal(
                    tx,
                    authorized,
                    &request.raw_account_id,
                    family::Gate::Mutate,
                    client_ip,
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) => return ("error".into(), e.json()),
                };
                let Ok(mutate_cap) = resolved.principal.require_mutate() else {
                    return ("error".into(), ws_request::server_fail());
                };
                if ids.is_empty() && bad.is_empty() {
                    return ("error".into(), ws_request::server_fail());
                }
                let envelope = CommandEnvelope {
                    operation: OperationId(operation),
                    authority: resolved.auth.authority(),
                    binding: setjoin_db::lifecycle::accepted_contract(),
                    payload_digest: digest,
                    command: EmailBatch,
                };
                let outcome = email_batch(
                    tx,
                    &envelope,
                    &mutate_cap,
                    Instant::now() + COMMAND_DEADLINE,
                    request.op,
                    &ids,
                )
                .await;
                return match outcome {
                    SetOutcome::Done(raw) => {
                        let Some(result) = request.result(&raw, &bad) else {
                            return ("error".into(), ws_request::server_fail());
                        };
                        (request.method().into(), result)
                    }
                    SetOutcome::Failed(failure) => {
                        ("error".into(), reply::failure_or_server_fail(failure))
                    }
                    SetOutcome::Forward => ("error".into(), ws_request::server_fail()),
                    SetOutcome::Unknown { .. } => (
                        "error".into(),
                        reply::jmap_error_json("serverFail", 500, "commit outcome unknown"),
                    ),
                };
            }
            Claimed::Dismiss(request) => {
                let thread_id = match &request.args {
                    batch::DismissArgs::Invalid(msg) => {
                        return (
                            "error".into(),
                            reply::jmap_error_json("invalidArguments", 400, msg),
                        );
                    }
                    batch::DismissArgs::Valid { thread_id } => thread_id.clone(),
                };
                let resolved = match account::resolve_principal(
                    tx,
                    authorized,
                    &request.raw_account_id,
                    family::Gate::Mutate,
                    client_ip,
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) => return ("error".into(), e.json()),
                };
                let Ok(mutate_cap) = resolved.principal.require_mutate() else {
                    return ("error".into(), ws_request::server_fail());
                };
                let envelope = CommandEnvelope {
                    operation: OperationId(operation),
                    authority: resolved.auth.authority(),
                    binding: setjoin_db::lifecycle::accepted_contract(),
                    payload_digest: digest,
                    command: EmailBatch,
                };
                return match nudge_dismiss(
                    tx,
                    &envelope,
                    &mutate_cap,
                    Instant::now() + COMMAND_DEADLINE,
                    &thread_id,
                )
                .await
                {
                    SetOutcome::Done(raw) => {
                        let Some(result) = request.result(&raw) else {
                            return ("error".into(), ws_request::server_fail());
                        };
                        ("Email/nudgeDismiss".into(), result)
                    }
                    SetOutcome::Failed(failure) => {
                        ("error".into(), reply::failure_or_server_fail(failure))
                    }
                    SetOutcome::Forward => ("error".into(), ws_request::server_fail()),
                    SetOutcome::Unknown { .. } => (
                        "error".into(),
                        reply::jmap_error_json("serverFail", 500, "commit outcome unknown"),
                    ),
                };
            }
            Claimed::Paged(request) => {
                let (limit, position) = match request.args {
                    batch::PagedArgs::Invalid(msg) => {
                        return (
                            "error".into(),
                            reply::jmap_error_json("invalidArguments", 400, &msg),
                        );
                    }
                    batch::PagedArgs::Valid { limit, position } => (limit, position),
                };
                let (_, read_cap) = match self
                    .resolve_mail_read(authorized, client_ip, method_name, &request.raw_account_id)
                    .await
                {
                    Ok(r) => r,
                    Err(e) => return ("error".into(), e.json()),
                };
                return match read_paged(tx, &read_cap, request.which, limit, position).await {
                    Ok(raw) => {
                        let Some(result) = request.result(&raw, position) else {
                            return ("error".into(), ws_request::server_fail());
                        };
                        (request.method().into(), result)
                    }
                    Err(failure) => (
                        "error".into(),
                        reply::failure_or_server_fail(crate::classify_failure(&failure)),
                    ),
                };
            }
            Claimed::Query(request) => {
                let (raw_account_id, filter, sort, position, limit) = match request.args {
                    query::QueryArgs::Invalid(msg) => {
                        return (
                            "error".into(),
                            reply::jmap_error_json("invalidArguments", 400, &msg),
                        );
                    }
                    query::QueryArgs::Valid {
                        raw_account_id,
                        filter,
                        sort,
                        position,
                        limit,
                    } => (raw_account_id, filter, sort, position, limit),
                };
                let (resolved, read_cap) = match self
                    .resolve_mail_read(authorized, client_ip, method_name, &raw_account_id)
                    .await
                {
                    Ok(r) => r,
                    Err(e) => return ("error".into(), e.json()),
                };
                let Ok(position) = position else {
                    return (
                        "error".into(),
                        reply::jmap_error_json("serverFail", 500, "database error"),
                    );
                };
                if let Some(facade) = self
                    .services
                    .as_deref()
                    .and_then(|s| s.search_facade.as_ref())
                {
                    if let Some(raw) = facade
                        .try_mail_query(
                            &resolved.auth,
                            filter.as_deref(),
                            sort.as_deref(),
                            position,
                            limit,
                        )
                        .await
                    {
                        return ("Email/query".into(), raw);
                    }
                }
                return match query_email(
                    tx,
                    &read_cap,
                    filter.as_deref(),
                    sort.as_deref(),
                    position,
                    limit,
                )
                .await
                {
                    Ok(raw) => ("Email/query".into(), raw),
                    Err(failure) if failure.sqlstate.as_deref() == Some("BZ040") => (
                        "error".into(),
                        reply::jmap_error_json(
                            "invalidArguments",
                            400,
                            "Invalid mail query filter",
                        ),
                    ),
                    Err(failure) => (
                        "error".into(),
                        reply::failure_or_server_fail(crate::classify_failure(&failure)),
                    ),
                };
            }
            Claimed::Get(request) => {
                let (raw_account_id, ids, bad, properties, too_many) = match request.args {
                    get::GetArgs::Invalid(msg) => {
                        return (
                            "error".into(),
                            reply::jmap_error_json("invalidArguments", 400, &msg),
                        );
                    }
                    get::GetArgs::Valid {
                        raw_account_id,
                        ids,
                        bad,
                        properties,
                        too_many,
                    } => (raw_account_id, ids, bad, properties, too_many),
                };
                let (resolved, read_cap) = match self
                    .resolve_mail_read(authorized, client_ip, method_name, &raw_account_id)
                    .await
                {
                    Ok(r) => r,
                    Err(e) => return ("error".into(), e.json()),
                };
                if too_many {
                    return (
                        "error".into(),
                        reply::jmap_error_json("requestTooLarge", 400, "too many ids requested"),
                    );
                }
                let envelope = CommandEnvelope {
                    operation: OperationId(operation),
                    authority: resolved.auth.authority(),
                    binding: setjoin_db::lifecycle::accepted_contract(),
                    payload_digest: digest,
                    command: EmailGet,
                };
                let outcome = email_get(
                    tx,
                    &envelope,
                    &read_cap,
                    Instant::now() + COMMAND_DEADLINE,
                    ids.as_deref(),
                    properties.as_deref(),
                )
                .await;
                let raw = match outcome {
                    GetOutcome::Served(raw) => raw,
                    GetOutcome::Failed(failure) => {
                        return ("error".into(), reply::failure_or_server_fail(failure));
                    }
                    GetOutcome::Forward => return ("error".into(), ws_request::server_fail()),
                };
                let key_worker = self
                    .services
                    .as_ref()
                    .map(|s| &s.worker)
                    .or(self.worker.as_ref());
                let raw = smime_decrypt::decrypt_email_result(
                    tx,
                    &read_cap,
                    key_worker,
                    self.services.as_ref().and_then(|s| s.store.as_deref()),
                    self.services
                        .as_ref()
                        .and_then(|s| s.decrypt_limiter.as_deref()),
                    &resolved.auth,
                    &raw,
                )
                .await;
                let Some(result) = get::add_not_found(&raw, &bad) else {
                    return ("error".into(), ws_request::server_fail());
                };
                return ("Email/get".into(), result);
            }
            Claimed::List(list) => {
                let raw_acct = list.account_id.to_string();
                let (resolved, read_cap) = match self
                    .resolve_mail_read(authorized, client_ip, method_name, &raw_acct)
                    .await
                {
                    Ok(r) => r,
                    Err(e) => return ("error".into(), e.json()),
                };
                let Ok(page) = query_email_list(tx, &read_cap, &list.query).await else {
                    return ("error".into(), ws_request::server_fail());
                };
                if log_served() {
                    eprintln!(
                        "setjoin-gateway: inbox list served by Rust mailbox={} tag={} position={} ids={}",
                        resolved.mailbox,
                        list.query.tag,
                        list.query.position,
                        page.ids.len()
                    );
                }
                return (
                    "Email/query".into(),
                    list::result_json(resolved.mailbox, list.query.position, &page),
                );
            }
            Claimed::Seen(seen) => seen,
        };

        let resolved = match account::resolve_principal(
            tx,
            authorized,
            &seen.account_id.to_string(),
            family::Gate::Read,
            client_ip,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => return ("error".into(), e.json()),
        };
        let Ok(cap) = resolved.principal.require_set_seen() else {
            return (
                "error".into(),
                reply::failure_or_server_fail(crate::Failure::Forbidden),
            );
        };
        let envelope = CommandEnvelope {
            operation: OperationId(operation),
            authority: JmapScope::from_principal(&resolved.principal).authority(),
            binding: setjoin_db::lifecycle::accepted_contract(),
            payload_digest: digest,
            command: seen.updates,
        };
        let outcome = tx
            .run_mailbox_set_seen(&cap, &envelope, Instant::now() + COMMAND_DEADLINE)
            .await;
        if log_served() {
            eprintln!(
                "setjoin-gateway: mark-read served by Rust mailbox={} count={} outcome={:?}",
                resolved.mailbox,
                envelope.command.flags.len(),
                outcome.observation()
            );
        }
        let error = match outcome {
            CommandOutcome::Committed(raw) => {
                let result = SeenResult::decode(
                    &raw,
                    resolved.principal.mailbox(),
                    envelope.command.if_in_state.as_deref(),
                    envelope.command.flags.keys().copied(),
                );
                if let Some(args) = result
                    .ok()
                    .and_then(|body| serde_json::to_string(&body).ok())
                {
                    return ("Email/set".into(), args);
                }
                reply::unknown_seen(operation)
            }
            CommandOutcome::RolledBack(rejection) => {
                eprintln!("{}", rolled_back_line(operation, Some(&rejection)));
                match rejection {
                    Rejection::Statement(failure)
                        if failure.sqlstate.as_deref() == Some("BZ304") =>
                    {
                        reply::jmap_error_json(
                            "stateMismatch",
                            400,
                            "ifInState does not match current state",
                        )
                    }
                    Rejection::Statement(failure) => {
                        reply::failure_or_server_fail(crate::classify_failure(&failure))
                    }
                    _ => reply::failure_or_server_fail(crate::Failure::ServerFail),
                }
            }
            CommandOutcome::Unknown { operation } => reply::unknown_seen(operation.0),
        };
        ("error".into(), error)
    }
}

pub(super) enum FocusBodyError {
    TooLarge,
    Invalid,
}

/// Focus body reader: enforces 64 KiB cap (`413`) and rejects unreadable streams (`400`).
pub(super) async fn buffer_focus(mut body: Body) -> Result<Bytes, FocusBodyError> {
    let mut buf = BytesMut::new();
    loop {
        match body.frame().await {
            None => return Ok(buf.freeze()),
            Some(Err(_)) => return Err(FocusBodyError::Invalid),
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => {
                    buf.extend_from_slice(&data);
                    if buf.len() > FOCUS_BODY_CAP {
                        return Err(FocusBodyError::TooLarge);
                    }
                }
                Err(_) => return Err(FocusBodyError::Invalid),
            },
        }
    }
}

/// `GATEWAY_LOG_ROUTES=1`: one stderr line per request Rust serves (rollout
/// observability; off by default).
fn log_served() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("GATEWAY_LOG_ROUTES").as_deref() == Ok("1"))
}

/// The stderr line for a rolled-back command: operation ID plus the
/// rejection's kind and SQLSTATE ([`setjoin_pg::Rejection::log_summary`]);
/// never PostgreSQL's message text or row values.
fn rolled_back_line(
    operation: [u8; 16],
    rejection: Option<&setjoin_pg::Rejection<setjoin_pg::StatementFailure>>,
) -> String {
    let summary = rejection.map_or_else(|| "unknown".to_owned(), |r| r.log_summary());
    format!(
        "setjoin-gateway: mark-read rolled back operation={} {summary}",
        reply::hex(&operation)
    )
}

/// 16 bytes from the OS RNG; `Err(())` (never a panic) when unavailable.
pub(super) fn random_bytes() -> Result<[u8; 16], ()> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|_| ())?;
    Ok(b)
}

/// 16 bytes from the OS RNG; `None` (never a panic) when it cannot be read.
pub fn random() -> Option<[u8; 16]> {
    random_bytes().ok()
}

/// Execute a `SqlScope::WorkerBypass` read contract on `worker`'s `Worker`
/// in a read-only transaction.
pub(super) async fn worker_read_contract(
    worker: &Worker,
    contract: &'static setjoin_pg::SqlContract,
    values: &[&(dyn setjoin_pg::ToSql + Sync)],
) -> Result<Vec<setjoin_pg::Row>, setjoin_pg::StatementFailure> {
    worker.read(BoundContract(contract, values)).await
}

/// One live decision for the exact account, shared with transfer redemption.
pub(super) async fn download_allowed(
    worker: &Worker,
    user: &setjoin_authz::principals::UserPrincipal,
    account: &str,
    hash: &str,
) -> Result<bool, setjoin_pg::StatementFailure> {
    let Some(mailbox) = account
        .parse::<i64>()
        .ok()
        .filter(|n| *n > 0 && n.to_string() == account)
    else {
        return Ok(false);
    };
    let uid = user.user().get();
    let rows = worker_read_contract(
        worker,
        &crate::sql::HTTP_BLOB_DOWNLOAD_ALLOWED,
        &[&hash, &uid, &mailbox],
    )
    .await?;
    Ok(crate::http_blob::decode_download_allowed(&rows))
}

/// Read-only push state tokens for WS/SSE via capability-gated [`setjoin_authz::principals::TxFactory`].
pub(super) async fn push_tokens(
    tx: &setjoin_authz::principals::TxFactory,
    scope: &JmapScope,
    mail: bool,
) -> [String; 6] {
    let Ok(mb) = tx
        .mint_capability_primary_mailbox(scope.actor(), "", "")
        .await
    else {
        return std::array::from_fn(|_| "unavailable".to_owned());
    };
    if Some(mb.mailbox()) != scope.mailbox_optional() {
        return std::array::from_fn(|_| "unavailable".to_owned());
    }
    let Ok(read_cap) = mb.require_read() else {
        return std::array::from_fn(|_| "unavailable".to_owned());
    };
    crate::push_state::tokens(tx, &read_cap, mail).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn query_state_preserves_the_issued_token_for_later_result_references() {
        let raw = mail_query_result(r#"{"ids":[],"state":"root1-0"}"#).unwrap();
        let result: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(result["state"], "root1-0");
        let prior = ws_request::Call {
            name: "Mailbox/query".into(),
            args: RawValue::from_string(raw).unwrap(),
            id: "q".into(),
        };
        let args = json!({
            "filter":{"parentId":null},
            "#sinceQueryState":{"resultOf":"q","name":"Mailbox/query","path":"/queryState"}
        });
        let resolved = ws_request::references(&args.to_string(), &[prior]).unwrap();
        let args: serde_json::Value = serde_json::from_str(&resolved).unwrap();
        assert_eq!(args["sinceQueryState"], "root1-0");
        assert_eq!(
            validate_resolved_args("Mailbox/queryChanges", &resolved),
            Ok(())
        );

        let raw = mail_query_result(r#"{"state":"7","queryState":"opaque"}"#).unwrap();
        let result: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(result["queryState"], "opaque");
        for malformed in [
            r#"{}"#,
            r#"{"state":1}"#,
            r#"{"state":""}"#,
            r#"{"state":"7","queryState":null}"#,
        ] {
            assert!(mail_query_result(malformed).is_none());
        }
    }

    #[test]
    fn resolved_changes_reject_missing_cursors_and_invalid_bounds_before_dispatch() {
        let invalid = |method: &str, args: serde_json::Value| {
            let error = validate_resolved_args(method, &args.to_string()).unwrap_err();
            let problem: serde_json::Value = serde_json::from_str(&error).unwrap();
            assert_eq!(problem["type"], "urn:ietf:params:jmap:error:invalidArguments");
        };
        for (method, cursor) in [
            ("Email/changes", "sinceState"),
            ("Thread/changes", "sinceState"),
            ("Mailbox/changes", "sinceState"),
            ("Identity/changes", "sinceState"),
            ("Mailbox/queryChanges", "sinceQueryState"),
        ] {
            invalid(method, json!(null));
            invalid(method, json!({}));
            invalid(method, json!({(cursor):null}));
            invalid(method, json!({(cursor):0}));
            let args = json!({(cursor):"0"});
            assert_eq!(validate_resolved_args(method, &args.to_string()), Ok(()));
            for limit in [json!(null), json!(1), json!(i32::MAX)] {
                let args = json!({(cursor):"0","maxChanges":limit});
                assert_eq!(validate_resolved_args(method, &args.to_string()), Ok(()));
            }
            for limit in [
                json!(0),
                json!(-1),
                json!(1.5),
                json!("2"),
                json!(1_u64 << 53),
            ] {
                invalid(method, json!({(cursor):"0","maxChanges":limit}));
            }
        }
        invalid(
            "Email/changes",
            json!({"sinceState":"0","maxChanges":2147483648_i64}),
        );
    }

    #[test]
    fn resolved_set_limit_counts_all_phases_before_classification() {
        let limit = Err(ws_request::method_error(
            "requestTooLarge",
            "too many objects in set",
        ));
        let mut args = json!({
            "accountId":"12", "create":{"a":{}}, "update":{"bad":{}},
            "destroy":vec!["1"; 126]
        });
        let methods = [
            "Email/set",
            "Mailbox/set",
            "Identity/set",
            "CalendarEvent/set",
            "AddressBook/set",
            "ContactCard/set",
            "ContactGroup/set",
            "Task/set",
            "TaskList/set",
            "TaskList/taskSet",
        ];
        for method in methods {
            assert_eq!(validate_resolved_args(method, &args.to_string()), Ok(()));
        }
        args["destroy"].as_array_mut().unwrap().push(json!("bad"));
        for method in methods {
            assert_eq!(validate_resolved_args(method, &args.to_string()), limit);
        }
        assert_eq!(
            validate_resolved_args("Core/echo", &args.to_string()),
            Ok(())
        );

        let mut items = serde_json::Map::new();
        for id in 1..=128 {
            items.insert(id.to_string(), json!({"keywords/$seen":true}));
        }
        for (method, key) in [
            ("Email/set", "update"),
            ("EmailSubmission/set", "create"),
            ("Calendar/set", "update"),
        ] {
            let mut args = json!({"accountId":"12", (key):items});
            assert_eq!(validate_resolved_args(method, &args.to_string()), Ok(()));
            args[key]["129"] = json!({"keywords/$seen":true});
            assert_eq!(validate_resolved_args(method, &args.to_string()), limit);
        }
    }

    #[test]
    fn resolved_get_limit_counts_repeated_ids_from_result_references() {
        for count in [256, 257] {
            let prior = ws_request::Call {
                name: "Core/echo".into(),
                args: serde_json::value::to_raw_value(&json!({"ids":vec!["bad"; count]})).unwrap(),
                id: "a".into(),
            };
            for (method, key) in [
                ("Thread/get", "#ids"),
                ("SearchSnippet/get", "#emailIds"),
                ("EmailSubmission/get", "#ids"),
                ("Identity/get", "#ids"),
                ("Blob/get", "#ids"),
                ("Calendar/get", "#ids"),
                ("CalendarEvent/get", "#ids"),
                ("AddressBook/get", "#ids"),
                ("ContactCard/get", "#ids"),
                ("ContactGroup/get", "#ids"),
                ("Task/get", "#ids"),
                ("MailDraft/get", "#ids"),
            ] {
                let args = json!({(key):{"name":"Core/echo","resultOf":"a","path":"/ids"}});
                let resolved =
                    ws_request::references(&args.to_string(), std::slice::from_ref(&prior))
                        .unwrap();
                let result = validate_resolved_args(method, &resolved);
                if count == 256 {
                    assert_eq!(result, Ok(()));
                } else {
                    assert_eq!(
                        result,
                        Err(ws_request::method_error(
                            "requestTooLarge",
                            "too many ids requested"
                        ))
                    );
                }
            }
        }
    }

    #[test]
    fn submission_metadata_contracts_exclude_mail_content() {
        use crate::sql;
        use setjoin_authz::principals::SubmitCapability;

        for contract in [sql::MAILBOX_GET, sql::SUBMISSION_GET, sql::SUBMISSION_QUERY] {
            assert!(SubmitCapability::permits_metadata(&contract));
        }
        for contract in [
            sql::PUSH_STATE_MAIL,
            sql::EMAIL_GET,
            sql::EMAIL_QUERY,
            sql::EMAIL_CHANGES,
            sql::MAILBOX_QUERY,
            sql::MAILBOX_THREAD_GET,
            sql::MAILBOX_THREAD_CHANGES,
            sql::MAILBOX_SEARCH_SNIPPET,
        ] {
            assert!(!SubmitCapability::permits_metadata(&contract));
        }
        let mut mislabeled = sql::MAILBOX_THREAD_GET;
        mislabeled.id = sql::MAILBOX_GET.id;
        assert!(!SubmitCapability::permits_metadata(&mislabeled));
    }

    #[test]
    fn send_only_delegates_can_submit_and_discover_rights_but_cannot_read_mail() {
        use setjoin_authz::principals::DelegatePermission::{
            FullAccess, Read, SendAs, SendOnBehalf,
        };

        for grant in [SendAs, SendOnBehalf] {
            let sender = MailboxAuthority::Delegated([grant].into());
            assert!(sender.can_submit());
            assert!(mail_read_allowed(&sender, "Mailbox/get"));
            for method in [
                "Email/get",
                "Email/query",
                "Email/changes",
                "Email/deletedQuery",
                "Thread/get",
                "Thread/changes",
                "SearchSnippet/get",
                "MailDraft/get",
            ] {
                assert!(!mail_read_allowed(&sender, method), "{grant:?} {method}");
                for read in [Read, FullAccess] {
                    let both = MailboxAuthority::Delegated([grant, read].into());
                    assert!(mail_read_allowed(&both, method));
                }
            }
        }
        assert!(mail_read_allowed(&MailboxAuthority::Owner, "Email/get"));
        for grant in [Read, FullAccess] {
            let reader = MailboxAuthority::Delegated([grant].into());
            assert!(mail_read_allowed(&reader, "Email/get"));
            assert!(!reader.can_submit());
        }
    }

    #[test]
    fn only_one_uncertain_submission_sets_the_http_header() -> Result<(), serde_json::Error> {
        let echo = ws_request::Call {
            name: "Core/echo".into(),
            args: RawValue::from_string(
                r#"{"detail":"commit outcome unknown; look up operation ffffffffffffffffffffffffffffffff"}"#.into(),
            )?,
            id: "echo".into(),
        };
        let mut batch = BatchResponse {
            calls: vec![echo],
            unknown_submissions: Vec::new(),
        };
        let header = |batch: &BatchResponse| {
            batch
                .http("state", "https", "request".into())
                .headers()
                .get_all("x-operation-id")
                .iter()
                .cloned()
                .collect::<Vec<_>>()
        };
        assert!(header(&batch).is_empty());
        batch.unknown_submissions.push(OperationId([0xab; 16]));
        assert_eq!(header(&batch), ["abababababababababababababababab"]);
        for byte in [1, 2] {
            batch.unknown_submissions.push(OperationId([byte; 16]));
            assert!(header(&batch).is_empty());
        }
        Ok(())
    }

    #[test]
    fn each_family_method_reaches_its_registered_handler() {
        for method in family::registered() {
            assert!(
                matches!(
                    claim_call(method.name, "{}", "c"),
                    Some(Claimed::Family(call)) if call.method.name == method.name
                ),
                "{} is shadowed by another classifier",
                method.name
            );
        }
    }

    #[test]
    fn random_bytes_produces_unique_tokens() {
        let a = random_bytes().expect("getrandom");
        let b = random_bytes().expect("getrandom");
        assert_ne!(a, b);
    }
}

#[cfg(test)]
mod log_tests {
    use super::*;
    use setjoin_pg::{Rejection, StatementFailure};

    /// Review item 4: the rollback log line names the operation and the
    /// SQLSTATE, never PostgreSQL's message (which can quote row values).
    #[test]
    fn rollback_log_line_has_operation_and_sqlstate_only() {
        let r = Rejection::Statement(StatementFailure {
            hint: None,
            sqlstate: Some("P0001".into()),
            message: "boom: Key (subject)=(Payroll 2026) is secret".into(),
        });
        let line = rolled_back_line([0xab; 16], Some(&r));
        assert_eq!(
            line,
            "setjoin-gateway: mark-read rolled back operation=abababababababababababababababab statement sqlstate=P0001"
        );
        assert!(!line.contains("Payroll"));
        assert_eq!(
            rolled_back_line([0; 16], None),
            "setjoin-gateway: mark-read rolled back operation=00000000000000000000000000000000 unknown"
        );
    }
}
