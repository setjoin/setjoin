//! Meet HTTP handlers. The host authenticates sessions and supplies the
//! app-credential executor for the public lobby and signed webhook.

pub mod b;
pub mod c;

pub use crate::rtc::{Body, BoxError};
pub use b::Throttle;
pub use c::registry;

use crate::livekit::{parse_uuid, parse_webhook, GrantSpec, LiveKit, WEBHOOK_MAX_BODY};
use hyper::{Method, Request, Response};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_pg::{AuthDb, StatementFailure, Type};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Go's `breakoutEmptyTimeout`/`breakoutDepartureTimeout` (D12): 24 h each.
const BREAKOUT_TIMEOUT: u32 = 86400;
const ADMITTED_WINDOW: Duration = Duration::from_secs(15 * 60);
const MAX_WINDOWS: usize = 4096;

/// The only unauthenticated operations. Each is a single call to its
/// self-scoping reducer, using the request credential.
pub trait PublicMeetExecutor: Send + Sync {
    fn record_recording_event<'a>(
        &'a self,
        room: &'a str,
        egress_id: &'a str,
        event: &'a str,
        info_json: &'a str,
    ) -> BoxFuture<'a, Result<(), StatementFailure>>;

    fn record_participant_event<'a>(
        &'a self,
        room: &'a str,
        event: &'a str,
        participant: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), StatementFailure>>;

    fn public_lobby_create<'a>(
        &'a self,
        slug: &'a str,
        display_name: &'a str,
    ) -> BoxFuture<'a, Result<String, StatementFailure>>;

    fn public_lobby_poll<'a>(
        &'a self,
        slug: &'a str,
        request_id: i64,
        secret: &'a str,
    ) -> BoxFuture<'a, Result<String, StatementFailure>>;
}

/// Go's `admittedMintFence`: the first admitted mint per join request opens a
/// 15 minute window; a full store of live windows refuses new first mints.
#[derive(Default)]
pub struct MintFence(Mutex<MintWindows>);

#[derive(Default)]
struct MintWindows {
    first: BTreeMap<i64, Instant>,
    retired_through: i64,
}

impl MintFence {
    pub fn allow(&self, request: i64) -> bool {
        let mut open = self.0.lock().unwrap_or_else(|e| e.into_inner());
        Self::allow_at(&mut open, request, Instant::now())
    }

    fn mint(
        &self,
        request: i64,
        livekit: &LiveKit,
        spec: &GrantSpec,
    ) -> Result<Option<(String, String)>, ()> {
        let mut open = self.0.lock().unwrap_or_else(|e| e.into_inner());
        open.issue_at(request, Instant::now(), || {
            livekit.mint(spec).map_err(|_| ())
        })
    }

    fn allow_at(open: &mut MintWindows, request: i64, at: Instant) -> bool {
        matches!(open.issue_at(request, at, || Ok(())), Ok(Some(())))
    }
}

impl MintWindows {
    fn issue_at<T>(
        &mut self,
        request: i64,
        at: Instant,
        issue: impl FnOnce() -> Result<T, ()>,
    ) -> Result<Option<T>, ()> {
        if let Some(&first) = self.first.get(&request) {
            if at
                .checked_duration_since(first)
                .is_none_or(|age| age >= ADMITTED_WINDOW)
            {
                return Ok(None);
            }
            return issue().map(Some);
        }
        if request <= self.retired_through {
            return Ok(None);
        }
        // Reclaim only the lowest expired ID under pressure. Unknown IDs at or
        // below that floor must fail closed, but live windows remain usable.
        let retire = if self.first.len() >= MAX_WINDOWS {
            let expired = self.first.iter().find_map(|(&id, &first)| {
                at.checked_duration_since(first)
                    .filter(|age| *age >= ADMITTED_WINDOW)
                    .map(|_| id)
            });
            let Some(id) = expired else {
                return Ok(None);
            };
            Some(id)
        } else {
            None
        };
        let result = issue()?;
        if let Some(id) = retire {
            self.first.remove(&id);
            self.retired_through = self.retired_through.max(id);
        }
        self.first.insert(request, at);
        Ok(Some(result))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Create,
    List,
    BySlug,
    Get,
    Lock,
    Settings,
    Role,
    Join,
    Kick,
    End,
    Knock,
    Decide,
    BreakoutOpen,
    BreakoutAssign,
    BreakoutClose,
    BreakoutJoin,
    RecStart,
    RecStop,
    CapStart,
    CapStop,
    Prepare,
    Ready,
    PresStart,
    Page,
    Presenter,
    Source,
    Degrade,
    Recover,
    PresEnd,
    Revoke,
    Checkpoint,
    AnnCommit,
    AnnRead,
    PublicCreate,
    PublicPoll,
    Webhook,
    LocalLease,
    LocalHeartbeat,
    LocalStop,
    LocalRegister,
    SemPackage,
    SemReplay,
    AdminRecordings,
}

fn path_matches(pattern: &str, path: &str) -> bool {
    setjoin_edge_contract::routes::path_score(pattern, path).is_some()
}

pub fn kind(method: &Method, path: &str) -> Option<Kind> {
    let get = matches!(*method, Method::GET | Method::HEAD);
    let post = *method == Method::POST;
    let delete = *method == Method::DELETE;
    if let Some(found) = kind_b(get, post, delete, path) {
        return Some(found);
    }
    if let Some(found) = kind_c(get, post, path) {
        return Some(found);
    }
    if get && path_matches("/api/meet", path) {
        Some(Kind::List)
    } else if post && path_matches("/api/meet", path) {
        Some(Kind::Create)
    } else if get && path_matches("/api/meet/by-slug/{slug}", path) {
        Some(Kind::BySlug)
    } else if get && path_matches("/api/meet/{id}", path) {
        Some(Kind::Get)
    } else if post && path_matches("/api/meet/{id}/lock", path) {
        Some(Kind::Lock)
    } else if post && path_matches("/api/meet/{id}/settings", path) {
        Some(Kind::Settings)
    } else if post && path_matches("/api/meet/{id}/role", path) {
        Some(Kind::Role)
    } else if post && path_matches("/api/meet/webhook", path) {
        Some(Kind::Webhook)
    } else if post && path_matches("/api/meet/{id}/join", path) {
        Some(Kind::Join)
    } else if post && path_matches("/api/meet/{id}/kick", path) {
        Some(Kind::Kick)
    } else if post && path_matches("/api/meet/{id}/end", path) {
        Some(Kind::End)
    } else if post && path_matches("/api/meet/{id}/knock", path) {
        Some(Kind::Knock)
    } else if post && path_matches("/api/meet/{id}/requests/{reqId}", path) {
        Some(Kind::Decide)
    } else if post && path_matches("/api/meet/{id}/breakouts", path) {
        Some(Kind::BreakoutOpen)
    } else if post && path_matches("/api/meet/{id}/breakouts/assign", path) {
        Some(Kind::BreakoutAssign)
    } else if post && path_matches("/api/meet/{id}/breakouts/close", path) {
        Some(Kind::BreakoutClose)
    } else if post && path_matches("/api/meet/{id}/breakouts/join", path) {
        Some(Kind::BreakoutJoin)
    } else if post && path_matches("/api/public/meet/{slug}/join-request", path) {
        Some(Kind::PublicCreate)
    } else if get && path_matches("/api/public/meet/{slug}/join-request/{id}", path) {
        Some(Kind::PublicPoll)
    } else {
        None
    }
}

pub fn requires_session(method: &Method, path: &str) -> bool {
    !matches!(
        kind(method, path),
        Some(Kind::Webhook | Kind::PublicCreate | Kind::PublicPoll)
    )
}

/// The #288 sub-router-c routes. The host handles catch-alls and ASR routes separately.
fn kind_c(get: bool, post: bool, path: &str) -> Option<Kind> {
    if post && path_matches("/api/meet/{id}/local/lease", path) {
        Some(Kind::LocalLease)
    } else if post && path_matches("/api/meet/{id}/local/{rid}/heartbeat", path) {
        Some(Kind::LocalHeartbeat)
    } else if post && path_matches("/api/meet/{id}/local/{rid}/stop", path) {
        Some(Kind::LocalStop)
    } else if post && path_matches("/api/meet/{id}/local/{rid}/register", path) {
        Some(Kind::LocalRegister)
    } else if get && path_matches("/api/meet/{id}/semantic/{rid}/package", path) {
        Some(Kind::SemPackage)
    } else if get && path_matches("/api/meet/{id}/semantic/{rid}/replay", path) {
        Some(Kind::SemReplay)
    } else if get && path_matches("/api/admin/meet/recordings", path) {
        Some(Kind::AdminRecordings)
    } else {
        None
    }
}

/// The #287 sub-router-b routes.
fn kind_b(get: bool, post: bool, delete: bool, path: &str) -> Option<Kind> {
    let verb = |name: &str| {
        post && path_matches(
            &format!("/api/meet/{{id}}/presentation/{{pid}}/{name}"),
            path,
        )
    };
    if post && path_matches("/api/meet/{id}/recording", path) {
        Some(Kind::RecStart)
    } else if delete && path_matches("/api/meet/{id}/recording", path) {
        Some(Kind::RecStop)
    } else if post && path_matches("/api/meet/{id}/captions", path) {
        Some(Kind::CapStart)
    } else if delete && path_matches("/api/meet/{id}/captions", path) {
        Some(Kind::CapStop)
    } else if post && path_matches("/api/meet/{id}/presentation", path) {
        Some(Kind::Prepare)
    } else if verb("ready") {
        Some(Kind::Ready)
    } else if verb("start") {
        Some(Kind::PresStart)
    } else if verb("page") {
        Some(Kind::Page)
    } else if verb("presenter") {
        Some(Kind::Presenter)
    } else if verb("source") {
        Some(Kind::Source)
    } else if verb("degrade") {
        Some(Kind::Degrade)
    } else if verb("recover") {
        Some(Kind::Recover)
    } else if verb("end") {
        Some(Kind::PresEnd)
    } else if verb("revoke") {
        Some(Kind::Revoke)
    } else if verb("annotation") {
        Some(Kind::AnnCommit)
    } else if get && path_matches("/api/meet/{id}/presentation/{pid}/checkpoint", path) {
        Some(Kind::Checkpoint)
    } else if get && path_matches("/api/meet/{id}/presentation/{pid}/annotation", path) {
        Some(Kind::AnnRead)
    } else {
        None
    }
}

pub(crate) fn random_16() -> Option<[u8; 16]> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).ok().map(|()| b)
}

pub fn problem_language(headers: &hyper::HeaderMap) -> String {
    let valid = || -> Option<&str> {
        let raw = std::str::from_utf8(headers.get("accept-language")?.as_bytes()).ok()?;
        let tag = raw.split([',', ';']).next()?.trim();
        let mut parts = tag.split('-');
        let first = parts.next()?;
        if first.is_empty() || first.len() > 8 || !first.bytes().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        if !parts.all(|part| {
            !part.is_empty() && part.len() <= 8 && part.bytes().all(|b| b.is_ascii_alphanumeric())
        }) {
            return None;
        }
        Some(tag)
    };
    valid().unwrap_or("en").into()
}

pub fn decoded_api_path(raw_path: &str) -> String {
    let decoded = setjoin_http_wire::query::path_text(raw_path);
    decoded.strip_prefix("/api").unwrap_or(&decoded).to_owned()
}

pub(crate) fn problem(
    status: u16,
    detail: &str,
    path: &str,
    scheme: &'static str,
    id: String,
    language: &str,
) -> Response<Body> {
    setjoin_http_wire::response::problem_response(
        setjoin_http_wire::problem::Problem::new(status, detail)
            .instance(path)
            .body(),
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR),
        Some(language),
        scheme,
        &id,
    )
}

pub(crate) fn plain(status: u16, detail: &str, scheme: &'static str, id: String) -> Response<Body> {
    setjoin_http_wire::response::problem_response(
        setjoin_http_wire::problem::Problem::new(status, detail).body(),
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR),
        None,
        scheme,
        &id,
    )
}

pub(crate) fn json_reply(
    status: u16,
    body: String,
    scheme: &'static str,
    id: String,
) -> Response<Body> {
    let status =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    setjoin_http_wire::response::json_response(body, status, scheme, &id)
}

pub(crate) fn empty_reply(status: u16, scheme: &'static str, id: String) -> Response<Body> {
    let mut reply = setjoin_http_wire::response::json_response(
        String::new(),
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR),
        scheme,
        &id,
    );
    reply.headers_mut().remove("content-type");
    reply
}

pub fn unconfigured(
    path: &str,
    scheme: &'static str,
    id: String,
    language: &str,
) -> Response<Body> {
    unconfigured_with(
        "meet is not configured (LIVEKIT_* missing)",
        path,
        scheme,
        id,
        language,
    )
}

fn unconfigured_with(
    detail: &str,
    path: &str,
    scheme: &'static str,
    id: String,
    language: &str,
) -> Response<Body> {
    let mut response = problem(503, detail, path, scheme, id, language);
    let raw = setjoin_http_wire::problem::Problem::new(503, detail)
        .kind("https://setjoin.com/errors/service-unavailable")
        .instance(path)
        .body();
    setjoin_http_wire::problem::set_body(&mut response, raw);
    response
}

pub fn forbidden_entitlement(
    path: &str,
    scheme: &'static str,
    id: String,
    language: &str,
) -> Response<Body> {
    let detail = "Access to this application is not permitted for your account.";
    let mut response = problem(403, detail, path, scheme, id, language);
    setjoin_http_wire::problem::set_body(
        &mut response,
        setjoin_http_wire::problem::Problem::new(403, detail)
            .kind("https://setjoin.com/errors/forbidden")
            .instance(path)
            .body(),
    );
    response
}

pub fn not_found_toggle(scheme: &'static str, id: String, language: &str) -> Response<Body> {
    let mut reply = problem(404, "not found", "", scheme, id, language);
    reply.headers_mut().remove("content-language");
    reply
}

pub fn api_mount_rejected(scheme: &'static str, id: String) -> Response<Body> {
    setjoin_http_wire::response::plain_response(
        "404 page not found\n".into(),
        hyper::StatusCode::NOT_FOUND,
        scheme,
        &id,
    )
}

pub(crate) struct Fields(pub(crate) Vec<(String, Box<serde_json::value::RawValue>)>);

impl<'de> serde::Deserialize<'de> for Fields {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> serde::de::Visitor<'de> for Object {
            type Value = Fields;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object or null")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Fields, E> {
                Ok(Fields(Vec::new()))
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Fields, M::Error> {
                let mut fields = Vec::new();
                while let Some(k) = map.next_key::<String>()? {
                    fields.push((k, map.next_value()?));
                }
                Ok(Fields(fields))
            }
        }
        d.deserialize_any(Object)
    }
}

pub(crate) enum ReadError {
    Transport,
    TooLarge,
}

pub(crate) async fn read_body(r: &mut Request<Body>) -> Result<Vec<u8>, ReadError> {
    use http_body_util::BodyExt;
    let mut out = Vec::new();
    while let Some(frame) = r.body_mut().frame().await {
        let frame = frame.map_err(|_| ReadError::Transport)?;
        if let Some(bytes) = frame.data_ref() {
            if bytes.len() > WEBHOOK_MAX_BODY - out.len() {
                return Err(ReadError::TooLarge);
            }
            out.extend_from_slice(bytes);
        }
    }
    Ok(out)
}

pub(crate) fn decode_fields(bytes: &[u8]) -> Result<Fields, ()> {
    setjoin_http_wire::input::parse_json(bytes).map_err(|_| ())
}

pub(crate) fn text_field(fields: &Fields, key: &str) -> Result<String, ()> {
    let mut value = String::new();
    for (k, v) in &fields.0 {
        if k == key && v.get() != "null" {
            value = serde_json::from_str(v.get()).map_err(|_| ())?;
        }
    }
    Ok(value)
}

pub(crate) fn number_field(fields: &Fields, key: &str) -> Result<i64, ()> {
    let mut value = 0;
    for (k, v) in &fields.0 {
        if k == key && v.get() != "null" {
            value = serde_json::from_str(v.get()).map_err(|_| ())?;
        }
    }
    Ok(value)
}

fn breakout_count(fields: &Fields) -> Result<i64, ()> {
    let count = number_field(fields, "count")?;
    // Keep the reducer's checks in order even when the int4 cast would overflow.
    Ok(i64::from(i32::try_from(count).unwrap_or(-1)))
}

pub(crate) fn optional_field<T: serde::de::DeserializeOwned>(
    fields: &Fields,
    key: &str,
) -> Result<Option<T>, ()> {
    let mut value = None;
    for (k, v) in &fields.0 {
        if k == key {
            value = serde_json::from_str(v.get()).map_err(|_| ())?;
        }
    }
    Ok(value)
}

pub(crate) fn strings_field(fields: &Fields, key: &str) -> Result<Option<Vec<String>>, ()> {
    let mut value = None;
    for (k, v) in &fields.0 {
        if k == key {
            value = serde_json::from_str::<Option<Vec<Option<String>>>>(v.get())
                .map_err(|_| ())?
                .map(|v| v.into_iter().map(|s| s.unwrap_or_default()).collect());
        }
    }
    Ok(value)
}

pub(crate) fn bool_field(fields: &Fields, key: &str) -> Result<bool, ()> {
    let mut value = false;
    for (k, v) in &fields.0 {
        if k == key && v.get() != "null" {
            value = serde_json::from_str(v.get()).map_err(|_| ())?;
        }
    }
    Ok(value)
}

enum BodyError {
    TooLarge,
    Invalid,
}

async fn body_fields(r: &mut Request<Body>) -> Result<Fields, BodyError> {
    let bytes = match read_body(r).await {
        Ok(v) => v,
        Err(ReadError::TooLarge) => return Err(BodyError::TooLarge),
        Err(ReadError::Transport) => return Err(BodyError::Invalid),
    };
    decode_fields(&bytes).map_err(|()| BodyError::Invalid)
}

fn body_error(
    err: BodyError,
    path: &str,
    scheme: &'static str,
    id: String,
    language: &str,
) -> Response<Body> {
    match err {
        BodyError::TooLarge => problem(
            413,
            "request body exceeds the allowed size",
            path,
            scheme,
            id,
            language,
        ),
        BodyError::Invalid => problem(400, "invalid JSON", path, scheme, id, language),
    }
}

fn new_meeting(fields: &Fields) -> Result<crate::NewMeeting, ()> {
    let time = |key| -> Result<Option<String>, ()> {
        let value = optional_field::<String>(fields, key)?;
        if let Some(text) = &value {
            // time.Time.UnmarshalJSON accepts only strict RFC 3339 with 'T' and 'Z'.
            let b = text.as_bytes();
            let strict =
                b.get(10) == Some(&b'T') && !text.contains(['t', 'z']) && !text.contains(":60");
            if !strict {
                return Err(());
            }
            setjoin_contracts::rfc3339::parse_strict(text).map_or(Err(()), |_| Ok(()))?;
        }
        Ok(value)
    };
    Ok(crate::NewMeeting {
        title: text_field(fields, "title")?,
        start: time("scheduledStart")?,
        end: time("scheduledEnd")?,
        chat_channel: optional_field(fields, "chatChannelId")?,
        calendar_event: optional_field(fields, "calendarEventId")?,
        guest_allowed: optional_field(fields, "guestAllowed")?,
    })
}

fn read(
    result: Result<String, StatementFailure>,
    path: &str,
    scheme: &'static str,
    id: String,
    language: &str,
) -> Response<Body> {
    match result {
        Ok(raw) => match setjoin_http_wire::input::compact_json(&raw) {
            Some(body) => json_reply(200, body + "\n", scheme, id),
            None => problem(500, "request failed", path, scheme, id, language),
        },
        Err(error) => failure(&error, path, scheme, id, language),
    }
}

fn void(
    result: setjoin_pg::CommandOutcome<(), StatementFailure>,
    path: &str,
    scheme: &'static str,
    id: String,
    language: &str,
) -> Response<Body> {
    match result {
        setjoin_pg::CommandOutcome::Committed(()) => empty_reply(204, scheme, id),
        setjoin_pg::CommandOutcome::Unknown { .. } => problem(
            503,
            "meet command outcome unknown",
            path,
            scheme,
            id,
            language,
        ),
        setjoin_pg::CommandOutcome::RolledBack(error) => match &error {
            setjoin_pg::Rejection::Body(e) | setjoin_pg::Rejection::Statement(e) => {
                failure(e, path, scheme, id, language)
            }
            _ => problem(500, "request failed", path, scheme, id, language),
        },
    }
}

/// Go's `bzSlug` table plus the shared reducererr class projection for the
/// BZ codes the F13 reducers raise.
pub(crate) fn failure(
    error: &StatementFailure,
    path: &str,
    scheme: &'static str,
    id: String,
    language: &str,
) -> Response<Body> {
    let Some(code) = error.sqlstate.as_deref() else {
        return problem(500, "request failed", path, scheme, id, language);
    };
    let (status, slug, detail) = match code {
        "BZ185" => (404, Some("not-found"), "notFound"),
        "BZ186" => (403, Some("forbidden"), "forbidden"),
        "BZ187" => (403, Some("meeting-locked"), "forbidden"),
        "BZ188" | "BZ189" => (422, Some("invalid-arguments"), "unprocessable"),
        "BZ190" => (409, Some("conflict"), "conflict"),
        "BZ199" => (403, Some("recording-guest-exclusion"), "forbidden"),
        "BZ200" => (409, Some("recording-conflict"), "conflict"),
        "BZ201" => (422, Some("breakout-invalid"), "unprocessable"),
        "BZ329" => (409, Some("stateMismatch"), "stateMismatch"),
        "BZ272" => (404, Some("presentation-not-found"), "notFound"),
        "BZ273" => (403, Some("presentation-forbidden"), "forbidden"),
        "BZ274" => (409, Some("stale-presenter-generation"), "conflict"),
        "BZ275" => (409, Some("presentation-lifecycle"), "conflict"),
        "BZ276" => (422, Some("presentation-invalid-arguments"), "unprocessable"),
        "BZ277" => (403, Some("annotation-not-admitted"), "forbidden"),
        "BZ278" => (409, Some("semantic-recording-conflict"), "conflict"),
        "BZ279" => (409, Some("semantic-segment-conflict"), "conflict"),
        "BZ280" => (409, Some("sjrec-package-conflict"), "conflict"),
        "BZ281" => (422, Some("semantic-export-invalid"), "unprocessable"),
        "BZ282" => (409, Some("local-capture-lease-conflict"), "conflict"),
        "BZ283" => (422, Some("local-capture-invalid"), "unprocessable"),
        "BZ284" => (403, Some("local-package-not-admitted"), "forbidden"),
        // Class-only projection: no slug table entry, so no type or code.
        "BZ215" | "BZ219" | "BZ234" => (403, None, "forbidden"),
        _ => return problem(500, "request failed", path, scheme, id, language),
    };
    match slug {
        Some(slug) => meet_problem(status, detail, (slug, code), path, scheme, id, language),
        None => problem(status, detail, path, scheme, id, language),
    }
}

fn meet_problem(
    status: u16,
    detail: &str,
    (slug, code): (&str, &str),
    path: &str,
    scheme: &'static str,
    id: String,
    language: &str,
) -> Response<Body> {
    let mut response = problem(status, detail, path, scheme, id, language);
    let kind = format!("https://setjoin.com/problems/meet/{slug}");
    let body = setjoin_http_wire::problem::Problem::new(status, detail)
        .kind(&kind)
        .instance(path)
        .code(code)
        .body();
    setjoin_http_wire::problem::set_body(&mut response, body);
    response
}

type RouteResult<T> = Result<T, Box<Response<Body>>>;

/// An authenticated, entitled, LiveKit-configured request for the routes that
/// call the room controller. The verified user is the only identity.
pub(crate) struct Authed<'a> {
    pub(crate) factory: &'a TxFactory,
    pub(crate) livekit: &'a LiveKit,
    pub(crate) user: &'a UserPrincipal,
    pub(crate) path: &'a str,
    pub(crate) scheme: &'static str,
    pub(crate) id: String,
    pub(crate) language: &'a str,
    pub(crate) throttle: &'a b::Throttle,
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct Envelope {
    #[serde(rename = "roomName")]
    room_name: String,
    #[serde(rename = "myBreakoutId")]
    my_breakout_id: Option<i64>,
}

async fn evict_ended_rooms<'a, F, E>(
    parent: &'a str,
    children: &'a Result<Vec<String>, StatementFailure>,
    mut delete: impl FnMut(&'a str) -> F,
) -> Result<(), ()>
where
    F: std::future::Future<Output = Result<(), E>> + Send,
{
    let mut result = Ok(());
    match children {
        Ok(rooms) => {
            for room in rooms {
                if delete(room).await.is_err() {
                    eprintln!("meet: breakout child DeleteRoom at end failed: {room}");
                    result = Err(());
                }
            }
        }
        Err(_) => {
            eprintln!("meet: breakout child-room query at end failed");
            result = Err(());
        }
    }
    // Always attempt the parent, even when child cleanup was incomplete.
    delete(parent).await.map_err(|_| ()).and(result)
}

impl Authed<'_> {
    fn problem(&self, status: u16, detail: &str) -> Box<Response<Body>> {
        Box::new(problem(
            status,
            detail,
            self.path,
            self.scheme,
            self.id.clone(),
            self.language,
        ))
    }

    fn meet_problem(
        &self,
        status: u16,
        detail: &str,
        slug: &str,
        code: &str,
    ) -> Box<Response<Body>> {
        Box::new(meet_problem(
            status,
            detail,
            (slug, code),
            self.path,
            self.scheme,
            self.id.clone(),
            self.language,
        ))
    }

    fn plain(&self, status: u16, detail: &str) -> Box<Response<Body>> {
        Box::new(plain(status, detail, self.scheme, self.id.clone()))
    }

    fn failure(&self, error: &StatementFailure) -> Box<Response<Body>> {
        Box::new(failure(
            error,
            self.path,
            self.scheme,
            self.id.clone(),
            self.language,
        ))
    }

    fn commit<T>(
        &self,
        outcome: setjoin_pg::CommandOutcome<T, StatementFailure>,
    ) -> RouteResult<T> {
        match outcome {
            setjoin_pg::CommandOutcome::Committed(v) => Ok(v),
            setjoin_pg::CommandOutcome::Unknown { .. } => {
                Err(self.problem(503, "meet command outcome unknown"))
            }
            setjoin_pg::CommandOutcome::RolledBack(error) => Err(match &error {
                setjoin_pg::Rejection::Body(e) | setjoin_pg::Rejection::Statement(e) => {
                    self.failure(e)
                }
                _ => self.problem(500, "request failed"),
            }),
        }
    }

    fn operation(&self) -> RouteResult<[u8; 16]> {
        random_16().ok_or_else(|| self.problem(500, "request failed"))
    }

    fn id_of(&self, text: &str, what: &str) -> RouteResult<i64> {
        text.parse::<i64>()
            .map_err(|_| self.problem(400, &format!("invalid {what} id")))
    }

    /// A raw reducer JSON value in Go's compact form with a trailing newline.
    pub(crate) fn json(&self, status: u16, raw: &str) -> Response<Body> {
        match setjoin_http_wire::input::compact_json(raw) {
            Some(body) => json_reply(status, body + "\n", self.scheme, self.id.clone()),
            None => *self.problem(500, "request failed"),
        }
    }

    pub(crate) fn grant(&self, text: &str) -> RouteResult<GrantSpec> {
        serde_json::from_str::<Option<GrantSpec>>(text)
            .map(Option::unwrap_or_default)
            .map_err(|_| self.plain(500, "internal error"))
    }

    pub(crate) async fn fields(&self, r: &mut Request<Body>) -> RouteResult<Fields> {
        body_fields(r).await.map_err(|err| {
            Box::new(body_error(
                err,
                self.path,
                self.scheme,
                self.id.clone(),
                self.language,
            ))
        })
    }

    async fn run(
        &self,
        kind: Kind,
        meeting: &str,
        request: Option<&str>,
        mut r: Request<Body>,
    ) -> Response<Body> {
        match self.dispatch(kind, meeting, request, &mut r).await {
            Ok(reply) => reply,
            Err(reply) => *reply,
        }
    }

    async fn dispatch(
        &self,
        kind: Kind,
        meeting: &str,
        request: Option<&str>,
        r: &mut Request<Body>,
    ) -> RouteResult<Response<Body>> {
        let (factory, user, livekit) = (self.factory, self.user, self.livekit);
        let operation = || self.operation();
        let meeting_id = || self.id_of(meeting, "meeting");
        let compact = |raw: &str| {
            setjoin_http_wire::input::compact_json(raw)
                .ok_or_else(|| self.problem(500, "request failed"))
        };
        match kind {
            Kind::Join => {
                let meeting = meeting_id()?;
                let (spec, envelope) =
                    self.commit(crate::join(factory, user, meeting, operation()?).await)?;
                let spec = self.grant(&spec)?;
                let parsed: Envelope = serde_json::from_str(&envelope)
                    .map_err(|_| self.plain(500, "internal error"))?;
                // A breakout redirect needs the generous child-room timeouts.
                let created = if spec.room != parsed.room_name {
                    livekit
                        .create_room(&spec.room, BREAKOUT_TIMEOUT, BREAKOUT_TIMEOUT)
                        .await
                } else {
                    livekit.create_room(&spec.room, 300, 20).await
                };
                if created.is_err() {
                    return Err(self.plain(502, "could not prepare the meeting room"));
                }
                let (token, expires) = self.commit(
                    crate::mint_join(
                        factory,
                        user,
                        meeting,
                        crate::MintTarget::Assigned(parsed.my_breakout_id),
                        &spec,
                        livekit,
                        operation()?,
                    )
                    .await,
                )?;
                Ok(json_reply(
                    200,
                    format!(
                        "{{\"captionsConfigured\":{},\"expiresAt\":\"{expires}\",\"meeting\":{},\"recordingActive\":{},\"token\":\"{token}\",\"wsPath\":\"/rtc\"}}\n",
                        livekit.captions_configured(),
                        compact(&envelope)?,
                        spec.recording_active
                    ),
                    self.scheme,
                    self.id.clone(),
                ))
            }
            Kind::Kick => {
                let meeting = meeting_id()?;
                let fields = self.fields(r).await?;
                let identity = text_field(&fields, "identity")
                    .map_err(|()| self.problem(400, "invalid JSON"))?;
                let room = self
                    .commit(crate::kick(factory, user, meeting, &identity, operation()?).await)?;
                if livekit.remove_participant(&room, &identity).await.is_err() {
                    return Err(self.plain(502, "kicked, but eviction failed; will be retried"));
                }
                Ok(empty_reply(204, self.scheme, self.id.clone()))
            }
            Kind::End => {
                let meeting = meeting_id()?;
                // meeting_end stamps left_at, after which RLS hides the children.
                // Use these names only after the host-only reducer commits.
                let children = crate::breakout_rooms(factory, user, meeting).await;
                let room = self.commit(crate::end(factory, user, meeting, operation()?).await)?;
                // Law 1: stop every in-flight recording before the room is deleted.
                // Errors are logged, never fatal: the worker's stop leg retries.
                if livekit.egress() {
                    match crate::stopping_egress_ids(factory, user, meeting).await {
                        Ok(ids) => {
                            for egress in ids {
                                if livekit.stop_egress(&egress).await.is_err() {
                                    eprintln!("meet: StopEgress at end failed: {egress}");
                                }
                            }
                        }
                        Err(_) => eprintln!("meet: stopping-recordings query at end failed"),
                    }
                }
                evict_ended_rooms(&room, &children, |name| livekit.delete_room(name))
                    .await
                    .map_err(|()| self.plain(502, "ended, but eviction failed; will be retried"))?;
                Ok(empty_reply(204, self.scheme, self.id.clone()))
            }
            Kind::Knock => {
                let meeting = meeting_id()?;
                let not_found =
                    || self.meet_problem(404, "meeting not found", "not-found", "BZ185");
                let (slug, name) = match crate::knock_lookup(factory, user, meeting).await {
                    Ok(Some(found)) => found,
                    Ok(None) => return Err(not_found()),
                    Err(_) => return Err(self.plain(500, "internal error")),
                };
                let out = self
                    .commit(crate::knock_create(factory, user, &slug, &name, operation()?).await)?;
                Ok(self.json(201, &out))
            }
            Kind::Decide => {
                // The meeting id is not parsed: both reducers derive it from the request.
                let request = request
                    .and_then(|v| v.parse::<i64>().ok())
                    .ok_or_else(|| self.problem(400, "invalid request id"))?;
                let fields = self.fields(r).await?;
                let action = text_field(&fields, "action")
                    .map_err(|()| self.problem(400, "invalid JSON"))?;
                match action.as_str() {
                    "admit" => {
                        let out =
                            self.commit(crate::admit(factory, user, request, operation()?).await)?;
                        Ok(self.json(200, &out))
                    }
                    "deny" => {
                        self.commit(crate::deny(factory, user, request, operation()?).await)?;
                        Ok(empty_reply(204, self.scheme, self.id.clone()))
                    }
                    _ => Err(self.problem(400, "action must be \"admit\" or \"deny\"")),
                }
            }
            Kind::BreakoutOpen => {
                // The toggle gates open only, before the id parses.
                match crate::flag(factory, "feature.meet_breakouts", false).await {
                    Ok(true) => {}
                    Ok(false) => return Err(self.plain(404, "not found")),
                    Err(_) => return Err(self.plain(500, "internal error")),
                }
                let meeting = meeting_id()?;
                let fields = self.fields(r).await?;
                let invalid = |()| self.problem(400, "invalid JSON");
                let count = breakout_count(&fields).map_err(invalid)?;
                let titles = strings_field(&fields, "titles").map_err(invalid)?;
                let auto = bool_field(&fields, "autoAssign").map_err(invalid)?;
                let out = self.commit(
                    crate::breakout_open(
                        factory,
                        user,
                        meeting,
                        count,
                        &titles,
                        auto,
                        operation()?,
                    )
                    .await,
                )?;
                // Pre-create every child room; a failure is logged and healed at join.
                #[derive(serde::Deserialize)]
                struct Row {
                    #[serde(rename = "roomName", default)]
                    room_name: String,
                }
                for row in serde_json::from_str::<Vec<Row>>(&out).unwrap_or_default() {
                    if livekit
                        .create_room(&row.room_name, BREAKOUT_TIMEOUT, BREAKOUT_TIMEOUT)
                        .await
                        .is_err()
                    {
                        eprintln!("meet: breakout CreateRoom failed: {}", row.room_name);
                    }
                }
                let body = format!("{{\"breakouts\":{}}}\n", compact(&out)?);
                Ok(json_reply(201, body, self.scheme, self.id.clone()))
            }
            Kind::BreakoutAssign => {
                let meeting = meeting_id()?;
                let fields = self.fields(r).await?;
                let invalid = |()| self.problem(400, "invalid JSON");
                let target = number_field(&fields, "targetUserId").map_err(invalid)?;
                let breakout = optional_field::<i64>(&fields, "breakoutId").map_err(invalid)?;
                let room = self.commit(
                    crate::breakout_assign(factory, user, meeting, target, breakout, operation()?)
                        .await,
                )?;
                if livekit
                    .remove_participant(&room, &format!("u:{target}"))
                    .await
                    .is_err()
                {
                    return Err(self.plain(
                        502,
                        "assigned, but the move could not be confirmed; will be retried",
                    ));
                }
                Ok(empty_reply(204, self.scheme, self.id.clone()))
            }
            Kind::BreakoutClose => {
                let meeting = meeting_id()?;
                let out =
                    self.commit(crate::breakout_close(factory, user, meeting, operation()?).await)?;
                let rooms: Vec<String> =
                    serde_json::from_str(&out).map_err(|_| self.plain(500, "internal error"))?;
                // Every room is attempted even if an earlier one fails.
                let mut failed = false;
                for room in rooms {
                    if livekit.delete_room(&room).await.is_err() {
                        eprintln!("meet: breakout DeleteRoom failed: {room}");
                        failed = true;
                    }
                }
                if failed {
                    return Err(self.plain(
                        502,
                        "closed, but some rooms could not be evicted; will be retried",
                    ));
                }
                Ok(empty_reply(204, self.scheme, self.id.clone()))
            }
            Kind::BreakoutJoin => {
                let meeting = meeting_id()?;
                let fields = self.fields(r).await?;
                let breakout = optional_field::<i64>(&fields, "breakoutId")
                    .map_err(|()| self.problem(400, "invalid JSON"))?;
                let spec = self.commit(
                    crate::breakout_join(factory, user, meeting, breakout, operation()?).await,
                )?;
                let spec = self.grant(&spec)?;
                if livekit
                    .create_room(&spec.room, BREAKOUT_TIMEOUT, BREAKOUT_TIMEOUT)
                    .await
                    .is_err()
                {
                    return Err(self.plain(502, "could not prepare the breakout room"));
                }
                let (token, expires) = self.commit(
                    crate::mint_join(
                        factory,
                        user,
                        meeting,
                        crate::MintTarget::Breakout(breakout),
                        &spec,
                        livekit,
                        operation()?,
                    )
                    .await,
                )?;
                Ok(json_reply(
                    200,
                    format!(
                        "{{\"expiresAt\":\"{expires}\",\"recordingActive\":{},\"token\":\"{token}\",\"wsPath\":\"/rtc\"}}\n",
                        spec.recording_active
                    ),
                    self.scheme,
                    self.id.clone(),
                ))
            }
            _ => unreachable!("not a room-controller route"),
        }
    }
}

/// Dispatch authenticated, entitled, LiveKit-configured Meet routes.
#[allow(clippy::too_many_arguments)]
async fn handle_authed(
    factory: &TxFactory,
    livekit: &LiveKit,
    throttle: &Throttle,
    user: &UserPrincipal,
    kind: Kind,
    mut r: Request<Body>,
    scheme: &'static str,
    id: String,
    language: &str,
    path: &str,
) -> Response<Body> {
    let segments: Vec<&str> = r.uri().path().split('/').collect();
    let unescaped = |i: usize| setjoin_http_wire::query::path_text(segments[i]);
    match kind {
        Kind::List => read(crate::list(factory, user).await, path, scheme, id, language),
        Kind::BySlug => read(
            crate::by_slug(factory, user, &unescaped(4)).await,
            path,
            scheme,
            id,
            language,
        ),
        Kind::Get => {
            let Ok(meeting) = unescaped(3).parse::<i64>() else {
                return problem(400, "invalid meeting id", path, scheme, id, language);
            };
            read(
                crate::get(factory, user, meeting).await,
                path,
                scheme,
                id,
                language,
            )
        }
        Kind::Create => {
            let fields = match body_fields(&mut r).await {
                Ok(fields) => fields,
                Err(err) => return body_error(err, path, scheme, id, language),
            };
            let Ok(meeting) = new_meeting(&fields) else {
                return problem(400, "invalid JSON", path, scheme, id, language);
            };
            let Some(operation) = random_16() else {
                return problem(500, "request failed", path, scheme, id, language);
            };
            match crate::create(factory, user, &meeting, operation).await {
                setjoin_pg::CommandOutcome::Committed(raw) => {
                    match setjoin_http_wire::input::compact_json(&raw) {
                        Some(body) => json_reply(201, body + "\n", scheme, id),
                        None => problem(500, "request failed", path, scheme, id, language),
                    }
                }
                setjoin_pg::CommandOutcome::Unknown { operation } => void(
                    setjoin_pg::CommandOutcome::Unknown { operation },
                    path,
                    scheme,
                    id,
                    language,
                ),
                setjoin_pg::CommandOutcome::RolledBack(e) => void(
                    setjoin_pg::CommandOutcome::RolledBack(e),
                    path,
                    scheme,
                    id,
                    language,
                ),
            }
        }
        Kind::Join
        | Kind::Kick
        | Kind::End
        | Kind::Knock
        | Kind::Decide
        | Kind::BreakoutOpen
        | Kind::BreakoutAssign
        | Kind::BreakoutClose
        | Kind::BreakoutJoin => {
            let ctx = Authed {
                factory,
                livekit,
                user,
                path,
                scheme,
                id,
                language,
                throttle,
            };
            let (meeting_text, request_text) =
                (unescaped(3), segments.get(5).map(|_| unescaped(5)));
            ctx.run(kind, &meeting_text, request_text.as_deref(), r)
                .await
        }
        Kind::Lock | Kind::Settings | Kind::Role => {
            let Ok(meeting) = unescaped(3).parse::<i64>() else {
                return problem(400, "invalid meeting id", path, scheme, id, language);
            };
            let fields = match body_fields(&mut r).await {
                Ok(fields) => fields,
                Err(err) => return body_error(err, path, scheme, id, language),
            };
            let Some(operation) = random_16() else {
                return problem(500, "request failed", path, scheme, id, language);
            };
            let result = match kind {
                Kind::Lock => match bool_field(&fields, "locked") {
                    Ok(v) => crate::lock(factory, user, meeting, v, operation).await,
                    Err(()) => return problem(400, "invalid JSON", path, scheme, id, language),
                },
                Kind::Settings => match bool_field(&fields, "guestAllowed") {
                    Ok(v) => crate::set_guest_allowed(factory, user, meeting, v, operation).await,
                    Err(()) => return problem(400, "invalid JSON", path, scheme, id, language),
                },
                _ => match (text_field(&fields, "identity"), text_field(&fields, "role")) {
                    (Ok(identity), Ok(role)) => {
                        crate::set_role(factory, user, meeting, &identity, &role, operation).await
                    }
                    _ => return problem(400, "invalid JSON", path, scheme, id, language),
                },
            };
            void(result, path, scheme, id, language)
        }
        Kind::RecStart
        | Kind::RecStop
        | Kind::CapStart
        | Kind::CapStop
        | Kind::Prepare
        | Kind::Ready
        | Kind::PresStart
        | Kind::Page
        | Kind::Presenter
        | Kind::Source
        | Kind::Degrade
        | Kind::Recover
        | Kind::PresEnd
        | Kind::Revoke
        | Kind::Checkpoint
        | Kind::AnnCommit
        | Kind::AnnRead => {
            let ctx = Authed {
                factory,
                livekit,
                user,
                path,
                scheme,
                id,
                language,
                throttle,
            };
            let (meeting_text, pres_text) = (unescaped(3), segments.get(5).map(|_| unescaped(5)));
            ctx.run_b(kind, &meeting_text, pres_text.as_deref(), r)
                .await
        }
        Kind::LocalLease
        | Kind::LocalHeartbeat
        | Kind::LocalStop
        | Kind::LocalRegister
        | Kind::SemPackage
        | Kind::SemReplay => {
            let ctx = Authed {
                factory,
                livekit,
                user,
                path,
                scheme,
                id,
                language,
                throttle,
            };
            let (meeting_text, recording_text) =
                (unescaped(3), segments.get(5).map(|_| unescaped(5)));
            ctx.run_c(kind, &meeting_text, recording_text.as_deref(), r)
                .await
        }
        Kind::Webhook | Kind::PublicCreate | Kind::PublicPoll | Kind::AdminRecordings => {
            unreachable!("served before the meet gates")
        }
    }
}

/// POST /meet/webhook: LiveKit's signed fact channel. Facts never authorize;
/// anything that cannot be a fact for one of our rooms answers 200 so LiveKit
/// does not retry it forever.
pub async fn handle_webhook(
    exec: &dyn PublicMeetExecutor,
    livekit: &LiveKit,
    mut r: Request<Body>,
    scheme: &'static str,
    id: String,
) -> Response<Body> {
    let ok = |scheme: &'static str, id: String| empty_reply(200, scheme, id);
    let authorization = r
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = match read_body(&mut r).await {
        Ok(body) => body,
        Err(ReadError::TooLarge) => return plain(413, "webhook body too large", scheme, id),
        Err(ReadError::Transport) => return plain(401, "invalid webhook signature", scheme, id),
    };
    debug_assert!(body.len() <= WEBHOOK_MAX_BODY);
    let invalid = || plain(401, "invalid webhook signature", scheme, id.clone());
    if !livekit.verify_webhook(authorization.as_deref(), &body) {
        return invalid();
    }
    let Ok(event) = parse_webhook(&body) else {
        return plain(400, "invalid webhook payload", scheme, id);
    };
    if matches!(
        event.event.as_str(),
        "egress_started" | "egress_updated" | "egress_ended"
    ) {
        let Some(info) = event.egress else {
            return ok(scheme, id);
        };
        let Some(room) = parse_uuid(&info.room_name) else {
            return ok(scheme, id);
        };
        return match exec
            .record_recording_event(&room, &info.egress_id, &event.event, &info.info_json)
            .await
        {
            Ok(()) => ok(scheme, id),
            Err(_) => plain(500, "internal error", scheme, id),
        };
    }
    if !matches!(
        event.event.as_str(),
        "participant_joined" | "participant_left" | "room_started" | "room_finished"
    ) {
        return ok(scheme, id);
    }
    let Some(room) = parse_uuid(&event.room) else {
        return ok(scheme, id);
    };
    match exec
        .record_participant_event(&room, &event.event, event.participant.as_deref())
        .await
    {
        Ok(()) => ok(scheme, id),
        Err(_) => plain(500, "internal error", scheme, id),
    }
}

/// The guest lobby: create and poll a join request. No caller identity; the
/// SECURITY DEFINER reducers self-scope by slug and secret.
#[allow(clippy::too_many_arguments)]
pub async fn handle_public(
    exec: &dyn PublicMeetExecutor,
    factory: &TxFactory,
    livekit: &LiveKit,
    mints: &MintFence,
    kind: Kind,
    mut r: Request<Body>,
    scheme: &'static str,
    id: String,
    language: &str,
) -> Response<Body> {
    match crate::enabled(factory).await {
        Ok(true) => {}
        Ok(false) | Err(_) => return plain(404, "not found", scheme, id),
    }
    let path = decoded_api_path(r.uri().path());
    let segments: Vec<String> = r
        .uri()
        .path()
        .split('/')
        .map(setjoin_http_wire::query::path_text)
        .collect();
    let slug = segments[4].clone();
    if kind == Kind::PublicCreate {
        match crate::flag(factory, "meet.guest_access", true).await {
            Ok(true) => {}
            Ok(false) | Err(_) => return plain(404, "not found", scheme, id),
        }
        let Ok(name) = setjoin_http_wire::input::read_json_body::<Fields>(&mut r, 4096)
            .await
            .and_then(|fields| text_field(&fields, "displayName"))
        else {
            return plain(400, "invalid JSON", scheme, id);
        };
        return match exec.public_lobby_create(&slug, &name).await {
            Ok(out) => match setjoin_http_wire::input::compact_json(&out) {
                Some(body) => json_reply(201, body + "\n", scheme, id),
                None => problem(500, "request failed", &path, scheme, id, language),
            },
            Err(e) => failure(&e, &path, scheme, id, language),
        };
    }
    let Ok(request) = segments[6].parse::<i64>() else {
        return problem(400, "invalid request id", &path, scheme, id, language);
    };
    let secret = r
        .headers()
        .get("x-meet-lobby-secret")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    // The executor's autocommit poll would release meeting_activity_lock
    // before signing. Decode and sign inside one request-credential transaction.
    let poll = AuthDb::app_only(factory.app_pool().clone())
        .run_protocol_tx_contract(
            &crate::sql::PUBLIC_POLL,
            &[
                (&slug, Type::TEXT),
                (&request, Type::INT8),
                (&secret, Type::TEXT),
            ],
            |rows| {
                let out = crate::decode_text0(rows)?;
                strip_and_mint(livekit, mints, request, &out).map_err(|()| crate::invalid_result())
            },
        )
        .await;
    poll_reply(poll, &path, scheme, id, language)
}

fn poll_reply(
    poll: Result<String, StatementFailure>,
    path: &str,
    scheme: &'static str,
    id: String,
    language: &str,
) -> Response<Body> {
    match poll {
        Ok(body) => json_reply(200, body, scheme, id),
        Err(e) => failure(&e, path, scheme, id, language),
    }
}

/// Go's `stripAndMintPoll`: pass every reducer key through, except the grant,
/// which is consumed to mint a token inside the admitted window.
pub(crate) fn strip_and_mint(
    livekit: &LiveKit,
    mints: &MintFence,
    request: i64,
    out: &str,
) -> Result<String, ()> {
    use serde_json::value::RawValue;
    use setjoin_http_wire::input::{parse_json, Object};
    let mut fields: BTreeMap<String, Box<RawValue>> = parse_json(out.as_bytes()).map_err(|_| ())?;
    let state: String =
        serde_json::from_str(fields.get("state").ok_or(())?.get()).map_err(|_| ())?;
    // Only this handler may supply media credentials, and only for an admitted poll.
    if fields.contains_key("token") || (state == "admitted") != fields.contains_key("grant") {
        return Err(());
    }
    let mut extra: BTreeMap<&str, String> = BTreeMap::new();
    if let Some(grant) = fields.remove("grant") {
        let Object(spec): Object<GrantSpec> = serde_json::from_str(grant.get()).map_err(|_| ())?;
        let member = spec
            .identity
            .strip_prefix("u:")
            .and_then(|id| id.parse::<i64>().ok())
            .is_some_and(|id| id > 0 && spec.identity == format!("u:{id}"));
        if request <= 0
            || (!member && spec.identity != format!("g:{request}"))
            || spec.room_admin
            || spec.hidden
        {
            return Err(());
        }
        let Some((token, expires)) = mints.mint(request, livekit, &spec)? else {
            return Ok("{\"state\":\"expired\"}\n".into());
        };
        extra.insert("token", serde_json::Value::String(token).to_string());
        extra.insert("wsPath", "\"/rtc\"".into());
        extra.insert("expiresAt", serde_json::Value::String(expires).to_string());
    }
    let mut merged: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in fields {
        merged.insert(
            k,
            setjoin_http_wire::input::compact_json(v.get()).ok_or(())?,
        );
    }
    for (k, v) in extra {
        merged.insert(k.into(), v);
    }
    let body = merged
        .iter()
        .map(|(k, v)| format!("{}:{v}", serde_json::Value::String(k.clone())))
        .collect::<Vec<_>>()
        .join(",");
    Ok(format!("{{{body}}}\n"))
}

/// Session admission is complete. Registry access has a distinct permission
/// gate and never depends on the interactive meeting feature or SFU status.
#[allow(clippy::too_many_arguments)]
pub async fn handle_authorized(
    factory: &TxFactory,
    livekit: &LiveKit,
    throttle: &Throttle,
    auth: &setjoin_authz::Authorized,
    client_ip: &str,
    kind: Kind,
    r: Request<Body>,
    scheme: &'static str,
    id: String,
    language: &str,
) -> Response<Body> {
    let path = decoded_api_path(r.uri().path());
    if kind == Kind::AdminRecordings {
        return registry(factory, auth, client_ip, &r, scheme, id, language, &path).await;
    }
    match crate::enabled(factory).await {
        Ok(true) => {}
        Ok(false) | Err(_) => {
            return not_found_toggle(scheme, id, language);
        }
    }
    let Ok(user) = factory.mint_user_from_authorized(auth, client_ip).await else {
        return plain(500, "internal error", scheme, id);
    };
    let entitled = tokio::time::timeout(
        setjoin_authz::precheck_timeout(),
        crate::entitled(factory, &user),
    )
    .await;
    if !matches!(entitled, Ok(Ok(true))) {
        let _ = tokio::time::timeout(
            setjoin_authz::precheck_timeout(),
            factory.audit_app_blocked(&user, "meet", client_ip),
        )
        .await;
        return forbidden_entitlement(&path, scheme, id, language);
    }
    if !livekit.configured() {
        return unconfigured(&path, scheme, id, language);
    }
    handle_authed(
        factory, livekit, throttle, &user, kind, r, scheme, id, language, &path,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::{
        api_mount_rejected, evict_ended_rooms, failure, strip_and_mint, LiveKit, MintFence,
        StatementFailure, ADMITTED_WINDOW,
    };
    use http_body_util::BodyExt;
    use serde_json::{json, Value};
    use std::time::{Duration, Instant};

    #[test]
    fn meeting_schedule_rejects_temporal_extensions_and_preserves_rfc3339_offsets() {
        let decode = |body: Value| {
            let fields = super::decode_fields(body.to_string().as_bytes())?;
            super::new_meeting(&fields)
        };
        for time in [
            "2026-01-02T03:04:05Z[UTC]",
            "2026-01-02T03:04:05+01",
            "2026-01-02T03:04:05+01:30:15",
        ] {
            assert!(decode(json!({"scheduledStart": time})).is_err(), "{time}");
            assert!(decode(json!({"scheduledEnd": time})).is_err(), "{time}");
        }
        let start = "2026-01-02T03:04:05.125+01:30";
        let end = "2026-01-02T04:04:05Z";
        let meeting = decode(json!({"scheduledStart": start, "scheduledEnd": end})).unwrap();
        assert_eq!(meeting.start.as_deref(), Some(start));
        assert_eq!(meeting.end.as_deref(), Some(end));
    }

    #[test]
    fn breakout_count_preserves_int4_values_and_rejects_overflow_without_wrapping() {
        let count = |value: i64| {
            let fields = super::decode_fields(json!({"count": value}).to_string().as_bytes())?;
            super::breakout_count(&fields)
        };
        let (min, max) = (i64::from(i32::MIN), i64::from(i32::MAX));
        for value in [min, 0, 2, 20, max] {
            assert_eq!(count(value), Ok(value));
        }
        for value in [i64::MIN, min - 1, max + 1, (1_i64 << 32) + 2, i64::MAX] {
            assert_eq!(count(value), Ok(-1));
        }
    }

    #[test]
    fn refreshed_grant_must_match_the_prepared_room_and_actor() {
        let grant = || super::GrantSpec {
            identity: "u:7".into(),
            room: "child".into(),
            room_admin: true,
            ttl_seconds: 60,
            ..Default::default()
        };
        let prepared = grant();
        let check = |current| crate::checked_grant(7, &prepared, &current, true);
        assert!(check(grant()).is_ok());
        assert!(crate::checked_grant(7, &prepared, &grant(), false).is_err());
        for room in ["main", "another-child"] {
            let mut moved = grant();
            moved.room = room.into();
            assert!(check(moved).is_err());
        }
        let mut demoted = grant();
        demoted.room_admin = false;
        assert!(check(demoted).is_err());
        let mut other = grant();
        other.identity = "u:8".into();
        assert!(check(other).is_err());
    }

    #[tokio::test]
    async fn revoked_lobby_repoll_returns_bare_state_with_http_200() {
        let key = format!("{:x}", u128::from_be_bytes(super::random_16().unwrap()));
        let livekit = LiveKit::new("test", &key, "", false, false);
        let mints = MintFence::default();
        let admitted = json!({
            "state": "admitted",
            "grant": {"room": "main", "identity": "g:7", "ttlSeconds": 900}
        });
        strip_and_mint(&livekit, &mints, 7, &admitted.to_string()).unwrap();
        for state in ["expired", "denied"] {
            let bare = json!({"state": state});
            let poll = strip_and_mint(&livekit, &mints, 7, &bare.to_string())
                .map_err(|()| crate::invalid_result());
            let reply = super::poll_reply(poll, "/meet", "https", "meet".into(), "en");
            assert_eq!(reply.status(), 200);
            let raw = reply.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(raw.as_ref(), format!("{bare}\n").as_bytes());
        }
    }

    #[test]
    fn failed_lobby_mint_neither_opens_nor_resets_the_window() {
        let key = format!("{:x}", u128::from_be_bytes(super::random_16().unwrap()));
        let livekit = LiveKit::new("test", &key, "", false, false);
        let mints = MintFence::default();
        let poll = |ttl: i64| {
            let body = json!({
                "state": "admitted",
                "grant": {"room": "main", "identity": "g:7", "ttlSeconds": ttl}
            });
            strip_and_mint(&livekit, &mints, 7, &body.to_string())
        };
        for ttl in [0, i64::MAX / 2, i64::MAX] {
            assert!(poll(ttl).is_err());
            assert!(mints.0.lock().unwrap().first.is_empty());
        }
        assert!(poll(900).is_ok());
        let first = mints.0.lock().unwrap().first[&7];
        assert!(poll(0).is_err());
        assert_eq!(mints.0.lock().unwrap().first[&7], first);
    }

    #[test]
    fn lobby_repoll_never_extends_the_first_mint_or_includes_the_deadline() {
        let mut open = Default::default();
        let first = Instant::now();
        let deadline = first + ADMITTED_WINDOW;
        assert!(MintFence::allow_at(&mut open, 7, first));
        assert!(MintFence::allow_at(
            &mut open,
            7,
            deadline - Duration::from_nanos(1)
        ));
        assert!(!MintFence::allow_at(&mut open, 7, deadline));
        assert!(MintFence::allow_at(&mut open, 8, deadline));
        assert_eq!(open.first[&7], first);
    }

    #[test]
    fn lobby_capacity_reuse_cannot_reopen_an_expired_window() {
        let mut open = super::MintWindows::default();
        let first = Instant::now();
        let deadline = first + ADMITTED_WINDOW;
        let last = i64::try_from(super::MAX_WINDOWS).unwrap() + 1;
        for request in 3..=last {
            assert!(MintFence::allow_at(&mut open, request, first));
        }
        let later = first + Duration::from_secs(1);
        assert!(MintFence::allow_at(&mut open, 1, later));
        assert!(!MintFence::allow_at(&mut open, 2, later));
        assert_eq!(open.issue_at(2, deadline, || Err::<(), _>(())), Err(()));
        assert_eq!(open.retired_through, 0);
        assert_eq!(open.first[&3], first);
        assert!(MintFence::allow_at(&mut open, 2, deadline));
        assert_eq!(open.first.len(), super::MAX_WINDOWS);
        assert!(!MintFence::allow_at(&mut open, 3, deadline));
        assert!(MintFence::allow_at(&mut open, 1, deadline));
        assert_eq!(open.first[&1], later);
        let later_deadline = later + ADMITTED_WINDOW;
        assert!(!MintFence::allow_at(&mut open, 1, later_deadline));
        assert!(MintFence::allow_at(&mut open, last + 1, later_deadline));
        assert!(!MintFence::allow_at(&mut open, 3, later_deadline));
    }

    #[test]
    fn lobby_only_mints_for_an_admitted_poll_with_a_bound_identity() {
        let key = format!("{:x}", u128::from_be_bytes(super::random_16().unwrap()));
        let livekit = LiveKit::new("test", &key, "", false, false);
        let mints = MintFence::default();
        let poll = |body: Value| strip_and_mint(&livekit, &mints, 7, &body.to_string());
        let mut grant = json!({
            "room": "00000000-0000-4000-8000-000000000001",
            "identity": "g:7",
            "ttlSeconds": 900
        });
        for state in ["pending", "denied", "expired"] {
            let bare = json!({"state": state});
            assert_eq!(poll(bare.clone()).unwrap(), format!("{bare}\n"));
            assert!(poll(json!({"state": state, "grant": grant})).is_err());
            assert!(poll(json!({"state": state, "token": "stale"})).is_err());
        }
        assert!(poll(json!({"state": "admitted"})).is_err());
        let ambiguous = format!(r#"{{"state":"denied","state":"admitted","grant":{grant}}}"#);
        assert!(strip_and_mint(&livekit, &mints, 7, &ambiguous).is_err());
        for flag in ["roomAdmin", "hidden"] {
            let mut privileged = grant.clone();
            privileged[flag] = json!(true);
            assert!(poll(json!({"state": "admitted", "grant": privileged})).is_err());
        }
        for identity in ["g:8", "u:0", "cc:7", ""] {
            grant["identity"] = json!(identity);
            assert!(poll(json!({"state": "admitted", "grant": grant})).is_err());
        }
        assert!(mints.0.lock().unwrap().first.is_empty());
        for (request, identity) in [(7, "g:7"), (8, "u:42")] {
            grant["identity"] = json!(identity);
            let admitted = json!({"state": "admitted", "grant": grant});
            let body = strip_and_mint(&livekit, &mints, request, &admitted.to_string()).unwrap();
            let reply: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(reply["state"], "admitted");
            assert!(reply.get("grant").is_none());
            assert!(!reply["token"].as_str().unwrap().is_empty());
            assert_eq!(reply["wsPath"], "/rtc");
        }
    }

    #[tokio::test]
    async fn meeting_end_attempts_every_room_and_retains_any_failure() {
        for failed in [Some("first"), Some("second"), Some("main"), None] {
            let mut calls = Vec::new();
            let children = Ok(vec!["first".into(), "second".into()]);
            let result = evict_ended_rooms("main", &children, |room| {
                calls.push(room.to_owned());
                std::future::ready(if Some(room) == failed {
                    Err(())
                } else {
                    Ok(())
                })
            })
            .await;
            assert_eq!(calls, ["first", "second", "main"]);
            assert_eq!(result.is_err(), failed.is_some());
        }
    }

    #[tokio::test]
    async fn meeting_end_still_evicts_parent_on_child_lookup_failure() {
        let mut calls = Vec::new();
        let result = evict_ended_rooms("main", &Err(crate::invalid_result()), |room| {
            calls.push(room.to_owned());
            std::future::ready(Ok::<(), ()>(()))
        })
        .await;
        assert_eq!(calls, ["main"]);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn unrecognized_meet_mount_stays_a_plain_not_found() {
        let response = api_mount_rejected("https", "meet-mount".into());
        assert_eq!(response.status(), 404);
        assert_eq!(
            response.headers()["content-type"],
            "text/plain; charset=utf-8"
        );
        assert_eq!(response.headers()["x-request-id"], "meet-mount");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes, "404 page not found\n");
    }

    #[tokio::test]
    async fn recording_and_breakout_problems_keep_specific_codes_and_statuses() {
        let path = "/api/meet/room";
        for (code, status, detail, slug) in [
            ("BZ201", 422, "unprocessable", "breakout-invalid"),
            ("BZ329", 409, "stateMismatch", "stateMismatch"),
            ("BZ278", 409, "conflict", "semantic-recording-conflict"),
            ("BZ279", 409, "conflict", "semantic-segment-conflict"),
            ("BZ280", 409, "conflict", "sjrec-package-conflict"),
            ("BZ281", 422, "unprocessable", "semantic-export-invalid"),
            ("BZ284", 403, "forbidden", "local-package-not-admitted"),
        ] {
            let issue = StatementFailure {
                sqlstate: Some(code.into()),
                message: "internal-only".into(),
                hint: None,
            };
            let reply = failure(&issue, path, "https", "meet-error".into(), "en");
            assert_eq!(reply.status(), status);
            assert_eq!(reply.headers()["content-language"], "en");
            assert_eq!(reply.headers()["content-type"], "application/problem+json");
            let raw = reply.into_body().collect().await.unwrap().to_bytes();
            let doc: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(
                doc["type"],
                format!("https://setjoin.com/problems/meet/{slug}")
            );
            assert_eq!(doc["code"], code);
            assert_eq!(doc["instance"], path);
            assert_eq!(doc["detail"], detail);
            assert_eq!(doc["status"], status);
            assert!(!doc.to_string().contains("internal-only"));
        }
    }

    #[tokio::test]
    async fn unclassified_meet_errors_do_not_expose_database_messages() {
        for (code, status, detail) in [
            (Some("BZ215"), 403, "forbidden"),
            (Some("BZ219"), 403, "forbidden"),
            (Some("BZ234"), 403, "forbidden"),
            (Some("XX000"), 500, "request failed"),
            (None, 500, "request failed"),
        ] {
            let issue = StatementFailure {
                sqlstate: code.map(str::to_owned),
                message: "private database message".into(),
                hint: Some("private hint".into()),
            };
            let reply = failure(&issue, "/meet", "https", "meet".into(), "en");
            assert_eq!(reply.status(), status);
            let raw = reply.into_body().collect().await.unwrap().to_bytes();
            let doc: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(doc["type"], "about:blank");
            assert_eq!(doc["detail"], detail);
            assert!(doc.get("code").is_none());
            assert!(!doc.to_string().contains("private"));
        }
    }
}
