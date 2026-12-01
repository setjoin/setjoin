//! Calendar booking, free/busy, and subscription HTTP handlers (#684).
use super::{
    bare, language, ok_json, problem_reply, random_operation, reducer, rolled_back, status_json,
    unknown_outcome, Body, BoxFuture, RequestContext,
};
use crate::booking_mail::{self, BookingMailObjectStore, BookingMailQueue};
pub use crate::worker::subscription_sync::SubscriptionKick;
use hyper::{Method, Request, Response};
use serde::de::{MapAccess, Visitor};
use setjoin_authz::principals::TxFactory;
use setjoin_authz::Authorized;
use setjoin_edge_contract::routes::path_score;
use setjoin_http_wire::{
    fold, go_json_bytes, go_string, go_utf8, plain_line, request_id, timestamp, unescape_percent,
    Problem,
};
use setjoin_pg::{CommandOutcome, StatementFailure};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

/// Narrow worker-credential port for public self-service booking queries/mutations.
pub trait CalendarBookingPort: Send + Sync {
    fn public_get<'a>(
        &'a self,
        slug: &'a str,
    ) -> BoxFuture<'a, Result<Option<String>, StatementFailure>>;
    fn slots<'a>(
        &'a self,
        slug: &'a str,
        from: &'a str,
        to: &'a str,
    ) -> BoxFuture<'a, Result<String, StatementFailure>>;
    #[allow(clippy::too_many_arguments)]
    fn create<'a>(
        &'a self,
        slug: &'a str,
        start: &'a str,
        email: &'a str,
        name: &'a str,
        answers: &'a str,
        hash: &'a str,
        ip: Option<&'a str>,
    ) -> BoxFuture<'a, Result<String, StatementFailure>>;
    fn confirm<'a>(
        &'a self,
        verify_hash: &'a str,
        cancel_hash: &'a str,
    ) -> BoxFuture<'a, Result<String, StatementFailure>>;
    fn cancel<'a>(
        &'a self,
        cancel_hash: &'a str,
    ) -> BoxFuture<'a, Result<String, StatementFailure>>;
}

pub struct CalendarDeps<'a> {
    pub tx: &'a TxFactory,
    pub booking: &'a dyn CalendarBookingPort,
    pub queue: Option<Arc<dyn BookingMailQueue>>,
    pub store: Option<Arc<dyn BookingMailObjectStore>>,
    pub public_base: &'a str,
    pub kick: Option<&'a dyn SubscriptionKick>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    PageList,
    PagePut,
    PageDelete,
    Meta,
    Slots,
    Book,
    Confirm,
    Cancel,
    FreeBusy,
    SubscriptionList,
    SubscriptionCreate,
    SubscriptionDelete,
}

pub fn action(method: &Method, path: &str) -> Option<Action> {
    let get = *method == Method::GET;
    let post = *method == Method::POST;
    let table: [(bool, &str, Action); 12] = [
        (get, "/api/booking/pages", Action::PageList),
        (
            *method == Method::PUT,
            "/api/booking/pages",
            Action::PagePut,
        ),
        (
            *method == Method::DELETE,
            "/api/booking/pages",
            Action::PageDelete,
        ),
        (get, "/api/public/booking/{slug}", Action::Meta),
        (get, "/api/public/booking/{slug}/slots", Action::Slots),
        (post, "/api/public/booking/{slug}/book", Action::Book),
        (post, "/api/public/booking/confirm", Action::Confirm),
        (post, "/api/public/booking/cancel", Action::Cancel),
        (post, "/api/calendar/free-busy", Action::FreeBusy),
        (get, "/api/calendar/subscriptions", Action::SubscriptionList),
        (
            post,
            "/api/calendar/subscriptions",
            Action::SubscriptionCreate,
        ),
        (
            *method == Method::DELETE,
            "/api/calendar/subscriptions/{id}",
            Action::SubscriptionDelete,
        ),
    ];
    table
        .iter()
        .filter(|(ok, pattern, _)| *ok && path_score(pattern, path).is_some())
        .max_by_key(|(_, pattern, _)| path_score(pattern, path))
        .map(|(_, _, action)| *action)
}

pub fn is_public(what: Action) -> bool {
    matches!(
        what,
        Action::Meta | Action::Slots | Action::Book | Action::Confirm | Action::Cancel
    )
}

fn decode(segment: &str) -> String {
    go_utf8(&unescape_percent(segment))
}

fn query_get(raw: Option<&str>, name: &str) -> String {
    fn unquote(text: &str) -> Option<String> {
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'%' => {
                    let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
                    let (a, b) = (hex(bytes.get(i + 1)), hex(bytes.get(i + 2)));
                    out.push((a? * 16 + b?) as u8);
                    i += 3;
                }
                b'+' => {
                    out.push(b' ');
                    i += 1;
                }
                b => {
                    out.push(b);
                    i += 1;
                }
            }
        }
        Some(go_utf8(&out))
    }
    for pair in raw.unwrap_or("").split('&') {
        if pair.is_empty() || pair.contains(';') {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let (Some(key), Some(value)) = (unquote(key), unquote(value)) else {
            continue;
        };
        if key == name {
            return value;
        }
    }
    String::new()
}

macro_rules! fields {
    ($name:ident { $($field:ident : $ty:ty = $key:literal),+ $(,)? }) => {
        #[derive(Default)]
        struct $name { $($field: $ty),+ }
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
                struct Fields;
                impl<'de> Visitor<'de> for Fields {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("a JSON object")
                    }
                    fn visit_unit<E: serde::de::Error>(self) -> Result<$name, E> {
                        Ok($name::default())
                    }
                    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<$name, M::Error> {
                        let mut body = $name::default();
                        while let Some(key) = map.next_key::<String>()? {
                            match fold(&key).as_str() {
                                $($key => {
                                    if let Some(value) = map.next_value::<Option<$ty>>()? {
                                        body.$field = value;
                                    }
                                })+
                                _ => {
                                    let _: serde::de::IgnoredAny = map.next_value()?;
                                }
                            }
                        }
                        Ok(body)
                    }
                }
                decoder.deserialize_any(Fields)
            }
        }
    };
}

#[derive(Default)]
struct Texts(BTreeMap<String, String>);
impl<'de> serde::Deserialize<'de> for Texts {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let map = <BTreeMap<String, Option<String>>>::deserialize(decoder)?;
        Ok(Texts(
            map.into_iter()
                .map(|(k, v)| (k, v.unwrap_or_default()))
                .collect(),
        ))
    }
}
#[derive(Default)]
struct Ids(Vec<i64>);
impl<'de> serde::Deserialize<'de> for Ids {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let list = <Vec<Option<i64>>>::deserialize(decoder)?;
        Ok(Ids(list
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect()))
    }
}

fields!(BookBody {
    start: String = "start",
    email: String = "email",
    name: String = "name",
    answers: Option<Texts> = "answers",
    website: String = "website",
});
fields!(TokenBody {
    token: String = "token"
});
fields!(FreeBusyBody {
    user_ids: Ids = "user_ids",
    room_ids: Ids = "room_ids",
    start: String = "start",
    end: String = "end",
});
fields!(SubscribeBody {
    url: String = "url",
    name: String = "name"
});

enum BodyError {
    TooLarge,
    Invalid,
}

async fn first_value(r: &mut Request<Body>, cap: usize) -> Result<Vec<u8>, BodyError> {
    use http_body_util::BodyExt;
    let mut bytes = Vec::new();
    while bytes.len() <= cap {
        match r.body_mut().frame().await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    bytes.extend_from_slice(&data);
                }
            }
            Some(Err(_)) => return Err(BodyError::Invalid),
            None => break,
        }
    }
    let capped = bytes.len() > cap;
    bytes.truncate(cap);
    let fixed = go_json_bytes(&bytes);
    let mut stream =
        serde_json::Deserializer::from_slice(&fixed).into_iter::<serde::de::IgnoredAny>();
    match stream.next() {
        Some(Ok(_)) => {
            let end = stream.byte_offset();
            let start = fixed
                .iter()
                .position(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
                .unwrap_or(0);
            Ok(fixed[start..end].to_vec())
        }
        Some(Err(e)) if e.is_eof() && capped => Err(BodyError::TooLarge),
        _ => Err(BodyError::Invalid),
    }
}

async fn decode_body<T: serde::de::DeserializeOwned>(
    r: &mut Request<Body>,
    cap: usize,
) -> Result<T, BodyError> {
    let raw = first_value(r, cap).await?;
    serde_json::from_slice(&raw).map_err(|_| BodyError::Invalid)
}

async fn read_unbounded<T: serde::de::DeserializeOwned>(r: &mut Request<Body>) -> Result<T, ()> {
    use http_body_util::BodyExt;
    let mut bytes = Vec::new();
    while let Some(frame) = r.body_mut().frame().await {
        if let Ok(data) = frame.map_err(|_| ())?.into_data() {
            bytes.extend_from_slice(&data);
        }
    }
    let fixed = go_json_bytes(&bytes);
    match serde_json::Deserializer::from_slice(&fixed)
        .into_iter::<T>()
        .next()
    {
        Some(Ok(value)) => Ok(value),
        _ => Err(()),
    }
}

fn go_space(c: char) -> bool {
    c.is_whitespace()
}

pub fn normalize_webcal(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("webcal://") {
        format!("https://{rest}")
    } else if let Some(rest) = raw.strip_prefix("webcals://") {
        format!("https://{rest}")
    } else {
        raw.to_owned()
    }
}

fn render_subscriptions(rows: &[crate::Subscription]) -> String {
    use setjoin_http_wire::go_string as s;
    let optional = |value: &Option<String>| value.as_deref().map_or("null".to_owned(), s);
    let items: Vec<String> = rows
        .iter()
        .map(|row| {
            format!(
                "{{\"id\":{},\"calendarId\":{},\"calendarName\":{},\"url\":{},\"lastFetchAt\":{},\"lastStatus\":{},\"lastError\":{},\"refreshIntervalMinutes\":{}}}",
                row.id,
                s(&row.calendar_id),
                s(&row.calendar_name),
                s(&row.url),
                optional(&row.last_fetch_at),
                s(&row.last_status),
                optional(&row.last_error),
                row.refresh_interval_minutes
            )
        })
        .collect();
    format!("{{\"subscriptions\":[{}]}}\n", items.join(","))
}

struct Out<'a> {
    c: &'a RequestContext<'a>,
    id: String,
    path: String,
    language: String,
}

impl Out<'_> {
    fn ok(&self, body: String) -> Response<Body> {
        ok_json(body, self.c, &self.id)
    }
    fn status(&self, status: u16, body: String) -> Response<Body> {
        status_json(status, body, self.c, &self.id)
    }
    fn bare(&self, status: u16, detail: &str) -> Response<Body> {
        bare(status, detail, self.c, &self.id)
    }
    fn problem(&self, status: u16, detail: &str) -> Response<Body> {
        problem_reply(
            status,
            detail,
            &self.path,
            Some(&self.language),
            self.c,
            &self.id,
        )
    }
    fn unknown(&self, operation: setjoin_contracts::ids::OperationId) -> Response<Body> {
        unknown_outcome(operation, self.c, &self.id)
    }
    fn reducer(&self, f: &StatementFailure, public: bool) -> Response<Body> {
        reducer(f, public, &self.path, &self.language, self.c, &self.id)
    }
    fn rolled_back(
        &self,
        e: &setjoin_pg::Rejection<StatementFailure>,
        public: bool,
    ) -> Response<Body> {
        rolled_back(e, public, &self.path, &self.language, self.c, &self.id)
    }
    fn json(&self, status: u16, body: String) -> Response<Body> {
        self.status(status, body)
    }
}

pub async fn handle(
    deps: CalendarDeps<'_>,
    what: Action,
    auth: Option<Authorized>,
    mut r: Request<Body>,
    c: RequestContext<'_>,
) -> Response<Body> {
    let Some(operation) = random_operation() else {
        let id = request_id(r.headers().get("x-request-id"), [0; 16]);
        return json_or_503(&c, id);
    };
    let id = request_id(r.headers().get("x-request-id"), operation);
    let path = r.uri().path().to_owned();
    let out = Out {
        c: &c,
        id,
        path: decode(path.strip_prefix("/api").unwrap_or(&path)),
        language: language(&r),
    };
    let tx = deps.tx;
    let client_ip = c.client_ip.to_string();
    match what {
        Action::PageList | Action::PagePut | Action::PageDelete => {
            let auth = auth.expect("authenticated");
            match crate::booking_enabled(tx).await {
                Ok(true) => {}
                Ok(false) | Err(_) => return out.bare(404, "not found"),
            }
            let actor = auth.context();
            if actor.mailbox_id() == 0 {
                return out.bare(404, "mailbox not found");
            }
            let Ok(mb) = tx
                .mint_primary_mailbox_from_authorized(&auth, &client_ip)
                .await
            else {
                return out.bare(500, "database error");
            };
            let Ok(cal) = mb.require_manage_calendar() else {
                return out.bare(403, "Forbidden");
            };
            match what {
                Action::PageList => match crate::page_list(tx, &cal).await {
                    Ok(text) => out.ok(text),
                    Err(_) => out.bare(500, "database error"),
                },
                Action::PagePut => {
                    let Ok(raw) = first_value(&mut r, 16 << 10).await else {
                        return out.bare(400, "invalid JSON");
                    };
                    let Ok(page) = String::from_utf8(raw) else {
                        return out.problem(500, "request failed");
                    };
                    match crate::page_upsert(tx, &cal, &page, operation).await {
                        CommandOutcome::Committed(text) => out.ok(text),
                        CommandOutcome::RolledBack(e) => out.rolled_back(&e, false),
                        CommandOutcome::Unknown { operation } => out.unknown(operation),
                    }
                }
                _ => {
                    let Ok(page) = query_get(r.uri().query(), "id").parse::<i64>() else {
                        return out.bare(400, "id is required");
                    };
                    match crate::page_delete(tx, &cal, page, operation).await {
                        CommandOutcome::Committed(text) => out.ok(text),
                        CommandOutcome::RolledBack(e) => out.rolled_back(&e, false),
                        CommandOutcome::Unknown { operation } => out.unknown(operation),
                    }
                }
            }
        }
        Action::Meta | Action::Slots | Action::Book | Action::Confirm | Action::Cancel => {
            public(&deps, what, r, &c, &out, &path).await
        }
        Action::FreeBusy => free_busy(tx, r, &c, &out, auth.expect("authenticated")).await,
        Action::SubscriptionList => {
            let auth = auth.expect("authenticated");
            let Ok(user) = tx.mint_user_from_authorized(&auth, &client_ip).await else {
                return out.bare(500, "database error");
            };
            match crate::subscriptions(tx, &user).await {
                Ok(rows) => out.json(200, render_subscriptions(&rows)),
                Err(_) => out.bare(500, "database error"),
            }
        }
        Action::SubscriptionDelete => {
            let auth = auth.expect("authenticated");
            let segment = path.split('/').nth(4).unwrap_or("");
            let Ok(subscription) = decode(segment).parse::<i64>() else {
                return out.bare(400, "invalid id");
            };
            let Ok(user) = tx.mint_user_from_authorized(&auth, &client_ip).await else {
                return out.bare(500, "database error");
            };
            match crate::unsubscribe(tx, &user, subscription, operation).await {
                CommandOutcome::Committed(true) => {
                    let mut response = out.ok(String::new());
                    *response.status_mut() = hyper::StatusCode::NO_CONTENT;
                    response.headers_mut().remove("content-type");
                    response
                }
                CommandOutcome::Committed(false) => out.bare(404, "subscription not found"),
                CommandOutcome::RolledBack(_) => out.bare(500, "database error"),
                CommandOutcome::Unknown { operation } => out.unknown(operation),
            }
        }
        Action::SubscriptionCreate => {
            let auth = auth.expect("authenticated");
            subscribe(&deps, r, &c, &out, &auth, operation).await
        }
    }
}

fn json_or_503(c: &RequestContext<'_>, id: String) -> Response<Body> {
    ok_json(Problem::new(503, "service unavailable").body(), c, &id)
}

async fn public(
    deps: &CalendarDeps<'_>,
    what: Action,
    mut r: Request<Body>,
    c: &RequestContext<'_>,
    out: &Out<'_>,
    path: &str,
) -> Response<Body> {
    match crate::booking_enabled(deps.tx).await {
        Ok(true) => {}
        Ok(false) | Err(_) => return out.bare(404, "not found"),
    }
    let decoded = decode(path);
    let slug = decode(path.split('/').nth(4).unwrap_or(""));
    let what = match what {
        Action::Meta if decoded.ends_with("/slots") => Action::Slots,
        other => other,
    };
    match what {
        Action::Meta => match deps.booking.public_get(&slug).await {
            Ok(Some(text)) => out.ok(text),
            Ok(None) => out.bare(404, "not found"),
            Err(f) => out.reducer(&f, true),
        },
        Action::Slots => {
            let from = query_get(r.uri().query(), "from");
            let to = query_get(r.uri().query(), "to");
            if from.is_empty() || to.is_empty() {
                return out.problem(400, "from and to are required");
            }
            match deps.booking.slots(&slug, &from, &to).await {
                Ok(text) => out.ok(text),
                Err(f) => out.reducer(&f, true),
            }
        }
        Action::Book => {
            let body = match decode_body::<BookBody>(&mut r, 16 << 10).await {
                Ok(body) => body,
                Err(BodyError::TooLarge) => return out.bare(413, "request body too large"),
                Err(BodyError::Invalid) => return out.bare(400, "invalid JSON"),
            };
            const SUCCESS: &str = "{\"ok\":true,\"verificationSent\":true}";
            if !body.website.is_empty() {
                return out.ok(SUCCESS.into());
            }
            if setjoin_contracts::go_time::parse_rfc3339(&body.start).is_err() {
                return out.bare(400, "invalid start");
            }
            if !booking_mail::valid_address(&body.email) {
                return out.bare(400, "invalid email");
            }
            let Some((token, hash)) = booking_mail::token() else {
                return out.problem(500, "request failed");
            };
            let answers = match &body.answers {
                None => "{}".to_owned(),
                Some(Texts(map)) => {
                    let items: Vec<String> = map
                        .iter()
                        .map(|(k, v)| format!("{}:{}", go_string(k), go_string(v)))
                        .collect();
                    format!("{{{}}}", items.join(","))
                }
            };
            let ip = c.client_ip.to_string();
            match deps
                .booking
                .create(
                    &slug,
                    &body.start,
                    &body.email,
                    &body.name,
                    &answers,
                    &hash,
                    Some(ip.as_str()),
                )
                .await
            {
                Ok(text) => {
                    let created: serde_json::Value =
                        serde_json::from_str(&text).unwrap_or_default();
                    let field = |name: &str| created[name].as_str().unwrap_or("").to_owned();
                    if let Some(queue) = &deps.queue {
                        booking_mail::verification(
                            deps.store.as_deref(),
                            &**queue,
                            deps.public_base,
                            &field("ownerEmail"),
                            &body.email,
                            &field("pageTitle"),
                            &token,
                        )
                        .await;
                    }
                    out.ok(SUCCESS.into())
                }
                Err(f) => out.reducer(&f, true),
            }
        }
        Action::Confirm => {
            let body = match decode_body::<TokenBody>(&mut r, 16 << 10).await {
                Ok(body) => body,
                Err(BodyError::TooLarge) => return out.bare(413, "request body too large"),
                Err(BodyError::Invalid) => return out.bare(400, "invalid JSON"),
            };
            let Some((cancel_token, cancel_hash)) = booking_mail::token() else {
                return out.problem(500, "request failed");
            };
            let verify_hash = booking_mail::sha256_hex(&body.token);
            match deps.booking.confirm(&verify_hash, &cancel_hash).await {
                Ok(text) => {
                    if let Some(queue) = deps.queue.clone() {
                        let store = deps.store.clone();
                        let payload = text.clone();
                        tokio::spawn(async move {
                            let value: serde_json::Value =
                                serde_json::from_str(&payload).unwrap_or_default();
                            let field = |name: &str| value[name].as_str().unwrap_or("").to_owned();
                            booking_mail::send_invite(store.as_deref(), &*queue, &payload).await;
                            booking_mail::owner_notice(
                                store.as_deref(),
                                &*queue,
                                &field("ownerEmail"),
                                &field("bookerEmail"),
                                &field("pageTitle"),
                                &field("slotStart"),
                            )
                            .await;
                        });
                    }
                    out.ok(format!(
                        "{{\"cancelToken\":\"{cancel_token}\",\"ok\":true}}"
                    ))
                }
                Err(f) => out.reducer(&f, true),
            }
        }
        _ => {
            let body = match decode_body::<TokenBody>(&mut r, 16 << 10).await {
                Ok(body) => body,
                Err(BodyError::TooLarge) => return out.bare(413, "request body too large"),
                Err(BodyError::Invalid) => return out.bare(400, "invalid JSON"),
            };
            let cancel_hash = booking_mail::sha256_hex(&body.token);
            match deps.booking.cancel(&cancel_hash).await {
                Ok(text) => out.ok(text),
                Err(f) => out.reducer(&f, true),
            }
        }
    }
}

async fn free_busy(
    tx: &TxFactory,
    mut r: Request<Body>,
    c: &RequestContext<'_>,
    out: &Out<'_>,
    auth: Authorized,
) -> Response<Body> {
    match crate::caldav_enabled(tx).await {
        Ok(true) => {}
        _ => return plain_line(404, "404 page not found", c.scheme, &out.id),
    }
    let client_ip = c.client_ip.to_string();
    let Ok(user) = tx.mint_user_from_authorized(&auth, &client_ip).await else {
        return out.bare(500, "database error");
    };
    let entitled = tokio::time::timeout(
        setjoin_authz::precheck_timeout(),
        crate::entitled(tx, &user),
    )
    .await;
    if !matches!(entitled, Ok(Ok(true))) {
        let _ = tokio::time::timeout(
            setjoin_authz::precheck_timeout(),
            tx.audit_app_blocked(&user, "calendar", &client_ip),
        )
        .await;
        let detail = "Access to this application is not permitted for your account.";
        let p = Problem::new(403, detail)
            .kind("https://setjoin.com/errors/forbidden")
            .instance(&out.path);
        return super::render_problem(p, Some(&out.language), c, &out.id);
    }
    let error =
        |status: u16, text: &str| out.json(status, format!("{{\"error\":{}}}\n", go_string(text)));
    let body = match decode_body::<FreeBusyBody>(&mut r, 64 << 10).await {
        Ok(body) => body,
        Err(_) => return error(400, "invalid request body"),
    };
    let (users, rooms) = (body.user_ids.0, body.room_ids.0);
    if users.is_empty() && rooms.is_empty() {
        return error(400, "at least one user_id or room_id is required");
    }
    if users.len() + rooms.len() > 100 {
        return error(400, "batch is limited to 100 entities per request");
    }
    if body.start.is_empty() {
        return error(400, "start is required");
    }
    if body.end.is_empty() {
        return error(400, "end is required");
    }
    let start = match setjoin_contracts::go_time::parse_rfc3339(&body.start) {
        Ok(t) => t,
        Err(e) => return error(400, &format!("invalid start: {e}")),
    };
    let end = match setjoin_contracts::go_time::parse_rfc3339(&body.end) {
        Ok(t) => t,
        Err(e) => return error(400, &format!("invalid end: {e}")),
    };
    if start >= end {
        return error(400, "start must be before end");
    }
    if end.signed_duration_since(start) > jiff::SignedDuration::from_hours(366 * 24) {
        return error(400, "free/busy window is limited to 366 days per request");
    }
    if auth.context().mailbox_id() == 0 {
        return error(403, "no primary mailbox for caller");
    }
    let Ok(mb) = tx
        .mint_primary_mailbox_from_authorized(&auth, &client_ip)
        .await
    else {
        return error(500, "free/busy query failed");
    };
    let Ok(cal) = mb.require_manage_calendar() else {
        return error(403, "no primary mailbox for caller");
    };
    let (Ok(from), Ok(to)) = (timestamp(&body.start), timestamp(&body.end)) else {
        return error(500, "free/busy query failed");
    };
    let mut ids = users;
    ids.extend(rooms.iter().copied());
    let text = match crate::free_busy(tx, &cal, &ids, &from, &to).await {
        Ok(text) => text,
        Err(_) => return error(500, "free/busy query failed"),
    };
    let Ok(serde_json::Value::Array(results)) = serde_json::from_str::<serde_json::Value>(&text)
    else {
        return error(500, "failed to parse free/busy data");
    };
    let mut rendered = Vec::new();
    for result in &results {
        let Some(entry) = result.as_object() else {
            return error(500, "failed to parse free/busy data");
        };
        let text = |name: &str| match entry.get(name) {
            None | Some(serde_json::Value::Null) => Ok(String::new()),
            Some(serde_json::Value::String(s)) => Ok(s.clone()),
            _ => Err(()),
        };
        let (Ok(entity), Ok(email), Ok(mut kind)) =
            (text("entity_id"), text("email"), text("type"))
        else {
            return error(500, "failed to parse free/busy data");
        };
        let intervals = match entry.get("intervals") {
            None | Some(serde_json::Value::Null) => "null".to_owned(),
            Some(serde_json::Value::Array(list)) => {
                let mut items = Vec::new();
                for item in list {
                    let Some(item) = item.as_object() else {
                        return error(500, "failed to parse free/busy data");
                    };
                    let time = |name: &str| -> Result<String, ()> {
                        match item.get(name) {
                            Some(serde_json::Value::String(s)) => {
                                let parsed =
                                    setjoin_contracts::go_time::parse_rfc3339(s).map_err(|_| ())?;
                                Ok(setjoin_contracts::go_time::format_rfc3339_nano(&parsed))
                            }
                            None | Some(serde_json::Value::Null) => {
                                Ok("0001-01-01T00:00:00Z".to_owned())
                            }
                            _ => Err(()),
                        }
                    };
                    let status = match item.get("status") {
                        None | Some(serde_json::Value::Null) => Ok(String::new()),
                        Some(serde_json::Value::String(s)) => Ok(s.clone()),
                        _ => Err(()),
                    };
                    let (Ok(start), Ok(end), Ok(status)) = (time("start"), time("end"), status)
                    else {
                        return error(500, "failed to parse free/busy data");
                    };
                    items.push(format!(
                        "{{\"start\":\"{start}\",\"end\":\"{end}\",\"status\":{}}}",
                        go_string(&status)
                    ));
                }
                format!("[{}]", items.join(","))
            }
            _ => return error(500, "failed to parse free/busy data"),
        };
        if rooms.iter().any(|rid| rid.to_string() == entity) {
            kind = "room".into();
        }
        if kind.is_empty() {
            kind = "user".into();
        }
        rendered.push(format!(
            "{{\"entity_id\":{},\"email\":{},\"type\":{},\"intervals\":{intervals}}}",
            go_string(&entity),
            go_string(&email),
            go_string(&kind),
        ));
    }
    out.json(200, format!("{{\"results\":[{}]}}\n", rendered.join(",")))
}

async fn subscribe(
    deps: &CalendarDeps<'_>,
    mut r: Request<Body>,
    c: &RequestContext<'_>,
    out: &Out<'_>,
    auth: &Authorized,
    operation: [u8; 16],
) -> Response<Body> {
    let tx = deps.tx;
    let client_ip = c.client_ip.to_string();
    let Ok(user) = tx.mint_user_from_authorized(auth, &client_ip).await else {
        return out.bare(503, "unable to verify calendar subscription budget");
    };
    match crate::subscription_count(tx, &user).await {
        Err(_) => return out.bare(503, "unable to verify calendar subscription budget"),
        Ok(n) if n >= crate::MAX_SUBSCRIPTIONS_PER_USER => {
            return out.bare(
                409,
                &format!(
                    "calendar subscription limit reached ({}); remove one before creating another",
                    crate::MAX_SUBSCRIPTIONS_PER_USER
                ),
            )
        }
        Ok(_) => {}
    }
    let body = match read_unbounded::<SubscribeBody>(&mut r).await {
        Ok(body) => body,
        Err(()) => return out.bare(400, "invalid request body"),
    };
    let trimmed = body.url.trim_matches(go_space);
    let feed = normalize_webcal(trimmed);
    if feed.is_empty() {
        return out.bare(400, "url is required");
    }
    if !setjoin_authz::ssrf::valid_url(&feed) {
        return out.bare(400, "couldn't reach that URL");
    }
    let mut name = body.name.trim_matches(go_space).to_owned();
    if name.is_empty() {
        name = "Subscribed calendar".into();
    }
    let name_bytes = name.as_bytes();
    let name = if name_bytes.len() > 200 {
        match std::str::from_utf8(&name_bytes[..200]) {
            Ok(text) => text.to_owned(),
            Err(_) => return out.bare(500, "database error"),
        }
    } else {
        name
    };
    if auth.context().mailbox_id() == 0 {
        return out.bare(404, "mailbox not found");
    }
    let Ok(mb) = tx
        .mint_primary_mailbox_from_authorized(auth, &client_ip)
        .await
    else {
        return out.bare(500, "database error");
    };
    let Ok(cal) = mb.require_manage_calendar() else {
        return out.bare(403, "Forbidden");
    };
    match crate::subscribe(tx, &cal, &name, &feed, operation).await {
        CommandOutcome::Committed((subscription, calendar)) => {
            if let Some(kick) = deps.kick {
                kick.kick(subscription, calendar, feed.clone());
            }
            out.json(
                201,
                format!(
                    "{{\"calendarId\":\"{calendar}\",\"id\":{subscription},\"status\":\"pending\",\"url\":{}}}\n",
                    go_string(&feed)
                ),
            )
        }
        CommandOutcome::RolledBack(_) => out.bare(500, "database error"),
        CommandOutcome::Unknown { operation } => out.unknown(operation),
    }
}
