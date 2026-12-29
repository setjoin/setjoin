//! Calendar booking, free/busy, and subscription HTTP handlers (#684).
use super::{
    language, ok_json, problem_reply, random_operation, reducer, rolled_back, status_json,
    unknown_outcome, Body, BoxFuture, RequestContext,
};
use crate::booking_mail::{self, BookingMailObjectStore, BookingMailQueue};
use crate::worker::subscription_sync::validated_feed_url;
pub use crate::worker::subscription_sync::SubscriptionKick;
use hyper::{Method, Request, Response};
use serde::de::{MapAccess, Visitor};
use setjoin_authz::principals::TxFactory;
use setjoin_authz::Authorized;
use setjoin_edge_contract::routes::path_score;
use setjoin_http_wire::input::time::{parse_time, timestamptz};
use setjoin_http_wire::json_string;
use setjoin_http_wire::problem::Problem;
use setjoin_http_wire::query::{segment, segment_path};
use setjoin_http_wire::response::status_problem;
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
    setjoin_http_wire::query::path_text(segment)
}

fn query_get(raw: Option<&str>, name: &str) -> String {
    setjoin_http_wire::query::query_param(raw, name).unwrap_or_default()
}

// Booking and free/busy DTOs use exact wire names.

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
                            match key.as_str() {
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

async fn document(r: &mut Request<Body>, cap: usize) -> Result<Vec<u8>, BodyError> {
    let bytes = setjoin_http_wire::input::read_body(r, cap)
        .await
        .map_err(|status| {
            if status == 413 {
                BodyError::TooLarge
            } else {
                BodyError::Invalid
            }
        })?;
    setjoin_http_wire::input::json_text(&bytes).map_err(|_| BodyError::Invalid)?;
    Ok(bytes)
}

async fn decode_body<T: serde::de::DeserializeOwned>(
    r: &mut Request<Body>,
    cap: usize,
) -> Result<T, BodyError> {
    let raw = document(r, cap).await?;
    serde_json::from_slice(&raw).map_err(|_| BodyError::Invalid)
}

pub use crate::worker::subscription_sync::normalize_webcal;

fn render_subscriptions(rows: &[crate::Subscription]) -> String {
    use setjoin_http_wire::json_string as s;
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
    fn unknown(&self) -> Response<Body> {
        unknown_outcome(self.c.scheme, &self.id)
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
    let (operation, id) = match super::request_operation(r.headers(), random_operation(), &c) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let path = r.uri().path().to_owned();
    let out = Out {
        c: &c,
        id,
        path: segment_path(&path),
        language: language(r.headers()),
    };
    let tx = deps.tx;
    let client_ip = c.client_ip.to_string();
    match what {
        Action::PageList | Action::PagePut | Action::PageDelete => {
            let Some(auth) = auth else {
                return status_problem(401, "Unauthorized", out.c.scheme, &out.id);
            };
            match crate::booking_enabled(tx).await {
                Ok(true) => {}
                Ok(false) | Err(_) => {
                    return status_problem(404, "not found", out.c.scheme, &out.id)
                }
            }
            let actor = auth.context();
            if actor.mailbox_id() == 0 {
                return status_problem(404, "mailbox not found", out.c.scheme, &out.id);
            }
            let Ok(mb) = tx
                .mint_primary_mailbox_from_authorized(&auth, &client_ip)
                .await
            else {
                return status_problem(500, "database error", out.c.scheme, &out.id);
            };
            let Ok(cal) = mb.require_manage_calendar() else {
                return status_problem(403, "Forbidden", out.c.scheme, &out.id);
            };
            match what {
                Action::PageList => match crate::page_list(tx, &cal).await {
                    Ok(text) => out.ok(text),
                    Err(_) => status_problem(500, "database error", out.c.scheme, &out.id),
                },
                Action::PagePut => {
                    let Ok(raw) = document(&mut r, 16 << 10).await else {
                        return status_problem(400, "invalid JSON", out.c.scheme, &out.id);
                    };
                    let Ok(page) = String::from_utf8(raw) else {
                        return out.problem(500, "request failed");
                    };
                    match crate::page_upsert(tx, &cal, &page, operation).await {
                        CommandOutcome::RolledBack(
                            setjoin_pg::Rejection::Statement(f) | setjoin_pg::Rejection::Body(f),
                        ) if f.sqlstate.as_deref() == Some("23514") => {
                            out.problem(400, "invalid booking page fields")
                        }
                        CommandOutcome::Committed(text) => out.ok(text),
                        CommandOutcome::RolledBack(e) => out.rolled_back(&e, false),
                        CommandOutcome::Unknown { .. } => out.unknown(),
                    }
                }
                _ => {
                    let Ok(page) = query_get(r.uri().query(), "id").parse::<i64>() else {
                        return status_problem(400, "id is required", out.c.scheme, &out.id);
                    };
                    match crate::page_delete(tx, &cal, page, operation).await {
                        CommandOutcome::Committed(text) => out.ok(text),
                        CommandOutcome::RolledBack(e) => out.rolled_back(&e, false),
                        CommandOutcome::Unknown { .. } => out.unknown(),
                    }
                }
            }
        }
        Action::Meta | Action::Slots | Action::Book | Action::Confirm | Action::Cancel => {
            public(&deps, what, r, &c, &out, &path).await
        }
        Action::FreeBusy => match auth {
            Some(auth) => free_busy(tx, r, &c, &out, auth).await,
            None => status_problem(401, "Unauthorized", out.c.scheme, &out.id),
        },
        Action::SubscriptionList => {
            let Some(auth) = auth else {
                return status_problem(401, "Unauthorized", out.c.scheme, &out.id);
            };
            let Ok(user) = tx.mint_user_from_authorized(&auth, &client_ip).await else {
                return status_problem(500, "database error", out.c.scheme, &out.id);
            };
            match crate::subscriptions(tx, &user).await {
                Ok(rows) => out.json(200, render_subscriptions(&rows)),
                Err(_) => status_problem(500, "database error", out.c.scheme, &out.id),
            }
        }
        Action::SubscriptionDelete => {
            let Some(auth) = auth else {
                return status_problem(401, "Unauthorized", out.c.scheme, &out.id);
            };
            let Ok(subscription) = segment(&path, 4).parse::<i64>() else {
                return status_problem(400, "invalid id", out.c.scheme, &out.id);
            };
            let Ok(user) = tx.mint_user_from_authorized(&auth, &client_ip).await else {
                return status_problem(500, "database error", out.c.scheme, &out.id);
            };
            match crate::unsubscribe(tx, &user, subscription, operation).await {
                CommandOutcome::Committed(true) => {
                    setjoin_http_wire::response::no_content(c.scheme, &out.id)
                }
                CommandOutcome::Committed(false) => {
                    status_problem(404, "subscription not found", out.c.scheme, &out.id)
                }
                CommandOutcome::RolledBack(_) => {
                    status_problem(500, "database error", out.c.scheme, &out.id)
                }
                CommandOutcome::Unknown { .. } => out.unknown(),
            }
        }
        Action::SubscriptionCreate => {
            let Some(auth) = auth else {
                return status_problem(401, "Unauthorized", out.c.scheme, &out.id);
            };
            subscribe(&deps, r, &c, &out, &auth, operation).await
        }
    }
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
        Ok(false) | Err(_) => return status_problem(404, "not found", out.c.scheme, &out.id),
    }
    let decoded = decode(path);
    let slug = segment(path, 4);
    let what = match what {
        Action::Meta if decoded.ends_with("/slots") => Action::Slots,
        other => other,
    };
    match what {
        Action::Meta => match deps.booking.public_get(&slug).await {
            Ok(Some(text)) => out.ok(text),
            Ok(None) => status_problem(404, "not found", out.c.scheme, &out.id),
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
                Err(BodyError::TooLarge) => {
                    return status_problem(413, "request body too large", out.c.scheme, &out.id)
                }
                Err(BodyError::Invalid) => {
                    return status_problem(400, "invalid JSON", out.c.scheme, &out.id)
                }
            };
            const SUCCESS: &str = "{\"ok\":true,\"verificationSent\":true}";
            if !body.website.is_empty() {
                return out.ok(SUCCESS.into());
            }
            if parse_time(&body.start).is_err() {
                return status_problem(400, "invalid start", out.c.scheme, &out.id);
            }
            if !booking_mail::valid_address(&body.email) {
                return status_problem(400, "invalid email", out.c.scheme, &out.id);
            }
            let Some((token, hash)) = booking_mail::token() else {
                return out.problem(500, "request failed");
            };
            let answers = match &body.answers {
                None => "{}".to_owned(),
                Some(Texts(map)) => {
                    let items: Vec<String> = map
                        .iter()
                        .map(|(k, v)| format!("{}:{}", json_string(k), json_string(v)))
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
                Err(BodyError::TooLarge) => {
                    return status_problem(413, "request body too large", out.c.scheme, &out.id)
                }
                Err(BodyError::Invalid) => {
                    return status_problem(400, "invalid JSON", out.c.scheme, &out.id)
                }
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
                Err(BodyError::TooLarge) => {
                    return status_problem(413, "request body too large", out.c.scheme, &out.id)
                }
                Err(BodyError::Invalid) => {
                    return status_problem(400, "invalid JSON", out.c.scheme, &out.id)
                }
            };
            let cancel_hash = booking_mail::sha256_hex(&body.token);
            match deps.booking.cancel(&cancel_hash).await {
                Ok(text) => out.ok(text),
                Err(f) => out.reducer(&f, true),
            }
        }
    }
}

fn free_busy_interval(item: &serde_json::Value) -> Option<String> {
    let start = parse_time(item.get("start")?.as_str()?).ok()?;
    let end = parse_time(item.get("end")?.as_str()?).ok()?;
    let status = item.get("status")?.as_str()?;
    if start >= end || status.trim().is_empty() {
        return None;
    }
    Some(format!(
        "{{\"start\":\"{start}\",\"end\":\"{end}\",\"status\":{}}}",
        json_string(status)
    ))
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
        _ => return status_problem(404, "not found", c.scheme, &out.id),
    }
    let client_ip = c.client_ip.to_string();
    let Ok(user) = tx.mint_user_from_authorized(&auth, &client_ip).await else {
        return status_problem(500, "database error", out.c.scheme, &out.id);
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
        return super::render_problem(&p, Some(&out.language), c.scheme, &out.id);
    }
    let error = |status: u16, text: &str| status_problem(status, text, c.scheme, &out.id);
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
    let Ok(start) = parse_time(&body.start) else {
        return error(400, "invalid start");
    };
    let Ok(end) = parse_time(&body.end) else {
        return error(400, "invalid end");
    };
    if start >= end {
        return error(400, "start must be before end");
    }
    if end.duration_since(start) > jiff::SignedDuration::from_hours(366 * 24) {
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
    let (from, to) = (timestamptz(start), timestamptz(end));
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
    if results.len() != ids.len() {
        return error(500, "incomplete free/busy data");
    }
    let mut rendered = Vec::new();
    for result in &results {
        let Some(entry) = result.as_object() else {
            return error(500, "failed to parse free/busy data");
        };
        match entry.get("state").and_then(serde_json::Value::as_str) {
            Some("unknown") => {
                rendered.push(r#"{"state":"unknown","intervals":null}"#.to_owned());
                continue;
            }
            Some("known") => {}
            _ => return error(500, "invalid free/busy state"),
        }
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
            Some(serde_json::Value::Array(list)) => {
                let mut items = Vec::new();
                for item in list {
                    let Some(interval) = free_busy_interval(item) else {
                        return error(500, "failed to parse free/busy data");
                    };
                    items.push(interval);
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
            "{{\"state\":\"known\",\"entity_id\":{},\"email\":{},\"type\":{},\"intervals\":{intervals}}}",
            json_string(&entity),
            json_string(&email),
            json_string(&kind),
        ));
    }
    out.json(200, format!("{{\"results\":[{}]}}\n", rendered.join(",")))
}

fn subscription_name(name: &str) -> &str {
    let name = name.trim();
    if name.is_empty() {
        return "Subscribed calendar";
    }
    let mut end = name.len().min(200);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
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
        return status_problem(
            503,
            "unable to verify calendar subscription budget",
            out.c.scheme,
            &out.id,
        );
    };
    match crate::subscription_count(tx, &user).await {
        Err(_) => {
            return status_problem(
                503,
                "unable to verify calendar subscription budget",
                out.c.scheme,
                &out.id,
            )
        }
        Ok(n) if n >= crate::MAX_SUBSCRIPTIONS_PER_USER => {
            return status_problem(
                409,
                &format!(
                    "calendar subscription limit reached ({}); remove one before creating another",
                    crate::MAX_SUBSCRIPTIONS_PER_USER
                ),
                out.c.scheme,
                &out.id,
            )
        }
        Ok(_) => {}
    }
    // The subscription endpoint decodes one value from the original
    // request body. Booking and free/busy enforce separate byte limits.
    let body =
        match setjoin_http_wire::input::read_json_object::<SubscribeBody>(&mut r, 1 << 20).await {
            Ok(body) => body,
            Err(()) => return status_problem(400, "invalid request body", out.c.scheme, &out.id),
        };
    let trimmed = body.url.trim();
    if trimmed.is_empty() {
        return status_problem(400, "url is required", out.c.scheme, &out.id);
    }
    let Some(feed) = validated_feed_url(trimmed) else {
        return status_problem(400, "couldn't reach that URL", out.c.scheme, &out.id);
    };
    let name = subscription_name(&body.name);
    if auth.context().mailbox_id() == 0 {
        return status_problem(404, "mailbox not found", out.c.scheme, &out.id);
    }
    let Ok(mb) = tx
        .mint_primary_mailbox_from_authorized(auth, &client_ip)
        .await
    else {
        return status_problem(500, "database error", out.c.scheme, &out.id);
    };
    let Ok(cal) = mb.require_manage_calendar() else {
        return status_problem(403, "Forbidden", out.c.scheme, &out.id);
    };
    match crate::subscribe(tx, &cal, name, &feed, operation).await {
        CommandOutcome::Committed((subscription, calendar)) => {
            if let Some(kick) = deps.kick {
                kick.kick(subscription, calendar, feed.clone());
            }
            out.json(
                201,
                format!(
                    "{{\"calendarId\":\"{calendar}\",\"id\":{subscription},\"status\":\"pending\",\"url\":{}}}\n",
                    json_string(&feed)
                ),
            )
        }
        CommandOutcome::RolledBack(_) => {
            status_problem(500, "database error", out.c.scheme, &out.id)
        }
        CommandOutcome::Unknown { .. } => out.unknown(),
    }
}

#[cfg(test)]
mod tests {
    use super::{free_busy_interval, subscription_name};
    use serde_json::json;

    #[test]
    fn subscription_name_keeps_complete_characters_within_200_bytes() {
        let prefix = "a".repeat(199);
        assert_eq!(subscription_name(&format!("{prefix}é")), prefix);
        assert_eq!(subscription_name(&"日".repeat(67)), "日".repeat(66));
        let exact = format!("{}é", "a".repeat(198));
        assert_eq!(subscription_name(&format!(" {exact}z ")), exact);
        assert_eq!(subscription_name("  "), "Subscribed calendar");
    }

    #[test]
    fn known_free_busy_intervals_require_complete_increasing_bounds_and_status() {
        let valid = json!({
            "start":"2026-12-02T10:00:00+01:00", "end":"2026-12-02T10:00:00Z", "status":"busy"
        });
        assert_eq!(
            free_busy_interval(&valid).as_deref(),
            Some(
                r#"{"start":"2026-12-02T09:00:00Z","end":"2026-12-02T10:00:00Z","status":"busy"}"#
            )
        );
        for key in ["start", "end", "status"] {
            let mut invalid = valid.clone();
            assert!(invalid.as_object_mut().unwrap().remove(key).is_some());
            assert_eq!(free_busy_interval(&invalid), None);
            invalid[key] = json!(null);
            assert_eq!(free_busy_interval(&invalid), None);
        }
        for (key, value) in [
            ("end", "2026-12-02T09:00:00Z"),
            ("end", "2026-12-02T08:59:59Z"),
            ("status", " "),
        ] {
            let mut invalid = valid.clone();
            invalid[key] = json!(value);
            assert_eq!(free_busy_interval(&invalid), None);
        }
    }
}
