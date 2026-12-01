//! CalDAV HTTP compatibility layer (#426, #684).
pub mod ical;
pub mod report;
pub mod timezone;
pub mod write;
pub mod xml;

use super::{language, random_operation, Body, RequestContext};
use crate::{dav, sql};
use hyper::{Method, Request, Response};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_authz::Authorized;
use setjoin_http_wire::{go_utf8, json_response, request_id, unescape_percent, Problem};
use setjoin_pg::Type;

pub fn matches(raw_path: &str) -> bool {
    go_utf8(&unescape_percent(raw_path)).starts_with("/caldav/")
}

pub async fn handle(
    tx: &TxFactory,
    auth: &Authorized,
    user_principal: &UserPrincipal,
    timezones: &timezone::TimezoneCache,
    mut r: Request<Body>,
    c: RequestContext<'_>,
) -> Response<Body> {
    if !r.uri().path().starts_with("/caldav") {
        let id = request_id(
            r.headers().get("x-request-id"),
            random_operation().unwrap_or([0; 16]),
        );
        return reply(
            404,
            "404 page not found\n".into(),
            Some("text/plain; charset=utf-8"),
            c.scheme,
            id,
        );
    }
    if r.method() == Method::GET {
        let id = request_id(
            r.headers().get("x-request-id"),
            random_operation().unwrap_or([0; 16]),
        );
        let (_, parts) = path(&r);
        if parts.len() != 2 {
            return reply(404, String::new(), None, c.scheme, id);
        }
        let event = dav::event(
            tx,
            user_principal,
            parts[0].parse().unwrap_or(0),
            parts[1].strip_suffix(".ics").unwrap_or(&parts[1]),
        )
        .await
        .ok()
        .flatten();
        let Some(event) = event.and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        else {
            return reply(404, String::new(), None, c.scheme, id);
        };
        let mut response = reply(
            200,
            render_event(tx, user_principal, &event).await,
            Some("text/calendar; charset=utf-8"),
            c.scheme,
            id,
        );
        if let Ok(etag) = format!("\"{}\"", ical::text(&event, "etag")).parse() {
            response.headers_mut().insert("etag", etag);
        }
        return response;
    }
    if r.method() == Method::DELETE {
        return write::delete(tx, user_principal, r, c).await;
    }
    if r.method().as_str() == "MKCALENDAR" {
        return write::mkcalendar(tx, auth, user_principal, r, c).await;
    }
    if r.method() == Method::PUT {
        return write::put(tx, user_principal, r, c, auth.context().email()).await;
    }
    if r.method().as_str() == "REPORT" {
        let id = request_id(
            r.headers().get("x-request-id"),
            random_operation().unwrap_or([0; 16]),
        );
        return report::handle(tx, auth, user_principal, &mut r, &c, id).await;
    }
    if r.method() == Method::OPTIONS {
        let id = request_id(
            r.headers().get("x-request-id"),
            random_operation().unwrap_or([0; 16]),
        );
        let mut response = reply(200, String::new(), None, c.scheme, id);
        response.headers_mut().insert(
            "dav",
            hyper::header::HeaderValue::from_static("1, 2, calendar-access"),
        );
        response.headers_mut().insert(
            "allow",
            hyper::header::HeaderValue::from_static(
                "OPTIONS, GET, PUT, DELETE, PROPFIND, REPORT, MKCALENDAR",
            ),
        );
        return response;
    }
    if r.method().as_str() == "PROPFIND" {
        let id = request_id(
            r.headers().get("x-request-id"),
            random_operation().unwrap_or([0; 16]),
        );
        let bytes = match read_body(&mut r, 1 << 20).await {
            Ok(b) => b,
            Err(status) => return body_error(status, &r, &c, id),
        };
        let parsed = xml::parse(&bytes).ok().filter(|p| p.name == "propfind");
        let req = xml::requested(parsed.as_ref());
        let (path, parts) = path(&r);
        let user = auth.context().user_id();
        let mut responses = vec![];
        if parts.is_empty() {
            responses.push(xml::properties("/", req.as_deref(), |name| {
                Some(Some(match name {
                    "resourcetype" => xml::node(name, vec![xml::text("collection", "")]),
                    "displayname" => xml::text(name, "Calendars"),
                    "calendar-home-set" => xml::node(name, vec![xml::text("href", "/")]).cal(),
                    "principal-URL" | "current-user-principal" | "calendar-user-address-set" => {
                        let e =
                            xml::node(name, vec![xml::text("href", format!("/principals/{user}"))]);
                        if xml::is_cal(name) {
                            e.cal()
                        } else {
                            e
                        }
                    }
                    _ => return None,
                }))
            }));
            if r.headers().get("depth").and_then(|h| h.to_str().ok()) != Some("0") {
                for cal in dav::calendars(tx, user_principal).await.unwrap_or_default() {
                    responses.push(
                        calendar_props(
                            tx,
                            timezones,
                            user_principal,
                            &format!("/{}/", cal.id),
                            req.as_deref(),
                            &cal,
                        )
                        .await,
                    );
                }
            }
        } else if parts.len() == 1 {
            if let Ok(Some(cal)) =
                dav::calendar(tx, user_principal, parts[0].parse().unwrap_or(0)).await
            {
                responses.push(
                    calendar_props(tx, timezones, user_principal, &path, req.as_deref(), &cal)
                        .await,
                );
                if r.headers().get("depth").and_then(|h| h.to_str().ok()) != Some("0") {
                    for event in dav::events(tx, user_principal, cal.id, "", "", Some(500))
                        .await
                        .unwrap_or_default()
                    {
                        if let Ok(event) = serde_json::from_str::<serde_json::Value>(&event) {
                            let href = format!("/{}/{}.ics", cal.id, ical::text(&event, "uid"));
                            responses.push(
                                event_props(tx, user_principal, &href, req.as_deref(), &event)
                                    .await,
                            );
                        }
                    }
                }
            }
        } else if let Ok(Some(event)) = dav::event(
            tx,
            user_principal,
            parts[0].parse().unwrap_or(0),
            parts[1].strip_suffix(".ics").unwrap_or(&parts[1]),
        )
        .await
        {
            if let Ok(event) = serde_json::from_str::<serde_json::Value>(&event) {
                responses
                    .push(event_props(tx, user_principal, &path, req.as_deref(), &event).await);
            }
        }
        return reply(
            207,
            xml::multistatus(responses, None),
            Some("application/xml; charset=utf-8"),
            c.scheme,
            id,
        );
    }
    let id = request_id(
        r.headers().get("x-request-id"),
        random_operation().unwrap_or([0; 16]),
    );
    reply(405, String::new(), None, c.scheme, id)
}

pub fn reply(
    status: u16,
    body: String,
    content_type: Option<&'static str>,
    scheme: &str,
    id: String,
) -> Response<Body> {
    let mut response = json_response(
        body,
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR),
        scheme,
        &id,
    );
    response.headers_mut().remove("content-type");
    if let Some(ct) = content_type {
        response
            .headers_mut()
            .insert("content-type", hyper::header::HeaderValue::from_static(ct));
    }
    response
}

async fn calendar_props(
    tx: &TxFactory,
    timezones: &timezone::TimezoneCache,
    user: &UserPrincipal,
    href: &str,
    req: Option<&[&str]>,
    cal: &dav::Calendar,
) -> xml::Element {
    let timezone = if req.is_some_and(|r| r.contains(&"calendar-timezone")) {
        timezones.lookup(tx, user, cal.id, &cal.timezone).await
    } else {
        None
    };
    xml::properties(href, req, |name| {
        Some(Some(match name {
            "resourcetype" => xml::node(
                name,
                vec![xml::text("collection", ""), xml::text("calendar", "").cal()],
            ),
            "displayname" => {
                if cal.name.is_empty() {
                    return Some(None);
                } else {
                    xml::text(name, &cal.name)
                }
            }
            "getcontenttype" => xml::text(name, "text/calendar"),
            "supported-calendar-component-set" => xml::components(),
            "supported-report-set" => xml::reports(),
            "calendar-timezone" => match &timezone {
                Some(t) => xml::property(name, t),
                None => return None,
            },
            _ => return None,
        }))
    })
}

fn stripped_path(r: &Request<Body>) -> String {
    let decoded = go_utf8(&unescape_percent(r.uri().path()));
    decoded
        .strip_prefix("/caldav")
        .unwrap_or(&decoded)
        .to_owned()
}

fn path(r: &Request<Body>) -> (String, Vec<String>) {
    let raw = stripped_path(r);
    let mut parts = vec![];
    for part in raw.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part.to_owned()),
        }
    }
    (format!("/{}", parts.join("/")), parts)
}

pub async fn read_body(r: &mut Request<Body>, cap: usize) -> Result<Vec<u8>, u16> {
    use http_body_util::BodyExt;
    let mut out = vec![];
    while let Some(frame) = r.body_mut().frame().await {
        let frame = frame.map_err(|_| 400u16)?;
        if let Ok(data) = frame.into_data() {
            if data.len() > cap - out.len() {
                return Err(413);
            }
            out.extend_from_slice(&data)
        }
    }
    Ok(out)
}

fn body_error(
    status: u16,
    r: &Request<Body>,
    c: &RequestContext<'_>,
    id: String,
) -> Response<Body> {
    let mut p = Problem::new(
        status,
        if status == 413 {
            "request body exceeds the allowed size"
        } else {
            "could not read request body"
        },
    );
    if status == 413 {
        p.kind = "https://setjoin.com/errors/too-large";
    }
    let instance = stripped_path(r);
    p.instance = &instance;
    let mut response = reply(
        status,
        p.body(),
        Some("application/problem+json"),
        c.scheme,
        id,
    );
    if let Ok(lang) = language(r).parse() {
        response.headers_mut().insert("content-language", lang);
    }
    response
}

pub fn stored_timezone(tzid: &str, standard: &str) -> String {
    format!("BEGIN:VTIMEZONE\r\nTZID:{tzid}\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:{standard}\r\nTZOFFSETTO:{standard}\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n")
}

async fn event_attendees(
    tx: &TxFactory,
    user: &UserPrincipal,
    event_id: i64,
) -> Vec<ical::Attendee> {
    if event_id <= 0 {
        return Vec::new();
    }
    let uid = user.user().get();
    tx.run_user_read_pipelined(
        user,
        sql::DAV_EVENT_ATTENDEES.sql,
        &[(&event_id, Type::INT8), (&uid, Type::INT8)],
    )
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|row| ical::Attendee {
        email: row.get(0),
        name: row.get(1),
        role: row.get(2),
        status: row.get(3),
        rsvp: row.get(4),
    })
    .collect()
}

async fn render_event(tx: &TxFactory, user: &UserPrincipal, event: &serde_json::Value) -> String {
    let attendees = event_attendees(tx, user, event["id"].as_i64().unwrap_or(0)).await;
    let raw_overrides = if matches!(ical::text(event, "component_type"), "" | "VEVENT")
        && !ical::text(event, "rrule").is_empty()
    {
        dav::overrides(
            tx,
            user,
            event["calendar_id"].as_i64().unwrap_or(0),
            ical::text(event, "uid"),
        )
        .await
        .unwrap_or_default()
        .into_iter()
        .filter_map(|s| serde_json::from_str(&s).ok())
        .collect::<Vec<serde_json::Value>>()
    } else {
        vec![]
    };
    let mut overrides = Vec::with_capacity(raw_overrides.len());
    for ov in raw_overrides {
        let ov_att = event_attendees(tx, user, ov["id"].as_i64().unwrap_or(0)).await;
        overrides.push((ov, ov_att));
    }
    ical::render(event, &attendees, &overrides)
}

async fn event_props(
    tx: &TxFactory,
    user: &UserPrincipal,
    href: &str,
    req: Option<&[&str]>,
    event: &serde_json::Value,
) -> xml::Element {
    let data = if req.is_some_and(|r| r.contains(&"calendar-data")) {
        render_event(tx, user, event).await
    } else {
        String::new()
    };
    xml::properties(href, req, |name| {
        Some(Some(match name {
            "resourcetype" => xml::text(name, ""),
            "displayname" => {
                let name = ical::text(event, "title");
                if name.is_empty() {
                    return Some(None);
                }
                xml::text("displayname", name)
            }
            "getetag" => xml::text(name, format!("\"{}\"", ical::text(event, "etag"))),
            "getcontenttype" => {
                let kind = ical::text(event, "component_type");
                let kind = if kind.is_empty() { "VEVENT" } else { kind };
                xml::text(
                    name,
                    format!("text/calendar; component={}", kind.to_ascii_lowercase()),
                )
            }
            "getcontentlength" => return Some(None),
            "calendar-data" => xml::property(name, &data),
            _ => return None,
        }))
    })
}
