//! CalDAV HTTP compatibility layer (#426, #684).
pub mod ical;
pub mod report;
pub mod timezone;
pub mod write;
pub mod xml;

pub use super::dav_wire::reply;
use super::dav_wire::Mount;
use super::{random_operation, Body, RequestContext};
use crate::{dav, sql};
use hyper::{Method, Request, Response};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_authz::Authorized;
use setjoin_http_wire::input::read_body;
use setjoin_http_wire::response::request_id;
use setjoin_pg::StatementFailure;

const MOUNT: Mount = Mount("/caldav");

pub fn matches(raw_path: &str) -> bool {
    MOUNT.matches(raw_path)
}

fn read_failed(r: &Request<Body>, c: &RequestContext<'_>, id: String) -> Response<Body> {
    crate::http::problem_reply(500, "request failed", r.uri().path(), Some("en"), c, &id)
}

// Legacy rows may lack validators. Never advertise a shared empty tag.
fn resource_etag(event: &serde_json::Value) -> Option<String> {
    let tag = event["etag"].as_str()?;
    (!tag.is_empty() && tag.bytes().all(|b| b.is_ascii_graphic() && b != b'"'))
        .then(|| format!("\"{tag}\""))
}

pub async fn handle(
    tx: &TxFactory,
    auth: &Authorized,
    user_principal: &UserPrincipal,
    timezones: &timezone::TimezoneCache,
    mut r: Request<Body>,
    c: RequestContext<'_>,
) -> Response<Body> {
    if auth.context().user_id() != user_principal.user().get() {
        let id = request_id(
            r.headers().get("x-request-id"),
            random_operation().unwrap_or_default(),
        );
        return reply(403, String::new(), None, c.scheme, id);
    }
    if !r.uri().path().starts_with("/caldav") || !matches(r.uri().path()) {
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
        let (_, parts) = MOUNT.path(&r);
        if parts.len() != 2 {
            return reply(404, String::new(), None, c.scheme, id);
        }
        let event = match dav::event(
            tx,
            user_principal,
            parts[0].parse().unwrap_or(0),
            parts[1].strip_suffix(".ics").unwrap_or(&parts[1]),
        )
        .await
        {
            Ok(Some(event)) => event,
            Ok(None) => return reply(404, String::new(), None, c.scheme, id),
            Err(_) => return read_failed(&r, &c, id),
        };
        let Ok(data) = render_event(tx, user_principal, &event).await else {
            return read_failed(&r, &c, id);
        };
        let mut response = reply(
            200,
            data,
            Some("text/calendar; charset=utf-8"),
            c.scheme,
            id,
        );
        if let Some(etag) = resource_etag(&event).and_then(|tag| tag.parse().ok()) {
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
            Err(status) => return MOUNT.body_error(status, &r, &c, id),
        };
        let parsed = xml::parse(&bytes).ok().filter(|p| p.name == "propfind");
        let req = xml::requested(parsed.as_ref());
        let Ok(responses) = propfind(tx, user_principal, timezones, &r, req.as_deref()).await
        else {
            return read_failed(&r, &c, id);
        };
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

async fn propfind(
    tx: &TxFactory,
    user_principal: &UserPrincipal,
    timezones: &timezone::TimezoneCache,
    request: &Request<Body>,
    req: Option<&[&str]>,
) -> Result<Vec<xml::Element>, StatementFailure> {
    let (path, parts) = MOUNT.path(request);
    let depth = request.headers().get("depth").and_then(|h| h.to_str().ok()) != Some("0");
    let mut responses = vec![];
    if parts.is_empty() {
        let user = user_principal.user().get();
        responses.push(xml::properties("/", req, |name| {
            Some(Some(match name {
                "resourcetype" => xml::node(name, vec![xml::text("collection", "")]),
                "displayname" => xml::text(name, "Calendars"),
                "calendar-home-set" => xml::node(name, vec![xml::text("href", "/")]).cal(),
                "principal-URL" | "current-user-principal" | "calendar-user-address-set" => {
                    let e = xml::node(name, vec![xml::text("href", format!("/principals/{user}"))]);
                    if xml::is_cal(name) {
                        e.cal()
                    } else {
                        e
                    }
                }
                _ => return None,
            }))
        }));
        if depth {
            for cal in dav::calendars(tx, user_principal).await? {
                let href = format!("/{}/", cal.id);
                responses
                    .push(calendar_props(tx, timezones, user_principal, &href, req, &cal).await?);
            }
        }
    } else if parts.len() == 1 {
        if let Some(cal) = dav::calendar(tx, user_principal, parts[0].parse().unwrap_or(0)).await? {
            responses.push(calendar_props(tx, timezones, user_principal, &path, req, &cal).await?);
            if depth {
                for event in dav::events(tx, user_principal, cal.id, "", "", Some(500)).await? {
                    let href = format!("/{}/{}.ics", cal.id, ical::text(&event, "uid"));
                    responses.push(event_props(tx, user_principal, &href, req, &event).await?);
                }
            }
        }
    } else if let Some(event) = dav::event(
        tx,
        user_principal,
        parts[0].parse().unwrap_or(0),
        parts[1].strip_suffix(".ics").unwrap_or(&parts[1]),
    )
    .await?
    {
        responses.push(event_props(tx, user_principal, &path, req, &event).await?);
    }
    Ok(responses)
}

async fn calendar_props(
    tx: &TxFactory,
    timezones: &timezone::TimezoneCache,
    user: &UserPrincipal,
    href: &str,
    req: Option<&[&str]>,
    cal: &dav::Calendar,
) -> Result<xml::Element, StatementFailure> {
    let timezone = if req.is_some_and(|r| r.contains(&"calendar-timezone")) {
        timezones.lookup(tx, user, cal.id, &cal.timezone).await?
    } else {
        None
    };
    Ok(xml::properties(href, req, |name| {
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
    }))
}

pub fn stored_timezone(tzid: &str, standard: &str) -> String {
    format!("BEGIN:VTIMEZONE\r\nTZID:{tzid}\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:{standard}\r\nTZOFFSETTO:{standard}\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n")
}

async fn event_attendees(
    tx: &TxFactory,
    user: &UserPrincipal,
    event: &serde_json::Value,
) -> Result<Vec<ical::Attendee>, StatementFailure> {
    let event_id = event["id"].as_i64().ok_or_else(crate::invalid)?;
    let uid = user.user().get();
    tx.run_user_read_contract(user, &sql::DAV_EVENT_ATTENDEES, &[&event_id, &uid])
        .await?
        .iter()
        .map(|row| {
            Ok(ical::Attendee {
                email: row.try_get(0).map_err(|_| crate::invalid())?,
                name: row.try_get(1).map_err(|_| crate::invalid())?,
                role: row.try_get(2).map_err(|_| crate::invalid())?,
                status: row.try_get(3).map_err(|_| crate::invalid())?,
                rsvp: row.try_get(4).map_err(|_| crate::invalid())?,
            })
        })
        .collect()
}

async fn render_event(
    tx: &TxFactory,
    user: &UserPrincipal,
    event: &serde_json::Value,
) -> Result<String, StatementFailure> {
    let attendees = event_attendees(tx, user, event).await?;
    let mut overrides = vec![];
    if matches!(ical::text(event, "component_type"), "" | "VEVENT")
        && !ical::text(event, "rrule").is_empty()
    {
        let calendar = event["calendar_id"].as_i64().ok_or_else(crate::invalid)?;
        for ov in dav::overrides(tx, user, calendar, ical::text(event, "uid")).await? {
            let ov_att = event_attendees(tx, user, &ov.event).await?;
            overrides.push((ov.event, ov_att));
        }
    }
    Ok(ical::render(event, &attendees, &overrides))
}

async fn event_props(
    tx: &TxFactory,
    user: &UserPrincipal,
    href: &str,
    req: Option<&[&str]>,
    event: &serde_json::Value,
) -> Result<xml::Element, StatementFailure> {
    let data = if req.is_some_and(|r| r.contains(&"calendar-data")) {
        render_event(tx, user, event).await?
    } else {
        String::new()
    };
    Ok(xml::properties(href, req, |name| {
        Some(Some(match name {
            "resourcetype" => xml::text(name, ""),
            "displayname" => {
                let name = ical::text(event, "title");
                if name.is_empty() {
                    return Some(None);
                }
                xml::text("displayname", name)
            }
            "getetag" => xml::text(name, resource_etag(event)?),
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
    }))
}
