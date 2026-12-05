//! CalDAV HTTP compatibility layer (#426).
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::token::KeySource;
use setjoin_pg::ScopedExecutor;
use std::sync::Arc;
mod ical;
mod report;
mod timezone;
mod write;
pub(crate) mod xml;

pub struct CalDavRoute<K: KeySource + 'static> {
    pub exec: ScopedExecutor,
    pub keys: Arc<K>,
    pub issuer: String,
    timezones: Arc<timezone::Timezones>,
    basic: crate::dav_auth::DavBasicAuth,
}
impl<K: KeySource + 'static> CalDavRoute<K> {
    pub async fn new(exec: ScopedExecutor, keys: Arc<K>, issuer: String) -> Self {
        let timezones = timezone::Timezones::warm(&exec).await;
        Self {
            exec,
            keys,
            issuer,
            timezones,
            basic: crate::dav_auth::DavBasicAuth::default(),
        }
    }
    pub fn with_basic_auth(mut self, basic: crate::dav_auth::DavBasicAuth) -> Self {
        self.basic = basic;
        self
    }
    pub fn start_timezone_listener(&self, direct: String) {
        self.timezones.start(self.exec.clone(), direct);
    }
    pub fn start_timezone_hub(&self, hub: setjoin_pg::ListenHub) {
        self.timezones.start_with_hub(self.exec.clone(), hub);
    }
    pub fn timezone_listening(&self) -> bool {
        self.timezones.listening()
    }
}
impl<K: KeySource + 'static> Intercept for CalDavRoute<K> {
    fn shutdown(&self) {
        self.timezones.stop();
    }
    fn requires_session(&self, _r: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        crate::guests_input::go_utf8(&crate::inventory::unescape(r.uri().path()))
            .starts_with("/caldav/")
    }
    fn admits_member(&self, headers: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_user_request(&exec, &keys, &issuer, &headers, scheme)
                .await
                .is_some()
        })
    }
    fn handle(&self, mut r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, keys, issuer, timezones, basic) = (
            self.exec.clone(),
            self.keys.clone(),
            self.issuer.clone(),
            self.timezones.clone(),
            self.basic.clone(),
        );
        Box::pin(async move {
            let auth = match crate::deny::admit(
                &exec,
                &*keys,
                &issuer,
                &r,
                crate::deny::Scope::User,
            )
            .await
            {
                Ok(auth) => auth,
                Err(crate::deny::Refusal::AlternativeCredential)
                    if crate::dav_auth::has_scheme(r.headers(), b"Negotiate ") =>
                {
                    let user = match basic.authenticate_negotiate(&exec, &mut r, &c).await {
                        Ok(user) => user,
                        Err(response) => return response,
                    };
                    match setjoin_authz::authorize_basic_member(&exec, user.user_id, user.email)
                        .await
                    {
                        Ok(auth) => auth,
                        Err(refusal) => {
                            return crate::deny::native_or_unauthorized(refusal, r.headers(), &c);
                        }
                    }
                }
                Err(crate::deny::Refusal::AlternativeCredential)
                    if crate::dav_auth::has_scheme(r.headers(), b"Basic ") =>
                {
                    let user = match basic
                        .authenticate_surface(
                            &exec,
                            setjoin_authz::policy_gate::ProtocolSurface::CalDav,
                            &mut r,
                            &c,
                        )
                        .await
                    {
                        Ok(user) => user,
                        Err(response) => return response,
                    };
                    match setjoin_authz::authorize_basic_member(&exec, user.user_id, user.email)
                        .await
                    {
                        Ok(auth) => auth,
                        Err(refusal) => {
                            return crate::deny::native_or_unauthorized(refusal, r.headers(), &c);
                        }
                    }
                }
                Err(refusal) => {
                    return crate::deny::native_or_unauthorized(refusal, r.headers(), &c);
                }
            };
            let Some(tx) = crate::policy_composition::tx_factory_from_executors(&exec, None) else {
                let id = crate::jmap::reply::request_id(
                    r.headers().get("x-request-id"),
                    crate::jmap::random().unwrap_or([0; 16]),
                );
                return reply(500, String::new(), None, c.identity.proto, id);
            };
            if !setjoin_calendar::caldav_enabled(&tx)
                .await
                .unwrap_or(false)
            {
                let id = crate::jmap::reply::request_id(
                    r.headers().get("x-request-id"),
                    crate::jmap::random().unwrap_or([0; 16]),
                );
                return reply(
                    404,
                    "404 page not found\n".into(),
                    Some("text/plain; charset=utf-8"),
                    c.identity.proto,
                    id,
                );
            }
            let client_ip = c.identity.client_ip.to_string();
            let Ok(user_principal) = tx.mint_user_from_authorized(&auth, &client_ip).await else {
                let id = crate::jmap::reply::request_id(
                    r.headers().get("x-request-id"),
                    crate::jmap::random().unwrap_or([0; 16]),
                );
                return reply(500, String::new(), None, c.identity.proto, id);
            };
            if !setjoin_calendar::entitled(&tx, &user_principal)
                .await
                .unwrap_or(false)
            {
                let id = crate::jmap::reply::request_id(
                    r.headers().get("x-request-id"),
                    crate::jmap::random().unwrap_or([0; 16]),
                );
                let _ =
                    setjoin_calendar::dav::blocked_audit(&tx, &user_principal, &client_ip).await;
                let instance =
                    crate::guests_input::go_utf8(&crate::inventory::unescape(r.uri().path()));
                let body = crate::problem::Problem::new(
                    403,
                    "Access to this application is not permitted for your account.",
                )
                .kind("https://setjoin.com/errors/forbidden")
                .instance(&instance)
                .body();
                let mut response = reply(
                    403,
                    body,
                    Some("application/problem+json"),
                    c.identity.proto,
                    id,
                );
                if let Ok(language) = crate::chat_channels::problem_language(r.headers()).parse() {
                    response.headers_mut().insert("content-language", language);
                }
                return response;
            }
            if !r.uri().path().starts_with("/caldav") {
                let id = crate::jmap::reply::request_id(
                    r.headers().get("x-request-id"),
                    crate::jmap::random().unwrap_or([0; 16]),
                );
                return reply(
                    404,
                    "404 page not found\n".into(),
                    Some("text/plain; charset=utf-8"),
                    c.identity.proto,
                    id,
                );
            }
            if r.method() == hyper::Method::GET {
                let id = crate::jmap::reply::request_id(
                    r.headers().get("x-request-id"),
                    crate::jmap::random().unwrap_or([0; 16]),
                );
                let (_, parts) = path(&r);
                if parts.len() != 2 {
                    return reply(404, String::new(), None, c.identity.proto, id);
                }
                let event = setjoin_calendar::dav::event(
                    &tx,
                    &user_principal,
                    parts[0].parse().unwrap_or(0),
                    parts[1].strip_suffix(".ics").unwrap_or(&parts[1]),
                )
                .await
                .ok()
                .flatten();
                let Some(event) =
                    event.and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                else {
                    return reply(404, String::new(), None, c.identity.proto, id);
                };
                let mut response = reply(
                    200,
                    render_event(&tx, &user_principal, &event).await,
                    Some("text/calendar; charset=utf-8"),
                    c.identity.proto,
                    id,
                );
                if let Ok(etag) = format!("\"{}\"", ical::text(&event, "etag")).parse() {
                    response.headers_mut().insert("etag", etag);
                }
                return response;
            }
            if r.method() == hyper::Method::DELETE {
                return write::delete(&tx, &user_principal, r, c).await;
            }
            if r.method().as_str() == "MKCALENDAR" {
                return write::mkcalendar(&tx, &auth, &user_principal, r, c).await;
            }
            if r.method() == hyper::Method::PUT {
                return write::put(&tx, &user_principal, r, c, auth.context().email()).await;
            }
            if r.method().as_str() == "REPORT" {
                let id = crate::jmap::reply::request_id(
                    r.headers().get("x-request-id"),
                    crate::jmap::random().unwrap_or([0; 16]),
                );
                return report::handle(&tx, &auth, &user_principal, &mut r, &c, id).await;
            }
            if r.method() == hyper::Method::OPTIONS {
                let id = crate::jmap::reply::request_id(
                    r.headers().get("x-request-id"),
                    crate::jmap::random().unwrap_or([0; 16]),
                );
                let mut response = reply(200, String::new(), None, c.identity.proto, id);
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
                let id = crate::jmap::reply::request_id(
                    r.headers().get("x-request-id"),
                    crate::jmap::random().unwrap_or([0; 16]),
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
                            "calendar-home-set" => {
                                xml::node(name, vec![xml::text("href", "/")]).cal()
                            }
                            "principal-URL"
                            | "current-user-principal"
                            | "calendar-user-address-set" => {
                                let e = xml::node(
                                    name,
                                    vec![xml::text("href", format!("/principals/{user}"))],
                                );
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
                        for cal in setjoin_calendar::dav::calendars(&tx, &user_principal)
                            .await
                            .unwrap_or_default()
                        {
                            responses.push(
                                calendar_props(
                                    &tx,
                                    &timezones,
                                    &user_principal,
                                    &format!("/{}/", cal.id),
                                    req.as_deref(),
                                    &cal,
                                )
                                .await,
                            );
                        }
                    }
                } else if parts.len() == 1 {
                    if let Ok(Some(cal)) = setjoin_calendar::dav::calendar(
                        &tx,
                        &user_principal,
                        parts[0].parse().unwrap_or(0),
                    )
                    .await
                    {
                        responses.push(
                            calendar_props(
                                &tx,
                                &timezones,
                                &user_principal,
                                &path,
                                req.as_deref(),
                                &cal,
                            )
                            .await,
                        );
                        if r.headers().get("depth").and_then(|h| h.to_str().ok()) != Some("0") {
                            for event in setjoin_calendar::dav::events(
                                &tx,
                                &user_principal,
                                cal.id,
                                "",
                                "",
                                Some(500),
                            )
                            .await
                            .unwrap_or_default()
                            {
                                if let Ok(event) = serde_json::from_str::<serde_json::Value>(&event)
                                {
                                    let href =
                                        format!("/{}/{}.ics", cal.id, ical::text(&event, "uid"));
                                    responses.push(
                                        event_props(
                                            &tx,
                                            &user_principal,
                                            &href,
                                            req.as_deref(),
                                            &event,
                                        )
                                        .await,
                                    );
                                }
                            }
                        }
                    }
                } else if let Ok(Some(raw)) = setjoin_calendar::dav::event(
                    &tx,
                    &user_principal,
                    parts[0].parse().unwrap_or(0),
                    parts[1].strip_suffix(".ics").unwrap_or(&parts[1]),
                )
                .await
                {
                    if let Ok(event) = serde_json::from_str::<serde_json::Value>(&raw) {
                        responses.push(
                            event_props(&tx, &user_principal, &path, req.as_deref(), &event).await,
                        );
                    }
                }
                return reply(
                    207,
                    xml::multistatus(responses, None),
                    Some("application/xml; charset=utf-8"),
                    c.identity.proto,
                    id,
                );
            }
            let id = crate::jmap::reply::request_id(
                r.headers().get("x-request-id"),
                crate::jmap::random().unwrap_or([0; 16]),
            );
            reply(405, String::new(), None, c.identity.proto, id)
        })
    }
}
pub(crate) fn reply(
    status: u16,
    body: String,
    content_type: Option<&'static str>,
    scheme: &str,
    id: String,
) -> Response<Body> {
    let mut response = crate::jmap::reply::response(body, scheme, id);
    *response.status_mut() = hyper::StatusCode::from_u16(status).expect("literal status");
    response.headers_mut().remove("content-type");
    if let Some(ct) = content_type {
        response
            .headers_mut()
            .insert("content-type", hyper::header::HeaderValue::from_static(ct));
    }
    response
}

async fn calendar_props(
    tx: &setjoin_authz::principals::TxFactory,
    timezones: &timezone::Timezones,
    user: &setjoin_authz::principals::UserPrincipal,
    href: &str,
    req: Option<&[&str]>,
    cal: &setjoin_calendar::dav::Calendar,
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
    let decoded = crate::guests_input::go_utf8(&crate::inventory::unescape(r.uri().path()));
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
pub(crate) async fn read_body(r: &mut Request<Body>, cap: usize) -> Result<Vec<u8>, u16> {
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
fn body_error(status: u16, r: &Request<Body>, c: &RequestContext, id: String) -> Response<Body> {
    let mut p = crate::problem::Problem::new(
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
        c.identity.proto,
        id,
    );
    if let Ok(language) = crate::chat_channels::problem_language(r.headers()).parse() {
        response.headers_mut().insert("content-language", language);
    }
    response
}

fn stored_timezone(tzid: &str, standard: &str) -> String {
    format!("BEGIN:VTIMEZONE\r\nTZID:{tzid}\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:{standard}\r\nTZOFFSETTO:{standard}\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n")
}

async fn event_attendees(
    tx: &setjoin_authz::principals::TxFactory,
    user: &setjoin_authz::principals::UserPrincipal,
    event_id: i64,
) -> Vec<ical::Attendee> {
    if event_id <= 0 {
        return Vec::new();
    }
    let uid = user.user().get();
    let sql = "SELECT ea.email, COALESCE(ea.name, ''), ea.role, ea.status, ea.rsvp \
               FROM event_attendees ea \
               JOIN calendar_events ce ON ce.id = ea.event_id \
               JOIN calendars c ON c.id = ce.calendar_id \
               JOIN mailboxes mb ON mb.id = c.mailbox_id \
               WHERE ea.event_id = $1 AND mb.user_id = $2 \
               ORDER BY ea.id";
    tx.run_user_read_pipelined(
        user,
        sql,
        &[
            (&event_id, setjoin_pg::Type::INT8),
            (&uid, setjoin_pg::Type::INT8),
        ],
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

async fn render_event(
    tx: &setjoin_authz::principals::TxFactory,
    user: &setjoin_authz::principals::UserPrincipal,
    event: &serde_json::Value,
) -> String {
    let attendees = event_attendees(tx, user, event["id"].as_i64().unwrap_or(0)).await;
    let raw_overrides = if matches!(ical::text(event, "component_type"), "" | "VEVENT")
        && !ical::text(event, "rrule").is_empty()
    {
        setjoin_calendar::dav::overrides(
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
    tx: &setjoin_authz::principals::TxFactory,
    user: &setjoin_authz::principals::UserPrincipal,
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
