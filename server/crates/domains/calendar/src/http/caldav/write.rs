//! Per-command reducer authority. Every publishing statement rechecks the
//! verified actor's current collection owner. Recurrence calls stay independent
//! best-effort transactions. Uncertain commits never claim success.
use super::super::{random_operation, Body, RequestContext};
use super::{read_body, reply, MOUNT};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_http_wire::problem::Problem;
use setjoin_http_wire::response::request_id;
use setjoin_http_wire::response::status_problem;
use setjoin_pg::CommandOutcome;
use std::collections::{HashMap, HashSet};

fn timestamp(unix: Option<i64>) -> String {
    jiff::Timestamp::from_second(unix.unwrap_or(-62_135_596_800))
        .map(|time| {
            time.to_zoned(jiff::tz::TimeZone::UTC)
                .strftime("%Y-%m-%dT%H:%M:%SZ")
                .to_string()
        })
        .unwrap_or_else(|_| "0001-01-01T00:00:00Z".into())
}
fn object(event: &setjoin_calendar_format::Event) -> Value {
    let mut obj = json!({"uid":event.uid,"title":event.title,"description":event.description,"location":event.location,"start":timestamp(event.start),"end":timestamp(event.end),"isAllDay":event.all_day,"timeZone":event.timezone,"status":event.status,"recurrenceRule":event.rrule,"attendees":event.attendees});
    if let Some(org_email) = event
        .migration
        .get("organizer_email")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let org_name = event
            .migration
            .get("organizer_name")
            .and_then(Value::as_str)
            .map(|s| s.trim_matches('"'))
            .unwrap_or("");
        obj["organizer"] = json!({"email": org_email, "name": org_name});
    }
    if event.sequence > 0 {
        obj["sequence"] = json!(event.sequence);
    }
    obj
}
pub(super) async fn put(
    tx: &TxFactory,
    user: &UserPrincipal,
    mut r: Request<Body>,
    c: RequestContext<'_>,
    email: &str,
) -> Response<Body> {
    let id = request_id(
        r.headers().get("x-request-id"),
        random_operation().unwrap_or([0; 16]),
    );
    let (_, parts) = MOUNT.path(&r);
    if parts.len() != 2 {
        return reply(409, String::new(), None, c.scheme, id);
    }
    let Ok(calendar) = parts[0].parse::<i64>() else {
        return reply(409, String::new(), None, c.scheme, id);
    };
    let uid = parts[1].strip_suffix(".ics").unwrap_or(&parts[1]);
    if crate::dav::calendar(tx, user, calendar)
        .await
        .ok()
        .flatten()
        .is_none()
    {
        return reply(404, String::new(), None, c.scheme, id);
    }
    let bytes = match read_body(&mut r, 10 << 20).await {
        Ok(b) => b,
        Err(status) => return MOUNT.body_error(status, &r, &c, id),
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return reply(400, String::new(), None, c.scheme, id);
    };
    let objects = match setjoin_calendar_format::parse_objects(text) {
        Ok(events) => events,
        Err(_) => return reply(400, String::new(), None, c.scheme, id),
    };
    if objects
        .iter()
        .any(|event| !matches!(event.component.as_str(), "VEVENT" | "VTODO"))
    {
        return dav_xml_error(
            403,
            "supported-calendar-component",
            "unsupported calendar component",
            &c,
            id,
        );
    }
    let event = &objects[0];
    if let Err(msg) = setjoin_calendar_format::validate_rrule(&event.rrule) {
        let escaped = super::xml::escape(&msg);
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<d:error xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><c:valid-calendar-data/><d:responsedescription>{escaped}</d:responsedescription></d:error>"
        );
        return reply(
            400,
            body,
            Some("application/xml; charset=utf-8"),
            c.scheme,
            id,
        );
    }
    if event.uid != uid {
        return reply(403, String::new(), None, c.scheme, id);
    }
    let existing = crate::dav::event(tx, user, calendar, uid)
        .await
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let if_match = r
        .headers()
        .get("if-match")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let if_none = r
        .headers()
        .get("if-none-match")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    if (existing.is_some() && if_none == "*")
        || (!if_match.is_empty()
            && existing.as_ref().is_none_or(|ev| {
                if_match != "*"
                    && if_match.trim_matches('"')
                        != ev["etag"].as_str().unwrap_or("").trim_matches('"')
            }))
    {
        return reply(412, String::new(), None, c.scheme, id);
    }
    let Some(operation) = random_operation() else {
        return status_problem(503, "service unavailable", c.scheme, &id);
    };
    let mut value = object(event);
    let outcome = if let Some(existing) = &existing {
        let event_id = existing["id"].as_i64().unwrap_or(0);
        let payload = json!({event_id.to_string():value}).to_string();
        crate::dav::update(tx, user, calendar, event_id, &payload, operation).await
    } else {
        value["calendarId"] = json!(calendar);
        crate::dav::create(
            tx,
            user,
            email,
            calendar,
            &json!({"k1":value}).to_string(),
            operation,
        )
        .await
    };
    let result = match outcome {
        CommandOutcome::Committed(raw) => {
            serde_json::from_str::<Value>(&raw).unwrap_or(Value::Null)
        }
        CommandOutcome::Unknown { operation } => {
            return crate::http::unknown_outcome(
                &setjoin_pg::operation_hex(operation),
                c.scheme,
                &id,
            )
        }
        CommandOutcome::RolledBack(_) => return write_failed(&r, &c, id),
    };
    // A committed command can still report a per-item rejection. Require
    // confirmation for this exact master before applying recurrence patches.
    let master = if let Some(existing) = &existing {
        existing["id"]
            .as_i64()
            .filter(|&key| result["updated"] == json!([key]) && result["notUpdated"] == json!({}))
    } else {
        result["created"]["k1"]
            .as_str()
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|_| result["notCreated"] == json!({}))
    };
    let Some(master) = master.filter(|&key| key > 0) else {
        return write_failed(&r, &c, id);
    };
    if !event.rrule.is_empty() {
        let mut exceptions = HashMap::new();
        for exception in objects.iter().skip(1) {
            if let Some(instant) = exception.recurrence_id.filter(|v| *v != -62_135_596_800) {
                exceptions.insert(instant, exception);
            }
        }
        let exclusions: HashSet<i64> = event.exdates.iter().copied().collect();
        let overrides = crate::dav::overrides(tx, user, calendar, uid).await;
        // A failed list aborts only reconciliation, retaining the master result.
        if let Ok(overrides) = overrides {
            let mut patches = vec![];
            for raw in overrides {
                if let Ok(ov) = serde_json::from_str::<Value>(&raw) {
                    if let Some(instant) = ov["recurrence_override"]
                        .as_str()
                        .and_then(|s| s.parse::<jiff::Timestamp>().ok())
                        .map(|t| t.as_second())
                    {
                        if !exceptions.contains_key(&instant) && !exclusions.contains(&instant) {
                            patches.push((instant, json!({"excluded":true})));
                        }
                    }
                }
            }
            for (&instant, exception) in &exceptions {
                patches.push((instant,json!({"title":exception.title,"description":exception.description,"location":exception.location,"start":timestamp(exception.start),"end":timestamp(exception.end),"isAllDay":exception.all_day})));
            }
            for &instant in &exclusions {
                if !exceptions.contains_key(&instant) {
                    patches.push((instant, json!({"excluded":true})));
                }
            }
            for (instant, patch) in patches {
                let Some(operation) = random_operation() else {
                    return status_problem(503, "service unavailable", c.scheme, &id);
                };
                if let CommandOutcome::Unknown { operation } = crate::dav::occurrence(
                    tx,
                    user,
                    calendar,
                    master,
                    &timestamp(Some(instant)),
                    &patch.to_string(),
                    operation,
                )
                .await
                {
                    return crate::http::unknown_outcome(
                        &setjoin_pg::operation_hex(operation),
                        c.scheme,
                        &id,
                    );
                }
            }
        }
    }
    // Read the stored ETag for both create and update after reconciliation (#302).
    let etag = crate::dav::event_etag(tx, user, master)
        .await
        .unwrap_or_default();
    let mut response = reply(
        if existing.is_some() { 204 } else { 201 },
        String::new(),
        None,
        c.scheme,
        id,
    );
    if let Ok(value) = format!("\"{etag}\"").parse() {
        response.headers_mut().insert("etag", value);
    }
    response
}

pub(super) async fn delete(
    tx: &TxFactory,
    user: &UserPrincipal,
    r: Request<Body>,
    c: RequestContext<'_>,
) -> Response<Body> {
    let id = request_id(
        r.headers().get("x-request-id"),
        random_operation().unwrap_or([0; 16]),
    );
    let (_, parts) = MOUNT.path(&r);
    if parts.len() != 2 {
        return reply(404, String::new(), None, c.scheme, id);
    }
    let calendar = parts[0].parse::<i64>().unwrap_or(0);
    let uid = parts[1].strip_suffix(".ics").unwrap_or(&parts[1]);
    let Some(event) = crate::dav::event(tx, user, calendar, uid)
        .await
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    else {
        return reply(404, String::new(), None, c.scheme, id);
    };
    let if_match = r
        .headers()
        .get("if-match")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    if !if_match.is_empty()
        && if_match != "*"
        && if_match.trim_matches('"') != event["etag"].as_str().unwrap_or("").trim_matches('"')
    {
        return reply(412, String::new(), None, c.scheme, id);
    }
    if crate::dav::calendar(tx, user, calendar)
        .await
        .ok()
        .flatten()
        .is_none()
    {
        return reply(404, String::new(), None, c.scheme, id);
    }
    let Some(operation) = random_operation() else {
        return status_problem(503, "service unavailable", c.scheme, &id);
    };
    let Some(event_id) = event["id"].as_i64().filter(|id| *id > 0) else {
        return write_failed(&r, &c, id);
    };
    match crate::dav::destroy(tx, user, calendar, event_id, operation).await {
        CommandOutcome::Committed(raw) => {
            let result = serde_json::from_str::<Value>(&raw).unwrap_or(Value::Null);
            if result["destroyed"] == json!([event_id]) && result["notDestroyed"] == json!({}) {
                reply(204, String::new(), None, c.scheme, id)
            } else {
                write_failed(&r, &c, id)
            }
        }
        CommandOutcome::Unknown { operation } => {
            crate::http::unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, &id)
        }
        CommandOutcome::RolledBack(_) => write_failed(&r, &c, id),
    }
}

fn write_failed(r: &Request<Body>, c: &RequestContext<'_>, id: String) -> Response<Body> {
    reply(
        500,
        Problem::new(500, "request failed")
            .instance(r.uri().path())
            .body(),
        Some("application/problem+json"),
        c.scheme,
        id,
    )
}

fn dav_xml_error(
    status: u16,
    precondition: &str,
    description: &str,
    c: &RequestContext<'_>,
    id: String,
) -> Response<Body> {
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<d:error xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">\n  <c:{precondition}/>\n  <d:responsedescription>{}</d:responsedescription>\n</d:error>",
        super::xml::escape(description)
    );
    reply(
        status,
        body,
        Some("application/xml; charset=utf-8"),
        c.scheme,
        id,
    )
}

pub(super) async fn mkcalendar(
    tx: &TxFactory,
    auth: &setjoin_authz::Authorized,
    user: &UserPrincipal,
    mut r: Request<Body>,
    c: RequestContext<'_>,
) -> Response<Body> {
    use setjoin_contracts::{
        authority::{AuthorityKey, ResourceScope},
        command::CommandEnvelope,
        ids::{Digest, Generation, MailboxId, OperationId},
    };
    use setjoin_pg::ReceiptCommand;
    use setjoin_pg::Type;
    use sha2::{Digest as _, Sha256};

    let id = request_id(
        r.headers().get("x-request-id"),
        random_operation().unwrap_or([0; 16]),
    );
    let bytes = match read_body(&mut r, 1 << 20).await {
        Ok(b) => b,
        Err(status) => return MOUNT.body_error(status, &r, &c, id),
    };
    let (_, parts) = MOUNT.path(&r);
    // RFC 4791 §5.3.1: calendar collections live directly under /caldav/<name>/,
    // never nested inside another (or foreign) calendar collection.
    if parts.len() != 1 {
        return dav_xml_error(
            403,
            "calendar-collection-location-ok",
            "calendar must be created directly under calendar home",
            &c,
            id,
        );
    }
    let mut name = String::new();
    let mut description = String::new();
    let mut color = String::from("#3b82f6");
    let mut timezone = String::from("UTC");
    if !bytes.is_empty() {
        let Some(root) = super::xml::parse(&bytes)
            .ok()
            .filter(|n| n.name == "mkcalendar" && n.ns == super::xml::CAL)
        else {
            return reply(400, String::new(), None, c.scheme, id);
        };
        if let Some(prop) = root.child("set").and_then(|s| s.child("prop")) {
            for child in &prop.children {
                match child.name.as_str() {
                    "displayname" if !child.text.trim().is_empty() => {
                        name = child.text.trim().to_owned();
                    }
                    "calendar-description" if !child.text.is_empty() => {
                        description = child.text.clone();
                    }
                    "calendar-color" if !child.text.trim().is_empty() => {
                        color = child.text.trim().to_owned();
                    }
                    "calendar-timezone" if !child.text.trim().is_empty() => {
                        if let Some(tzid) = child
                            .text
                            .lines()
                            .find_map(|l| l.trim().strip_prefix("TZID:"))
                        {
                            if !tzid.trim().is_empty() {
                                timezone = tzid.trim().to_owned();
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    if name.is_empty() {
        name = if parts[0].trim().is_empty() {
            "New Calendar".to_owned()
        } else {
            parts[0].trim().to_owned()
        };
    }
    // Prefer the primary mailbox, falling back to the earliest owned one (#302).
    let uid = user.user().get();
    let mailbox_id = tx
        .run_user_read_pipelined(
            user,
            crate::sql::DAV_PRIMARY_MAILBOX.sql,
            &[(&uid, Type::INT8)],
        )
        .await
        .ok()
        .and_then(|rows| rows.first().and_then(|r| r.try_get::<_, i64>(0).ok()));
    let Some(mb_raw) = mailbox_id else {
        return dav_xml_error(
            403,
            "valid-calendar-object-resource",
            "no mailbox found",
            &c,
            id,
        );
    };
    let Ok(mb_id) = MailboxId::new(mb_raw) else {
        return dav_xml_error(
            403,
            "valid-calendar-object-resource",
            "no mailbox found",
            &c,
            id,
        );
    };
    let client_ip = c.client_ip.to_string();
    let Ok(mb_principal) = tx
        .mint_mailbox_from_authorized(auth, mb_id, &client_ip)
        .await
    else {
        return dav_xml_error(
            500,
            "valid-calendar-object-resource",
            "failed to create calendar",
            &c,
            id,
        );
    };
    let Ok(mutate_cap) = mb_principal.require_mutate() else {
        return dav_xml_error(
            403,
            "valid-calendar-object-resource",
            "no mailbox found",
            &c,
            id,
        );
    };
    let Some(op_bytes) = random_operation() else {
        return status_problem(503, "service unavailable", c.scheme, &id);
    };
    let external = OperationId(op_bytes);
    let payload_tag = format!("mkcalendar:{mb_raw}:{name}:{color}:{timezone}");
    let env = CommandEnvelope {
        operation: external,
        authority: AuthorityKey {
            actor: mutate_cap.actor(),
            scope: ResourceScope::Mailbox(mutate_cap.mailbox()),
            generation: Generation(1),
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(payload_tag.as_bytes()).into()),
        command: (),
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let desc_opt: Option<&str> = (!description.is_empty()).then_some(description.as_str());
    match tx
        .run_mailbox_write_pipelined(
            &mutate_cap,
            &env,
            deadline,
            crate::sql::CALDAV_CREATE_CALENDAR.sql,
            &[
                (&mb_raw, Type::INT8),
                (&name, Type::TEXT),
                (&color, Type::TEXT),
                (&desc_opt, Type::TEXT),
                (&timezone, Type::TEXT),
            ],
            Some(ReceiptCommand {
                family: "F17",
                command: "caldav-mkcalendar",
            }),
            |rows| {
                Ok(rows
                    .first()
                    .and_then(|r| r.try_get::<_, i64>(0).ok())
                    .unwrap_or(0))
            },
        )
        .await
    {
        CommandOutcome::Committed(new_id) => {
            let mut response = reply(201, String::new(), None, c.scheme, id);
            if new_id > 0 {
                if let Ok(loc) = format!("/caldav/{new_id}/").parse() {
                    response.headers_mut().insert("location", loc);
                }
            }
            response
        }
        CommandOutcome::Unknown { operation } => {
            crate::http::unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, &id)
        }
        CommandOutcome::RolledBack(_) => dav_xml_error(
            500,
            "valid-calendar-object-resource",
            "failed to create calendar",
            &c,
            id,
        ),
    }
}
