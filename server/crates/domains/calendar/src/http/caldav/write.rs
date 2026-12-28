//! Publish a PUT's master and occurrences in one user transaction. Every
//! reducer call rechecks collection ownership. Uncertain commits never claim success.
use super::super::{random_operation, Body, RequestContext};
use super::{read_body, reply, MOUNT};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_http_wire::response::request_id;
use setjoin_http_wire::response::status_problem;
use setjoin_pg::{CommandOutcome, Rejection, Row, StatementFailure};
use std::collections::BTreeMap;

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
    let zone = if event.timezone.is_empty() {
        "UTC"
    } else {
        &event.timezone
    };
    let mut obj = json!({"uid":event.uid,"title":event.title,"description":event.description,"location":event.location,"start":timestamp(event.start),"end":timestamp(event.end),"isAllDay":event.all_day,"timeZone":zone,"status":event.status,"recurrenceRule":event.rrule,"attendees":event.attendees});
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

fn occurrence_patches(
    master: &setjoin_calendar_format::Event,
    objects: &[setjoin_calendar_format::Event],
) -> BTreeMap<i64, Value> {
    let mut patches = BTreeMap::new();
    if master.rrule.is_empty() {
        return patches;
    }
    for &instant in &master.exdates {
        patches.insert(instant, json!({"excluded": true}));
    }
    // A detached instance takes precedence over its backing EXDATE.
    for event in objects {
        if let Some(instant) = event.recurrence_id {
            patches.insert(
                instant,
                json!({
                    "title": event.title,
                    "description": event.description,
                    "location": event.location,
                    "start": timestamp(event.start),
                    "end": timestamp(event.end),
                    "isAllDay": event.all_day,
                }),
            );
        }
    }
    patches
}

fn covers(patches: &BTreeMap<i64, Value>, instant: jiff::Timestamp) -> bool {
    instant.subsec_nanosecond() == 0 && patches.contains_key(&instant.as_second())
}

fn retains_exdates(
    master: &Value,
    patches: &BTreeMap<i64, Value>,
) -> Result<bool, StatementFailure> {
    match master.get("exdate") {
        Some(Value::Null) => Ok(true),
        Some(Value::Array(dates)) => {
            for date in dates {
                let (_, _, instant) = date
                    .as_str()
                    .and_then(setjoin_contracts::go_time::parse_rfc3339_jiff)
                    .ok_or_else(crate::invalid)?;
                if !covers(patches, instant) {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        _ => Err(crate::invalid()),
    }
}

fn one_result(rows: &[Row]) -> Result<Value, StatementFailure> {
    let [row] = rows else {
        return Err(crate::invalid());
    };
    let raw: &str = row.try_get(0).map_err(|_| crate::invalid())?;
    serde_json::from_str(raw).map_err(|_| crate::invalid())
}

fn master_id(result: &Value, existing: Option<i64>) -> Result<i64, StatementFailure> {
    let id = if let Some(id) = existing {
        (result["updated"] == json!([id]) && result["notUpdated"] == json!({})).then_some(id)
    } else {
        result["created"]["k1"]
            .as_str()
            .and_then(|id| id.parse::<i64>().ok())
            .filter(|_| result["notCreated"] == json!({}))
    };
    id.filter(|id| *id > 0).ok_or_else(crate::invalid)
}

fn check_occurrence(result: &Value) -> Result<(), StatementFailure> {
    // Both a no-op and a change acknowledge this scope. A successful SQL
    // statement alone can also carry invalidArguments or an ignored patch.
    if result["ok"].as_bool() != Some(true)
        || result["scope"] != "this"
        || result.get("type").is_some()
        || result.get("ignored").is_some()
        || result["eventId"]
            .as_str()
            .and_then(|id| id.parse::<i64>().ok())
            .is_none_or(|id| id <= 0)
        || result["newState"]
            .as_str()
            .and_then(|state| state.parse::<i64>().ok())
            .is_none_or(|state| state < 0)
    {
        return Err(crate::invalid());
    }
    Ok(())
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
    match crate::dav::calendar(tx, user, calendar).await {
        Ok(Some(_)) => {}
        Ok(None) => return reply(404, String::new(), None, c.scheme, id),
        Err(_) => return write_failed(&r, &c, id),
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
    let Some(event) = objects.iter().find(|event| event.recurrence_id.is_none()) else {
        return reply(400, String::new(), None, c.scheme, id);
    };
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
    if objects
        .iter()
        .any(|item| item.uid != uid || item.component != event.component)
    {
        return reply(403, String::new(), None, c.scheme, id);
    }
    if event.rrule.is_empty() && objects.iter().any(|item| item.recurrence_id.is_some()) {
        return reply(400, String::new(), None, c.scheme, id);
    }
    let Ok(existing) = crate::dav::event(tx, user, calendar, uid).await else {
        return write_failed(&r, &c, id);
    };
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
    let patches = occurrence_patches(event, &objects);
    let mut value = object(event);
    let (existing_id, payload) = if let Some(existing) = &existing {
        let Some(event_id) = existing["id"].as_i64() else {
            return write_failed(&r, &c, id);
        };
        if !event.rrule.is_empty() || existing["rrule"].as_str().is_some_and(|s| !s.is_empty()) {
            let Ok(overrides) = crate::dav::overrides(tx, user, calendar, uid).await else {
                return write_failed(&r, &c, id);
            };
            let Ok(retained) = retains_exdates(existing, &patches) else {
                return write_failed(&r, &c, id);
            };
            // The "this" reducer only adds EXDATEs. Until it can remove one
            // and its override together, reject a restore without cancelling it.
            if !retained
                || overrides
                    .iter()
                    .any(|ov| !covers(&patches, ov.recurrence_id))
            {
                return reply(409, String::new(), None, c.scheme, id);
            }
        }
        (
            Some(event_id),
            json!({event_id.to_string(): value}).to_string(),
        )
    } else {
        value["calendarId"] = json!(calendar);
        (None, json!({"k1": value}).to_string())
    };

    let actor = user.user().get();
    let env = crate::user_envelope(
        user,
        setjoin_contracts::ids::OperationId(operation),
        &format!("put:{calendar}:{text}"),
    );
    let outcome = tx
        .run_user_write(user, &env, crate::deadline(), async |tx| {
            let rows = if let Some(event_id) = existing_id {
                tx.query_contract(
                    &crate::sql::DAV_UPDATE,
                    &[&actor, &calendar, &event_id, &payload],
                )
                .await?
            } else {
                tx.query_contract(
                    &crate::sql::DAV_CREATE,
                    &[&actor, &calendar, &email, &payload],
                )
                .await?
            };
            let master = master_id(&one_result(&rows)?, existing_id)?;
            for (&instant, patch) in &patches {
                let instant = timestamp(Some(instant));
                let patch = patch.to_string();
                let rows = tx
                    .query_contract(
                        &crate::sql::DAV_OCCURRENCE,
                        &[&actor, &calendar, &master, &instant, &patch],
                    )
                    .await?;
                check_occurrence(&one_result(&rows)?)?;
            }

            // Resolve the final version by the owned URI while the reducer's
            // lock is held. Catch exclusions added since the preflight, too.
            let rows = tx
                .query_contract(&crate::sql::DAV_EVENT, &[&calendar, &uid, &actor])
                .await?;
            let saved = one_result(&rows)?;
            if saved["id"].as_i64() != Some(master)
                || saved["rrule"].as_str().unwrap_or_default() != event.rrule
                || !retains_exdates(&saved, &patches)?
            {
                return Err(crate::invalid());
            }
            let etag = saved["etag"]
                .as_str()
                .filter(|tag| !tag.is_empty())
                .ok_or_else(crate::invalid)?;
            format!("\"{etag}\"")
                .parse::<hyper::header::HeaderValue>()
                .map_err(|_| crate::invalid())
        })
        .await;
    let etag = match outcome {
        CommandOutcome::Committed(etag) => etag,
        CommandOutcome::Unknown { .. } => return crate::http::unknown_outcome(c.scheme, &id),
        CommandOutcome::RolledBack(Rejection::Statement(err))
            if err.sqlstate.as_deref() == Some("BZ123") =>
        {
            return dav_xml_error(
                400,
                "valid-calendar-data",
                "recurrence ID is outside the series",
                &c,
                id,
            );
        }
        CommandOutcome::RolledBack(_) => return write_failed(&r, &c, id),
    };
    let mut response = reply(
        if existing.is_some() { 204 } else { 201 },
        String::new(),
        None,
        c.scheme,
        id,
    );
    response.headers_mut().insert("etag", etag);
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
    let event = match crate::dav::event(tx, user, calendar, uid).await {
        Ok(Some(event)) => event,
        Ok(None) => return reply(404, String::new(), None, c.scheme, id),
        Err(_) => return write_failed(&r, &c, id),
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
    match crate::dav::calendar(tx, user, calendar).await {
        Ok(Some(_)) => {}
        Ok(None) => return reply(404, String::new(), None, c.scheme, id),
        Err(_) => return write_failed(&r, &c, id),
    }
    let Some(operation) = random_operation() else {
        return status_problem(503, "service unavailable", c.scheme, &id);
    };
    let Some(event_id) = event["id"].as_i64().filter(|id| *id > 0) else {
        return write_failed(&r, &c, id);
    };
    match crate::dav::destroy(tx, user, calendar, event_id, operation).await {
        CommandOutcome::Committed(()) => reply(204, String::new(), None, c.scheme, id),
        CommandOutcome::Unknown { .. } => crate::http::unknown_outcome(c.scheme, &id),
        CommandOutcome::RolledBack(_) => write_failed(&r, &c, id),
    }
}

fn write_failed(r: &Request<Body>, c: &RequestContext<'_>, id: String) -> Response<Body> {
    crate::http::problem_reply(500, "request failed", r.uri().path(), None, c, &id)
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
        CommandOutcome::Unknown { .. } => crate::http::unknown_outcome(c.scheme, &id),
        CommandOutcome::RolledBack(_) => dav_xml_error(
            500,
            "valid-calendar-object-resource",
            "failed to create calendar",
            &c,
            id,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omitted_move_or_cancellation_is_not_a_delete_patch() {
        let mut master = setjoin_calendar_format::Event {
            rrule: "FREQ=WEEKLY;COUNT=3".into(),
            ..Default::default()
        };
        let second = 7 * 86_400;
        let stored = json!({"exdate": ["1970-01-08T01:00:00+01:00"]});
        let replacement = occurrence_patches(&master, &[]);
        assert!(replacement.is_empty());
        assert_eq!(retains_exdates(&stored, &replacement), Ok(false));

        master.exdates.push(second);
        let cancellation = occurrence_patches(&master, &[]);
        assert_eq!(cancellation[&second], json!({"excluded": true}));
        assert_eq!(retains_exdates(&stored, &cancellation), Ok(true));

        let moved = setjoin_calendar_format::Event {
            recurrence_id: Some(second),
            start: Some(second + 3600),
            end: Some(second + 7200),
            ..Default::default()
        };
        let patches = occurrence_patches(&master, &[moved]);
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[&second]["start"], "1970-01-08T01:00:00Z");
        assert!(patches[&second].get("excluded").is_none());
        assert_eq!(retains_exdates(&stored, &patches), Ok(true));
        assert!(retains_exdates(&json!({"exdate": ["infinity"]}), &patches).is_err());
    }

    #[test]
    fn master_requires_the_requested_item_and_no_rejections() {
        let created = json!({"created": {"k1": "42"}, "notCreated": {}});
        assert_eq!(master_id(&created, None), Ok(42));
        assert!(master_id(&created, Some(42)).is_err());
        let mut updated = json!({"updated": [42], "notUpdated": {}});
        assert_eq!(master_id(&updated, Some(42)), Ok(42));
        assert!(master_id(&updated, Some(43)).is_err());
        updated["notUpdated"] = json!({"42": {"type": "invalidArguments"}});
        assert!(master_id(&updated, Some(42)).is_err());
    }

    #[test]
    fn occurrence_rejects_refusals_and_incomplete_acknowledgements() {
        let accepted = json!({"ok": true, "scope": "this", "eventId": "42", "newState": "3"});
        assert!(check_occurrence(&accepted).is_ok());
        for rejected in [
            json!({"type": "invalidArguments", "description": "Invalid occurrence timing"}),
            json!({"ignored": true, "reason": "stale_sequence"}),
            json!({"ok": true, "scope": "series", "eventId": "42", "newState": "3"}),
            json!({"ok": true, "scope": "this", "eventId": "0", "newState": "3"}),
            json!({"ok": true, "scope": "this", "eventId": "42"}),
            json!({"ok": true, "scope": "this", "eventId": "42", "newState": "3", "type": "invalidArguments"}),
            Value::Null,
        ] {
            assert!(check_occurrence(&rejected).is_err());
        }
        assert!(one_result(&[]).is_err());
    }
}
