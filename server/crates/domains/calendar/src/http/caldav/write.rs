//! Publish a PUT's master and occurrences in one user transaction. Every
//! reducer call rechecks collection ownership. Uncertain commits never claim success.
use super::super::{random_operation, Body, RequestContext};
use super::{read_body, reply, MOUNT};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_calendar_format::Event;
use setjoin_http_wire::response::request_id;
use setjoin_http_wire::response::status_problem;
use setjoin_pg::{CommandOutcome, ReadWrite, Rejection, Row, StatementFailure, UserTx};
use std::collections::{BTreeMap, BTreeSet};

// calendar_query_availability refuses larger recurrence arrays.
const MAX_RDATES: usize = 4096;

#[derive(Debug, PartialEq)]
enum WriteError {
    Changed,
    Incomplete,
    Invalid,
}

impl From<StatementFailure> for WriteError {
    fn from(_: StatementFailure) -> Self {
        Self::Invalid
    }
}

fn preconditions(headers: &hyper::HeaderMap, event: Option<&Value>) -> bool {
    etag_preconditions(headers, event.map(|ev| ev["etag"].as_str().unwrap_or("")))
}

// An empty legacy tag still denotes an existing resource for wildcard tests.
pub(in crate::http) fn etag_preconditions(
    headers: &hyper::HeaderMap,
    current: Option<&str>,
) -> bool {
    for name in ["if-match", "if-none-match"] {
        let mut fields = headers.get_all(name).iter();
        let Some(field) = fields.next() else {
            continue;
        };
        let Ok(value) = field.to_str() else {
            return false;
        };
        if fields.next().is_some() || value.trim_matches([' ', '\t', ',']).is_empty() {
            return false;
        }
        let positive = name == "if-match";
        let matches = if value.trim() == "*" {
            current.is_some()
        } else {
            let mut matched = false;
            for item in value.split(unquoted(',')).map(str::trim) {
                if item.is_empty() {
                    continue;
                }
                let strong = item.strip_prefix("W/").unwrap_or(item);
                let Some(raw) = strong.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
                    return false;
                };
                if !raw.bytes().all(|b| b.is_ascii_graphic() && b != b'"') {
                    return false;
                }
                matched |= (!positive || item == strong) && !raw.is_empty() && current == Some(raw);
            }
            matched
        };
        if positive != matches {
            return false;
        }
    }
    true
}

fn check_version(
    observed: Option<&Value>,
    locked: Option<(i64, Option<&str>)>,
) -> Result<(), WriteError> {
    match (observed, locked) {
        (None, None) => Ok(()),
        (Some(event), Some((id, tag)))
            if event["id"].as_i64() == Some(id) && event["etag"].as_str() == tag =>
        {
            Ok(())
        }
        _ => Err(WriteError::Changed),
    }
}

async fn lock_version(
    tx: &mut UserTx<ReadWrite>,
    actor: i64,
    collection: &crate::dav::Calendar,
    uid: &str,
    observed: Option<&Value>,
) -> Result<(), WriteError> {
    let calendar = collection.id;
    let mailbox = collection.mailbox;
    let rows = tx
        .query_contract(&crate::sql::DAV_LOCK_MAILBOX, &[&mailbox, &actor])
        .await?;
    if rows.len() != 1 {
        return Err(WriteError::Invalid);
    }
    let rows = tx
        .query_contract(
            &crate::sql::DAV_LOCK_CALENDAR,
            &[&calendar, &actor, &mailbox],
        )
        .await?;
    if rows.len() != 1 {
        return Err(WriteError::Invalid);
    }
    let rows = tx
        .query_contract(&crate::sql::DAV_LOCK_VERSION, &[&calendar, &uid, &actor])
        .await?;
    let locked = match rows.as_slice() {
        [] => None,
        [row] => Some((
            row.try_get(0).map_err(|_| crate::invalid())?,
            row.try_get(1).map_err(|_| crate::invalid())?,
        )),
        _ => return Err(WriteError::Invalid),
    };
    check_version(observed, locked)
}

fn changed(headers: &hyper::HeaderMap) -> u16 {
    if headers.contains_key("if-match") || headers.contains_key("if-none-match") {
        412
    } else {
        409
    }
}

fn timestamp(unix: i64) -> Option<String> {
    Some(jiff::Timestamp::from_second(unix).ok()?.to_string())
}

fn duration_end(event: &Event, duration: &str) -> Option<i64> {
    // RFC 5545 allows weeks alone, or days and/or a clock duration.
    // Add nominal days in the start zone before adding elapsed clock time.
    let duration = duration.strip_prefix('+').unwrap_or(duration);
    let units = duration.strip_prefix('P')?;
    let (date, clock) = units.split_once('T').unwrap_or((units, ""));
    if !date
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'D' | b'W'))
        || !clock
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'H' | b'M' | b'S'))
        || (date.contains('W') && (date.contains('D') || units.contains('T')))
        || (event.all_day && units.contains('T'))
    {
        return None;
    }
    let span = duration.parse::<jiff::Span>().ok()?;
    let zone = if event.timezone.is_empty() {
        jiff::tz::TimeZone::UTC
    } else {
        jiff::tz::TimeZone::get(&event.timezone).ok()?
    };
    let start = jiff::Timestamp::from_second(event.start?).ok()?;
    let end = start.to_zoned(zone).checked_add(span).ok()?.timestamp();
    (end > start).then_some(end.as_second())
}

fn prepare_rdates(event: &Event, lines: &[(&str, &str)]) -> Option<()> {
    if lines.is_empty() {
        return Some(());
    }
    if event.recurrence_id.is_some() {
        return None;
    }
    let expected = lines.iter().try_fold(0usize, |acc, (_, value)| {
        acc.checked_add(value.split(',').count())
    })?;
    if expected > MAX_RDATES {
        return None;
    }
    let values = event.migration.get("rdate")?.as_array()?;
    if values.len() != expected || values.len() > MAX_RDATES {
        return None;
    }
    Some(())
}

fn unquoted(delimiter: char) -> impl FnMut(char) -> bool {
    let mut quoted = false;
    move |ch| {
        if ch == '"' {
            quoted = !quoted;
        }
        !quoted && ch == delimiter
    }
}

// The shared parser recognizes one parameter on VEVENT endpoints. Project
// the first VALUE and TZID into that form before parsing the wall clock.
fn normalize_endpoint(line: &mut String) -> Option<()> {
    let Some((key, rest)) = line.trim().split_once(';') else {
        return Some(());
    };
    let property = if key.eq_ignore_ascii_case("DTSTART") {
        "DTSTART"
    } else if key.eq_ignore_ascii_case("DTEND") {
        "DTEND"
    } else {
        return Some(());
    };
    let (parameters, value) = rest.split_once(unquoted(':'))?;
    let (mut form, mut zone) = (None, None);
    for parameter in parameters.split(unquoted(';')) {
        let (name, raw) = parameter.split_once('=')?;
        let name = name.trim();
        if name.is_empty() {
            return None;
        }
        let raw = raw.trim();
        let raw = raw
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(raw);
        if name.eq_ignore_ascii_case("VALUE") && form.is_none() {
            form = Some(raw);
        } else if name.eq_ignore_ascii_case("TZID") && zone.is_none() {
            if raw.contains(['"', ':', ';', ',']) || raw.contains(char::is_control) {
                return None;
            }
            zone = Some(raw);
        }
    }
    let form = form.unwrap_or("DATE-TIME");
    *line = if form.eq_ignore_ascii_case("DATE") && zone.is_none() {
        format!("{property};VALUE=DATE:{value}")
    } else if form.eq_ignore_ascii_case("DATE-TIME") && value.as_bytes().get(8) == Some(&b'T') {
        match zone {
            Some(zone) => format!("{property};TZID={zone}:{value}"),
            None => format!("{property}:{value}"),
        }
    } else {
        return None;
    };
    Some(())
}

enum ParseError {
    Invalid,
    Unsupported,
}

// Parse and validate the same unfolded properties. The original request
// text still binds the command, including case-sensitive property values.
fn parse_objects(text: &str) -> Result<Vec<Event>, ParseError> {
    let mut input = String::with_capacity(text.len());
    let (mut event, mut alarm, mut zone) = (false, false, false);
    for mut line in setjoin_calendar_format::unfold(text) {
        if line.trim().split_once(':').is_some_and(|(key, _)| {
            key.eq_ignore_ascii_case("BEGIN") || key.eq_ignore_ascii_case("END")
        }) {
            line.make_ascii_uppercase();
            match line.trim() {
                "BEGIN:VTIMEZONE" => zone = true,
                "END:VTIMEZONE" => zone = false,
                _ if zone => {}
                "BEGIN:VEVENT" => event = true,
                "END:VEVENT" => event = false,
                "BEGIN:VALARM" => alarm = true,
                "END:VALARM" => alarm = false,
                _ => {}
            }
        } else if event && !alarm {
            normalize_endpoint(&mut line).ok_or(ParseError::Invalid)?;
        }
        input.push_str(&line);
        input.push('\n');
    }
    let mut objects =
        setjoin_calendar_format::parse_objects(&input).map_err(|_| ParseError::Invalid)?;
    if objects
        .iter()
        .any(|event| !matches!(event.component.as_str(), "VEVENT" | "VTODO"))
    {
        return Err(ParseError::Unsupported);
    }
    prepare(&input, &mut objects).ok_or(ParseError::Invalid)?;
    Ok(objects)
}

// The shared feed parser tolerates malformed start/end dates and ignores TRANSP
// and DURATION. Check the corresponding unfolded properties per component and
// verify accumulated RDATE cardinality/limits, excluding nested alarms.
fn prepare(text: &str, objects: &mut [Event]) -> Option<()> {
    let lines = setjoin_calendar_format::unfold(text);
    let mut lines = lines.iter().map(|s| s.trim());
    for event in objects {
        let begin = format!("BEGIN:{}", event.component);
        let end = format!("END:{}", event.component);
        lines.find(|line| line.eq_ignore_ascii_case(&begin))?;
        let mut duration = None;
        let mut busy = None;
        let mut start_date = None;
        let mut end_date = None;
        let mut rdates = Vec::new();
        let mut alarm = false;
        loop {
            let line = lines.next()?;
            if line.eq_ignore_ascii_case(&end) {
                break;
            }
            if line.eq_ignore_ascii_case("BEGIN:VALARM") {
                alarm = true;
                continue;
            }
            if line.eq_ignore_ascii_case("END:VALARM") {
                alarm = false;
                continue;
            }
            if alarm || line.is_empty() {
                continue;
            }
            let (name, value) = line.split_once(':')?;
            let key = name.split(';').next()?.to_ascii_uppercase();
            match key.as_str() {
                "DTSTART" | "DTEND" => {
                    let date = name
                        .split(';')
                        .any(|p| p.eq_ignore_ascii_case("VALUE=DATE"));
                    let (field, parsed) = if key == "DTSTART" {
                        (&mut start_date, event.start)
                    } else {
                        (&mut end_date, event.end)
                    };
                    if field.replace(date).is_some() || parsed.is_none() {
                        return None;
                    }
                }
                "DURATION" if duration.is_some() => return None,
                "DURATION" => duration = Some(value),
                "STATUS" if value.eq_ignore_ascii_case("CANCELLED") => {
                    event.status = "cancelled".into();
                }
                "TRANSP" => {
                    let status = match value.to_ascii_uppercase().as_str() {
                        "TRANSPARENT" => "free",
                        "OPAQUE" => "busy",
                        _ => return None,
                    };
                    if busy.replace(status).is_some() {
                        return None;
                    }
                }
                "RDATE" => {
                    if rdates.len() >= MAX_RDATES
                        || name
                            .split(';')
                            .any(|p| p.eq_ignore_ascii_case("VALUE=PERIOD"))
                    {
                        return None;
                    }
                    rdates.push((line, value));
                }
                "DUE" if !event.migration.contains_key("due_at") => return None,
                "COMPLETED" if !event.migration.contains_key("completed_at") => return None,
                "PRIORITY" if !matches!(value.parse::<u8>(), Ok(0..=9)) => return None,
                "PERCENT-COMPLETE" if !matches!(value.parse::<u8>(), Ok(0..=100)) => return None,
                _ => {}
            }
        }
        if event.recurrence_id.is_some() && event.status == "cancelled" {
            continue;
        }
        if event.component == "VEVENT" {
            let start = event.start?;
            event.end = Some(match (event.end, duration) {
                (Some(end), None) if start_date == end_date && end > start => end,
                (None, Some(value)) => duration_end(event, value)?,
                (None, None) if event.all_day => start.checked_add(86_400)?,
                (None, None) => start,
                _ => return None,
            });
            jiff::Timestamp::from_second(event.end?).ok()?;
            if let Some(status) = busy {
                event
                    .migration
                    .insert("free_busy_status".into(), json!(status));
            }
        } else if let Some(value) = duration {
            if event.migration.contains_key("due_at") || event.end.is_some() {
                return None;
            }
            let due = timestamp(duration_end(event, value)?)?;
            event.migration.insert("due_at".into(), json!(due));
        }
        prepare_rdates(event, &rdates)?;
    }
    Some(())
}

fn event_zone(event: &Event) -> &str {
    if event.timezone.is_empty() {
        "UTC"
    } else {
        &event.timezone
    }
}

fn free_busy_status(event: &Event) -> Option<&str> {
    event.migration.get("free_busy_status")?.as_str()
}

fn object(event: &Event) -> Value {
    let mut obj = json!({
        "uid": event.uid, "title": event.title, "description": event.description,
        "location": event.location, "componentType": event.component,
        "start": event.start.and_then(timestamp), "end": event.end.and_then(timestamp),
        "isAllDay": event.all_day, "timeZone": event_zone(event), "status": event.status,
        "recurrenceRule": event.rrule, "rdate": event.migration.get("rdate"),
        "attendees": event.attendees,
    });
    if event.component == "VTODO" {
        for (key, field) in [
            ("dueAt", "due_at"),
            ("completedAt", "completed_at"),
            ("percentComplete", "percent_complete"),
            ("priority", "priority"),
        ] {
            obj[key] = event.migration.get(field).cloned().unwrap_or(Value::Null);
        }
    } else {
        obj["freeBusyStatus"] = json!(free_busy_status(event).unwrap_or("busy"));
    }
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

// An EXDATE can be the backing slot for a move. Only a detached STATUS:CANCELLED
// explicitly asks to replace such a move with a cancellation.
#[derive(Debug)]
enum Occurrence<'a> {
    Exdate,
    Cancel,
    Move(&'a Event),
}

impl Occurrence<'_> {
    fn patch(&self) -> Value {
        match self {
            Self::Exdate | Self::Cancel => json!({"excluded": true}),
            Self::Move(event) => {
                let mut patch = json!({
                    "title": event.title,
                    "description": event.description,
                    "location": event.location,
                    "start": event.start.and_then(timestamp),
                    "end": event.end.and_then(timestamp),
                    "status": event.status,
                    "isAllDay": event.all_day,
                    "timeZone": event_zone(event),
                });
                // An omitted TRANSP keeps the existing move or inherits the master.
                if let Some(status) = free_busy_status(event) {
                    patch["freeBusyStatus"] = json!(status);
                }
                patch
            }
        }
    }
}

type Patches<'a> = BTreeMap<i64, Occurrence<'a>>;

fn occurrence_patches<'a>(master: &Event, objects: &'a [Event]) -> Patches<'a> {
    let mut patches = BTreeMap::new();
    if master.rrule.is_empty() && !master.migration.contains_key("rdate") {
        return patches;
    }
    for &instant in &master.exdates {
        patches.insert(instant, Occurrence::Exdate);
    }
    // A detached instance takes precedence over its backing EXDATE.
    for event in objects {
        if let Some(instant) = event.recurrence_id {
            let patch = if event.status == "cancelled" {
                Occurrence::Cancel
            } else {
                Occurrence::Move(event)
            };
            patches.insert(instant, patch);
        }
    }
    patches
}

fn whole_second(instant: jiff::Timestamp) -> Result<i64, WriteError> {
    (instant.subsec_nanosecond() == 0)
        .then_some(instant.as_second())
        .ok_or(WriteError::Incomplete)
}

fn exdates(master: &Value) -> Result<BTreeSet<i64>, WriteError> {
    match master.get("exdate") {
        Some(Value::Null) => Ok(BTreeSet::new()),
        Some(Value::Array(dates)) => dates
            .iter()
            .map(|date| {
                let (_, _, instant) = date
                    .as_str()
                    .and_then(setjoin_contracts::go_time::parse_rfc3339_jiff)
                    .ok_or_else(crate::invalid)?;
                whole_second(instant)
            })
            .collect(),
        _ => Err(WriteError::Invalid),
    }
}

#[derive(Default)]
struct Exceptions {
    exdates: BTreeSet<i64>,
    // Stored free/busy value by original slot, independent of tentative status.
    overrides: BTreeMap<i64, &'static str>,
}

impl Exceptions {
    async fn read(
        tx: &mut UserTx<ReadWrite>,
        calendar: i64,
        uid: &str,
        actor: i64,
        master: Option<&Value>,
    ) -> Result<Self, WriteError> {
        let rows = tx
            .query_contract(&crate::sql::DAV_OVERRIDES, &[&calendar, &uid, &actor])
            .await?;
        let mut overrides = BTreeMap::new();
        for row in &rows {
            let detached = crate::dav::decode_override(row)?;
            let slot = whole_second(detached.recurrence_id)?;
            let status = match detached.event["transp"].as_str() {
                Some("TRANSPARENT") => "free",
                Some("OPAQUE") => "busy",
                _ => return Err(WriteError::Invalid),
            };
            if overrides.insert(slot, status).is_some() {
                return Err(WriteError::Invalid);
            }
        }
        Ok(Self {
            exdates: master.map(exdates).transpose()?.unwrap_or_default(),
            overrides,
        })
    }

    // DAV_UPDATE leaves EXDATE intact. A pure cancellation needs no
    // occurrence call, even for a task with no duration to validate.
    fn preserved(&self, slot: &i64, patch: &Occurrence<'_>) -> bool {
        !matches!(patch, Occurrence::Move(_))
            && self.exdates.contains(slot)
            && !self.overrides.contains_key(slot)
    }

    fn validate(
        &self,
        current: Option<&Value>,
        event: &Event,
        patches: &Patches<'_>,
    ) -> Result<(), WriteError> {
        // GET projects detached components only for RRULE VEVENTs.
        // Check both sides of a conversion, including a newly submitted move.
        let visible = event.component == "VEVENT" && !event.rrule.is_empty();
        if !self.overrides.is_empty()
            && (!visible
                || !current.is_some_and(|row| {
                    row["component_type"] == "VEVENT"
                        && row["rrule"].as_str().is_some_and(|s| !s.is_empty())
                }))
        {
            return Err(WriteError::Incomplete);
        }
        if self.exdates.iter().any(|slot| !patches.contains_key(slot))
            || self
                .overrides
                .keys()
                .any(|slot| matches!(patches.get(slot), None | Some(Occurrence::Exdate)))
        {
            return Err(WriteError::Incomplete);
        }
        for (slot, patch) in patches {
            if self.preserved(slot, patch) {
                continue;
            }
            // A new exclusion uses the master interval. Cancelling a
            // detached occurrence uses that instance's own interval.
            let supported = match patch {
                Occurrence::Move(_) => visible,
                _ => {
                    self.overrides.contains_key(slot)
                        || matches!((event.start, event.end), (Some(start), Some(end)) if end > start)
                }
            };
            if !supported {
                return Err(WriteError::Incomplete);
            }
        }
        Ok(())
    }

    fn matches_saved(&self, saved: &Self, event: &Event, patches: &Patches<'_>) -> bool {
        self.exdates.is_subset(&saved.exdates)
            && event
                .exdates
                .iter()
                .all(|slot| saved.exdates.contains(slot))
            && saved.exdates.iter().all(|slot| patches.contains_key(slot))
            && saved
                .overrides
                .keys()
                .all(|slot| patches.contains_key(slot))
            && patches.iter().all(|(slot, patch)| match patch {
                // An imported detached row can already suppress its original
                // slot without an EXDATE. An unchanged move can be a no-op.
                Occurrence::Move(moved) => {
                    let prior = self.overrides.get(slot).copied();
                    let expected = free_busy_status(moved)
                        .or(prior)
                        .or_else(|| free_busy_status(event))
                        .unwrap_or("busy");
                    saved.overrides.get(slot).copied() == Some(expected)
                        && (saved.exdates.contains(slot) || prior.is_some())
                }
                _ => saved.exdates.contains(slot) && !saved.overrides.contains_key(slot),
            })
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
        result["created"]
            .as_object()
            .filter(|items| items.len() == 1)
            .and_then(|items| items.get("k1"))
            .and_then(Value::as_str)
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
    let collection = match crate::dav::calendar(tx, user, calendar).await {
        Ok(Some(collection)) => collection,
        Ok(None) => return reply(404, String::new(), None, c.scheme, id),
        Err(_) => return write_failed(&r, &c, id),
    };
    let bytes = match read_body(&mut r, 10 << 20).await {
        Ok(b) => b,
        Err(status) => return MOUNT.body_error(status, &r, &c, id),
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return reply(400, String::new(), None, c.scheme, id);
    };
    let objects = match parse_objects(text) {
        Ok(events) => events,
        Err(ParseError::Invalid) => return reply(400, String::new(), None, c.scheme, id),
        Err(ParseError::Unsupported) => {
            return dav_xml_error(
                403,
                "supported-calendar-component",
                "unsupported calendar component",
                &c,
                id,
            );
        }
    };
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
    if event.rrule.is_empty()
        && !event.migration.contains_key("rdate")
        && (!event.exdates.is_empty() || objects.iter().any(|item| item.recurrence_id.is_some()))
    {
        return reply(400, String::new(), None, c.scheme, id);
    }
    let Ok(existing) = crate::dav::event(tx, user, calendar, uid).await else {
        return write_failed(&r, &c, id);
    };
    if !preconditions(r.headers(), existing.as_ref()) {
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
            lock_version(tx, actor, &collection, uid, existing.as_ref()).await?;
            // The shared reducer lock order now protects both the master and
            // the UID's siblings. Never infer a cancellation from preflight.
            let locked = if let Some(event_id) = existing_id {
                let rows = tx
                    .query_contract(&crate::sql::DAV_EVENT, &[&calendar, &uid, &actor])
                    .await?;
                let current = one_result(&rows)?;
                if current["id"].as_i64() != Some(event_id) {
                    return Err(WriteError::Changed);
                }
                Some(current)
            } else {
                None
            };
            let before = Exceptions::read(tx, calendar, uid, actor, locked.as_ref()).await?;
            before.validate(locked.as_ref(), event, &patches)?;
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
            let rows = tx
                .query_contract(
                    &crate::sql::DAV_VERIFY_MASTER,
                    &[&actor, &calendar, &master, &payload],
                )
                .await?;
            let [row] = rows.as_slice() else {
                return Err(WriteError::Invalid);
            };
            if !row.try_get::<_, bool>(0).map_err(|_| crate::invalid())? {
                return Err(WriteError::Incomplete);
            }
            for (&instant, patch) in &patches {
                if before.preserved(&instant, patch) {
                    continue;
                }
                let instant = timestamp(instant).ok_or(WriteError::Invalid)?;
                let patch = patch.patch().to_string();
                let rows = tx
                    .query_contract(
                        &crate::sql::DAV_OCCURRENCE,
                        &[&actor, &calendar, &master, &instant, &patch],
                    )
                    .await?;
                check_occurrence(&one_result(&rows)?)?;
            }

            // Resolve the final version by the owned URI while the reducer's
            // lock is held. Verify skipped exclusions as well as reducer calls.
            let rows = tx
                .query_contract(&crate::sql::DAV_EVENT, &[&calendar, &uid, &actor])
                .await?;
            let saved = one_result(&rows)?;
            let after = Exceptions::read(tx, calendar, uid, actor, Some(&saved)).await?;
            if saved["id"].as_i64() != Some(master)
                || saved["rrule"].as_str().unwrap_or_default() != event.rrule
                || !before.matches_saved(&after, event, &patches)
            {
                return Err(WriteError::Invalid);
            }
            super::resource_etag(&saved)
                .ok_or_else(crate::invalid)?
                .parse::<hyper::header::HeaderValue>()
                .map_err(|_| WriteError::Invalid)
        })
        .await;
    let etag = match outcome {
        CommandOutcome::Committed(etag) => etag,
        CommandOutcome::Unknown { .. } => return crate::http::unknown_outcome(c.scheme, &id),
        CommandOutcome::RolledBack(Rejection::Body(WriteError::Changed)) => {
            return reply(changed(r.headers()), String::new(), None, c.scheme, id);
        }
        CommandOutcome::RolledBack(Rejection::Body(WriteError::Incomplete)) => {
            return reply(409, String::new(), None, c.scheme, id);
        }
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
        Ok(None) if r.headers().contains_key("if-match") => {
            return reply(412, String::new(), None, c.scheme, id);
        }
        Ok(None) => return reply(404, String::new(), None, c.scheme, id),
        Err(_) => return write_failed(&r, &c, id),
    };
    if !preconditions(r.headers(), Some(&event)) {
        return reply(412, String::new(), None, c.scheme, id);
    }
    let collection = match crate::dav::calendar(tx, user, calendar).await {
        Ok(Some(collection)) => collection,
        Ok(None) => return reply(404, String::new(), None, c.scheme, id),
        Err(_) => return write_failed(&r, &c, id),
    };
    let Some(operation) = random_operation() else {
        return status_problem(503, "service unavailable", c.scheme, &id);
    };
    let Some(event_id) = event["id"].as_i64().filter(|id| *id > 0) else {
        return write_failed(&r, &c, id);
    };
    let actor = user.user().get();
    let env = crate::user_envelope(
        user,
        setjoin_contracts::ids::OperationId(operation),
        &format!("destroy:{calendar}:{event_id}"),
    );
    let outcome = tx
        .run_user_write(user, &env, crate::deadline(), async |tx| {
            lock_version(tx, actor, &collection, uid, Some(&event)).await?;
            let rows = tx
                .query_contract(&crate::sql::DAV_DESTROY, &[&actor, &calendar, &event_id])
                .await?;
            let result = one_result(&rows)?;
            if result["destroyed"] != json!([event_id]) || result["notDestroyed"] != json!({}) {
                return Err(WriteError::Invalid);
            }
            Ok(())
        })
        .await;
    match outcome {
        CommandOutcome::Committed(()) => reply(204, String::new(), None, c.scheme, id),
        CommandOutcome::Unknown { .. } => crate::http::unknown_outcome(c.scheme, &id),
        CommandOutcome::RolledBack(Rejection::Body(WriteError::Changed)) => {
            reply(changed(r.headers()), String::new(), None, c.scheme, id)
        }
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

fn created_calendar_location(
    id: Option<i64>,
) -> Result<hyper::header::HeaderValue, StatementFailure> {
    let id = id.filter(|id| *id > 0).ok_or_else(crate::invalid)?;
    format!("/caldav/{id}/")
        .parse()
        .map_err(|_| crate::invalid())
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
                if rows.len() != 1 {
                    return Err(crate::invalid());
                }
                created_calendar_location(rows[0].try_get(0).ok())
            },
        )
        .await
    {
        CommandOutcome::Committed(location) => {
            let mut response = reply(201, String::new(), None, c.scheme, id);
            response.headers_mut().insert("location", location);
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
    use super::super::ical::{render, Attendee};
    use super::*;

    fn prepared(text: &str) -> Option<Vec<Event>> {
        parse_objects(text).ok()
    }

    fn appointment(fields: &str) -> Option<Value> {
        let text = format!("BEGIN:VEVENT\nUID:one\n{fields}\nEND:VEVENT");
        Some(object(prepared(&text)?.first()?))
    }

    #[test]
    fn mkcalendar_requires_a_positive_id_for_the_created_location() {
        for id in [None, Some(0), Some(-1)] {
            assert!(created_calendar_location(id).is_err());
        }
        assert_eq!(created_calendar_location(Some(42)).unwrap(), "/caldav/42/");
    }

    #[test]
    fn conditional_writes_keep_commas_inside_opaque_etags() {
        let mut headers = hyper::HeaderMap::new();
        headers.insert("if-match", r#""old", "a,b""#.parse().unwrap());
        assert!(etag_preconditions(&headers, Some("a,b")));
        assert!(!etag_preconditions(&headers, Some("a")));
        headers.clear();
        headers.insert("if-none-match", r#"W/"a,b", "old""#.parse().unwrap());
        assert!(!etag_preconditions(&headers, Some("a,b")));
        assert!(etag_preconditions(&headers, Some("b")));
        for invalid in [r#""unclosed, "a,b""#, r#"*, "old""#, r#""old", bare"#, ",,"] {
            headers.insert("if-none-match", invalid.parse().unwrap());
            assert!(!etag_preconditions(&headers, Some("a,b")), "{invalid}");
        }
    }

    #[test]
    fn put_and_delete_require_the_same_locked_master_and_strong_version() {
        let event = json!({"id": 42, "etag": "prior"});
        let observed = Some(&event);
        let mut headers = hyper::HeaderMap::new();
        headers.insert("if-match", "\"prior\"".parse().unwrap());
        assert!(preconditions(&headers, observed));
        assert!(!preconditions(&headers, None));
        assert_eq!(check_version(observed, Some((42, Some("prior")))), Ok(()));
        for locked in [Some((42, Some("new"))), Some((43, Some("prior"))), None] {
            assert_eq!(check_version(observed, locked), Err(WriteError::Changed));
            assert_eq!(changed(&headers), 412);
        }
        headers.insert("if-match", "W/\"prior\"".parse().unwrap());
        assert!(!preconditions(&headers, observed));
        headers.clear();
        headers.insert("if-none-match", "*".parse().unwrap());
        assert!(preconditions(&headers, None));
        assert!(!preconditions(&headers, observed));
        assert_eq!(check_version(None, None), Ok(()));
        assert_eq!(
            check_version(None, Some((42, Some("prior")))),
            Err(WriteError::Changed)
        );
        assert_eq!(changed(&headers), 412);
    }

    #[test]
    fn todo_preserves_typed_fields_without_fabricating_event_times() {
        let events = prepared(
            "BEGIN:VTODO\nUID:task\nDUE;VALUE=DATE:20261203\nSTATUS:COMPLETED\n\
             COMPLETED:20261202T132000Z\nPRIORITY:2\nPERCENT-COMPLETE:100\nEND:VTODO",
        )
        .unwrap();
        let task = object(&events[0]);
        assert_eq!(task["componentType"], "VTODO");
        assert_eq!(task["dueAt"], "2026-12-03T00:00:00Z");
        assert_eq!(task["completedAt"], "2026-12-02T13:20:00Z");
        assert_eq!(task["percentComplete"], 100);
        assert_eq!(task["priority"], 2);
        assert_eq!(task["status"], "completed");
        assert_eq!(task["isAllDay"], true);
        assert!(task["start"].is_null() && task["end"].is_null());
        for invalid in [
            "DUE:bad",
            "COMPLETED:bad",
            "PRIORITY:10",
            "PERCENT-COMPLETE:101",
        ] {
            assert!(prepared(&format!("BEGIN:VTODO\nUID:task\n{invalid}\nEND:VTODO")).is_none());
        }
    }

    #[test]
    fn rendered_event_preserves_implicit_and_explicit_ends() {
        let timed = "2026-12-01T09:00:00Z";
        for (start, end, day, expected) in [
            (timed, timed, false, None),
            (
                timed,
                "2026-12-01T10:00:00Z",
                false,
                Some("DTEND:20261201T100000Z"),
            ),
            (
                "2026-12-01T00:00:00Z",
                "2026-12-03T00:00:00Z",
                true,
                Some("DTEND;VALUE=DATE:20261203"),
            ),
        ] {
            let row = json!({"uid":"one", "start_at":start, "end_at":end, "all_day":day});
            let ics = render(&row, &[], &[]);
            assert_eq!(ics.lines().find(|l| l.starts_with("DTEND")), expected);
            let event = object(&prepared(&ics).unwrap()[0]);
            assert_eq!(event["start"], start);
            assert_eq!(event["end"], end);
            assert_eq!(event["isAllDay"], day);
        }
        assert!(appointment("DTSTART;VALUE=DATE:20261201\nDTEND;VALUE=DATE:20261201").is_none());
    }

    // RFC 5545 sections 3.1, 3.6.5 and 3.8.4.4. On March 8, 2026,
    // New York changes from UTC-5 to -4 and Los Angeles from -8 to -7.
    #[test]
    fn rendered_exceptions_keep_timed_zones_slots_and_folded_text() {
        let master = json!({
            "uid":"travel", "timezone":"America/New_York", "rrule":"FREQ=DAILY;COUNT=4",
            "start_at":"2026-03-06T14:00:00Z", "end_at":"2026-03-06T15:00:00Z",
            "exdate":["2026-03-07T14:00:00Z", "2026-03-08T13:00:00Z", "2026-03-09T13:00:00Z"]
        });
        // The first 74 bytes of SUMMARY fit before the four-byte train.
        let title = format!("{}🚆  Café, 東京; 変更", "旅".repeat(22));
        let moves = [
            (
                "2026-03-07T14:00:00Z",
                "America/Los_Angeles",
                "2026-03-08T02:00:00Z",
                "2026-03-08T03:00:00Z",
            ),
            (
                "2026-03-08T13:00:00Z",
                "America/Los_Angeles",
                "2026-03-09T01:00:00Z",
                "2026-03-09T02:00:00Z",
            ),
            (
                "2026-03-09T13:00:00Z",
                "America/New_York",
                "2026-03-09T16:00:00Z",
                "2026-03-09T17:00:00Z",
            ),
        ];
        let overrides = moves.map(|(slot, zone, start, end)| {
            let row = json!({
                "uid":"travel", "title":title, "timezone":zone,
                "recurrence_override":slot, "start_at":start, "end_at":end
            });
            (row, vec![])
        });
        let ics = render(&master, &[], &overrides);
        let (header, body) = ics.split_once("BEGIN:VEVENT\r\n").unwrap();
        assert_eq!(header.matches("BEGIN:VTIMEZONE\r\n").count(), 2);
        assert_eq!(header.matches("TZID:America/New_York\r\n").count(), 1);
        assert_eq!(header.matches("TZID:America/Los_Angeles\r\n").count(), 1);
        assert!(!body.contains("VTIMEZONE"));
        assert_eq!(body.matches("\r\n 🚆  Café").count(), 3);
        assert!(body.contains("DTSTART;TZID=America/Los_Angeles:20260307T180000\r\n"));
        assert!(body.contains("DTSTART;TZID=America/Los_Angeles:20260308T180000\r\n"));
        assert!(body.contains("DTSTART;TZID=America/New_York:20260309T120000\r\n"));
        let events = prepared(&ics).unwrap();
        assert_eq!(events.len(), 4);
        assert_eq!(object(&events[0])["timeZone"], "America/New_York");
        let patches = occurrence_patches(&events[0], &events);
        assert_eq!(patches.len(), moves.len());
        assert_eq!(events[0].exdates.len(), moves.len());
        for (index, (slot, zone, start, end)) in moves.into_iter().enumerate() {
            let original = slot.parse::<jiff::Timestamp>().unwrap().as_second();
            assert_eq!(events[0].exdates[index], original);
            assert_eq!(events[index + 1].recurrence_id, Some(original));
            let patch = patches[&original].patch();
            assert_eq!(patch["title"], title);
            assert_eq!(patch["timeZone"], zone);
            assert_eq!(patch["start"], start);
            assert_eq!(patch["end"], end);
            assert_eq!(patch["isAllDay"], false);
        }
    }

    // RFC 5545 section 3.3.5. The first New York 01:30 is EDT, the
    // second is EST. Lord Howe repeats only thirty minutes in April.
    #[test]
    fn repeated_end_times_preserve_the_instant_and_start_zone() {
        for (zone, start, end, expected) in [
            (
                "America/New_York",
                "2026-11-01T04:30:00Z",
                "2026-11-01T05:30:00Z",
                "DTEND;TZID=America/New_York:20261101T013000",
            ),
            (
                "America/New_York",
                "2026-11-01T04:30:00Z",
                "2026-11-01T06:30:00Z",
                "DTEND:20261101T063000Z",
            ),
            (
                "America/New_York",
                "2026-11-01T04:30:00Z",
                "2026-11-01T07:30:00Z",
                "DTEND;TZID=America/New_York:20261101T023000",
            ),
            (
                "Australia/Lord_Howe",
                "2026-04-04T14:00:00Z",
                "2026-04-04T15:15:00Z",
                "DTEND:20260404T151500Z",
            ),
        ] {
            let row = json!({"uid":"one", "timezone":zone, "start_at":start, "end_at":end});
            let ics = render(&row, &[], &[]);
            assert_eq!(ics.lines().find(|l| l.starts_with("DTEND")), Some(expected));
            let event = object(&prepared(&ics).unwrap()[0]);
            assert_eq!(event["timeZone"], zone);
            assert_eq!(event["start"], start);
            assert_eq!(event["end"], end);
        }
    }

    // RFC 5545 sections 3.1 and 3.2. Quoted delimiters are parameter data.
    #[test]
    fn endpoint_parameters_respect_quotes_order_and_first_values() {
        let event = appointment(
            "dtstart;X-P=\"a:;b\";tzid=\"GMT Standard Time\";TZID=UTC;\n \
             value=date-time;VALUE=DATE:20260702T110000\n\
             DTEND;VALUE=DATE-TIME;TZID=Europe/London:20260702T120000",
        )
        .unwrap();
        assert_eq!(event["timeZone"], "Europe/London");
        assert_eq!(event["start"], "2026-07-02T10:00:00Z");
        assert_eq!(event["end"], "2026-07-02T11:00:00Z");
        assert_eq!(event["isAllDay"], false);

        let day = appointment(
            "DTSTART;X-P=\"a:;b\";VALUE=\"DATE\";VALUE=DATE-TIME:20261202\n\
             DTEND;VALUE=DATE:20261203",
        )
        .unwrap();
        assert_eq!(day["start"], "2026-12-02T00:00:00Z");
        assert_eq!(day["end"], "2026-12-03T00:00:00Z");
        assert_eq!(day["isAllDay"], true);

        let events = prepared(
            "BEGIN:VCALENDAR\nBEGIN:VTIMEZONE\nBEGIN:STANDARD\n\
             DTSTART;X-BROKEN:ignored\nEND:STANDARD\nEND:VTIMEZONE\n\
             BEGIN:VEVENT\nUID:one\nDTSTART;VALUE=DATE-TIME:20261202T110000Z\n\
             BEGIN:VALARM\nDTEND;VALUE=PERIOD:ignored\nEND:VALARM\n\
             DTEND;TZID=;VALUE=DATE-TIME:20261202T120000\nEND:VEVENT\nEND:VCALENDAR",
        )
        .unwrap();
        assert_eq!(object(&events[0])["start"], "2026-12-02T11:00:00Z");
        assert_eq!(object(&events[0])["end"], "2026-12-02T12:00:00Z");
    }

    #[test]
    fn invalid_endpoint_parameters_reject_the_component() {
        for invalid in [
            "DTSTART;VALUE=DATE-TIME:20261202",
            "DTSTART;VALUE=PERIOD:20261202T110000",
            "DTSTART;=DATE-TIME:20261202T110000",
            "DTSTART;TZID=Europe/London;VALUE:20261202T110000",
            "DTSTART;TZID=\"Europe/London;VALUE=DATE-TIME:20261202T110000",
            "DTSTART;TZID=\"Europe/London;VALUE=DATE-TIME\":20261202T110000",
            "DTSTART;TZID=Europe/London;VALUE=DATE:20261202",
            "DTSTART:20261202T110000Z\nDTEND;VALUE=DATE-TIME;TZID:20261202T120000",
        ] {
            assert!(appointment(invalid).is_none(), "{invalid}");
        }
    }

    #[test]
    fn rendered_exceptions_replace_a_prior_named_zone_with_explicit_utc() {
        let master = json!({
            "uid":"trip", "component_type":"VEVENT", "rrule":"FREQ=DAILY;COUNT=2",
            "start_at":"2026-12-01T09:00:00Z", "end_at":"2026-12-01T10:00:00Z",
            "exdate":["2026-12-02T09:00:00Z"]
        });
        let slot = "2026-12-02T09:00:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .as_second();
        let before = Exceptions {
            exdates: BTreeSet::from([slot]),
            overrides: BTreeMap::from([(slot, "busy")]),
        };
        for zone in ["Asia/Kathmandu", "UTC", "", "Unknown/Zone"] {
            let moved = json!({
                "uid":"trip", "timezone":zone, "recurrence_override":"2026-12-02T09:00:00Z",
                "start_at":"2026-12-02T11:00:00Z", "end_at":"2026-12-02T12:00:00Z"
            });
            let ics = render(&master, &[], &[(moved, vec![])]);
            let events = prepared(&ics).unwrap();
            let patches = occurrence_patches(&events[0], &events);
            assert_eq!(before.validate(Some(&master), &events[0], &patches), Ok(()));
            assert!(!before.preserved(&slot, &patches[&slot]));
            let patch = patches[&slot].patch();
            assert_eq!(patch["start"], "2026-12-02T11:00:00Z");
            assert_eq!(patch["end"], "2026-12-02T12:00:00Z");
            if zone == "Asia/Kathmandu" {
                assert!(ics.contains("TZID:Asia/Kathmandu\r\n"));
                assert_eq!(patch["timeZone"], zone);
            } else {
                assert!(!ics.contains("VTIMEZONE"));
                assert!(ics.contains("DTSTART:20261202T110000Z\r\n"));
                // A missing key would retain the previous detached zone.
                assert_eq!(patch["timeZone"], "UTC");
            }
        }
    }

    #[test]
    fn detached_start_in_second_fold_keeps_original_slot_and_effective_interval() {
        let master = json!({
            "uid":"fold", "timezone":"America/New_York", "rrule":"FREQ=DAILY;COUNT=2",
            "start_at":"2026-10-31T05:30:00Z", "end_at":"2026-10-31T06:00:00Z",
            "exdate":["2026-11-01T05:30:00Z"]
        });
        let moved = json!({
            "uid":"fold", "timezone":"America/New_York",
            "recurrence_override":"2026-11-01T05:30:00Z",
            "start_at":"2026-11-01T06:30:00Z", "end_at":"2026-11-01T07:00:00Z"
        });
        let ics = render(&master, &[], &[(moved, vec![])]);
        assert!(ics.contains("DTSTART;TZID=America/New_York:20261031T013000\r\n"));
        assert!(ics.contains("DTSTART:20261101T063000Z\r\n"));
        assert!(ics.contains("RECURRENCE-ID:20261101T053000Z\r\n"));
        let events = prepared(&ics).unwrap();
        let patches = occurrence_patches(&events[0], &events);
        assert_eq!(patches.len(), 1);
        let patch = patches[&events[0].exdates[0]].patch();
        assert_eq!(patch["start"], "2026-11-01T06:30:00Z");
        assert_eq!(patch["end"], "2026-11-01T07:00:00Z");
    }

    #[test]
    fn rendered_exceptions_keep_all_day_dates_and_cancelled_slot() {
        let mut master = json!({
            "uid":"days", "all_day":true, "rrule":"FREQ=DAILY;COUNT=3",
            "start_at":"2026-12-01T00:00:00Z", "end_at":"2026-12-02T00:00:00Z",
            "exdate":["2026-12-02T00:00:00Z", "2026-12-03T00:00:00Z"]
        });
        let moved = json!({
            "uid":"days", "all_day":true, "timezone":"Asia/Kathmandu",
            "recurrence_override":"2026-12-02T00:00:00Z",
            "start_at":"2026-12-04T00:00:00Z", "end_at":"2026-12-05T00:00:00Z"
        });
        let overrides = [(moved, vec![])];
        assert!(!render(&master, &[], &overrides).contains("VTIMEZONE"));
        master["timezone"] = json!("America/New_York");
        let ics = render(&master, &[], &overrides);
        assert!(ics.contains("EXDATE;VALUE=DATE:20261202\r\n"));
        assert!(ics.contains("RECURRENCE-ID;VALUE=DATE:20261202\r\n"));
        assert!(ics.contains("DTSTART;VALUE=DATE:20261204\r\nDTEND;VALUE=DATE:20261205\r\n"));
        let events = prepared(&ics).unwrap();
        let patches = occurrence_patches(&events[0], &events);
        assert_eq!(patches.len(), 2);
        let moved = "2026-12-02T00:00:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .as_second();
        let cancelled = moved + 86_400;
        assert_eq!(events[0].exdates, [moved, cancelled]);
        let patch = patches[&moved].patch();
        assert_eq!(patch["isAllDay"], true);
        assert_eq!(patch["timeZone"], "UTC");
        assert_eq!(patch["start"], "2026-12-04T00:00:00Z");
        assert_eq!(patch["end"], "2026-12-05T00:00:00Z");
        assert_eq!(patches[&cancelled].patch(), json!({"excluded":true}));

        let id = "RECURRENCE-ID;VALUE=DATE:20261202";
        assert!(prepared(&ics.replace(id, "RECURRENCE-ID;VALUE=DATE:20261232")).is_none());
        let cancellation = ics.replace(id, &format!("{id}\r\nSTATUS:CANCELLED"));
        let events = prepared(&cancellation).unwrap();
        let patches = occurrence_patches(&events[0], &events);
        assert!(matches!(patches[&moved], Occurrence::Cancel));
        assert_eq!(patches[&moved].patch(), json!({"excluded":true}));
    }

    #[test]
    fn rendered_tasks_keep_recurrence_and_cancellation_without_due() {
        for (day, time, param, suffix) in [
            (false, "09:00:00", "", "T090000Z"),
            (true, "00:00:00", ";VALUE=DATE", ""),
        ] {
            let at = |d| format!("2026-12-{d:02}T{time}Z");
            let row = json!({
                "uid":"task", "component_type":"VTODO", "all_day":day,
                "start_at":at(1), "rdate":[at(2), at(3)], "exdate":[at(2)]
            });
            let ics = render(&row, &[], &[]);
            for (key, d) in [("DTSTART", 1), ("RDATE", 2), ("RDATE", 3), ("EXDATE", 2)] {
                assert!(
                    ics.contains(&format!("{key}{param}:202612{d:02}{suffix}\r\n")),
                    "{ics}"
                );
            }
            let events = prepared(&ics).unwrap();
            let task = object(&events[0]);
            assert_eq!(task["componentType"], "VTODO");
            assert_eq!(task["start"], at(1));
            assert_eq!(task["isAllDay"], day);
            assert!(task["dueAt"].is_null() && task["end"].is_null());
            assert_eq!(task["rdate"], row["rdate"]);
            let cancelled = at(2).parse::<jiff::Timestamp>().unwrap().as_second();
            let patches = occurrence_patches(&events[0], &events);
            assert_eq!(patches.len(), 1);
            assert!(matches!(patches[&cancelled], Occurrence::Exdate));
            assert_eq!(patches[&cancelled].patch(), json!({"excluded":true}));
        }
    }

    #[test]
    fn rendered_roster_preserves_resource_and_reply_preferences() {
        let row = json!({
            "uid":"one", "organizer_email":"boss@example.test",
            "start_at":"2026-12-01T09:00:00Z", "end_at":"2026-12-01T10:00:00Z"
        });
        let roster = [
            Attendee {
                email: "room@example.test".into(),
                role: "resource".into(),
                rsvp: false,
                ..Attendee::default()
            },
            Attendee {
                email: "dev@example.test".into(),
                role: "required".into(),
                rsvp: true,
                ..Attendee::default()
            },
        ];
        let ics = render(&row, &roster, &[]);
        let wire = ics.replace("\r\n ", "");
        assert!(wire.contains("ORGANIZER:mailto:boss@example.test\r\n"));
        assert!(wire.contains("ROLE=NON-PARTICIPANT;RSVP=FALSE:mailto:room@example.test"));
        assert!(wire.contains("ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:dev@example.test"));
        let event = object(&prepared(&ics).unwrap()[0]);
        assert_eq!(event["organizer"]["email"], "boss@example.test");
        assert_eq!(event["attendees"][0]["role"], "resource");
        assert_eq!(event["attendees"][0]["expectReply"], false);
        assert_eq!(event["attendees"][1]["expectReply"], true);
        let omitted =
            appointment("DTSTART:20261201T090000Z\nATTENDEE:mailto:dev@example.test").unwrap();
        assert_eq!(omitted["attendees"][0]["expectReply"], true);
    }

    #[test]
    fn event_end_uses_duration_or_rfc_defaults_and_rejects_bad_timing() {
        let start = "DTSTART:20261201T090000Z";
        for (fields, expected) in [
            (start, "2026-12-01T09:00:00Z"),
            ("DTSTART;VALUE=DATE:20261231", "2027-01-01T00:00:00Z"),
            (
                "DTSTART:20261201T090000Z\nDURATION:PT1H30M",
                "2026-12-01T10:30:00Z",
            ),
            (
                "DTSTART;VALUE=DATE:20261201\nDURATION:P1W",
                "2026-12-08T00:00:00Z",
            ),
        ] {
            assert_eq!(appointment(fields).unwrap()["end"], expected);
        }
        assert!(appointment("DURATION:PT1H").is_none());
        for invalid in [
            "DTEND:bad",
            "DTEND:20261201T090000Z",
            "DTEND:20261201T080000Z",
            "DTEND:20261201T100000Z\nDURATION:PT1H",
            "DURATION:P1M",
            "DURATION:-PT1H",
            "DURATION:PT0S",
            "DURATION:P99999999999999999999D",
        ] {
            assert!(
                appointment(&format!("{start}\n{invalid}")).is_none(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn mixed_case_delimiters_keep_alarm_fields_out_of_the_master() {
        let events = prepared(
            "bEgIn:vEvent\nUID:CaseSensitive\nDTSTART:20261201T090000Z\n\
             begin:vAlarm\nDURATION:PT1M\nSUMMARY:Alarm\nTRANSP:OPAQUE\nend:valarm\n\
             TRANSP:TRANSPARENT\nEnD:vevent",
        )
        .unwrap();
        let event = object(&events[0]);
        assert_eq!(event["uid"], "CaseSensitive");
        assert_eq!(event["title"], "Untitled");
        assert_eq!(event["freeBusyStatus"], "free");
        assert_eq!(event["end"], event["start"]);
    }

    #[test]
    fn transparency_and_duration_ignore_alarm_properties() {
        let fields = "DTSTART:20261201T090000Z\nTRANSP:trans\n parent\n\
                      BEGIN:VALARM\nDURATION:PT1M\nTRANSP:OPAQUE\nEND:VALARM";
        let event = appointment(fields).unwrap();
        assert_eq!(event["freeBusyStatus"], "free");
        assert_eq!(event["end"], event["start"]);
        let opaque = appointment("DTSTART:20261201T090000Z\nTRANSP:OPAQUE").unwrap();
        assert_eq!(opaque["freeBusyStatus"], "busy");
        assert!(appointment("DTSTART:20261201T090000Z\nTRANSP:unknown").is_none());
    }

    #[test]
    fn detached_transparency_preserves_omission_and_checks_the_saved_slot() {
        // RFC 5545 section 3.8.2.7. A detached VEVENT may have its own TRANSP.
        for (master, field, prior, sent, expected) in [
            ("OPAQUE", "TRANSP:TRANSPARENT", None, Some("free"), "free"),
            (
                "TRANSPARENT",
                "TRANSP:OPAQUE",
                Some("free"),
                Some("busy"),
                "busy",
            ),
            ("TRANSPARENT", "", None, None, "free"),
            ("OPAQUE", "", Some("free"), None, "free"),
        ] {
            let events = prepared(&format!(
                "BEGIN:VEVENT\nUID:one\nDTSTART:20260701T090000Z\nDURATION:PT1H\n\
                 TRANSP:{master}\nRRULE:FREQ=DAILY;COUNT=2\nEND:VEVENT\n\
                 BEGIN:VEVENT\nUID:one\nRECURRENCE-ID:20260702T090000Z\n\
                 DTSTART:20260702T100000Z\nDURATION:PT1H\n{field}\nEND:VEVENT"
            ))
            .unwrap();
            let slot = events[1].recurrence_id.unwrap();
            let patches = occurrence_patches(&events[0], &events);
            let patch = patches[&slot].patch();
            assert_eq!(patch.get("freeBusyStatus"), sent.map(|v| json!(v)).as_ref());
            let mut before = Exceptions::default();
            if let Some(status) = prior {
                before.overrides.insert(slot, status);
            }
            let mut saved = Exceptions {
                exdates: BTreeSet::from([slot]),
                overrides: BTreeMap::from([(slot, expected)]),
            };
            assert!(before.matches_saved(&saved, &events[0], &patches));
            let wrong = if expected == "free" { "busy" } else { "free" };
            saved.overrides.insert(slot, wrong);
            assert!(!before.matches_saved(&saved, &events[0], &patches));
        }
    }

    #[test]
    fn cancelled_detached_instances_never_replace_exclusions_with_moves() {
        let events = prepared(
            "BEGIN:VEVENT\nUID:one\nDTSTART:20261201T090000Z\nDURATION:PT1H\n\
             RRULE:FREQ=DAILY;COUNT=3\nEXDATE:20261202T090000Z\nEND:VEVENT\n\
             BEGIN:VEVENT\nUID:one\nRECURRENCE-ID:20261202T090000Z\nSTATUS:CANCELLED\n\
             DTSTART:20261202T110000Z\nDTEND:20261202T120000Z\nEND:VEVENT\n\
             BEGIN:VEVENT\nUID:one\nRECURRENCE-ID:20261203T090000Z\nSTATUS:CANCELLED\nEND:VEVENT",
        )
        .unwrap();
        let patches = occurrence_patches(&events[0], &events);
        assert_eq!(patches.len(), 2);
        for patch in patches.values() {
            assert!(matches!(patch, Occurrence::Cancel));
            assert_eq!(patch.patch(), json!({"excluded": true}));
        }
    }

    #[test]
    fn rdate_lists_accumulate_without_rrule_and_reject_partial_parse() {
        let start = "DTSTART:20261201T090000Z";
        let event = appointment(&format!(
            "{start}\nRDATE:20261202T090000Z,20261203T090000Z\nRDATE:20261205T090000Z"
        ))
        .unwrap();
        assert_eq!(
            event["rdate"],
            json!([
                "2026-12-02T09:00:00Z",
                "2026-12-03T09:00:00Z",
                "2026-12-05T09:00:00Z"
            ])
        );
        assert!(appointment(&format!("{start}\nRDATE:20261202T090000Z,bad")).is_none());
        assert!(appointment(&format!("{start}\nRDATE:bad\nRDATE:20261202T090000Z")).is_none());
        let events = prepared(
            "BEGIN:VEVENT\nUID:one\nDTSTART:20261201T090000Z\nRDATE:20261202T090000Z\n\
             EXDATE:20261202T090000Z\nEND:VEVENT",
        )
        .unwrap();
        let event = &events[0];
        assert_eq!(
            occurrence_patches(event, &events)[&event.exdates[0]].patch(),
            json!({"excluded": true})
        );
    }

    #[test]
    fn rdate_limit_applies_to_the_complete_resource() {
        let dates = (0..MAX_RDATES - 1)
            .map(|s| format!("20261202T{:02}{:02}{:02}Z", s / 3600, s / 60 % 60, s % 60))
            .collect::<Vec<_>>()
            .join(",");
        let fields = format!("DTSTART:20261201T090000Z\nRDATE:{dates}\nRDATE:20261203T090000Z");
        let event = appointment(&fields).unwrap();
        assert_eq!(event["rdate"].as_array().unwrap().len(), MAX_RDATES);
        assert!(appointment(&format!("{fields},20261204T090000Z")).is_none());
    }

    #[test]
    fn rdate_only_event_accepts_cancellation_but_cannot_hide_a_move() {
        let body = "BEGIN:VEVENT\nUID:one\nDTSTART:20261201T090000Z\nDURATION:PT1H\n\
            RDATE:20261202T090000Z\nEND:VEVENT\n\
            BEGIN:VEVENT\nUID:one\nRECURRENCE-ID:20261202T090000Z\nSTATUS:CANCELLED\nEND:VEVENT";
        let events = prepared(body).unwrap();
        let cancel = occurrence_patches(&events[0], &events);
        let before = Exceptions::default();
        assert_eq!(cancel.len(), 1);
        assert!(matches!(cancel.values().next(), Some(Occurrence::Cancel)));
        assert_eq!(before.validate(None, &events[0], &cancel), Ok(()));

        let moved = prepared(&body.replace(
            "STATUS:CANCELLED",
            "DTSTART:20261202T110000Z\nDURATION:PT1H",
        ))
        .unwrap();
        let patches = occurrence_patches(&moved[0], &moved);
        assert_eq!(
            before.validate(None, &moved[0], &patches),
            Err(WriteError::Incomplete)
        );
    }

    #[test]
    fn put_projects_the_complete_roster_including_removal() {
        let start = "DTSTART:20261201T090000Z";
        let event = appointment(&format!(
            "{start}\nATTENDEE;PARTSTAT=ACCEPTED;RSVP=FALSE:mailto:guest@example.test"
        ))
        .unwrap();
        assert_eq!(
            event["attendees"],
            json!([{"email":"guest@example.test","name":"","role":"required",
                    "participationStatus":"accepted","expectReply":false}])
        );
        assert_eq!(appointment(start).unwrap()["attendees"], json!([]));
    }

    #[test]
    fn omitted_move_or_cancellation_is_not_a_delete_patch() {
        let mut master = setjoin_calendar_format::Event {
            component: "VEVENT".into(),
            rrule: "FREQ=WEEKLY;COUNT=3".into(),
            ..Default::default()
        };
        let second = 7 * 86_400;
        let stored = json!({"component_type":"VEVENT", "rrule":master.rrule,
                            "exdate": ["1970-01-08T01:00:00+01:00"]});
        let mut before = Exceptions {
            exdates: exdates(&stored).unwrap(),
            overrides: BTreeMap::new(),
        };
        let replacement = occurrence_patches(&master, &[]);
        assert!(replacement.is_empty());
        assert_eq!(
            before.validate(Some(&stored), &master, &replacement),
            Err(WriteError::Incomplete)
        );

        master.exdates.push(second);
        let cancellation = occurrence_patches(&master, &[]);
        assert_eq!(cancellation[&second].patch(), json!({"excluded": true}));
        assert!(before.preserved(&second, &cancellation[&second]));
        assert_eq!(
            before.validate(Some(&stored), &master, &cancellation),
            Ok(())
        );
        before.overrides.insert(second, "busy");
        assert!(!before.preserved(&second, &cancellation[&second]));
        assert_eq!(
            before.validate(Some(&stored), &master, &cancellation),
            Err(WriteError::Incomplete)
        );

        let moved = [Event {
            recurrence_id: Some(second),
            start: Some(second + 3600),
            end: Some(second + 7200),
            ..Default::default()
        }];
        let patches = occurrence_patches(&master, &moved);
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[&second].patch()["start"], "1970-01-08T01:00:00Z");
        assert!(patches[&second].patch().get("excluded").is_none());
        assert_eq!(before.validate(Some(&stored), &master, &patches), Ok(()));
        assert!(before.matches_saved(&before, &master, &patches));
        // A detached row imported without a backing EXDATE can stay
        // unchanged. Losing that row would restore the original occurrence.
        master.exdates.clear();
        before.exdates.clear();
        assert!(before.matches_saved(&before, &master, &patches));
        assert!(!before.matches_saved(&Exceptions::default(), &master, &patches));
        assert!(exdates(&json!({"exdate": ["infinity"]})).is_err());
    }

    #[test]
    fn saved_exceptions_require_both_preserved_and_new_exclusions() {
        let master = Event {
            component: "VEVENT".into(),
            rrule: "FREQ=DAILY;COUNT=3".into(),
            start: Some(0),
            end: Some(3600),
            exdates: vec![86_400, 172_800],
            ..Default::default()
        };
        let patches = occurrence_patches(&master, &[]);
        let before = Exceptions {
            exdates: BTreeSet::from([86_400]),
            ..Default::default()
        };
        assert!(before.preserved(&86_400, &patches[&86_400]));
        assert!(!before.preserved(&172_800, &patches[&172_800]));
        let mut saved = Exceptions::default();
        for slots in [
            vec![],
            vec![86_400],
            vec![172_800],
            vec![0, 86_400, 172_800],
        ] {
            saved.exdates = slots.into_iter().collect();
            assert!(!before.matches_saved(&saved, &master, &patches));
        }
        saved.exdates = BTreeSet::from([86_400, 172_800]);
        assert!(before.matches_saved(&saved, &master, &patches));
        saved.overrides.insert(86_400, "busy");
        assert!(!before.matches_saved(&saved, &master, &patches));
    }

    #[test]
    fn master_requires_the_requested_item_and_no_rejections() {
        let created = json!({"created": {"k1": "42"}, "notCreated": {}});
        assert_eq!(master_id(&created, None), Ok(42));
        assert!(master_id(&created, Some(42)).is_err());
        let extra = json!({"created": {"k1": "42", "k2": "43"}, "notCreated": {}});
        assert!(master_id(&extra, None).is_err());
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
