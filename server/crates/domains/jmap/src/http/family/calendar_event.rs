//! #369 CalendarEvent/* (frozen Go calendar.go:103-900, calendar_a3.go, calendar_import.go).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::{value::RawValue, Value};

use super::args::{decode, Kind};
use super::seam::{
    self, ics, not_found, parse_id_list, query, read, read_rows, read_sql, rsvp_on_behalf,
    send_imip, since_state, write, write_sql, Object, ScopedQuery, Type,
};
use super::{compact_json, parse_id, Answer, Cx, Gate, Handled, Method, MethodError, Reply};

const CAPABILITY: &str = "urn:ietf:params:jmap:calendars";
const MAX_IMPORT_ICS_BYTES: usize = 1 << 20;
const MAX_IMPORT_EVENTS: usize = 1000;

pub(super) const METHODS: &[Method] = &[
    Method {
        name: "CalendarEvent/get",
        capability: CAPABILITY,
        app: "calendar",
        gate: Gate::Personal,
        account: true,
        mutator: false,
        state: false,
        run: get,
    },
    Method {
        name: "CalendarEvent/query",
        capability: CAPABILITY,
        app: "calendar",
        gate: Gate::Personal,
        account: true,
        mutator: false,
        state: false,
        run: query_events,
    },
    Method {
        name: "CalendarEvent/changes",
        capability: CAPABILITY,
        app: "calendar",
        gate: Gate::Personal,
        account: true,
        mutator: false,
        state: true,
        run: changes,
    },
    Method {
        name: "CalendarEvent/set",
        capability: CAPABILITY,
        app: "calendar",
        gate: Gate::Personal,
        account: true,
        mutator: true,
        state: false,
        run: set,
    },
    Method {
        name: "CalendarEvent/import",
        capability: CAPABILITY,
        app: "calendar",
        gate: Gate::Personal,
        account: true,
        mutator: true,
        state: false,
        run: import_ics,
    },
    Method {
        name: "CalendarEvent/freeBusy",
        capability: CAPABILITY,
        app: "calendar",
        gate: Gate::Personal,
        account: true,
        mutator: false,
        state: false,
        run: free_busy,
    },
    Method {
        name: "CalendarEvent/queryAvailability",
        capability: CAPABILITY,
        app: "calendar",
        gate: Gate::Personal,
        account: true,
        mutator: false,
        state: false,
        run: query_availability,
    },
    Method {
        name: "CalendarEvent/queryFreeSlots",
        capability: CAPABILITY,
        app: "calendar",
        gate: Gate::Personal,
        account: true,
        mutator: false,
        state: false,
        run: query_free_slots,
    },
    Method {
        name: "CalendarEvent/rsvp",
        capability: CAPABILITY,
        app: "calendar",
        gate: Gate::Personal,
        account: true,
        mutator: true,
        state: false,
        run: rsvp,
    },
    Method {
        name: "CalendarEvent/counter",
        capability: CAPABILITY,
        app: "calendar",
        gate: Gate::Personal,
        account: true,
        mutator: false,
        state: false,
        run: counter,
    },
    Method {
        name: "CalendarEvent/getShared",
        capability: CAPABILITY,
        app: "calendar",
        gate: Gate::Personal,
        account: true,
        mutator: false,
        state: false,
        run: get_shared,
    },
    Method {
        name: "CalendarEvent/setOccurrence",
        capability: CAPABILITY,
        app: "calendar",
        gate: Gate::Personal,
        account: true,
        mutator: true,
        state: false,
        run: set_occurrence,
    },
    Method {
        name: "CalendarEvent/resourceList",
        capability: CAPABILITY,
        app: "calendar",
        gate: Gate::Personal,
        account: true,
        mutator: false,
        state: false,
        run: resource_list,
    },
    Method {
        name: "CalendarEvent/sendUpdate",
        capability: CAPABILITY,
        app: "calendar",
        gate: Gate::Personal,
        account: true,
        mutator: true,
        state: false,
        run: send_update,
    },
];

fn invalid_arg_id(field: &str) -> MethodError {
    let mut detail = String::from("invalid ");
    detail.push_str(field);
    MethodError::new("invalidArguments", &detail)
}

fn parse_arg(value: &str, field: &str) -> Result<i64, MethodError> {
    parse_id(value).ok_or_else(|| invalid_arg_id(field))
}

fn non_null_raw(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|s| !s.is_empty() && *s != "null")
}

fn get<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = decode(
            cx.args(),
            &[
                ("accountId", Kind::Str),
                ("ids", Kind::Strings),
                ("properties", Kind::Strings),
            ],
        )?;
        let scope = seam::resolve(cx, args.str("accountId")).await?;
        let (pg_ids, bad) = match args.strings("ids") {
            Some(ids) => parse_id_list(ids),
            None => (None, Vec::new()),
        };
        let raw = read(
            cx,
            &scope,
            read_sql!(FAMILY_JMAP_CALENDAR_EVENT_GET),
            &[(&pg_ids, Type::INT8_ARRAY)],
        )
        .await?;
        let out = if bad.is_empty() {
            raw
        } else {
            not_found(&raw, &bad)
        };
        Ok(Answer {
            name: cx.method().name,
            args: out,
        })
    })
}

fn query_events<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = decode(
            cx.args(),
            &[
                ("accountId", Kind::Str),
                ("filter", Kind::Raw),
                ("sort", Kind::Raw),
                ("position", Kind::Int),
                ("limit", Kind::Int),
            ],
        )?;
        let scope = seam::resolve(cx, args.str("accountId")).await?;
        let filter = non_null_raw(args.raw("filter"));
        let sort = non_null_raw(args.raw("sort"));
        let position = i32::try_from(args.int("position"))
            .map_err(|_| MethodError::new("invalidArguments", "invalid arguments"))?;
        let raw_limit = args.int("limit");
        let limit = if raw_limit <= 0 || raw_limit > 256 {
            50i32
        } else {
            raw_limit as i32
        };
        let out = read(
            cx,
            &scope,
            read_sql!(FAMILY_JMAP_CALENDAR_EVENT_QUERY),
            &[
                (&filter, Type::TEXT),
                (&sort, Type::TEXT),
                (&position, Type::INT4),
                (&limit, Type::INT4),
            ],
        )
        .await?;
        Ok(Answer {
            name: cx.method().name,
            args: out,
        })
    })
}

fn changes<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = decode(
            cx.args(),
            &[("accountId", Kind::Str), ("sinceState", Kind::Str)],
        )?;
        let scope = seam::resolve(cx, args.str("accountId")).await?;
        let since = args.str("sinceState");
        since_state(since)?;
        let out = read(
            cx,
            &scope,
            read_sql!(FAMILY_JMAP_CALENDAR_EVENT_CHANGES),
            &[(&since, Type::TEXT)],
        )
        .await?;
        Ok(Answer {
            name: cx.method().name,
            args: out,
        })
    })
}

fn is_json_object_raw(raw: Option<&str>) -> Option<&str> {
    let text = non_null_raw(raw)?;
    text.starts_with('{').then_some(text)
}

fn set<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = decode(
            cx.args(),
            &[
                ("accountId", Kind::Str),
                ("create", Kind::Raw),
                ("update", Kind::Raw),
                ("destroy", Kind::Strings),
            ],
        )?;
        let scope = seam::resolve(cx, args.str("accountId")).await?;
        let create_raw = is_json_object_raw(args.raw("create"));
        let update_raw = is_json_object_raw(args.raw("update"));
        let destroy_ids = args.strings("destroy").filter(|ids| !ids.is_empty());

        let mut create_out = None;
        if let Some(creates) = create_raw {
            let raw = write(
                cx,
                &scope,
                write_sql!(FAMILY_JMAP_CALENDAR_EVENT_SET_CREATE),
                &[(&cx.email(), Type::TEXT), (&creates, Type::TEXT)],
            )
            .await?;
            create_out = Some(finalize_create(cx, &scope, creates, &raw).await);
        }

        let mut update_out = None;
        if let Some(updates) = update_raw {
            let raw = write(
                cx,
                &scope,
                write_sql!(FAMILY_JMAP_CALENDAR_EVENT_SET_UPDATE),
                &[(&updates, Type::TEXT)],
            )
            .await?;
            update_out = Some(raw);
        }

        let mut destroy_out = None;
        if let Some(ids) = destroy_ids {
            let (pg_ids, bad) = parse_id_list(ids);
            let raw = write(
                cx,
                &scope,
                write_sql!(FAMILY_JMAP_CALENDAR_EVENT_SET_DESTROY),
                &[(&pg_ids, Type::INT8_ARRAY)],
            )
            .await?;
            destroy_out = Some(if bad.is_empty() {
                raw
            } else {
                add_not_destroyed(&raw, &bad)
            });
        }

        let merged = merge_set_results(
            create_out.as_deref(),
            update_out.as_deref(),
            destroy_out.as_deref(),
        );
        Ok(Answer {
            name: cx.method().name,
            args: merged,
        })
    })
}

async fn finalize_create(cx: &Cx<'_>, scope: &seam::Scope, creates_raw: &str, raw: &str) -> String {
    let Ok(mut resp_obj) = serde_json::from_str::<BTreeMap<String, Value>>(raw) else {
        return raw.to_owned();
    };
    let Some(created_obj) = resp_obj.get("created").and_then(Value::as_object) else {
        return raw.to_owned();
    };

    let mut id_to_client: BTreeMap<String, String> = BTreeMap::new();
    let mut event_ids: Vec<i64> = Vec::new();
    for (client_key, val) in created_obj {
        if let Some(id_str) = val.as_str() {
            if let Some(id_num) = parse_id(id_str) {
                id_to_client.insert(id_str.to_owned(), client_key.clone());
                event_ids.push(id_num);
            }
        }
    }
    if event_ids.is_empty() {
        return raw.to_owned();
    }

    if let Ok(bookings_raw) = write(
        cx,
        scope,
        write_sql!(FAMILY_CALENDAR_FINALIZE_CREATE_BOOKINGS),
        &[(&event_ids, Type::INT8_ARRAY)],
    )
    .await
    {
        if let Some(remapped) = merge_resource_bookings(&bookings_raw, &id_to_client) {
            resp_obj.insert("resourceBookings".to_owned(), remapped);
        }
    }

    let org_email = extract_delegated_from(creates_raw).unwrap_or_else(|| cx.email().to_owned());
    if let Ok(invite_rows) = read_rows(
        cx,
        scope,
        read_sql!(FAMILY_CALENDAR_FINALIZE_CREATE_INVITES),
        &[
            (&event_ids, Type::INT8_ARRAY),
            (&org_email, Type::TEXT),
            (&"", Type::TEXT),
        ],
    )
    .await
    {
        for payload in invite_rows {
            send_invite_from_payload(cx, &payload);
        }
    }

    serde_json::to_string(&resp_obj).unwrap_or_else(|_| raw.to_owned())
}

fn merge_resource_bookings(
    bookings_raw: &str,
    id_to_client: &BTreeMap<String, String>,
) -> Option<Value> {
    let parsed = serde_json::from_str::<BTreeMap<String, Value>>(bookings_raw).ok()?;
    let mut remapped = serde_json::Map::new();
    for (event_id, booking) in parsed {
        let key = id_to_client.get(&event_id).cloned().unwrap_or(event_id);
        remapped.insert(key, booking);
    }
    (!remapped.is_empty()).then_some(Value::Object(remapped))
}

fn extract_delegated_from(creates_raw: &str) -> Option<String> {
    let parsed = serde_json::from_str::<BTreeMap<String, Value>>(creates_raw).ok()?;
    for val in parsed.values() {
        if let Some(email) = val
            .get("delegatedFrom")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            return Some(email.to_owned());
        }
    }
    None
}

fn add_not_destroyed(raw: &str, bad: &[String]) -> String {
    let Ok(mut obj) = serde_json::from_str::<BTreeMap<String, Value>>(raw) else {
        return raw.to_owned();
    };
    let mut err_map = obj
        .get("notDestroyed")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for id in bad {
        let mut entry = serde_json::Map::new();
        entry.insert("type".to_owned(), Value::String("notFound".to_owned()));
        err_map.insert(id.clone(), Value::Object(entry));
    }
    obj.insert("notDestroyed".to_owned(), Value::Object(err_map));
    serde_json::to_string(&obj).unwrap_or_else(|_| raw.to_owned())
}

fn merge_set_results(create: Option<&str>, update: Option<&str>, destroy: Option<&str>) -> String {
    let parts: Vec<&str> = [create, update, destroy].into_iter().flatten().collect();
    if parts.is_empty() {
        return "{}".to_owned();
    }
    let mut merged: BTreeMap<String, Box<RawValue>> = BTreeMap::new();
    for part in parts {
        let Ok(obj) = serde_json::from_str::<BTreeMap<String, Box<RawValue>>>(part) else {
            continue;
        };
        for (k, v) in obj {
            merged.insert(k, v);
        }
    }
    let mut out = String::from("{");
    for (i, (k, v)) in merged.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let Ok(encoded_key) = serde_json::to_string(k) else {
            continue;
        };
        out.push_str(&encoded_key);
        out.push(':');
        out.push_str(v.get());
    }
    out.push('}');
    compact_json(&out).unwrap_or(out)
}

fn import_ics<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = decode(
            cx.args(),
            &[
                ("accountId", Kind::Str),
                ("calendarId", Kind::Str),
                ("ics", Kind::Str),
                ("strategy", Kind::Str),
            ],
        )?;
        let ics_data = args.str("ics");
        if ics_data.is_empty() {
            return Err(MethodError::new("invalidArguments", "ics is required"));
        }
        if ics_data.len() > MAX_IMPORT_ICS_BYTES {
            return Err(MethodError::new("invalidArguments", "ics file too large"));
        }
        let scope = seam::resolve(cx, args.str("accountId")).await?;
        let cal_id = parse_arg(args.str("calendarId"), "calendarId")?;

        let components = ics::split_components(ics_data);
        let mut events = Vec::new();
        let mut parse_errors = Vec::new();
        for comp in components {
            match ics::parse_component(&comp) {
                Ok(ev) => events.push(ev),
                Err(err) => {
                    let mut msg = String::from("parse error: ");
                    msg.push_str(err);
                    parse_errors.push(msg);
                }
            }
        }
        if events.len() > MAX_IMPORT_EVENTS {
            return Err(MethodError::new(
                "invalidArguments",
                "too many events in ics file",
            ));
        }

        let events_json = ics::events_to_json(&events);
        let strategy = match args.str("strategy") {
            "" => "skip",
            s => s,
        };
        let raw = write(
            cx,
            &scope,
            write_sql!(FAMILY_CALENDAR_IMPORT_ICS),
            &[
                (&cx.email(), Type::TEXT),
                (&cal_id, Type::INT8),
                (&events_json, Type::TEXT),
                (&strategy, Type::TEXT),
            ],
        )
        .await?;

        let out = if parse_errors.is_empty() {
            raw
        } else {
            attach_parse_errors(&raw, &parse_errors)
        };
        Ok(Answer {
            name: cx.method().name,
            args: out,
        })
    })
}

fn attach_parse_errors(raw: &str, parse_errors: &[String]) -> String {
    let Ok(mut obj) = serde_json::from_str::<BTreeMap<String, Value>>(raw) else {
        return raw.to_owned();
    };
    obj.insert(
        "parseErrors".to_owned(),
        Value::Array(
            parse_errors
                .iter()
                .map(|s| Value::String(s.clone()))
                .collect(),
        ),
    );
    serde_json::to_string(&obj).unwrap_or_else(|_| raw.to_owned())
}

fn parse_user_ids(ids: &[String]) -> Result<Vec<i64>, MethodError> {
    let mut parsed = Vec::with_capacity(ids.len());
    for (idx, id) in ids.iter().enumerate() {
        let Some(v) = parse_id(id) else {
            let mut detail = String::new();
            let _ = write!(&mut detail, "invalid userIds[{idx}]");
            return Err(MethodError::new("invalidArguments", &detail));
        };
        parsed.push(v);
    }
    Ok(parsed)
}

fn free_busy<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = decode(
            cx.args(),
            &[
                ("accountId", Kind::Str),
                ("userIds", Kind::Strings),
                ("start", Kind::Str),
                ("end", Kind::Str),
            ],
        )?;
        let scope = seam::resolve(cx, args.str("accountId")).await?;
        let user_ids = match args.strings("userIds") {
            Some(ids) if !ids.is_empty() => Some(parse_user_ids(ids)?),
            _ => None,
        };
        let start = args.str("start");
        let end = args.str("end");
        let out = read(
            cx,
            &scope,
            read_sql!(FAMILY_CALENDAR_FREE_BUSY),
            &[
                (&user_ids, Type::INT8_ARRAY),
                (&start, Type::TEXT),
                (&end, Type::TEXT),
            ],
        )
        .await?;
        Ok(Answer {
            name: cx.method().name,
            args: out,
        })
    })
}

// Availability is a separate personal read keyed by directory user IDs.
// The mailbox free/busy routes use ordered results with null intervals for unknowns.
const MINUTE_US: i64 = 60_000_000;
const SLOT_STRIDE_US: i64 = 15 * MINUTE_US;
const MAX_SLOTS: usize = 20;

fn invalid_availability() -> MethodError {
    MethodError::new("invalidArguments", "Invalid availability request")
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Period {
    start: i64,
    end: i64,
}

impl Period {
    fn parse(start: &str, end: &str) -> Option<Self> {
        let start = seam::availability_micros(start)?;
        let end = seam::availability_micros(end)?;
        (start < end).then_some(Self { start, end })
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
struct RequestedWindow {
    start: String,
    end: String,
}

struct AvailabilityQuery {
    account: String,
    people: Vec<Option<i64>>,
    windows: Vec<Period>,
    windows_json: String,
    minutes: i32,
    zone: String,
}

impl AvailabilityQuery {
    fn decode(raw: &str) -> Result<Self, MethodError> {
        let args = decode(
            raw,
            &[
                ("accountId", Kind::Str),
                ("personIds", Kind::Raw),
                ("windows", Kind::Raw),
                ("durationMinutes", Kind::Int),
                ("timeZone", Kind::Str),
            ],
        )
        .map_err(|_| invalid_availability())?;
        let minutes = match args.int("durationMinutes") {
            n @ (15 | 30 | 45 | 60 | 90) => n as i32,
            _ => return Err(invalid_availability()),
        };
        // PostgreSQL verifies membership in its actual time zone catalog.
        let zone = args.str("timeZone");
        if zone.len() > 128
            || zone.split('/').any(|part| {
                part.is_empty()
                    || !part
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'+'))
            })
        {
            return Err(invalid_availability());
        }
        let roster: Vec<Option<String>> =
            serde_json::from_str(args.raw("personIds").ok_or_else(invalid_availability)?)
                .map_err(|_| invalid_availability())?;
        if roster.len() > 32 {
            return Err(invalid_availability());
        }
        let mut people = Vec::with_capacity(roster.len());
        for entry in roster {
            let Some(text) = entry else {
                people.push(None);
                continue;
            };
            let id = text.parse::<i64>().map_err(|_| invalid_availability())?;
            if id <= 0 || id.to_string() != text || people.contains(&Some(id)) {
                return Err(invalid_availability());
            }
            people.push(Some(id));
        }
        let requested: Vec<Object<RequestedWindow>> =
            serde_json::from_str(args.raw("windows").ok_or_else(invalid_availability)?)
                .map_err(|_| invalid_availability())?;
        if !(1..=7).contains(&requested.len()) {
            return Err(invalid_availability());
        }
        let requested: Vec<_> = requested.into_iter().map(|Object(w)| w).collect();
        let mut windows: Vec<Period> = Vec::with_capacity(requested.len());
        for w in &requested {
            let span = Period::parse(&w.start, &w.end).ok_or_else(invalid_availability)?;
            if span.start % MINUTE_US != 0
                || span.end % MINUTE_US != 0
                || span.end - span.start > 26 * 60 * MINUTE_US
                || windows
                    .last()
                    .is_some_and(|previous| span.start < previous.end)
                || windows
                    .first()
                    .is_some_and(|first| span.end - first.start > 8 * 24 * 60 * MINUTE_US)
            {
                return Err(invalid_availability());
            }
            windows.push(span);
        }
        // Re-encode only the two validated fields. Unknown JMAP extensions do
        // not become inputs to the privileged calendar projection.
        let windows_json =
            serde_json::to_string(&requested).map_err(|_| MethodError::server_fail())?;
        Ok(Self {
            account: args.str("accountId").to_owned(),
            people,
            windows,
            windows_json,
            minutes,
            zone: zone.to_owned(),
        })
    }

    fn verify(&self, mailbox: i64, raw: &str) -> Result<(), MethodError> {
        let Object(result): Object<AvailabilityResult> =
            seam::parse_json(raw.as_bytes()).map_err(|_| MethodError::server_fail())?;
        if result.account_id != mailbox.to_string()
            || result.duration_minutes != self.minutes
            || result.windows.is_empty()
            || result.windows.len() > self.windows.len()
            || result.slots.len() > MAX_SLOTS
        {
            return Err(MethodError::server_fail());
        }
        let mut eligible = BTreeMap::new();
        for (index, Object(window)) in result.windows.iter().enumerate() {
            if eligible.len() >= MAX_SLOTS
                || Period::parse(&window.start, &window.end).as_ref() != Some(&self.windows[index])
                || window.people.len() != self.people.len() + 1
            {
                return Err(MethodError::server_fail());
            }
            self.check_coverage(index, window, &mut eligible)?;
        }
        if (eligible.len() < MAX_SLOTS && result.windows.len() != self.windows.len())
            || result.slots.len() != eligible.len().min(MAX_SLOTS)
        {
            return Err(MethodError::server_fail());
        }
        let mut previous = None;
        for Object(slot) in result.slots {
            let span =
                Period::parse(&slot.start, &slot.end).ok_or_else(MethodError::server_fail)?;
            if slot.conflict_count != 0
                || !slot.score.is_finite()
                || span.end - span.start != i64::from(self.minutes) * MINUTE_US
                || eligible.remove(&(slot.window_index, span.start))
                    != Some(slot.contiguous_free_minutes)
                || previous.is_some_and(|(score, at)| {
                    slot.score > score || (slot.score == score && span.start <= at)
                })
            {
                return Err(MethodError::server_fail());
            }
            previous = Some((slot.score, span.start));
        }
        Ok(())
    }

    // Validate the receipt's own coverage. The reducer alone authorizes the
    // reads, expands events and scores slots. No extra database reads here.
    fn check_coverage(
        &self,
        index: usize,
        window: &CheckedWindow,
        eligible: &mut BTreeMap<(usize, i64), i64>,
    ) -> Result<(), MethodError> {
        let bounds = &self.windows[index];
        let mut complete = true;
        let mut blocked = Vec::new();
        for (ordinal, Object(row)) in window.people.iter().enumerate() {
            match row {
                PersonCoverage::Unknown { index } if *index == ordinal => complete = false,
                PersonCoverage::Known { index, busy } if *index == ordinal => {
                    if busy.len() > 256 || (ordinal > 0 && self.people[ordinal - 1].is_none()) {
                        return Err(MethodError::server_fail());
                    }
                    let mut previous_end = None;
                    for Object(range) in busy {
                        let span = Period::parse(&range.start, &range.end)
                            .ok_or_else(MethodError::server_fail)?;
                        if span.start < bounds.start
                            || span.end > bounds.end
                            || previous_end.is_some_and(|prior| span.start <= prior)
                        {
                            return Err(MethodError::server_fail());
                        }
                        previous_end = Some(span.end);
                        blocked.push(span);
                    }
                }
                _ => return Err(MethodError::server_fail()),
            }
        }
        if !complete {
            return Ok(());
        }

        // A terminal boundary closes the last gap. Merge the individual
        // people's overlaps when checking a slot's contiguous free minutes.
        blocked.sort_unstable();
        let mut left = bounds.start;
        for busy in blocked.into_iter().chain([Period {
            start: bounds.end,
            end: bounds.end,
        }]) {
            let mut start = left + (bounds.start - left).rem_euclid(SLOT_STRIDE_US);
            while start + i64::from(self.minutes) * MINUTE_US <= busy.start {
                eligible.insert((index, start), (busy.start - left) / MINUTE_US);
                start += SLOT_STRIDE_US;
            }
            left = left.max(busy.end);
        }
        Ok(())
    }
}

// Every object in the result has a closed schema. In particular an unknown
// row may contain neither busy spans nor a reason for withholding the data.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AvailabilityResult {
    account_id: String,
    duration_minutes: i32,
    windows: Vec<Object<CheckedWindow>>,
    slots: Vec<Object<AvailableSlot>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckedWindow {
    start: String,
    end: String,
    people: Vec<Object<PersonCoverage>>,
}

#[derive(serde::Deserialize)]
#[serde(tag = "state", rename_all = "lowercase", deny_unknown_fields)]
enum PersonCoverage {
    Known {
        index: usize,
        busy: Vec<Object<BusySpan>>,
    },
    Unknown {
        index: usize,
    },
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BusySpan {
    start: String,
    end: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AvailableSlot {
    window_index: usize,
    start: String,
    end: String,
    score: f64,
    contiguous_free_minutes: i64,
    conflict_count: i32,
}

fn query_availability<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let request = AvailabilityQuery::decode(cx.args())?;
        let scope = seam::resolve(cx, &request.account).await?;
        let raw = read(
            cx,
            &scope,
            read_sql!(FAMILY_CALENDAR_QUERY_AVAILABILITY),
            &[
                (&request.people, Type::INT8_ARRAY),
                (&request.windows_json, Type::TEXT),
                (&request.minutes, Type::INT4),
                (&request.zone, Type::TEXT),
            ],
        )
        .await
        .map_err(|err| match err.kind.as_str() {
            "invalidArguments" => invalid_availability(),
            "forbidden" => MethodError::new("forbidden", "access denied"),
            _ => MethodError::server_fail(),
        })?;
        request.verify(scope.id(), &raw)?;
        Ok(Answer {
            name: cx.method().name,
            args: raw,
        })
    })
}

fn query_free_slots<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = decode(
            cx.args(),
            &[
                ("accountId", Kind::Str),
                ("userIds", Kind::Strings),
                ("start", Kind::Str),
                ("end", Kind::Str),
                ("durationMinutes", Kind::Int),
                ("slotIntervalMinutes", Kind::Int),
                ("workingStartTime", Kind::Str),
                ("workingEndTime", Kind::Str),
                ("maxSlots", Kind::Int),
            ],
        )?;
        let scope = seam::resolve(cx, args.str("accountId")).await?;
        let user_ids = parse_user_ids(args.strings("userIds").unwrap_or(&[]))?;
        if user_ids.is_empty() {
            return Err(MethodError::new(
                "invalidArguments",
                "at least one userId is required",
            ));
        }
        let duration = match args.int("durationMinutes") {
            n if n > 0 => i32::try_from(n).unwrap_or(i32::MAX),
            _ => 30,
        };
        let slot_interval = match args.int("slotIntervalMinutes") {
            n if n > 0 => i32::try_from(n).unwrap_or(i32::MAX),
            _ => 15,
        };
        let work_start = match args.str("workingStartTime") {
            "" => "09:00",
            s => s,
        };
        let work_end = match args.str("workingEndTime") {
            "" => "17:00",
            s => s,
        };
        let max_slots = match args.int("maxSlots") {
            n if n > 0 && n <= 100 => n as i32,
            _ => 20,
        };
        let start = args.str("start");
        let end = args.str("end");

        let out = read(
            cx,
            &scope,
            read_sql!(FAMILY_CALENDAR_FIND_FREE_SLOTS),
            &[
                (&user_ids, Type::INT8_ARRAY),
                (&start, Type::TEXT),
                (&end, Type::TEXT),
                (&duration, Type::INT4),
                (&slot_interval, Type::INT4),
                (&work_start, Type::TEXT),
                (&work_end, Type::TEXT),
                (&max_slots, Type::INT4),
            ],
        )
        .await?;
        Ok(Answer {
            name: cx.method().name,
            args: out,
        })
    })
}

fn rsvp<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = decode(
            cx.args(),
            &[
                ("accountId", Kind::Str),
                ("eventId", Kind::Str),
                ("status", Kind::Str),
                ("onBehalfOf", Kind::Str),
            ],
        )?;
        let status = args.str("status");
        if !matches!(status, "accepted" | "tentative" | "declined") {
            return Err(MethodError::new(
                "invalidArguments",
                "status must be accepted, tentative, or declined",
            ));
        }
        let event_id = args.str("eventId").trim().parse::<i64>().unwrap_or(0);
        let on_behalf_of = args.str("onBehalfOf");
        let out = if on_behalf_of.is_empty() {
            let scope = seam::resolve(cx, args.str("accountId")).await?;
            write(
                cx,
                &scope,
                write_sql!(FAMILY_JMAP_CALENDAR_EVENT_RSVP),
                &[
                    (&event_id, Type::INT8),
                    (&cx.email(), Type::TEXT),
                    (&status, Type::TEXT),
                ],
            )
            .await?
        } else {
            rsvp_on_behalf(cx, on_behalf_of, event_id, status).await?
        };
        Ok(Answer {
            name: cx.method().name,
            args: out,
        })
    })
}

fn counter<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = decode(
            cx.args(),
            &[
                ("accountId", Kind::Str),
                ("eventId", Kind::Str),
                ("start", Kind::Str),
                ("end", Kind::Str),
            ],
        )?;
        let start = args.str("start");
        let end = args.str("end");
        if start.is_empty() || end.is_empty() {
            return Err(MethodError::new(
                "invalidArguments",
                "start and end are required",
            ));
        }
        let scope = seam::resolve(cx, args.str("accountId")).await?;
        let event_id = args.str("eventId").trim().parse::<i64>().unwrap_or(0);
        let attendee_name: Option<&str> = None;
        let out = read(
            cx,
            &scope,
            read_sql!(FAMILY_JMAP_CALENDAR_EVENT_COUNTER),
            &[
                (&event_id, Type::INT8),
                (&start, Type::TEXT),
                (&end, Type::TEXT),
                (&cx.email(), Type::TEXT),
                (&attendee_name, Type::TEXT),
            ],
        )
        .await?;
        send_counter_from_payload(cx, &out);
        Ok(Answer {
            name: cx.method().name,
            args: out,
        })
    })
}

fn get_shared<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = decode(
            cx.args(),
            &[
                ("accountId", Kind::Str),
                ("ownerEmail", Kind::Str),
                ("after", Kind::Str),
                ("before", Kind::Str),
            ],
        )?;
        let scope = seam::resolve(cx, args.str("accountId")).await?;
        let owner_email = args.str("ownerEmail");
        if owner_email.is_empty() {
            return Err(MethodError::new(
                "invalidArguments",
                "ownerEmail is required",
            ));
        }
        let after = non_empty_str(args.str("after"));
        let before = non_empty_str(args.str("before"));
        let out = query(
            cx,
            &scope,
            ScopedQuery::CalendarEventGetShared {
                owner_email,
                after,
                before,
            },
        )
        .await?;
        Ok(Answer {
            name: cx.method().name,
            args: out,
        })
    })
}

fn non_empty_str(s: &str) -> Option<&str> {
    (!s.is_empty()).then_some(s)
}

fn set_occurrence<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = decode(
            cx.args(),
            &[
                ("accountId", Kind::Str),
                ("masterId", Kind::Str),
                ("recurrenceId", Kind::Str),
                ("scope", Kind::Str),
                ("patch", Kind::Raw),
            ],
        )?;
        let scope = seam::resolve(cx, args.str("accountId")).await?;
        let master_id = parse_arg(args.str("masterId"), "masterId")?;
        let occ_scope = args.str("scope");
        if !matches!(occ_scope, "this" | "following" | "series") {
            return Err(MethodError::new(
                "invalidArguments",
                "scope must be this, following, or series",
            ));
        }
        let patch = non_null_raw(args.raw("patch")).unwrap_or("{}");
        let recurrence_id = args.str("recurrenceId");
        let out = write(
            cx,
            &scope,
            write_sql!(FAMILY_JMAP_CALENDAR_EVENT_SET_OCCURRENCE),
            &[
                (&master_id, Type::INT8),
                (&recurrence_id, Type::TEXT),
                (&occ_scope, Type::TEXT),
                (&patch, Type::TEXT),
            ],
        )
        .await?;
        if let Some(payload) = extract_invite_payload(&out) {
            send_invite_from_payload(cx, &payload);
        }
        Ok(Answer {
            name: cx.method().name,
            args: out,
        })
    })
}

fn resource_list<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = decode(cx.args(), &[("accountId", Kind::Str)])?;
        let scope = seam::resolve(cx, args.str("accountId")).await?;
        let out = read(
            cx,
            &scope,
            read_sql!(FAMILY_JMAP_CALENDAR_RESOURCE_LIST),
            &[],
        )
        .await?;
        Ok(Answer {
            name: cx.method().name,
            args: out,
        })
    })
}

fn send_update<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = decode(
            cx.args(),
            &[("accountId", Kind::Str), ("eventId", Kind::Str)],
        )?;
        let scope = seam::resolve(cx, args.str("accountId")).await?;
        let event_id = parse_arg(args.str("eventId"), "eventId")?;
        let out = write(
            cx,
            &scope,
            write_sql!(FAMILY_JMAP_CALENDAR_EVENT_SEND_UPDATE),
            &[(&event_id, Type::INT8)],
        )
        .await?;
        send_invite_from_payload(cx, &out);
        Ok(Answer {
            name: cx.method().name,
            args: out,
        })
    })
}

fn extract_invite_payload(result: &str) -> Option<String> {
    let val = serde_json::from_str::<Value>(result).ok()?;
    let payload = val.get("invitePayload")?;
    (!payload.is_null())
        .then(|| serde_json::to_string(payload).ok())
        .flatten()
}

fn send_invite_from_payload(cx: &Cx<'_>, payload: &str) {
    if let Some(mail) = cx.prepare_imip(payload, false) {
        send_imip(cx, mail);
    }
}

fn send_counter_from_payload(cx: &Cx<'_>, payload: &str) {
    if let Some(mail) = cx.prepare_imip(payload, true) {
        send_imip(cx, mail);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fourteen_methods_match_registry_contract() {
        assert_eq!(METHODS.len(), 14);
        let mut mutators = Vec::new();
        let mut state_methods = Vec::new();
        for m in METHODS {
            assert_eq!(m.capability, CAPABILITY);
            assert_eq!(m.app, "calendar");
            assert_eq!(m.gate, Gate::Personal);
            assert!(m.account);
            if m.mutator {
                mutators.push(m.name);
            }
            if m.state {
                state_methods.push(m.name);
            }
        }
        assert_eq!(
            mutators,
            [
                "CalendarEvent/set",
                "CalendarEvent/import",
                "CalendarEvent/rsvp",
                "CalendarEvent/setOccurrence",
                "CalendarEvent/sendUpdate",
            ]
        );
        assert_eq!(state_methods, ["CalendarEvent/changes"]);
    }

    fn availability_fixture() -> (AvailabilityQuery, Value) {
        let body = serde_json::json!({
            "accountId":"41","windows":[{"start":"2020-06-16T09:30:00Z","end":"2020-06-16T10:45:00Z"}],
            "personIds":["9007199254740993"],"durationMinutes":30,"timeZone":"UTC"
        });
        let query = AvailabilityQuery::decode(&body.to_string()).unwrap();
        let receipt = serde_json::json!({
            "accountId":"41","durationMinutes":30,"windows":[{
                "start":"2020-06-16T09:30:00+00:00","end":"2020-06-16T10:45:00Z",
                "people":[{"index":0,"state":"known","busy":[]},
                          {"index":1,"state":"known","busy":[
                              {"start":"2020-06-16T09:30:00Z","end":"2020-06-16T10:00:00Z"}]}]
            }],
            "slots":[
                {"windowIndex":0,"start":"2020-06-16T10:00:00Z","end":"2020-06-16T10:30:00Z",
                 "score":70.0,"contiguousFreeMinutes":45,"conflictCount":0},
                {"windowIndex":0,"start":"2020-06-16T10:15:00Z","end":"2020-06-16T10:45:00Z",
                 "score":70.0,"contiguousFreeMinutes":45,"conflictCount":0}
            ]
        });
        (query, receipt)
    }

    #[test]
    fn calendar_availability_requires_window_objects_before_projection() {
        let start = "2020-06-16T09:30:00Z";
        let end = "2020-06-16T10:45:00Z";
        let mut body = serde_json::json!({
            "accountId":"41","personIds":[],"durationMinutes":30,"timeZone":"UTC",
            "windows":[[start,end]]
        });
        assert_eq!(
            AvailabilityQuery::decode(&body.to_string()).err(),
            Some(invalid_availability())
        );
        body["windows"][0] = serde_json::json!({"start":start,"end":end,"extra":true});
        let query = AvailabilityQuery::decode(&body.to_string()).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&query.windows_json).unwrap(),
            serde_json::json!([{"start":start,"end":end}])
        );
    }

    #[test]
    fn calendar_availability_rejects_positional_arrays_in_receipts() {
        let (query, valid) = availability_fixture();
        for (path, fields) in [
            ("", "accountId durationMinutes windows slots"),
            ("/windows/0", "start end people"),
            ("/windows/0/people/1", "state index busy"),
            ("/windows/0/people/1/busy/0", "start end"),
            (
                "/slots/0",
                "windowIndex start end score contiguousFreeMinutes conflictCount",
            ),
        ] {
            let mut bad = valid.clone();
            let object = bad.pointer_mut(path).unwrap();
            let values = fields.split_whitespace().map(|key| object[key].clone());
            *object = Value::Array(values.collect());
            assert_eq!(
                query.verify(41, &bad.to_string()),
                Err(MethodError::server_fail()),
                "{path}"
            );
        }
    }

    #[test]
    fn calendar_availability_validates_the_whole_read_before_publishing() {
        let (query, valid) = availability_fixture();
        assert_eq!(query.people, [Some(9_007_199_254_740_993)]);
        let raw = valid.to_string();
        assert_eq!(query.verify(41, &raw), Ok(()));
        assert_eq!(query.verify(42, &raw), Err(MethodError::server_fail()));
        for rejected in [
            String::new(),
            "null".to_owned(),
            format!("{raw}{{}}"),
            raw.replace(
                r#""accountId":"41""#,
                r#""accountId":"42","accountId":"41""#,
            ),
        ] {
            assert_eq!(query.verify(41, &rejected), Err(MethodError::server_fail()));
        }
        for (path, value) in [
            ("/durationMinutes", serde_json::json!(15)),
            (
                "/windows/0/start",
                serde_json::json!("2020-06-16T09:15:00Z"),
            ),
            ("/windows/0/people/1/index", serde_json::json!(0)),
            ("/windows/0/people/1/state", serde_json::json!("unknown")),
            ("/windows/0/people/1/state", serde_json::json!("free")),
            (
                "/windows/0/people/1/busy/0/start",
                serde_json::json!("2020-06-16T09:29:59Z"),
            ),
            (
                "/windows/0/people/1/busy/0/end",
                serde_json::json!("2020-06-16T10:00:00.000001Z"),
            ),
            (
                "/windows/0/people/1/busy/0/end",
                serde_json::json!("2020-06-16T09:30:00Z"),
            ),
            ("/slots/0/windowIndex", serde_json::json!(1)),
            ("/slots/0/conflictCount", serde_json::json!(1)),
            ("/slots/0/contiguousFreeMinutes", serde_json::json!(75)),
            ("/slots/0/score", serde_json::json!(65)),
            ("/slots/0/score", serde_json::json!("NaN")),
            ("/slots/0/end", serde_json::json!("2020-06-16T10:31:00Z")),
            ("/slots/1/end", serde_json::json!("2020-06-16T11:00:00Z")),
            ("/slots/1", valid["slots"][0].clone()),
        ] {
            let mut bad = valid.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert_eq!(
                query.verify(41, &bad.to_string()),
                Err(MethodError::server_fail()),
                "{path}"
            );
        }
        let mut withheld = valid.clone();
        withheld["windows"][0]["people"][1] = serde_json::json!({"index":1,"state":"unknown"});
        assert_eq!(
            query.verify(41, &withheld.to_string()),
            Err(MethodError::server_fail())
        );
        withheld["slots"] = serde_json::json!([]);
        assert_eq!(query.verify(41, &withheld.to_string()), Ok(()));
        withheld["windows"][0]["people"][1]["reason"] = serde_json::json!("private");
        assert_eq!(
            query.verify(41, &withheld.to_string()),
            Err(MethodError::server_fail())
        );
    }

    #[test]
    fn calendar_availability_rejects_partial_or_misaligned_results() {
        let (mut query, valid) = availability_fixture();
        for path in [
            "",
            "/windows/0",
            "/windows/0/people/0",
            "/windows/0/people/1/busy/0",
            "/slots/0",
        ] {
            let mut extra = valid.clone();
            extra.pointer_mut(path).unwrap()["title"] = serde_json::json!("private");
            assert_eq!(
                query.verify(41, &extra.to_string()),
                Err(MethodError::server_fail())
            );
        }
        for path in ["/windows", "/windows/0/people", "/slots"] {
            let mut missing = valid.clone();
            missing
                .pointer_mut(path)
                .unwrap()
                .as_array_mut()
                .unwrap()
                .pop();
            assert_eq!(
                query.verify(41, &missing.to_string()),
                Err(MethodError::server_fail())
            );
        }
        let mut swapped = valid.clone();
        swapped["slots"].as_array_mut().unwrap().swap(0, 1);
        assert_eq!(
            query.verify(41, &swapped.to_string()),
            Err(MethodError::server_fail())
        );
        let mut shifted = valid.clone();
        shifted["slots"][0]["start"] = serde_json::json!("2020-06-16T10:01:00Z");
        shifted["slots"][0]["end"] = serde_json::json!("2020-06-16T10:31:00Z");
        assert_eq!(
            query.verify(41, &shifted.to_string()),
            Err(MethodError::server_fail())
        );
        query.people[0] = None;
        assert_eq!(
            query.verify(41, &valid.to_string()),
            Err(MethodError::server_fail())
        );
    }

    #[test]
    fn merge_set_results_overwrites_keys_and_handles_empty() {
        let merged = merge_set_results(
            Some(r#"{"accountId":"1","oldState":"4","newState":"5","created":{"c1":"10"}}"#),
            Some(r#"{"accountId":"1","oldState":"5","newState":"6","updated":{"10":null}}"#),
            None,
        );
        let parsed: Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(parsed["oldState"], "5");
        assert_eq!(parsed["newState"], "6");
        assert_eq!(parsed["created"]["c1"], "10");
        assert!(parsed["updated"]["10"].is_null());
        assert_eq!(merge_set_results(None, None, None), "{}");
    }

    #[test]
    fn add_not_destroyed_populates_not_found() {
        let out = add_not_destroyed(
            r#"{"accountId":"1","destroyed":["5"]}"#,
            &["bad-id".to_owned()],
        );
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["notDestroyed"]["bad-id"]["type"], "notFound");
        assert_eq!(parsed["destroyed"][0], "5");
    }

    #[test]
    fn merge_resource_bookings_remaps_event_ids_to_client_keys() {
        let mut map = BTreeMap::new();
        map.insert("16000001".to_owned(), "k1".to_owned());
        let remapped =
            merge_resource_bookings(r#"{"16000001":{"status":"confirmed"}}"#, &map).unwrap();
        assert_eq!(remapped["k1"]["status"], "confirmed");
    }

    #[test]
    fn import_preserves_the_reducer_result_and_reports_parse_errors_in_order() {
        let errors = [
            "event 4: invalid date".to_owned(),
            "event 5: missing UID".to_owned(),
        ];
        let result = attach_parse_errors(r#"{"created":2,"warnings":["short date"]}"#, &errors);
        assert_eq!(
            serde_json::from_str::<Value>(&result).unwrap(),
            serde_json::json!({
                "created":2,"warnings":["short date"],
                "parseErrors":["event 4: invalid date","event 5: missing UID"]
            })
        );
        assert_eq!(attach_parse_errors("not a result", &errors), "not a result");
    }
}
