//! #369 CalendarEvent/* (frozen Go calendar.go:103-900, calendar_a3.go, calendar_import.go).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::{value::RawValue, Value};

use super::args::{decode, Kind};
use super::seam::{
    self, ics, not_found, parse_id_list, query, read, read_rows, read_sql, rsvp_on_behalf,
    send_imip, since_state, write, write_sql, Imip, ScopedQuery, Type,
};
use super::{always, go_compact, parse_id, Answer, Cx, Gate, Handled, Method, MethodError, Reply};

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
        ready: always,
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
        ready: always,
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
        ready: always,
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
        ready: always,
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
        ready: always,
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
        ready: always,
        run: free_busy,
    },
    Method {
        name: "CalendarEvent/queryFreeSlots",
        capability: CAPABILITY,
        app: "calendar",
        gate: Gate::Personal,
        account: true,
        mutator: false,
        state: false,
        ready: always,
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
        ready: always,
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
        ready: always,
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
        ready: always,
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
        ready: always,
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
        ready: always,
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
        ready: always,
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
            "",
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
            read_sql!("SELECT jmap_calendar_event_get($1,$3::bigint[])::text"),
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
            "",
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
            read_sql!(
                "SELECT jmap_calendar_event_query($1,$3::text::jsonb,$4::text::jsonb,$5,$6)::text"
            ),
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
            "",
            &[("accountId", Kind::Str), ("sinceState", Kind::Str)],
        )?;
        let scope = seam::resolve(cx, args.str("accountId")).await?;
        let since = args.str("sinceState");
        since_state(since)?;
        let out = read(
            cx,
            &scope,
            read_sql!("SELECT jmap_calendar_event_changes($1,$3)::text"),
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
            "",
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
                "calendar_event.create",
                write_sql!("SELECT jmap_calendar_event_set_create($1,$2,$4,$5::text::jsonb)::text"),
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
                "calendar_event.update",
                write_sql!("SELECT jmap_calendar_event_set_update($1,$4::text::jsonb)::text"),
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
                "calendar_event.destroy",
                write_sql!("SELECT jmap_calendar_event_set_destroy($1,$4::bigint[])::text"),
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
        "calendar_event.finalize_bookings",
        write_sql!("SELECT calendar_finalize_create_bookings($1,$4::bigint[])::text"),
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
        read_sql!("SELECT calendar_finalize_create_invites($1,$3::bigint[],$4,$5)::text"),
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
    go_compact(&out).unwrap_or(out)
}

fn import_ics<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = decode(
            cx.args(),
            "",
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
            "calendar_event.import",
            write_sql!("SELECT calendar_import_ics($1,$2,$4,$5,$6::text::jsonb,$7)::text"),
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
            "",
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
            read_sql!(
                "SELECT calendar_free_busy($1,$3::bigint[],$4::text::timestamptz,$5::text::timestamptz)::text"
            ),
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

fn query_free_slots<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = decode(
            cx.args(),
            "",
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
            read_sql!(
                "SELECT calendar_find_free_slots($1,$3::bigint[],$4::text::timestamptz,$5::text::timestamptz,$6,$7,$8::text::time,$9::text::time,$10)::text"
            ),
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
            "",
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
                "calendar_event.rsvp",
                write_sql!("SELECT jmap_calendar_event_rsvp($1,$4,$5,$6)::text"),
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
            "",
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
            read_sql!(
                "SELECT jmap_calendar_event_counter($1,$3,$4::text::timestamptz,$5::text::timestamptz,$6,$7)::text"
            ),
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
            "",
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
            "",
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
            "calendar_event.set_occurrence",
            write_sql!(
                "SELECT jmap_calendar_event_set_occurrence($1,$4,$5::text::timestamptz,$6,$7::text::jsonb)::text"
            ),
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
        let args = decode(cx.args(), "", &[("accountId", Kind::Str)])?;
        let scope = seam::resolve(cx, args.str("accountId")).await?;
        let out = read(
            cx,
            &scope,
            read_sql!("SELECT jmap_calendar_resource_list($1)::text"),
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
            "",
            &[("accountId", Kind::Str), ("eventId", Kind::Str)],
        )?;
        let scope = seam::resolve(cx, args.str("accountId")).await?;
        let event_id = parse_arg(args.str("eventId"), "eventId")?;
        let out = write(
            cx,
            &scope,
            "calendar_event.send_update",
            write_sql!("SELECT jmap_calendar_event_send_update($1,$4)::text"),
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
    if let Some(mail) = Imip::invite(payload) {
        send_imip(cx, mail);
    }
}

fn send_counter_from_payload(cx: &Cx<'_>, payload: &str) {
    if let Some(mail) = Imip::counter(payload) {
        send_imip(cx, mail);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thirteen_methods_match_registry_contract() {
        assert_eq!(METHODS.len(), 13);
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
}
