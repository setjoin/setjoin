//! Calendar tools (`calendar_list`, `calendar_get`, `calendar_freebusy`, `calendar_propose_mutate`)
//! for Agent Access (`#721`, `#723`, `#724`, ARCH-039).

use crate::{
    actions, deadline,
    framing::{
        clamp_list_limit, frame_untrusted_content, sanitize_plain_text, truncate_utf8,
        MAX_ITEM_CONTENT_BYTES, MAX_LIST_ITEMS, MAX_RESPONSE_BYTES,
    },
    mailbox_envelope, map_principal_error, parse_reducer_json_owned, parse_strict_utc_secs,
    record_agent_audit, sql, unwrap_user_outcome, validate_rfc3339_arg, AgentError, AuditTarget,
};
use serde_json::{json, Map, Value};
use setjoin_authz::{
    policy_gate::GateAdmission,
    principals::{AgentPrincipal, CalendarCapability, TxFactory},
};
use setjoin_contracts::ids::MailboxId;
use setjoin_edge_contract::generated::{
    AgentCalendarAttendee, AgentCalendarAttendeeInput, AgentCalendarBusyInterval,
    AgentCalendarEventResponse, AgentCalendarEventSummary, AgentCalendarFreeBusyEntry,
    AgentCalendarFreeBusyRequest, AgentCalendarFreeBusyResponse, AgentCalendarListResponse,
    AgentCalendarMutateRequest, AgentCalendarMutateResponse, AgentCalendarSummary,
    AgentConfirmationRequiredPayload, AgentMailAddress,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default)]
pub struct CalendarListQuery {
    pub calendar_id: Option<i64>,
    pub owner_email: Option<String>,
    pub mailbox_id: Option<i64>,
    pub after: Option<String>,
    pub before: Option<String>,
    pub query: Option<String>,
    pub limit: Option<i32>,
    pub offset: Option<i32>,
}

pub(crate) async fn resolve_calendar_cap(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    mailbox_id: Option<i64>,
    tool_name: &str,
    client_ip: &str,
    transport: &str,
) -> Result<CalendarCapability, AgentError> {
    if !agent.has_scope("calendar:read") {
        let _ = record_agent_audit(
            tx,
            agent,
            tool_name,
            AuditTarget(Some("calendar"), &[]),
            "denied",
            &json!({"reason": "missing_scope", "required_scope": "calendar:read", "transport": transport}),
            client_ip,
        )
        .await;
        return Err(AgentError::Forbidden("missing calendar:read scope".into()));
    }

    let mb_principal = match mailbox_id {
        Some(raw_id) => {
            let mb_id = MailboxId::new(raw_id)
                .map_err(|_| AgentError::InvalidArgument("mailboxId must be positive".into()))?;
            let mb = admission
                .mint_mailbox(tx, mb_id)
                .await
                .map_err(map_principal_error)?;
            if !mb.authority().is_owner() && !agent.allow_delegated_mailboxes() {
                let _ = record_agent_audit(
                    tx,
                    agent,
                    tool_name,
                    AuditTarget(Some("calendar"), &[raw_id.to_string()]),
                    "denied",
                    &json!({"reason": "delegated_mailboxes_disabled", "transport": transport}),
                    client_ip,
                )
                .await;
                return Err(AgentError::Forbidden(
                    "delegated mailboxes are not enabled on this grant".into(),
                ));
            }
            mb
        }
        None => admission
            .mint_primary_mailbox(tx)
            .await
            .map_err(map_principal_error)?,
    };

    mb_principal
        .require_manage_calendar()
        .map_err(|_| AgentError::Forbidden("calendar read permission denied".into()))
}

fn privacy_from_classification(classification: &str) -> String {
    match classification {
        "PRIVATE" => "private".to_owned(),
        "CONFIDENTIAL" => "secret".to_owned(),
        _ => "public".to_owned(),
    }
}

fn freebusy_status(status: &str, explicit: Option<&str>) -> String {
    if status.eq_ignore_ascii_case("cancelled") {
        "free".to_owned()
    } else if let Some(value) = explicit {
        value.to_owned()
    } else if status.eq_ignore_ascii_case("tentative") {
        "tentative".to_owned()
    } else {
        "busy".to_owned()
    }
}

fn non_empty_opt(v: Option<&str>) -> Option<String> {
    v.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn shared_calendar_rows(rows: &[Value], calendar_id: Option<i64>) -> impl Iterator<Item = &Value> {
    let requested = calendar_id.map(|id| id.to_string());
    rows.iter()
        .filter(move |row| {
            requested
                .as_deref()
                .is_none_or(|id| row["id"].as_str() == Some(id))
        })
        .take(MAX_LIST_ITEMS)
}

fn cap_calendar_list(resp: &mut AgentCalendarListResponse) -> Result<(), AgentError> {
    if resp.calendars.len() > MAX_LIST_ITEMS {
        resp.calendars.truncate(MAX_LIST_ITEMS);
        resp.truncated = true;
    }
    let invalid = || AgentError::Unavailable("invalid calendar list response".into());
    while serde_json::to_vec(resp).map_err(|_| invalid())?.len() > MAX_RESPONSE_BYTES {
        if resp.events.pop().is_some() {
            resp.has_more = true;
        } else if resp.calendars.pop().is_none() {
            return Err(invalid());
        }
        resp.truncated = true;
    }
    Ok(())
}

fn shared_event_title(
    event: &Value,
    may_details: bool,
    needle: Option<&str>,
) -> Option<(String, bool)> {
    let raw = event["title"].as_str().unwrap_or("");
    let description = event["description"].as_str();
    let redacted = !may_details
        || (raw == "Busy"
            && description.is_none()
            && event["location"].as_str().is_none()
            && event["recurrenceRule"].as_str().is_none());
    let title = if redacted {
        "Busy".to_owned()
    } else {
        sanitize_plain_text(raw)
    };
    if let Some(q) = needle {
        let title_match = title.to_ascii_lowercase().contains(q);
        let desc_match = !redacted
            && description
                .map(sanitize_plain_text)
                .is_some_and(|d| d.to_ascii_lowercase().contains(q));
        if !title_match && !desc_match {
            return None;
        }
    }
    Some((title, redacted))
}

struct SharedCalendarQuery<'a> {
    calendar_id: Option<i64>,
    after: Option<&'a str>,
    before: Option<&'a str>,
    query: Option<&'a str>,
    limit: i32,
    offset: i32,
}

async fn shared_calendar_list(
    tx: &TxFactory,
    agent: &AgentPrincipal,
    owner_email: &str,
    params: SharedCalendarQuery<'_>,
) -> Result<AgentCalendarListResponse, AgentError> {
    let SharedCalendarQuery {
        calendar_id,
        after,
        before,
        query,
        limit,
        offset,
    } = params;
    let uid = agent.user().get();
    let owner_owned = owner_email.to_owned();

    let cal_rows = tx
        .run_agent_read_contract(agent, &sql::CALENDAR_LIST_SHARED, &[&uid, &owner_owned])
        .await
        .map_err(AgentError::from_failure)?;
    let cal_json: Value = cal_rows
        .first()
        .and_then(|r| r.try_get::<_, String>(0).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({ "list": [] }));

    let mut may_read_details_by_cal: BTreeMap<String, bool> = BTreeMap::new();
    let mut calendars = Vec::new();
    let mut truncated = false;
    if let Some(arr) = cal_json.get("list").and_then(Value::as_array) {
        truncated = calendar_id.is_none() && arr.len() > MAX_LIST_ITEMS;
        for c in shared_calendar_rows(arr, calendar_id) {
            let cid = c.get("id").and_then(Value::as_str).unwrap_or("").to_owned();
            let may_details = c
                .get("myRights")
                .and_then(|r| r.get("mayReadDetails"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            may_read_details_by_cal.insert(cid.clone(), may_details);
            calendars.push(AgentCalendarSummary {
                id: cid,
                name: sanitize_plain_text(c.get("name").and_then(Value::as_str).unwrap_or("")),
                description: c
                    .get("description")
                    .and_then(Value::as_str)
                    .map(sanitize_plain_text)
                    .filter(|s| !s.is_empty()),
                timezone: c
                    .get("timeZone")
                    .and_then(Value::as_str)
                    .unwrap_or("UTC")
                    .to_owned(),
                is_default: false,
                is_shared: true,
                is_read_only: true,
            });
        }
    }

    let after_owned = after.map(str::to_owned);
    let before_owned = before.map(str::to_owned);
    let ev_rows = tx
        .run_agent_read_contract(
            agent,
            &sql::CALENDAR_LIST_EVENTS_SHARED,
            &[&uid, &owner_owned, &after_owned, &before_owned],
        )
        .await
        .map_err(AgentError::from_failure)?;
    let ev_json: Value = ev_rows
        .first()
        .and_then(|r| r.try_get::<_, String>(0).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({ "list": [] }));

    let needle = query.map(|q| q.to_ascii_lowercase());
    let mut filtered = Vec::new();
    if let Some(arr) = ev_json.get("list").and_then(Value::as_array) {
        for ev in arr {
            let cid = ev
                .get("calendarId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if let Some(filter_cid) = calendar_id {
                if cid != filter_cid.to_string() {
                    continue;
                }
            }
            let may_details = may_read_details_by_cal.get(&cid).copied().unwrap_or(false);
            let Some((clean_title, redacted)) =
                shared_event_title(ev, may_details, needle.as_deref())
            else {
                continue;
            };

            let status = ev["status"].as_str().unwrap_or("confirmed");
            filtered.push(AgentCalendarEventSummary {
                id: ev
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                calendar_id: cid,
                uid: None,
                title: clean_title,
                start: ev.get("start").and_then(Value::as_str).map(str::to_owned),
                end: ev.get("end").and_then(Value::as_str).map(str::to_owned),
                all_day: ev.get("isAllDay").and_then(Value::as_bool).unwrap_or(false),
                timezone: ev
                    .get("timeZone")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                status: status.to_owned(),
                free_busy_status: freebusy_status(status, None),
                privacy: if redacted {
                    "private".into()
                } else {
                    "public".into()
                },
                is_meeting: false,
                is_read_only: true,
                redacted,
            });
        }
    }

    let start_idx = (offset as usize).min(filtered.len());
    let rest = &filtered[start_idx..];
    let has_more = rest.len() > limit as usize;
    let events = rest.iter().take(limit as usize).cloned().collect();

    Ok(AgentCalendarListResponse {
        calendars,
        events,
        has_more,
        truncated,
    })
}

pub async fn calendar_list(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    params: CalendarListQuery,
) -> Result<AgentCalendarListResponse, AgentError> {
    let cal_cap = resolve_calendar_cap(
        tx,
        admission,
        agent,
        params.mailbox_id,
        "calendar_list",
        client_ip,
        transport,
    )
    .await?;

    let after = validate_rfc3339_arg(params.after.as_deref(), "after")?;
    let before = validate_rfc3339_arg(params.before.as_deref(), "before")?;
    let query = non_empty_opt(params.query.as_deref());
    let limit = clamp_list_limit(params.limit);
    let offset = params.offset.unwrap_or(0).max(0);
    let mb_id = cal_cap.mailbox().get();

    if let Some(cid) = params.calendar_id {
        if cid <= 0 {
            return Err(AgentError::InvalidArgument(
                "calendarId must be positive".into(),
            ));
        }
    }

    let owner_email_opt = non_empty_opt(params.owner_email.as_deref());
    let caller_email = admission.email();
    let is_foreign_owner = owner_email_opt
        .as_deref()
        .is_some_and(|e| !e.eq_ignore_ascii_case(caller_email));

    let shared_query = SharedCalendarQuery {
        calendar_id: params.calendar_id,
        after: after.as_deref(),
        before: before.as_deref(),
        query: query.as_deref(),
        limit,
        offset,
    };
    let mut resp = if is_foreign_owner {
        let target_owner = owner_email_opt.as_deref().unwrap_or("");
        shared_calendar_list(tx, agent, target_owner, shared_query).await?
    } else {
        let cal_rows = tx
            .run_calendar_read_contract(
                &cal_cap,
                &sql::CALENDAR_LIST_OWNED,
                &[&mb_id, &params.calendar_id],
            )
            .await
            .map_err(AgentError::from_failure)?;

        let col_err = || AgentError::Unavailable("malformed calendar row".into());
        let mut owned_cals = Vec::with_capacity(cal_rows.len().min(MAX_LIST_ITEMS));
        let mut owned_cal_ids = BTreeSet::new();
        for r in &cal_rows {
            let id: String = r.try_get(0).map_err(|_| col_err())?;
            owned_cal_ids.insert(id.clone());
            let name: String = r.try_get(1).map_err(|_| col_err())?;
            let description: Option<String> = r.try_get(2).map_err(|_| col_err())?;
            let timezone: String = r.try_get(3).map_err(|_| col_err())?;
            let is_default: bool = r.try_get(4).map_err(|_| col_err())?;
            let is_shared: bool = r.try_get(5).map_err(|_| col_err())?;
            owned_cals.push(AgentCalendarSummary {
                id,
                name: sanitize_plain_text(&name),
                description: description
                    .as_deref()
                    .map(sanitize_plain_text)
                    .filter(|s| !s.is_empty()),
                timezone,
                is_default,
                is_shared,
                is_read_only: false,
            });
        }

        // If a specific calendarId was requested that is NOT in the caller's mailbox,
        // resolve shared ACL access via agent_calendar_shared_owner.
        if let Some(cid) = params.calendar_id {
            if !owned_cal_ids.contains(&cid.to_string()) {
                let uid = agent.user().get();
                let shared_rows = tx
                    .run_agent_read_contract(agent, &sql::CALENDAR_SHARED_OWNER, &[&uid, &cid])
                    .await
                    .map_err(AgentError::from_failure)?;
                let shared_owner: Option<String> = shared_rows
                    .first()
                    .and_then(|r| r.try_get::<_, Option<String>>(0).ok().flatten());
                if let Some(target_owner) = shared_owner {
                    let mut shared_resp =
                        shared_calendar_list(tx, agent, &target_owner, shared_query).await?;
                    cap_calendar_list(&mut shared_resp)?;
                    let target_ids: Vec<String> =
                        shared_resp.events.iter().map(|e| e.id.clone()).collect();
                    let _ = record_agent_audit(
                        tx,
                        agent,
                        "calendar_list",
                        AuditTarget(Some("calendar"), &target_ids),
                        "ok",
                        &json!({
                            "shared": true,
                            "calendar_count": shared_resp.calendars.len(),
                            "event_count": shared_resp.events.len(),
                            "transport": transport,
                        }),
                        client_ip,
                    )
                    .await;
                    return Ok(shared_resp);
                } else {
                    let _ = record_agent_audit(
                        tx,
                        agent,
                        "calendar_list",
                        AuditTarget(Some("calendar"), &[cid.to_string()]),
                        "error",
                        &json!({"reason": "not_found", "transport": transport}),
                        client_ip,
                    )
                    .await;
                    return Err(AgentError::NotFound("calendar not found".into()));
                }
            }
        }

        let fetch_limit = limit + 1;
        let ev_rows = tx
            .run_calendar_read_contract(
                &cal_cap,
                &sql::CALENDAR_LIST_EVENTS_OWNED,
                &[
                    &mb_id,
                    &params.calendar_id,
                    &after,
                    &before,
                    &query,
                    &fetch_limit,
                    &offset,
                ],
            )
            .await
            .map_err(AgentError::from_failure)?;

        let mut events = Vec::with_capacity(ev_rows.len().min(MAX_LIST_ITEMS));
        let mut has_more = false;
        for (idx, r) in ev_rows.iter().enumerate() {
            if idx >= limit as usize {
                has_more = true;
                break;
            }
            let id: String = r.try_get(0).map_err(|_| col_err())?;
            let calendar_id: String = r.try_get(1).map_err(|_| col_err())?;
            let uid: Option<String> = r.try_get(2).map_err(|_| col_err())?;
            let title: String = r.try_get(3).map_err(|_| col_err())?;
            let start: Option<String> = r.try_get(4).map_err(|_| col_err())?;
            let end: Option<String> = r.try_get(5).map_err(|_| col_err())?;
            let all_day: bool = r.try_get(6).map_err(|_| col_err())?;
            let timezone: Option<String> = r.try_get(7).map_err(|_| col_err())?;
            let status: String = r.try_get(8).map_err(|_| col_err())?;
            let transp: String = r.try_get(9).map_err(|_| col_err())?;
            let classification: String = r.try_get(10).map_err(|_| col_err())?;
            let is_meeting: bool = r.try_get(11).map_err(|_| col_err())?;

            events.push(AgentCalendarEventSummary {
                id,
                calendar_id,
                uid,
                title: sanitize_plain_text(&title),
                start,
                end,
                all_day,
                timezone,
                free_busy_status: freebusy_status(
                    &status,
                    (transp == "TRANSPARENT").then_some("free"),
                ),
                status,
                privacy: privacy_from_classification(&classification),
                is_meeting,
                is_read_only: false,
                redacted: false,
            });
        }

        AgentCalendarListResponse {
            calendars: owned_cals,
            events,
            has_more,
            truncated: false,
        }
    };

    cap_calendar_list(&mut resp)?;

    let target_ids: Vec<String> = resp.events.iter().map(|e| e.id.clone()).collect();
    let _ = record_agent_audit(
        tx,
        agent,
        "calendar_list",
        AuditTarget(Some("calendar"), &target_ids),
        "ok",
        &json!({
            "mailbox_id": mb_id,
            "calendar_count": resp.calendars.len(),
            "event_count": resp.events.len(),
            "has_more": resp.has_more,
            "truncated": resp.truncated,
            "transport": transport,
        }),
        client_ip,
    )
    .await;

    Ok(resp)
}

pub struct CalendarGetQuery<'a> {
    pub event_id: &'a str,
    pub owner_email: Option<&'a str>,
    pub mailbox_id: Option<i64>,
}

pub async fn calendar_get(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    params: CalendarGetQuery<'_>,
) -> Result<AgentCalendarEventResponse, AgentError> {
    let CalendarGetQuery {
        event_id: event_id_raw,
        owner_email,
        mailbox_id,
    } = params;
    let cal_cap = resolve_calendar_cap(
        tx,
        admission,
        agent,
        mailbox_id,
        "calendar_get",
        client_ip,
        transport,
    )
    .await?;

    let event_id: i64 = event_id_raw
        .trim()
        .parse()
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| AgentError::InvalidArgument("eventId must be a positive integer".into()))?;

    let uid = agent.user().get();
    let mb_id = cal_cap.mailbox().get();
    let owner_opt = non_empty_opt(owner_email);
    let is_foreign = owner_opt
        .as_deref()
        .is_some_and(|e| !e.eq_ignore_ascii_case(admission.email()));

    let (ev_val, is_owner, redacted) = if is_foreign {
        let target_owner = owner_opt.as_deref().unwrap_or("").to_owned();
        let none_ts: Option<String> = None;
        let ev_rows = tx
            .run_agent_read_contract(
                agent,
                &sql::CALENDAR_LIST_EVENTS_SHARED,
                &[&uid, &target_owner, &none_ts, &none_ts],
            )
            .await
            .map_err(AgentError::from_failure)?;
        let ev_json: Value = ev_rows
            .first()
            .and_then(|r| r.try_get::<_, String>(0).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({ "list": [] }));
        let found = ev_json
            .get("list")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|item| {
                        item.get("id").and_then(Value::as_str) == Some(&event_id.to_string())
                    })
                    .cloned()
            });
        let Some(ev) = found else {
            let _ = record_agent_audit(
                tx,
                agent,
                "calendar_get",
                AuditTarget(Some("calendar_event"), &[event_id.to_string()]),
                "error",
                &json!({"reason": "not_found", "transport": transport}),
                client_ip,
            )
            .await;
            return Err(AgentError::NotFound("calendar event not found".into()));
        };
        let cal_rows = tx
            .run_agent_read_contract(agent, &sql::CALENDAR_LIST_SHARED, &[&uid, &target_owner])
            .await
            .map_err(AgentError::from_failure)?;
        let cal_json: Value = cal_rows
            .first()
            .and_then(|r| r.try_get::<_, String>(0).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({ "list": [] }));
        let ev_cid = ev.get("calendarId").and_then(Value::as_str).unwrap_or("");
        let may_details = cal_json
            .get("list")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|c| c.get("id").and_then(Value::as_str) == Some(ev_cid))
            })
            .and_then(|c| c.get("myRights"))
            .and_then(|r| r.get("mayReadDetails"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let title = ev.get("title").and_then(Value::as_str).unwrap_or("");
        let is_redacted = !may_details
            || (title == "Busy"
                && ev.get("description").is_none_or(Value::is_null)
                && ev.get("location").is_none_or(Value::is_null)
                && ev.get("recurrenceRule").is_none_or(Value::is_null));
        (ev, false, is_redacted)
    } else {
        let rows = tx
            .run_calendar_read_contract(
                &cal_cap,
                &sql::CALENDAR_GET_EVENT,
                &[&uid, &mb_id, &event_id],
            )
            .await
            .map_err(AgentError::from_failure)?;
        let raw_opt: Option<String> = rows
            .first()
            .and_then(|r| r.try_get::<_, Option<String>>(0).ok().flatten());
        let Some(raw) = raw_opt else {
            let _ = record_agent_audit(
                tx,
                agent,
                "calendar_get",
                AuditTarget(Some("calendar_event"), &[event_id.to_string()]),
                "error",
                &json!({"mailbox_id": mb_id, "reason": "not_found", "transport": transport}),
                client_ip,
            )
            .await;
            return Err(AgentError::NotFound("calendar event not found".into()));
        };
        let wrapper: Value = serde_json::from_str(&raw)
            .map_err(|_| AgentError::Unavailable("malformed calendar event JSON".into()))?;
        let ev = wrapper
            .get("event")
            .cloned()
            .ok_or_else(|| AgentError::NotFound("calendar event not found".into()))?;
        let is_owner = wrapper
            .get("isOwner")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let redacted = wrapper
            .get("redacted")
            .and_then(Value::as_bool)
            .unwrap_or(!is_owner);
        (ev, is_owner, redacted)
    };

    let id = ev_val
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let calendar_id = ev_val
        .get("calendarId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let status = ev_val
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("confirmed")
        .to_owned();
    let start = ev_val
        .get("start")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let end = ev_val.get("end").and_then(Value::as_str).map(str::to_owned);
    let all_day = ev_val
        .get("isAllDay")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let timezone = ev_val
        .get("timeZone")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let mut resp = if redacted {
        AgentCalendarEventResponse {
            id: id.clone(),
            calendar_id,
            uid: None,
            title: "Busy".to_owned(),
            location: None,
            start,
            end,
            all_day,
            timezone,
            free_busy_status: freebusy_status(&status, None),
            status,
            privacy: "private".to_owned(),
            recurrence_rule: None,
            is_meeting: false,
            meeting_url: None,
            is_read_only: true,
            redacted: true,
            organizer: None,
            attendees: Vec::new(),
            body: None,
        }
    } else {
        let title = sanitize_plain_text(ev_val.get("title").and_then(Value::as_str).unwrap_or(""));
        let location = ev_val
            .get("location")
            .and_then(Value::as_str)
            .map(sanitize_plain_text)
            .filter(|s| !s.is_empty());
        let description = ev_val
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let body_env = frame_untrusted_content(
            "calendar",
            description.as_deref(),
            None,
            MAX_ITEM_CONTENT_BYTES,
        );
        let organizer = ev_val
            .get("organizer")
            .and_then(Value::as_object)
            .and_then(|o| {
                let email = o
                    .get("email")
                    .and_then(Value::as_str)
                    .map(sanitize_plain_text)?;
                if email.is_empty() {
                    return None;
                }
                let name = o
                    .get("name")
                    .and_then(Value::as_str)
                    .map(sanitize_plain_text)
                    .filter(|s| !s.is_empty());
                Some(AgentMailAddress { name, email })
            });
        let attendees = ev_val
            .get("attendees")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .take(MAX_LIST_ITEMS)
                    .filter_map(|a| {
                        let email = a
                            .get("email")
                            .and_then(Value::as_str)
                            .map(sanitize_plain_text)?;
                        if email.is_empty() {
                            return None;
                        }
                        let name = a
                            .get("name")
                            .and_then(Value::as_str)
                            .map(sanitize_plain_text)
                            .filter(|s| !s.is_empty());
                        Some(AgentCalendarAttendee {
                            name,
                            email,
                            role: a.get("role").and_then(Value::as_str).map(str::to_owned),
                            participation_status: a
                                .get("participationStatus")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        AgentCalendarEventResponse {
            id: id.clone(),
            calendar_id,
            uid: ev_val.get("uid").and_then(Value::as_str).map(str::to_owned),
            title,
            location,
            start,
            end,
            all_day,
            timezone,
            free_busy_status: freebusy_status(&status, ev_val["freeBusyStatus"].as_str()),
            status,
            privacy: ev_val
                .get("privacy")
                .and_then(Value::as_str)
                .unwrap_or("public")
                .to_owned(),
            recurrence_rule: ev_val
                .get("recurrenceRule")
                .and_then(Value::as_str)
                .map(sanitize_plain_text)
                .filter(|s| !s.is_empty()),
            is_meeting: ev_val
                .get("isMeeting")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            meeting_url: ev_val
                .get("meetingUrl")
                .and_then(Value::as_str)
                .map(str::to_owned),
            is_read_only: !is_owner,
            redacted: false,
            organizer,
            attendees,
            body: Some(body_env.into()),
        }
    };

    crate::framing::cap_response(&mut resp, |resp, excess| {
        let Some(body) = resp.body.as_mut().filter(|b| !b.content.is_empty()) else {
            return false;
        };
        let keep = body.content.len().saturating_sub(excess + 32);
        let (sliced, _) = truncate_utf8(&body.content, keep);
        body.content = sliced.to_owned();
        body.truncated = true;
        true
    })?;

    let _ = record_agent_audit(
        tx,
        agent,
        "calendar_get",
        AuditTarget(Some("calendar_event"), &[id]),
        "ok",
        &json!({
            "mailbox_id": mb_id,
            "is_owner": is_owner,
            "redacted": redacted,
            "transport": transport,
        }),
        client_ip,
    )
    .await;

    Ok(resp)
}

fn calendar_time_order(start: &str, end: &str) -> Result<std::cmp::Ordering, AgentError> {
    fn instant<'a>(raw: &'a str, field: &str) -> Result<(i64, &'a str), AgentError> {
        let seconds = parse_strict_utc_secs(raw)
            .ok_or_else(|| AgentError::InvalidArgument(format!("invalid {field} timestamp")))?;
        // Fractional digits compare lexically once equivalent trailing zeros are removed.
        let fraction = raw
            .split_once('.')
            .and_then(|(_, tail)| tail.split(['Z', 'z', '+', '-']).next())
            .unwrap_or("");
        Ok((seconds, fraction.trim_end_matches('0')))
    }
    Ok(instant(start, "start")?.cmp(&instant(end, "end")?))
}

pub async fn calendar_freebusy(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    req: AgentCalendarFreeBusyRequest,
) -> Result<AgentCalendarFreeBusyResponse, AgentError> {
    let cal_cap = resolve_calendar_cap(
        tx,
        admission,
        agent,
        req.mailbox_id,
        "calendar_freebusy",
        client_ip,
        transport,
    )
    .await?;

    let start = validate_rfc3339_arg(Some(req.start.as_str()), "start")?
        .ok_or_else(|| AgentError::InvalidArgument("start is required".into()))?;
    let end = validate_rfc3339_arg(Some(req.end.as_str()), "end")?
        .ok_or_else(|| AgentError::InvalidArgument("end is required".into()))?;
    if !calendar_time_order(&start, &end)?.is_lt() {
        return Err(AgentError::InvalidArgument(
            "end must be strictly after start".into(),
        ));
    }

    let mb_id = cal_cap.mailbox().get();
    let raw_emails = req.emails.unwrap_or_default();
    let raw_cal_ids = req.calendar_ids.unwrap_or_default();

    let mut entries: Vec<AgentCalendarFreeBusyEntry> = Vec::new();
    let mut truncated = false;
    let mut remaining_slots = MAX_LIST_ITEMS;

    if raw_emails.is_empty() && raw_cal_ids.is_empty() {
        let mbs = vec![mb_id];
        let rows = tx
            .run_calendar_read_contract(
                &cal_cap,
                &sql::CALENDAR_FREE_BUSY_USERS,
                &[&mb_id, &mbs, &start, &end],
            )
            .await
            .map_err(AgentError::from_failure)?;
        let fb_json: Value = rows
            .first()
            .and_then(|r| r.try_get::<_, String>(0).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!([]));
        if let Some(intervals) = known_intervals(&fb_json[0]) {
            entries.push(default_freebusy_entry(
                mb_id,
                admission.primary_mailbox().map(MailboxId::get),
                admission.email(),
                intervals,
            ));
        } else {
            truncated = true;
        }
    } else {
        // Resolve emails (capped at remaining_slots <= 25).
        let take_emails = raw_emails.len().min(remaining_slots);
        if raw_emails.len() > take_emails {
            truncated = true;
        }
        remaining_slots = remaining_slots.saturating_sub(take_emails);

        let mut resolved_mbs: Vec<(String, Option<i64>)> = Vec::with_capacity(take_emails);
        let mut unique_mbs: Vec<i64> = Vec::new();
        for email_raw in &raw_emails[..take_emails] {
            let email = email_raw.trim().to_owned();
            if email.is_empty() {
                truncated = true;
                continue;
            }
            let r_rows = tx
                .run_agent_read_contract(agent, &sql::RESOLVE_IDENTITY, &[&email])
                .await
                .map_err(AgentError::from_failure)?;
            let target_mb: Option<i64> = r_rows
                .first()
                .and_then(|r| r.try_get::<_, Option<i64>>(1).ok().flatten());
            if let Some(tmb) = target_mb {
                if !unique_mbs.contains(&tmb) {
                    unique_mbs.push(tmb);
                }
            }
            resolved_mbs.push((email, target_mb));
        }

        let mut intervals_by_mb: BTreeMap<String, Vec<AgentCalendarBusyInterval>> = BTreeMap::new();
        if !unique_mbs.is_empty() {
            let fb_rows = tx
                .run_calendar_read_contract(
                    &cal_cap,
                    &sql::CALENDAR_FREE_BUSY_USERS,
                    &[&mb_id, &unique_mbs, &start, &end],
                )
                .await
                .map_err(AgentError::from_failure)?;
            let fb_json: Value = fb_rows
                .first()
                .and_then(|r| r.try_get::<_, String>(0).ok())
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_else(|| json!([]));
            if let Some(arr) = fb_json.as_array() {
                for item in arr {
                    if let (Some(uid), Some(intervals)) =
                        (item["userId"].as_str(), known_intervals(item))
                    {
                        intervals_by_mb.insert(uid.to_owned(), intervals);
                    }
                }
            }
        }

        for (email, target_mb) in resolved_mbs {
            // The Agent contract has no nullable interval list. Withhold
            // unknown entries uniformly, including unresolved addresses.
            let Some((target_id, intervals)) = target_mb.and_then(|id| {
                let key = id.to_string();
                intervals_by_mb.get(&key).cloned().map(|items| (key, items))
            }) else {
                truncated = true;
                continue;
            };
            entries.push(AgentCalendarFreeBusyEntry {
                target_type: "user".to_owned(),
                target_id,
                email: Some(email),
                intervals,
            });
        }

        // Resolve calendarIds (capped at remaining_slots).
        if !raw_cal_ids.is_empty() {
            let take_cals = raw_cal_ids.len().min(remaining_slots);
            if raw_cal_ids.len() > take_cals {
                truncated = true;
            }
            let cal_ids: Vec<i64> = raw_cal_ids[..take_cals]
                .iter()
                .copied()
                .filter(|&id| id > 0)
                .collect();
            truncated |= cal_ids.len() != take_cals;
            if !cal_ids.is_empty() {
                let fb_rows = tx
                    .run_calendar_read_contract(
                        &cal_cap,
                        &sql::CALENDAR_FREE_BUSY_CALENDARS,
                        &[&mb_id, &cal_ids, &start, &end],
                    )
                    .await
                    .map_err(AgentError::from_failure)?;
                let fb_json: Value = fb_rows
                    .first()
                    .and_then(|r| r.try_get::<_, String>(0).ok())
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_else(|| json!([]));
                if let Some(arr) = fb_json.as_array() {
                    truncated |= arr.len() != cal_ids.len();
                    for item in arr {
                        let Some(intervals) = known_intervals(item) else {
                            truncated = true;
                            continue;
                        };
                        let entity_id = item
                            .get("entity_id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let entity_type = item
                            .get("type")
                            .and_then(Value::as_str)
                            .unwrap_or("calendar")
                            .to_owned();
                        let email = item
                            .get("email")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                        entries.push(AgentCalendarFreeBusyEntry {
                            target_type: entity_type,
                            target_id: entity_id,
                            email,
                            intervals,
                        });
                    }
                } else {
                    truncated = true;
                }
            }
        }
    }

    let mut resp = AgentCalendarFreeBusyResponse {
        start,
        end,
        entries,
        truncated,
    };

    while serde_json::to_vec(&resp).is_ok_and(|b| b.len() > MAX_RESPONSE_BYTES)
        && !resp.entries.is_empty()
    {
        resp.entries.pop();
        resp.truncated = true;
    }

    let target_ids: Vec<String> = resp.entries.iter().map(|e| e.target_id.clone()).collect();
    let _ = record_agent_audit(
        tx,
        agent,
        "calendar_freebusy",
        AuditTarget(Some("calendar_freebusy"), &target_ids),
        "ok",
        &json!({
            "mailbox_id": mb_id,
            "entry_count": resp.entries.len(),
            "truncated": resp.truncated,
            "transport": transport,
        }),
        client_ip,
    )
    .await;

    Ok(resp)
}

fn default_freebusy_entry(
    mailbox_id: i64,
    primary_mailbox: Option<i64>,
    actor_email: &str,
    intervals: Vec<AgentCalendarBusyInterval>,
) -> AgentCalendarFreeBusyEntry {
    AgentCalendarFreeBusyEntry {
        target_type: "user".to_owned(),
        target_id: mailbox_id.to_string(),
        email: (primary_mailbox == Some(mailbox_id)).then(|| actor_email.to_owned()),
        intervals,
    }
}

fn known_intervals(item: &Value) -> Option<Vec<AgentCalendarBusyInterval>> {
    let arr = item["intervals"].as_array()?;
    if item["state"] != "known" || arr.len() > 256 {
        return None;
    }
    arr.iter()
        .map(|iv| {
            let start = iv.get("start").and_then(Value::as_str)?.to_owned();
            let end = iv.get("end").and_then(Value::as_str)?.to_owned();
            let status = iv
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("busy")
                .to_owned();
            Some(AgentCalendarBusyInterval { start, end, status })
        })
        .collect()
}

fn cancels_event(action: &str, status: Option<&str>) -> bool {
    action.trim().eq_ignore_ascii_case("cancel")
        || (action.trim().eq_ignore_ascii_case("update")
            && status.is_some_and(|s| s.trim().eq_ignore_ascii_case("cancelled")))
}

fn calendar_update_summary(
    event_id: i64,
    attendees: Option<&[AgentCalendarAttendeeInput]>,
) -> String {
    match attendees {
        Some(list) => {
            let count = list.len();
            format!("Update calendar event #{event_id} ({count} attendee(s))")
        }
        None => format!("Update calendar event #{event_id} (attendee list not supplied)"),
    }
}

fn precheck_calendar_mutate_request(
    req: &AgentCalendarMutateRequest,
    own_mailbox_id: Option<i64>,
) -> Result<(), (AgentError, &'static str)> {
    if let Some(req_mb) = req.mailbox_id {
        if Some(req_mb) != own_mailbox_id {
            return Err((
                AgentError::Forbidden(
                    "mutating shared or delegated calendars requires calendar:act confirmation"
                        .into(),
                ),
                "shared_calendar_forbidden",
            ));
        }
    }
    if req
        .delegated_from
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
        return Err((
            AgentError::Forbidden(
                "mutating shared or delegated calendars requires calendar:act confirmation".into(),
            ),
            "shared_calendar_forbidden",
        ));
    }
    if req.attendees.as_ref().is_some_and(|a| !a.is_empty()) {
        return Err((
            AgentError::Forbidden(
                "calendar events with attendees require calendar:act confirmation".into(),
            ),
            "attendees_forbidden",
        ));
    }
    if req.action.trim().eq_ignore_ascii_case("delete")
        || cancels_event(&req.action, req.status.as_deref())
    {
        return Err((
            AgentError::Forbidden(
                "deleting or cancelling calendar events requires calendar:act confirmation".into(),
            ),
            "delete_requires_act",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentCalendarMutateOutcome {
    Executed(AgentCalendarMutateResponse),
    ConfirmationRequired(AgentConfirmationRequiredPayload),
}

fn encode_attendee_inputs(items: &[AgentCalendarAttendeeInput]) -> Result<Value, AgentError> {
    if items.len() > 100 {
        return Err(AgentError::InvalidArgument(
            "attendees exceeds maximum count".into(),
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for entry in items {
        let email = entry.email.trim();
        if email.is_empty() || email.contains('\r') || email.contains('\n') || !email.contains('@')
        {
            return Err(AgentError::InvalidArgument(
                "attendees contains invalid email address".into(),
            ));
        }
        let mut obj = Map::new();
        obj.insert("email".into(), Value::String(email.to_owned()));
        if let Some(name) = non_empty_opt(entry.name.as_deref()) {
            if name.contains('\r') || name.contains('\n') {
                return Err(AgentError::InvalidArgument(
                    "attendee name must not contain line breaks".into(),
                ));
            }
            obj.insert("name".into(), Value::String(name));
        }
        if let Some(role) = non_empty_opt(entry.role.as_deref()) {
            obj.insert("role".into(), Value::String(role));
        }
        out.push(Value::Object(obj));
    }
    Ok(Value::Array(out))
}

fn existing_event_act_reason(
    raw: Option<&str>,
    actor_email: &str,
) -> Result<Option<&'static str>, AgentError> {
    let raw = raw.ok_or_else(|| AgentError::NotFound("calendar event not found".into()))?;
    let invalid = || AgentError::Unavailable("malformed calendar event".into());
    let wrapper: Value =
        setjoin_contracts::json::parse_json(raw.as_bytes()).map_err(|_| invalid())?;
    let owner = wrapper["isOwner"].as_bool().ok_or_else(invalid)?;
    let event = wrapper["event"].as_object().ok_or_else(invalid)?;
    if !owner {
        return Ok(Some("shared_calendar_forbidden"));
    }
    let actor = actor_email.trim();
    let organizer = match event.get("organizer") {
        None | Some(Value::Null) => actor,
        Some(Value::Object(org)) => match org.get("email") {
            None | Some(Value::Null) => actor,
            Some(Value::String(s)) if s.trim().is_empty() => actor,
            Some(Value::String(s)) => s.trim(),
            _ => return Err(invalid()),
        },
        _ => return Err(invalid()),
    };
    if let Some(attendees) = event.get("attendees").filter(|v| !v.is_null()) {
        for attendee in attendees.as_array().ok_or_else(invalid)? {
            let email = attendee["email"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(invalid)?;
            if !actor.eq_ignore_ascii_case(email) {
                return Ok(Some("attendees_forbidden"));
            }
        }
    }
    if actor.is_empty() || !organizer.eq_ignore_ascii_case(actor) {
        return Ok(Some("attendees_forbidden"));
    }
    Ok(None)
}

fn target_calendar_act_reason(
    requested: i64,
    owned_id: Option<&str>,
) -> Result<Option<&'static str>, AgentError> {
    match owned_id {
        None => Ok(Some("shared_calendar_forbidden")),
        Some(id) if id == requested.to_string() => Ok(None),
        Some(_) => Err(AgentError::Unavailable("unexpected calendar id".into())),
    }
}

pub async fn calendar_propose_mutate(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    origin: &str,
    req: AgentCalendarMutateRequest,
) -> Result<AgentCalendarMutateOutcome, AgentError> {
    let has_write_local = agent.has_scope("calendar:write_local");
    let has_act = agent.has_scope("calendar:act");
    if !has_write_local && !has_act {
        let _ = record_agent_audit(
            tx,
            agent,
            "calendar_propose_mutate",
            AuditTarget(Some("calendar_event"), &[]),
            "denied",
            &json!({"reason": "missing_scope", "required_scope": "calendar:write_local", "transport": transport}),
            client_ip,
        )
        .await;
        return Err(AgentError::Forbidden(
            "missing calendar:write_local or calendar:act scope".into(),
        ));
    }

    let target_mb_id = match req.mailbox_id {
        Some(requested_mb) => {
            let requested = MailboxId::new(requested_mb)
                .map_err(|_| AgentError::InvalidArgument("invalid mailboxId".into()))?;
            let primary_opt = admission.primary_mailbox().map(MailboxId::get);
            if Some(requested_mb) != primary_opt && !agent.allow_delegated_mailboxes() {
                let _ = record_agent_audit(
                    tx,
                    agent,
                    "calendar_propose_mutate",
                    AuditTarget(Some("calendar_event"), &[]),
                    "denied",
                    &json!({"mailbox_id": requested_mb, "reason": "delegated_mailboxes_disabled", "transport": transport}),
                    client_ip,
                )
                .await;
                return Err(AgentError::Forbidden(
                    "delegated mailbox access is disabled for this grant".into(),
                ));
            }
            let p = admission
                .mint_mailbox(tx, requested)
                .await
                .map_err(map_principal_error)?;
            p.require_manage_calendar()
                .map_err(|_| AgentError::Forbidden("calendar write permission denied".into()))?
        }
        None => {
            let p = admission
                .mint_primary_mailbox(tx)
                .await
                .map_err(map_principal_error)?;
            p.require_manage_calendar()
                .map_err(|_| AgentError::Forbidden("calendar write permission denied".into()))?
        }
    };
    let mb_id = target_mb_id.mailbox().get();
    let own_primary_mb = admission.primary_mailbox().map(MailboxId::get);

    let action = req.action.trim().to_ascii_lowercase();
    if !matches!(action.as_str(), "create" | "update" | "delete" | "cancel") {
        return Err(AgentError::InvalidArgument(
            "action must be 'create', 'update', 'delete', or 'cancel'".into(),
        ));
    }

    let event_id_opt = crate::parse_optional_positive_id(req.event_id.as_deref(), "eventId")?;
    if action == "create" && event_id_opt.is_some() {
        return Err(AgentError::InvalidArgument(
            "eventId must not be provided when action is 'create'".into(),
        ));
    }
    if action != "create" && event_id_opt.is_none() {
        return Err(AgentError::InvalidArgument(format!(
            "eventId is required when action is '{action}'"
        )));
    }
    let cal_id_opt = crate::parse_optional_positive_id(req.calendar_id.as_deref(), "calendarId")?;

    let mut requires_act_reason = precheck_calendar_mutate_request(&req, own_primary_mb)
        .err()
        .map(|(_, r)| r);

    // Only the actor's own organizer entry is exempt from attendee confirmation.
    let uid = agent.user().get();
    if requires_act_reason.is_none() {
        if let Some(ev_id) = event_id_opt {
            let rows = tx
                .run_calendar_read_contract(
                    &target_mb_id,
                    &sql::CALENDAR_GET_EVENT,
                    &[&uid, &mb_id, &ev_id],
                )
                .await
                .map_err(AgentError::from_failure)?;
            let invalid = || AgentError::Unavailable("invalid event lookup".into());
            let [row] = rows.as_slice() else {
                return Err(invalid());
            };
            let raw: Option<String> = row.try_get(0).map_err(|_| invalid())?;
            requires_act_reason = existing_event_act_reason(raw.as_deref(), admission.email())?;
        }
        if requires_act_reason.is_none() && has_act {
            if let Some(cid) = cal_id_opt {
                let rows = tx
                    .run_calendar_read_contract(
                        &target_mb_id,
                        &sql::CALENDAR_LIST_OWNED,
                        &[&mb_id, &cid],
                    )
                    .await
                    .map_err(AgentError::from_failure)?;
                let invalid = || AgentError::Unavailable("invalid calendar lookup".into());
                let owned_id: Option<String> = match rows.as_slice() {
                    [] => None,
                    [row] => Some(row.try_get(0).map_err(|_| invalid())?),
                    _ => return Err(invalid()),
                };
                requires_act_reason = target_calendar_act_reason(cid, owned_id.as_deref())?;
            }
        }
    }

    if let Some(reason) = requires_act_reason {
        if !has_act {
            let err = match precheck_calendar_mutate_request(&req, own_primary_mb) {
                Err((e, _)) => e,
                Ok(()) => AgentError::Forbidden("calendar:act scope required".into()),
            };
            let target_ids: Vec<String> =
                event_id_opt.into_iter().map(|id| id.to_string()).collect();
            let _ = record_agent_audit(
                tx,
                agent,
                "calendar_propose_mutate",
                AuditTarget(Some("calendar_event"), &target_ids),
                "denied",
                &json!({"mailbox_id": mb_id, "reason": reason, "transport": transport}),
                client_ip,
            )
            .await;
            return Err(err);
        }
    } else if !has_write_local {
        let _ = record_agent_audit(
            tx,
            agent,
            "calendar_propose_mutate",
            AuditTarget(Some("calendar_event"), &[]),
            "denied",
            &json!({"reason": "missing_scope", "required_scope": "calendar:write_local", "transport": transport}),
            client_ip,
        )
        .await;
        return Err(AgentError::Forbidden(
            "missing calendar:write_local scope for local event mutation".into(),
        ));
    }

    let start = validate_rfc3339_arg(req.start.as_deref(), "start")?;
    let end = validate_rfc3339_arg(req.end.as_deref(), "end")?;
    if action == "create" && (start.is_none() || end.is_none()) {
        return Err(AgentError::InvalidArgument(
            "start and end are required when creating a calendar event".into(),
        ));
    }
    if let (Some(s), Some(e)) = (start.as_deref(), end.as_deref()) {
        if calendar_time_order(s, e)?.is_gt() {
            return Err(AgentError::InvalidArgument(
                "end must not precede start".into(),
            ));
        }
    }

    let mut payload = Map::new();
    if let Some(cid) = cal_id_opt {
        payload.insert("calendarId".into(), Value::String(cid.to_string()));
    }
    let clean_title = req.title.as_deref().map(sanitize_plain_text);
    if let Some(title) = req.title {
        payload.insert("title".into(), Value::String(title));
    } else if action == "create" {
        return Err(AgentError::InvalidArgument(
            "title is required when creating a calendar event".into(),
        ));
    }
    if let Some(desc) = req.description {
        payload.insert("description".into(), Value::String(desc));
    }
    if let Some(loc) = req.location {
        payload.insert("location".into(), Value::String(loc));
    }
    if let Some(s) = start {
        payload.insert("start".into(), Value::String(s));
    }
    if let Some(e) = end {
        payload.insert("end".into(), Value::String(e));
    }
    if let Some(all_day) = req.all_day {
        payload.insert("isAllDay".into(), Value::Bool(all_day));
    }
    if let Some(tz) = non_empty_opt(req.timezone.as_deref()) {
        payload.insert("timeZone".into(), Value::String(tz));
    }
    if let Some(status) = non_empty_opt(req.status.as_deref()) {
        payload.insert("status".into(), Value::String(status));
    }
    if let Some(fb) = non_empty_opt(req.free_busy_status.as_deref()) {
        payload.insert("freeBusyStatus".into(), Value::String(fb));
    }
    if let Some(priv_val) = non_empty_opt(req.privacy.as_deref()) {
        payload.insert("privacy".into(), Value::String(priv_val));
    }
    if let Some(rrule) = non_empty_opt(req.recurrence_rule.as_deref()) {
        payload.insert("recurrenceRule".into(), Value::String(rrule));
    }

    if requires_act_reason.is_some() {
        payload.insert("action".into(), Value::String(action.clone()));
        payload.insert("mailboxId".into(), Value::Number(mb_id.into()));
        if let Some(ev_id) = event_id_opt {
            payload.insert("eventId".into(), Value::String(ev_id.to_string()));
        }
        if let Some(del_from) = non_empty_opt(req.delegated_from.as_deref()) {
            payload.insert("delegatedFrom".into(), Value::String(del_from));
        }
        let att_count = req.attendees.as_ref().map_or(0, Vec::len);
        if let Some(attendees) = &req.attendees {
            payload.insert("attendees".into(), encode_attendee_inputs(attendees)?);
        }
        let summary = match action.as_str() {
            "create" => format!(
                "Create calendar event \"{}\" ({att_count} attendee(s))",
                clean_title.unwrap_or_default()
            ),
            _ if cancels_event(&action, req.status.as_deref()) => format!(
                "Cancel calendar event #{}",
                event_id_opt.unwrap_or_default()
            ),
            "update" => {
                calendar_update_summary(event_id_opt.unwrap_or_default(), req.attendees.as_deref())
            }
            "delete" => format!(
                "Delete calendar event #{}",
                event_id_opt.unwrap_or_default()
            ),
            _ => format!("Calendar action {action}"),
        };
        let ticket = actions::stage_pending_action(
            tx,
            agent,
            "calendar_propose_mutate",
            "calendar:act",
            Some(mb_id),
            Value::Object(payload),
            &summary,
            req.ttl_seconds,
            client_ip,
            origin,
        )
        .await?;
        return Ok(AgentCalendarMutateOutcome::ConfirmationRequired(ticket));
    }

    let payload_json = Value::Object(payload).to_string();
    let actor_email = admission.email();
    let env = mailbox_envelope(
        agent.user(),
        target_mb_id.mailbox(),
        &format!("calendar-mutate:{}:{}", agent.grant_id(), mb_id),
        &payload_json,
    );

    let outcome = tx
        .run_calendar_write_contract_pipelined(
            &target_mb_id,
            &env,
            deadline(),
            &sql::CALENDAR_PROPOSE_MUTATE,
            &[
                &mb_id,
                &uid,
                &actor_email,
                &action,
                &event_id_opt,
                &payload_json,
            ],
            parse_reducer_json_owned,
        )
        .await;
    let res = unwrap_user_outcome(outcome)?;

    let req_ids: Vec<String> = event_id_opt.into_iter().map(|id| id.to_string()).collect();
    match res.get("status").and_then(Value::as_str).unwrap_or("") {
        "ok" => {
            let event_id = res
                .get("eventId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let calendar_id = res
                .get("calendarId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let state = res
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let _ = record_agent_audit(
                tx,
                agent,
                "calendar_propose_mutate",
                AuditTarget(Some("calendar_event"), std::slice::from_ref(&event_id)),
                "ok",
                &json!({
                    "mailbox_id": mb_id,
                    "action": action,
                    "calendar_id": calendar_id,
                    "transport": transport,
                }),
                client_ip,
            )
            .await;
            Ok(AgentCalendarMutateOutcome::Executed(
                AgentCalendarMutateResponse {
                    action,
                    event_id,
                    calendar_id,
                    state,
                },
            ))
        }
        "attendees_forbidden" => {
            let _ = record_agent_audit(
                tx,
                agent,
                "calendar_propose_mutate",
                AuditTarget(Some("calendar_event"), &req_ids),
                "denied",
                &json!({"mailbox_id": mb_id, "reason": "attendees_forbidden", "transport": transport}),
                client_ip,
            )
            .await;
            Err(AgentError::Forbidden(
                "modifying or creating events with attendees requires calendar:act confirmation"
                    .into(),
            ))
        }
        "shared_calendar_forbidden" => {
            let _ = record_agent_audit(
                tx,
                agent,
                "calendar_propose_mutate",
                AuditTarget(Some("calendar_event"), &req_ids),
                "denied",
                &json!({"mailbox_id": mb_id, "reason": "shared_calendar_forbidden", "transport": transport}),
                client_ip,
            )
            .await;
            Err(AgentError::Forbidden(
                "mutating shared or delegated calendars requires calendar:act confirmation".into(),
            ))
        }
        "delete_requires_act" => {
            let _ = record_agent_audit(
                tx,
                agent,
                "calendar_propose_mutate",
                AuditTarget(Some("calendar_event"), &req_ids),
                "denied",
                &json!({"mailbox_id": mb_id, "reason": "delete_requires_act", "transport": transport}),
                client_ip,
            )
            .await;
            Err(AgentError::Forbidden(
                "deleting calendar events requires calendar:act confirmation".into(),
            ))
        }
        "not_found" => {
            let _ = record_agent_audit(
                tx,
                agent,
                "calendar_propose_mutate",
                AuditTarget(Some("calendar_event"), &req_ids),
                "error",
                &json!({"mailbox_id": mb_id, "reason": "not_found", "transport": transport}),
                client_ip,
            )
            .await;
            Err(AgentError::NotFound("calendar or event not found".into()))
        }
        other => {
            let detail = res
                .get("detail")
                .and_then(Value::as_str)
                .or_else(|| res.pointer("/error/description").and_then(Value::as_str))
                .unwrap_or("invalid calendar mutation request")
                .to_owned();
            let _ = record_agent_audit(
                tx,
                agent,
                "calendar_propose_mutate",
                AuditTarget(Some("calendar_event"), &req_ids),
                "error",
                &json!({"mailbox_id": mb_id, "reason": other, "transport": transport}),
                client_ip,
            )
            .await;
            Err(AgentError::InvalidArgument(detail))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_edge_contract::generated::AgentCalendarAttendeeInput;

    #[test]
    fn cancelled_and_transparent_events_do_not_block_time() {
        assert_eq!(freebusy_status("cancelled", None), "free");
        assert_eq!(freebusy_status("CANCELLED", Some("busy")), "free");
        assert_eq!(freebusy_status("tentative", Some("free")), "free");
        assert_eq!(freebusy_status("tentative", None), "tentative");
        assert_eq!(freebusy_status("confirmed", None), "busy");
    }

    #[test]
    fn calendar_time_order_preserves_fractions_across_offsets() {
        use std::cmp::Ordering;

        let early = "2026-01-01T00:00:00.1Z";
        let late = "2026-01-01T05:30:00.101+05:30";
        assert_eq!(calendar_time_order(early, late), Ok(Ordering::Less));
        assert_eq!(calendar_time_order(late, early), Ok(Ordering::Greater));
        assert_eq!(
            calendar_time_order(early, "2025-12-31T19:00:00.100-05:00"),
            Ok(Ordering::Equal)
        );
        assert_eq!(
            calendar_time_order("2026-01-01T00:00:00Z", "2026-01-01T00:00:00.000Z"),
            Ok(Ordering::Equal)
        );
    }

    #[test]
    fn default_freebusy_only_labels_the_primary_mailbox_with_the_actor_email() {
        let actor = "owner@example.test";
        let primary = default_freebusy_entry(42, Some(42), actor, vec![]);
        assert_eq!(primary.email.as_deref(), Some(actor));
        for primary_id in [Some(42), None] {
            let delegated = default_freebusy_entry(99, primary_id, actor, vec![]);
            assert_eq!(delegated.target_id, "99");
            assert_eq!(delegated.email, None);
        }
    }

    #[test]
    fn only_known_availability_can_have_an_empty_interval_list() {
        assert!(known_intervals(&json!({"state":"unknown","intervals":null})).is_none());
        assert!(known_intervals(&json!({"state":"unknown","intervals":[]})).is_none());
        assert!(known_intervals(&json!({"state":"known","intervals":[]}))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn shared_event_search_uses_only_visible_details() {
        let event = json!({"title": "Budget review", "description": "Forecast"});
        for query in [None, Some("busy")] {
            assert_eq!(
                shared_event_title(&event, false, query),
                Some(("Busy".into(), true))
            );
        }
        for query in ["budget", "forecast"] {
            assert_eq!(shared_event_title(&event, false, Some(query)), None);
            assert_eq!(
                shared_event_title(&event, true, Some(query)),
                Some(("Budget review".into(), false))
            );
        }
    }

    #[test]
    fn shared_calendar_filter_precedes_the_list_cap() {
        let rows: Vec<_> = (1..=26).map(|id| json!({"id":id.to_string()})).collect();
        assert_eq!(shared_calendar_rows(&rows, None).count(), 25);
        assert_eq!(
            shared_calendar_rows(&rows, Some(26)).collect::<Vec<_>>(),
            vec![&rows[25]]
        );
        assert_eq!(shared_calendar_rows(&rows, Some(27)).count(), 0);
    }

    #[test]
    fn calendar_metadata_overflow_marks_truncation_without_more_events() {
        let mut resp = AgentCalendarListResponse {
            calendars: (1..=MAX_LIST_ITEMS)
                .map(|id| AgentCalendarSummary {
                    id: id.to_string(),
                    name: "Calendar".into(),
                    description: None,
                    timezone: "UTC".into(),
                    is_default: false,
                    is_shared: false,
                    is_read_only: false,
                })
                .collect(),
            events: Vec::new(),
            has_more: false,
            truncated: false,
        };
        cap_calendar_list(&mut resp).unwrap();
        assert!(!resp.truncated);
        let mut extra = resp.calendars[0].clone();
        extra.id = "26".into();
        resp.calendars.push(extra);
        cap_calendar_list(&mut resp).unwrap();
        assert_eq!(resp.calendars.len(), 25);
        assert_eq!(resp.calendars[24].id, "25");
        assert!(resp.truncated);
        assert!(!resp.has_more);
    }

    #[test]
    fn calendar_list_caps_serialized_metadata_even_without_events() {
        let mut resp = AgentCalendarListResponse {
            calendars: vec![AgentCalendarSummary {
                id: "1".into(),
                name: "Shared".into(),
                description: None,
                timezone: "UTC".into(),
                is_default: false,
                is_shared: true,
                is_read_only: true,
            }],
            events: Vec::new(),
            has_more: false,
            truncated: false,
        };
        let remaining = MAX_RESPONSE_BYTES - serde_json::to_vec(&resp).unwrap().len();
        resp.calendars[0].name.push_str(&"a".repeat(remaining));
        cap_calendar_list(&mut resp).unwrap();
        assert!(!resp.truncated);
        assert_eq!(serde_json::to_vec(&resp).unwrap().len(), MAX_RESPONSE_BYTES);
        resp.calendars[0].name.push('b');
        cap_calendar_list(&mut resp).unwrap();
        assert!(resp.truncated);
        assert!(!resp.has_more);
        assert!(resp.calendars.is_empty());
        assert!(serde_json::to_vec(&resp).unwrap().len() <= MAX_RESPONSE_BYTES);
    }

    #[test]
    fn confirmation_uses_the_requested_calendar_id_column() {
        assert_eq!(target_calendar_act_reason(42, Some("42")), Ok(None));
        assert_eq!(
            target_calendar_act_reason(42, None),
            Ok(Some("shared_calendar_forbidden"))
        );
        for invalid in ["41", "", r#"{"list":[{"id":"42"}]}"#] {
            assert!(matches!(
                target_calendar_act_reason(42, Some(invalid)),
                Err(AgentError::Unavailable(_))
            ));
        }
    }

    #[test]
    fn foreign_organizer_requires_confirmation_without_attendee_rows() {
        let mut wrapper = json!({
            "isOwner": true,
            "event": {"organizer": {"email": "owner@example.test"}}
        });
        for attendees in [None, Some(Value::Null), Some(json!([]))] {
            if let Some(value) = attendees {
                wrapper["event"]["attendees"] = value;
            }
            let raw = wrapper.to_string();
            assert_eq!(
                existing_event_act_reason(Some(&raw), "other@example.test"),
                Ok(Some("attendees_forbidden"))
            );
            assert_eq!(
                existing_event_act_reason(Some(&raw), "Owner@example.test"),
                Ok(None)
            );
        }
    }

    #[test]
    fn organizer_fallback_requires_a_nonblank_actor() {
        for event in [
            json!({}),
            json!({"organizer": null, "attendees": []}),
            json!({"organizer": {"email": " "}}),
        ] {
            let raw = json!({"isOwner": true, "event": event}).to_string();
            for actor in ["", "  "] {
                assert_eq!(
                    existing_event_act_reason(Some(&raw), actor),
                    Ok(Some("attendees_forbidden"))
                );
            }
            assert_eq!(
                existing_event_act_reason(Some(&raw), "owner@example.test"),
                Ok(None)
            );
        }
    }

    #[test]
    fn confirmation_checks_existing_event_ownership_and_attendees() {
        let mut wrapper = json!({
            "isOwner": true,
            "event": {
                "organizer": {"name": "Owner", "email": "owner@example.test"},
                "attendees": [{"email":"Owner@example.test"}]
            }
        });
        assert_eq!(
            existing_event_act_reason(Some(&wrapper.to_string()), "owner@example.test"),
            Ok(None)
        );
        for actor in ["other@example.test", ""] {
            assert_eq!(
                existing_event_act_reason(Some(&wrapper.to_string()), actor),
                Ok(Some("attendees_forbidden"))
            );
        }
        for organizer in [json!("owner@example.test"), json!({"email": false})] {
            wrapper["event"]["organizer"] = organizer;
            assert!(matches!(
                existing_event_act_reason(Some(&wrapper.to_string()), "owner@example.test"),
                Err(AgentError::Unavailable(_))
            ));
        }
        // Empty organizer falls back to caller email (matches agent_calendar_propose_mutate.sql).
        wrapper["event"]["organizer"] = json!({"email": "  "});
        assert_eq!(
            existing_event_act_reason(Some(&wrapper.to_string()), "owner@example.test"),
            Ok(None)
        );
        wrapper["event"]["attendees"][0]["email"] = json!("guest@example.test");
        assert_eq!(
            existing_event_act_reason(Some(&wrapper.to_string()), "owner@example.test"),
            Ok(Some("attendees_forbidden"))
        );
        wrapper["isOwner"] = json!(false);
        assert_eq!(
            existing_event_act_reason(Some(&wrapper.to_string()), "owner@example.test"),
            Ok(Some("shared_calendar_forbidden"))
        );
        assert!(matches!(
            existing_event_act_reason(None, "owner@example.test"),
            Err(AgentError::NotFound(_))
        ));
        for invalid in [
            "invalid",
            r#"{"event":{}}"#,
            r#"{"isOwner":true,"event":{"attendees":[{}]}}"#,
        ] {
            assert!(matches!(
                existing_event_act_reason(Some(invalid), "owner@example.test"),
                Err(AgentError::Unavailable(_))
            ));
        }
    }

    #[test]
    fn update_confirmation_distinguishes_omitted_and_empty_attendees() {
        assert_eq!(
            calendar_update_summary(7, None),
            "Update calendar event #7 (attendee list not supplied)"
        );
        assert_eq!(
            calendar_update_summary(7, Some(&[])),
            "Update calendar event #7 (0 attendee(s))"
        );
    }

    #[test]
    fn rejects_attendees_shared_calendar_and_delete_before_db() {
        let base = AgentCalendarMutateRequest {
            action: "create".into(),
            event_id: None,
            calendar_id: None,
            mailbox_id: None,
            delegated_from: None,
            title: Some("Solo block".into()),
            description: None,
            location: None,
            start: Some("2026-12-04T10:00:00Z".into()),
            end: Some("2026-12-04T11:00:00Z".into()),
            all_day: None,
            timezone: None,
            status: None,
            free_busy_status: None,
            privacy: None,
            recurrence_rule: None,
            attendees: None,
            ttl_seconds: None,
        };

        let mut with_attendees = base.clone();
        with_attendees.attendees = Some(vec![AgentCalendarAttendeeInput {
            name: None,
            email: "bob@example.com".into(),
            role: None,
        }]);
        assert_eq!(
            precheck_calendar_mutate_request(&with_attendees, Some(42))
                .unwrap_err()
                .1,
            "attendees_forbidden"
        );

        let mut cross_mbox = base.clone();
        cross_mbox.mailbox_id = Some(99);
        for primary in [None, Some(42)] {
            assert_eq!(
                precheck_calendar_mutate_request(&cross_mbox, primary)
                    .unwrap_err()
                    .1,
                "shared_calendar_forbidden"
            );
        }
        assert!(precheck_calendar_mutate_request(&cross_mbox, Some(99)).is_ok());

        let mut mutation = base;
        mutation.event_id = Some("7".into());
        mutation.action = "update".into();
        mutation.status = Some("confirmed".into());
        assert!(precheck_calendar_mutate_request(&mutation, Some(42)).is_ok());
        for (action, status) in [
            ("delete", None),
            ("cancel", None),
            ("update", Some(" CANCELLED ")),
        ] {
            mutation.action = action.into();
            mutation.status = status.map(str::to_owned);
            assert_eq!(
                precheck_calendar_mutate_request(&mutation, Some(42))
                    .unwrap_err()
                    .1,
                "delete_requires_act"
            );
        }
    }
}
