//! Calendar tools (`calendar_list`, `calendar_get`, `calendar_freebusy`, `calendar_propose_mutate`)
//! for Agent Access (`#721`, `#723`, ARCH-039).

use crate::{
    deadline,
    framing::{
        clamp_list_limit, frame_untrusted_content, sanitize_plain_text, truncate_utf8,
        MAX_ITEM_CONTENT_BYTES, MAX_LIST_ITEMS, MAX_RESPONSE_BYTES,
    },
    mailbox_envelope, map_principal_error, parse_reducer_json_owned, parse_strict_utc_secs,
    record_agent_audit, sql, unwrap_user_outcome, validate_rfc3339_arg, AgentError,
};
use serde_json::{json, Map, Value};
use setjoin_authz::{
    policy_gate::GateAdmission,
    principals::{AgentPrincipal, CalendarCapability, TxFactory},
};
use setjoin_contracts::ids::MailboxId;
use setjoin_edge_contract::generated::{
    AgentCalendarAttendee, AgentCalendarBusyInterval, AgentCalendarEventResponse,
    AgentCalendarEventSummary, AgentCalendarFreeBusyEntry, AgentCalendarFreeBusyRequest,
    AgentCalendarFreeBusyResponse, AgentCalendarListResponse, AgentCalendarMutateRequest,
    AgentCalendarMutateResponse, AgentCalendarSummary, AgentMailAddress,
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
            Some("calendar"),
            &[],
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
                    Some("calendar"),
                    &[raw_id.to_string()],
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

fn freebusy_status(status: &str, transp: &str) -> String {
    if status == "tentative" {
        "tentative".to_owned()
    } else if transp == "TRANSPARENT" {
        "free".to_owned()
    } else {
        "busy".to_owned()
    }
}

fn non_empty_opt(v: Option<&str>) -> Option<String> {
    v.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

async fn shared_calendar_list(
    tx: &TxFactory,
    agent: &AgentPrincipal,
    owner_email: &str,
    calendar_id: Option<i64>,
    after: Option<&str>,
    before: Option<&str>,
    query: Option<&str>,
    limit: i32,
    offset: i32,
) -> Result<AgentCalendarListResponse, AgentError> {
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
    if let Some(arr) = cal_json.get("list").and_then(Value::as_array) {
        for c in arr.iter().take(MAX_LIST_ITEMS) {
            let cid = c.get("id").and_then(Value::as_str).unwrap_or("").to_owned();
            let may_details = c
                .get("myRights")
                .and_then(|r| r.get("mayReadDetails"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            may_read_details_by_cal.insert(cid.clone(), may_details);
            if let Some(filter_cid) = calendar_id {
                if cid != filter_cid.to_string() {
                    continue;
                }
            }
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
            let title_raw = ev.get("title").and_then(Value::as_str).unwrap_or("");
            let desc_raw = ev.get("description").and_then(Value::as_str);
            let loc_raw = ev.get("location").and_then(Value::as_str);
            let rrule_raw = ev.get("recurrenceRule").and_then(Value::as_str);
            let may_details = may_read_details_by_cal.get(&cid).copied().unwrap_or(false);
            let redacted = !may_details
                || (title_raw == "Busy"
                    && desc_raw.is_none()
                    && loc_raw.is_none()
                    && rrule_raw.is_none());

            let clean_title = sanitize_plain_text(title_raw);
            if let Some(ref q) = needle {
                // Only match against non-redacted visible fields; never probe hidden CONFIDENTIAL content.
                let title_match = clean_title.to_ascii_lowercase().contains(q);
                let desc_match = !redacted
                    && desc_raw
                        .map(sanitize_plain_text)
                        .is_some_and(|d| d.to_ascii_lowercase().contains(q));
                if !title_match && !desc_match {
                    continue;
                }
            }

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
                status: ev
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("confirmed")
                    .to_owned(),
                free_busy_status: if ev.get("status").and_then(Value::as_str) == Some("tentative") {
                    "tentative".into()
                } else {
                    "busy".into()
                },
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
        truncated: false,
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

    let mut resp = if is_foreign_owner {
        let target_owner = owner_email_opt.as_deref().unwrap_or("");
        shared_calendar_list(
            tx,
            agent,
            target_owner,
            params.calendar_id,
            after.as_deref(),
            before.as_deref(),
            query.as_deref(),
            limit,
            offset,
        )
        .await?
    } else {
        let cal_rows = tx
            .run_calendar_read_contract(&cal_cap, &sql::CALENDAR_LIST_OWNED, &[&mb_id])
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
                    let shared_resp = shared_calendar_list(
                        tx,
                        agent,
                        &target_owner,
                        Some(cid),
                        after.as_deref(),
                        before.as_deref(),
                        query.as_deref(),
                        limit,
                        offset,
                    )
                    .await?;
                    let target_ids: Vec<String> =
                        shared_resp.events.iter().map(|e| e.id.clone()).collect();
                    let _ = record_agent_audit(
                        tx,
                        agent,
                        "calendar_list",
                        Some("calendar"),
                        &target_ids,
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
                        Some("calendar"),
                        &[cid.to_string()],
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
                free_busy_status: freebusy_status(&status, &transp),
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

    while serde_json::to_vec(&resp).map_or(false, |b| b.len() > MAX_RESPONSE_BYTES)
        && !resp.events.is_empty()
    {
        resp.events.pop();
        resp.has_more = true;
        resp.truncated = true;
    }

    let target_ids: Vec<String> = resp.events.iter().map(|e| e.id.clone()).collect();
    let _ = record_agent_audit(
        tx,
        agent,
        "calendar_list",
        Some("calendar"),
        &target_ids,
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

pub async fn calendar_get(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    event_id_raw: &str,
    owner_email: Option<&str>,
    mailbox_id: Option<i64>,
) -> Result<AgentCalendarEventResponse, AgentError> {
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
                Some("calendar_event"),
                &[event_id.to_string()],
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
                Some("calendar_event"),
                &[event_id.to_string()],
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
            free_busy_status: if status == "tentative" {
                "tentative".into()
            } else {
                "busy".into()
            },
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
            free_busy_status: ev_val
                .get("freeBusyStatus")
                .and_then(Value::as_str)
                .unwrap_or(if status == "tentative" {
                    "tentative"
                } else {
                    "busy"
                })
                .to_owned(),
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

    if let Ok(encoded) = serde_json::to_vec(&resp) {
        if encoded.len() > MAX_RESPONSE_BYTES {
            let excess = encoded.len() - MAX_RESPONSE_BYTES;
            if let Some(body) = resp.body.as_mut() {
                let keep = body.content.len().saturating_sub(excess + 32);
                let (sliced, _) = truncate_utf8(&body.content, keep);
                body.content = sliced.to_owned();
                body.truncated = true;
            }
        }
    }

    let _ = record_agent_audit(
        tx,
        agent,
        "calendar_get",
        Some("calendar_event"),
        &[id],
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
    let start_secs = parse_strict_utc_secs(&start)
        .ok_or_else(|| AgentError::InvalidArgument("invalid start timestamp".into()))?;
    let end_secs = parse_strict_utc_secs(&end)
        .ok_or_else(|| AgentError::InvalidArgument("invalid end timestamp".into()))?;
    if end_secs <= start_secs {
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
        let intervals = parse_intervals(
            fb_json
                .as_array()
                .and_then(|a| a.first())
                .and_then(|e| e.get("intervals")),
        );
        entries.push(AgentCalendarFreeBusyEntry {
            target_type: "user".to_owned(),
            target_id: mb_id.to_string(),
            email: Some(admission.email().to_owned()),
            intervals,
        });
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
                    let uid_str = item.get("userId").and_then(Value::as_str).unwrap_or("");
                    intervals_by_mb
                        .insert(uid_str.to_owned(), parse_intervals(item.get("intervals")));
                }
            }
        }

        for (email, target_mb) in resolved_mbs {
            let (target_id, intervals) = match target_mb {
                Some(tmb) => {
                    let k = tmb.to_string();
                    let iv = intervals_by_mb.get(&k).cloned().unwrap_or_default();
                    (k, iv)
                }
                None => (email.clone(), Vec::new()),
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
                    for item in arr {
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
                            intervals: parse_intervals(item.get("intervals")),
                        });
                    }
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

    while serde_json::to_vec(&resp).map_or(false, |b| b.len() > MAX_RESPONSE_BYTES)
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
        Some("calendar_freebusy"),
        &target_ids,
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

fn parse_intervals(raw: Option<&Value>) -> Vec<AgentCalendarBusyInterval> {
    let Some(arr) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .take(256)
        .filter_map(|iv| {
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

fn parse_positive_cal_id(raw: &str, field: &str) -> Result<i64, AgentError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AgentError::InvalidArgument(format!(
            "{field} must be a positive integer"
        )));
    }
    trimmed
        .parse::<i64>()
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| AgentError::InvalidArgument(format!("{field} must be a positive integer")))
}

fn precheck_calendar_mutate_request(
    req: &AgentCalendarMutateRequest,
    own_mailbox_id: i64,
) -> Result<(), (AgentError, &'static str)> {
    if let Some(req_mb) = req.mailbox_id {
        if req_mb != own_mailbox_id {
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
    if req.action.trim().eq_ignore_ascii_case("delete") {
        return Err((
            AgentError::Forbidden(
                "deleting calendar events requires calendar:act confirmation".into(),
            ),
            "delete_requires_act",
        ));
    }
    Ok(())
}

pub async fn calendar_propose_mutate(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    req: AgentCalendarMutateRequest,
) -> Result<AgentCalendarMutateResponse, AgentError> {
    if !agent.has_scope("calendar:write_local") {
        let _ = record_agent_audit(
            tx,
            agent,
            "calendar_propose_mutate",
            Some("calendar_event"),
            &[],
            "denied",
            &json!({"reason": "missing_scope", "required_scope": "calendar:write_local", "transport": transport}),
            client_ip,
        )
        .await;
        return Err(AgentError::Forbidden(
            "missing calendar:write_local scope".into(),
        ));
    }

    let mb_principal = admission
        .mint_primary_mailbox(tx)
        .await
        .map_err(map_principal_error)?;
    if !mb_principal.authority().is_owner() {
        return Err(AgentError::Forbidden(
            "calendar:write_local only allows own-calendar mutations".into(),
        ));
    }
    let cal_cap = mb_principal
        .require_manage_calendar()
        .map_err(|_| AgentError::Forbidden("calendar write permission denied".into()))?;
    let mb_id = cal_cap.mailbox().get();

    if let Err((err, reason)) = precheck_calendar_mutate_request(&req, mb_id) {
        let target_ids: Vec<String> = req.event_id.into_iter().collect();
        let _ = record_agent_audit(
            tx,
            agent,
            "calendar_propose_mutate",
            Some("calendar_event"),
            &target_ids,
            "denied",
            &json!({"mailbox_id": mb_id, "reason": reason, "transport": transport}),
            client_ip,
        )
        .await;
        return Err(err);
    }

    let action = req.action.trim().to_ascii_lowercase();
    if action != "create" && action != "update" {
        return Err(AgentError::InvalidArgument(
            "action must be 'create' or 'update'".into(),
        ));
    }

    let event_id_opt = match action.as_str() {
        "create" => {
            if req
                .event_id
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
            {
                return Err(AgentError::InvalidArgument(
                    "eventId must not be provided when action is 'create'".into(),
                ));
            }
            None
        }
        "update" => {
            let raw = req
                .event_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AgentError::InvalidArgument(
                        "eventId is required when action is 'update'".into(),
                    )
                })?;
            Some(parse_positive_cal_id(raw, "eventId")?)
        }
        _ => unreachable!(),
    };

    let start = validate_rfc3339_arg(req.start.as_deref(), "start")?;
    let end = validate_rfc3339_arg(req.end.as_deref(), "end")?;
    if action == "create" && (start.is_none() || end.is_none()) {
        return Err(AgentError::InvalidArgument(
            "start and end are required when creating a calendar event".into(),
        ));
    }
    if let (Some(s), Some(e)) = (start.as_deref(), end.as_deref()) {
        let s_secs = parse_strict_utc_secs(s)
            .ok_or_else(|| AgentError::InvalidArgument("invalid start timestamp".into()))?;
        let e_secs = parse_strict_utc_secs(e)
            .ok_or_else(|| AgentError::InvalidArgument("invalid end timestamp".into()))?;
        if e_secs < s_secs {
            return Err(AgentError::InvalidArgument(
                "end must not precede start".into(),
            ));
        }
    }

    let mut payload = Map::new();
    if let Some(cal_id) = non_empty_opt(req.calendar_id.as_deref()) {
        let _ = parse_positive_cal_id(&cal_id, "calendarId")?;
        payload.insert("calendarId".into(), Value::String(cal_id));
    }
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

    let payload_json = Value::Object(payload).to_string();
    let uid = agent.user().get();
    let actor_email = "";
    let env = mailbox_envelope(
        agent.user(),
        cal_cap.mailbox(),
        &format!("calendar-mutate:{}:{}", agent.grant_id(), mb_id),
        &payload_json,
    );

    let outcome = tx
        .run_calendar_write_contract_pipelined(
            &cal_cap,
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
            None,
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
                Some("calendar_event"),
                std::slice::from_ref(&event_id),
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
            Ok(AgentCalendarMutateResponse {
                action,
                event_id,
                calendar_id,
                state,
            })
        }
        "attendees_forbidden" => {
            let _ = record_agent_audit(
                tx,
                agent,
                "calendar_propose_mutate",
                Some("calendar_event"),
                &req_ids,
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
                Some("calendar_event"),
                &req_ids,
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
                Some("calendar_event"),
                &req_ids,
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
                Some("calendar_event"),
                &req_ids,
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
                Some("calendar_event"),
                &req_ids,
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
        };

        let mut with_attendees = base.clone();
        with_attendees.attendees = Some(vec![AgentCalendarAttendeeInput {
            name: None,
            email: "bob@example.com".into(),
            role: None,
        }]);
        assert_eq!(
            precheck_calendar_mutate_request(&with_attendees, 42)
                .unwrap_err()
                .1,
            "attendees_forbidden"
        );

        let mut cross_mbox = base.clone();
        cross_mbox.mailbox_id = Some(99);
        assert_eq!(
            precheck_calendar_mutate_request(&cross_mbox, 42)
                .unwrap_err()
                .1,
            "shared_calendar_forbidden"
        );

        let mut delete_req = base;
        delete_req.action = "delete".into();
        assert_eq!(
            precheck_calendar_mutate_request(&delete_req, 42)
                .unwrap_err()
                .1,
            "delete_requires_act"
        );
    }
}
