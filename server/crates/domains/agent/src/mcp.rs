//! Stateless Streamable HTTP MCP JSON-RPC shell (`ProtocolSurface::Agent` ONLY).
use crate::{
    calendar::{self, CalendarListQuery},
    chat::{self, ChatChannelListQuery, ChatReadMessagesQuery},
    drive::{self, DriveBlobReader, DriveBlobWriter},
    mail, record_agent_audit, AgentError,
};
use serde_json::{json, Value};
use setjoin_authz::{
    policy_gate::GateAdmission,
    principals::{AgentPrincipal, TxFactory},
};
use setjoin_edge_contract::generated::{
    AgentCalendarAttendeeInput, AgentCalendarFreeBusyRequest, AgentCalendarMutateRequest,
    AgentDriveSearchRequest, AgentDriveWriteDraftRequest, AgentMailAddressInput,
    AgentMailOrganizeRequest, AgentMailSearchRequest, AgentMailUpsertDraftRequest, AgentMeResponse,
};

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum McpDispatch {
    JsonResponse(Value),
    Accepted,
}

pub fn agent_me(agent: &AgentPrincipal) -> AgentMeResponse {
    AgentMeResponse {
        user_id: agent.user().get(),
        grant_id: agent.grant_id().to_owned(),
        client_id: agent.client_id().to_owned(),
        token_kind: agent.token_kind().to_owned(),
        scopes: agent.scopes().iter().cloned().collect(),
        allow_delegated_mailboxes: agent.allow_delegated_mailboxes(),
    }
}

pub async fn handle_jsonrpc(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    drive_blobs: Option<&dyn DriveBlobReader>,
    drive_writer: Option<&dyn DriveBlobWriter>,
    client_ip: &str,
    body: &[u8],
) -> McpDispatch {
    let Ok(req) = serde_json::from_slice::<Value>(body) else {
        let _ = record_agent_audit(
            tx,
            agent,
            "mcp.parse",
            None,
            &[],
            "error",
            &json!({"code": -32700}),
            client_ip,
        )
        .await;
        return McpDispatch::JsonResponse(rpc_error(Value::Null, -32700, "Parse error"));
    };

    if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return McpDispatch::JsonResponse(rpc_error(
            req.get("id").cloned().unwrap_or(Value::Null),
            -32600,
            "Invalid Request",
        ));
    }
    let Some(method) = req.get("method").and_then(Value::as_str) else {
        return McpDispatch::JsonResponse(rpc_error(
            req.get("id").cloned().unwrap_or(Value::Null),
            -32600,
            "Invalid Request",
        ));
    };
    let id = req.get("id").cloned();

    // JSON-RPC notifications omit `id`.
    if id.is_none() || id == Some(Value::Null) && method.starts_with("notifications/") {
        if method == "notifications/initialized" {
            let _ = record_agent_audit(
                tx,
                agent,
                "notifications/initialized",
                None,
                &[],
                "ok",
                &json!({}),
                client_ip,
            )
            .await;
        }
        return McpDispatch::Accepted;
    }
    let rpc_id = id.unwrap_or(Value::Null);
    let params = req.get("params").cloned().unwrap_or(Value::Null);

    match method {
        "initialize" => {
            let client_version = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(MCP_PROTOCOL_VERSION);
            let _ = record_agent_audit(
                tx,
                agent,
                "initialize",
                Some("agent_grant"),
                &[agent.grant_id().to_owned()],
                "ok",
                &json!({"protocol_version": client_version}),
                client_ip,
            )
            .await;
            McpDispatch::JsonResponse(rpc_ok(
                rpc_id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "setjoin-mcp",
                        "version": "0.1.0"
                    }
                }),
            ))
        }
        "ping" => {
            let _ =
                record_agent_audit(tx, agent, "ping", None, &[], "ok", &json!({}), client_ip).await;
            McpDispatch::JsonResponse(rpc_ok(rpc_id, json!({})))
        }
        "tools/list" => {
            let tools = foundation_tools(agent);
            let _ = record_agent_audit(
                tx,
                agent,
                "tools/list",
                Some("agent_grant"),
                &[agent.grant_id().to_owned()],
                "ok",
                &json!({"tool_count": tools.len()}),
                client_ip,
            )
            .await;
            McpDispatch::JsonResponse(rpc_ok(rpc_id, json!({ "tools": tools })))
        }
        "tools/call" => {
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            dispatch_tool_call(
                tx,
                admission,
                agent,
                drive_blobs,
                drive_writer,
                client_ip,
                rpc_id,
                tool_name,
                args,
            )
            .await
        }
        other => {
            let _ = record_agent_audit(
                tx,
                agent,
                "mcp.unknown_method",
                None,
                &[other.chars().take(64).collect()],
                "error",
                &json!({"code": -32601}),
                client_ip,
            )
            .await;
            McpDispatch::JsonResponse(rpc_error(rpc_id, -32601, "Method not found"))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_tool_call(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    drive_blobs: Option<&dyn DriveBlobReader>,
    drive_writer: Option<&dyn DriveBlobWriter>,
    client_ip: &str,
    rpc_id: Value,
    tool_name: &str,
    args: Value,
) -> McpDispatch {
    match tool_name {
        "agent_who_am_i" => {
            let me = agent_me(agent);
            let _ = record_agent_audit(
                tx,
                agent,
                "tools/call",
                Some("tool"),
                &[tool_name.to_owned()],
                "ok",
                &json!({"tool": tool_name}),
                client_ip,
            )
            .await;
            tool_ok(rpc_id, &me)
        }
        "mail_search" => {
            let req = AgentMailSearchRequest {
                query: arg_str(&args, &["query", "q"]),
                from: arg_str(&args, &["from"]),
                subject: arg_str(&args, &["subject"]),
                folder: arg_str(&args, &["folder"]),
                unread_only: arg_bool(&args, &["unreadOnly", "unread_only"]),
                has_attachment: arg_bool(&args, &["hasAttachment", "has_attachment"]),
                after: arg_str(&args, &["after"]),
                before: arg_str(&args, &["before"]),
                mailbox_id: arg_i64(&args, &["mailboxId", "mailbox_id"]),
                limit: arg_i32(&args, &["limit"]),
                offset: arg_i32(&args, &["offset"]),
            };
            match mail::mail_search(tx, admission, agent, client_ip, "mcp", req).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        "mail_get_thread" => {
            let Some(thread_id) = arg_str(&args, &["threadId", "thread_id"]) else {
                return tool_err(
                    rpc_id,
                    AgentError::InvalidArgument("thread_id is required".into()),
                );
            };
            let mailbox_id = arg_i64(&args, &["mailboxId", "mailbox_id"]);
            match mail::mail_get_thread(
                tx, admission, agent, client_ip, "mcp", &thread_id, mailbox_id,
            )
            .await
            {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        "calendar_list" => {
            let query_params = CalendarListQuery {
                calendar_id: arg_i64(&args, &["calendarId", "calendar_id"]),
                owner_email: arg_str(&args, &["ownerEmail", "owner_email"]),
                mailbox_id: arg_i64(&args, &["mailboxId", "mailbox_id"]),
                after: arg_str(&args, &["after", "start"]),
                before: arg_str(&args, &["before", "end"]),
                query: arg_str(&args, &["query", "q"]),
                limit: arg_i32(&args, &["limit"]),
                offset: arg_i32(&args, &["offset"]),
            };
            match calendar::calendar_list(tx, admission, agent, client_ip, "mcp", query_params)
                .await
            {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        "calendar_get" => {
            let Some(event_id) = arg_str_or_int(&args, &["eventId", "event_id", "id"]) else {
                return tool_err(
                    rpc_id,
                    AgentError::InvalidArgument("event_id is required".into()),
                );
            };
            let owner_email = arg_str(&args, &["ownerEmail", "owner_email"]);
            let mailbox_id = arg_i64(&args, &["mailboxId", "mailbox_id"]);
            match calendar::calendar_get(
                tx,
                admission,
                agent,
                client_ip,
                "mcp",
                &event_id,
                owner_email.as_deref(),
                mailbox_id,
            )
            .await
            {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        "calendar_freebusy" => {
            let Some(start) = arg_str(&args, &["start"]) else {
                return tool_err(
                    rpc_id,
                    AgentError::InvalidArgument("start is required".into()),
                );
            };
            let Some(end) = arg_str(&args, &["end"]) else {
                return tool_err(
                    rpc_id,
                    AgentError::InvalidArgument("end is required".into()),
                );
            };
            let req = AgentCalendarFreeBusyRequest {
                start,
                end,
                emails: arg_str_vec(&args, &["emails"]),
                calendar_ids: arg_i64_vec(&args, &["calendarIds", "calendar_ids"]),
                mailbox_id: arg_i64(&args, &["mailboxId", "mailbox_id"]),
            };
            match calendar::calendar_freebusy(tx, admission, agent, client_ip, "mcp", req).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        "drive_search" => {
            let req = AgentDriveSearchRequest {
                query: arg_str(&args, &["query", "q"]),
                space_id: arg_i64(&args, &["spaceId", "space_id"]),
                limit: arg_i32(&args, &["limit"]),
                offset: arg_i32(&args, &["offset"]),
            };
            match drive::drive_search(tx, agent, client_ip, "mcp", req).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        "drive_read_text" => {
            let Some(node_id) = arg_i64(&args, &["nodeId", "node_id", "fileId", "file_id", "id"])
            else {
                return tool_err(
                    rpc_id,
                    AgentError::InvalidArgument("node_id is required".into()),
                );
            };
            let version_id = arg_i64(&args, &["versionId", "version_id"]);
            match drive::drive_read_text(
                tx,
                agent,
                drive_blobs,
                client_ip,
                "mcp",
                node_id,
                version_id,
            )
            .await
            {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        "chat_list_channels" => {
            let q = ChatChannelListQuery {
                query: arg_str(&args, &["query", "q"]),
                limit: arg_i32(&args, &["limit"]),
                offset: arg_i32(&args, &["offset"]),
            };
            match chat::chat_list_channels(tx, agent, client_ip, "mcp", q).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        "chat_read_messages" => {
            let Some(channel_id) = arg_i64(&args, &["channelId", "channel_id", "id"]) else {
                return tool_err(
                    rpc_id,
                    AgentError::InvalidArgument("channel_id is required".into()),
                );
            };
            let q = ChatReadMessagesQuery {
                channel_id,
                before_seq: arg_i64(&args, &["beforeSeq", "before_seq"]),
                around_seq: arg_i64(&args, &["aroundSeq", "around_seq"]),
                limit: arg_i32(&args, &["limit"]),
            };
            match chat::chat_read_messages(tx, agent, client_ip, "mcp", q).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        "mail_upsert_draft" => {
            let to = match arg_addr_inputs(&args, &["to"]) {
                Ok(v) => v,
                Err(err) => return tool_err(rpc_id, err),
            };
            let cc = match arg_addr_inputs(&args, &["cc"]) {
                Ok(v) => v,
                Err(err) => return tool_err(rpc_id, err),
            };
            let bcc = match arg_addr_inputs(&args, &["bcc"]) {
                Ok(v) => v,
                Err(err) => return tool_err(rpc_id, err),
            };
            let req = AgentMailUpsertDraftRequest {
                draft_id: arg_str_or_int(&args, &["draftId", "draft_id"]),
                mailbox_id: arg_i64(&args, &["mailboxId", "mailbox_id"]),
                to,
                cc,
                bcc,
                subject: arg_str(&args, &["subject"]),
                body_text: arg_str(&args, &["bodyText", "body_text"]),
                in_reply_to: arg_str(&args, &["inReplyTo", "in_reply_to"]),
                references: arg_str(&args, &["references"]),
            };
            match mail::mail_upsert_draft(tx, admission, agent, client_ip, "mcp", req).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        "mail_organize" => {
            let Some(message_ids) = arg_str_or_int_vec(&args, &["messageIds", "message_ids"])
            else {
                return tool_err(
                    rpc_id,
                    AgentError::InvalidArgument("message_ids is required".into()),
                );
            };
            let req = AgentMailOrganizeRequest {
                message_ids,
                mailbox_id: arg_i64(&args, &["mailboxId", "mailbox_id"]),
                mark_read: arg_bool(&args, &["markRead", "mark_read"]),
                flagged: arg_bool(&args, &["flagged"]),
                add_tags: arg_str_vec(&args, &["addTags", "add_tags"]),
                remove_tags: arg_str_vec(&args, &["removeTags", "remove_tags"]),
                move_to_folder: arg_str(&args, &["moveToFolder", "move_to_folder"]),
                archive: arg_bool(&args, &["archive"]),
                snooze_until: arg_str(&args, &["snoozeUntil", "snooze_until"]),
            };
            match mail::mail_organize(tx, admission, agent, client_ip, "mcp", req).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        "calendar_propose_mutate" => {
            let Some(action) = arg_str(&args, &["action"]) else {
                return tool_err(
                    rpc_id,
                    AgentError::InvalidArgument("action is required".into()),
                );
            };
            let attendees = match arg_attendee_inputs(&args, &["attendees"]) {
                Ok(v) => v,
                Err(err) => return tool_err(rpc_id, err),
            };
            let req = AgentCalendarMutateRequest {
                action,
                event_id: arg_str_or_int(&args, &["eventId", "event_id"]),
                calendar_id: arg_str_or_int(&args, &["calendarId", "calendar_id"]),
                mailbox_id: arg_i64(&args, &["mailboxId", "mailbox_id"]),
                delegated_from: arg_str(&args, &["delegatedFrom", "delegated_from"]),
                title: arg_str(&args, &["title"]),
                description: arg_str(&args, &["description"]),
                location: arg_str(&args, &["location"]),
                start: arg_str(&args, &["start"]),
                end: arg_str(&args, &["end"]),
                all_day: arg_bool(&args, &["allDay", "all_day", "isAllDay"]),
                timezone: arg_str(&args, &["timezone", "timeZone"]),
                status: arg_str(&args, &["status"]),
                free_busy_status: arg_str(&args, &["freeBusyStatus", "free_busy_status"]),
                privacy: arg_str(&args, &["privacy"]),
                recurrence_rule: arg_str(&args, &["recurrenceRule", "recurrence_rule"]),
                attendees,
            };
            match calendar::calendar_propose_mutate(tx, admission, agent, client_ip, "mcp", req)
                .await
            {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        "drive_write_draft" => {
            let Some(content) = arg_str(&args, &["content"]) else {
                return tool_err(
                    rpc_id,
                    AgentError::InvalidArgument("content is required".into()),
                );
            };
            let req = AgentDriveWriteDraftRequest {
                space_id: arg_i64(&args, &["spaceId", "space_id"]),
                parent_id: arg_i64(&args, &["parentId", "parent_id"]),
                node_id: arg_str_or_int(&args, &["nodeId", "node_id", "fileId", "file_id"]),
                name: arg_str(&args, &["name"]),
                content_type: arg_str(&args, &["contentType", "content_type"]),
                content,
                base_version_id: arg_str_or_int(&args, &["baseVersionId", "base_version_id"]),
                note: arg_str(&args, &["note"]),
            };
            match drive::drive_write_draft(tx, drive_writer, agent, client_ip, "mcp", req).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        _ => {
            let _ = record_agent_audit(
                tx,
                agent,
                "tools/call",
                Some("tool"),
                &[tool_name.to_owned()],
                "error",
                &json!({"tool": tool_name, "reason": "tool_not_found"}),
                client_ip,
            )
            .await;
            McpDispatch::JsonResponse(rpc_error(rpc_id, -32601, "Unknown MCP tool"))
        }
    }
}

fn tool_ok<T: serde::Serialize>(rpc_id: Value, val: &T) -> McpDispatch {
    let text = serde_json::to_string(val).unwrap_or_else(|_| "{}".into());
    McpDispatch::JsonResponse(rpc_ok(
        rpc_id,
        json!({
            "content": [{ "type": "text", "text": text }],
            "isError": false
        }),
    ))
}

fn tool_err(rpc_id: Value, err: AgentError) -> McpDispatch {
    let (code, message) = match err {
        AgentError::FeatureDisabled => ("agent_access_disabled", "Agent access is disabled".into()),
        AgentError::StepUpRequired { reason, .. } => ("step_up_required", reason),
        AgentError::InvalidArgument(m) => ("invalid_arguments", m),
        AgentError::Forbidden(m) => ("forbidden", m),
        AgentError::NotFound(m) => ("not_found", m),
        AgentError::Unavailable(m) => ("unavailable", m),
    };
    let text = json!({ "error": code, "message": message }).to_string();
    McpDispatch::JsonResponse(rpc_ok(
        rpc_id,
        json!({
            "content": [{ "type": "text", "text": text }],
            "isError": true
        }),
    ))
}

fn arg_str(args: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = args.get(*k).and_then(Value::as_str) {
            return Some(s.to_owned());
        }
    }
    None
}

fn arg_str_or_int(args: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(v) = args.get(*k) {
            if let Some(s) = v.as_str() {
                return Some(s.to_owned());
            }
            if let Some(n) = v.as_i64() {
                return Some(n.to_string());
            }
        }
    }
    None
}

fn arg_bool(args: &Value, keys: &[&str]) -> Option<bool> {
    for k in keys {
        if let Some(b) = args.get(*k).and_then(Value::as_bool) {
            return Some(b);
        }
    }
    None
}

fn arg_i64(args: &Value, keys: &[&str]) -> Option<i64> {
    for k in keys {
        if let Some(v) = args.get(*k) {
            if let Some(n) = v.as_i64() {
                return Some(n);
            }
            if let Some(s) = v.as_str() {
                if let Ok(n) = s.trim().parse::<i64>() {
                    return Some(n);
                }
            }
        }
    }
    None
}

fn arg_i32(args: &Value, keys: &[&str]) -> Option<i32> {
    arg_i64(args, keys).and_then(|v| i32::try_from(v).ok())
}

fn arg_str_vec(args: &Value, keys: &[&str]) -> Option<Vec<String>> {
    for k in keys {
        if let Some(arr) = args.get(*k).and_then(Value::as_array) {
            return Some(
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect(),
            );
        }
    }
    None
}

fn arg_i64_vec(args: &Value, keys: &[&str]) -> Option<Vec<i64>> {
    for k in keys {
        if let Some(arr) = args.get(*k).and_then(Value::as_array) {
            return Some(
                arr.iter()
                    .filter_map(|v| {
                        v.as_i64()
                            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
                    })
                    .collect(),
            );
        }
    }
    None
}

fn arg_str_or_int_vec(args: &Value, keys: &[&str]) -> Option<Vec<String>> {
    for k in keys {
        if let Some(arr) = args.get(*k).and_then(Value::as_array) {
            return Some(
                arr.iter()
                    .filter_map(|v| {
                        v.as_str()
                            .map(str::to_owned)
                            .or_else(|| v.as_i64().map(|n| n.to_string()))
                    })
                    .collect(),
            );
        }
    }
    None
}

fn arg_addr_inputs(
    args: &Value,
    keys: &[&str],
) -> Result<Option<Vec<AgentMailAddressInput>>, AgentError> {
    for k in keys {
        if let Some(v) = args.get(*k) {
            if v.is_null() {
                return Ok(None);
            }
            let list: Vec<AgentMailAddressInput> = serde_json::from_value(v.clone())
                .map_err(|_| AgentError::InvalidArgument(format!("{k} must be address list")))?;
            return Ok(Some(list));
        }
    }
    Ok(None)
}

fn arg_attendee_inputs(
    args: &Value,
    keys: &[&str],
) -> Result<Option<Vec<AgentCalendarAttendeeInput>>, AgentError> {
    for k in keys {
        if let Some(v) = args.get(*k) {
            if v.is_null() {
                return Ok(None);
            }
            let list: Vec<AgentCalendarAttendeeInput> = serde_json::from_value(v.clone())
                .map_err(|_| AgentError::InvalidArgument(format!("{k} must be attendee list")))?;
            return Ok(Some(list));
        }
    }
    Ok(None)
}

fn readonly_annotations() -> Value {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    })
}

fn write_local_annotations(idempotent: bool) -> Value {
    json!({
        "readOnlyHint": false,
        "destructiveHint": false,
        "idempotentHint": idempotent,
        "openWorldHint": false
    })
}

fn foundation_tools(agent: &AgentPrincipal) -> Vec<Value> {
    let active_scopes: Vec<&str> = agent.scopes().iter().map(String::as_str).collect();
    tool_definitions(&active_scopes)
}

fn tool_definitions(active_scopes: &[&str]) -> Vec<Value> {
    vec![
        json!({
            "name": "agent_who_am_i",
            "description": "Inspect the active AgentGrant identity and live intersected scopes.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": readonly_annotations(),
            "_meta": {
                "activeScopes": active_scopes
            }
        }),
        json!({
            "name": "mail_search",
            "description": "Metadata-first mail search (max 25 items; Spam and Quarantined excluded; delegated mailboxes require grant opt-in).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "from": { "type": "string" },
                    "subject": { "type": "string" },
                    "folder": { "type": "string" },
                    "unread_only": { "type": "boolean" },
                    "has_attachment": { "type": "boolean" },
                    "after": { "type": "string", "format": "date-time" },
                    "before": { "type": "string", "format": "date-time" },
                    "mailbox_id": { "type": "integer" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 25 },
                    "offset": { "type": "integer", "minimum": 0 }
                },
                "additionalProperties": false
            },
            "annotations": readonly_annotations(),
            "_meta": {
                "requiredScope": "mail:read"
            }
        }),
        json!({
            "name": "mail_get_thread",
            "description": "Read a mail thread with untrusted-content framing, HTML/bidi stripping, S/MIME redaction, and executable attachment filtering.",
            "inputSchema": {
                "type": "object",
                "required": ["thread_id"],
                "properties": {
                    "thread_id": { "type": "string" },
                    "mailbox_id": { "type": "integer" }
                },
                "additionalProperties": false
            },
            "annotations": readonly_annotations(),
            "_meta": {
                "requiredScope": "mail:read"
            }
        }),
        json!({
            "name": "calendar_list",
            "description": "List calendars and metadata-first events (max 25 items; honors shared calendar ACLs and CONFIDENTIAL/PRIVATE redaction).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "calendar_id": { "type": "integer" },
                    "owner_email": { "type": "string" },
                    "mailbox_id": { "type": "integer" },
                    "after": { "type": "string", "format": "date-time" },
                    "before": { "type": "string", "format": "date-time" },
                    "query": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 25 },
                    "offset": { "type": "integer", "minimum": 0 }
                },
                "additionalProperties": false
            },
            "annotations": readonly_annotations(),
            "_meta": {
                "requiredScope": "calendar:read"
            }
        }),
        json!({
            "name": "calendar_get",
            "description": "Get a calendar event with untrusted-content framing and CONFIDENTIAL/PRIVATE shared ACL redaction.",
            "inputSchema": {
                "type": "object",
                "required": ["event_id"],
                "properties": {
                    "event_id": { "type": "string" },
                    "owner_email": { "type": "string" },
                    "mailbox_id": { "type": "integer" }
                },
                "additionalProperties": false
            },
            "annotations": readonly_annotations(),
            "_meta": {
                "requiredScope": "calendar:read"
            }
        }),
        json!({
            "name": "calendar_freebusy",
            "description": "Query free/busy intervals for users or calendars honoring calendar_effective_acl.",
            "inputSchema": {
                "type": "object",
                "required": ["start", "end"],
                "properties": {
                    "start": { "type": "string", "format": "date-time" },
                    "end": { "type": "string", "format": "date-time" },
                    "emails": { "type": "array", "items": { "type": "string" }, "maxItems": 25 },
                    "calendar_ids": { "type": "array", "items": { "type": "integer" }, "maxItems": 25 },
                    "mailbox_id": { "type": "integer" }
                },
                "additionalProperties": false
            },
            "annotations": readonly_annotations(),
            "_meta": {
                "requiredScope": "calendar:read"
            }
        }),
        json!({
            "name": "drive_search",
            "description": "Metadata-first Drive search across regular unbound spaces (max 25 items; hard-excludes secure, gxp, chat-bound, and meeting-bound spaces).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "space_id": { "type": "integer" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 25 },
                    "offset": { "type": "integer", "minimum": 0 }
                },
                "additionalProperties": false
            },
            "annotations": readonly_annotations(),
            "_meta": {
                "requiredScope": "drive:read"
            }
        }),
        json!({
            "name": "drive_read_text",
            "description": "Stream and frame plain-text Drive file content (text MIME allowlist, rejects binaries/executables, 64 KiB cap; hard-excludes secure, gxp, chat-bound, and meeting-bound spaces).",
            "inputSchema": {
                "type": "object",
                "required": ["node_id"],
                "properties": {
                    "node_id": { "type": ["string", "integer"] },
                    "version_id": { "type": ["string", "integer"] }
                },
                "additionalProperties": false
            },
            "annotations": readonly_annotations(),
            "_meta": {
                "requiredScope": "drive:read"
            }
        }),
        json!({
            "name": "chat_list_channels",
            "description": "Metadata-first list of joined Chat channels and DMs (max 25 items; marks Federated DM and Federated room provenance).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 25 },
                    "offset": { "type": "integer", "minimum": 0 }
                },
                "additionalProperties": false
            },
            "annotations": readonly_annotations(),
            "_meta": {
                "requiredScope": "chat:read"
            }
        }),
        json!({
            "name": "chat_read_messages",
            "description": "Read framed Chat channel messages (max 25 items, 64 KiB/item, 256 KiB/response; tags Federated DM and Federated room reads with [EXTERNAL FEDERATED] provenance).",
            "inputSchema": {
                "type": "object",
                "required": ["channel_id"],
                "properties": {
                    "channel_id": { "type": ["string", "integer"] },
                    "before_seq": { "type": "integer" },
                    "around_seq": { "type": "integer" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 25 }
                },
                "additionalProperties": false
            },
            "annotations": readonly_annotations(),
            "_meta": {
                "requiredScope": "chat:read"
            }
        }),
        json!({
            "name": "mail_upsert_draft",
            "description": "Create or update a local mail draft (honors grant allow_delegated_mailboxes; never sends external mail).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "draft_id": { "type": ["string", "integer"] },
                    "mailbox_id": { "type": "integer" },
                    "to": { "type": "array", "items": { "type": "object" } },
                    "cc": { "type": "array", "items": { "type": "object" } },
                    "bcc": { "type": "array", "items": { "type": "object" } },
                    "subject": { "type": "string" },
                    "body_text": { "type": "string" },
                    "in_reply_to": { "type": "string" },
                    "references": { "type": "string" }
                },
                "additionalProperties": true
            },
            "annotations": write_local_annotations(false),
            "_meta": {
                "requiredScope": "mail:write_local"
            }
        }),
        json!({
            "name": "mail_organize",
            "description": "Organize messages via read/flag toggles, non-sensitive folders/tags, archive, or snooze (hard-rejects Trash, Spam, and Quarantined).",
            "inputSchema": {
                "type": "object",
                "required": ["message_ids"],
                "properties": {
                    "message_ids": {
                        "type": "array",
                        "items": { "type": ["string", "integer"] },
                        "minItems": 1,
                        "maxItems": 25
                    },
                    "mailbox_id": { "type": "integer" },
                    "mark_read": { "type": "boolean" },
                    "flagged": { "type": "boolean" },
                    "add_tags": { "type": "array", "items": { "type": "string" } },
                    "remove_tags": { "type": "array", "items": { "type": "string" } },
                    "move_to_folder": { "type": "string" },
                    "archive": { "type": "boolean" },
                    "snooze_until": { "type": "string" }
                },
                "additionalProperties": true
            },
            "annotations": write_local_annotations(true),
            "_meta": {
                "requiredScope": "mail:write_local"
            }
        }),
        json!({
            "name": "calendar_propose_mutate",
            "description": "Create or update own non-attendee calendar events (hard-rejects attendee payloads, existing attendee events, shared calendars, and deletions).",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["create", "update"] },
                    "event_id": { "type": ["string", "integer"] },
                    "calendar_id": { "type": ["string", "integer"] },
                    "title": { "type": "string" },
                    "description": { "type": "string" },
                    "location": { "type": "string" },
                    "start": { "type": "string" },
                    "end": { "type": "string" },
                    "all_day": { "type": "boolean" },
                    "timezone": { "type": "string" },
                    "status": { "type": "string" },
                    "free_busy_status": { "type": "string" },
                    "privacy": { "type": "string" },
                    "recurrence_rule": { "type": "string" }
                },
                "additionalProperties": true
            },
            "annotations": write_local_annotations(false),
            "_meta": {
                "requiredScope": "calendar:write_local"
            }
        }),
        json!({
            "name": "drive_write_draft",
            "description": "Create or update a plain-text draft file strictly inside regular Drive spaces (excludes secure, gxp, chat-bound, and meeting-bound spaces; 256 KiB cap).",
            "inputSchema": {
                "type": "object",
                "required": ["content"],
                "properties": {
                    "space_id": { "type": "integer" },
                    "parent_id": { "type": "integer" },
                    "node_id": { "type": ["string", "integer"] },
                    "name": { "type": "string" },
                    "content_type": { "type": "string" },
                    "content": { "type": "string" },
                    "base_version_id": { "type": ["string", "integer"] },
                    "note": { "type": "string" }
                },
                "additionalProperties": true
            },
            "annotations": write_local_annotations(false),
            "_meta": {
                "requiredScope": "drive:write_local"
            }
        }),
    ]
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

pub fn format_sse_message(payload: &Value) -> String {
    let encoded = serde_json::to_string(payload).unwrap_or_else(|_| "{}".into());
    format!("event: message\ndata: {encoded}\n\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_sse_envelope_cleanly() {
        let sse = format_sse_message(&json!({"jsonrpc": "2.0", "id": 1, "result": {}}));
        assert!(sse.starts_with("event: message\ndata: "));
        assert!(sse.ends_with("\n\n"));
    }

    #[test]
    fn readonly_annotations_match_mcp_contract() {
        let ann = readonly_annotations();
        assert_eq!(ann["readOnlyHint"], true);
        assert_eq!(ann["destructiveHint"], false);
        assert_eq!(ann["idempotentHint"], true);
        assert_eq!(ann["openWorldHint"], false);
    }

    #[test]
    fn foundation_tools_include_drive_and_chat_readonly_tools() {
        let tools = tool_definitions(&["drive:read", "chat:read"]);
        for (name, scope) in [
            ("drive_search", "drive:read"),
            ("drive_read_text", "drive:read"),
            ("chat_list_channels", "chat:read"),
            ("chat_read_messages", "chat:read"),
        ] {
            let tool = tools
                .iter()
                .find(|t| t["name"] == name)
                .unwrap_or_else(|| panic!("missing tool {name}"));
            assert_eq!(tool["annotations"]["readOnlyHint"], true, "{name}");
            assert_eq!(tool["annotations"]["destructiveHint"], false, "{name}");
            assert_eq!(tool["annotations"]["idempotentHint"], true, "{name}");
            assert_eq!(tool["annotations"]["openWorldHint"], false, "{name}");
            assert_eq!(tool["_meta"]["requiredScope"], scope, "{name}");
            assert!(tool["inputSchema"]["properties"].is_object(), "{name}");
        }
    }

    #[test]
    fn write_local_tools_expose_accurate_non_destructive_annotations() {
        let tools = tool_definitions(&[
            "mail:write_local",
            "calendar:write_local",
            "drive:write_local",
        ]);
        for (name, scope, idempotent) in [
            ("mail_upsert_draft", "mail:write_local", false),
            ("mail_organize", "mail:write_local", true),
            ("calendar_propose_mutate", "calendar:write_local", false),
            ("drive_write_draft", "drive:write_local", false),
        ] {
            let tool = tools
                .iter()
                .find(|t| t["name"] == name)
                .unwrap_or_else(|| panic!("missing tool {name}"));
            assert_eq!(tool["annotations"]["readOnlyHint"], false, "{name}");
            assert_eq!(tool["annotations"]["destructiveHint"], false, "{name}");
            assert_eq!(tool["annotations"]["idempotentHint"], idempotent, "{name}");
            assert_eq!(tool["annotations"]["openWorldHint"], false, "{name}");
            assert_eq!(tool["_meta"]["requiredScope"], scope, "{name}");
            assert!(tool["inputSchema"]["properties"].is_object(), "{name}");
        }
    }
}
