//! Stateless Streamable HTTP MCP JSON-RPC shell (`ProtocolSurface::Agent` ONLY).
use crate::{
    actions,
    calendar::{self, AgentCalendarMutateOutcome, CalendarGetQuery, CalendarListQuery},
    chat::{self, ChatChannelListQuery, ChatReadMessagesQuery},
    drive::{self, DriveBlobReader, DriveBlobWriter},
    mail, record_agent_audit, AgentError, AuditTarget,
};
use serde_json::{json, Value};
use setjoin_authz::{
    policy_gate::GateAdmission,
    principals::{AgentPrincipal, TxFactory},
};
use setjoin_contracts::json::{parse_json, Object};
use setjoin_edge_contract::generated::{
    AgentCalendarFreeBusyRequest, AgentCalendarMutateRequest, AgentChatPostMessageRequest,
    AgentConfirmationRequiredPayload, AgentDriveDeleteRequest, AgentDriveSearchRequest,
    AgentDriveShareRequest, AgentDriveWriteDraftRequest, AgentMailOrganizeRequest,
    AgentMailSearchRequest, AgentMailSendRequest, AgentMailTrashRequest,
    AgentMailUpsertDraftRequest, AgentMeResponse,
};

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum McpDispatch {
    JsonResponse(Value),
    Accepted,
}

fn request_id(req: &Value) -> Result<Option<Value>, McpDispatch> {
    match req.get("id") {
        None => Ok(None),
        Some(id) if id.is_string() || id.is_i64() || id.is_u64() => Ok(Some(id.clone())),
        Some(_) => Err(McpDispatch::JsonResponse(rpc_error(
            Value::Null,
            -32600,
            "Invalid Request",
        ))),
    }
}

fn request_params<'a>(req: &'a Value, id: &Value) -> Result<&'a Value, McpDispatch> {
    match req.get("params") {
        None => Ok(&Value::Null),
        Some(params @ Value::Object(_)) => Ok(params),
        Some(_) => Err(McpDispatch::JsonResponse(rpc_error(
            id.clone(),
            -32602,
            "Invalid params",
        ))),
    }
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

#[allow(clippy::too_many_arguments)]
pub async fn handle_jsonrpc(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    drive_blobs: Option<&dyn DriveBlobReader>,
    drive_writer: Option<&dyn DriveBlobWriter>,
    client_ip: &str,
    origin: &str,
    body: &[u8],
) -> McpDispatch {
    let Ok(req) = parse_json::<Value>(body) else {
        let _ = record_agent_audit(
            tx,
            agent,
            "mcp.parse",
            AuditTarget(None, &[]),
            "error",
            &json!({"code": -32700}),
            client_ip,
        )
        .await;
        return McpDispatch::JsonResponse(rpc_error(Value::Null, -32700, "Parse error"));
    };

    let id = match request_id(&req) {
        Ok(id) => id,
        Err(response) => return response,
    };
    if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return McpDispatch::JsonResponse(rpc_error(
            id.unwrap_or(Value::Null),
            -32600,
            "Invalid Request",
        ));
    }
    let Some(method) = req.get("method").and_then(Value::as_str) else {
        return McpDispatch::JsonResponse(rpc_error(
            id.unwrap_or(Value::Null),
            -32600,
            "Invalid Request",
        ));
    };

    // JSON-RPC notifications omit `id`.
    let Some(rpc_id) = id else {
        if method == "notifications/initialized" {
            let _ = record_agent_audit(
                tx,
                agent,
                "notifications/initialized",
                AuditTarget(None, &[]),
                "ok",
                &json!({}),
                client_ip,
            )
            .await;
        }
        return McpDispatch::Accepted;
    };
    let params = match request_params(&req, &rpc_id) {
        Ok(params) => params,
        Err(response) => return response,
    };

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
                AuditTarget(Some("agent_grant"), &[agent.grant_id().to_owned()]),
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
            let _ = record_agent_audit(
                tx,
                agent,
                "ping",
                AuditTarget(None, &[]),
                "ok",
                &json!({}),
                client_ip,
            )
            .await;
            McpDispatch::JsonResponse(rpc_ok(rpc_id, json!({})))
        }
        "tools/list" => {
            let tools = foundation_tools(agent);
            let _ = record_agent_audit(
                tx,
                agent,
                "tools/list",
                AuditTarget(Some("agent_grant"), &[agent.grant_id().to_owned()]),
                "ok",
                &json!({"tool_count": tools.len()}),
                client_ip,
            )
            .await;
            McpDispatch::JsonResponse(rpc_ok(rpc_id, json!({ "tools": tools })))
        }
        "tools/call" => {
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                return McpDispatch::JsonResponse(rpc_error(rpc_id, -32602, "Invalid params"));
            };
            let args = match params.get("arguments") {
                None => serde_json::Map::new(),
                Some(Value::Object(args)) => args.clone(),
                _ => return McpDispatch::JsonResponse(rpc_error(rpc_id, -32602, "Invalid params")),
            };
            let call = match parse_tool_call(tool_name, args) {
                Ok(call) => call,
                Err(err) => return tool_err(rpc_id, err),
            };
            dispatch_tool_call(
                tx,
                admission,
                agent,
                drive_blobs,
                drive_writer,
                client_ip,
                origin,
                rpc_id,
                tool_name,
                call,
            )
            .await
        }
        other => {
            let _ = record_agent_audit(
                tx,
                agent,
                "mcp.unknown_method",
                AuditTarget(None, &[other.chars().take(64).collect()]),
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
    origin: &str,
    rpc_id: Value,
    tool_name: &str,
    call: ToolCall,
) -> McpDispatch {
    match call {
        ToolCall::AgentWhoAmI => {
            let me = agent_me(agent);
            let _ = record_agent_audit(
                tx,
                agent,
                "tools/call",
                AuditTarget(Some("tool"), &[tool_name.to_owned()]),
                "ok",
                &json!({"tool": tool_name}),
                client_ip,
            )
            .await;
            tool_ok(rpc_id, &me)
        }
        ToolCall::MailSearch(req) => {
            match mail::mail_search(tx, admission, agent, client_ip, "mcp", req).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::MailGetThread(thread_id, mailbox_id) => {
            match mail::mail_get_thread(
                tx, admission, agent, client_ip, "mcp", &thread_id, mailbox_id,
            )
            .await
            {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::CalendarList(query_params) => {
            match calendar::calendar_list(tx, admission, agent, client_ip, "mcp", query_params)
                .await
            {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::CalendarGet(event_id, owner_email, mailbox_id) => {
            match calendar::calendar_get(
                tx,
                admission,
                agent,
                client_ip,
                "mcp",
                CalendarGetQuery {
                    event_id: &event_id,
                    owner_email: owner_email.as_deref(),
                    mailbox_id,
                },
            )
            .await
            {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::CalendarFreeBusy(req) => {
            match calendar::calendar_freebusy(tx, admission, agent, client_ip, "mcp", req).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::DriveSearch(req) => {
            match drive::drive_search(tx, agent, client_ip, "mcp", req).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::DriveReadText(node_id, version_id) => {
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
        ToolCall::ChatListChannels(q) => {
            match chat::chat_list_channels(tx, agent, client_ip, "mcp", q).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::ChatReadMessages(q) => {
            match chat::chat_read_messages(tx, agent, client_ip, "mcp", q).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::MailUpsertDraft(req) => {
            match mail::mail_upsert_draft(tx, admission, agent, client_ip, "mcp", req).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::MailOrganize(req) => {
            match mail::mail_organize(tx, admission, agent, client_ip, "mcp", req).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::CalendarProposeMutate(req) => {
            match calendar::calendar_propose_mutate(
                tx, admission, agent, client_ip, "mcp", origin, req,
            )
            .await
            {
                Ok(AgentCalendarMutateOutcome::Executed(resp)) => tool_ok(rpc_id, &resp),
                Ok(AgentCalendarMutateOutcome::ConfirmationRequired(ticket)) => {
                    tool_elicitation(rpc_id, &ticket)
                }
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::MailSend(req) => {
            match mail::mail_send(tx, admission, agent, client_ip, "mcp", origin, req).await {
                Ok(ticket) => tool_elicitation(rpc_id, &ticket),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::MailTrash(req) => {
            match mail::mail_trash(tx, admission, agent, client_ip, "mcp", origin, req).await {
                Ok(ticket) => tool_elicitation(rpc_id, &ticket),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::AgentActionStatus(action_id) => {
            match actions::get_agent_action_status(tx, agent, &action_id).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::DriveWriteDraft(req) => {
            match drive::drive_write_draft(tx, drive_writer, agent, client_ip, "mcp", req).await {
                Ok(resp) => tool_ok(rpc_id, &resp),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::DriveShare(req) => {
            match drive::drive_share(tx, agent, client_ip, "mcp", origin, req).await {
                Ok(ticket) => tool_elicitation(rpc_id, &ticket),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::DriveDelete(req) => {
            match drive::drive_delete(tx, agent, client_ip, "mcp", origin, req).await {
                Ok(ticket) => tool_elicitation(rpc_id, &ticket),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::ChatPostMessage(req) => {
            match chat::chat_post_message(tx, agent, client_ip, "mcp", origin, req).await {
                Ok(ticket) => tool_elicitation(rpc_id, &ticket),
                Err(err) => tool_err(rpc_id, err),
            }
        }
        ToolCall::Unknown => {
            let _ = record_agent_audit(
                tx,
                agent,
                "tools/call",
                AuditTarget(Some("tool"), &[tool_name.to_owned()]),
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

fn tool_elicitation(rpc_id: Value, ticket: &AgentConfirmationRequiredPayload) -> McpDispatch {
    McpDispatch::JsonResponse(json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "error": {
            "code": -32042,
            "message": "This request requires human confirmation.",
            "data": {
                "elicitations": [{
                    "mode": "url",
                    "elicitationId": ticket.action_id,
                    "url": ticket.confirm_url,
                    "message": ticket.summary,
                }],
                "action_id": ticket.action_id,
                "confirm_url": ticket.confirm_url,
                "expires_at": ticket.expires_at,
                "summary": ticket.summary,
                "payload_sha256": ticket.payload_sha256,
                "required_scope": ticket.required_scope,
                "tool_name": ticket.tool_name,
            }
        }
    }))
}

fn tool_err(rpc_id: Value, err: AgentError) -> McpDispatch {
    let (code, message) = match err {
        AgentError::FeatureDisabled => ("agent_access_disabled", "Agent access is disabled".into()),
        AgentError::StepUpRequired { reason, .. } => ("step_up_required", reason),
        AgentError::InvalidArgument(m) => ("invalid_arguments", m),
        AgentError::Forbidden(m) => ("forbidden", m),
        AgentError::NotFound(m) => ("not_found", m),
        AgentError::Conflict(m) => ("conflict", m),
        AgentError::UnknownOutcome(_) | AgentError::UnknownExecution(_) => {
            ("unknown_outcome", "operation outcome unknown".into())
        }
        AgentError::Unavailable(_) => ("unavailable", crate::SERVICE_UNAVAILABLE_DETAIL.into()),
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

enum ToolCall {
    AgentWhoAmI,
    MailSearch(AgentMailSearchRequest),
    MailGetThread(String, Option<i64>),
    CalendarList(CalendarListQuery),
    CalendarGet(String, Option<String>, Option<i64>),
    CalendarFreeBusy(AgentCalendarFreeBusyRequest),
    DriveSearch(AgentDriveSearchRequest),
    DriveReadText(i64, Option<i64>),
    ChatListChannels(ChatChannelListQuery),
    ChatReadMessages(ChatReadMessagesQuery),
    MailUpsertDraft(AgentMailUpsertDraftRequest),
    MailOrganize(AgentMailOrganizeRequest),
    CalendarProposeMutate(AgentCalendarMutateRequest),
    MailSend(AgentMailSendRequest),
    MailTrash(AgentMailTrashRequest),
    AgentActionStatus(String),
    DriveWriteDraft(AgentDriveWriteDraftRequest),
    DriveShare(AgentDriveShareRequest),
    DriveDelete(AgentDriveDeleteRequest),
    ChatPostMessage(AgentChatPostMessageRequest),
    Unknown,
}

fn parse_tool_call(
    tool_name: &str,
    fields: serde_json::Map<String, Value>,
) -> Result<ToolCall, AgentError> {
    let mut args = Arguments(fields);
    let call = match tool_name {
        "agent_who_am_i" => ToolCall::AgentWhoAmI,
        "mail_search" => ToolCall::MailSearch(AgentMailSearchRequest {
            query: args.optional(&["query", "q"], typed)?,
            from: args.optional(&["from"], typed)?,
            subject: args.optional(&["subject"], typed)?,
            folder: args.optional(&["folder"], typed)?,
            unread_only: args.optional(&["unreadOnly", "unread_only"], typed)?,
            has_attachment: args.optional(&["hasAttachment", "has_attachment"], typed)?,
            after: args.optional(&["after"], date_time)?,
            before: args.optional(&["before"], date_time)?,
            mailbox_id: args.optional(&["mailboxId", "mailbox_id"], integer)?,
            limit: args.optional(&["limit"], list_limit)?,
            offset: args.optional(&["offset"], offset)?,
        }),
        "mail_get_thread" => {
            let thread_id = args.required(&["threadId", "thread_id"], typed)?;
            let mailbox_id = args.optional(&["mailboxId", "mailbox_id"], integer)?;
            ToolCall::MailGetThread(thread_id, mailbox_id)
        }
        "calendar_list" => ToolCall::CalendarList(CalendarListQuery {
            calendar_id: args.optional(&["calendarId", "calendar_id"], integer)?,
            owner_email: args.optional(&["ownerEmail", "owner_email"], typed)?,
            mailbox_id: args.optional(&["mailboxId", "mailbox_id"], integer)?,
            after: args.optional(&["after", "start"], date_time)?,
            before: args.optional(&["before", "end"], date_time)?,
            query: args.optional(&["query", "q"], typed)?,
            limit: args.optional(&["limit"], list_limit)?,
            offset: args.optional(&["offset"], offset)?,
        }),
        "calendar_get" => {
            let event_id = args.required(&["eventId", "event_id", "id"], id_string)?;
            let owner_email = args.optional(&["ownerEmail", "owner_email"], typed)?;
            let mailbox_id = args.optional(&["mailboxId", "mailbox_id"], integer)?;
            ToolCall::CalendarGet(event_id, owner_email, mailbox_id)
        }
        "calendar_freebusy" => {
            let start = args.required(&["start"], date_time)?;
            let end = args.required(&["end"], date_time)?;
            ToolCall::CalendarFreeBusy(AgentCalendarFreeBusyRequest {
                start,
                end,
                emails: args.optional(&["emails"], emails)?,
                calendar_ids: args.optional(&["calendarIds", "calendar_ids"], calendar_ids)?,
                mailbox_id: args.optional(&["mailboxId", "mailbox_id"], integer)?,
            })
        }
        "drive_search" => ToolCall::DriveSearch(AgentDriveSearchRequest {
            query: args.optional(&["query", "q"], typed)?,
            space_id: args.optional(&["spaceId", "space_id"], integer)?,
            limit: args.optional(&["limit"], list_limit)?,
            offset: args.optional(&["offset"], offset)?,
        }),
        "drive_read_text" => {
            let node_id = args.required(
                &["nodeId", "node_id", "fileId", "file_id", "id"],
                numeric_id,
            )?;
            let version_id = args.optional(&["versionId", "version_id"], numeric_id)?;
            ToolCall::DriveReadText(node_id, version_id)
        }
        "chat_list_channels" => ToolCall::ChatListChannels(ChatChannelListQuery {
            query: args.optional(&["query", "q"], typed)?,
            limit: args.optional(&["limit"], list_limit)?,
            offset: args.optional(&["offset"], offset)?,
        }),
        "chat_read_messages" => {
            let channel_id = args.required(&["channelId", "channel_id", "id"], numeric_id)?;
            ToolCall::ChatReadMessages(ChatReadMessagesQuery {
                channel_id,
                before_seq: args.optional(&["beforeSeq", "before_seq"], integer)?,
                around_seq: args.optional(&["aroundSeq", "around_seq"], integer)?,
                limit: args.optional(&["limit"], list_limit)?,
            })
        }
        "mail_upsert_draft" => {
            let to = args.optional(&["to"], object_list)?;
            let cc = args.optional(&["cc"], object_list)?;
            let bcc = args.optional(&["bcc"], object_list)?;
            ToolCall::MailUpsertDraft(AgentMailUpsertDraftRequest {
                draft_id: args.optional(&["draftId", "draft_id"], id_string)?,
                mailbox_id: args.optional(&["mailboxId", "mailbox_id"], integer)?,
                to,
                cc,
                bcc,
                subject: args.optional(&["subject"], typed)?,
                body_text: args.optional(&["bodyText", "body_text"], typed)?,
                in_reply_to: args.optional(&["inReplyTo", "in_reply_to"], typed)?,
                references: args.optional(&["references"], typed)?,
            })
        }
        "mail_organize" => {
            let message_ids = args.required(&["messageIds", "message_ids"], message_ids)?;
            ToolCall::MailOrganize(AgentMailOrganizeRequest {
                message_ids,
                mailbox_id: args.optional(&["mailboxId", "mailbox_id"], integer)?,
                mark_read: args.optional(&["markRead", "mark_read"], typed)?,
                flagged: args.optional(&["flagged"], typed)?,
                add_tags: args.optional(&["addTags", "add_tags"], typed)?,
                remove_tags: args.optional(&["removeTags", "remove_tags"], typed)?,
                move_to_folder: args.optional(&["moveToFolder", "move_to_folder"], typed)?,
                archive: args.optional(&["archive"], typed)?,
                snooze_until: args.optional(&["snoozeUntil", "snooze_until"], date_time)?,
            })
        }
        "calendar_propose_mutate" => {
            let action = args.required(&["action"], |v| {
                choice(v, &["create", "update", "delete", "cancel"])
            })?;
            let attendees = args.optional(&["attendees"], object_list)?;
            ToolCall::CalendarProposeMutate(AgentCalendarMutateRequest {
                action,
                event_id: args.optional(&["eventId", "event_id"], id_string)?,
                calendar_id: args.optional(&["calendarId", "calendar_id"], id_string)?,
                mailbox_id: args.optional(&["mailboxId", "mailbox_id"], integer)?,
                delegated_from: args.optional(&["delegatedFrom", "delegated_from"], typed)?,
                title: args.optional(&["title"], typed)?,
                description: args.optional(&["description"], typed)?,
                location: args.optional(&["location"], typed)?,
                start: args.optional(&["start"], date_time)?,
                end: args.optional(&["end"], date_time)?,
                all_day: args.optional(&["allDay", "all_day", "isAllDay"], typed)?,
                timezone: args.optional(&["timezone", "timeZone"], typed)?,
                status: args.optional(&["status"], typed)?,
                free_busy_status: args.optional(&["freeBusyStatus", "free_busy_status"], typed)?,
                privacy: args.optional(&["privacy"], typed)?,
                recurrence_rule: args.optional(&["recurrenceRule", "recurrence_rule"], typed)?,
                attendees,
                ttl_seconds: args.optional(&["ttlSeconds", "ttl_seconds"], int32)?,
            })
        }
        "mail_send" => {
            let to = args.optional(&["to"], object_list)?;
            let cc = args.optional(&["cc"], object_list)?;
            let bcc = args.optional(&["bcc"], object_list)?;
            ToolCall::MailSend(AgentMailSendRequest {
                draft_id: args.optional(&["draftId", "draft_id"], id_string)?,
                mailbox_id: args.optional(&["mailboxId", "mailbox_id"], integer)?,
                from_email: args.optional(&["fromEmail", "from_email", "from"], typed)?,
                to,
                cc,
                bcc,
                subject: args.optional(&["subject"], typed)?,
                body_text: args.optional(&["bodyText", "body_text"], typed)?,
                in_reply_to: args.optional(&["inReplyTo", "in_reply_to"], typed)?,
                references: args.optional(&["references"], typed)?,
                ttl_seconds: args.optional(&["ttlSeconds", "ttl_seconds"], int32)?,
            })
        }
        "mail_trash" => {
            let message_ids = args.required(&["messageIds", "message_ids"], message_ids)?;
            ToolCall::MailTrash(AgentMailTrashRequest {
                message_ids,
                mailbox_id: args.optional(&["mailboxId", "mailbox_id"], integer)?,
                ttl_seconds: args.optional(&["ttlSeconds", "ttl_seconds"], int32)?,
            })
        }
        "agent_action_status" => {
            let action_id = args.required(&["actionId", "action_id"], typed)?;
            ToolCall::AgentActionStatus(action_id)
        }
        "drive_write_draft" => {
            let content = args.required(&["content"], typed)?;
            ToolCall::DriveWriteDraft(AgentDriveWriteDraftRequest {
                space_id: args.optional(&["spaceId", "space_id"], integer)?,
                parent_id: args.optional(&["parentId", "parent_id"], integer)?,
                node_id: args.optional(&["nodeId", "node_id", "fileId", "file_id"], id_string)?,
                name: args.optional(&["name"], typed)?,
                content_type: args.optional(&["contentType", "content_type"], typed)?,
                content,
                base_version_id: args.optional(&["baseVersionId", "base_version_id"], id_string)?,
                note: args.optional(&["note"], typed)?,
            })
        }
        "drive_share" => {
            let space_id = args.required(&["spaceId", "space_id"], integer)?;
            let role = args.required(&["role"], |v| choice(v, &["manager", "editor", "viewer"]))?;
            ToolCall::DriveShare(AgentDriveShareRequest {
                space_id,
                folder_node_id: args.optional(&["folderNodeId", "folder_node_id"], id_string)?,
                grantee_email: args.optional(&["granteeEmail", "grantee_email"], typed)?,
                grantee_user_id: args.optional(&["granteeUserId", "grantee_user_id"], integer)?,
                role,
                ttl_seconds: args.optional(&["ttlSeconds", "ttl_seconds"], int32)?,
            })
        }
        "drive_delete" => {
            let node_id = args.required(&["nodeId", "node_id", "fileId", "file_id"], id_string)?;
            ToolCall::DriveDelete(AgentDriveDeleteRequest {
                node_id,
                space_id: args.optional(&["spaceId", "space_id"], integer)?,
                permanent: args.optional(&["permanent"], typed)?,
                ttl_seconds: args.optional(&["ttlSeconds", "ttl_seconds"], int32)?,
            })
        }
        "chat_post_message" => ToolCall::ChatPostMessage(AgentChatPostMessageRequest {
            action: args.optional(&["action"], |v| choice(v, &["post", "edit", "delete"]))?,
            channel_id: args.optional(&["channelId", "channel_id"], id_string)?,
            message_id: args.optional(&["messageId", "message_id"], id_string)?,
            parent_message_id: args
                .optional(&["parentMessageId", "parent_message_id"], id_string)?,
            body: args.optional(&["body"], typed)?,
            ttl_seconds: args.optional(&["ttlSeconds", "ttl_seconds"], int32)?,
        }),
        _ => return Ok(ToolCall::Unknown),
    };
    // Each field consumes at most one spelling. Any second alias remains here.
    if !args.0.is_empty() {
        return Err(AgentError::InvalidArgument(
            "unknown or duplicate tool argument".into(),
        ));
    }
    Ok(call)
}

struct Arguments(serde_json::Map<String, Value>);

impl Arguments {
    fn optional<T>(
        &mut self,
        keys: &[&str],
        decode: fn(Value) -> Option<T>,
    ) -> Result<Option<T>, AgentError> {
        let Some(value) = keys.iter().find_map(|key| self.0.remove(*key)) else {
            return Ok(None);
        };
        decode(value)
            .map(Some)
            .ok_or_else(|| AgentError::InvalidArgument(format!("invalid {}", keys[0])))
    }

    fn required<T>(
        &mut self,
        keys: &[&str],
        decode: fn(Value) -> Option<T>,
    ) -> Result<T, AgentError> {
        self.optional(keys, decode)?
            .ok_or_else(|| AgentError::InvalidArgument(format!("{} is required", keys[0])))
    }
}

fn typed<T: serde::de::DeserializeOwned>(value: Value) -> Option<T> {
    serde_json::from_value(value).ok()
}

fn date_time(value: Value) -> Option<String> {
    typed::<String>(value).filter(|raw| setjoin_contracts::rfc3339::parse_strict(raw).is_some())
}

fn choice(value: Value, allowed: &[&str]) -> Option<String> {
    typed::<String>(value).filter(|s| allowed.contains(&s.as_str()))
}

fn integer(value: Value) -> Option<i64> {
    value.as_i64()
}

fn numeric_id(value: Value) -> Option<i64> {
    match value {
        Value::String(s) => crate::parse_positive_id_str(&s, "id").ok(),
        _ => value.as_i64().filter(|n| *n > 0),
    }
}

fn int32(value: Value) -> Option<i32> {
    i32::try_from(integer(value)?).ok()
}

fn list_limit(value: Value) -> Option<i32> {
    int32(value).filter(|n| (1..=25).contains(n))
}

fn offset(value: Value) -> Option<i32> {
    int32(value).filter(|n| *n >= 0)
}

fn id_string(value: Value) -> Option<String> {
    numeric_id(value).map(|id| id.to_string())
}

fn message_ids(value: Value) -> Option<Vec<String>> {
    let Value::Array(items) = value else {
        return None;
    };
    if !(1..=25).contains(&items.len()) {
        return None;
    }
    items.into_iter().map(id_string).collect()
}

fn calendar_ids(value: Value) -> Option<Vec<i64>> {
    let Value::Array(items) = value else {
        return None;
    };
    if items.len() > 25 {
        return None;
    }
    items.into_iter().map(integer).collect()
}

fn emails(value: Value) -> Option<Vec<String>> {
    typed::<Vec<String>>(value).filter(|items| items.len() <= 25)
}

fn object_list<T: serde::de::DeserializeOwned>(value: Value) -> Option<Vec<T>> {
    if value.as_array()?.len() > 100 {
        return None;
    }
    let rows: Vec<Object<T>> = typed(value)?;
    Some(rows.into_iter().map(|row| row.0).collect())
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
                    "to": { "type": "array", "items": { "type": "object" }, "maxItems": 100 },
                    "cc": { "type": "array", "items": { "type": "object" }, "maxItems": 100 },
                    "bcc": { "type": "array", "items": { "type": "object" }, "maxItems": 100 },
                    "subject": { "type": "string" },
                    "body_text": { "type": "string" },
                    "in_reply_to": { "type": "string" },
                    "references": { "type": "string" }
                },
                "additionalProperties": false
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
                    "snooze_until": { "type": "string", "format": "date-time" }
                },
                "additionalProperties": false
            },
            "annotations": write_local_annotations(true),
            "_meta": {
                "requiredScope": "mail:write_local"
            }
        }),
        json!({
            "name": "calendar_propose_mutate",
            "description": "Create or update own non-attendee calendar events under calendar:write_local, or stage attendee/shared/delete/cancel mutations for human confirmation under calendar:act.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["create", "update", "delete", "cancel"] },
                    "event_id": { "type": ["string", "integer"] },
                    "calendar_id": { "type": ["string", "integer"] },
                    "mailbox_id": { "type": "integer" },
                    "delegated_from": { "type": "string" },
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
                    "recurrence_rule": { "type": "string" },
                    "attendees": { "type": "array", "items": { "type": "object" }, "maxItems": 100 },
                    "ttl_seconds": { "type": "integer" }
                },
                "additionalProperties": false
            },
            "annotations": write_local_annotations(false),
            "_meta": {
                "requiredScope": "calendar:write_local",
                "actScope": "calendar:act"
            }
        }),
        json!({
            "name": "mail_send",
            "description": "Stage sending an email (from an existing draft or inline snapshot) for human out-of-band confirmation (-32042 URL elicitation). Requires mail:act.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "draft_id": { "type": ["string", "integer"] },
                    "mailbox_id": { "type": "integer" },
                    "from_email": { "type": "string" },
                    "to": { "type": "array", "items": { "type": "object" }, "maxItems": 100 },
                    "cc": { "type": "array", "items": { "type": "object" }, "maxItems": 100 },
                    "bcc": { "type": "array", "items": { "type": "object" }, "maxItems": 100 },
                    "subject": { "type": "string" },
                    "body_text": { "type": "string" },
                    "in_reply_to": { "type": "string" },
                    "references": { "type": "string" },
                    "ttl_seconds": { "type": "integer" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "_meta": {
                "requiredScope": "mail:act"
            }
        }),
        json!({
            "name": "mail_trash",
            "description": "Stage moving 1..25 messages to Trash for human out-of-band confirmation (-32042 URL elicitation). Requires mail:act; excludes Spam/Quarantined.",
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
                    "ttl_seconds": { "type": "integer" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "_meta": {
                "requiredScope": "mail:act"
            }
        }),
        json!({
            "name": "agent_action_status",
            "description": "Poll status and execution result of a staged PendingAgentAction confirmation request.",
            "inputSchema": {
                "type": "object",
                "required": ["action_id"],
                "properties": {
                    "action_id": { "type": "string" }
                },
                "additionalProperties": false
            },
            "annotations": readonly_annotations(),
            "_meta": {
                "activeScopes": active_scopes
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
                "additionalProperties": false
            },
            "annotations": write_local_annotations(false),
            "_meta": {
                "requiredScope": "drive:write_local"
            }
        }),
        json!({
            "name": "drive_share",
            "description": "Stage granting or updating Drive space or folder membership for human out-of-band confirmation (-32042 URL elicitation). Requires drive:act; hard-excludes secure, gxp, chat-bound, and meeting-bound spaces.",
            "inputSchema": {
                "type": "object",
                "required": ["space_id", "role"],
                "properties": {
                    "space_id": { "type": "integer" },
                    "folder_node_id": { "type": ["string", "integer"] },
                    "grantee_email": { "type": "string" },
                    "grantee_user_id": { "type": "integer" },
                    "role": { "type": "string", "enum": ["manager", "editor", "viewer"] },
                    "ttl_seconds": { "type": "integer" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "_meta": {
                "requiredScope": "drive:act"
            }
        }),
        json!({
            "name": "drive_delete",
            "description": "Stage moving a Drive node to Trash (or permanently destroying an already-trashed node) for human out-of-band confirmation (-32042 URL elicitation). Requires drive:act; hard-excludes secure, gxp, chat-bound, and meeting-bound spaces.",
            "inputSchema": {
                "type": "object",
                "required": ["node_id"],
                "properties": {
                    "node_id": { "type": ["string", "integer"] },
                    "space_id": { "type": "integer" },
                    "permanent": { "type": "boolean" },
                    "ttl_seconds": { "type": "integer" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "_meta": {
                "requiredScope": "drive:act"
            }
        }),
        json!({
            "name": "chat_post_message",
            "description": "Stage posting, editing, or deleting a Chat message (including Federated DM and Federated room) for human out-of-band confirmation (-32042 URL elicitation). Requires chat:act.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["post", "edit", "delete"] },
                    "channel_id": { "type": ["string", "integer"] },
                    "message_id": { "type": ["string", "integer"] },
                    "parent_message_id": { "type": ["string", "integer"] },
                    "body": { "type": "string" },
                    "ttl_seconds": { "type": "integer" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "_meta": {
                "requiredScope": "chat:act"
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

    fn parse(name: &str, args: Value) -> Result<ToolCall, AgentError> {
        let Value::Object(fields) = args else {
            panic!("expected a test object")
        };
        parse_tool_call(name, fields)
    }

    #[test]
    fn invalid_mcp_request_ids_are_rejected_before_tool_dispatch() {
        let mut req = json!({"jsonrpc": "2.0", "method": "tools/call"});
        assert_eq!(request_id(&req), Ok(None));
        for id in [json!("r1"), json!(0), json!(-1), json!(u64::MAX)] {
            req["id"] = id.clone();
            assert_eq!(request_id(&req), Ok(Some(id)));
        }
        for id in [Value::Null, json!(false), json!(1.5), json!([]), json!({})] {
            req["id"] = id;
            assert_eq!(
                request_id(&req),
                Err(McpDispatch::JsonResponse(rpc_error(
                    Value::Null,
                    -32600,
                    "Invalid Request"
                )))
            );
        }
    }

    #[test]
    fn mcp_request_params_must_be_named_when_supplied() {
        let id = json!("r1");
        let mut req = json!({"jsonrpc":"2.0","id":id,"method":"ping"});
        assert!(request_params(&req, &id).is_ok());
        req["params"] = json!({"_meta":{"trace":"ok"}});
        assert_eq!(request_params(&req, &id), Ok(&req["params"]));
        for params in [Value::Null, json!(false), json!(1), json!(""), json!([])] {
            req["params"] = params;
            assert_eq!(
                request_params(&req, &id),
                Err(McpDispatch::JsonResponse(rpc_error(
                    id.clone(),
                    -32602,
                    "Invalid params"
                )))
            );
        }
    }

    #[test]
    fn all_advertised_tools_reject_extra_arguments() {
        for tool in tool_definitions(&[]) {
            let name = tool["name"].as_str().unwrap();
            assert_eq!(tool["inputSchema"]["additionalProperties"], false, "{name}");
            let mut args = match name {
                "mail_get_thread" => json!({"thread_id":"thread"}),
                "calendar_get" => json!({"event_id":"1"}),
                "calendar_freebusy" => {
                    json!({"start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z"})
                }
                "drive_read_text" | "drive_delete" => json!({"nodeId":1}),
                "chat_read_messages" => json!({"channel_id":"1"}),
                "mail_organize" | "mail_trash" => json!({"messageIds":["1",2]}),
                "calendar_propose_mutate" => {
                    json!({"action":"create","attendees":[{"email":"a@example.test"}]})
                }
                "agent_action_status" => json!({"actionId":"ee70a552-6eee-420c-994b-33a91a71f414"}),
                "drive_write_draft" => json!({"content":"text"}),
                "drive_share" => json!({"space_id":1,"role":"viewer"}),
                _ => json!({}),
            };
            assert!(parse(name, args.clone()).is_ok(), "{name}");
            args["unexpected"] = json!(true);
            assert!(
                matches!(parse(name, args), Err(AgentError::InvalidArgument(_))),
                "{name}"
            );
        }
    }

    #[test]
    fn timestamps_are_checked_before_dispatch_including_aliases() {
        let good = "2024-02-29T01:02:03.123+05:30";
        for (tool, keys, base) in [
            ("mail_search", &["after", "before"][..], json!({})),
            (
                "mail_organize",
                &["snooze_until", "snoozeUntil"][..],
                json!({"message_ids":[1]}),
            ),
            (
                "calendar_list",
                &["after", "before", "start", "end"][..],
                json!({}),
            ),
            (
                "calendar_freebusy",
                &["start", "end"][..],
                json!({"start":good,"end":good}),
            ),
            (
                "calendar_propose_mutate",
                &["start", "end"][..],
                json!({"action":"create"}),
            ),
        ] {
            for key in keys {
                let mut args = base.clone();
                args[*key] = json!(good);
                assert!(parse(tool, args.clone()).is_ok());
                for bad in [
                    "",
                    "  ",
                    "invalid",
                    "2025-02-29T00:00:00Z",
                    "2026-01-01T00:00:00",
                    "2024-01-01T24:00:00Z",
                ] {
                    args[*key] = json!(bad);
                    assert!(matches!(
                        parse(tool, args.clone()),
                        Err(AgentError::InvalidArgument(_))
                    ));
                }
            }
        }
    }

    #[test]
    fn recipient_and_attendee_limits_apply_before_dispatch() {
        let tools = tool_definitions(&[]);
        for (name, fields, base) in [
            ("mail_send", &["to", "cc", "bcc"][..], json!({})),
            ("mail_upsert_draft", &["to", "cc", "bcc"][..], json!({})),
            (
                "calendar_propose_mutate",
                &["attendees"][..],
                json!({"action":"create"}),
            ),
        ] {
            let tool = tools.iter().find(|t| t["name"] == name).unwrap();
            for &field in fields {
                assert_eq!(tool["inputSchema"]["properties"][field]["maxItems"], 100);
                let mut args = base.clone();
                let address = json!({"email":"user@example.test"});
                args[field] = Value::Array(vec![address.clone(); 100]);
                assert!(parse(name, args.clone()).is_ok());
                args[field].as_array_mut().unwrap().push(address);
                assert!(matches!(
                    parse(name, args),
                    Err(AgentError::InvalidArgument(_))
                ));
            }
        }
    }

    #[test]
    fn malformed_arguments_never_default_or_drop_members() {
        for (name, args) in [
            ("mail_search", json!({"query":"one","q":"one"})),
            ("calendar_list", json!({"start":"a","after":"b"})),
            ("drive_read_text", json!({"file_id":"7","nodeId":7})),
            ("mail_send", json!({"from":"a","fromEmail":"a"})),
            ("mail_search", json!({"unread_only":null})),
            ("mail_search", json!({"limit":"1"})),
            ("drive_search", json!({"limit":26})),
            ("chat_list_channels", json!({"offset":-1})),
            ("mail_send", json!({"ttlSeconds":2147483648_i64})),
            ("mail_send", json!({"ttl_seconds":1.5})),
            ("calendar_list", json!({"mailboxId":u64::MAX})),
            (
                "mail_trash",
                json!({"message_ids":[1,"9223372036854775808"]}),
            ),
            (
                "mail_organize",
                json!({"messageIds":[1],"add_tags":["a",false]}),
            ),
            (
                "calendar_freebusy",
                json!({"start":"2024-01-01T00:00:00Z","end":"2024-01-02T00:00:00Z","calendarIds":[1,false]}),
            ),
            (
                "mail_send",
                json!({"to":[{"email":"a@example.test"},["x","b@example.test"]]}),
            ),
            (
                "calendar_propose_mutate",
                json!({"action":"create","attendees":[{"email":"a@example.test","extra":1}]}),
            ),
        ] {
            assert!(
                matches!(
                    parse(name, args.clone()),
                    Err(AgentError::InvalidArgument(_))
                ),
                "{name} {args}"
            );
        }
    }

    #[test]
    fn unknown_tool_commit_preserves_rpc_id_without_advertising_a_lookup() {
        let operation = setjoin_contracts::ids::OperationId([0xad; 16]);
        let response = tool_err(json!(19), AgentError::UnknownOutcome(operation));
        let McpDispatch::JsonResponse(rpc) = response else {
            panic!("missing tool error response");
        };
        assert_eq!(rpc["id"], 19);
        assert_eq!(rpc["result"]["isError"], true);
        let error: Value =
            serde_json::from_str(rpc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(error["error"], "unknown_outcome");
        assert_eq!(error["message"], "operation outcome unknown");
        assert!(error.get("operation_id").is_none());
    }

    #[test]
    fn unavailable_tool_omits_backend_details() {
        let response = tool_err(
            json!(42),
            AgentError::Unavailable("private backend details".into()),
        );
        let McpDispatch::JsonResponse(rpc) = response else {
            panic!("missing tool error response");
        };
        assert_eq!(rpc["id"], 42);
        assert_eq!(rpc["result"]["isError"], true);
        let error: Value =
            serde_json::from_str(rpc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            error,
            json!({"error":"unavailable","message":"Agent service unavailable"})
        );
    }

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

    #[test]
    fn act_tools_and_elicitation_error_match_mcp_spec() {
        let tools = tool_definitions(&["mail:act", "calendar:act", "drive:act", "chat:act"]);
        let mail_send = tools.iter().find(|t| t["name"] == "mail_send").unwrap();
        assert_eq!(mail_send["_meta"]["requiredScope"], "mail:act");
        assert_eq!(mail_send["annotations"]["openWorldHint"], true);

        let mail_trash = tools.iter().find(|t| t["name"] == "mail_trash").unwrap();
        assert_eq!(mail_trash["_meta"]["requiredScope"], "mail:act");
        assert_eq!(mail_trash["annotations"]["destructiveHint"], true);

        let drive_share = tools.iter().find(|t| t["name"] == "drive_share").unwrap();
        assert_eq!(drive_share["_meta"]["requiredScope"], "drive:act");
        assert_eq!(drive_share["annotations"]["readOnlyHint"], false);
        assert_eq!(drive_share["annotations"]["destructiveHint"], false);
        assert_eq!(drive_share["annotations"]["openWorldHint"], false);

        let drive_delete = tools.iter().find(|t| t["name"] == "drive_delete").unwrap();
        assert_eq!(drive_delete["_meta"]["requiredScope"], "drive:act");
        assert_eq!(drive_delete["annotations"]["readOnlyHint"], false);
        assert_eq!(drive_delete["annotations"]["destructiveHint"], true);
        assert_eq!(drive_delete["annotations"]["openWorldHint"], false);

        let chat_post = tools
            .iter()
            .find(|t| t["name"] == "chat_post_message")
            .unwrap();
        assert_eq!(chat_post["_meta"]["requiredScope"], "chat:act");
        assert_eq!(chat_post["annotations"]["readOnlyHint"], false);
        assert_eq!(chat_post["annotations"]["destructiveHint"], true);
        assert_eq!(chat_post["annotations"]["openWorldHint"], true);

        let cal = tools
            .iter()
            .find(|t| t["name"] == "calendar_propose_mutate")
            .unwrap();
        assert_eq!(cal["_meta"]["actScope"], "calendar:act");

        let status = tools
            .iter()
            .find(|t| t["name"] == "agent_action_status")
            .unwrap();
        assert_eq!(status["annotations"]["readOnlyHint"], true);

        let ticket = AgentConfirmationRequiredPayload {
            status: "confirmation_required".into(),
            action_id: "91000100-0000-4000-8000-00000000e001".into(),
            tool_name: "mail_send".into(),
            required_scope: "mail:act".into(),
            summary: "Send email \"Hello\" to bob@example.com".into(),
            payload_sha256: "a".repeat(64),
            expires_at: "2026-12-04T12:00:00Z".into(),
            confirm_url: "https://mail.example/agent/confirm/91000100-0000-4000-8000-00000000e001"
                .into(),
        };
        let McpDispatch::JsonResponse(rpc) = tool_elicitation(json!(9), &ticket) else {
            panic!("expected jsonrpc error");
        };
        assert_eq!(rpc["error"]["code"], -32042);
        assert_eq!(rpc["error"]["data"]["elicitations"][0]["mode"], "url");
        assert_eq!(
            rpc["error"]["data"]["elicitations"][0]["url"],
            ticket.confirm_url
        );
        assert_eq!(rpc["error"]["data"]["action_id"], ticket.action_id);
        assert_eq!(rpc["error"]["data"]["confirm_url"], ticket.confirm_url);
        assert_eq!(rpc["error"]["data"]["expires_at"], ticket.expires_at);
        assert_eq!(rpc["error"]["data"]["summary"], ticket.summary);
    }
}
