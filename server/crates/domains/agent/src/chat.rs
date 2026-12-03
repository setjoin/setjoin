//! Read-only Chat tools (`chat_list_channels`, `chat_read_messages`) for Agent Access (`#722`, ARCH-039).
//!
//! Enforces channel membership, guest history floors, spam_quarantined exclusion,
//! untrusted-content framing with 25-item / 64 KiB / 256 KiB caps, and explicit
//! `[EXTERNAL FEDERATED]` provenance framing for `Federated DM` and `Federated room` reads.

use crate::{
    framing::{
        clamp_list_limit, frame_federated_untrusted_content, frame_untrusted_content,
        is_executable_attachment, sanitize_plain_text, truncate_utf8, ResponseBudget,
        UntrustedContentEnvelope, MAX_LIST_ITEMS, MAX_RESPONSE_BYTES,
    },
    parse_reducer_json, record_agent_audit, sql, AgentError,
};
use serde_json::{json, Value};
use setjoin_authz::principals::{AgentPrincipal, TxFactory};
use setjoin_edge_contract::generated::{
    AgentChatAttachmentMeta, AgentChatChannelListResponse, AgentChatChannelSummary,
    AgentChatMessageItem, AgentChatMessagesResponse,
};

#[derive(Clone, Debug, Default)]
pub struct ChatChannelListQuery {
    pub query: Option<String>,
    pub limit: Option<i32>,
    pub offset: Option<i32>,
}

#[derive(Clone, Debug, Default)]
pub struct ChatReadMessagesQuery {
    pub channel_id: i64,
    pub before_seq: Option<i64>,
    pub around_seq: Option<i64>,
    pub limit: Option<i32>,
}

async fn require_chat_read_scope(
    tx: &TxFactory,
    agent: &AgentPrincipal,
    tool_name: &str,
    client_ip: &str,
    transport: &str,
) -> Result<(), AgentError> {
    if agent.has_scope("chat:read") {
        return Ok(());
    }
    let _ = record_agent_audit(
        tx,
        agent,
        tool_name,
        Some("chat"),
        &[],
        "denied",
        &json!({
            "reason": "missing_scope",
            "required_scope": "chat:read",
            "transport": transport,
        }),
        client_ip,
    )
    .await;
    Err(AgentError::Forbidden("missing chat:read scope".into()))
}

fn non_empty_opt(v: Option<&str>) -> Option<String> {
    v.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn opt_clean_str(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str)
        .map(sanitize_plain_text)
        .filter(|s| !s.is_empty())
}

pub(crate) fn channel_federation_info(
    peer_domain: Option<&str>,
    room_id: Option<&str>,
) -> (bool, Option<String>, Option<String>) {
    if let Some(room) = room_id {
        let prov = match peer_domain {
            Some(hub) => format!("[EXTERNAL FEDERATED] Federated room {room} (hub: {hub})"),
            None => format!("[EXTERNAL FEDERATED] Federated room {room}"),
        };
        return (true, Some("federated_room".to_owned()), Some(prov));
    }
    if let Some(peer) = peer_domain {
        return (
            true,
            Some("federated_dm".to_owned()),
            Some(format!("[EXTERNAL FEDERATED] Federated DM (peer: {peer})")),
        );
    }
    (false, None, None)
}

pub(crate) fn message_federation_provenance(
    channel_federated_kind: Option<&str>,
    channel_peer_domain: Option<&str>,
    channel_room_id: Option<&str>,
    sender_addr: Option<&str>,
    origin_domain: Option<&str>,
) -> (bool, &'static str, Option<String>) {
    let has_msg_fed = sender_addr.is_some() || origin_domain.is_some();
    match channel_federated_kind {
        Some("federated_room") => {
            let origin = origin_domain.or(channel_peer_domain).unwrap_or("local-hub");
            let room = channel_room_id.unwrap_or("unknown");
            let prov = match sender_addr {
                Some(sender) => {
                    format!("[EXTERNAL FEDERATED] Federated room {room} (origin: {origin}, sender: {sender})")
                }
                None => format!("[EXTERNAL FEDERATED] Federated room {room} (origin: {origin})"),
            };
            (true, "chat:federated_room", Some(prov))
        }
        Some("federated_dm") => {
            let peer = origin_domain.or(channel_peer_domain).unwrap_or("external");
            let prov = match sender_addr {
                Some(sender) => {
                    format!("[EXTERNAL FEDERATED] Federated DM (peer: {peer}, sender: {sender})")
                }
                None => format!("[EXTERNAL FEDERATED] Federated DM (peer: {peer})"),
            };
            (true, "chat:federated_dm", Some(prov))
        }
        _ if has_msg_fed => {
            let origin = origin_domain.unwrap_or("external");
            let prov = match sender_addr {
                Some(sender) => {
                    format!("[EXTERNAL FEDERATED] External message (origin: {origin}, sender: {sender})")
                }
                None => format!("[EXTERNAL FEDERATED] External message (origin: {origin})"),
            };
            (true, "chat:federated", Some(prov))
        }
        _ => (false, "chat", None),
    }
}

pub async fn chat_list_channels(
    tx: &TxFactory,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    query: ChatChannelListQuery,
) -> Result<AgentChatChannelListResponse, AgentError> {
    require_chat_read_scope(tx, agent, "chat_list_channels", client_ip, transport).await?;

    let uid = agent.user().get();
    let q = non_empty_opt(query.query.as_deref());
    let limit = clamp_list_limit(query.limit);
    let fetch_limit = limit + 1;
    let offset = query.offset.unwrap_or(0).max(0);

    let rows = tx
        .run_agent_read_contract(
            agent,
            &sql::CHAT_LIST_CHANNELS,
            &[&uid, &q, &fetch_limit, &offset],
        )
        .await
        .map_err(AgentError::from_failure)?;

    let raw_arr = parse_reducer_json(&rows)
        .map_err(AgentError::from_failure)?
        .as_array()
        .cloned()
        .unwrap_or_default();

    let mut has_more = false;
    let mut channels = Vec::with_capacity(raw_arr.len().min(MAX_LIST_ITEMS));
    for (idx, c) in raw_arr.into_iter().enumerate() {
        if idx >= limit as usize {
            has_more = true;
            break;
        }
        let id = c.get("id").and_then(Value::as_str).unwrap_or("").to_owned();
        let kind = c
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("channel")
            .to_owned();
        let name = opt_clean_str(c.get("name"));
        let topic = opt_clean_str(c.get("topic"));
        let classification = c
            .get("classification")
            .and_then(Value::as_str)
            .unwrap_or("regular")
            .to_owned();
        let unread_count = c
            .get("unreadCount")
            .and_then(Value::as_i64)
            .and_then(|v| i32::try_from(v).ok())
            .unwrap_or(0);
        let has_mention = c
            .get("hasMention")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let has_external_members = c
            .get("hasExternalMembers")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let federated_peer_domain = opt_clean_str(c.get("federatedPeerDomain"));
        let federated_remote_id = opt_clean_str(c.get("federatedRemoteId"));
        let federated_room_id = opt_clean_str(c.get("federatedRoomId"));
        let is_federated_room_hub = c
            .get("isFederatedRoomHub")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let federated_room_removed = c
            .get("federatedRoomRemoved")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let (federated, federated_kind, provenance) = channel_federation_info(
            federated_peer_domain.as_deref(),
            federated_room_id.as_deref(),
        );

        channels.push(AgentChatChannelSummary {
            id,
            kind,
            name,
            topic,
            classification,
            unread_count,
            has_mention,
            has_external_members,
            federated,
            federated_kind,
            federated_peer_domain,
            federated_remote_id,
            federated_room_id,
            is_federated_room_hub,
            federated_room_removed,
            provenance,
        });
    }

    let mut resp = AgentChatChannelListResponse {
        channels,
        has_more,
        truncated: false,
    };

    while serde_json::to_vec(&resp).map_or(false, |b| b.len() > MAX_RESPONSE_BYTES)
        && !resp.channels.is_empty()
    {
        resp.channels.pop();
        resp.has_more = true;
        resp.truncated = true;
    }

    let target_ids: Vec<String> = resp.channels.iter().map(|c| c.id.clone()).collect();
    let _ = record_agent_audit(
        tx,
        agent,
        "chat_list_channels",
        Some("chat_channel"),
        &target_ids,
        "ok",
        &json!({
            "result_count": resp.channels.len(),
            "has_more": resp.has_more,
            "truncated": resp.truncated,
            "transport": transport,
        }),
        client_ip,
    )
    .await;

    Ok(resp)
}

pub async fn chat_read_messages(
    tx: &TxFactory,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    query: ChatReadMessagesQuery,
) -> Result<AgentChatMessagesResponse, AgentError> {
    require_chat_read_scope(tx, agent, "chat_read_messages", client_ip, transport).await?;

    if query.channel_id <= 0 {
        return Err(AgentError::InvalidArgument(
            "channelId must be positive".into(),
        ));
    }

    let uid = agent.user().get();
    let limit = clamp_list_limit(query.limit);
    let fetch_limit = limit + 1;
    let channel_id_str = query.channel_id.to_string();

    let rows = match tx
        .run_agent_read_contract(
            agent,
            &sql::CHAT_READ_MESSAGES,
            &[
                &uid,
                &query.channel_id,
                &query.before_seq,
                &fetch_limit,
                &query.around_seq,
            ],
        )
        .await
    {
        Ok(r) => r,
        Err(failure) if failure.sqlstate.as_deref() == Some("BZ163") => {
            let _ = record_agent_audit(
                tx,
                agent,
                "chat_read_messages",
                Some("chat_channel"),
                &[channel_id_str],
                "denied",
                &json!({"reason": "not_channel_member", "transport": transport}),
                client_ip,
            )
            .await;
            return Err(AgentError::Forbidden(
                "not a member of this chat channel".into(),
            ));
        }
        Err(failure) => return Err(AgentError::from_failure(failure)),
    };

    let data = parse_reducer_json(&rows).map_err(AgentError::from_failure)?;
    let chan = data.get("channel").unwrap_or(&Value::Null);
    let ch_kind = chan
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("channel")
        .to_owned();
    let ch_name = opt_clean_str(chan.get("name"));
    let ch_peer_domain = opt_clean_str(chan.get("federatedPeerDomain"));
    let ch_room_id = opt_clean_str(chan.get("federatedRoomId"));
    let (ch_federated, ch_fed_kind, ch_provenance) =
        channel_federation_info(ch_peer_domain.as_deref(), ch_room_id.as_deref());

    let raw_msgs = data
        .get("messages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut has_more = false;
    let mut any_truncated = false;
    let mut budget = ResponseBudget::new(16 * 1024);
    let mut messages = Vec::with_capacity(raw_msgs.len().min(MAX_LIST_ITEMS));
    let mut audit_ids = vec![channel_id_str.clone()];

    for (idx, m) in raw_msgs.into_iter().enumerate() {
        if idx >= limit as usize {
            has_more = true;
            break;
        }
        let msg_id = m
            .get("messageId")
            .and_then(Value::as_i64)
            .map(|v| v.to_string())
            .unwrap_or_default();
        if audit_ids.len() < 25 && !msg_id.is_empty() {
            audit_ids.push(msg_id.clone());
        }
        let seq = m.get("seq").and_then(Value::as_i64).unwrap_or(0);
        let author_id = m.get("authorId").and_then(Value::as_i64);
        let author_external = m
            .get("authorExternal")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let author_removed = m
            .get("authorRemoved")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let sender_addr = opt_clean_str(m.get("federatedSenderAddr"));
        let origin_domain = opt_clean_str(m.get("federatedOriginDomain"));
        let parent_message_id = m
            .get("parentMessageId")
            .and_then(Value::as_i64)
            .map(|v| v.to_string());
        let msg_type = m
            .get("msgType")
            .and_then(Value::as_str)
            .unwrap_or("text")
            .to_owned();
        let reply_count = m.get("replyCount").and_then(Value::as_i64).unwrap_or(0);
        let created_at = m
            .get("createdAt")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let edited_at = m.get("editedAt").and_then(Value::as_str).map(str::to_owned);
        let deleted = m.get("deletedAt").is_some_and(|v| !v.is_null());

        let attachments: Vec<AgentChatAttachmentMeta> = m
            .get("attachments")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|att| {
                let filename = att
                    .get("filename")
                    .and_then(Value::as_str)
                    .map(sanitize_plain_text)
                    .unwrap_or_default();
                let content_type = att
                    .get("contentType")
                    .and_then(Value::as_str)
                    .unwrap_or("application/octet-stream")
                    .to_owned();
                if is_executable_attachment(Some(&filename), &content_type) {
                    return None;
                }
                let id = att
                    .get("id")
                    .and_then(Value::as_i64)
                    .map(|v| v.to_string())
                    .unwrap_or_default();
                let file_node_id = att
                    .get("fileNodeId")
                    .and_then(Value::as_i64)
                    .map(|v| v.to_string())
                    .unwrap_or_default();
                let size_bytes = att.get("sizeBytes").and_then(Value::as_i64).unwrap_or(0);
                Some(AgentChatAttachmentMeta {
                    id,
                    file_node_id,
                    filename,
                    content_type,
                    size_bytes,
                })
            })
            .collect();

        let (msg_federated, source, msg_provenance) = message_federation_provenance(
            ch_fed_kind.as_deref(),
            ch_peer_domain.as_deref(),
            ch_room_id.as_deref(),
            sender_addr.as_deref(),
            origin_domain.as_deref(),
        );

        let raw_body = m.get("body").and_then(Value::as_str).unwrap_or("");
        let envelope = if deleted {
            UntrustedContentEnvelope {
                untrusted_content: true,
                source: source.to_owned(),
                truncated: false,
                content: String::new(),
            }
        } else if msg_federated {
            let cap = budget.next_item_cap();
            let env =
                frame_federated_untrusted_content(source, "[EXTERNAL FEDERATED]", raw_body, cap);
            budget.consume(env.content.len());
            if env.truncated {
                any_truncated = true;
            }
            env
        } else {
            let cap = budget.next_item_cap();
            let env = frame_untrusted_content(source, Some(raw_body), None, cap);
            budget.consume(env.content.len());
            if env.truncated {
                any_truncated = true;
            }
            env
        };

        messages.push(AgentChatMessageItem {
            id: msg_id,
            channel_id: channel_id_str.clone(),
            seq,
            author_id,
            author_external,
            author_removed,
            federated: msg_federated,
            federated_sender_addr: sender_addr,
            federated_origin_domain: origin_domain,
            provenance: msg_provenance,
            parent_message_id,
            msg_type,
            reply_count,
            created_at,
            edited_at,
            deleted,
            attachments,
            body: envelope.into(),
        });
    }

    let mut resp = AgentChatMessagesResponse {
        channel_id: channel_id_str.clone(),
        kind: ch_kind,
        name: ch_name,
        federated: ch_federated,
        federated_kind: ch_fed_kind,
        federated_peer_domain: ch_peer_domain,
        federated_room_id: ch_room_id,
        provenance: ch_provenance,
        messages,
        has_more,
        truncated: any_truncated || has_more,
    };

    while let Ok(encoded) = serde_json::to_vec(&resp) {
        if encoded.len() <= MAX_RESPONSE_BYTES {
            break;
        }
        let excess = encoded.len() - MAX_RESPONSE_BYTES;
        if let Some(last) = resp.messages.last_mut() {
            if !last.body.content.is_empty() {
                let keep = last.body.content.len().saturating_sub(excess + 32);
                let (sliced, _) = truncate_utf8(&last.body.content, keep);
                last.body.content = sliced.to_owned();
                last.body.truncated = true;
                resp.truncated = true;
                continue;
            }
        }
        if resp.messages.len() > 1 {
            resp.messages.pop();
            resp.has_more = true;
            resp.truncated = true;
        } else {
            break;
        }
    }

    let _ = record_agent_audit(
        tx,
        agent,
        "chat_read_messages",
        Some("chat_channel"),
        &audit_ids,
        "ok",
        &json!({
            "channel_id": query.channel_id,
            "message_count": resp.messages.len(),
            "federated": resp.federated,
            "has_more": resp.has_more,
            "truncated": resp.truncated,
            "transport": transport,
        }),
        client_ip,
    )
    .await;

    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn federated_dm_and_room_provenance_emit_external_marker() {
        let (fed_dm, kind_dm, prov_dm) = channel_federation_info(Some("bravo.test"), None);
        assert!(fed_dm);
        assert_eq!(kind_dm.as_deref(), Some("federated_dm"));
        assert!(prov_dm.as_deref().unwrap().contains("[EXTERNAL FEDERATED]"));

        let (fed_room, kind_room, prov_room) =
            channel_federation_info(Some("hub.test"), Some("room-42"));
        assert!(fed_room);
        assert_eq!(kind_room.as_deref(), Some("federated_room"));
        assert!(prov_room
            .as_deref()
            .unwrap()
            .contains("[EXTERNAL FEDERATED]"));

        let (is_fed, src, msg_prov) = message_federation_provenance(
            kind_room.as_deref(),
            Some("hub.test"),
            Some("room-42"),
            Some("alice@charlie.test"),
            Some("charlie.test"),
        );
        assert!(is_fed);
        assert_eq!(src, "chat:federated_room");
        assert!(msg_prov
            .as_deref()
            .unwrap()
            .contains("[EXTERNAL FEDERATED]"));

        let (local_fed, local_src, local_prov) =
            message_federation_provenance(None, None, None, None, None);
        assert!(!local_fed);
        assert_eq!(local_src, "chat");
        assert!(local_prov.is_none());
    }
}
