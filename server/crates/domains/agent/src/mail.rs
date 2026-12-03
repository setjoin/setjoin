//! Read-only Mail tools (`mail_search`, `mail_get_thread`) for Agent Access (`#721`, ARCH-039).

use crate::{
    framing::{
        clamp_list_limit, frame_smime_encrypted_placeholder, frame_untrusted_content,
        is_executable_attachment, sanitize_plain_text, truncate_utf8, ResponseBudget,
        MAX_LIST_ITEMS, MAX_RESPONSE_BYTES,
    },
    map_principal_error, record_agent_audit, sql, validate_rfc3339_arg, AgentError,
};
use serde_json::{json, Value};
use setjoin_authz::{
    policy_gate::GateAdmission,
    principals::{AgentPrincipal, ReadCapability, TxFactory},
};
use setjoin_contracts::ids::MailboxId;
use setjoin_edge_contract::generated::{
    AgentMailAddress, AgentMailAttachmentMeta, AgentMailSearchItem, AgentMailSearchRequest,
    AgentMailSearchResponse, AgentMailThreadMessage, AgentMailThreadResponse,
};
use std::collections::BTreeMap;

pub(crate) async fn resolve_mail_read_cap(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    mailbox_id: Option<i64>,
    tool_name: &str,
    client_ip: &str,
    transport: &str,
) -> Result<ReadCapability, AgentError> {
    if !agent.has_scope("mail:read") {
        let _ = record_agent_audit(
            tx,
            agent,
            tool_name,
            Some("mailbox"),
            &[],
            "denied",
            &json!({"reason": "missing_scope", "required_scope": "mail:read", "transport": transport}),
            client_ip,
        )
        .await;
        return Err(AgentError::Forbidden("missing mail:read scope".into()));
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
                    Some("mailbox"),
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
        .require_read()
        .map_err(|_| AgentError::Forbidden("mailbox read permission denied".into()))
}

fn non_empty_opt(v: Option<&str>) -> Option<String> {
    v.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn parse_address_list(raw: Option<&str>) -> Vec<AgentMailAddress> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            if let Some(email) = item.as_str() {
                let clean_email = sanitize_plain_text(email);
                if clean_email.is_empty() {
                    None
                } else {
                    Some(AgentMailAddress {
                        name: None,
                        email: clean_email,
                    })
                }
            } else if let Some(obj) = item.as_object() {
                let email = obj
                    .get("email")
                    .and_then(Value::as_str)
                    .map(sanitize_plain_text)
                    .unwrap_or_default();
                if email.is_empty() {
                    return None;
                }
                let name = obj
                    .get("name")
                    .and_then(Value::as_str)
                    .map(sanitize_plain_text)
                    .filter(|s| !s.is_empty());
                Some(AgentMailAddress { name, email })
            } else {
                None
            }
        })
        .collect()
}

pub async fn mail_search(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    req: AgentMailSearchRequest,
) -> Result<AgentMailSearchResponse, AgentError> {
    let read_cap = resolve_mail_read_cap(
        tx,
        admission,
        agent,
        req.mailbox_id,
        "mail_search",
        client_ip,
        transport,
    )
    .await?;

    let query = non_empty_opt(req.query.as_deref());
    let from = non_empty_opt(req.from.as_deref());
    let subject = non_empty_opt(req.subject.as_deref());
    let folder = non_empty_opt(req.folder.as_deref());
    let after = validate_rfc3339_arg(req.after.as_deref(), "after")?;
    let before = validate_rfc3339_arg(req.before.as_deref(), "before")?;

    let limit = clamp_list_limit(req.limit);
    let fetch_limit = limit + 1;
    let offset = req.offset.unwrap_or(0).max(0);
    let mb_id = read_cap.mailbox().get();

    let rows = tx
        .run_mailbox_read_contract(
            &read_cap,
            &sql::MAIL_SEARCH,
            &[
                &mb_id,
                &query,
                &from,
                &subject,
                &folder,
                &req.unread_only,
                &req.has_attachment,
                &after,
                &before,
                &fetch_limit,
                &offset,
            ],
        )
        .await
        .map_err(AgentError::from_failure)?;

    let col_err = || AgentError::Unavailable("malformed mail_search row".into());
    let mut items = Vec::with_capacity(rows.len().min(MAX_LIST_ITEMS));
    let mut has_more = false;
    for (idx, r) in rows.iter().enumerate() {
        if idx >= limit as usize {
            has_more = true;
            break;
        }
        let id: String = r.try_get(0).map_err(|_| col_err())?;
        let thread_id: String = r.try_get(1).map_err(|_| col_err())?;
        let row_mailbox_id: i64 = r.try_get(2).map_err(|_| col_err())?;
        let raw_subject: String = r.try_get(3).map_err(|_| col_err())?;
        let from_addr: String = r.try_get(4).map_err(|_| col_err())?;
        let from_name: Option<String> = r.try_get(5).map_err(|_| col_err())?;
        let to_addrs_raw: Option<String> = r.try_get(6).map_err(|_| col_err())?;
        let received_at: String = r.try_get(7).map_err(|_| col_err())?;
        let is_read: bool = r.try_get(8).map_err(|_| col_err())?;
        let is_flagged: bool = r.try_get(9).map_err(|_| col_err())?;
        let is_draft: bool = r.try_get(10).map_err(|_| col_err())?;
        let has_attachment: bool = r.try_get(11).map_err(|_| col_err())?;
        let size_bytes: i64 = r.try_get(12).map_err(|_| col_err())?;
        let crypto_type: Option<String> = r.try_get(13).map_err(|_| col_err())?;
        let tags: Vec<String> = r.try_get(14).map_err(|_| col_err())?;

        items.push(AgentMailSearchItem {
            id,
            thread_id,
            mailbox_id: row_mailbox_id,
            subject: sanitize_plain_text(&raw_subject),
            from: AgentMailAddress {
                name: from_name
                    .as_deref()
                    .map(sanitize_plain_text)
                    .filter(|s| !s.is_empty()),
                email: sanitize_plain_text(&from_addr),
            },
            to: parse_address_list(to_addrs_raw.as_deref()),
            received_at,
            is_read,
            is_flagged,
            is_draft,
            has_attachment,
            smime_encrypted: crypto_type.as_deref() == Some("smime-encrypted"),
            size_bytes,
            tags: tags.into_iter().map(|t| sanitize_plain_text(&t)).collect(),
        });
    }

    let mut resp = AgentMailSearchResponse {
        mailbox_id: mb_id,
        items,
        has_more,
        truncated: false,
    };

    while serde_json::to_vec(&resp).map_or(false, |b| b.len() > MAX_RESPONSE_BYTES)
        && !resp.items.is_empty()
    {
        resp.items.pop();
        resp.has_more = true;
        resp.truncated = true;
    }

    let target_ids: Vec<String> = resp.items.iter().map(|i| i.id.clone()).collect();
    let _ = record_agent_audit(
        tx,
        agent,
        "mail_search",
        Some("mailbox"),
        &target_ids,
        "ok",
        &json!({
            "mailbox_id": mb_id,
            "result_count": resp.items.len(),
            "has_more": resp.has_more,
            "truncated": resp.truncated,
            "transport": transport,
        }),
        client_ip,
    )
    .await;

    Ok(resp)
}

pub async fn mail_get_thread(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    thread_id: &str,
    mailbox_id: Option<i64>,
) -> Result<AgentMailThreadResponse, AgentError> {
    let read_cap = resolve_mail_read_cap(
        tx,
        admission,
        agent,
        mailbox_id,
        "mail_get_thread",
        client_ip,
        transport,
    )
    .await?;

    let thread_id = thread_id.trim();
    if thread_id.is_empty() {
        return Err(AgentError::InvalidArgument("threadId is required".into()));
    }

    let mb_id = read_cap.mailbox().get();
    let thread_owned = thread_id.to_owned();
    let rows = tx
        .run_mailbox_read_contract(
            &read_cap,
            &sql::MAIL_GET_THREAD_MESSAGES,
            &[&mb_id, &thread_owned],
        )
        .await
        .map_err(AgentError::from_failure)?;

    if rows.is_empty() {
        let _ = record_agent_audit(
            tx,
            agent,
            "mail_get_thread",
            Some("mail_thread"),
            &[thread_owned],
            "error",
            &json!({"mailbox_id": mb_id, "reason": "not_found", "transport": transport}),
            client_ip,
        )
        .await;
        return Err(AgentError::NotFound("thread not found".into()));
    }

    let col_err = || AgentError::Unavailable("malformed mail_get_thread row".into());
    let has_more = rows.len() > MAX_LIST_ITEMS;
    let slice_len = rows.len().min(MAX_LIST_ITEMS);

    let mut msg_ids = Vec::with_capacity(slice_len);
    for r in &rows[..slice_len] {
        let id: i64 = r.try_get(0).map_err(|_| col_err())?;
        msg_ids.push(id);
    }

    let att_rows = tx
        .run_mailbox_read_contract(
            &read_cap,
            &sql::MAIL_GET_THREAD_ATTACHMENTS,
            &[&mb_id, &msg_ids],
        )
        .await
        .map_err(AgentError::from_failure)?;

    let mut attachments_by_msg: BTreeMap<i64, Vec<AgentMailAttachmentMeta>> = BTreeMap::new();
    for ar in &att_rows {
        let mid: i64 = ar.try_get(0).map_err(|_| col_err())?;
        let filename: Option<String> = ar.try_get(1).map_err(|_| col_err())?;
        let content_type: String = ar.try_get(2).map_err(|_| col_err())?;
        let disposition: String = ar.try_get(3).map_err(|_| col_err())?;
        let size_bytes: i64 = ar.try_get(4).map_err(|_| col_err())?;

        if is_executable_attachment(filename.as_deref(), &content_type) {
            continue;
        }
        attachments_by_msg
            .entry(mid)
            .or_default()
            .push(AgentMailAttachmentMeta {
                filename: filename
                    .as_deref()
                    .map(sanitize_plain_text)
                    .filter(|s| !s.is_empty()),
                content_type,
                disposition,
                size_bytes,
            });
    }

    let mut budget = ResponseBudget::new(16 * 1024);
    let mut any_truncated = has_more;
    let mut messages = Vec::with_capacity(slice_len);

    for r in &rows[..slice_len] {
        let id_num: i64 = r.try_get(0).map_err(|_| col_err())?;
        let row_thread_id: String = r.try_get(1).map_err(|_| col_err())?;
        let row_mailbox_id: i64 = r.try_get(2).map_err(|_| col_err())?;
        let raw_subject: String = r.try_get(3).map_err(|_| col_err())?;
        let from_addr: String = r.try_get(4).map_err(|_| col_err())?;
        let from_name: Option<String> = r.try_get(5).map_err(|_| col_err())?;
        let to_addrs_raw: Option<String> = r.try_get(6).map_err(|_| col_err())?;
        let cc_addrs_raw: Option<String> = r.try_get(7).map_err(|_| col_err())?;
        let received_at: String = r.try_get(8).map_err(|_| col_err())?;
        let is_read: bool = r.try_get(9).map_err(|_| col_err())?;
        let is_flagged: bool = r.try_get(10).map_err(|_| col_err())?;
        let is_draft: bool = r.try_get(11).map_err(|_| col_err())?;
        let crypto_type: Option<String> = r.try_get(12).map_err(|_| col_err())?;
        let body_text: Option<String> = r.try_get(13).map_err(|_| col_err())?;
        let body_html: Option<String> = r.try_get(14).map_err(|_| col_err())?;

        let smime_encrypted = crypto_type.as_deref() == Some("smime-encrypted");
        let envelope = if smime_encrypted {
            frame_smime_encrypted_placeholder()
        } else {
            let cap = budget.next_item_cap();
            let env =
                frame_untrusted_content("mail", body_text.as_deref(), body_html.as_deref(), cap);
            budget.consume(env.content.len());
            if env.truncated {
                any_truncated = true;
            }
            env
        };

        messages.push(AgentMailThreadMessage {
            id: id_num.to_string(),
            thread_id: row_thread_id,
            mailbox_id: row_mailbox_id,
            subject: sanitize_plain_text(&raw_subject),
            from: AgentMailAddress {
                name: from_name
                    .as_deref()
                    .map(sanitize_plain_text)
                    .filter(|s| !s.is_empty()),
                email: sanitize_plain_text(&from_addr),
            },
            to: parse_address_list(to_addrs_raw.as_deref()),
            cc: parse_address_list(cc_addrs_raw.as_deref()),
            received_at,
            is_read,
            is_flagged,
            is_draft,
            smime_encrypted,
            attachments: attachments_by_msg.remove(&id_num).unwrap_or_default(),
            body: envelope.into(),
        });
    }

    let mut resp = AgentMailThreadResponse {
        thread_id: thread_owned.clone(),
        mailbox_id: mb_id,
        messages,
        has_more,
        truncated: any_truncated,
    };

    // Final hard guarantee that entire serialized response stays <= 256 KiB.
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

    let mut audit_ids = vec![thread_owned];
    for id in msg_ids.iter().take(24) {
        audit_ids.push(id.to_string());
    }
    let _ = record_agent_audit(
        tx,
        agent,
        "mail_get_thread",
        Some("mail_thread"),
        &audit_ids,
        "ok",
        &json!({
            "mailbox_id": mb_id,
            "message_count": resp.messages.len(),
            "has_more": resp.has_more,
            "truncated": resp.truncated,
            "transport": transport,
        }),
        client_ip,
    )
    .await;

    Ok(resp)
}
