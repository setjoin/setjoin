//! Mail tools (`mail_search`, `mail_get_thread`, `mail_upsert_draft`, `mail_organize`, `mail_send`, `mail_trash`)
//! for Agent Access (`#721`, `#723`, `#724`, ARCH-039).

pub mod smart_rules;

use crate::{
    actions, deadline,
    framing::{
        clamp_list_limit, collect_metadata, frame_smime_encrypted_placeholder,
        frame_untrusted_content, is_executable_attachment, sanitize_plain_text, truncate_utf8,
        ResponseBudget, MAX_LIST_ITEMS, MAX_RESPONSE_BYTES,
    },
    mailbox_envelope, map_principal_error, parse_positive_id_str, parse_reducer_json_owned,
    record_agent_audit, sql, unwrap_user_outcome, validate_rfc3339_arg, AgentError, AuditTarget,
};
use serde_json::{json, Map, Value};
use setjoin_authz::{
    policy_gate::GateAdmission,
    principals::{
        AgentPrincipal, CollaborateCapability, MailboxPrincipal, MutateCapability, ReadCapability,
        TxFactory,
    },
};
use setjoin_contracts::ids::MailboxId;
use setjoin_edge_contract::generated::{
    AgentConfirmationRequiredPayload, AgentMailAddress, AgentMailAddressInput,
    AgentMailAttachmentMeta, AgentMailOrganizeRequest, AgentMailOrganizeResponse,
    AgentMailSearchItem, AgentMailSearchRequest, AgentMailSearchResponse, AgentMailSendRequest,
    AgentMailThreadMessage, AgentMailThreadResponse, AgentMailTrashRequest,
    AgentMailUpsertDraftRequest, AgentMailUpsertDraftResponse,
};
use std::collections::BTreeMap;

struct MailTool<'a> {
    name: &'a str,
    required_scope: &'static str,
}

async fn resolve_mail_principal(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    mailbox_id: Option<i64>,
    tool: MailTool<'_>,
    client_ip: &str,
    transport: &str,
) -> Result<MailboxPrincipal, AgentError> {
    let MailTool {
        name: tool_name,
        required_scope,
    } = tool;
    if !agent.has_scope(required_scope) {
        let _ = record_agent_audit(
            tx,
            agent,
            tool_name,
            AuditTarget(Some("mailbox"), &[]),
            "denied",
            &json!({"reason": "missing_scope", "required_scope": required_scope, "transport": transport}),
            client_ip,
        )
        .await;
        return Err(AgentError::Forbidden(format!(
            "missing {required_scope} scope"
        )));
    }

    match mailbox_id {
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
                    AuditTarget(Some("mailbox"), &[raw_id.to_string()]),
                    "denied",
                    &json!({"reason": "delegated_mailboxes_disabled", "transport": transport}),
                    client_ip,
                )
                .await;
                return Err(AgentError::Forbidden(
                    "delegated mailboxes are not enabled on this grant".into(),
                ));
            }
            Ok(mb)
        }
        None => admission
            .mint_primary_mailbox(tx)
            .await
            .map_err(map_principal_error),
    }
}

pub(crate) async fn resolve_mail_read_cap(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    mailbox_id: Option<i64>,
    tool_name: &str,
    client_ip: &str,
    transport: &str,
) -> Result<ReadCapability, AgentError> {
    let mb_principal = resolve_mail_principal(
        tx,
        admission,
        agent,
        mailbox_id,
        MailTool {
            name: tool_name,
            required_scope: "mail:read",
        },
        client_ip,
        transport,
    )
    .await?;

    mb_principal
        .require_read()
        .map_err(|_| AgentError::Forbidden("mailbox read permission denied".into()))
}

async fn resolve_mail_collaborate_cap(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    mailbox_id: Option<i64>,
    tool_name: &str,
    client_ip: &str,
    transport: &str,
) -> Result<CollaborateCapability, AgentError> {
    let mb_principal = resolve_mail_principal(
        tx,
        admission,
        agent,
        mailbox_id,
        MailTool {
            name: tool_name,
            required_scope: "mail:write_local",
        },
        client_ip,
        transport,
    )
    .await?;

    mb_principal
        .require_collaborate()
        .map_err(|_| AgentError::Forbidden("mailbox collaboration permission denied".into()))
}

async fn resolve_mail_mutate_cap(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    mailbox_id: Option<i64>,
    tool_name: &str,
    client_ip: &str,
    transport: &str,
) -> Result<MutateCapability, AgentError> {
    let mb_principal = resolve_mail_principal(
        tx,
        admission,
        agent,
        mailbox_id,
        MailTool {
            name: tool_name,
            required_scope: "mail:write_local",
        },
        client_ip,
        transport,
    )
    .await?;

    mb_principal
        .require_mutate()
        .map_err(|_| AgentError::Forbidden("mailbox mutate permission denied".into()))
}

fn non_empty_opt(v: Option<&str>) -> Option<String> {
    v.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn parse_address_list(raw: Option<&str>, truncated: &mut bool) -> Vec<AgentMailAddress> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    let addresses = arr.iter().filter_map(|item| {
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
    });
    collect_metadata(addresses, truncated)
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
    let mut truncated = false;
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
            to: parse_address_list(to_addrs_raw.as_deref(), &mut truncated),
            received_at,
            is_read,
            is_flagged,
            is_draft,
            has_attachment,
            smime_encrypted: crypto_type.as_deref() == Some("smime-encrypted"),
            size_bytes,
            tags: collect_metadata(
                tags.into_iter().map(|t| sanitize_plain_text(&t)),
                &mut truncated,
            ),
        });
    }

    let mut resp = AgentMailSearchResponse {
        mailbox_id: mb_id,
        items,
        has_more,
        truncated,
    };

    while serde_json::to_vec(&resp).is_ok_and(|b| b.len() > MAX_RESPONSE_BYTES)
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
        AuditTarget(Some("mailbox"), &target_ids),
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
            AuditTarget(Some("mail_thread"), &[thread_owned]),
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
    let mut any_truncated = has_more;
    for ar in &att_rows {
        let mid: i64 = ar.try_get(0).map_err(|_| col_err())?;
        let filename: Option<String> = ar.try_get(1).map_err(|_| col_err())?;
        let content_type: String = ar.try_get(2).map_err(|_| col_err())?;
        let disposition: String = ar.try_get(3).map_err(|_| col_err())?;
        let size_bytes: i64 = ar.try_get(4).map_err(|_| col_err())?;

        if is_executable_attachment(filename.as_deref(), &content_type) {
            continue;
        }
        let attachments = attachments_by_msg.entry(mid).or_default();
        if attachments.len() >= MAX_LIST_ITEMS {
            any_truncated = true;
            continue;
        }
        attachments.push(AgentMailAttachmentMeta {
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
            to: parse_address_list(to_addrs_raw.as_deref(), &mut any_truncated),
            cc: parse_address_list(cc_addrs_raw.as_deref(), &mut any_truncated),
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
    crate::framing::cap_response(&mut resp, |resp, excess| {
        if let Some(last) = resp.messages.last_mut() {
            if !last.body.content.is_empty() {
                let keep = last.body.content.len().saturating_sub(excess + 32);
                let (sliced, _) = truncate_utf8(&last.body.content, keep);
                last.body.content = sliced.to_owned();
                last.body.truncated = true;
                resp.truncated = true;
                return true;
            }
        }
        if resp.messages.len() > 1 {
            resp.messages.pop();
            resp.has_more = true;
            resp.truncated = true;
            true
        } else {
            false
        }
    })?;

    let mut audit_ids = vec![thread_owned];
    for id in msg_ids.iter().take(24) {
        audit_ids.push(id.to_string());
    }
    let _ = record_agent_audit(
        tx,
        agent,
        "mail_get_thread",
        AuditTarget(Some("mail_thread"), &audit_ids),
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

fn encode_address_inputs(
    items: &[AgentMailAddressInput],
    field: &str,
) -> Result<Value, AgentError> {
    if items.len() > 100 {
        return Err(AgentError::InvalidArgument(format!(
            "{field} exceeds maximum recipient count"
        )));
    }
    let mut out = Vec::with_capacity(items.len());
    for entry in items {
        let email = entry.email.trim();
        if email.is_empty() || email.contains('\r') || email.contains('\n') || !email.contains('@')
        {
            return Err(AgentError::InvalidArgument(format!(
                "{field} contains invalid email address"
            )));
        }
        let mut obj = Map::new();
        obj.insert("email".into(), Value::String(email.to_owned()));
        if let Some(name) = entry
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if name.contains('\r') || name.contains('\n') {
                return Err(AgentError::InvalidArgument(format!(
                    "{field} name must not contain line breaks"
                )));
            }
            obj.insert("name".into(), Value::String(name.to_owned()));
        }
        out.push(Value::Object(obj));
    }
    Ok(Value::Array(out))
}

fn classify_prohibited_mail_target(raw: &str) -> Option<&'static str> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm == "trash" {
        Some("trash_requires_act")
    } else if matches!(norm.as_str(), "spam" | "quarantined" | "quarantine") {
        Some("spam_or_quarantined_excluded")
    } else {
        None
    }
}

fn validate_organize_targets(
    req: &AgentMailOrganizeRequest,
) -> Result<(), (AgentError, &'static str)> {
    if let Some(folder) = non_empty_opt(req.move_to_folder.as_deref()) {
        if let Some(reason) = classify_prohibited_mail_target(&folder) {
            let msg = if reason == "trash_requires_act" {
                "moving messages to Trash requires mail:act confirmation"
            } else {
                "reading or modifying Spam/Quarantined messages is prohibited"
            };
            return Err((AgentError::Forbidden(msg.into()), reason));
        }
    }
    for tag in req
        .add_tags
        .iter()
        .flatten()
        .chain(req.remove_tags.iter().flatten())
    {
        if let Some(reason) = classify_prohibited_mail_target(tag) {
            let msg = if reason == "trash_requires_act" {
                "moving messages to Trash requires mail:act confirmation"
            } else {
                "reading or modifying Spam/Quarantined messages is prohibited"
            };
            return Err((AgentError::Forbidden(msg.into()), reason));
        }
    }
    Ok(())
}

fn validate_reply_headers(
    in_reply_to: Option<&str>,
    references: Option<&str>,
) -> Result<(), AgentError> {
    for (field, value) in [("inReplyTo", in_reply_to), ("references", references)] {
        if value.is_some_and(|s| s.contains(['\r', '\n'])) {
            return Err(AgentError::InvalidArgument(format!(
                "{field} must not contain line breaks"
            )));
        }
    }
    Ok(())
}

pub async fn mail_upsert_draft(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    req: AgentMailUpsertDraftRequest,
) -> Result<AgentMailUpsertDraftResponse, AgentError> {
    let collaborate_cap = resolve_mail_collaborate_cap(
        tx,
        admission,
        agent,
        req.mailbox_id,
        "mail_upsert_draft",
        client_ip,
        transport,
    )
    .await?;

    let draft_id_opt = crate::parse_optional_positive_id(req.draft_id.as_deref(), "draftId")?;
    validate_reply_headers(req.in_reply_to.as_deref(), req.references.as_deref())?;

    let mut draft_obj = Map::new();
    if let Some(to) = &req.to {
        draft_obj.insert("to".into(), encode_address_inputs(to, "to")?);
    }
    if let Some(cc) = &req.cc {
        draft_obj.insert("cc".into(), encode_address_inputs(cc, "cc")?);
    }
    if let Some(bcc) = &req.bcc {
        draft_obj.insert("bcc".into(), encode_address_inputs(bcc, "bcc")?);
    }
    if let Some(subject) = &req.subject {
        if subject.contains('\r') || subject.contains('\n') {
            return Err(AgentError::InvalidArgument(
                "subject must not contain line breaks".into(),
            ));
        }
        draft_obj.insert("subject".into(), Value::String(subject.clone()));
    }
    if let Some(body_text) = &req.body_text {
        draft_obj.insert("bodyText".into(), Value::String(body_text.clone()));
    }
    // Draft patches distinguish omission (keep the reply) from an explicit
    // empty string (detach it). Both REST and MCP use this adapter.
    if let Some(in_reply_to) = req.in_reply_to.as_deref() {
        draft_obj.insert(
            "inReplyTo".into(),
            Value::String(in_reply_to.trim().to_owned()),
        );
    }
    if let Some(references) = non_empty_opt(req.references.as_deref()) {
        draft_obj.insert("references".into(), Value::String(references));
    }

    let payload_json = Value::Object(draft_obj).to_string();
    let uid = agent.user().get();
    let mb_id = collaborate_cap.mailbox().get();
    let env = mailbox_envelope(
        agent.user(),
        collaborate_cap.mailbox(),
        &format!("mail-draft:{}:{}", agent.grant_id(), mb_id),
        &payload_json,
    );

    let outcome = tx
        .run_mailbox_collaborate_contract_pipelined(
            &collaborate_cap,
            &env,
            deadline(),
            &sql::MAIL_UPSERT_DRAFT,
            &[&mb_id, &uid, &draft_id_opt, &payload_json],
            parse_reducer_json_owned,
        )
        .await;
    let res = unwrap_user_outcome(outcome)?;

    match res.get("status").and_then(Value::as_str).unwrap_or("") {
        "ok" => {
            let draft_id = res
                .get("draftId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let thread_id = res
                .get("threadId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let created = res
                .get("created")
                .and_then(Value::as_bool)
                .unwrap_or(draft_id_opt.is_none());
            let subject =
                sanitize_plain_text(res.get("subject").and_then(Value::as_str).unwrap_or(""));
            let state = res
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let _ = record_agent_audit(
                tx,
                agent,
                "mail_upsert_draft",
                AuditTarget(Some("mail_draft"), std::slice::from_ref(&draft_id)),
                "ok",
                &json!({
                    "mailbox_id": mb_id,
                    "created": created,
                    "transport": transport,
                }),
                client_ip,
            )
            .await;
            Ok(AgentMailUpsertDraftResponse {
                draft_id,
                thread_id,
                mailbox_id: mb_id,
                subject,
                created,
                state,
            })
        }
        "not_found" => {
            let _ = record_agent_audit(
                tx,
                agent,
                "mail_upsert_draft",
                AuditTarget(
                    Some("mail_draft"),
                    &draft_id_opt
                        .into_iter()
                        .map(|id| id.to_string())
                        .collect::<Vec<_>>(),
                ),
                "error",
                &json!({"mailbox_id": mb_id, "reason": "not_found", "transport": transport}),
                client_ip,
            )
            .await;
            Err(AgentError::NotFound("draft not found".into()))
        }
        "not_draft" => {
            let _ = record_agent_audit(
                tx,
                agent,
                "mail_upsert_draft",
                AuditTarget(
                    Some("mail_draft"),
                    &draft_id_opt
                        .into_iter()
                        .map(|id| id.to_string())
                        .collect::<Vec<_>>(),
                ),
                "denied",
                &json!({"mailbox_id": mb_id, "reason": "not_a_draft", "transport": transport}),
                client_ip,
            )
            .await;
            Err(AgentError::Forbidden(
                "only draft messages can be modified by mail_upsert_draft".into(),
            ))
        }
        other => {
            let detail = res
                .get("detail")
                .and_then(Value::as_str)
                .or_else(|| res.pointer("/error/description").and_then(Value::as_str))
                .unwrap_or("invalid draft request")
                .to_owned();
            let _ = record_agent_audit(
                tx,
                agent,
                "mail_upsert_draft",
                AuditTarget(Some("mail_draft"), &[]),
                "error",
                &json!({"mailbox_id": mb_id, "reason": other, "transport": transport}),
                client_ip,
            )
            .await;
            Err(AgentError::InvalidArgument(detail))
        }
    }
}

pub async fn mail_organize(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    req: AgentMailOrganizeRequest,
) -> Result<AgentMailOrganizeResponse, AgentError> {
    let mutate_cap = resolve_mail_mutate_cap(
        tx,
        admission,
        agent,
        req.mailbox_id,
        "mail_organize",
        client_ip,
        transport,
    )
    .await?;

    let mb_id = mutate_cap.mailbox().get();
    if req.message_ids.is_empty() || req.message_ids.len() > MAX_LIST_ITEMS {
        return Err(AgentError::InvalidArgument(
            "messageIds must contain between 1 and 25 IDs".into(),
        ));
    }
    let mut msg_ids = Vec::with_capacity(req.message_ids.len());
    for raw in &req.message_ids {
        let id = parse_positive_id_str(raw, "messageIds")?;
        if !msg_ids.contains(&id) {
            msg_ids.push(id);
        }
    }

    if let Err((err, reason)) = validate_organize_targets(&req) {
        let audit_ids: Vec<String> = msg_ids.iter().map(i64::to_string).collect();
        let _ = record_agent_audit(
            tx,
            agent,
            "mail_organize",
            AuditTarget(Some("mail_message"), &audit_ids),
            "denied",
            &json!({"mailbox_id": mb_id, "reason": reason, "transport": transport}),
            client_ip,
        )
        .await;
        return Err(err);
    }

    let move_to_folder = non_empty_opt(req.move_to_folder.as_deref());
    let archive = req.archive.unwrap_or(false);
    if archive && move_to_folder.is_some() {
        return Err(AgentError::InvalidArgument(
            "cannot specify both archive and moveToFolder".into(),
        ));
    }
    let snooze_until = validate_rfc3339_arg(req.snooze_until.as_deref(), "snoozeUntil")?;

    let mut ops = Map::new();
    if let Some(mark_read) = req.mark_read {
        ops.insert("markRead".into(), Value::Bool(mark_read));
    }
    if let Some(flagged) = req.flagged {
        ops.insert("flagged".into(), Value::Bool(flagged));
    }
    if let Some(add_tags) = &req.add_tags {
        ops.insert(
            "addTags".into(),
            Value::Array(
                add_tags
                    .iter()
                    .map(|t| t.trim())
                    .filter(|t| !t.is_empty())
                    .map(|t| Value::String(t.to_owned()))
                    .collect(),
            ),
        );
    }
    if let Some(remove_tags) = &req.remove_tags {
        ops.insert(
            "removeTags".into(),
            Value::Array(
                remove_tags
                    .iter()
                    .map(|t| t.trim())
                    .filter(|t| !t.is_empty())
                    .map(|t| Value::String(t.to_owned()))
                    .collect(),
            ),
        );
    }
    if let Some(folder) = move_to_folder {
        ops.insert("moveToFolder".into(), Value::String(folder));
    }
    if archive {
        ops.insert("archive".into(), Value::Bool(true));
    }
    if let Some(snooze) = snooze_until {
        ops.insert("snoozeUntil".into(), Value::String(snooze));
    }

    let ops_json = Value::Object(ops).to_string();
    let uid = agent.user().get();
    let env = mailbox_envelope(
        agent.user(),
        mutate_cap.mailbox(),
        &format!("mail-organize:{}:{}", agent.grant_id(), mb_id),
        &ops_json,
    );

    let outcome = tx
        .run_mailbox_write_contract_pipelined(
            &mutate_cap,
            &env,
            deadline(),
            &sql::MAIL_ORGANIZE,
            &[&mb_id, &uid, &msg_ids, &ops_json],
            parse_reducer_json_owned,
        )
        .await;
    let res = unwrap_user_outcome(outcome)?;

    let audit_ids: Vec<String> = msg_ids.iter().map(i64::to_string).collect();
    match res.get("status").and_then(Value::as_str).unwrap_or("") {
        "ok" => {
            let updated_ids: Vec<String> = res
                .get("updatedIds")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_else(|| audit_ids.clone());
            let state = res
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let _ = record_agent_audit(
                tx,
                agent,
                "mail_organize",
                AuditTarget(Some("mail_message"), &updated_ids),
                "ok",
                &json!({
                    "mailbox_id": mb_id,
                    "count": updated_ids.len(),
                    "archive": archive,
                    "transport": transport,
                }),
                client_ip,
            )
            .await;
            Ok(AgentMailOrganizeResponse {
                mailbox_id: mb_id,
                updated_ids,
                state,
            })
        }
        "forbidden" => {
            let reason = res
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("forbidden");
            let _ = record_agent_audit(
                tx,
                agent,
                "mail_organize",
                AuditTarget(Some("mail_message"), &audit_ids),
                "denied",
                &json!({"mailbox_id": mb_id, "reason": reason, "transport": transport}),
                client_ip,
            )
            .await;
            let msg = if reason == "trash_requires_act" {
                "moving messages to Trash requires mail:act confirmation"
            } else {
                "reading or modifying Spam/Quarantined messages is prohibited"
            };
            Err(AgentError::Forbidden(msg.into()))
        }
        "not_found" => {
            let _ = record_agent_audit(
                tx,
                agent,
                "mail_organize",
                AuditTarget(Some("mail_message"), &audit_ids),
                "error",
                &json!({"mailbox_id": mb_id, "reason": "not_found", "transport": transport}),
                client_ip,
            )
            .await;
            Err(AgentError::NotFound(
                "one or more messages or tags not found".into(),
            ))
        }
        other => {
            let detail = res
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or("invalid mail_organize request")
                .to_owned();
            let _ = record_agent_audit(
                tx,
                agent,
                "mail_organize",
                AuditTarget(Some("mail_message"), &audit_ids),
                "error",
                &json!({"mailbox_id": mb_id, "reason": other, "transport": transport}),
                client_ip,
            )
            .await;
            Err(AgentError::InvalidArgument(detail))
        }
    }
}

fn summarize_recipients(to: &[Value], cc: &[Value], bcc: &[Value]) -> String {
    let emails: Vec<&str> = to
        .iter()
        .chain(cc)
        .chain(bcc)
        .filter_map(|v| v.get("email").and_then(Value::as_str))
        .collect();
    if emails.is_empty() {
        return "recipient(s)".into();
    }
    if emails.len() == 1 {
        emails[0].to_owned()
    } else {
        format!("{} (+{} more)", emails[0], emails.len() - 1)
    }
}

fn stage_subject(payload: &mut Map<String, Value>, subject: String) -> Result<String, AgentError> {
    if subject.contains('\r') || subject.contains('\n') {
        return Err(AgentError::InvalidArgument(
            "subject must not contain line breaks".into(),
        ));
    }
    let preview = sanitize_plain_text(&subject);
    payload.insert("subject".into(), Value::String(subject));
    Ok(preview)
}

fn send_draft_id(req: &AgentMailSendRequest) -> Result<Option<i64>, AgentError> {
    let Some(raw) = req.draft_id.as_deref() else {
        return Ok(None);
    };
    if req.to.is_some()
        || req.cc.is_some()
        || req.bcc.is_some()
        || req.subject.is_some()
        || req.body_text.is_some()
        || req.from_email.is_some()
        || req.in_reply_to.is_some()
        || req.references.is_some()
    {
        return Err(AgentError::InvalidArgument(
            "provide either draftId or inline message fields, not both".into(),
        ));
    }
    parse_positive_id_str(raw, "draftId").map(Some)
}

/// Stage `mail_send` (`mail:act`) as a `PendingAgentAction` requiring human
/// out-of-band confirmation before sending.
pub async fn mail_send(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    origin: &str,
    req: AgentMailSendRequest,
) -> Result<AgentConfirmationRequiredPayload, AgentError> {
    let mb_principal = resolve_mail_principal(
        tx,
        admission,
        agent,
        req.mailbox_id,
        MailTool {
            name: "mail_send",
            required_scope: "mail:act",
        },
        client_ip,
        transport,
    )
    .await?;
    let submit_cap = mb_principal
        .require_submit()
        .map_err(|_| AgentError::Forbidden("mailbox submit/send permission denied".into()))?;
    let read_cap = mb_principal
        .require_read()
        .map_err(|_| AgentError::Forbidden("mailbox read permission denied".into()))?;
    let mb_id = submit_cap.mailbox().get();
    let uid = agent.user().get();

    let (payload, summary) = if let Some(draft_id) = send_draft_id(&req)? {
        let rows = tx
            .run_mailbox_read_contract(
                &read_cap,
                &sql::MAIL_DRAFT_SNAPSHOT,
                &[&uid, &mb_id, &draft_id],
            )
            .await
            .map_err(AgentError::from_failure)?;
        let snap = parse_reducer_json_owned(rows).map_err(AgentError::from_failure)?;
        match snap.get("status").and_then(Value::as_str).unwrap_or("") {
            "ok" => {}
            "not_found" => {
                let _ = record_agent_audit(
                    tx,
                    agent,
                    "mail_send",
                    AuditTarget(Some("mail_draft"), &[draft_id.to_string()]),
                    "error",
                    &json!({"mailbox_id": mb_id, "reason": "draft_not_found", "transport": transport}),
                    client_ip,
                )
                .await;
                return Err(AgentError::NotFound("draft not found".into()));
            }
            "forbidden" => {
                let _ = record_agent_audit(
                    tx,
                    agent,
                    "mail_send",
                    AuditTarget(Some("mail_draft"), &[draft_id.to_string()]),
                    "denied",
                    &json!({"mailbox_id": mb_id, "reason": "spam_or_quarantined_excluded", "transport": transport}),
                    client_ip,
                )
                .await;
                return Err(AgentError::Forbidden(
                    "Spam or Quarantined drafts cannot be sent".into(),
                ));
            }
            other => {
                let detail = snap
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or(other)
                    .to_owned();
                return Err(AgentError::InvalidArgument(detail));
            }
        }

        let to_arr = snap
            .get("to")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let cc_arr = snap
            .get("cc")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let bcc_arr = snap
            .get("bcc")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if to_arr.is_empty() && cc_arr.is_empty() && bcc_arr.is_empty() {
            return Err(AgentError::InvalidArgument(
                "draft must contain at least one recipient".into(),
            ));
        }
        let mut obj = Map::new();
        let subject = snap.get("subject").and_then(Value::as_str).unwrap_or("");
        let clean_subject = stage_subject(&mut obj, subject.to_owned())?;
        let rcpt_summary = summarize_recipients(&to_arr, &cc_arr, &bcc_arr);
        let summary = format!("Send draft \"{clean_subject}\" to {rcpt_summary}");

        obj.insert("mailboxId".into(), Value::Number(mb_id.into()));
        obj.insert("draftId".into(), Value::String(draft_id.to_string()));
        obj.insert(
            "draftSnapshotSha256".into(),
            snap.get("draftSnapshotSha256")
                .cloned()
                .unwrap_or_else(|| Value::String(String::new())),
        );
        obj.insert(
            "fromAddr".into(),
            snap.get("fromAddr")
                .cloned()
                .unwrap_or_else(|| Value::String(String::new())),
        );
        obj.insert("to".into(), Value::Array(to_arr));
        obj.insert("cc".into(), Value::Array(cc_arr));
        obj.insert("bcc".into(), Value::Array(bcc_arr));
        obj.insert(
            "bodyText".into(),
            snap.get("bodyText")
                .cloned()
                .unwrap_or_else(|| Value::String(String::new())),
        );
        if let Some(irt) = snap.get("inReplyTo").filter(|v| !v.is_null()) {
            obj.insert("inReplyTo".into(), irt.clone());
        }
        if let Some(refs) = snap.get("references").filter(|v| !v.is_null()) {
            obj.insert("references".into(), refs.clone());
        }
        if let Some(atts) = snap.get("attachments").filter(|v| v.is_array()) {
            obj.insert("attachments".into(), atts.clone());
        }
        (Value::Object(obj), summary)
    } else {
        let to_val = encode_address_inputs(req.to.as_deref().unwrap_or(&[]), "to")?;
        let cc_val = encode_address_inputs(req.cc.as_deref().unwrap_or(&[]), "cc")?;
        let bcc_val = encode_address_inputs(req.bcc.as_deref().unwrap_or(&[]), "bcc")?;
        let [to, cc, bcc] = [&to_val, &cc_val, &bcc_val]
            .map(|v| v.as_array().map(Vec::as_slice).unwrap_or_default());
        if to.is_empty() && cc.is_empty() && bcc.is_empty() {
            return Err(AgentError::InvalidArgument(
                "at least one recipient (to, cc, or bcc) is required".into(),
            ));
        }

        let mut obj = Map::new();
        let clean_subject = stage_subject(&mut obj, req.subject.unwrap_or_default())?;
        let body_text = req.body_text.unwrap_or_default();
        if let Some(from_email) = non_empty_opt(req.from_email.as_deref()) {
            if from_email.contains('\r') || from_email.contains('\n') || !from_email.contains('@') {
                return Err(AgentError::InvalidArgument(
                    "fromEmail must be a valid email address".into(),
                ));
            }
        }
        let rcpt_summary = summarize_recipients(to, cc, bcc);
        let summary = format!("Send email \"{clean_subject}\" to {rcpt_summary}");

        obj.insert("mailboxId".into(), Value::Number(mb_id.into()));
        if let Some(from_email) = non_empty_opt(req.from_email.as_deref()) {
            obj.insert("fromAddr".into(), Value::String(from_email));
        }
        obj.insert("to".into(), to_val);
        obj.insert("cc".into(), cc_val);
        obj.insert("bcc".into(), bcc_val);
        obj.insert("bodyText".into(), Value::String(body_text));
        validate_reply_headers(req.in_reply_to.as_deref(), req.references.as_deref())?;
        if let Some(in_reply_to) = non_empty_opt(req.in_reply_to.as_deref()) {
            obj.insert("inReplyTo".into(), Value::String(in_reply_to));
        }
        if let Some(references) = non_empty_opt(req.references.as_deref()) {
            obj.insert("references".into(), Value::String(references));
        }
        (Value::Object(obj), summary)
    };

    actions::stage_pending_action(
        tx,
        agent,
        "mail_send",
        "mail:act",
        Some(mb_id),
        payload,
        &summary,
        req.ttl_seconds,
        client_ip,
        origin,
    )
    .await
}

/// Stage `mail_trash` (`mail:act`) as a `PendingAgentAction` requiring human
/// out-of-band confirmation before trashing messages.
pub async fn mail_trash(
    tx: &TxFactory,
    admission: &GateAdmission,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    origin: &str,
    req: AgentMailTrashRequest,
) -> Result<AgentConfirmationRequiredPayload, AgentError> {
    let mb_principal = resolve_mail_principal(
        tx,
        admission,
        agent,
        req.mailbox_id,
        MailTool {
            name: "mail_trash",
            required_scope: "mail:act",
        },
        client_ip,
        transport,
    )
    .await?;
    let read_cap = mb_principal
        .require_read()
        .map_err(|_| AgentError::Forbidden("mailbox read permission denied".into()))?;
    let _mutate_cap = mb_principal
        .require_mutate()
        .map_err(|_| AgentError::Forbidden("mailbox mutate permission denied".into()))?;
    let mb_id = read_cap.mailbox().get();
    let uid = agent.user().get();

    if req.message_ids.is_empty() || req.message_ids.len() > MAX_LIST_ITEMS {
        return Err(AgentError::InvalidArgument(
            "messageIds must contain between 1 and 25 IDs".into(),
        ));
    }
    let mut msg_ids = Vec::with_capacity(req.message_ids.len());
    for raw in &req.message_ids {
        let id = parse_positive_id_str(raw, "messageIds")?;
        if !msg_ids.contains(&id) {
            msg_ids.push(id);
        }
    }

    let rows = tx
        .run_mailbox_read_contract(
            &read_cap,
            &sql::MAIL_TRASH_PRECHECK,
            &[&uid, &mb_id, &msg_ids],
        )
        .await
        .map_err(AgentError::from_failure)?;
    let precheck = parse_reducer_json_owned(rows).map_err(AgentError::from_failure)?;
    let audit_ids: Vec<String> = msg_ids.iter().map(i64::to_string).collect();
    match precheck.get("status").and_then(Value::as_str).unwrap_or("") {
        "ok" => {}
        "forbidden" => {
            let _ = record_agent_audit(
                tx,
                agent,
                "mail_trash",
                AuditTarget(Some("mail_message"), &audit_ids),
                "denied",
                &json!({"mailbox_id": mb_id, "reason": "spam_or_quarantined_excluded", "transport": transport}),
                client_ip,
            )
            .await;
            return Err(AgentError::Forbidden(
                "Spam or Quarantined messages cannot be trashed by an agent".into(),
            ));
        }
        "not_found" => {
            let _ = record_agent_audit(
                tx,
                agent,
                "mail_trash",
                AuditTarget(Some("mail_message"), &audit_ids),
                "error",
                &json!({"mailbox_id": mb_id, "reason": "not_found", "transport": transport}),
                client_ip,
            )
            .await;
            return Err(AgentError::NotFound(
                "one or more messages not found".into(),
            ));
        }
        other => {
            return Err(AgentError::InvalidArgument(
                precheck
                    .get("detail")
                    .and_then(Value::as_str)
                    .unwrap_or(other)
                    .to_owned(),
            ));
        }
    }

    let previews = precheck
        .get("messages")
        .cloned()
        .unwrap_or_else(|| json!([]));
    let first_subj = previews
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(|m| m.get("subject"))
        .and_then(Value::as_str)
        .map(sanitize_plain_text)
        .filter(|s| !s.is_empty());
    let summary = match (msg_ids.len(), first_subj) {
        (1, Some(s)) => format!("Move message \"{s}\" to Trash"),
        (1, None) => format!("Move message {} to Trash", msg_ids[0]),
        (n, Some(s)) => format!("Move {n} messages (including \"{s}\") to Trash"),
        (n, None) => format!("Move {n} messages to Trash"),
    };

    let payload = json!({
        "mailboxId": mb_id,
        "messageIds": audit_ids,
        "messages": previews,
    });

    actions::stage_pending_action(
        tx,
        agent,
        "mail_trash",
        "mail:act",
        Some(mb_id),
        payload,
        &summary,
        req.ttl_seconds,
        client_ip,
        origin,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_recipients_count_only_visible_addresses_toward_the_cap() {
        let mut recipients = vec![Value::Null];
        recipients.extend((1..=25).map(|id| json!(format!("user{id}@example.test"))));
        let mut truncated = false;
        let raw = Value::Array(recipients.clone()).to_string();
        assert_eq!(parse_address_list(Some(&raw), &mut truncated).len(), 25);
        assert!(!truncated);
        recipients.push(json!({"email": "extra@example.test"}));
        let raw = Value::Array(recipients).to_string();
        let addresses = parse_address_list(Some(&raw), &mut truncated);
        assert_eq!(addresses.len(), 25);
        assert_eq!(addresses[24].email, "user25@example.test");
        assert!(truncated);
    }

    #[test]
    fn send_confirmation_counts_all_recipient_lists() {
        let to = [json!({"email":"to@example.test"})];
        let cc = [json!({"email":"cc@example.test"})];
        let bcc = [json!({"email":"bcc@example.test"})];
        assert_eq!(
            summarize_recipients(&to, &cc, &bcc),
            "to@example.test (+2 more)"
        );
        assert_eq!(
            summarize_recipients(&[], &cc, &bcc),
            "cc@example.test (+1 more)"
        );
        assert_eq!(summarize_recipients(&[], &[], &bcc), "bcc@example.test");
    }

    #[test]
    fn send_preserves_the_exact_subject_but_sanitizes_the_preview() {
        let mut payload = Map::new();
        let raw = "  A &amp; B <b>review</b>  ";
        let preview = stage_subject(&mut payload, raw.into());
        assert_eq!(preview, Ok("A & B review".into()));
        assert_eq!(payload["subject"], raw);
        for invalid in ["one\rtwo", "one\ntwo"] {
            assert!(matches!(
                stage_subject(&mut payload, invalid.into()),
                Err(AgentError::InvalidArgument(_))
            ));
            assert_eq!(payload["subject"], raw);
        }
    }

    #[test]
    fn reply_headers_reject_line_breaks_before_trimming() {
        assert!(validate_reply_headers(None, None).is_ok());
        assert!(validate_reply_headers(Some(""), Some("<parent@example.test>")).is_ok());
        for bad in ["\r\n", "\n42", "42\r", "<a@example.test>\n<b@example.test>"] {
            for (reply, references) in [(Some(bad), None), (None, Some(bad))] {
                assert!(matches!(
                    validate_reply_headers(reply, references),
                    Err(AgentError::InvalidArgument(_))
                ));
            }
        }
    }

    #[test]
    fn draft_send_rejects_inline_reply_headers() {
        let mut req = AgentMailSendRequest {
            draft_id: Some("42".into()),
            mailbox_id: None,
            from_email: None,
            to: None,
            cc: None,
            bcc: None,
            subject: None,
            body_text: None,
            in_reply_to: None,
            references: None,
            ttl_seconds: None,
        };
        assert_eq!(send_draft_id(&req), Ok(Some(42)));
        req.in_reply_to = Some(String::new());
        assert!(matches!(
            send_draft_id(&req),
            Err(AgentError::InvalidArgument(_))
        ));
        req.in_reply_to = None;
        req.references = Some("<parent@example.test>".into());
        assert!(matches!(
            send_draft_id(&req),
            Err(AgentError::InvalidArgument(_))
        ));
        req.draft_id = None;
        assert_eq!(send_draft_id(&req), Ok(None));
        req.references = None;
        req.draft_id = Some(" ".into());
        assert!(matches!(
            send_draft_id(&req),
            Err(AgentError::InvalidArgument(_))
        ));
    }

    #[test]
    fn rejects_trash_spam_and_quarantined_targets() {
        let base = AgentMailOrganizeRequest {
            message_ids: vec!["1".into()],
            mailbox_id: None,
            mark_read: None,
            flagged: None,
            add_tags: None,
            remove_tags: None,
            move_to_folder: None,
            archive: None,
            snooze_until: None,
        };

        let mut req_trash = base.clone();
        req_trash.move_to_folder = Some("Trash".into());
        assert_eq!(
            validate_organize_targets(&req_trash).unwrap_err().1,
            "trash_requires_act"
        );

        let mut req_spam = base.clone();
        req_spam.add_tags = Some(vec!["Spam".into()]);
        assert_eq!(
            validate_organize_targets(&req_spam).unwrap_err().1,
            "spam_or_quarantined_excluded"
        );

        let mut req_quarantine = base;
        req_quarantine.remove_tags = Some(vec!["Quarantined".into()]);
        assert_eq!(
            validate_organize_targets(&req_quarantine).unwrap_err().1,
            "spam_or_quarantined_excluded"
        );
    }
}
