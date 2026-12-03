//! Drive tools (`drive_search`, `drive_read_text`, `drive_write_draft`) for Agent Access (`#722`, `#723`, ARCH-039).
//!
//! Hard-excludes Drive spaces with `classification IN ('secure', 'gxp')`,
//! `chat_channel_id IS NOT NULL` (`Chat-bound space`, DES-009), and
//! `meeting_id IS NOT NULL` (DES-009 Extension).

use crate::{
    deadline,
    framing::{
        clamp_list_limit, frame_untrusted_content, is_allowed_text_file, sanitize_plain_text,
        UntrustedContentEnvelope, MAX_DRIVE_STREAM_BYTES, MAX_ITEM_CONTENT_BYTES, MAX_LIST_ITEMS,
        MAX_RESPONSE_BYTES,
    },
    parse_reducer_json, parse_reducer_json_owned, record_agent_audit, sha256_hex, sql,
    unwrap_user_outcome, user_envelope, AgentError,
};
use serde_json::{json, Value};
use setjoin_authz::principals::{AgentPrincipal, TxFactory};
use setjoin_edge_contract::generated::{
    AgentDriveReadTextResponse, AgentDriveSearchItem, AgentDriveSearchRequest,
    AgentDriveSearchResponse, AgentDriveWriteDraftRequest, AgentDriveWriteDraftResponse,
};
use std::{future::Future, pin::Pin};
use tokio::sync::mpsc;

pub const MAX_DRIVE_DRAFT_BYTES: usize = 256 * 1024;

pub trait DriveBlobReader: Send + Sync {
    fn open_chunk_stream<'a>(
        &'a self,
        storage_ref: &'a str,
        size_bytes: u64,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<mpsc::Receiver<Result<Vec<u8>, String>>, AgentError>>
                + Send
                + 'a,
        >,
    >;
}

pub trait DriveBlobWriter: Send + Sync {
    fn put_chunk<'a>(
        &'a self,
        storage_ref: &'a str,
        bytes: &'a [u8],
        content_type: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), AgentError>> + Send + 'a>>;
}

#[derive(Clone, Debug)]
struct ChunkRef {
    key: String,
    size: u64,
}

async fn require_drive_read_scope(
    tx: &TxFactory,
    agent: &AgentPrincipal,
    tool_name: &str,
    client_ip: &str,
    transport: &str,
) -> Result<(), AgentError> {
    if agent.has_scope("drive:read") {
        return Ok(());
    }
    let _ = record_agent_audit(
        tx,
        agent,
        tool_name,
        Some("drive"),
        &[],
        "denied",
        &json!({
            "reason": "missing_scope",
            "required_scope": "drive:read",
            "transport": transport,
        }),
        client_ip,
    )
    .await;
    Err(AgentError::Forbidden("missing drive:read scope".into()))
}

fn non_empty_opt(v: Option<&str>) -> Option<String> {
    v.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub async fn drive_search(
    tx: &TxFactory,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    req: AgentDriveSearchRequest,
) -> Result<AgentDriveSearchResponse, AgentError> {
    require_drive_read_scope(tx, agent, "drive_search", client_ip, transport).await?;

    if let Some(sid) = req.space_id {
        if sid <= 0 {
            return Err(AgentError::InvalidArgument(
                "spaceId must be positive".into(),
            ));
        }
    }

    let uid = agent.user().get();
    let query = non_empty_opt(req.query.as_deref());
    let limit = clamp_list_limit(req.limit);
    let fetch_limit = limit + 1;
    let offset = req.offset.unwrap_or(0).max(0);

    let rows = tx
        .run_agent_read_contract(
            agent,
            &sql::DRIVE_SEARCH,
            &[&uid, &req.space_id, &query, &fetch_limit, &offset],
        )
        .await
        .map_err(AgentError::from_failure)?;

    let out = parse_reducer_json(&rows).map_err(AgentError::from_failure)?;
    match out.get("status").and_then(Value::as_str) {
        Some("not_found") => {
            let ids: Vec<String> = req
                .space_id
                .map(|s| vec![s.to_string()])
                .unwrap_or_default();
            let _ = record_agent_audit(
                tx,
                agent,
                "drive_search",
                Some("drive_space"),
                &ids,
                "error",
                &json!({"reason": "not_found", "transport": transport}),
                client_ip,
            )
            .await;
            return Err(AgentError::NotFound("drive space not found".into()));
        }
        Some("excluded") => {
            let ids: Vec<String> = req
                .space_id
                .map(|s| vec![s.to_string()])
                .unwrap_or_default();
            let _ = record_agent_audit(
                tx,
                agent,
                "drive_search",
                Some("drive_space"),
                &ids,
                "denied",
                &json!({"reason": "excluded_space", "transport": transport}),
                client_ip,
            )
            .await;
            return Err(AgentError::Forbidden(
                "drive space is excluded from agent access".into(),
            ));
        }
        Some("ok") => {}
        _ => {
            return Err(AgentError::Unavailable(
                "malformed agent_drive_search result".into(),
            ))
        }
    }

    let raw_items = out
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut has_more = false;
    let mut items = Vec::with_capacity(raw_items.len().min(MAX_LIST_ITEMS));
    for (idx, item) in raw_items.into_iter().enumerate() {
        if idx >= limit as usize {
            has_more = true;
            break;
        }
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let space_id = item.get("spaceId").and_then(Value::as_i64).unwrap_or(0);
        let space_name = item
            .get("spaceName")
            .and_then(Value::as_str)
            .map(sanitize_plain_text)
            .unwrap_or_default();
        let parent_id = item
            .get("parentId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let kind = item
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("file")
            .to_owned();
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .map(sanitize_plain_text)
            .unwrap_or_default();
        let content_type = item
            .get("contentType")
            .and_then(Value::as_str)
            .map(sanitize_plain_text)
            .filter(|s| !s.is_empty());
        let size_bytes = item.get("sizeBytes").and_then(Value::as_i64);
        let head_version_id = item
            .get("headVersionId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let created_at = item
            .get("createdAt")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();

        items.push(AgentDriveSearchItem {
            id,
            space_id,
            space_name,
            parent_id,
            kind,
            name,
            content_type,
            size_bytes,
            head_version_id,
            created_at,
        });
    }

    let mut resp = AgentDriveSearchResponse {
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
        "drive_search",
        Some("drive_node"),
        &target_ids,
        "ok",
        &json!({
            "space_id": req.space_id,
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

pub async fn drive_read_text(
    tx: &TxFactory,
    agent: &AgentPrincipal,
    blobs: Option<&dyn DriveBlobReader>,
    client_ip: &str,
    transport: &str,
    node_id: i64,
    version_id: Option<i64>,
) -> Result<AgentDriveReadTextResponse, AgentError> {
    require_drive_read_scope(tx, agent, "drive_read_text", client_ip, transport).await?;

    if node_id <= 0 {
        return Err(AgentError::InvalidArgument(
            "nodeId must be positive".into(),
        ));
    }
    if let Some(vid) = version_id {
        if vid <= 0 {
            return Err(AgentError::InvalidArgument(
                "versionId must be positive".into(),
            ));
        }
    }

    let uid = agent.user().get();
    let rows = tx
        .run_agent_read_contract(agent, &sql::DRIVE_READ_META, &[&uid, &node_id, &version_id])
        .await
        .map_err(AgentError::from_failure)?;

    let meta = parse_reducer_json(&rows).map_err(AgentError::from_failure)?;
    let node_str = node_id.to_string();

    match meta.get("status").and_then(Value::as_str) {
        Some("not_found") | Some("version_not_found") => {
            let _ = record_agent_audit(
                tx,
                agent,
                "drive_read_text",
                Some("drive_file"),
                &[node_str],
                "error",
                &json!({"reason": "not_found", "transport": transport}),
                client_ip,
            )
            .await;
            return Err(AgentError::NotFound("drive file not found".into()));
        }
        Some("excluded") => {
            let _ = record_agent_audit(
                tx,
                agent,
                "drive_read_text",
                Some("drive_file"),
                &[node_str],
                "denied",
                &json!({"reason": "excluded_space", "transport": transport}),
                client_ip,
            )
            .await;
            return Err(AgentError::Forbidden(
                "drive file is in a space excluded from agent access".into(),
            ));
        }
        Some("not_file") => {
            let _ = record_agent_audit(
                tx,
                agent,
                "drive_read_text",
                Some("drive_node"),
                &[node_str],
                "error",
                &json!({"reason": "not_file", "transport": transport}),
                client_ip,
            )
            .await;
            return Err(AgentError::InvalidArgument(
                "drive_read_text requires a file node".into(),
            ));
        }
        Some("forbidden") => {
            let _ = record_agent_audit(
                tx,
                agent,
                "drive_read_text",
                Some("drive_file"),
                &[node_str],
                "denied",
                &json!({"reason": "download_forbidden", "transport": transport}),
                client_ip,
            )
            .await;
            return Err(AgentError::Forbidden(
                "drive download permission denied".into(),
            ));
        }
        Some("ok") => {}
        _ => {
            return Err(AgentError::Unavailable(
                "malformed agent_drive_read_meta result".into(),
            ))
        }
    }

    let space_id = meta.get("spaceId").and_then(Value::as_i64).unwrap_or(0);
    let space_name = meta
        .get("spaceName")
        .and_then(Value::as_str)
        .map(sanitize_plain_text)
        .unwrap_or_default();
    let ver_id_str = meta
        .get("versionId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let ver_id_num: i64 = ver_id_str.parse().unwrap_or(0);
    let raw_name = meta.get("name").and_then(Value::as_str).unwrap_or("");
    let content_type = meta
        .get("contentType")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let size_bytes = meta.get("sizeBytes").and_then(Value::as_i64).unwrap_or(0);
    let audit_reads = meta
        .get("auditReads")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if !is_allowed_text_file(Some(raw_name), &content_type) {
        let _ = record_agent_audit(
            tx,
            agent,
            "drive_read_text",
            Some("drive_file"),
            &[node_str, ver_id_str],
            "denied",
            &json!({
                "reason": "unsupported_or_binary_type",
                "content_type": content_type,
                "transport": transport,
            }),
            client_ip,
        )
        .await;
        return Err(AgentError::InvalidArgument(
            "only plain-text and non-executable text formats are allowed".into(),
        ));
    }

    let manifest: Vec<ChunkRef> = meta
        .get("manifest")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let key = c.get("key").and_then(Value::as_str)?.to_owned();
            let size = c.get("size").and_then(Value::as_i64).unwrap_or(0).max(0) as u64;
            Some(ChunkRef { key, size })
        })
        .collect();

    let Some(blobs) = blobs else {
        return Err(AgentError::Unavailable(
            "drive blob storage is unavailable".into(),
        ));
    };

    let envelope = match stream_and_frame_drive_text(
        blobs,
        &manifest,
        &content_type,
        MAX_DRIVE_STREAM_BYTES,
        MAX_ITEM_CONTENT_BYTES,
    )
    .await
    {
        Ok(env) => env,
        Err(err) => {
            let _ = record_agent_audit(
                tx,
                agent,
                "drive_read_text",
                Some("drive_file"),
                &[node_str, ver_id_str],
                "error",
                &json!({"reason": "stream_or_binary_rejected", "transport": transport}),
                client_ip,
            )
            .await;
            return Err(err);
        }
    };

    if audit_reads && space_id > 0 && ver_id_num > 0 {
        let env = user_envelope(
            agent.user(),
            &format!("drive_view:{space_id}:{ver_id_num}"),
            &ver_id_str,
        );
        let outcome = tx
            .run_agent_write_contract_pipelined(
                agent,
                &env,
                crate::deadline(),
                &sql::DRIVE_AUDIT_VIEW,
                &[&uid, &space_id, &ver_id_num],
                None,
                |_| Ok(()),
            )
            .await;
        unwrap_user_outcome(outcome)?;
    }

    let _ = record_agent_audit(
        tx,
        agent,
        "drive_read_text",
        Some("drive_file"),
        &[node_str.clone(), ver_id_str.clone()],
        "ok",
        &json!({
            "space_id": space_id,
            "version_id": ver_id_str,
            "size_bytes": size_bytes,
            "truncated": envelope.truncated,
            "transport": transport,
        }),
        client_ip,
    )
    .await;

    Ok(AgentDriveReadTextResponse {
        node_id: node_str,
        space_id,
        space_name,
        version_id: ver_id_str,
        name: sanitize_plain_text(raw_name),
        content_type: sanitize_plain_text(&content_type),
        size_bytes,
        body: envelope.into(),
    })
}

async fn stream_and_frame_drive_text(
    blobs: &dyn DriveBlobReader,
    manifest: &[ChunkRef],
    content_type: &str,
    stream_cap: usize,
    item_cap: usize,
) -> Result<UntrustedContentEnvelope, AgentError> {
    let mut buf = Vec::with_capacity(stream_cap.min(64 * 1024));
    let mut stream_truncated = false;

    'chunks: for chunk in manifest {
        if chunk.size == 0 {
            continue;
        }
        if buf.len() >= stream_cap {
            stream_truncated = true;
            break;
        }
        let mut rx = blobs.open_chunk_stream(&chunk.key, chunk.size).await?;
        while let Some(item) = rx.recv().await {
            let bytes =
                item.map_err(|e| AgentError::Unavailable(format!("drive blob stream error: {e}")))?;
            if bytes.is_empty() {
                continue;
            }
            if buf.len() >= stream_cap {
                stream_truncated = true;
                break 'chunks;
            }
            let remaining = stream_cap - buf.len();
            let take = bytes.len().min(remaining);
            if bytes[..take].contains(&0) {
                return Err(AgentError::InvalidArgument(
                    "binary NUL byte detected in drive file".into(),
                ));
            }
            buf.extend_from_slice(&bytes[..take]);
            if bytes.len() > take {
                stream_truncated = true;
                break 'chunks;
            }
        }
    }

    let raw_text = match std::str::from_utf8(&buf) {
        Ok(s) => s.to_owned(),
        Err(err) if stream_truncated && err.error_len().is_none() => {
            std::str::from_utf8(&buf[..err.valid_up_to()])
                .map_err(|_| AgentError::InvalidArgument("drive file is not valid UTF-8".into()))?
                .to_owned()
        }
        Err(_) => {
            return Err(AgentError::InvalidArgument(
                "drive file is not valid UTF-8 text".into(),
            ))
        }
    };

    let mime_base = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let is_html = matches!(mime_base.as_str(), "text/html" | "application/xhtml+xml");
    let mut env = if is_html {
        frame_untrusted_content("drive", None, Some(&raw_text), item_cap)
    } else {
        frame_untrusted_content("drive", Some(&raw_text), None, item_cap)
    };
    if stream_truncated {
        env.truncated = true;
    }
    Ok(env)
}

fn parse_positive_drive_id(raw: &str, field: &str) -> Result<i64, AgentError> {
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

fn validate_drive_draft_input(
    req: &AgentDriveWriteDraftRequest,
) -> Result<(Option<i64>, Option<i64>, Option<String>, Option<String>), AgentError> {
    let bytes = req.content.as_bytes();
    if bytes.len() > MAX_DRIVE_DRAFT_BYTES {
        return Err(AgentError::InvalidArgument(
            "drive draft content exceeds 256 KiB limit".into(),
        ));
    }
    if bytes.contains(&0) {
        return Err(AgentError::InvalidArgument(
            "drive draft content must not contain NUL bytes".into(),
        ));
    }

    let node_id_opt = match req
        .node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(parse_positive_drive_id(raw, "nodeId")?),
        None => None,
    };
    let base_version_opt = match req
        .base_version_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(parse_positive_drive_id(raw, "baseVersionId")?),
        None => None,
    };

    if let Some(sid) = req.space_id {
        if sid <= 0 {
            return Err(AgentError::InvalidArgument(
                "spaceId must be positive".into(),
            ));
        }
    }
    if let Some(pid) = req.parent_id {
        if pid <= 0 {
            return Err(AgentError::InvalidArgument(
                "parentId must be positive".into(),
            ));
        }
    }

    let name_opt = non_empty_opt(req.name.as_deref());
    if let Some(name) = &name_opt {
        if name.contains('/') || name.contains('\\') || name.contains('\0') {
            return Err(AgentError::InvalidArgument(
                "file name must not contain path separators".into(),
            ));
        }
    }

    if node_id_opt.is_none() && (req.space_id.is_none() || name_opt.is_none()) {
        return Err(AgentError::InvalidArgument(
            "spaceId and name are required when creating a Drive draft".into(),
        ));
    }

    let content_type_opt = non_empty_opt(req.content_type.as_deref());
    if let Some(ct) = &content_type_opt {
        if !is_allowed_text_file(name_opt.as_deref(), ct) {
            return Err(AgentError::InvalidArgument(
                "unsupported or executable Drive draft file type".into(),
            ));
        }
    } else if let Some(name) = &name_opt {
        if !is_allowed_text_file(Some(name.as_str()), "text/plain") {
            return Err(AgentError::InvalidArgument(
                "executable Drive draft file extensions are prohibited".into(),
            ));
        }
    }

    Ok((node_id_opt, base_version_opt, name_opt, content_type_opt))
}

pub async fn drive_write_draft(
    tx: &TxFactory,
    writer: Option<&dyn DriveBlobWriter>,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    req: AgentDriveWriteDraftRequest,
) -> Result<AgentDriveWriteDraftResponse, AgentError> {
    if !agent.has_scope("drive:write_local") {
        let _ = record_agent_audit(
            tx,
            agent,
            "drive_write_draft",
            Some("drive_node"),
            &[],
            "denied",
            &json!({
                "reason": "missing_scope",
                "required_scope": "drive:write_local",
                "transport": transport,
            }),
            client_ip,
        )
        .await;
        return Err(AgentError::Forbidden(
            "missing drive:write_local scope".into(),
        ));
    }

    let (node_id_opt, base_version_opt, name_opt, content_type_opt) =
        validate_drive_draft_input(&req)?;

    let uid = agent.user().get();
    let preflight_rows = tx
        .run_agent_read_contract(
            agent,
            &sql::DRIVE_WRITE_PREFLIGHT,
            &[&uid, &req.space_id, &req.parent_id, &node_id_opt],
        )
        .await
        .map_err(AgentError::from_failure)?;
    let preflight = parse_reducer_json(&preflight_rows).map_err(AgentError::from_failure)?;
    let preflight_status = preflight
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("");
    let audit_targets: Vec<String> = node_id_opt.into_iter().map(|id| id.to_string()).collect();

    match preflight_status {
        "ok" => {}
        "excluded" => {
            let _ = record_agent_audit(
                tx,
                agent,
                "drive_write_draft",
                Some("drive_node"),
                &audit_targets,
                "denied",
                &json!({"reason": "excluded_space", "space_id": req.space_id, "transport": transport}),
                client_ip,
            )
            .await;
            return Err(AgentError::Forbidden(
                "target Drive space is excluded from agent access (secure, gxp, chat-bound, or meeting-bound)".into(),
            ));
        }
        "forbidden" => {
            let _ = record_agent_audit(
                tx,
                agent,
                "drive_write_draft",
                Some("drive_node"),
                &audit_targets,
                "denied",
                &json!({"reason": "forbidden", "space_id": req.space_id, "transport": transport}),
                client_ip,
            )
            .await;
            return Err(AgentError::Forbidden(
                "drive write permission denied".into(),
            ));
        }
        "not_found" => {
            return Err(AgentError::NotFound(
                "drive space, parent folder, or file not found".into(),
            ));
        }
        "not_file" | "not_folder" => {
            return Err(AgentError::InvalidArgument(
                "target node kind mismatch".into(),
            ));
        }
        other => {
            let detail = preflight
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or("invalid Drive draft target")
                .to_owned();
            let _ = record_agent_audit(
                tx,
                agent,
                "drive_write_draft",
                Some("drive_node"),
                &audit_targets,
                "error",
                &json!({"reason": other, "transport": transport}),
                client_ip,
            )
            .await;
            return Err(AgentError::InvalidArgument(detail));
        }
    }

    let eff_name = name_opt.clone().or_else(|| {
        preflight
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_owned)
    });
    let eff_ctype = content_type_opt.unwrap_or_else(|| {
        preflight
            .get("contentType")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("text/plain")
            .to_owned()
    });
    if !is_allowed_text_file(eff_name.as_deref(), &eff_ctype) {
        let _ = record_agent_audit(
            tx,
            agent,
            "drive_write_draft",
            Some("drive_node"),
            &audit_targets,
            "denied",
            &json!({"reason": "disallowed_file_type", "transport": transport}),
            client_ip,
        )
        .await;
        return Err(AgentError::Forbidden(
            "drive_write_draft only allows non-executable plain-text MIME types".into(),
        ));
    }

    let bytes = req.content.as_bytes();
    let size = i64::try_from(bytes.len())
        .map_err(|_| AgentError::InvalidArgument("content length overflow".into()))?;
    let digest_hex = sha256_hex(bytes);

    if size > 0 {
        let blob_writer = writer
            .ok_or_else(|| AgentError::Unavailable("drive blob writer is not configured".into()))?;
        let storage_ref = format!("drive/g/{digest_hex}");
        blob_writer
            .put_chunk(&storage_ref, bytes, "application/octet-stream")
            .await?;
    }

    let note_opt = non_empty_opt(req.note.as_deref());
    let env = user_envelope(
        agent.user(),
        &format!(
            "drive-draft:{}:{}:{}",
            agent.grant_id(),
            req.space_id.unwrap_or(0),
            node_id_opt.unwrap_or(0)
        ),
        &format!("{digest_hex}:{size}"),
    );

    let outcome = tx
        .run_agent_write_contract_pipelined(
            agent,
            &env,
            deadline(),
            &sql::DRIVE_WRITE_DRAFT,
            &[
                &uid,
                &req.space_id,
                &req.parent_id,
                &node_id_opt,
                &name_opt,
                &eff_ctype,
                &digest_hex,
                &size,
                &base_version_opt,
                &note_opt,
            ],
            None,
            parse_reducer_json_owned,
        )
        .await;
    let res = unwrap_user_outcome(outcome)?;

    match res.get("status").and_then(Value::as_str).unwrap_or("") {
        "ok" => {
            let node_id = res
                .get("nodeId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let space_id = res.get("spaceId").and_then(Value::as_i64).unwrap_or(0);
            let version_id = res
                .get("versionId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let head_version_id = res
                .get("headVersionId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let branch_id = res
                .get("branchId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let created = res.get("created").and_then(Value::as_bool).unwrap_or(false);
            let conflict = res
                .get("conflict")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let size_bytes = res.get("sizeBytes").and_then(Value::as_i64).unwrap_or(size);
            let content_type = res
                .get("contentType")
                .and_then(Value::as_str)
                .unwrap_or(&eff_ctype)
                .to_owned();
            let _ = record_agent_audit(
                tx,
                agent,
                "drive_write_draft",
                Some("drive_node"),
                std::slice::from_ref(&node_id),
                "ok",
                &json!({
                    "space_id": space_id,
                    "version_id": version_id,
                    "created": created,
                    "conflict": conflict,
                    "size_bytes": size_bytes,
                    "transport": transport,
                }),
                client_ip,
            )
            .await;
            Ok(AgentDriveWriteDraftResponse {
                node_id,
                space_id,
                version_id,
                head_version_id,
                branch_id,
                created,
                conflict,
                size_bytes,
                content_type,
            })
        }
        "excluded" => {
            let _ = record_agent_audit(
                tx,
                agent,
                "drive_write_draft",
                Some("drive_node"),
                &audit_targets,
                "denied",
                &json!({"reason": "excluded_space", "transport": transport}),
                client_ip,
            )
            .await;
            Err(AgentError::Forbidden(
                "target Drive space is excluded from agent access".into(),
            ))
        }
        "not_found" => Err(AgentError::NotFound("drive space or file not found".into())),
        other => Err(AgentError::InvalidArgument(
            res.get("detail")
                .and_then(Value::as_str)
                .unwrap_or(other)
                .to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct MockMultiChunkReader {
        chunks_opened: Arc<AtomicUsize>,
        chunk_bytes: Vec<u8>,
    }

    impl DriveBlobReader for MockMultiChunkReader {
        fn open_chunk_stream<'a>(
            &'a self,
            _storage_ref: &'a str,
            _size_bytes: u64,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<mpsc::Receiver<Result<Vec<u8>, String>>, AgentError>>
                    + Send
                    + 'a,
            >,
        > {
            let opened = self.chunks_opened.clone();
            let payload = self.chunk_bytes.clone();
            Box::pin(async move {
                opened.fetch_add(1, Ordering::SeqCst);
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    for part in payload.chunks(32 * 1024) {
                        if tx.send(Ok(part.to_vec())).await.is_err() {
                            break;
                        }
                    }
                });
                Ok(rx)
            })
        }
    }

    #[tokio::test]
    async fn drive_stream_stops_before_buffering_multi_mb_chunks_and_caps_64kib() {
        let opened = Arc::new(AtomicUsize::new(0));
        let reader = MockMultiChunkReader {
            chunks_opened: opened.clone(),
            chunk_bytes: vec![b'A'; 4 * 1024 * 1024],
        };
        let manifest = vec![
            ChunkRef {
                key: "drive/g/chunk0".into(),
                size: 4 * 1024 * 1024,
            },
            ChunkRef {
                key: "drive/g/chunk1".into(),
                size: 4 * 1024 * 1024,
            },
            ChunkRef {
                key: "drive/g/chunk2".into(),
                size: 4 * 1024 * 1024,
            },
        ];

        let env = stream_and_frame_drive_text(
            &reader,
            &manifest,
            "text/plain",
            MAX_DRIVE_STREAM_BYTES,
            MAX_ITEM_CONTENT_BYTES,
        )
        .await
        .expect("streamed text");

        assert!(env.untrusted_content);
        assert_eq!(env.source, "drive");
        assert!(env.truncated);
        assert_eq!(env.content.len(), MAX_ITEM_CONTENT_BYTES);
        assert_eq!(
            opened.load(Ordering::SeqCst),
            1,
            "must never open chunk1/chunk2 once stream_cap is hit in chunk0"
        );
    }

    #[tokio::test]
    async fn drive_stream_rejects_binary_nul_bytes_even_with_text_mime() {
        let reader = MockMultiChunkReader {
            chunks_opened: Arc::new(AtomicUsize::new(0)),
            chunk_bytes: b"ELF\x00binary".to_vec(),
        };
        let manifest = vec![ChunkRef {
            key: "drive/g/bin".into(),
            size: 10,
        }];
        let err = stream_and_frame_drive_text(
            &reader,
            &manifest,
            "text/plain",
            MAX_DRIVE_STREAM_BYTES,
            MAX_ITEM_CONTENT_BYTES,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AgentError::InvalidArgument(_)));
    }

    #[test]
    fn drive_draft_validation_enforces_size_nul_and_text_mime() {
        let valid = AgentDriveWriteDraftRequest {
            space_id: Some(10),
            parent_id: None,
            node_id: None,
            name: Some("notes.md".into()),
            content_type: Some("text/markdown".into()),
            content: "# Notes\nhello".into(),
            base_version_id: None,
            note: Some("draft".into()),
        };
        assert!(validate_drive_draft_input(&valid).is_ok());

        let mut too_big = valid.clone();
        too_big.content = "x".repeat(MAX_DRIVE_DRAFT_BYTES + 1);
        assert!(matches!(
            validate_drive_draft_input(&too_big),
            Err(AgentError::InvalidArgument(_))
        ));

        let mut with_nul = valid.clone();
        with_nul.content = "abc\0def".into();
        assert!(matches!(
            validate_drive_draft_input(&with_nul),
            Err(AgentError::InvalidArgument(_))
        ));

        let mut exec_ext = valid;
        exec_ext.name = Some("run.sh".into());
        exec_ext.content_type = Some("text/plain".into());
        assert!(matches!(
            validate_drive_draft_input(&exec_ext),
            Err(AgentError::InvalidArgument(_))
        ));
    }
}
