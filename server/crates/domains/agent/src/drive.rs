//! Drive tools (`drive_search`, `drive_read_text`, `drive_write_draft`, `drive_share`, `drive_delete`) for Agent Access (`#722`, `#723`, `#725`, ARCH-039).
//!
//! Hard-excludes Drive spaces with `classification IN ('secure', 'gxp')`,
//! `chat_channel_id IS NOT NULL` (`Chat-bound space`, DES-009), and
//! `meeting_id IS NOT NULL` (DES-009 Extension).

use crate::{
    actions, deadline,
    framing::{
        clamp_list_limit, frame_untrusted_content, is_allowed_text_file, sanitize_plain_text,
        UntrustedContentEnvelope, MAX_DRIVE_STREAM_BYTES, MAX_ITEM_CONTENT_BYTES, MAX_LIST_ITEMS,
        MAX_RESPONSE_BYTES,
    },
    parse_reducer_json, parse_reducer_json_owned, record_agent_audit, sha256_hex, sql,
    unwrap_user_outcome, user_envelope, AgentError, AuditTarget,
};
use serde_json::{json, Map, Value};
use setjoin_authz::principals::{AgentPrincipal, TxFactory};
use setjoin_edge_contract::generated::{
    AgentConfirmationRequiredPayload, AgentDriveDeleteRequest, AgentDriveReadTextResponse,
    AgentDriveSearchItem, AgentDriveSearchRequest, AgentDriveSearchResponse,
    AgentDriveShareRequest, AgentDriveWriteDraftRequest, AgentDriveWriteDraftResponse,
};
use std::{future::Future, pin::Pin};
use tokio::sync::mpsc;

pub const MAX_DRIVE_DRAFT_BYTES: usize = 256 * 1024;

pub type OpenChunkStream<'a> = Pin<
    Box<
        dyn Future<Output = Result<mpsc::Receiver<Result<Vec<u8>, String>>, AgentError>>
            + Send
            + 'a,
    >,
>;

pub trait DriveBlobReader: Send + Sync {
    fn open_chunk_stream<'a>(
        &'a self,
        storage_ref: &'a str,
        size_bytes: u64,
    ) -> OpenChunkStream<'a>;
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

fn read_manifest(meta: &Value) -> Result<(i64, Vec<ChunkRef>), AgentError> {
    let invalid = || AgentError::Unavailable("invalid drive file manifest".into());
    let size_bytes = meta["sizeBytes"].as_i64().ok_or_else(invalid)?;
    let mut remaining = u64::try_from(size_bytes).map_err(|_| invalid())?;
    if remaining == 0 && meta["manifest"].is_null() {
        return Ok((0, Vec::new()));
    }
    let chunks = meta["manifest"].as_array().ok_or_else(invalid)?;
    let mut manifest = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let key = chunk["key"]
            .as_str()
            .filter(|key| !key.trim().is_empty())
            .ok_or_else(invalid)?;
        let size = chunk["size"].as_u64().ok_or_else(invalid)?;
        remaining = remaining.checked_sub(size).ok_or_else(invalid)?;
        manifest.push(ChunkRef {
            key: key.to_owned(),
            size,
        });
    }
    if remaining != 0 {
        return Err(invalid());
    }
    Ok((size_bytes, manifest))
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
        AuditTarget(Some("drive"), &[]),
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
                AuditTarget(Some("drive_space"), &ids),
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
                AuditTarget(Some("drive_space"), &ids),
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
        "drive_search",
        AuditTarget(Some("drive_node"), &target_ids),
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
                AuditTarget(Some("drive_file"), &[node_str]),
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
                AuditTarget(Some("drive_file"), &[node_str]),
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
                AuditTarget(Some("drive_node"), &[node_str]),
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
                AuditTarget(Some("drive_file"), &[node_str]),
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
        .to_owned();
    let audit_reads = meta
        .get("auditReads")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if !is_allowed_text_file(Some(raw_name), &content_type) {
        let _ = record_agent_audit(
            tx,
            agent,
            "drive_read_text",
            AuditTarget(Some("drive_file"), &[node_str, ver_id_str]),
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

    let (size_bytes, manifest) = read_manifest(&meta)?;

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
                AuditTarget(Some("drive_file"), &[node_str, ver_id_str]),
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
                |_| Ok(()),
            )
            .await;
        unwrap_user_outcome(outcome)?;
    }

    let _ = record_agent_audit(
        tx,
        agent,
        "drive_read_text",
        AuditTarget(Some("drive_file"), &[node_str.clone(), ver_id_str.clone()]),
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
        let mut bytes_left = chunk.size;
        while let Some(item) = rx.recv().await {
            let bytes =
                item.map_err(|e| AgentError::Unavailable(format!("drive blob stream error: {e}")))?;
            if bytes.is_empty() {
                continue;
            }
            bytes_left = bytes_left
                .checked_sub(bytes.len() as u64)
                .ok_or_else(|| AgentError::Unavailable("oversized drive chunk".into()))?;
            let remaining = stream_cap - buf.len();
            let take = bytes.len().min(remaining);
            if bytes[..take].contains(&0) {
                return Err(AgentError::InvalidArgument(
                    "binary NUL byte detected in drive file".into(),
                ));
            }
            buf.extend_from_slice(&bytes[..take]);
            if bytes.len() > take || (buf.len() == stream_cap && bytes_left > 0) {
                stream_truncated = true;
                break 'chunks;
            }
        }
        if bytes_left != 0 {
            return Err(AgentError::Unavailable("incomplete drive chunk".into()));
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

struct DriveDraft {
    node_id: Option<i64>,
    base_version: Option<i64>,
    name: Option<String>,
    content_type: Option<String>,
}

fn validate_drive_draft_input(req: &AgentDriveWriteDraftRequest) -> Result<DriveDraft, AgentError> {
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

    let node_id_opt = match req.node_id.as_deref() {
        Some(raw) => Some(crate::parse_positive_id_str(raw, "nodeId")?),
        None => None,
    };
    let base_version_opt = match req.base_version_id.as_deref() {
        Some(raw) => Some(crate::parse_positive_id_str(raw, "baseVersionId")?),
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

    if let Some(ct) = req.content_type.as_deref() {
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

    let content_type_opt = non_empty_opt(req.content_type.as_deref());
    Ok(DriveDraft {
        node_id: node_id_opt,
        base_version: base_version_opt,
        name: name_opt,
        content_type: content_type_opt,
    })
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
            AuditTarget(Some("drive_node"), &[]),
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

    let DriveDraft {
        node_id: node_id_opt,
        base_version: base_version_opt,
        name: name_opt,
        content_type: content_type_opt,
    } = validate_drive_draft_input(&req)?;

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
                AuditTarget(Some("drive_node"), &audit_targets),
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
                AuditTarget(Some("drive_node"), &audit_targets),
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
                AuditTarget(Some("drive_node"), &audit_targets),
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
            AuditTarget(Some("drive_node"), &audit_targets),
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
                AuditTarget(Some("drive_node"), std::slice::from_ref(&node_id)),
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
                AuditTarget(Some("drive_node"), &audit_targets),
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

async fn require_drive_act_scope(
    tx: &TxFactory,
    agent: &AgentPrincipal,
    tool_name: &str,
    target_type: &str,
    client_ip: &str,
    transport: &str,
) -> Result<(), AgentError> {
    if agent.has_scope("drive:act") {
        return Ok(());
    }
    let _ = record_agent_audit(
        tx,
        agent,
        tool_name,
        AuditTarget(Some(target_type), &[]),
        "denied",
        &json!({
            "reason": "missing_scope",
            "required_scope": "drive:act",
            "transport": transport,
        }),
        client_ip,
    )
    .await;
    Err(AgentError::Forbidden("missing drive:act scope".into()))
}

struct DriveShare {
    folder_id: Option<i64>,
    role: String,
    grantee_email: Option<String>,
    grantee_user_id: Option<i64>,
}

fn validate_drive_share_input(req: &AgentDriveShareRequest) -> Result<DriveShare, AgentError> {
    if req.space_id <= 0 {
        return Err(AgentError::InvalidArgument(
            "spaceId must be a positive integer".into(),
        ));
    }
    let folder_id_opt = match req.folder_node_id.as_deref() {
        Some(raw) => Some(crate::parse_positive_id_str(raw, "folderNodeId")?),
        None => None,
    };
    let role = req.role.trim().to_ascii_lowercase();
    let valid_role = if folder_id_opt.is_some() {
        matches!(role.as_str(), "editor" | "viewer")
    } else {
        matches!(role.as_str(), "manager" | "editor" | "viewer")
    };
    if !valid_role {
        return Err(AgentError::InvalidArgument(if folder_id_opt.is_some() {
            "folder share role must be editor or viewer".into()
        } else {
            "role must be manager, editor, or viewer".into()
        }));
    }
    if let Some(gid) = req.grantee_user_id {
        if gid <= 0 {
            return Err(AgentError::InvalidArgument(
                "granteeUserId must be a positive integer".into(),
            ));
        }
    }
    let grantee_email_opt = non_empty_opt(req.grantee_email.as_deref());
    if let Some(email) = &grantee_email_opt {
        if email.contains('\r') || email.contains('\n') || !email.contains('@') {
            return Err(AgentError::InvalidArgument(
                "granteeEmail must be a valid email address".into(),
            ));
        }
    }
    if req.grantee_user_id.is_none() && grantee_email_opt.is_none() {
        return Err(AgentError::InvalidArgument(
            "granteeEmail or granteeUserId is required".into(),
        ));
    }
    Ok(DriveShare {
        folder_id: folder_id_opt,
        role,
        grantee_email: grantee_email_opt,
        grantee_user_id: req.grantee_user_id,
    })
}

fn checked_share_folder(
    requested: Option<i64>,
    precheck: &Value,
) -> Result<Option<(&str, &str)>, AgentError> {
    match (requested, &precheck["folderNodeId"]) {
        (None, Value::Null) => Ok(None),
        (Some(id), Value::String(actual)) if actual == &id.to_string() => Ok(Some((
            actual,
            precheck["folderName"].as_str().unwrap_or(""),
        ))),
        _ => Err(AgentError::Unavailable(
            "unexpected Drive share target".into(),
        )),
    }
}

fn build_drive_share_summary(
    space_name: &str,
    folder: Option<(&str, &str)>,
    grantee_email: &str,
    role: &str,
    requires_org_approval: bool,
) -> String {
    let clean_space = sanitize_plain_text(space_name);
    let clean_grantee = sanitize_plain_text(grantee_email);
    let approval_note = if requires_org_approval {
        " (subject to org approval)"
    } else {
        ""
    };
    match folder {
        Some((id, name)) => {
            let mut clean_folder = sanitize_plain_text(name);
            if clean_folder.is_empty() {
                clean_folder = format!("#{id}");
            }
            format!(
                "Share folder \"{clean_folder}\" in Drive space \"{clean_space}\" with {clean_grantee} as {role}{approval_note}"
            )
        }
        None => format!(
            "Share Drive space \"{clean_space}\" with {clean_grantee} as {role}{approval_note}"
        ),
    }
}

/// Stage granting or updating Drive membership in a regular unbound space for human confirmation (`drive:act`).
pub async fn drive_share(
    tx: &TxFactory,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    origin: &str,
    req: AgentDriveShareRequest,
) -> Result<AgentConfirmationRequiredPayload, AgentError> {
    require_drive_act_scope(
        tx,
        agent,
        "drive_share",
        "drive_space",
        client_ip,
        transport,
    )
    .await?;
    let DriveShare {
        folder_id: folder_id_opt,
        role,
        grantee_email: grantee_email_opt,
        grantee_user_id: grantee_uid_opt,
    } = validate_drive_share_input(&req)?;

    let uid = agent.user().get();
    let rows = tx
        .run_agent_read_contract(
            agent,
            &sql::DRIVE_SHARE_PRECHECK,
            &[
                &uid,
                &req.space_id,
                &folder_id_opt,
                &grantee_email_opt,
                &grantee_uid_opt,
                &role,
            ],
        )
        .await
        .map_err(AgentError::from_failure)?;
    let precheck = parse_reducer_json(&rows).map_err(AgentError::from_failure)?;
    let audit_targets = vec![req.space_id.to_string()];

    match precheck.get("status").and_then(Value::as_str).unwrap_or("") {
        "ok" => {}
        "excluded" => {
            let _ = record_agent_audit(
                tx,
                agent,
                "drive_share",
                AuditTarget(Some("drive_space"), &audit_targets),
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
            let reason = precheck
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("forbidden");
            let _ = record_agent_audit(
                tx,
                agent,
                "drive_share",
                AuditTarget(Some("drive_space"), &audit_targets),
                "denied",
                &json!({"reason": reason, "space_id": req.space_id, "transport": transport}),
                client_ip,
            )
            .await;
            let detail = match reason {
                "guest_grantee_forbidden" => "guest accounts cannot receive direct Drive grants",
                "folder_admin_required" => "folder-admin rights required to share folder",
                "manage_acl_required" => "manager role required to share Drive space",
                _ => "drive share permission denied",
            };
            return Err(AgentError::Forbidden(detail.into()));
        }
        "not_found" => {
            return Err(AgentError::NotFound(
                "drive space, folder, or grantee not found".into(),
            ));
        }
        other => {
            let detail = precheck
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or(other)
                .to_owned();
            return Err(AgentError::InvalidArgument(detail));
        }
    }

    let space_id = precheck
        .get("spaceId")
        .and_then(Value::as_i64)
        .unwrap_or(req.space_id);
    let space_name = precheck
        .get("spaceName")
        .and_then(Value::as_str)
        .unwrap_or("");
    let folder = checked_share_folder(folder_id_opt, &precheck)?;
    let grantee_uid = precheck
        .get("granteeUserId")
        .and_then(Value::as_i64)
        .ok_or_else(|| AgentError::Unavailable("missing granteeUserId in precheck".into()))?;
    let grantee_email = precheck
        .get("granteeEmail")
        .and_then(Value::as_str)
        .unwrap_or("");
    let grantee_name = precheck
        .get("granteeName")
        .and_then(Value::as_str)
        .unwrap_or("");
    let requires_org_approval = precheck
        .get("requiresOrgApproval")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let summary = build_drive_share_summary(
        space_name,
        folder,
        grantee_email,
        &role,
        requires_org_approval,
    );

    let mut payload = Map::new();
    payload.insert("spaceId".into(), Value::Number(space_id.into()));
    payload.insert(
        "spaceName".into(),
        Value::String(sanitize_plain_text(space_name)),
    );
    if let Some((fid, fname)) = folder {
        payload.insert("folderNodeId".into(), Value::String(fid.to_owned()));
        payload.insert(
            "folderName".into(),
            Value::String(sanitize_plain_text(fname)),
        );
    }
    payload.insert("granteeUserId".into(), Value::Number(grantee_uid.into()));
    payload.insert(
        "granteeEmail".into(),
        Value::String(sanitize_plain_text(grantee_email)),
    );
    if !grantee_name.trim().is_empty() {
        payload.insert(
            "granteeName".into(),
            Value::String(sanitize_plain_text(grantee_name)),
        );
    }
    payload.insert("role".into(), Value::String(role));
    payload.insert(
        "requiresOrgApproval".into(),
        Value::Bool(requires_org_approval),
    );

    actions::stage_pending_action(
        tx,
        agent,
        "drive_share",
        "drive:act",
        None,
        Value::Object(payload),
        &summary,
        req.ttl_seconds,
        client_ip,
        origin,
    )
    .await
}

fn validate_drive_delete_input(req: &AgentDriveDeleteRequest) -> Result<i64, AgentError> {
    if let Some(sid) = req.space_id {
        if sid <= 0 {
            return Err(AgentError::InvalidArgument(
                "spaceId must be a positive integer".into(),
            ));
        }
    }
    crate::parse_positive_id_str(&req.node_id, "nodeId")
}

fn build_drive_delete_summary(
    space_name: &str,
    node_name: &str,
    node_kind: &str,
    permanent: bool,
) -> String {
    let clean_space = sanitize_plain_text(space_name);
    let clean_node = sanitize_plain_text(node_name);
    let kind = if node_kind == "folder" {
        "folder"
    } else {
        "file"
    };
    if permanent {
        format!(
            "Permanently destroy trashed Drive {kind} \"{clean_node}\" in space \"{clean_space}\""
        )
    } else {
        format!("Move Drive {kind} \"{clean_node}\" in space \"{clean_space}\" to Trash")
    }
}

/// Stage moving a Drive node to Trash (or destroying an already-trashed node) in a regular unbound space for human confirmation (`drive:act`).
pub async fn drive_delete(
    tx: &TxFactory,
    agent: &AgentPrincipal,
    client_ip: &str,
    transport: &str,
    origin: &str,
    req: AgentDriveDeleteRequest,
) -> Result<AgentConfirmationRequiredPayload, AgentError> {
    require_drive_act_scope(
        tx,
        agent,
        "drive_delete",
        "drive_node",
        client_ip,
        transport,
    )
    .await?;
    let node_id = validate_drive_delete_input(&req)?;
    let permanent = req.permanent.unwrap_or(false);
    let uid = agent.user().get();

    let rows = tx
        .run_agent_read_contract(
            agent,
            &sql::DRIVE_DELETE_PRECHECK,
            &[&uid, &node_id, &permanent],
        )
        .await
        .map_err(AgentError::from_failure)?;
    let precheck = parse_reducer_json(&rows).map_err(AgentError::from_failure)?;
    let audit_targets = vec![node_id.to_string()];

    match precheck.get("status").and_then(Value::as_str).unwrap_or("") {
        "ok" => {}
        "excluded" => {
            let _ = record_agent_audit(
                tx,
                agent,
                "drive_delete",
                AuditTarget(Some("drive_node"), &audit_targets),
                "denied",
                &json!({"reason": "excluded_space", "node_id": node_id, "transport": transport}),
                client_ip,
            )
            .await;
            return Err(AgentError::Forbidden(
                "target Drive space is excluded from agent access (secure, gxp, chat-bound, or meeting-bound)".into(),
            ));
        }
        "forbidden" => {
            let reason = precheck
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("forbidden");
            let _ = record_agent_audit(
                tx,
                agent,
                "drive_delete",
                AuditTarget(Some("drive_node"), &audit_targets),
                "denied",
                &json!({"reason": reason, "node_id": node_id, "transport": transport}),
                client_ip,
            )
            .await;
            let detail = match reason {
                "referenced_by_chat_or_meeting" => {
                    "cannot delete Drive file referenced by a chat attachment or meeting recording"
                }
                "manage_acl_required" => "manager role required to permanently destroy node",
                _ => "drive delete permission denied",
            };
            return Err(AgentError::Forbidden(detail.into()));
        }
        "not_found" => {
            return Err(AgentError::NotFound("drive node not found".into()));
        }
        other => {
            let detail = precheck
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or(other)
                .to_owned();
            return Err(AgentError::InvalidArgument(detail));
        }
    }

    let space_id = precheck
        .get("spaceId")
        .and_then(Value::as_i64)
        .ok_or_else(|| AgentError::Unavailable("missing spaceId in precheck".into()))?;
    if let Some(expected_sp) = req.space_id {
        if expected_sp != space_id {
            return Err(AgentError::InvalidArgument(
                "nodeId does not belong to specified spaceId".into(),
            ));
        }
    }
    let space_name = precheck
        .get("spaceName")
        .and_then(Value::as_str)
        .unwrap_or("");
    let node_name = precheck
        .get("nodeName")
        .and_then(Value::as_str)
        .unwrap_or("");
    let node_kind = precheck
        .get("nodeKind")
        .and_then(Value::as_str)
        .unwrap_or("file");

    let summary = build_drive_delete_summary(space_name, node_name, node_kind, permanent);

    let mut payload = Map::new();
    payload.insert("nodeId".into(), Value::String(node_id.to_string()));
    payload.insert("spaceId".into(), Value::Number(space_id.into()));
    payload.insert(
        "spaceName".into(),
        Value::String(sanitize_plain_text(space_name)),
    );
    payload.insert(
        "nodeName".into(),
        Value::String(sanitize_plain_text(node_name)),
    );
    payload.insert("nodeKind".into(), Value::String(node_kind.to_owned()));
    payload.insert("permanent".into(), Value::Bool(permanent));

    actions::stage_pending_action(
        tx,
        agent,
        "drive_delete",
        "drive:act",
        None,
        Value::Object(payload),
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
        ) -> OpenChunkStream<'a> {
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

    #[test]
    fn drive_manifest_requires_every_chunk_and_the_exact_file_size() {
        let mut meta = json!({
            "sizeBytes": 5,
            "manifest": [{"key":"first","size":2}, {"key":"second","size":3}]
        });
        let (size, chunks) = read_manifest(&meta).unwrap();
        assert_eq!(size, 5);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[1].key, "second");
        for size in [json!(4), json!(6), json!(-1), Value::Null] {
            meta["sizeBytes"] = size;
            assert!(matches!(
                read_manifest(&meta),
                Err(AgentError::Unavailable(_))
            ));
        }
        meta["sizeBytes"] = json!(2);
        for malformed in [
            json!({"size":0}),
            json!({"key":"second"}),
            json!({"key":"second","size":-1}),
            json!({"key":"second","size":u64::MAX}),
        ] {
            meta["manifest"][1] = malformed;
            assert!(matches!(
                read_manifest(&meta),
                Err(AgentError::Unavailable(_))
            ));
        }
        assert!(read_manifest(&json!({"sizeBytes":1})).is_err());
        assert!(read_manifest(&json!({"sizeBytes":0,"manifest":[]})).is_ok());
    }

    #[tokio::test]
    async fn drive_stream_rejects_incomplete_or_oversized_chunks_before_continuing() {
        for size in [2, 3, 4] {
            let reader = MockMultiChunkReader {
                chunks_opened: Arc::new(AtomicUsize::new(0)),
                chunk_bytes: b"abc".to_vec(),
            };
            let manifest = [
                ChunkRef {
                    key: "first".into(),
                    size,
                },
                ChunkRef {
                    key: "second".into(),
                    size: 3,
                },
            ];
            let result = stream_and_frame_drive_text(&reader, &manifest, "text/plain", 8, 8).await;
            if size == 3 {
                let env = result.unwrap();
                assert_eq!(env.content, "abcabc");
                assert!(!env.truncated);
            } else {
                assert!(matches!(result, Err(AgentError::Unavailable(_))));
                assert_eq!(reader.chunks_opened.load(Ordering::SeqCst), 1);
            }
        }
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
    fn drive_draft_checks_supplied_mime_before_trimming_or_defaulting() {
        let mut req = AgentDriveWriteDraftRequest {
            space_id: Some(10),
            parent_id: None,
            node_id: None,
            name: Some("notes.txt".into()),
            content_type: None,
            content: "notes".into(),
            base_version_id: None,
            note: None,
        };
        assert_eq!(validate_drive_draft_input(&req).unwrap().content_type, None);
        for mime in ["", "  ", "\r\n", "\ntext/plain", "text/plain\r\n"] {
            req.content_type = Some(mime.into());
            assert!(matches!(
                validate_drive_draft_input(&req),
                Err(AgentError::InvalidArgument(_))
            ));
        }
        req.content_type = Some(" text/plain ".into());
        assert_eq!(
            validate_drive_draft_input(&req)
                .unwrap()
                .content_type
                .as_deref(),
            Some("text/plain")
        );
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

        let mut update = valid.clone();
        update.node_id = Some(" ".into());
        assert!(matches!(
            validate_drive_draft_input(&update),
            Err(AgentError::InvalidArgument(_))
        ));
        update.node_id = Some("7".into());
        update.base_version_id = Some(String::new());
        assert!(matches!(
            validate_drive_draft_input(&update),
            Err(AgentError::InvalidArgument(_))
        ));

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

    #[test]
    fn drive_share_confirmation_preserves_the_requested_folder_scope() {
        let space = json!({"folderNodeId": null});
        assert_eq!(checked_share_folder(None, &space), Ok(None));
        let folder = json!({"folderNodeId": "99", "folderName": "\u{200b}"});
        for (requested, result) in [
            (Some(99), &space),
            (Some(99), &json!({})),
            (Some(99), &json!({"folderNodeId": false})),
            (None, &folder),
            (Some(98), &folder),
        ] {
            assert!(matches!(
                checked_share_folder(requested, result),
                Err(AgentError::Unavailable(_))
            ));
        }
        let target = checked_share_folder(Some(99), &folder).unwrap();
        assert_eq!(target, Some(("99", "\u{200b}")));
        assert_eq!(
            build_drive_share_summary("Team", target, "bob@example.test", "viewer", false),
            "Share folder \"#99\" in Drive space \"Team\" with bob@example.test as viewer"
        );
    }

    #[test]
    fn drive_share_and_delete_validation_and_summaries() {
        let ok_share = AgentDriveShareRequest {
            space_id: 42,
            folder_node_id: None,
            grantee_email: Some("bob@example.com".into()),
            grantee_user_id: None,
            role: "Editor".into(),
            ttl_seconds: Some(300),
        };
        let share = validate_drive_share_input(&ok_share).unwrap();
        assert_eq!(share.folder_id, None);
        assert_eq!(share.role, "editor");
        assert_eq!(share.grantee_email.as_deref(), Some("bob@example.com"));
        assert_eq!(share.grantee_user_id, None);

        let mut folder_share = ok_share;
        for blank in ["", "  "] {
            folder_share.folder_node_id = Some(blank.into());
            assert!(matches!(
                validate_drive_share_input(&folder_share),
                Err(AgentError::InvalidArgument(_))
            ));
        }
        folder_share.folder_node_id = Some("99".into());
        assert_eq!(
            validate_drive_share_input(&folder_share).unwrap().folder_id,
            Some(99)
        );

        let folder_mgr = AgentDriveShareRequest {
            space_id: 42,
            folder_node_id: Some("99".into()),
            grantee_email: Some("bob@example.com".into()),
            grantee_user_id: None,
            role: "manager".into(),
            ttl_seconds: None,
        };
        assert!(matches!(
            validate_drive_share_input(&folder_mgr),
            Err(AgentError::InvalidArgument(_))
        ));

        let missing_grantee = AgentDriveShareRequest {
            space_id: 42,
            folder_node_id: None,
            grantee_email: None,
            grantee_user_id: None,
            role: "viewer".into(),
            ttl_seconds: None,
        };
        assert!(matches!(
            validate_drive_share_input(&missing_grantee),
            Err(AgentError::InvalidArgument(_))
        ));

        assert_eq!(
            validate_drive_delete_input(&AgentDriveDeleteRequest {
                node_id: "123".into(),
                space_id: Some(42),
                permanent: Some(false),
                ttl_seconds: None,
            })
            .unwrap(),
            123
        );
        assert!(matches!(
            validate_drive_delete_input(&AgentDriveDeleteRequest {
                node_id: "abc".into(),
                space_id: None,
                permanent: None,
                ttl_seconds: None,
            }),
            Err(AgentError::InvalidArgument(_))
        ));

        let share_sum =
            build_drive_share_summary("Team Space", None, "bob@example.com", "editor", true);
        assert!(share_sum.contains("Team Space"));
        assert!(share_sum.contains("bob@example.com"));
        assert!(share_sum.contains("subject to org approval"));

        let del_sum = build_drive_delete_summary("Team Space", "notes.txt", "file", false);
        assert!(del_sum.contains("Move Drive file \"notes.txt\""));
        assert!(del_sum.contains("to Trash"));
        let perm_sum = build_drive_delete_summary("Team Space", "notes.txt", "file", true);
        assert!(perm_sum.contains("Permanently destroy trashed Drive file"));
    }
}
