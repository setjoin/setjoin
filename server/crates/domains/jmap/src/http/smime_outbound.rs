//! Outbound `EmailSubmission/set` preprocessing (#328, #356 Wave 2b):
//! attachment `multipart/mixed` assembly, fail-closed S/MIME signing, and
//! S/MIME encryption with encrypt-to-self and mandatory domain journaling.
//!
//! Security posture:
//! - Signing & harvested-recipient private/owned keys ALWAYS query by the
//!   authenticated actor (`$actor`), never by the target mailbox owner
//!   (delegated send never confers owner's private keys).
//! - `signSMIME: true` fails closed: missing S3 store, missing/unusable key or
//!   cert, attachment load failure, or S3 put error rejects the creation into
//!   `notCreated` (`smime_no_cert` / `smime_no_matching_cert` / `smime_sign_failed`)
//!   instead of stripping `signSMIME` and sending unsigned.
//! - Draft queries and `size_bytes` updates explicitly filter by the
//!   authorized `mailbox_id`.

use super::reply;

use crate::jmap_email_submission_cap_guard::IdentityId;
use crate::ports::{JmapScope, Worker};
use serde_json::value::RawValue;
use serde_json::{json, Value};
use setjoin_pg::Type;
use setjoin_smtp::smime::{
    self, cert_fingerprint_hex, cert_matches_email, cert_validity_unix, encrypt_message, hex_lower,
    is_encryption_capable, is_validly_signed_by, parse_cert_pem, random_boundary, resolve_and_sign,
    write_base64_lines, EncryptAlgorithm, SignCandidate, X509,
};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_SIGN_SIZE: usize = 50 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentPart {
    pub filename: String,
    pub content_type: String,
    pub disposition: String,
    pub content_id: String,
    pub data: Vec<u8>,
}

pub struct ProcessedSubmissions {
    /// Modified `create` JSON object (with `signSMIME`/`encryptSMIME` stripped).
    pub modified_create_json: String,
    /// Optional JSON object `{creationId: processedS3Key}` for `$5`.
    pub processed_refs_json: Option<String>,
    /// Optional JSON object `{creationId: bool}` for `$6`.
    pub is_encrypted_json: Option<String>,
    /// Gateway-side `notCreated` entries to merge into reducer response.
    pub not_created: BTreeMap<String, Value>,
}

struct CreationFlags {
    email_id: Option<i64>,
    retired_identity: bool,
    sign_smime: bool,
    encrypt_smime: bool,
    envelope_rcpts: Vec<String>,
    mode: Option<String>,
    inline: bool,
}

/// Validate before removing encryption and signing intents. A misspelling or
/// invalid flag must never turn an intended protected submission into plain mail.
fn submission(raw: &str) -> Option<(CreationFlags, Box<RawValue>)> {
    let mut fields: BTreeMap<String, Box<RawValue>> =
        setjoin_http_wire::input::parse_json(raw.as_bytes()).ok()?;
    let mut flag = |name| -> Option<bool> {
        match fields.remove(name) {
            None => Some(false),
            Some(raw) => serde_json::from_str(raw.get()).ok(),
        }
    };
    let sign_smime = flag("signSMIME")?;
    let encrypt_smime = flag("encryptSMIME")?;
    for name in fields.keys() {
        match name.as_str() {
            "emailId"
            | "identityId"
            | "delegateMode"
            | "inlineEmail"
            | "envelope"
            | "sendAt"
            | "undoStatus"
            | "onSendUndoWindowSeconds"
            | "onSuccessUpdateEmail"
            | "draftSessionId"
            | "draftLeaseEpoch"
            | "draftRevision" => {}
            _ => return None,
        }
    }
    // Reject invalid selectors before processing MIME or staging an object.
    // PostgreSQL jsonb cannot represent U+0000 even as an escaped string.
    let mut retired_identity = false;
    if let Some(raw) = fields.get("identityId") {
        let id = serde_json::from_str::<String>(raw.get()).ok()?;
        retired_identity = id.starts_with('d') && !id.contains('\0');
        if !retired_identity && IdentityId::parse(&id).is_err() {
            return None;
        }
    }
    let email_id = fields
        .get("emailId")
        .and_then(|v| serde_json::from_str::<String>(v.get()).ok())
        .and_then(|id| id.parse::<i64>().ok());
    let mut envelope_rcpts = Vec::new();
    if let Some(raw) = fields.get("envelope").filter(|v| v.get() != "null") {
        let envelope: Value = serde_json::from_str(raw.get()).ok()?;
        for (name, value) in envelope.as_object()? {
            match name.as_str() {
                "mailFrom" => {
                    let email = value.as_object()?.get("email")?.as_str()?;
                    let (local, domain) = email.split_once('@')?;
                    if local.is_empty()
                        || domain.is_empty()
                        || domain.contains('@')
                        || email
                            .chars()
                            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>'))
                    {
                        return None;
                    }
                }
                "rcptTo" => {
                    for recipient in value.as_array()? {
                        let email = recipient.get("email")?.as_str()?;
                        if email.is_empty() {
                            return None;
                        }
                        envelope_rcpts.push(email.to_owned());
                    }
                }
                _ => return None,
            }
        }
    }
    let payload = serde_json::value::to_raw_value(&fields).ok()?;
    Some((
        CreationFlags {
            email_id,
            retired_identity,
            sign_smime,
            encrypt_smime,
            envelope_rcpts,
            mode: fields
                .get("delegateMode")
                .map(|v| serde_json::from_str::<String>(v.get()))
                .transpose()
                .ok()?,
            inline: fields.contains_key("inlineEmail"),
        },
        payload,
    ))
}

fn smime_description(reason: &str) -> &'static str {
    match reason {
        smime::REASON_NO_CERT => {
            "S/MIME signing was requested but you have no usable signing certificate."
        }
        smime::REASON_NO_MATCHING_CERT => {
            "S/MIME signing was requested but none of your certificates matches the From address."
        }
        smime::REASON_SIGN_FAILED => {
            "S/MIME signing was requested but the message could not be signed."
        }
        smime::REASON_ENCRYPT_NO_CERT => {
            "Encryption was requested but no usable certificate is available for one or more recipients."
        }
        smime::REASON_ENCRYPT_NO_SENDER_CERT => {
            "Encryption was requested but you have no usable encryption certificate (needed so you can read your own sent copy)."
        }
        smime::REASON_ENCRYPT_NO_JOURNAL_CERT => {
            "Encryption was requested but no journal certificate is configured, and this domain requires journaling."
        }
        _ => "S/MIME signing failed.",
    }
}

fn smime_not_created(reason: &str, addresses: &[String]) -> Value {
    if addresses.is_empty() {
        json!({
            "type": reason,
            "description": smime_description(reason),
        })
    } else {
        json!({
            "type": reason,
            "description": smime_description(reason),
            "addresses": addresses,
        })
    }
}

/// Reports whether `s` contains any header-breaking octet (C0 control, DEL, or
/// raw non-ASCII byte), matching Go's `containsHeaderBreakingOctets`.
pub fn contains_header_breaking_octets(s: &str) -> bool {
    s.bytes().any(|b| !(0x20..=0x7e).contains(&b))
}

fn format_content_disposition(disposition: &str, filename: &str) -> String {
    let disp = if disposition.eq_ignore_ascii_case("inline") {
        "inline"
    } else {
        "attachment"
    };
    if filename.is_empty() {
        return disp.to_owned();
    }
    if !contains_header_breaking_octets(filename) {
        let escaped = filename.replace('\\', "\\\\").replace('"', "\\\"");
        return format!("{disp}; filename=\"{escaped}\"");
    }
    // Percent-encode RFC 5987 ext-value for non-ASCII / control filenames so no
    // raw control byte or CRLF can ever enter a MIME header.
    let mut encoded = String::with_capacity(filename.len() * 3);
    for b in filename.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            encoded.push(b as char);
        } else if b >= 0x20 && b != 0x7f || b >= 0x80 {
            encoded.push('%');
            encoded.push_str(&hex_lower(&[b]).to_ascii_uppercase());
        }
    }
    format!("{disp}; filename*=utf-8''{encoded}")
}

fn split_headers_body(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    // Stop at the first empty line. A binary body may itself contain CRLF pairs.
    let mut start = 0;
    for line in raw.split_inclusive(|b| *b == b'\n') {
        if line == b"\r\n" || line == b"\n" {
            let head = raw[..start].strip_suffix(b"\n").unwrap_or(&raw[..start]);
            return Some((
                head.strip_suffix(b"\r").unwrap_or(head),
                &raw[start + line.len()..],
            ));
        }
        start += line.len();
    }
    None
}

fn unfold_header_lines(headers: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut cur: Option<Vec<u8>> = None;
    for raw_line in headers.split(|b| *b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            if let Some(buf) = cur.as_mut() {
                buf.extend_from_slice(b"\r\n");
                buf.extend_from_slice(line);
            }
        } else {
            if let Some(prev) = cur.take() {
                out.push(prev);
            }
            cur = Some(line.to_vec());
        }
    }
    if let Some(last) = cur {
        out.push(last);
    }
    out
}

/// Assembles a body-only RFC 5322 draft and its attachment parts into a
/// `multipart/mixed` wire message (`top + "MIME-Version: 1.0\r\n" + entity`).
pub fn assemble_mixed_mime(raw_draft: &[u8], parts: &[AttachmentPart]) -> Result<Vec<u8>, String> {
    let (headers_bytes, body_bytes) = split_headers_body(raw_draft)
        .ok_or_else(|| "draft missing header/body separator".to_owned())?;

    let mut top_headers = Vec::new();
    let mut body_ct: Option<String> = None;
    let mut body_cte: Option<String> = None;

    for hdr in unfold_header_lines(headers_bytes) {
        let Some(colon) = hdr.iter().position(|b| *b == b':') else {
            continue;
        };
        let name = hdr[..colon].trim_ascii();
        let val = String::from_utf8_lossy(hdr[colon + 1..].trim_ascii()).into_owned();
        if name.eq_ignore_ascii_case(b"Content-Type") {
            if body_ct.is_none() {
                body_ct = Some(val);
            }
        } else if name.eq_ignore_ascii_case(b"Content-Transfer-Encoding") {
            if body_cte.is_none() {
                body_cte = Some(val);
            }
        } else if name.eq_ignore_ascii_case(b"MIME-Version") {
            continue;
        } else {
            top_headers.push(hdr);
        }
    }

    let body_ct = match body_ct {
        Some(ct) if !ct.is_empty() && !contains_header_breaking_octets(&ct) => ct,
        _ => "text/plain; charset=utf-8".to_owned(),
    };
    let boundary = random_boundary("mixed")?;

    let mut out = Vec::with_capacity(raw_draft.len() + parts.len() * 1024 + 512);
    for hdr in top_headers {
        out.extend_from_slice(&hdr);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"MIME-Version: 1.0\r\n");
    out.extend_from_slice(
        format!("Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n").as_bytes(),
    );

    // Part 0: original message body.
    out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    out.extend_from_slice(format!("Content-Type: {body_ct}\r\n").as_bytes());
    if let Some(cte) = body_cte.filter(|s| !s.is_empty() && !contains_header_breaking_octets(s)) {
        out.extend_from_slice(format!("Content-Transfer-Encoding: {cte}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body_bytes);
    if !body_bytes.ends_with(b"\r\n") && !body_bytes.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }

    // Parts 1..N: attachment parts with emission-time header validation.
    for part in parts {
        let ct = if part.content_type.is_empty()
            || contains_header_breaking_octets(&part.content_type)
        {
            "application/octet-stream"
        } else {
            part.content_type.as_str()
        };
        let cd = format_content_disposition(&part.disposition, &part.filename);
        out.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
        out.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
        out.extend_from_slice(b"Content-Transfer-Encoding: base64\r\n");
        out.extend_from_slice(format!("Content-Disposition: {cd}\r\n").as_bytes());
        if !part.content_id.is_empty() && !contains_header_breaking_octets(&part.content_id) {
            out.extend_from_slice(format!("Content-ID: <{}>\r\n", part.content_id).as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        write_base64_lines(&mut out, &part.data);
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    Ok(out)
}

async fn raw_from_ref(
    store: Option<&dyn crate::ports::JmapObjectStore>,
    raw_ref: &str,
) -> Result<Vec<u8>, String> {
    if raw_ref.contains('\n') || raw_ref.contains('\r') {
        return Ok(raw_ref.as_bytes().to_vec());
    }
    let store = store.ok_or_else(|| "object store not configured".to_owned())?;
    store.read(raw_ref, MAX_SIGN_SIZE).await
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_lower(&digest)
}

struct DraftRow {
    from_addr: String,
    raw_ref: String,
    received_at: SystemTime,
    has_attachments: bool,
    authority: Value,
    source: String,
}

fn preparation_error(code: Option<&str>) -> &'static str {
    match code {
        Some("BZ002" | "BZ003") => "forbidden",
        Some("BZ301" | "22023" | "22P02" | "22003" | "22007" | "22008") => "invalidProperties",
        _ => "serverFail",
    }
}

// The source may be inline or an object key. Only the header block is text.
// Preserve the body byte-for-byte, including binary MIME and embedded mail.
fn delegated_wire(raw: &[u8], authority: &Value) -> Result<Vec<u8>, String> {
    let (headers, body) = split_headers_body(raw).ok_or("missing draft header boundary")?;
    let address = |field: &str| {
        authority[field]
            .as_str()
            .filter(|value| {
                !value.is_empty()
                    && !contains_header_breaking_octets(value)
                    && !value.contains(['<', '>', ' '])
            })
            .ok_or("invalid sender")
    };
    let name = authority["wire_from_name"]
        .as_str()
        .ok_or("missing display name")?;
    if name.chars().any(char::is_control) {
        return Err("invalid display name".into());
    }
    let name = name.replace('\\', "\\\\").replace('"', "\\\"");
    let mut wire = format!("From: \"{name}\" <{}>\r\n", address("wire_from")?).into_bytes();
    match authority["mode"].as_str() {
        Some("send_as") => {}
        Some("send_on_behalf") => {
            wire.extend_from_slice(format!("Sender: {}\r\n", address("sender_addr")?).as_bytes())
        }
        _ => return Err("invalid delegated mode".into()),
    }
    let mut omit = None;
    for line in headers.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.contains(&b'\r') || line.contains(&0) {
            return Err("invalid header".into());
        }
        if !matches!(line.first(), Some(b' ' | b'\t')) {
            let colon = line
                .iter()
                .position(|b| *b == b':')
                .ok_or("invalid header field")?;
            let field = &line[..colon];
            if field.is_empty() || !field.iter().all(u8::is_ascii_graphic) {
                return Err("invalid field name".into());
            }
            omit = Some(
                field
                    .get(..7)
                    .is_some_and(|n| n.eq_ignore_ascii_case(b"resent-"))
                    || [
                        "From",
                        "Sender",
                        "Bcc",
                        "Return-Path",
                        "Disposition-Notification-To",
                    ]
                    .iter()
                    .any(|n| field.eq_ignore_ascii_case(n.as_bytes())),
            );
        }
        if !omit.ok_or("orphan continuation")? {
            wire.extend_from_slice(line);
            wire.extend_from_slice(b"\r\n");
        }
    }
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(body);
    Ok(wire)
}

async fn load_draft(
    worker: &Worker,
    auth: &JmapScope,
    email_id: i64,
    mode: Option<&str>,
) -> Result<Option<DraftRow>, &'static str> {
    let mailbox_id = auth.require_mailbox().map_err(|_| "forbidden")?.get();
    let rows = super::worker_mailbox_read(
        worker,
        auth,
        crate::sql::SMIME_DRAFT.sql,
        &[
            (&email_id, Type::INT8),
            (&mailbox_id, Type::INT8),
            (&auth.actor().get(), Type::INT8),
            (&mode, Type::TEXT),
        ],
    )
    .await
    .map_err(|e| preparation_error(e.sqlstate.as_deref()))?;
    let [row] = rows.as_slice() else {
        return if rows.is_empty() {
            Ok(None)
        } else {
            Err("serverFail")
        };
    };
    let authority: String = row.try_get(4).map_err(|_| "serverFail")?;
    Ok(Some(DraftRow {
        from_addr: row.try_get(0).map_err(|_| "serverFail")?,
        raw_ref: row.try_get(1).map_err(|_| "serverFail")?,
        received_at: row.try_get(2).map_err(|_| "serverFail")?,
        has_attachments: row.try_get(3).map_err(|_| "serverFail")?,
        authority: serde_json::from_str(&authority).map_err(|_| "serverFail")?,
        source: row.try_get(5).map_err(|_| "serverFail")?,
    }))
}

async fn load_attachment_parts(
    worker: &Worker,
    store: Option<&dyn crate::ports::JmapObjectStore>,
    auth: &JmapScope,
    email_id: i64,
    received_at: SystemTime,
) -> Result<Vec<AttachmentPart>, String> {
    let mailbox_id = auth
        .require_mailbox()
        .map_err(|error| error.to_string())?
        .get();
    // Join through messages with mailbox_id = $3 so attachment metadata stays
    // scoped to the authorized mailbox.
    let rows = super::worker_mailbox_read(
        worker,
        auth,
        crate::sql::SMIME_ATTACHMENTS.sql,
        &[
            (&email_id, Type::INT8),
            (&received_at, Type::TIMESTAMPTZ),
            (&mailbox_id, Type::INT8),
        ],
    )
    .await
    .map_err(|e| e.message)?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let store = store.ok_or_else(|| "object store not configured".to_owned())?;
    let mut parts = Vec::with_capacity(rows.len());
    for row in rows {
        let blob_sha: String = row.get(0);
        let data = store.read(&blob_sha, MAX_SIGN_SIZE).await?;
        parts.push(AttachmentPart {
            filename: row.get(1),
            content_type: row.get(2),
            disposition: row.get(3),
            content_id: row.get(4),
            data,
        });
    }
    Ok(parts)
}

async fn load_sign_candidates(
    worker: &Worker,
    auth: &JmapScope,
) -> Result<Vec<SignCandidate>, String> {
    let actor_user_id = auth.actor().get();
    let rows = super::worker_mailbox_read(
        worker,
        auth,
        crate::sql::SMIME_SIGN_CANDIDATES.sql,
        &[(&actor_user_id, Type::INT8)],
    )
    .await
    .map_err(|e| e.message)?;
    Ok(rows
        .into_iter()
        .map(|r| SignCandidate {
            cert_pem: r.get(0),
            key_pem: r.get(1),
            is_default: r.get(2),
        })
        .collect())
}

fn canonicalize_addr(raw: &str) -> String {
    let s = raw.trim();
    let addr = if let (Some(l), Some(r)) = (s.rfind('<'), s.rfind('>')) {
        if r > l + 1 {
            &s[l + 1..r]
        } else {
            s
        }
    } else {
        s
    };
    addr.trim().to_ascii_lowercase()
}

async fn canon_recipient_email(worker: &Worker, auth: &JmapScope, raw: &str) -> String {
    let c = canonicalize_addr(raw);
    if c.is_empty() {
        return c;
    }
    let rows = super::worker_mailbox_read(
        worker,
        auth,
        crate::sql::SMIME_CANON_RECIPIENT.sql,
        &[(&c, Type::TEXT)],
    )
    .await;
    if let Ok(rows) = rows {
        if let Some(row) = rows.first() {
            let primary: String = row.get(0);
            let cp = canonicalize_addr(&primary);
            if !cp.is_empty() {
                return cp;
            }
        }
    }
    c
}

async fn is_cert_revoked(worker: &Worker, auth: &JmapScope, fingerprint: &str) -> bool {
    let rows = super::worker_mailbox_read(
        worker,
        auth,
        crate::sql::SMIME_REVOKED.sql,
        &[(&fingerprint, Type::TEXT)],
    )
    .await;
    match rows {
        Ok(r) => r.first().is_some_and(|row| row.get::<_, bool>(0)),
        // Fail-closed if revocation check errors.
        Err(_) => true,
    }
}

async fn resolve_encrypt_cert(worker: &Worker, auth: &JmapScope, raw_email: &str) -> Option<X509> {
    let email = canon_recipient_email(worker, auth, raw_email).await;
    if email.is_empty() {
        return None;
    }
    let actor_user_id = auth.actor().get();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let mut pems: Vec<String> = Vec::new();
    // 1. Internal org directory certs (`user_smime_certs`).
    if let Ok(rows) = super::worker_mailbox_read(
        worker,
        auth,
        crate::sql::SMIME_DIRECTORY_CERT.sql,
        &[(&email, Type::TEXT)],
    )
    .await
    {
        for r in rows {
            if let Ok(pem) = r.try_get::<_, String>(0) {
                pems.push(pem);
            }
        }
    }
    // 2. Actor's harvested/uploaded `recipient_smime_certs`.
    if let Ok(rows) = super::worker_mailbox_read(
        worker,
        auth,
        crate::sql::SMIME_RECIPIENT_CERT.sql,
        &[(&actor_user_id, Type::INT8), (&email, Type::TEXT)],
    )
    .await
    {
        for r in rows {
            if let Ok(pem) = r.try_get::<_, String>(0) {
                pems.push(pem);
            }
        }
    }

    for pem in pems {
        let Ok(cert) = parse_cert_pem(&pem) else {
            continue;
        };
        if !is_encryption_capable(&cert) {
            continue;
        }
        let Ok((nb, na)) = cert_validity_unix(&cert) else {
            continue;
        };
        if now < nb || now > na {
            continue;
        }
        if !cert_matches_email(&cert, &email) {
            continue;
        }
        let Ok(fp) = cert_fingerprint_hex(&cert) else {
            continue;
        };
        if is_cert_revoked(worker, auth, &fp).await {
            continue;
        }
        return Some(cert);
    }
    None
}

fn extract_json_emails(val: &Value) -> Vec<String> {
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|v| v.get("email").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

struct SenderInfo {
    domain_id: i64,
    recipients: Vec<String>,
}

async fn load_sender_info(
    worker: &Worker,
    auth: &JmapScope,
    email_id: i64,
    received_at: SystemTime,
) -> Result<SenderInfo, String> {
    let mailbox_id = auth
        .require_mailbox()
        .map_err(|error| error.to_string())?
        .get();
    let rows = super::worker_mailbox_read(
        worker,
        auth,
        crate::sql::SMIME_SENDER.sql,
        &[
            (&email_id, Type::INT8),
            (&mailbox_id, Type::INT8),
            (&received_at, Type::TIMESTAMPTZ),
        ],
    )
    .await
    .map_err(|e| e.message)?;
    let [row] = rows.as_slice() else {
        return Err("draft changed before encryption".into());
    };
    let domain_id = row.try_get(0).map_err(|_| "invalid sender domain")?;
    let mut recipients = Vec::new();
    for col in 1usize..=3 {
        let raw: String = row.try_get(col).map_err(|_| "invalid recipients")?;
        let values = serde_json::from_str::<Value>(&raw).map_err(|_| "invalid recipients")?;
        recipients.extend(extract_json_emails(&values));
    }
    Ok(SenderInfo {
        domain_id,
        recipients,
    })
}

async fn load_domain_journal_cert(
    worker: &Worker,
    auth: &JmapScope,
    domain_id: i64,
) -> Result<Option<X509>, &'static str> {
    let req_rows = super::worker_mailbox_read(
        worker,
        auth,
        crate::sql::SMIME_JOURNAL_REQUIRED.sql,
        &[(&domain_id, Type::INT8)],
    )
    .await
    .map_err(|_| smime::REASON_ENCRYPT_NO_JOURNAL_CERT)?;
    let required = req_rows
        .first()
        .is_some_and(|r| r.try_get::<_, bool>(0).unwrap_or(false));
    if !required {
        return Ok(None);
    }
    let cert_rows = super::worker_mailbox_read(
        worker,
        auth,
        crate::sql::SMIME_JOURNAL_CERT.sql,
        &[(&domain_id, Type::INT8)],
    )
    .await
    .map_err(|_| smime::REASON_ENCRYPT_NO_JOURNAL_CERT)?;
    let pem: String = cert_rows
        .first()
        .and_then(|r| r.try_get::<_, String>(0).ok())
        .unwrap_or_default();
    if pem.is_empty() {
        return Err(smime::REASON_ENCRYPT_NO_JOURNAL_CERT);
    }
    let cert = parse_cert_pem(&pem).map_err(|_| smime::REASON_ENCRYPT_NO_JOURNAL_CERT)?;
    if !is_encryption_capable(&cert) {
        return Err(smime::REASON_ENCRYPT_NO_JOURNAL_CERT);
    }
    let fp = cert_fingerprint_hex(&cert).map_err(|_| smime::REASON_ENCRYPT_NO_JOURNAL_CERT)?;
    if is_cert_revoked(worker, auth, &fp).await {
        return Err(smime::REASON_ENCRYPT_NO_JOURNAL_CERT);
    }
    Ok(Some(cert))
}

fn build_encrypt_cert_set(recipients: Vec<X509>, sender: X509, journal: Option<X509>) -> Vec<X509> {
    let mut out = Vec::with_capacity(recipients.len() + 2);
    let mut seen = HashSet::new();
    for cert in recipients
        .into_iter()
        .chain(std::iter::once(sender))
        .chain(journal)
    {
        if let Ok(fp) = cert_fingerprint_hex(&cert) {
            if seen.insert(fp) {
                out.push(cert);
            }
        }
    }
    out
}

async fn assemble_draft_wire(
    worker: &Worker,
    store: &dyn crate::ports::JmapObjectStore,
    auth: &JmapScope,
    email_id: i64,
    draft: &DraftRow,
) -> Result<(Vec<u8>, bool), String> {
    let raw = raw_from_ref(Some(store), &draft.raw_ref).await?;
    if raw.len() > MAX_SIGN_SIZE {
        return Err("draft exceeds maximum size".into());
    }
    let raw = if draft.authority["mode"] == "owner" {
        raw
    } else {
        delegated_wire(&raw, &draft.authority)?
    };
    if draft.has_attachments {
        let parts =
            load_attachment_parts(worker, Some(store), auth, email_id, draft.received_at).await?;
        if parts.is_empty() {
            return Err("missing draft attachments".into());
        }
        return Ok((assemble_mixed_mime(&raw, &parts)?, true));
    }
    Ok((raw, false))
}

async fn sign_one(
    worker: &Worker,
    store: Option<&dyn crate::ports::JmapObjectStore>,
    auth: &JmapScope,
    email_id: i64,
    draft: &DraftRow,
) -> Result<Option<(String, i64)>, &'static str> {
    let Some(store) = store else {
        return Err(smime::REASON_SIGN_FAILED);
    };
    let candidates = load_sign_candidates(worker, auth)
        .await
        .map_err(|_| smime::REASON_SIGN_FAILED)?;
    if candidates.is_empty() {
        return Err(smime::REASON_NO_CERT);
    }
    let (content, had_attachments) = assemble_draft_wire(worker, store, auth, email_id, draft)
        .await
        .map_err(|_| smime::REASON_SIGN_FAILED)?;
    if draft.authority["mode"] == "owner"
        && !had_attachments
        && is_validly_signed_by(&candidates, &draft.from_addr, &content)?
    {
        return Ok(None);
    }
    let signed = resolve_and_sign(&candidates, &draft.from_addr, &content)?;
    let size = signed.len() as i64;
    let key = sha256_hex(&signed);
    reactivate_blob(worker, &key)
        .await
        .map_err(|_| smime::REASON_SIGN_FAILED)?;
    store
        .put(&key, &signed, "message/rfc822")
        .await
        .map_err(|_| smime::REASON_SIGN_FAILED)?;
    Ok(Some((key, size)))
}

async fn reactivate_blob(worker: &Worker, key: &str) -> Result<(), setjoin_pg::StatementFailure> {
    worker.reactivate_blob(key).await
}

#[allow(clippy::too_many_arguments)]
async fn encrypt_one(
    worker: &Worker,
    store: Option<&dyn crate::ports::JmapObjectStore>,
    algorithm: EncryptAlgorithm,
    auth: &JmapScope,
    email_id: i64,
    draft: &DraftRow,
    sign_requested: bool,
    envelope_rcpts: &[String],
) -> Result<(String, i64), (&'static str, Vec<String>)> {
    let Some(store) = store else {
        return Err((smime::REASON_ENCRYPT_NO_CERT, Vec::new()));
    };
    let info = load_sender_info(worker, auth, email_id, draft.received_at)
        .await
        .map_err(|_| (smime::REASON_ENCRYPT_NO_CERT, Vec::new()))?;

    // Match mail_encrypt.go:295-323: resolve sender cert BEFORE recipients,
    // and prefer explicit non-empty envelope.rcptTo over draft to/cc/bcc headers.
    let sender_cert = resolve_encrypt_cert(worker, auth, &draft.from_addr)
        .await
        .ok_or((smime::REASON_ENCRYPT_NO_SENDER_CERT, Vec::new()))?;

    let delivery_rcpts = if envelope_rcpts.is_empty() {
        info.recipients.as_slice()
    } else {
        envelope_rcpts
    };
    let mut seen_rcpt = HashSet::new();
    let mut rcpt_certs = Vec::new();
    let mut missing = Vec::new();
    for raw_addr in delivery_rcpts {
        let canon = canonicalize_addr(raw_addr);
        if canon.is_empty() || !seen_rcpt.insert(canon.clone()) {
            continue;
        }
        match resolve_encrypt_cert(worker, auth, raw_addr).await {
            Some(cert) => rcpt_certs.push(cert),
            None => missing.push(canon),
        }
    }
    if seen_rcpt.is_empty() || !missing.is_empty() {
        return Err((smime::REASON_ENCRYPT_NO_CERT, missing));
    }

    let journal_cert = load_domain_journal_cert(worker, auth, info.domain_id)
        .await
        .map_err(|r| (r, Vec::new()))?;
    let cert_set = build_encrypt_cert_set(rcpt_certs, sender_cert, journal_cert);

    let (mut content, _) = assemble_draft_wire(worker, store, auth, email_id, draft)
        .await
        .map_err(|_| (smime::REASON_ENCRYPT_NO_CERT, Vec::new()))?;

    if sign_requested {
        let candidates = load_sign_candidates(worker, auth)
            .await
            .map_err(|_| (smime::REASON_SIGN_FAILED, Vec::new()))?;
        content = resolve_and_sign(&candidates, &draft.from_addr, &content)
            .map_err(|r| (r, Vec::new()))?;
    }

    let encrypted = encrypt_message(&content, &cert_set, algorithm)
        .map_err(|_| (smime::REASON_ENCRYPT_NO_CERT, Vec::new()))?;
    let size = encrypted.len() as i64;
    let key = sha256_hex(&encrypted);
    reactivate_blob(worker, &key)
        .await
        .map_err(|_| (smime::REASON_ENCRYPT_NO_CERT, Vec::new()))?;
    store
        .put(&key, &encrypted, "message/rfc822")
        .await
        .map_err(|_| (smime::REASON_ENCRYPT_NO_CERT, Vec::new()))?;

    Ok((key, size))
}

async fn prepare_inline(
    worker: &Worker,
    store: Option<&dyn crate::ports::JmapObjectStore>,
    auth: &JmapScope,
    creation: &str,
) -> Result<Value, &'static str> {
    let mailbox = auth.require_mailbox().map_err(|_| "forbidden")?.get();
    let actor = auth.actor().get();
    let rows = super::worker_read_contract(
        worker,
        &crate::sql::INLINE_PREPARE,
        &[&mailbox, &actor, &creation],
    )
    .await
    .map_err(|e| preparation_error(e.sqlstate.as_deref()))?;
    let [row] = rows.as_slice() else {
        return Err("serverFail");
    };
    let raw: String = row.try_get(0).map_err(|_| "serverFail")?;
    let mut prepared: Value = serde_json::from_str(&raw).map_err(|_| "serverFail")?;
    let manifest = prepared["attachments"].as_array().ok_or("serverFail")?;
    if manifest.is_empty() {
        return Ok(prepared);
    }
    let store = store.ok_or("serverFail")?;
    let mut parts = Vec::new();
    let mut remaining = MAX_SIGN_SIZE;
    for part in manifest {
        let sha = part["blob_sha256"].as_str().ok_or("serverFail")?;
        let size = part["size_bytes"].as_u64().ok_or("serverFail")?;
        if size > remaining as u64 {
            return Err("tooLarge");
        }
        let data = store.read(sha, remaining).await.map_err(|_| "serverFail")?;
        if data.len() as u64 != size || sha256_hex(&data) != sha {
            return Err("serverFail");
        }
        remaining -= data.len();
        parts.push(AttachmentPart {
            filename: part["filename"].as_str().ok_or("serverFail")?.to_owned(),
            content_type: part["content_type"]
                .as_str()
                .ok_or("serverFail")?
                .to_owned(),
            disposition: part["disposition"].as_str().ok_or("serverFail")?.to_owned(),
            content_id: part["content_id"].as_str().ok_or("serverFail")?.to_owned(),
            data,
        });
    }
    let wire = assemble_mixed_mime(
        prepared["raw_ref"].as_str().ok_or("serverFail")?.as_bytes(),
        &parts,
    )
    .map_err(|_| "invalidProperties")?;
    if wire.len() > MAX_SIGN_SIZE {
        return Err("tooLarge");
    }
    let key = sha256_hex(&wire);
    reactivate_blob(worker, &key)
        .await
        .map_err(|_| "serverFail")?;
    store
        .put(&key, &wire, "message/rfc822")
        .await
        .map_err(|_| "serverFail")?;
    prepared["raw_ref"] = json!(key);
    prepared["size"] = json!(wire.len());
    Ok(prepared)
}

async fn assemble_plain_attachment(
    worker: &Worker,
    store: Option<&dyn crate::ports::JmapObjectStore>,
    auth: &JmapScope,
    email_id: i64,
    draft: &DraftRow,
) -> Result<Option<(String, i64)>, String> {
    let delegated = draft.authority["mode"] != "owner";
    if !draft.has_attachments && !delegated {
        return Ok(None);
    }
    if !draft.has_attachments && draft.raw_ref.contains('\n') {
        // The SQL renderer normalizes inline wire in the final transaction.
        return Ok(None);
    }
    let store = store.ok_or_else(|| "object store not configured".to_owned())?;
    let (wire, _) = assemble_draft_wire(worker, store, auth, email_id, draft).await?;
    let size = wire.len() as i64;
    let key = sha256_hex(&wire);
    reactivate_blob(worker, &key)
        .await
        .map_err(|e| format!("blob gc reactivate failed: {}", e.message))?;
    store.put(&key, &wire, "message/rfc822").await?;
    Ok(Some((key, size)))
}

/// Preprocesses `EmailSubmission/set` creations: assembles attachments and
/// performs fail-closed S/MIME signing & encryption prior to calling
/// `jmap_email_submission_set`.
pub async fn process_submissions(
    worker: &Worker,
    store: Option<&dyn crate::ports::JmapObjectStore>,
    algorithm: EncryptAlgorithm,
    auth: &JmapScope,
    create_json: &str,
) -> ProcessedSubmissions {
    let Ok(map) = serde_json::from_str::<BTreeMap<String, Box<RawValue>>>(create_json) else {
        return ProcessedSubmissions {
            modified_create_json: create_json.to_owned(),
            processed_refs_json: None,
            is_encrypted_json: None,
            not_created: BTreeMap::new(),
        };
    };

    let mut modified: BTreeMap<String, Box<RawValue>> = BTreeMap::new();
    let mut processed_refs: BTreeMap<String, Value> = BTreeMap::new();
    let mut is_encrypted: BTreeMap<String, bool> = BTreeMap::new();
    let mut not_created: BTreeMap<String, Value> = BTreeMap::new();

    let isolated = map.len() == 1;
    if !isolated
        && map.values().any(|v| {
            serde_json::from_str::<Value>(v.get())
                .ok()
                .is_some_and(|v| v.get("inlineEmail").is_some())
        })
    {
        return ProcessedSubmissions {
            modified_create_json: "{}".to_owned(),
            processed_refs_json: None,
            is_encrypted_json: None,
            not_created: map
                .into_keys()
                .map(|k| (k, json!({"type":"invalidProperties"})))
                .collect(),
        };
    }
    for (cid, raw_val) in map {
        let Some((flags, stripped_box)) = submission(raw_val.get()) else {
            not_created.insert(cid, json!({"type":"invalidProperties"}));
            continue;
        };
        if flags.retired_identity {
            not_created.insert(cid, json!({"type":"forbidden"}));
            continue;
        }
        if flags.inline {
            if !isolated || flags.sign_smime || flags.encrypt_smime || flags.mode.is_none() {
                not_created.insert(cid, json!({"type":"invalidProperties"}));
                continue;
            }
            match prepare_inline(worker, store, auth, stripped_box.get()).await {
                Ok(prepared) => {
                    processed_refs.insert(cid.clone(), prepared);
                    modified.insert(cid, stripped_box);
                }
                Err(kind) => {
                    not_created.insert(cid, json!({"type":kind}));
                }
            }
            continue;
        }
        let Some(email_id) = flags.email_id else {
            // An unparsed source cannot be submitted without its requested protection.
            if flags.sign_smime || flags.encrypt_smime || flags.mode.is_some() {
                not_created.insert(cid, json!({"type":"invalidProperties"}));
            } else {
                modified.insert(cid, stripped_box);
            }
            continue;
        };
        let draft = match load_draft(worker, auth, email_id, flags.mode.as_deref()).await {
            Ok(Some(draft)) => draft,
            Ok(None) => {
                not_created.insert(
                    cid,
                    json!({"type":"notFound","description":"emailId not found"}),
                );
                continue;
            }
            Err(kind) => {
                not_created.insert(cid, json!({"type":kind}));
                continue;
            }
        };
        let mut prepared = json!({"authority":draft.authority,"source":draft.source});
        processed_refs.insert(cid.clone(), prepared.clone());

        if flags.encrypt_smime {
            match encrypt_one(
                worker,
                store,
                algorithm,
                auth,
                email_id,
                &draft,
                flags.sign_smime,
                &flags.envelope_rcpts,
            )
            .await
            {
                Ok((key, size_bytes)) => {
                    prepared["raw_ref"] = json!(key);
                    prepared["size"] = json!(size_bytes);
                    processed_refs.insert(cid.clone(), prepared);
                    is_encrypted.insert(cid.clone(), true);
                    modified.insert(cid, stripped_box);
                }
                Err((reason, addrs)) => {
                    not_created.insert(cid, smime_not_created(reason, &addrs));
                }
            }
            continue;
        }

        if flags.sign_smime {
            match sign_one(worker, store, auth, email_id, &draft).await {
                Ok(Some((key, size_bytes))) => {
                    prepared["raw_ref"] = json!(key);
                    prepared["size"] = json!(size_bytes);
                    processed_refs.insert(cid.clone(), prepared);
                    modified.insert(cid, stripped_box);
                }
                Ok(None) => {
                    modified.insert(cid, stripped_box);
                }
                Err(reason) => {
                    not_created.insert(cid, smime_not_created(reason, &[]));
                }
            }
            continue;
        }

        match assemble_plain_attachment(worker, store, auth, email_id, &draft).await {
            Ok(Some((key, size_bytes))) => {
                prepared["raw_ref"] = json!(key);
                prepared["size"] = json!(size_bytes);
                processed_refs.insert(cid.clone(), prepared);
                modified.insert(cid, stripped_box);
            }
            Ok(None) => {
                modified.insert(cid, stripped_box);
            }
            Err(_) => {
                not_created.insert(
                    cid,
                    json!({
                        "type": "serverFail",
                        "description": "failed to assemble attachments",
                    }),
                );
            }
        }
    }

    let modified_create_json = reply::marshal_sorted(&modified).unwrap_or_else(|| "{}".to_owned());
    let processed_refs_json = (!processed_refs.is_empty())
        .then(|| serde_json::to_string(&processed_refs).unwrap_or_default());
    let is_encrypted_json = (!is_encrypted.is_empty())
        .then(|| serde_json::to_string(&is_encrypted).unwrap_or_default());

    ProcessedSubmissions {
        modified_create_json,
        processed_refs_json,
        is_encrypted_json,
        not_created,
    }
}

/// Merges gateway-side `notCreated` entries into the reducer's `EmailSubmission/set`
/// JSON response, preserving any existing reducer `notCreated` entries.
pub fn merge_not_created(
    result_json: &str,
    gateway_not_created: &BTreeMap<String, Value>,
) -> String {
    if gateway_not_created.is_empty() {
        return result_json.to_owned();
    }
    let Ok(mut resp) = serde_json::from_str::<BTreeMap<String, Box<RawValue>>>(result_json) else {
        return result_json.to_owned();
    };
    let mut existing: BTreeMap<String, Value> = resp
        .get("notCreated")
        .and_then(|r| serde_json::from_str(r.get()).ok())
        .unwrap_or_default();
    for (k, v) in gateway_not_created {
        existing.insert(k.clone(), v.clone());
    }
    let Ok(merged_str) = serde_json::to_string(&existing) else {
        return result_json.to_owned();
    };
    let Ok(merged_raw) = RawValue::from_string(merged_str) else {
        return result_json.to_owned();
    };
    resp.insert("notCreated".into(), merged_raw);
    reply::marshal_sorted(&resp).unwrap_or_else(|| result_json.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_submission_extracts_intents_before_sending_the_reducer_payload() {
        let (flags, raw) = submission(r#"{"emailId":"42","signSMIME":true,"encryptSMIME":true,"envelope":{"rcptTo":[{"email":"user@example.com"}]}}"#).expect("valid submission");
        assert_eq!(flags.email_id, Some(42));
        assert!(flags.sign_smime && flags.encrypt_smime);
        assert_eq!(flags.envelope_rcpts, ["user@example.com"]);
        let v: Value = serde_json::from_str(raw.get()).unwrap();
        assert_eq!(v["emailId"], "42");
        assert!(v.get("signSMIME").is_none());
        assert!(v.get("encryptSMIME").is_none());
    }

    #[test]
    fn identity_syntax_is_checked_before_any_mime_work() {
        for invalid in [
            json!(null),
            json!(42),
            json!([]),
            json!({"id":"i1"}),
            json!(""),
            json!("1"),
            json!("i01"),
            json!("d\0"),
            json!("a1\0"),
            json!("a9223372036854775808"),
        ] {
            let raw = json!({"identityId":invalid,"emailId":"4","signSMIME":true});
            assert!(submission(&raw.to_string()).is_none(), "{raw}");
        }
        for id in ["i1", "a2", "d3"] {
            let raw = json!({"identityId":id,"emailId":"4"});
            let (flags, stripped) = submission(&raw.to_string()).unwrap();
            assert_eq!(flags.retired_identity, id == "d3");
            assert_eq!(serde_json::from_str::<Value>(stripped.get()).unwrap(), raw);
        }
    }

    #[test]
    fn delegated_headers_precede_mime_and_preserve_binary_body() {
        let raw = b"From: Actor <a@example.test>\nSender: a@example.test\nBcc: secret@example.test\n hidden\nResent-Date: old\nReturn-Path: actor\nDisposition-Notification-To: actor\nSubject: test\n\n\xff\r\n\r\nbinary";
        let mut auth =
            json!({"mode":"send_as","wire_from":"shared@example.test","wire_from_name":"Shared"});
        let wire = delegated_wire(raw, &auth).expect("normalized send-as");
        assert_eq!(
            wire,
            b"From: \"Shared\" <shared@example.test>\r\nSubject: test\r\n\r\n\xff\r\n\r\nbinary"
        );
        auth["mode"] = json!("send_on_behalf");
        auth["sender_addr"] = json!("actor@example.test");
        let wire = delegated_wire(&wire, &auth).expect("normalized behalf");
        assert_eq!(
            wire,
            b"From: \"Shared\" <shared@example.test>\r\nSender: actor@example.test\r\nSubject: test\r\n\r\n\xff\r\n\r\nbinary",
        );
        assert!(delegated_wire(b"opaque", &auth).is_err());
    }

    #[test]
    fn preparation_errors_and_envelope_sender_are_typed() {
        assert_eq!(preparation_error(Some("BZ003")), "forbidden");
        assert_eq!(preparation_error(Some("22023")), "invalidProperties");
        assert_eq!(preparation_error(Some("08006")), "serverFail");
        for bad in [
            Value::Null,
            json!("a@example.test"),
            json!({}),
            json!({"email":"a@b\nBcc: c@d"}),
        ] {
            let raw = json!({"emailId":"42","envelope":{"mailFrom":bad,"rcptTo":[{"email":"r@example.test"}]}});
            assert!(submission(&raw.to_string()).is_none());
        }
    }

    #[test]
    fn invalid_smime_intents_cannot_be_downgraded_to_plain_mail() {
        for raw in [
            r#"{"emailId":"42","encrypt\u017fMIME":true}"#,
            r#"{"emailId":"42","signSMIME":true,"encrypt\u017fMIME":true}"#,
            r#"{"emailId":"42","encryptSMIME":true,"signSMIME":null}"#,
            r#"{"emailId":"42","encryptSMIME":"true"}"#,
            r#"{"emailId":"42","encryptSMIME":true,"encryptSMIME":false}"#,
            r#"{"emailId":"42","encryptSMIME":true,"envelope":{"RCPTTO":[]}}"#,
        ] {
            assert!(submission(raw).is_none(), "{raw}");
        }
    }

    #[test]
    fn assemble_mixed_mime_neutralizes_header_breaking_octets() {
        let draft = b"From: alice@test.local\r\nTo: bob@test.local\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n";
        let parts = vec![AttachmentPart {
            filename: "report\r\nX-Injected: yes.pdf".into(),
            content_type: "application/pdf\r\nBcc: victim@example.com".into(),
            disposition: "attachment".into(),
            content_id: "cid1\r\nX-Injected: yes".into(),
            data: b"PDF-BYTES".to_vec(),
        }];
        let wire = assemble_mixed_mime(draft, &parts).unwrap();
        let text = String::from_utf8(wire).unwrap();
        assert!(!text.contains("Bcc:"));
        assert!(!text.contains("X-Injected:"));
        assert!(!text.contains("Content-ID:"));
        assert!(text.contains("Content-Type: application/octet-stream\r\n"));
        assert!(text.contains("UERG\n") || text.contains("UERGLUJZVEVT"));
    }

    #[test]
    fn merge_not_created_preserves_existing_entries() {
        let res = r#"{"created":{},"notCreated":{"r1":{"type":"notFound","description":"x"}}}"#;
        let mut extra = BTreeMap::new();
        extra.insert("k2".into(), smime_not_created(smime::REASON_NO_CERT, &[]));
        let out = merge_not_created(res, &extra);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["notCreated"]["r1"]["type"], "notFound");
        assert_eq!(v["notCreated"]["k2"]["type"], "smime_no_cert");
    }

    #[test]
    fn mixed_message_keeps_header_folding_and_exact_attachment_bytes() {
        let part = AttachmentPart {
            filename: "Q1 \"readme\".txt".into(),
            content_type: "text/plain".into(),
            content_id: "part-1".into(),
            disposition: "INLINE".into(),
            data: b"abc".to_vec(),
        };
        let draft = concat!(
            "Subject: morning\n\tmeeting\n",
            "MIME-Version: 1.0\n",
            "Content-Type: text/html\n",
            "Content-Transfer-Encoding: quoted-printable\n\n",
            "a=3Db"
        );
        let mime =
            String::from_utf8(assemble_mixed_mime(draft.as_bytes(), &[part]).unwrap()).unwrap();
        let (head, entity) = mime.split_once("\r\n\r\n").unwrap();
        let boundary = head
            .strip_prefix(concat!(
                "Subject: morning\r\n\tmeeting\r\nMIME-Version: 1.0\r\n",
                "Content-Type: multipart/mixed; boundary=\""
            ))
            .unwrap()
            .strip_suffix('"')
            .unwrap();
        assert!(!boundary.is_empty());
        assert_eq!(entity, format!(
            "--{boundary}\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\na=3Db\r\n\r\n--{boundary}\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: inline; filename=\"Q1 \\\"readme\\\".txt\"\r\nContent-ID: <part-1>\r\n\r\nYWJj\r\n--{boundary}--\r\n"
        ));
        assert_eq!(
            assemble_mixed_mime(b"Subject: missing separator", &[]),
            Err("draft missing header/body separator".into())
        );
    }

    #[test]
    fn draft_fallbacks_and_display_addresses_are_unambiguous() {
        let part = AttachmentPart {
            filename: String::new(),
            content_type: String::new(),
            content_id: String::new(),
            disposition: String::new(),
            data: vec![255],
        };
        let mime = String::from_utf8(
            assemble_mixed_mime(b"Subject: draft\nMalformed\n\nbody\n", &[part]).unwrap(),
        )
        .unwrap();
        assert!(!mime.contains("Malformed"));
        assert!(mime.contains("\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nbody\n"));
        assert!(mime.contains("\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment\r\n\r\n/w==\r\n"));
        assert_eq!(
            unfold_header_lines(b"\nSubject: Hi\r\n\tagain\r\n"),
            [b"Subject: Hi\r\n\tagain".to_vec()]
        );
        assert_eq!(
            canonicalize_addr("  Lee <A@Example.Test> "),
            "a@example.test"
        );
        assert_eq!(canonicalize_addr(" Lee <> "), "lee <>");
        assert!(extract_json_emails(&Value::Null).is_empty());
        assert_eq!(
            extract_json_emails(
                &json!([null, {"email":"a@test.invalid"},{"email":""},{"name":"B"},{"email":"b@test.invalid"}])
            ),
            ["a@test.invalid", "b@test.invalid"]
        );
    }

    #[test]
    fn missing_recipient_metadata_is_local_to_the_failed_item() {
        let result = smime_not_created(
            smime::REASON_ENCRYPT_NO_CERT,
            &["a@example.test".into(), "b@example.test".into()],
        );
        assert_eq!(
            result,
            json!({
                "type":smime::REASON_ENCRYPT_NO_CERT,
                "description":"Encryption was requested but no usable certificate is available for one or more recipients.",
                "addresses":["a@example.test","b@example.test"]
            })
        );
        for (kind, detail) in [
            (smime::REASON_NO_MATCHING_CERT, "S/MIME signing was requested but none of your certificates matches the From address."),
            (smime::REASON_ENCRYPT_NO_JOURNAL_CERT, "Encryption was requested but no journal certificate is configured, and this domain requires journaling."),
            ("unknown","S/MIME signing failed.")
        ] {
            assert_eq!(
                smime_not_created(kind, &[]),
                json!({"type": kind, "description": detail})
            );
        }
    }

    #[tokio::test]
    async fn inline_draft_and_external_object_reference_have_distinct_read_paths() {
        let original = "Subject: note\n\ncontent\n";
        assert_eq!(
            raw_from_ref(None, original).await.unwrap(),
            original.as_bytes()
        );
        assert_eq!(
            raw_from_ref(None, "revisions/1").await,
            Err("object store not configured".into())
        );
    }
}
