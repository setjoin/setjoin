//! A02 (#973): offline outbox draft/send separation and fail-closed `Unconfirmed`.
//!
//! This module owns the additive, owner/account-scoped `a02_*` tables inside
//! the managed `mail` SQLCipher store. Wave-1 `action_queue` /
//! `personal_queue.json` tables are left untouched.
//!
//! Core guarantees:
//! - Drafts (`a02_drafts`, `a02_draft_attachments`) are completely isolated
//!   from queued/submitted outbox items (`a02_outbox_items`,
//!   `a02_outbox_attachments`). Editing or deleting a draft never mutates an
//!   already-queued immutable snapshot.
//! - Outbox transitions are fail-closed and strictly gated by `A02Session`
//!   lock state, `a01::evaluate_access`, and revocation-wins `a02_send_rights`.
//! - A lost response or abandoned `submitting` row lands in `unconfirmed`
//!   and never auto-resends. Reopening the store preserves live claims in
//!   other cores and processes. Reconciling verifies send auth
//!   before receipt lookup and preserves `unconfirmed` on auth loss, absent
//!   receipt, unavailability, or digest mismatch.
//! - Returning an `unconfirmed` item to a draft requires explicit duplicate
//!   acknowledgement, creates a NEW draft carrying `returned_from_operation_id`,
//!   and transitions the original outbox row to `returned_to_draft` without
//!   deleting it or losing its `operation_id`.
//!
//! Scope boundary: this module covers local SQLCipher persistence, state
//! transitions, and the synchronous `A02Transport` seam. Server HTTP
//! `Idempotency-Key` / receipt-lookup endpoints, Electron/Webmail bridge & UI
//! wiring, and Outlook Classic parity testing remain separate follow-ups.

use crate::a01::{ensure_owner_account, evaluate_access, A01AccessState, MAIL_APP_KEY};
use crate::blob::valid_sha;
use crate::store::OfflineError;
use crate::OfflineCore;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::path::PathBuf;
use std::sync::Arc;
use uuid::Uuid;

/// Per-attachment byte cap enforced on every insert, copy, and read.
pub const MAX_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;

const DIGEST_DOMAIN: &[u8] = b"setjoin-a02-attachments-v1\0";

/// Explicit, fixed DDL for the additive A02 schema. Applied atomically in
/// `migrations::migrate` alongside `a01::apply_schema` and mirrored by the
/// exact-catalog detector.
pub const A02_SCHEMA_STATEMENTS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS a02_drafts (
  owner_id TEXT NOT NULL CHECK(owner_id <> '' AND owner_id LIKE 'v1|%'),
  account_id TEXT NOT NULL CHECK(account_id <> ''),
  draft_id TEXT NOT NULL CHECK(draft_id <> ''),
  sender_mailbox_id TEXT NOT NULL,
  to_addrs TEXT NOT NULL,
  subject TEXT NOT NULL,
  body_text TEXT NOT NULL,
  returned_from_operation_id TEXT,
  revision INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(owner_id, account_id, draft_id),
  FOREIGN KEY(owner_id) REFERENCES mail_owners(owner_id) ON DELETE CASCADE
)",
    "CREATE TABLE IF NOT EXISTS a02_draft_attachments (
  owner_id TEXT NOT NULL CHECK(owner_id <> '' AND owner_id LIKE 'v1|%'),
  account_id TEXT NOT NULL CHECK(account_id <> ''),
  draft_id TEXT NOT NULL CHECK(draft_id <> ''),
  attachment_id TEXT NOT NULL CHECK(attachment_id <> ''),
  filename TEXT NOT NULL CHECK(filename <> ''),
  content_type TEXT NOT NULL,
  sha256 TEXT NOT NULL CHECK(length(sha256) = 64),
  size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0 AND size_bytes = length(bytes)),
  bytes BLOB NOT NULL,
  PRIMARY KEY(owner_id, account_id, draft_id, attachment_id),
  FOREIGN KEY(owner_id, account_id, draft_id)
    REFERENCES a02_drafts(owner_id, account_id, draft_id) ON DELETE CASCADE
)",
    "CREATE TABLE IF NOT EXISTS a02_outbox_items (
  owner_id TEXT NOT NULL CHECK(owner_id <> '' AND owner_id LIKE 'v1|%'),
  account_id TEXT NOT NULL CHECK(account_id <> ''),
  queue_id TEXT NOT NULL CHECK(queue_id <> ''),
  operation_id TEXT NOT NULL UNIQUE CHECK(operation_id <> ''),
  source_draft_id TEXT NOT NULL DEFAULT '',
  sender_mailbox_id TEXT NOT NULL,
  recipients_json TEXT NOT NULL,
  subject TEXT NOT NULL,
  body_text TEXT NOT NULL,
  attachment_digest TEXT NOT NULL CHECK(length(attachment_digest) = 64),
  state TEXT NOT NULL CHECK(state IN (
    'queued','submitting','unconfirmed','confirmed','cancelled','rejected','returned_to_draft'
  )),
  last_error TEXT,
  receipt_id TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(owner_id, account_id, queue_id),
  CHECK(state <> 'confirmed' OR (receipt_id IS NOT NULL AND receipt_id <> '')),
  FOREIGN KEY(owner_id) REFERENCES mail_owners(owner_id) ON DELETE CASCADE
)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_a02_outbox_active_draft
  ON a02_outbox_items(owner_id, account_id, source_draft_id)
  WHERE source_draft_id <> '' AND state IN ('queued','submitting','unconfirmed')",
    "CREATE TABLE IF NOT EXISTS a02_outbox_attachments (
  owner_id TEXT NOT NULL CHECK(owner_id <> '' AND owner_id LIKE 'v1|%'),
  account_id TEXT NOT NULL CHECK(account_id <> ''),
  queue_id TEXT NOT NULL CHECK(queue_id <> ''),
  attachment_id TEXT NOT NULL CHECK(attachment_id <> ''),
  filename TEXT NOT NULL CHECK(filename <> ''),
  content_type TEXT NOT NULL,
  sha256 TEXT NOT NULL CHECK(length(sha256) = 64),
  size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0 AND size_bytes = length(bytes)),
  bytes BLOB NOT NULL,
  PRIMARY KEY(owner_id, account_id, queue_id, attachment_id),
  FOREIGN KEY(owner_id, account_id, queue_id)
    REFERENCES a02_outbox_items(owner_id, account_id, queue_id) ON DELETE CASCADE
)",
    "CREATE TABLE IF NOT EXISTS a02_send_rights (
  owner_id TEXT NOT NULL CHECK(owner_id <> '' AND owner_id LIKE 'v1|%'),
  account_id TEXT NOT NULL CHECK(account_id <> ''),
  sender_mailbox_id TEXT NOT NULL CHECK(sender_mailbox_id <> ''),
  can_send INTEGER NOT NULL CHECK(can_send IN (0, 1)),
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(owner_id, account_id, sender_mailbox_id),
  FOREIGN KEY(owner_id) REFERENCES mail_owners(owner_id) ON DELETE CASCADE
)",
];

pub(crate) fn apply_schema(conn: &Connection) -> Result<(), OfflineError> {
    for statement in A02_SCHEMA_STATEMENTS {
        conn.execute_batch(statement)?;
    }
    Ok(())
}

/// A nonblocking liveness probe unique to this store and operation. The OS
/// releases it on process exit even if the empty file remains. No clock or
/// transport deadline can cause a live submission to be recovered early.
struct SubmissionClaim {
    lock: File,
    path: PathBuf,
}

impl SubmissionClaim {
    // Both the queued -> submitting transition and recovery run under BEGIN
    // IMMEDIATE. An opener cannot observe a committed claim before its lock.
    fn try_acquire(tx: &Transaction<'_>, operation: &str) -> Result<Option<Self>, OfflineError> {
        let failure =
            |err: std::io::Error| OfflineError::Database(format!("A02 submission lock: {err}"));
        // Use a bounded sibling name even for a database near NAME_MAX. A
        // filename cannot contain NUL, so the basename and operation ID have
        // an unambiguous boundary, including for copies in the same directory.
        let database = tx.path().filter(|path| !path.is_empty()).ok_or_else(|| {
            OfflineError::Database("A02 submission requires a file-backed store".into())
        })?;
        let database = fs::canonicalize(database).map_err(failure)?;
        let basename = database.file_name().ok_or_else(|| {
            OfflineError::Database("A02 submission requires a database filename".into())
        })?;
        let mut hash = Sha256::new();
        hash.update(basename.as_encoded_bytes());
        hash.update([0]);
        hash.update(operation.as_bytes());
        let path = database.with_file_name(format!(".a02-{}.lock", hex::encode(hash.finalize())));
        let file = match File::create_new(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(&path).map_err(failure)?;
                if !meta.is_file() || meta.len() != 0 {
                    return Err(OfflineError::Integrity(
                        "invalid A02 submission lock".into(),
                    ));
                }
                File::options()
                    .read(true)
                    .write(true)
                    .open(&path)
                    .map_err(failure)?
            }
            Err(err) => return Err(failure(err)),
        };
        match file.try_lock() {
            Ok(()) => Ok(Some(Self { lock: file, path })),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(err) => Err(OfflineError::Database(format!(
                "A02 submission lock: {err}"
            ))),
        }
    }

    // Never unlink from Drop. If the transport unwinds or settlement cannot
    // begin, closing the handle leaves an unlocked marker for the next opener.
    // Only a writer holding BEGIN IMMEDIATE may change the marker namespace.
    fn remove_under_write(self, _writer: &Transaction<'_>) {
        if !fs::symlink_metadata(&self.path).is_ok_and(|meta| meta.is_file() && meta.len() == 0) {
            return;
        }
        // A replacement empty file must survive cleanup. An independent open
        // of our marker is blocked precisely until we release our first lock.
        // Other participating openers cannot race us while we own the writer.
        let Ok(probe) = File::options().read(true).write(true).open(&self.path) else {
            return;
        };
        if !matches!(probe.try_lock(), Err(fs::TryLockError::WouldBlock)) {
            return;
        }
        if self.lock.unlock().is_ok() && probe.try_lock().is_ok() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Recover each abandoned submission independently, including pre-lock stores.
/// A concurrent sender may be waiting on a response in another process.
pub(crate) fn recover_interrupted_submissions(tx: &Transaction<'_>) -> Result<(), OfflineError> {
    // Seek by the immutable, unique operation ID. Finish the SELECT before
    // each mutation and retain only one candidate, never its mail payload.
    let mut candidates = tx.prepare(
        "SELECT o.owner_id, o.account_id, o.queue_id, o.operation_id
           FROM a02_outbox_items o
           JOIN mail_owners m ON m.owner_id = o.owner_id AND m.account_id = o.account_id
          WHERE o.state = 'submitting' AND o.operation_id > ?1
          ORDER BY o.operation_id LIMIT 1",
    )?;
    let mut recover = tx.prepare(
        "UPDATE a02_outbox_items
            SET state = 'unconfirmed', last_error = 'interrupted_submission'
          WHERE owner_id = ?1 AND account_id = ?2 AND queue_id = ?3
            AND operation_id = ?4 AND state = 'submitting'",
    )?;
    let mut cursor = String::new();
    while let Some((owner, account, queue, operation)) = candidates
        .query_row([&cursor], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .optional()?
    {
        if let Some(claim) = SubmissionClaim::try_acquire(tx, &operation)? {
            recover.execute(params![owner, account, queue, operation])?;
            claim.remove_under_write(tx);
        }
        cursor = operation;
    }
    Ok(())
}

// ── Errors ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum A02Error {
    #[error("A02 access denied: {0:?}")]
    AccessDenied(A01AccessState),
    #[error("A02 send right revoked or missing")]
    AuthRevoked,
    #[error("A02 item not found")]
    NotFound,
    #[error("A02 invalid outbox state: {current:?}")]
    InvalidState { current: A02OutboxState },
    #[error("A02 invalid input: {0}")]
    InvalidInput(String),
    #[error("A02 draft already has an active queued/submitting/unconfirmed outbox item")]
    DuplicateActiveDraft,
    #[error("A02 returning unconfirmed item to draft requires duplicate acknowledgement")]
    AcknowledgementRequired,
    #[error("A02 transport error: {0}")]
    Transport(String),
    #[error("A02 integrity error: {0}")]
    Integrity(String),
    #[error("A02 database error: {0}")]
    Database(String),
}

impl From<OfflineError> for A02Error {
    fn from(err: OfflineError) -> Self {
        match err {
            OfflineError::Integrity(msg) => Self::Integrity(msg),
            other => Self::Database(other.to_string()),
        }
    }
}

impl From<rusqlite::Error> for A02Error {
    fn from(err: rusqlite::Error) -> Self {
        Self::Database(err.to_string())
    }
}

impl From<serde_json::Error> for A02Error {
    fn from(err: serde_json::Error) -> Self {
        Self::Integrity(format!("JSON error: {err}"))
    }
}

// ── Data types ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum A02OutboxState {
    Queued,
    Submitting,
    Unconfirmed,
    Confirmed,
    Cancelled,
    Rejected,
    ReturnedToDraft,
}

impl A02OutboxState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Submitting => "submitting",
            Self::Unconfirmed => "unconfirmed",
            Self::Confirmed => "confirmed",
            Self::Cancelled => "cancelled",
            Self::Rejected => "rejected",
            Self::ReturnedToDraft => "returned_to_draft",
        }
    }

    fn parse(raw: &str) -> Result<Self, A02Error> {
        match raw {
            "queued" => Ok(Self::Queued),
            "submitting" => Ok(Self::Submitting),
            "unconfirmed" => Ok(Self::Unconfirmed),
            "confirmed" => Ok(Self::Confirmed),
            "cancelled" => Ok(Self::Cancelled),
            "rejected" => Ok(Self::Rejected),
            "returned_to_draft" => Ok(Self::ReturnedToDraft),
            other => Err(A02Error::Integrity(format!(
                "unknown outbox state: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A02Attachment {
    pub attachment_id: String,
    pub filename: String,
    pub content_type: String,
    pub sha256: String,
    pub bytes: Vec<u8>,
}

impl A02Attachment {
    pub fn new(
        attachment_id: impl Into<String>,
        filename: impl Into<String>,
        content_type: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Self {
        let sha256 = sha256_hex(&bytes);
        Self {
            attachment_id: attachment_id.into(),
            filename: filename.into(),
            content_type: content_type.into(),
            sha256,
            bytes,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct A02DraftInput {
    pub draft_id: String,
    pub sender_mailbox_id: String,
    pub to_addrs: Vec<String>,
    pub subject: String,
    pub body_text: String,
    pub attachments: Vec<A02Attachment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A02Draft {
    pub owner_id: String,
    pub account_id: String,
    pub draft_id: String,
    pub sender_mailbox_id: String,
    pub to_addrs: Vec<String>,
    pub subject: String,
    pub body_text: String,
    pub returned_from_operation_id: Option<String>,
    pub revision: i64,
    pub updated_at: i64,
    pub attachments: Vec<A02Attachment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A02OutboxItem {
    pub owner_id: String,
    pub account_id: String,
    pub queue_id: String,
    pub operation_id: String,
    pub source_draft_id: String,
    pub sender_mailbox_id: String,
    pub recipients: Vec<String>,
    pub subject: String,
    pub body_text: String,
    pub attachment_digest: String,
    pub state: A02OutboxState,
    pub last_error: Option<String>,
    pub receipt_id: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub attachments: Vec<A02Attachment>,
}

// ── Transport seam ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportError {
    pub message: String,
}

impl TransportError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct A02SubmitRequest {
    pub owner_id: String,
    pub account_id: String,
    pub queue_id: String,
    pub operation_id: String,
    pub sender_mailbox_id: String,
    pub recipients: Vec<String>,
    pub subject: String,
    pub body_text: String,
    pub attachment_digest: String,
    pub attachments: Vec<A02Attachment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitOutcome {
    Confirmed {
        receipt_id: String,
        attachment_digest: String,
    },
    UnknownLostResponse,
    Rejected {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptLookup {
    Committed {
        receipt_id: String,
        attachment_digest: String,
    },
    Absent,
    AuthDenied,
    Unavailable {
        reason: String,
    },
}

/// Synchronous transport seam injected by tests or a future host adapter.
pub trait A02Transport {
    fn verify_send_auth(
        &self,
        owner_id: &str,
        account_id: &str,
        sender_mailbox_id: &str,
    ) -> Result<bool, TransportError>;

    fn submit(&self, req: &A02SubmitRequest) -> SubmitOutcome;

    fn lookup_receipt(
        &self,
        owner_id: &str,
        account_id: &str,
        sender_mailbox_id: &str,
        operation_id: &str,
    ) -> ReceiptLookup;
}

// ── Helpers ──────────────────────────────────────────────────────────────────

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn update_lp(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// Canonical, length-prefixed, domain-tagged SHA-256 digest over attachments.
/// Covers each attachment's raw SHA-256, filename, content type, and byte length.
pub fn canonical_attachment_digest(attachments: &[A02Attachment]) -> String {
    let mut sorted: Vec<&A02Attachment> = attachments.iter().collect();
    sorted.sort_by(|a, b| {
        (
            a.sha256.as_str(),
            a.filename.as_str(),
            a.content_type.as_str(),
            a.bytes.len(),
            a.attachment_id.as_str(),
        )
            .cmp(&(
                b.sha256.as_str(),
                b.filename.as_str(),
                b.content_type.as_str(),
                b.bytes.len(),
                b.attachment_id.as_str(),
            ))
    });
    let mut hasher = Sha256::new();
    hasher.update(DIGEST_DOMAIN);
    hasher.update((sorted.len() as u64).to_be_bytes());
    for att in sorted {
        update_lp(&mut hasher, att.sha256.as_bytes());
        update_lp(&mut hasher, att.filename.as_bytes());
        update_lp(&mut hasher, att.content_type.as_bytes());
        hasher.update((att.bytes.len() as u64).to_be_bytes());
    }
    hex::encode(hasher.finalize())
}

fn validate_attachment(att: &A02Attachment) -> Result<(), A02Error> {
    if att.attachment_id.trim().is_empty() {
        return Err(A02Error::InvalidInput(
            "attachment_id must not be empty".into(),
        ));
    }
    if att.filename.trim().is_empty() {
        return Err(A02Error::InvalidInput(
            "attachment filename must not be empty".into(),
        ));
    }
    if att.bytes.len() > MAX_ATTACHMENT_BYTES {
        return Err(A02Error::InvalidInput(format!(
            "attachment exceeds maximum size ({MAX_ATTACHMENT_BYTES} bytes)"
        )));
    }
    if !valid_sha(&att.sha256) {
        return Err(A02Error::Integrity(
            "attachment sha256 must be lowercase 64-char hex".into(),
        ));
    }
    if sha256_hex(&att.bytes) != att.sha256 {
        return Err(A02Error::Integrity(format!(
            "attachment sha256 mismatch for '{}'",
            att.attachment_id
        )));
    }
    Ok(())
}

fn assert_single_change(changed: usize, context: &str) -> Result<(), A02Error> {
    if changed != 1 {
        return Err(A02Error::Integrity(format!(
            "expected exactly 1 row updated for {context}, got {changed}"
        )));
    }
    Ok(())
}

// A concurrent lookup can settle this operation while we are in transport.
// Accept only an exact receipt replay.
fn verify_confirmation(
    settled: A02OutboxItem,
    receipt_id: &str,
    attachment_digest: &str,
) -> Result<A02OutboxItem, A02Error> {
    if settled.state != A02OutboxState::Confirmed
        || settled.receipt_id.as_deref() != Some(receipt_id)
        || settled.attachment_digest != attachment_digest
    {
        return Err(A02Error::Integrity("conflicting receipt".into()));
    }
    Ok(settled)
}

fn check_access(
    conn: &Connection,
    owner_id: &str,
    account_id: &str,
    now_ms: i64,
) -> Result<(), A02Error> {
    let state = evaluate_access(conn, owner_id, account_id, true, now_ms)?;
    if state != A01AccessState::Allowed {
        return Err(A02Error::AccessDenied(state));
    }
    Ok(())
}

fn has_send_right(
    conn: &Connection,
    owner_id: &str,
    account_id: &str,
    sender_mailbox_id: &str,
) -> Result<bool, A02Error> {
    let right: Option<i64> = conn
        .query_row(
            "SELECT can_send FROM a02_send_rights
              WHERE owner_id = ?1 AND account_id = ?2 AND sender_mailbox_id = ?3",
            params![owner_id, account_id, sender_mailbox_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(right == Some(1))
}

fn persist_revoked_send_right(
    conn: &Connection,
    owner_id: &str,
    account_id: &str,
    sender_mailbox_id: &str,
    now_ms: i64,
) -> Result<(), A02Error> {
    conn.execute(
        "INSERT INTO a02_send_rights
           (owner_id, account_id, sender_mailbox_id, can_send, updated_at)
         VALUES (?1, ?2, ?3, 0, ?4)
         ON CONFLICT(owner_id, account_id, sender_mailbox_id) DO UPDATE SET
           can_send = 0,
           updated_at = MAX(a02_send_rights.updated_at, excluded.updated_at)",
        params![owner_id, account_id, sender_mailbox_id, now_ms],
    )?;
    Ok(())
}

fn load_draft_attachments(
    conn: &Connection,
    owner_id: &str,
    account_id: &str,
    draft_id: &str,
) -> Result<Vec<A02Attachment>, A02Error> {
    let mut stmt = conn.prepare(
        "SELECT attachment_id, filename, content_type, sha256, size_bytes, bytes
           FROM a02_draft_attachments
          WHERE owner_id = ?1 AND account_id = ?2 AND draft_id = ?3
          ORDER BY attachment_id ASC",
    )?;
    let rows = stmt.query_map(params![owner_id, account_id, draft_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, Vec<u8>>(5)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (attachment_id, filename, content_type, sha256, size_bytes, bytes) = row?;
        if usize::try_from(size_bytes) != Ok(bytes.len()) {
            return Err(A02Error::Integrity(format!(
                "draft attachment size mismatch for '{attachment_id}'"
            )));
        }
        let att = A02Attachment {
            attachment_id,
            filename,
            content_type,
            sha256,
            bytes,
        };
        validate_attachment(&att)?;
        out.push(att);
    }
    Ok(out)
}

fn load_outbox_attachments(
    conn: &Connection,
    owner_id: &str,
    account_id: &str,
    queue_id: &str,
) -> Result<Vec<A02Attachment>, A02Error> {
    let mut stmt = conn.prepare(
        "SELECT attachment_id, filename, content_type, sha256, size_bytes, bytes
           FROM a02_outbox_attachments
          WHERE owner_id = ?1 AND account_id = ?2 AND queue_id = ?3
          ORDER BY attachment_id ASC",
    )?;
    let rows = stmt.query_map(params![owner_id, account_id, queue_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, Vec<u8>>(5)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (attachment_id, filename, content_type, sha256, size_bytes, bytes) = row?;
        if usize::try_from(size_bytes) != Ok(bytes.len()) {
            return Err(A02Error::Integrity(format!(
                "outbox attachment size mismatch for '{attachment_id}'"
            )));
        }
        let att = A02Attachment {
            attachment_id,
            filename,
            content_type,
            sha256,
            bytes,
        };
        validate_attachment(&att)?;
        out.push(att);
    }
    Ok(out)
}

fn insert_draft_attachments(
    tx: &Transaction<'_>,
    owner_id: &str,
    account_id: &str,
    draft_id: &str,
    attachments: &[A02Attachment],
) -> Result<(), A02Error> {
    for att in attachments {
        validate_attachment(att)?;
        tx.execute(
            "INSERT INTO a02_draft_attachments
               (owner_id, account_id, draft_id, attachment_id, filename,
                content_type, sha256, size_bytes, bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                owner_id,
                account_id,
                draft_id,
                att.attachment_id,
                att.filename,
                att.content_type,
                att.sha256,
                att.bytes.len() as i64,
                att.bytes,
            ],
        )?;
    }
    Ok(())
}

fn insert_outbox_attachments(
    tx: &Transaction<'_>,
    owner_id: &str,
    account_id: &str,
    queue_id: &str,
    attachments: &[A02Attachment],
) -> Result<(), A02Error> {
    for att in attachments {
        validate_attachment(att)?;
        tx.execute(
            "INSERT INTO a02_outbox_attachments
               (owner_id, account_id, queue_id, attachment_id, filename,
                content_type, sha256, size_bytes, bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                owner_id,
                account_id,
                queue_id,
                att.attachment_id,
                att.filename,
                att.content_type,
                att.sha256,
                att.bytes.len() as i64,
                att.bytes,
            ],
        )?;
    }
    Ok(())
}

type DraftRow = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    i64,
    i64,
);

fn read_draft(
    conn: &Connection,
    owner_id: &str,
    account_id: &str,
    draft_id: &str,
) -> Result<Option<A02Draft>, A02Error> {
    let row: Option<DraftRow> = conn
        .query_row(
            "SELECT draft_id, sender_mailbox_id, to_addrs, subject, body_text,
                    returned_from_operation_id, revision, updated_at
               FROM a02_drafts
              WHERE owner_id = ?1 AND account_id = ?2 AND draft_id = ?3",
            params![owner_id, account_id, draft_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .optional()?;
    let Some((
        draft_id,
        sender_mailbox_id,
        to_addrs_json,
        subject,
        body_text,
        returned_from_operation_id,
        revision,
        updated_at,
    )) = row
    else {
        return Ok(None);
    };
    let to_addrs: Vec<String> = serde_json::from_str(&to_addrs_json)?;
    let attachments = load_draft_attachments(conn, owner_id, account_id, &draft_id)?;
    Ok(Some(A02Draft {
        owner_id: owner_id.to_string(),
        account_id: account_id.to_string(),
        draft_id,
        sender_mailbox_id,
        to_addrs,
        subject,
        body_text,
        returned_from_operation_id,
        revision,
        updated_at,
        attachments,
    }))
}

type OutboxRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    i64,
    i64,
);

fn read_outbox_item(
    conn: &Connection,
    owner_id: &str,
    account_id: &str,
    queue_id: &str,
) -> Result<Option<A02OutboxItem>, A02Error> {
    let row: Option<OutboxRow> = conn
        .query_row(
            "SELECT queue_id, operation_id, source_draft_id, sender_mailbox_id,
                    recipients_json, subject, body_text, attachment_digest, state,
                    last_error, receipt_id, created_at, updated_at
               FROM a02_outbox_items
              WHERE owner_id = ?1 AND account_id = ?2 AND queue_id = ?3",
            params![owner_id, account_id, queue_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                    r.get(12)?,
                ))
            },
        )
        .optional()?;
    let Some((
        queue_id,
        operation_id,
        source_draft_id,
        sender_mailbox_id,
        recipients_json,
        subject,
        body_text,
        attachment_digest,
        raw_state,
        last_error,
        receipt_id,
        created_at,
        updated_at,
    )) = row
    else {
        return Ok(None);
    };
    let state = A02OutboxState::parse(&raw_state)?;
    let recipients: Vec<String> = serde_json::from_str(&recipients_json)?;
    let attachments = load_outbox_attachments(conn, owner_id, account_id, &queue_id)?;
    let computed_digest = canonical_attachment_digest(&attachments);
    if computed_digest != attachment_digest {
        return Err(A02Error::Integrity(format!(
            "outbox attachment digest mismatch for '{queue_id}'"
        )));
    }
    Ok(Some(A02OutboxItem {
        owner_id: owner_id.to_string(),
        account_id: account_id.to_string(),
        queue_id,
        operation_id,
        source_draft_id,
        sender_mailbox_id,
        recipients,
        subject,
        body_text,
        attachment_digest,
        state,
        last_error,
        receipt_id,
        created_at,
        updated_at,
        attachments,
    }))
}

fn validate_recipients(recipients: &[String]) -> Result<(), A02Error> {
    if recipients.is_empty() || recipients.iter().any(|r| r.trim().is_empty()) {
        return Err(A02Error::InvalidInput(
            "at least one non-empty recipient is required".into(),
        ));
    }
    Ok(())
}

// ── OfflineCore write helper (send rights) ───────────────────────────────────

impl OfflineCore {
    pub(crate) fn invalidate_a02(&self, owner: Option<&str>) {
        if let Ok(mut active) = self.a02_owner.lock() {
            if owner.is_none() || active.as_deref() == owner {
                *active = None;
            }
        }
    }

    /// Persist a send-right observation using revocation-wins monotonic fencing.
    /// At equal `updated_at`, `can_send = false` (0) always wins over `true` (1).
    pub fn a02_set_send_right(
        &self,
        owner_id: &str,
        account_id: &str,
        sender_mailbox_id: &str,
        can_send: bool,
        updated_at: i64,
    ) -> Result<(), OfflineError> {
        if sender_mailbox_id.trim().is_empty() {
            return Err(OfflineError::Database(
                "A02 sender_mailbox_id must not be empty".into(),
            ));
        }
        self.a01_with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            ensure_owner_account(&tx, owner_id, account_id)?;
            tx.execute(
                "INSERT INTO a02_send_rights
                   (owner_id, account_id, sender_mailbox_id, can_send, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(owner_id, account_id, sender_mailbox_id) DO UPDATE SET
                   can_send = CASE
                     WHEN excluded.updated_at > a02_send_rights.updated_at THEN excluded.can_send
                     WHEN excluded.updated_at = a02_send_rights.updated_at
                       THEN MIN(a02_send_rights.can_send, excluded.can_send)
                     ELSE a02_send_rights.can_send
                   END,
                   updated_at = MAX(a02_send_rights.updated_at, excluded.updated_at)",
                params![
                    owner_id,
                    account_id,
                    sender_mailbox_id,
                    i64::from(can_send),
                    updated_at
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
    }
}

// ── Session ──────────────────────────────────────────────────────────────────

/// Owner/account-scoped A02 draft & outbox session.
///
/// Mirrors `A01Session`: starts locked on cold start, resets to locked on
/// `switch_account`, and re-evaluates `a01::evaluate_access` on every call.
/// Transport calls (`verify_send_auth`, `submit`, `lookup_receipt`) run with
/// NO database lock held.
pub struct A02Session {
    core: Arc<OfflineCore>,
    owner_id: String,
    account_id: String,
    // Concurrent editors share one owner lifetime. Switching away and back
    // must never revive a handle that was waiting on a network response.
    lifetime: Option<Arc<str>>,
    denied_state: Option<A01AccessState>,
}

impl A02Session {
    pub fn open(
        core: Arc<OfflineCore>,
        owner_id: impl Into<String>,
        account_id: impl Into<String>,
    ) -> Self {
        Self {
            core,
            owner_id: owner_id.into(),
            account_id: account_id.into(),
            lifetime: None,
            denied_state: None,
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked_guard().is_ok()
    }

    // Acquire after the store lock. Never carry this guard across transport calls.
    fn unlocked_guard(&self) -> Result<std::sync::MutexGuard<'_, Option<Arc<str>>>, A02Error> {
        let denied = || A02Error::AccessDenied(self.denied_state.unwrap_or(A01AccessState::Locked));
        let token = self.lifetime.as_ref().ok_or_else(denied)?;
        let active = self.core.a02_owner.lock().map_err(|_| denied())?;
        if active.as_ref().is_some_and(|id| Arc::ptr_eq(id, token)) {
            Ok(active)
        } else {
            Err(denied())
        }
    }

    pub fn lock(&mut self) {
        if let (Some(token), Ok(mut active)) = (self.lifetime.take(), self.core.a02_owner.lock()) {
            if active.as_ref().is_some_and(|id| Arc::ptr_eq(id, &token)) {
                *active = None;
            }
        }
        self.denied_state = None;
    }

    pub fn switch_account(&mut self, owner_id: impl Into<String>, account_id: impl Into<String>) {
        self.lock();
        self.owner_id = owner_id.into();
        self.account_id = account_id.into();
    }

    pub fn unlock(&mut self, now_ms: i64) -> Result<A01AccessState, OfflineError> {
        self.lifetime = None;
        let (state, lifetime) = self.core.a01_with_conn(|conn| {
            let mut active = self
                .core
                .a02_owner
                .lock()
                .map_err(|_| OfflineError::Database("outbox lock poisoned".into()))?;
            let previous = active.take();
            let tx = conn.unchecked_transaction()?;
            let state = evaluate_access(&tx, &self.owner_id, &self.account_id, true, now_ms)?;
            tx.commit()?;
            if state == A01AccessState::Allowed {
                *active = Some(
                    previous
                        .filter(|id| id.as_ref() == self.owner_id)
                        .unwrap_or_else(|| Arc::from(self.owner_id.as_str())),
                );
            }
            Ok((state, active.clone()))
        })?;
        self.lifetime = lifetime;
        self.denied_state = (state != A01AccessState::Allowed).then_some(state);
        Ok(state)
    }

    fn require_unlocked(&self) -> Result<(), A02Error> {
        self.unlocked_guard().map(drop)
    }

    fn with_conn<T>(
        &self,
        run: impl FnOnce(&Connection) -> Result<T, A02Error>,
    ) -> Result<T, A02Error> {
        self.with_store(|conn| {
            // Serialize the whole protected operation, including commit, with retirement.
            let _active = self.unlocked_guard()?;
            run(conn)
        })
    }

    // The core lock cannot exclude other WAL writers. Read the license,
    // parent rows and attachments from the same committed revision.
    fn with_snapshot<T>(
        &self,
        now_ms: i64,
        read: impl FnOnce(&Connection) -> Result<T, A02Error>,
    ) -> Result<T, A02Error> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            check_access(&tx, &self.owner_id, &self.account_id, now_ms)?;
            let result = read(&tx)?;
            tx.commit()?;
            Ok(result)
        })
    }

    // An owner can be wiped and re-enrolled while the transport runs. Even
    // identical queue IDs and attachments cannot transfer a receipt or claim.
    fn operation_tx<'a>(
        &self,
        conn: &'a Connection,
        queue_id: &str,
        operation_id: &str,
    ) -> Result<Transaction<'a>, A02Error> {
        let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        let matches: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM a02_outbox_items
              WHERE owner_id = ?1 AND account_id = ?2 AND queue_id = ?3 AND operation_id = ?4)",
            params![self.owner_id, self.account_id, queue_id, operation_id],
            |row| row.get(0),
        )?;
        if !matches {
            return Err(A02Error::NotFound);
        }
        Ok(tx)
    }

    fn authorized_operation_tx<'a>(
        &self,
        conn: &'a Connection,
        queue_id: &str,
        operation_id: &str,
        now_ms: i64,
        sender: &str,
    ) -> Result<Transaction<'a>, A02Error> {
        let tx = self.operation_tx(conn, queue_id, operation_id)?;
        check_access(&tx, &self.owner_id, &self.account_id, now_ms)?;
        if !has_send_right(&tx, &self.owner_id, &self.account_id, sender)? {
            return Err(A02Error::AuthRevoked);
        }
        Ok(tx)
    }

    fn recheck_before_lookup(
        &self,
        queue_id: &str,
        operation_id: &str,
        now_ms: i64,
        sender: &str,
    ) -> Result<(), A02Error> {
        self.with_conn(|conn| {
            self.authorized_operation_tx(conn, queue_id, operation_id, now_ms, sender)?
                .commit()?;
            Ok(())
        })
    }

    // Settlement is already durable. Recheck identity, access and all item
    // data in one snapshot, even if another core has reused the queue ID.
    fn read_settlement(
        &self,
        conn: &Connection,
        queue_id: &str,
        operation_id: &str,
        now_ms: i64,
        sender: &str,
    ) -> Result<A02OutboxItem, A02Error> {
        let _active = self.unlocked_guard()?;
        let tx = self.authorized_operation_tx(conn, queue_id, operation_id, now_ms, sender)?;
        let item = read_outbox_item(&tx, &self.owner_id, &self.account_id, queue_id)?
            .ok_or(A02Error::NotFound)?;
        tx.commit()?;
        Ok(item)
    }

    fn with_store<T>(
        &self,
        run: impl FnOnce(&Connection) -> Result<T, A02Error>,
    ) -> Result<T, A02Error> {
        let stores = self
            .core
            .stores
            .lock()
            .map_err(|_| A02Error::Database("lock poisoned".into()))?;
        let (conn, _) = stores
            .get(MAIL_APP_KEY)
            .ok_or_else(|| A02Error::Database("store 'mail' not open".into()))?;
        run(conn)
    }

    // ── Drafts (completely isolated from outbox) ─────────────────────────────

    pub fn save_draft(&self, input: &A02DraftInput, now_ms: i64) -> Result<A02Draft, A02Error> {
        self.require_unlocked()?;
        if input.draft_id.trim().is_empty() {
            return Err(A02Error::InvalidInput("draft_id must not be empty".into()));
        }
        let to_addrs_json = serde_json::to_string(&input.to_addrs)?;
        self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            check_access(&tx, &self.owner_id, &self.account_id, now_ms)?;
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM a02_drafts
                  WHERE owner_id = ?1 AND account_id = ?2 AND draft_id = ?3)",
                params![self.owner_id, self.account_id, input.draft_id],
                |r| r.get(0),
            )?;
            if exists {
                return Err(A02Error::InvalidInput(format!(
                    "draft '{}' already exists",
                    input.draft_id
                )));
            }
            tx.execute(
                "INSERT INTO a02_drafts
                   (owner_id, account_id, draft_id, sender_mailbox_id, to_addrs,
                    subject, body_text, returned_from_operation_id, revision, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 1, ?8)",
                params![
                    self.owner_id,
                    self.account_id,
                    input.draft_id,
                    input.sender_mailbox_id,
                    to_addrs_json,
                    input.subject,
                    input.body_text,
                    now_ms,
                ],
            )?;
            insert_draft_attachments(
                &tx,
                &self.owner_id,
                &self.account_id,
                &input.draft_id,
                &input.attachments,
            )?;
            let draft = read_draft(&tx, &self.owner_id, &self.account_id, &input.draft_id)?
                .ok_or(A02Error::NotFound)?;
            tx.commit()?;
            Ok(draft)
        })
    }

    pub fn get_draft(&self, draft_id: &str, now_ms: i64) -> Result<Option<A02Draft>, A02Error> {
        self.with_snapshot(now_ms, |conn| {
            read_draft(conn, &self.owner_id, &self.account_id, draft_id)
        })
    }

    pub fn list_drafts(&self, now_ms: i64) -> Result<Vec<A02Draft>, A02Error> {
        self.with_snapshot(now_ms, |conn| {
            let mut stmt = conn.prepare(
                "SELECT draft_id FROM a02_drafts
                  WHERE owner_id = ?1 AND account_id = ?2
                  ORDER BY updated_at DESC, draft_id ASC",
            )?;
            let ids = stmt
                .query_map(params![self.owner_id, self.account_id], |r| {
                    r.get::<_, String>(0)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut out = Vec::with_capacity(ids.len());
            for id in ids {
                if let Some(draft) = read_draft(conn, &self.owner_id, &self.account_id, &id)? {
                    out.push(draft);
                }
            }
            Ok(out)
        })
    }

    pub fn update_draft(
        &self,
        draft_id: &str,
        input: &A02DraftInput,
        now_ms: i64,
    ) -> Result<A02Draft, A02Error> {
        self.require_unlocked()?;
        if draft_id != input.draft_id {
            return Err(A02Error::InvalidInput("draft_id mismatch".into()));
        }
        let to_addrs_json = serde_json::to_string(&input.to_addrs)?;
        self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            check_access(&tx, &self.owner_id, &self.account_id, now_ms)?;
            let changed = tx.execute(
                "UPDATE a02_drafts
                    SET sender_mailbox_id = ?1,
                        to_addrs = ?2,
                        subject = ?3,
                        body_text = ?4,
                        revision = revision + 1,
                        updated_at = ?5
                  WHERE owner_id = ?6 AND account_id = ?7 AND draft_id = ?8",
                params![
                    input.sender_mailbox_id,
                    to_addrs_json,
                    input.subject,
                    input.body_text,
                    now_ms,
                    self.owner_id,
                    self.account_id,
                    draft_id,
                ],
            )?;
            if changed == 0 {
                return Err(A02Error::NotFound);
            }
            assert_single_change(changed, "update_draft")?;
            tx.execute(
                "DELETE FROM a02_draft_attachments
                  WHERE owner_id = ?1 AND account_id = ?2 AND draft_id = ?3",
                params![self.owner_id, self.account_id, draft_id],
            )?;
            insert_draft_attachments(
                &tx,
                &self.owner_id,
                &self.account_id,
                draft_id,
                &input.attachments,
            )?;
            let draft = read_draft(&tx, &self.owner_id, &self.account_id, draft_id)?
                .ok_or(A02Error::NotFound)?;
            tx.commit()?;
            Ok(draft)
        })
    }

    pub fn delete_draft(&self, draft_id: &str, now_ms: i64) -> Result<(), A02Error> {
        self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            check_access(&tx, &self.owner_id, &self.account_id, now_ms)?;
            let changed = tx.execute(
                "DELETE FROM a02_drafts
                  WHERE owner_id = ?1 AND account_id = ?2 AND draft_id = ?3",
                params![self.owner_id, self.account_id, draft_id],
            )?;
            if changed == 0 {
                return Err(A02Error::NotFound);
            }
            assert_single_change(changed, "delete_draft")?;
            tx.commit()?;
            Ok(())
        })
    }

    // ── Outbox inspection ────────────────────────────────────────────────────

    pub fn list_outbox(&self, now_ms: i64) -> Result<Vec<A02OutboxItem>, A02Error> {
        self.with_snapshot(now_ms, |conn| {
            let mut stmt = conn.prepare(
                "SELECT queue_id FROM a02_outbox_items
                  WHERE owner_id = ?1 AND account_id = ?2
                  ORDER BY created_at DESC, queue_id ASC",
            )?;
            let ids = stmt
                .query_map(params![self.owner_id, self.account_id], |r| {
                    r.get::<_, String>(0)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut out = Vec::with_capacity(ids.len());
            for id in ids {
                if let Some(item) = read_outbox_item(conn, &self.owner_id, &self.account_id, &id)? {
                    out.push(item);
                }
            }
            Ok(out)
        })
    }

    pub fn get_outbox(
        &self,
        queue_id: &str,
        now_ms: i64,
    ) -> Result<Option<A02OutboxItem>, A02Error> {
        self.with_snapshot(now_ms, |conn| {
            read_outbox_item(conn, &self.owner_id, &self.account_id, queue_id)
        })
    }

    // ── Outbox state machine ─────────────────────────────────────────────────

    pub fn queue_send(
        &self,
        draft_id: &str,
        queue_id: &str,
        now_ms: i64,
    ) -> Result<A02OutboxItem, A02Error> {
        self.require_unlocked()?;
        if draft_id.trim().is_empty() || queue_id.trim().is_empty() {
            return Err(A02Error::InvalidInput(
                "draft_id and queue_id must not be empty".into(),
            ));
        }
        self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            check_access(&tx, &self.owner_id, &self.account_id, now_ms)?;
            let draft = read_draft(&tx, &self.owner_id, &self.account_id, draft_id)?
                .ok_or(A02Error::NotFound)?;
            if draft.sender_mailbox_id.trim().is_empty() {
                return Err(A02Error::InvalidInput(
                    "sender_mailbox_id must not be empty".into(),
                ));
            }
            validate_recipients(&draft.to_addrs)?;
            if !has_send_right(
                &tx,
                &self.owner_id,
                &self.account_id,
                &draft.sender_mailbox_id,
            )? {
                return Err(A02Error::AuthRevoked);
            }
            let active_dup: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM a02_outbox_items
                  WHERE owner_id = ?1 AND account_id = ?2 AND source_draft_id = ?3
                    AND state IN ('queued','submitting','unconfirmed'))",
                params![self.owner_id, self.account_id, draft_id],
                |r| r.get(0),
            )?;
            if active_dup {
                return Err(A02Error::DuplicateActiveDraft);
            }
            let attachment_digest = canonical_attachment_digest(&draft.attachments);
            let operation_id = Uuid::new_v4().to_string();
            let recipients_json = serde_json::to_string(&draft.to_addrs)?;
            tx.execute(
                "INSERT INTO a02_outbox_items
                   (owner_id, account_id, queue_id, operation_id, source_draft_id,
                    sender_mailbox_id, recipients_json, subject, body_text,
                    attachment_digest, state, last_error, receipt_id, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'queued', NULL, NULL, ?11, ?11)",
                params![
                    self.owner_id,
                    self.account_id,
                    queue_id,
                    operation_id,
                    draft_id,
                    draft.sender_mailbox_id,
                    recipients_json,
                    draft.subject,
                    draft.body_text,
                    attachment_digest,
                    now_ms,
                ],
            )?;
            insert_outbox_attachments(
                &tx,
                &self.owner_id,
                &self.account_id,
                queue_id,
                &draft.attachments,
            )?;
            let item = read_outbox_item(&tx, &self.owner_id, &self.account_id, queue_id)?
                .ok_or(A02Error::NotFound)?;
            tx.commit()?;
            Ok(item)
        })
    }

    /// Cancel a `queued` item. Explicitly permitted even when send rights are
    /// revoked (`can_send == 0`), because cancellation prevents sending.
    pub fn cancel_queued(&self, queue_id: &str, now_ms: i64) -> Result<A02OutboxItem, A02Error> {
        self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            check_access(&tx, &self.owner_id, &self.account_id, now_ms)?;
            let current: Option<String> = tx
                .query_row(
                    "SELECT state FROM a02_outbox_items
                      WHERE owner_id = ?1 AND account_id = ?2 AND queue_id = ?3",
                    params![self.owner_id, self.account_id, queue_id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(raw_state) = current else {
                return Err(A02Error::NotFound);
            };
            let state = A02OutboxState::parse(&raw_state)?;
            if state != A02OutboxState::Queued {
                return Err(A02Error::InvalidState { current: state });
            }
            let changed = tx.execute(
                "UPDATE a02_outbox_items
                    SET state = 'cancelled', updated_at = MAX(updated_at, ?1)
                  WHERE owner_id = ?2 AND account_id = ?3 AND queue_id = ?4
                    AND state = 'queued'",
                params![now_ms, self.owner_id, self.account_id, queue_id],
            )?;
            assert_single_change(changed, "cancel_queued")?;
            let item = read_outbox_item(&tx, &self.owner_id, &self.account_id, queue_id)?
                .ok_or(A02Error::NotFound)?;
            tx.commit()?;
            Ok(item)
        })
    }

    /// Attempt to send a `queued` outbox item. Releases the DB lock around
    /// `transport.verify_send_auth`, `transport.lookup_receipt`, and
    /// `transport.submit`. Checks `lookup_receipt` before `submit` so an
    /// already-committed server receipt settles without double-sending, and
    /// re-checks `evaluate_access` after persisting settlement before returning
    /// protected item data.
    pub fn attempt_send_queued(
        &self,
        queue_id: &str,
        transport: &dyn A02Transport,
        now_ms: i64,
    ) -> Result<A02OutboxItem, A02Error> {
        // Step 1: Under DB lock, verify access, send right, ownership, and state.
        let (sender_mailbox_id, operation_id, expected_digest) =
            self.with_snapshot(now_ms, |conn| {
                let row: Option<(String, String, String, String)> = conn
                    .query_row(
                        "SELECT state, sender_mailbox_id, operation_id, attachment_digest
                       FROM a02_outbox_items
                      WHERE owner_id = ?1 AND account_id = ?2 AND queue_id = ?3",
                        params![self.owner_id, self.account_id, queue_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()?;
                let Some((raw_state, sender_mailbox_id, operation_id, attachment_digest)) = row
                else {
                    return Err(A02Error::NotFound);
                };
                let state = A02OutboxState::parse(&raw_state)?;
                if state != A02OutboxState::Queued {
                    return Err(A02Error::InvalidState { current: state });
                }
                if !has_send_right(conn, &self.owner_id, &self.account_id, &sender_mailbox_id)? {
                    return Err(A02Error::AuthRevoked);
                }
                Ok((sender_mailbox_id, operation_id, attachment_digest))
            })?;

        // An authoritative denial outlives the editor, but not the operation.
        let revoke = || {
            self.with_store(|conn| {
                let tx = self.operation_tx(conn, queue_id, &operation_id)?;
                persist_revoked_send_right(
                    &tx,
                    &self.owner_id,
                    &self.account_id,
                    &sender_mailbox_id,
                    now_ms,
                )?;
                let _ = tx.execute(
                    "UPDATE a02_outbox_items
                        SET state = 'rejected', last_error = 'auth_revoked', updated_at = MAX(updated_at, ?1)
                      WHERE owner_id = ?2 AND account_id = ?3 AND queue_id = ?4
                        AND state = 'queued'",
                    params![now_ms, self.owner_id, self.account_id, queue_id],
                )?;
                tx.commit()?;
                Ok(())
            })?;
            Err(A02Error::AuthRevoked)
        };

        // Step 2: No DB lock held — live send-auth verification.
        match transport.verify_send_auth(&self.owner_id, &self.account_id, &sender_mailbox_id) {
            Ok(true) => {}
            Ok(false) => return revoke(),
            Err(err) => return Err(A02Error::Transport(err.message)),
        }

        self.recheck_before_lookup(queue_id, &operation_id, now_ms, &sender_mailbox_id)?;
        // Step 2.5: No DB lock held — pre-submit receipt lookup prevents double-sends.
        match transport.lookup_receipt(
            &self.owner_id,
            &self.account_id,
            &sender_mailbox_id,
            &operation_id,
        ) {
            ReceiptLookup::Committed {
                receipt_id,
                attachment_digest,
            } => {
                return self.with_store(|conn| {
                    let tx = self.operation_tx(conn, queue_id, &operation_id)?;
                    if !receipt_id.trim().is_empty() && attachment_digest == expected_digest {
                        // Another attempt may still be waiting for its response.
                        let changed = tx.execute(
                            "UPDATE a02_outbox_items
                                SET state = 'confirmed',
                                    receipt_id = ?1,
                                    last_error = NULL,
                                    updated_at = MAX(updated_at, ?2)
                              WHERE owner_id = ?3 AND account_id = ?4 AND queue_id = ?5
                                AND state IN ('queued', 'submitting', 'unconfirmed',
                                              'returned_to_draft')",
                            params![receipt_id, now_ms, self.owner_id, self.account_id, queue_id],
                        )?;
                        if changed != 0 {
                            assert_single_change(
                                changed,
                                "attempt_send_queued pre-submit confirm",
                            )?;
                        }
                        tx.commit()?;
                        let settled = self.read_settlement(
                            conn,
                            queue_id,
                            &operation_id,
                            now_ms,
                            &sender_mailbox_id,
                        )?;
                        verify_confirmation(settled, &receipt_id, &attachment_digest)
                    } else {
                        let changed = tx.execute(
                            "UPDATE a02_outbox_items
                                SET state = 'unconfirmed',
                                    last_error = 'receipt_integrity_mismatch',
                                    updated_at = MAX(updated_at, ?1)
                              WHERE owner_id = ?2 AND account_id = ?3 AND queue_id = ?4
                                AND state = 'queued'",
                            params![now_ms, self.owner_id, self.account_id, queue_id],
                        )?;
                        assert_single_change(
                            changed,
                            "attempt_send_queued pre-submit integrity mismatch",
                        )?;
                        tx.commit()?;
                        Err(A02Error::Integrity(
                            "pre-submit receipt integrity mismatch".into(),
                        ))
                    }
                });
            }
            ReceiptLookup::AuthDenied => return revoke(),
            ReceiptLookup::Unavailable { reason } => {
                return Err(A02Error::Transport(reason));
            }
            ReceiptLookup::Absent => {}
        }

        // Step 3: Under DB lock (IMMEDIATE), re-check gates & digest and mark submitting.
        let (req, claim) = self.with_conn(|conn| {
            let tx = self.operation_tx(conn, queue_id, &operation_id)?;
            check_access(&tx, &self.owner_id, &self.account_id, now_ms)?;
            let item = read_outbox_item(&tx, &self.owner_id, &self.account_id, queue_id)?
                .ok_or(A02Error::NotFound)?;
            if item.state != A02OutboxState::Queued {
                return Err(A02Error::InvalidState {
                    current: item.state,
                });
            }
            if !has_send_right(
                &tx,
                &self.owner_id,
                &self.account_id,
                &item.sender_mailbox_id,
            )? {
                return Err(A02Error::AuthRevoked);
            }
            let changed = tx.execute(
                "UPDATE a02_outbox_items
                    SET state = 'submitting', updated_at = MAX(updated_at, ?1)
                  WHERE owner_id = ?2 AND account_id = ?3 AND queue_id = ?4
                    AND operation_id = ?5 AND state = 'queued'",
                params![
                    now_ms,
                    self.owner_id,
                    self.account_id,
                    queue_id,
                    operation_id
                ],
            )?;
            assert_single_change(changed, "attempt_send_queued mark submitting")?;
            let claim = SubmissionClaim::try_acquire(&tx, &operation_id)?
                .ok_or_else(|| A02Error::Integrity("submission already claimed".into()))?;
            tx.commit()?;
            let request = A02SubmitRequest {
                owner_id: item.owner_id,
                account_id: item.account_id,
                queue_id: item.queue_id,
                operation_id: item.operation_id,
                sender_mailbox_id: item.sender_mailbox_id,
                recipients: item.recipients,
                subject: item.subject,
                body_text: item.body_text,
                attachment_digest: item.attachment_digest,
                attachments: item.attachments,
            };
            Ok((request, claim))
        })?;

        // Step 4: Only the operation marker survives through submission.
        // Other cores can open, read, write and send independently.
        let outcome = transport.submit(&req);

        // Step 5: Persist settlement strictly from `submitting`, commit, then
        // re-check access BEFORE reading/returning protected item data.
        self.with_store(|conn| {
            let tx = self.operation_tx(conn, queue_id, &operation_id)?;
            let already_confirmed: bool = tx.query_row(
                "SELECT state = 'confirmed' FROM a02_outbox_items
                  WHERE owner_id = ?1 AND account_id = ?2 AND queue_id = ?3 AND operation_id = ?4",
                params![self.owner_id, self.account_id, queue_id, operation_id],
                |row| row.get(0),
            )?;
            if already_confirmed {
                claim.remove_under_write(&tx);
                tx.commit()?;
                let settled = self.read_settlement(
                    conn,
                    queue_id,
                    &operation_id,
                    now_ms,
                    &sender_mailbox_id,
                )?;
                return match outcome {
                    SubmitOutcome::Confirmed {
                        receipt_id,
                        attachment_digest,
                    } => verify_confirmation(settled, &receipt_id, &attachment_digest),
                    SubmitOutcome::UnknownLostResponse => Ok(settled),
                    SubmitOutcome::Rejected { .. } => {
                        Err(A02Error::Integrity("rejection after confirmation".into()))
                    }
                };
            }
            match outcome {
                SubmitOutcome::Confirmed {
                    receipt_id,
                    attachment_digest,
                } => {
                    if !receipt_id.trim().is_empty() && attachment_digest == req.attachment_digest {
                        let changed = tx.execute(
                            "UPDATE a02_outbox_items
                                SET state = 'confirmed',
                                    receipt_id = ?1,
                                    last_error = NULL,
                                    updated_at = MAX(updated_at, ?2)
                              WHERE owner_id = ?3 AND account_id = ?4 AND queue_id = ?5
                                AND state = 'submitting'",
                            params![receipt_id, now_ms, self.owner_id, self.account_id, queue_id],
                        )?;
                        assert_single_change(changed, "attempt_send_queued confirm")?;
                    } else {
                        let changed = tx.execute(
                            "UPDATE a02_outbox_items
                                SET state = 'unconfirmed',
                                    last_error = 'receipt_integrity_mismatch',
                                    updated_at = MAX(updated_at, ?1)
                              WHERE owner_id = ?2 AND account_id = ?3 AND queue_id = ?4
                                AND state = 'submitting'",
                            params![now_ms, self.owner_id, self.account_id, queue_id],
                        )?;
                        assert_single_change(changed, "attempt_send_queued integrity mismatch")?;
                        claim.remove_under_write(&tx);
                        tx.commit()?;
                        return Err(A02Error::Integrity(
                            "submit receipt integrity mismatch".into(),
                        ));
                    }
                }
                SubmitOutcome::UnknownLostResponse => {
                    let changed = tx.execute(
                        "UPDATE a02_outbox_items
                            SET state = 'unconfirmed',
                                last_error = 'lost_response',
                                updated_at = MAX(updated_at, ?1)
                          WHERE owner_id = ?2 AND account_id = ?3 AND queue_id = ?4
                            AND state = 'submitting'",
                        params![now_ms, self.owner_id, self.account_id, queue_id],
                    )?;
                    assert_single_change(changed, "attempt_send_queued lost_response")?;
                }
                SubmitOutcome::Rejected { reason } => {
                    let changed = tx.execute(
                        "UPDATE a02_outbox_items
                            SET state = 'rejected',
                                last_error = ?1,
                                updated_at = MAX(updated_at, ?2)
                          WHERE owner_id = ?3 AND account_id = ?4 AND queue_id = ?5
                            AND state = 'submitting'",
                        params![reason, now_ms, self.owner_id, self.account_id, queue_id],
                    )?;
                    assert_single_change(changed, "attempt_send_queued rejected")?;
                }
            }
            claim.remove_under_write(&tx);
            tx.commit()?;
            self.read_settlement(conn, queue_id, &operation_id, now_ms, &sender_mailbox_id)
        })
    }

    /// Reconcile an `unconfirmed` or `returned_to_draft` outbox item against
    /// server receipts without ever calling `transport.submit`. Verifies send
    /// auth first and preserves the item's existing state on revocation,
    /// absence, unavailability, or digest mismatch. Late `Committed` receipts
    /// settle either state to `confirmed`.
    pub fn reconcile_unconfirmed(
        &self,
        queue_id: &str,
        transport: &dyn A02Transport,
        now_ms: i64,
    ) -> Result<A02OutboxItem, A02Error> {
        // Step 1: Under DB lock, verify access, ownership, state, and local send right.
        let prep = self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            check_access(&tx, &self.owner_id, &self.account_id, now_ms)?;
            let row: Option<(String, String, String, String)> = tx
                .query_row(
                    "SELECT state, sender_mailbox_id, operation_id, attachment_digest
                       FROM a02_outbox_items
                      WHERE owner_id = ?1 AND account_id = ?2 AND queue_id = ?3",
                    params![self.owner_id, self.account_id, queue_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let Some((raw_state, sender_mailbox_id, operation_id, attachment_digest)) = row else {
                return Err(A02Error::NotFound);
            };
            let state = A02OutboxState::parse(&raw_state)?;
            if state == A02OutboxState::Confirmed {
                if !has_send_right(&tx, &self.owner_id, &self.account_id, &sender_mailbox_id)? {
                    return Err(A02Error::AuthRevoked);
                }
                let item = read_outbox_item(&tx, &self.owner_id, &self.account_id, queue_id)?
                    .ok_or(A02Error::NotFound)?;
                tx.commit()?;
                return Ok(Err(item));
            }
            if !matches!(
                state,
                A02OutboxState::Unconfirmed | A02OutboxState::ReturnedToDraft
            ) {
                return Err(A02Error::InvalidState { current: state });
            }
            if !has_send_right(&tx, &self.owner_id, &self.account_id, &sender_mailbox_id)? {
                let changed = tx.execute(
                    "UPDATE a02_outbox_items
                        SET last_error = 'auth_revoked', updated_at = MAX(updated_at, ?1)
                      WHERE owner_id = ?2 AND account_id = ?3 AND queue_id = ?4
                        AND state IN ('unconfirmed', 'returned_to_draft')",
                    params![now_ms, self.owner_id, self.account_id, queue_id],
                )?;
                assert_single_change(changed, "reconcile_unconfirmed local auth_revoked")?;
                tx.commit()?;
                return Err(A02Error::AuthRevoked);
            }
            tx.commit()?;
            Ok(Ok((sender_mailbox_id, operation_id, attachment_digest)))
        })?;

        let (sender_mailbox_id, operation_id, expected_digest) = match prep {
            Ok(tuple) => tuple,
            Err(confirmed_item) => return Ok(confirmed_item),
        };

        // An authoritative denial outlives the editor, but not the operation.
        let revoke = || {
            self.with_store(|conn| {
                let tx = self.operation_tx(conn, queue_id, &operation_id)?;
                persist_revoked_send_right(
                    &tx,
                    &self.owner_id,
                    &self.account_id,
                    &sender_mailbox_id,
                    now_ms,
                )?;
                let _ = tx.execute(
                    "UPDATE a02_outbox_items
                        SET last_error = 'auth_revoked', updated_at = MAX(updated_at, ?1)
                      WHERE owner_id = ?2 AND account_id = ?3 AND queue_id = ?4
                        AND state IN ('unconfirmed', 'returned_to_draft')",
                    params![now_ms, self.owner_id, self.account_id, queue_id],
                )?;
                tx.commit()?;
                Ok(())
            })?;
            Err(A02Error::AuthRevoked)
        };

        // Step 2: No DB lock held — verify send auth FIRST.
        match transport.verify_send_auth(&self.owner_id, &self.account_id, &sender_mailbox_id) {
            Ok(true) => {}
            Ok(false) => return revoke(),
            Err(err) => return Err(A02Error::Transport(err.message)),
        }

        self.recheck_before_lookup(queue_id, &operation_id, now_ms, &sender_mailbox_id)?;
        // Step 3: No DB lock held — lookup receipt by immutable operation_id.
        let lookup = transport.lookup_receipt(
            &self.owner_id,
            &self.account_id,
            &sender_mailbox_id,
            &operation_id,
        );

        if matches!(lookup, ReceiptLookup::AuthDenied) {
            return revoke();
        }

        // Step 4: Under DB lock, apply receipt outcome strictly while
        // `unconfirmed` or `returned_to_draft`.
        self.with_store(|conn| {
            let tx = self.operation_tx(conn, queue_id, &operation_id)?;
            match lookup {
                ReceiptLookup::Committed {
                    receipt_id,
                    attachment_digest,
                } if !receipt_id.trim().is_empty() && attachment_digest == expected_digest => {
                    let changed = tx.execute(
                        "UPDATE a02_outbox_items
                            SET state = 'confirmed',
                                receipt_id = ?1,
                                last_error = NULL,
                                updated_at = MAX(updated_at, ?2)
                          WHERE owner_id = ?3 AND account_id = ?4 AND queue_id = ?5
                            AND state IN ('unconfirmed', 'returned_to_draft')",
                        params![receipt_id, now_ms, self.owner_id, self.account_id, queue_id],
                    )?;
                    if changed != 0 {
                        assert_single_change(changed, "reconcile_unconfirmed confirm")?;
                    }
                    tx.commit()?;
                    let settled = self.read_settlement(
                        conn,
                        queue_id,
                        &operation_id,
                        now_ms,
                        &sender_mailbox_id,
                    )?;
                    return verify_confirmation(settled, &receipt_id, &attachment_digest);
                }
                other => {
                    let _active = self.unlocked_guard()?;
                    check_access(&tx, &self.owner_id, &self.account_id, now_ms)?;
                    if !has_send_right(&tx, &self.owner_id, &self.account_id, &sender_mailbox_id)? {
                        let changed = tx.execute(
                            "UPDATE a02_outbox_items
                                SET last_error = 'auth_revoked', updated_at = MAX(updated_at, ?1)
                              WHERE owner_id = ?2 AND account_id = ?3 AND queue_id = ?4
                                AND state IN ('unconfirmed', 'returned_to_draft')",
                            params![now_ms, self.owner_id, self.account_id, queue_id],
                        )?;
                        // A concurrent receipt can already have confirmed this operation.
                        if changed != 0 {
                            assert_single_change(
                                changed,
                                "reconcile_unconfirmed recheck auth_revoked",
                            )?;
                        }
                        tx.commit()?;
                        return Err(A02Error::AuthRevoked);
                    }
                    let reason = match other {
                        ReceiptLookup::Committed { .. } => {
                            let changed = tx.execute(
                                "UPDATE a02_outbox_items
                                    SET last_error = 'receipt_integrity_mismatch',
                                        updated_at = MAX(updated_at, ?1)
                                  WHERE owner_id = ?2 AND account_id = ?3 AND queue_id = ?4
                                    AND state IN ('unconfirmed', 'returned_to_draft')",
                                params![now_ms, self.owner_id, self.account_id, queue_id],
                            )?;
                            assert_single_change(
                                changed,
                                "reconcile_unconfirmed integrity mismatch",
                            )?;
                            tx.commit()?;
                            return Err(A02Error::Integrity(
                                "lookup receipt integrity mismatch".into(),
                            ));
                        }
                        ReceiptLookup::Absent => "receipt_absent".into(),
                        ReceiptLookup::Unavailable { reason } => reason,
                        ReceiptLookup::AuthDenied => unreachable!("handled above"),
                    };
                    let changed = tx.execute(
                        "UPDATE a02_outbox_items
                            SET last_error = CASE
                                  WHEN updated_at = ?2 AND last_error = 'receipt_integrity_mismatch'
                                  THEN last_error
                                  ELSE ?1
                                END,
                                updated_at = ?2
                          WHERE owner_id = ?3 AND account_id = ?4 AND queue_id = ?5
                            AND state IN ('unconfirmed', 'returned_to_draft') AND updated_at <= ?2",
                        params![reason, now_ms, self.owner_id, self.account_id, queue_id],
                    )?;
                    if changed == 0 {
                        // An inconclusive lookup cannot supersede a receipt or a newer observation.
                        let item =
                            read_outbox_item(&tx, &self.owner_id, &self.account_id, queue_id)?
                                .ok_or(A02Error::NotFound)?;
                        let superseded = match item.state {
                            A02OutboxState::Confirmed => true,
                            A02OutboxState::Unconfirmed | A02OutboxState::ReturnedToDraft => {
                                item.updated_at > now_ms
                            }
                            _ => false,
                        };
                        if superseded && item.operation_id == operation_id {
                            tx.commit()?;
                            return Ok(item);
                        }
                    }
                    assert_single_change(changed, "reconcile_unconfirmed lookup")?;
                    tx.commit()?;
                }
            }
            self.read_settlement(conn, queue_id, &operation_id, now_ms, &sender_mailbox_id)
        })
    }

    /// Return an `unconfirmed` item into a brand-new draft only after explicit
    /// duplicate-risk acknowledgement. Original outbox row stays permanently in
    /// `returned_to_draft` with its `operation_id` intact.
    pub fn return_unconfirmed_to_draft(
        &self,
        queue_id: &str,
        new_draft_id: &str,
        acknowledge_possible_duplicate: bool,
        now_ms: i64,
    ) -> Result<A02Draft, A02Error> {
        self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            check_access(&tx, &self.owner_id, &self.account_id, now_ms)?;
            if !acknowledge_possible_duplicate {
                return Err(A02Error::AcknowledgementRequired);
            }
            if new_draft_id.trim().is_empty() {
                return Err(A02Error::InvalidInput(
                    "new_draft_id must not be empty".into(),
                ));
            }
            let item = read_outbox_item(&tx, &self.owner_id, &self.account_id, queue_id)?
                .ok_or(A02Error::NotFound)?;
            if item.state != A02OutboxState::Unconfirmed {
                return Err(A02Error::InvalidState {
                    current: item.state,
                });
            }
            let draft_exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM a02_drafts
                  WHERE owner_id = ?1 AND account_id = ?2 AND draft_id = ?3)",
                params![self.owner_id, self.account_id, new_draft_id],
                |r| r.get(0),
            )?;
            if draft_exists {
                return Err(A02Error::InvalidInput(format!(
                    "draft '{new_draft_id}' already exists"
                )));
            }
            let to_addrs_json = serde_json::to_string(&item.recipients)?;
            tx.execute(
                "INSERT INTO a02_drafts
                   (owner_id, account_id, draft_id, sender_mailbox_id, to_addrs,
                    subject, body_text, returned_from_operation_id, revision, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9)",
                params![
                    self.owner_id,
                    self.account_id,
                    new_draft_id,
                    item.sender_mailbox_id,
                    to_addrs_json,
                    item.subject,
                    item.body_text,
                    item.operation_id,
                    now_ms,
                ],
            )?;
            insert_draft_attachments(
                &tx,
                &self.owner_id,
                &self.account_id,
                new_draft_id,
                &item.attachments,
            )?;
            let changed = tx.execute(
                "UPDATE a02_outbox_items
                    SET state = 'returned_to_draft', updated_at = MAX(updated_at, ?1)
                  WHERE owner_id = ?2 AND account_id = ?3 AND queue_id = ?4
                    AND state = 'unconfirmed'",
                params![now_ms, self.owner_id, self.account_id, queue_id],
            )?;
            assert_single_change(changed, "return_unconfirmed_to_draft")?;
            let draft = read_draft(&tx, &self.owner_id, &self.account_id, new_draft_id)?
                .ok_or(A02Error::NotFound)?;
            tx.commit()?;
            Ok(draft)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::a01::A01OwnerRecord;
    use guard_core::GuardCore;
    use std::sync::{mpsc, TryLockError};

    // SQLite invokes this after the UPDATE, before making the write durable.
    // Attempt the same retirement as lock() without blocking the committing
    // thread. Report outside the callback so SQLite cannot swallow a panic.
    fn retire_at_next_commit(session: &A02Session) -> mpsc::Receiver<bool> {
        let core = Arc::downgrade(&session.core);
        let (send, result) = mpsc::channel();
        session
            .with_store(|conn| {
                let mut once = Some(send);
                conn.commit_hook(Some(move || {
                    if let Some(send) = once.take() {
                        let core = core.upgrade().unwrap();
                        let blocked = match core.a02_owner.try_lock() {
                            Ok(mut active) => {
                                *active = None;
                                false
                            }
                            Err(err) => matches!(err, TryLockError::WouldBlock),
                        };
                        let _ = send.send(blocked);
                    }
                    false
                }))?;
                Ok(())
            })
            .unwrap();
        result
    }

    struct ClaimProbe<'a> {
        session: &'a A02Session,
        competing_writer: Option<&'a OfflineCore>,
    }

    impl A02Transport for ClaimProbe<'_> {
        fn verify_send_auth(&self, _: &str, _: &str, _: &str) -> Result<bool, TransportError> {
            Ok(true)
        }

        fn lookup_receipt(&self, _: &str, _: &str, _: &str, _: &str) -> ReceiptLookup {
            ReceiptLookup::Absent
        }

        fn submit(&self, _: &A02SubmitRequest) -> SubmitOutcome {
            assert_eq!(
                self.session.get_outbox("q", 2).unwrap().unwrap().state,
                A02OutboxState::Submitting
            );
            if let Some(writer) = self.competing_writer {
                writer
                    .a01_with_conn(|conn| {
                        conn.execute_batch("BEGIN IMMEDIATE")?;
                        Ok(())
                    })
                    .unwrap();
            }
            SubmitOutcome::UnknownLostResponse
        }
    }

    fn draft_session(dir: &tempfile::TempDir) -> (A02Session, Arc<GuardCore>) {
        let path = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
        let guard = GuardCore::new_with_key(path("guard.db"), [7; 32]).unwrap();
        let core = OfflineCore::for_shell(guard.clone());
        core.open_store("mail".into(), path("mail.db"), "standard".into())
            .unwrap();
        let owner = core
            .a01_register_owner(&A01OwnerRecord::new(
                "https://mail.example.test",
                1,
                "7",
                "a@example.test",
                1,
                1,
            ))
            .unwrap();
        core.a01_set_offline_license(&owner, "7", 100, false, 1)
            .unwrap();
        core.a02_set_send_right(&owner, "7", "sender", true, 1)
            .unwrap();
        let mut session = A02Session::open(core, owner, "7");
        assert_eq!(session.unlock(2).unwrap(), A01AccessState::Allowed);
        let draft = A02DraftInput {
            draft_id: "draft".into(),
            sender_mailbox_id: "sender".into(),
            to_addrs: vec!["recipient@example.test".into()],
            subject: "test".into(),
            body_text: "body".into(),
            attachments: vec![],
        };
        session.save_draft(&draft, 2).unwrap();
        (session, guard)
    }

    #[test]
    fn a02_draft_and_attachments_share_a_snapshot_across_wal_edits() {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

        let dir = tempfile::tempdir().unwrap();
        let (reader, guard) = draft_session(&dir);
        let original = reader.get_draft("draft", 2).unwrap().unwrap();
        let other = OfflineCore::for_shell(guard);
        let path = dir.path().join("mail.db").to_string_lossy().into_owned();
        other
            .open_store("mail".into(), path, "standard".into())
            .unwrap();
        let mut writer = A02Session::open(other, &reader.owner_id, "7");
        assert_eq!(writer.unlock(2).unwrap(), A01AccessState::Allowed);
        let edit = A02DraftInput {
            draft_id: "draft".into(),
            sender_mailbox_id: "sender".into(),
            to_addrs: original.to_addrs.clone(),
            subject: "edited".into(),
            body_text: "edited body".into(),
            attachments: vec![A02Attachment::new("a", "a.txt", "text/plain", vec![1])],
        };
        // Commit the edit after the parent SELECT, before the attachment SELECT.
        reader
            .with_store(|conn| {
                let mut pending = Some(edit);
                conn.authorizer(Some(move |ctx: AuthContext<'_>| {
                    if let AuthAction::Read {
                        table_name: "a02_draft_attachments",
                        ..
                    } = ctx.action
                    {
                        if let Some(input) = pending.take() {
                            writer.update_draft("draft", &input, 3).unwrap();
                        }
                    }
                    Authorization::Allow
                }))?;
                Ok(())
            })
            .unwrap();
        assert_eq!(reader.get_draft("draft", 3).unwrap(), Some(original));
        let edited = reader.get_draft("draft", 3).unwrap().unwrap();
        assert_eq!(edited.revision, 2);
        assert_eq!(edited.subject, "edited");
        assert_eq!(edited.attachments.len(), 1);
    }

    #[test]
    fn a02_retirement_is_blocked_through_queue_and_claim_commits() {
        let dir = tempfile::tempdir().unwrap();
        let (session, _) = draft_session(&dir);
        let queue = retire_at_next_commit(&session);
        session.queue_send("draft", "q", 2).unwrap();
        assert!(queue.try_recv().unwrap());

        let claim = retire_at_next_commit(&session);
        let probe = ClaimProbe {
            session: &session,
            competing_writer: None,
        };
        session.attempt_send_queued("q", &probe, 2).unwrap();
        assert!(claim.try_recv().unwrap());
    }

    #[test]
    fn a02_failed_settlement_begin_leaves_cleanup_to_the_next_writer() {
        let dir = tempfile::tempdir().unwrap();
        let (session, guard) = draft_session(&dir);
        let open = || {
            let other = OfflineCore::for_shell(guard.clone());
            let path = dir.path().join("mail.db").to_string_lossy().into_owned();
            other
                .open_store("mail".into(), path, "standard".into())
                .unwrap();
            other
        };
        session.queue_send("draft", "q", 2).unwrap();
        session
            .with_store(|conn| {
                conn.busy_timeout(std::time::Duration::ZERO)?;
                Ok(())
            })
            .unwrap();
        let writer = open();
        let probe = ClaimProbe {
            session: &session,
            competing_writer: Some(&writer),
        };
        assert!(matches!(
            session.attempt_send_queued("q", &probe, 2),
            Err(A02Error::Database(_))
        ));
        let marker = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(".a02-")
            })
            .expect("failed BEGIN must not unlink a marker while another writer owns the store");
        writer
            .a01_with_conn(|conn| {
                conn.execute_batch("ROLLBACK")?;
                Ok(())
            })
            .unwrap();
        let _reopened = open();
        assert!(!marker.exists());
        let recovered = session.get_outbox("q", 2).unwrap().unwrap();
        assert_eq!(recovered.state, A02OutboxState::Unconfirmed);
        assert_eq!(
            recovered.last_error.as_deref(),
            Some("interrupted_submission")
        );
    }
}
