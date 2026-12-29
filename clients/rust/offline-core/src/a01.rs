//! A01 (#972): offline cold-start personal mail read, coverage and search.
//!
//! This module owns the additive, owner-scoped A01 cache schema inside the
//! managed `mail` SQLCipher store. Every read is scoped by both `owner_id` and
//! `account_id`, and every read first passes the fail-closed access gate
//! (session lock + persisted offline-license validity + admitted owner).
//!
//! The Wave-1 v1-v3 mail tables are deliberately left untouched: the A01
//! tables are additive fixed DDL applied inside the same native migration
//! transaction, so existing encrypted rows are never reset, exported or
//! rewritten. Legacy unowned rows are never served through the A01 API.
//!
//! Search is a literal SQLite `LIKE` substring search over the locally cached
//! subject/body/addresses (no FTS tokenizer, so two-character CJK terms such
//! as "预算" match inside "A01预算"). When a query contains free-text terms,
//! only messages whose bodies are cached (`body_cached`) can be hits;
//! `metadata_only` and `not_downloaded` rows are reported through `coverage`
//! and `uncached_notice` instead of being misreported as "no results".
//!
//! Read results expose the persisted lastSuccessfulSyncAt in epoch milliseconds.
//! The sync flag describes the last attempt. cacheIncomplete also accounts for
//! the retained window and every message whose body cannot be searched.
//!
//! Honest boundary: offline access can only enforce the last locally-known
//! license state and session lock. It cannot receive an immediate remote
//! revocation while the device is offline; a later online revalidation must
//! persist expiry/revocation before the next offline read.

use crate::store::OfflineError;
use crate::OfflineCore;
use rusqlite::{
    params, params_from_iter, types::Value as SqlValue, Connection, OptionalExtension, Transaction,
    TransactionBehavior,
};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

pub const MAIL_APP_KEY: &str = "mail";

/// Explicit, fixed DDL for the additive A01 schema. It is applied by
/// `migrations::migrate` in the same atomic transaction as the bundled mail
/// migration and is mirrored by the exact-catalog detector.
pub const A01_SCHEMA_STATEMENTS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS mail_owners (
  owner_id TEXT PRIMARY KEY CHECK(owner_id <> '' AND owner_id LIKE 'v1|%'),
  origin TEXT NOT NULL CHECK(origin <> ''),
  user_id INTEGER NOT NULL CHECK(user_id > 0),
  account_id TEXT NOT NULL CHECK(account_id <> ''),
  email TEXT NOT NULL DEFAULT '',
  paired_at INTEGER NOT NULL,
  last_active_at INTEGER NOT NULL,
  UNIQUE(origin, user_id, account_id)
)",
    "CREATE TABLE IF NOT EXISTS a01_offline_licenses (
  owner_id TEXT NOT NULL CHECK(owner_id <> '' AND owner_id LIKE 'v1|%'),
  account_id TEXT NOT NULL CHECK(account_id <> ''),
  expires_at INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
  updated_at INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(owner_id, account_id),
  FOREIGN KEY(owner_id) REFERENCES mail_owners(owner_id) ON DELETE CASCADE
)",
    "CREATE TABLE IF NOT EXISTS a01_mailboxes (
  owner_id TEXT NOT NULL CHECK(owner_id <> '' AND owner_id LIKE 'v1|%'),
  account_id TEXT NOT NULL CHECK(account_id <> ''),
  id TEXT NOT NULL CHECK(id <> ''),
  role TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  counts TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY(owner_id, account_id, id)
)",
    "CREATE INDEX IF NOT EXISTS idx_a01_mailboxes_owner_role
  ON a01_mailboxes(owner_id, account_id, role)",
    "CREATE TABLE IF NOT EXISTS a01_messages (
  owner_id TEXT NOT NULL CHECK(owner_id <> '' AND owner_id LIKE 'v1|%'),
  account_id TEXT NOT NULL CHECK(account_id <> ''),
  id TEXT NOT NULL CHECK(id <> ''),
  thread_id TEXT NOT NULL DEFAULT '',
  received_at INTEGER NOT NULL DEFAULT 0,
  flags TEXT NOT NULL DEFAULT '[]',
  has_attachment INTEGER NOT NULL DEFAULT 0,
  cache_state TEXT NOT NULL DEFAULT 'not_downloaded'
    CHECK(cache_state IN ('body_cached','metadata_only','not_downloaded')),
  synced_at INTEGER NOT NULL DEFAULT 0,
  from_ TEXT NOT NULL DEFAULT '',
  to_ TEXT NOT NULL DEFAULT '',
  cc TEXT NOT NULL DEFAULT '',
  bcc TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL DEFAULT '',
  preview TEXT NOT NULL DEFAULT '',
  version INTEGER NOT NULL DEFAULT 0,
  dirty_fields TEXT NOT NULL DEFAULT '[]',
  PRIMARY KEY(owner_id, account_id, id)
)",
    "CREATE INDEX IF NOT EXISTS idx_a01_messages_owner_received
  ON a01_messages(owner_id, account_id, received_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_a01_messages_owner_thread
  ON a01_messages(owner_id, account_id, thread_id)",
    "CREATE TABLE IF NOT EXISTS a01_message_tags (
  owner_id TEXT NOT NULL CHECK(owner_id <> '' AND owner_id LIKE 'v1|%'),
  account_id TEXT NOT NULL CHECK(account_id <> ''),
  message_id TEXT NOT NULL CHECK(message_id <> ''),
  tag_id TEXT NOT NULL CHECK(tag_id <> ''),
  received_at INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(owner_id, account_id, message_id, tag_id)
)",
    "CREATE INDEX IF NOT EXISTS idx_a01_tags_owner_tag_received
  ON a01_message_tags(owner_id, account_id, tag_id, received_at DESC)",
    "CREATE TABLE IF NOT EXISTS a01_bodies (
  owner_id TEXT NOT NULL CHECK(owner_id <> '' AND owner_id LIKE 'v1|%'),
  account_id TEXT NOT NULL CHECK(account_id <> ''),
  id TEXT NOT NULL CHECK(id <> ''),
  html_body TEXT NOT NULL DEFAULT '',
  text_body TEXT NOT NULL DEFAULT '',
  inline_refs TEXT NOT NULL DEFAULT '[]',
  downloaded_at INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(owner_id, account_id, id)
)",
    "CREATE TABLE IF NOT EXISTS a01_sync_status (
  owner_id TEXT NOT NULL CHECK(owner_id <> '' AND owner_id LIKE 'v1|%'),
  account_id TEXT NOT NULL CHECK(account_id <> ''),
  mailbox_id TEXT NOT NULL CHECK(mailbox_id <> ''),
  folder TEXT NOT NULL CHECK(folder <> ''),
  last_successful_sync_at INTEGER,
  last_complete_at INTEGER,
  window_start_at INTEGER,
  window_days INTEGER NOT NULL DEFAULT 0,
  incomplete INTEGER NOT NULL DEFAULT 0 CHECK(incomplete IN (0,1)),
  running TEXT NOT NULL DEFAULT 'idle',
  last_error TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(owner_id, account_id, mailbox_id, folder)
)",
    "CREATE INDEX IF NOT EXISTS idx_a01_sync_owner_folder
  ON a01_sync_status(owner_id, account_id, folder)",
];

pub(crate) fn apply_schema(conn: &Connection) -> Result<(), OfflineError> {
    for statement in A01_SCHEMA_STATEMENTS {
        conn.execute_batch(statement)?;
    }
    Ok(())
}

// ── Owner key ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOwner {
    pub origin: String,
    pub user_id: i64,
    pub account_id: String,
}

fn positive_id(value: &str) -> Result<i64, OfflineError> {
    if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OfflineError::Database(
            "A01 owner identifier must be a positive integer".into(),
        ));
    }
    value
        .parse::<i64>()
        .map_err(|_| OfflineError::Database("A01 owner identifier out of range".into()))
}

fn valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().map(|p| p > 0).unwrap_or(false)
}

fn validate_host_port(rest: &str) -> Result<(), OfflineError> {
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.contains('|')
        || rest.contains(['\\', '<', '>', '^', '%'])
        || rest.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(OfflineError::Database(
            "A01 owner origin must be a bare canonical origin".into(),
        ));
    }
    if let Some(inner) = rest.strip_prefix('[') {
        let close = inner
            .find(']')
            .ok_or_else(|| OfflineError::Database("A01 owner origin has invalid host".into()))?;
        if inner[..close].parse::<std::net::Ipv6Addr>().is_err() {
            return Err(OfflineError::Database(
                "A01 owner origin has invalid host".into(),
            ));
        }
        let after = &inner[close + 1..];
        if !after.is_empty() {
            let port = after.strip_prefix(':').ok_or_else(|| {
                OfflineError::Database("A01 owner origin has invalid port".into())
            })?;
            if !valid_port(port) {
                return Err(OfflineError::Database(
                    "A01 owner origin has invalid port".into(),
                ));
            }
        }
        return Ok(());
    }
    let mut parts = rest.split(':');
    let host = parts.next().unwrap_or("");
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains(['[', ']'])
    {
        return Err(OfflineError::Database(
            "A01 owner origin has invalid host".into(),
        ));
    }
    match (parts.next(), parts.next()) {
        (None, _) => Ok(()),
        (Some(port), None) if valid_port(port) => Ok(()),
        _ => Err(OfflineError::Database(
            "A01 owner origin has invalid port".into(),
        )),
    }
}

fn validate_origin(origin: &str, allow_dev_loopback: bool) -> Result<(), OfflineError> {
    if let Some(rest) = origin.strip_prefix("https://") {
        return validate_host_port(rest);
    }
    if allow_dev_loopback {
        if let Some(rest) = origin.strip_prefix("http://") {
            if ["localhost", "127.0.0.1", "[::1]"].iter().any(|host| {
                rest.strip_prefix(*host)
                    .is_some_and(|tail| tail.is_empty() || tail.starts_with(':'))
            }) {
                return validate_host_port(rest);
            }
            return Err(OfflineError::Database(
                "A01 owner origin only allows loopback http in dev mode".into(),
            ));
        }
    }
    Err(OfflineError::Database(
        "A01 owner origin must be a canonical https origin".into(),
    ))
}

/// Canonical owner key: `v1|<origin>|<userId>|<accountId>`.
pub fn make_owner_id(origin: &str, user_id: i64, account_id: &str) -> Result<String, OfflineError> {
    make_owner_id_with_policy(origin, user_id, account_id, false)
}

/// Development-only constructor that also accepts loopback `http://` origins.
pub fn make_owner_id_dev_loopback(
    origin: &str,
    user_id: i64,
    account_id: &str,
) -> Result<String, OfflineError> {
    make_owner_id_with_policy(origin, user_id, account_id, true)
}

fn make_owner_id_with_policy(
    origin: &str,
    user_id: i64,
    account_id: &str,
    allow_dev_loopback: bool,
) -> Result<String, OfflineError> {
    validate_origin(origin, allow_dev_loopback)?;
    if user_id <= 0 {
        return Err(OfflineError::Database(
            "A01 owner user_id must be positive".into(),
        ));
    }
    let account = positive_id(account_id)?;
    Ok(format!("v1|{origin}|{user_id}|{account}"))
}

pub fn parse_owner_id(owner_id: &str) -> Result<ParsedOwner, OfflineError> {
    let parts: Vec<&str> = owner_id.split('|').collect();
    if parts.len() != 4 || parts[0] != "v1" {
        return Err(OfflineError::Database("invalid A01 owner_id".into()));
    }
    let origin = parts[1];
    validate_origin(origin, true)?;
    let user_id = positive_id(parts[2])?;
    let account_id = parts[3];
    positive_id(account_id)?;
    Ok(ParsedOwner {
        origin: origin.to_string(),
        user_id,
        account_id: account_id.to_string(),
    })
}

// ── Input records ────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct A01OwnerRecord {
    pub origin: String,
    pub user_id: i64,
    pub account_id: String,
    pub email: String,
    pub paired_at: i64,
    pub last_active_at: i64,
}

impl A01OwnerRecord {
    pub fn new(
        origin: impl Into<String>,
        user_id: i64,
        account_id: impl Into<String>,
        email: impl Into<String>,
        paired_at: i64,
        last_active_at: i64,
    ) -> Self {
        Self {
            origin: origin.into(),
            user_id,
            account_id: account_id.into(),
            email: email.into(),
            paired_at,
            last_active_at,
        }
    }
}

#[derive(Debug, Clone)]
pub struct A01MailboxRecord {
    pub owner_id: String,
    pub account_id: String,
    pub id: String,
    pub role: String,
    pub name: String,
    pub counts: String,
}

impl A01MailboxRecord {
    pub fn new(
        owner_id: impl Into<String>,
        account_id: impl Into<String>,
        id: impl Into<String>,
        role: impl Into<String>,
    ) -> Self {
        Self {
            owner_id: owner_id.into(),
            account_id: account_id.into(),
            id: id.into(),
            role: role.into(),
            name: String::new(),
            counts: "{}".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct A01SyncStatusRecord {
    pub owner_id: String,
    pub account_id: String,
    pub mailbox_id: String,
    pub folder: String,
    pub last_successful_sync_at: Option<i64>,
    pub last_complete_at: Option<i64>,
    pub window_start_at: Option<i64>,
    pub window_days: i64,
    pub incomplete: bool,
    pub running: String,
    pub last_error: String,
    pub updated_at: i64,
}

impl A01SyncStatusRecord {
    pub fn new(
        owner_id: impl Into<String>,
        account_id: impl Into<String>,
        mailbox_id: impl Into<String>,
        folder: impl Into<String>,
        last_successful_sync_at: Option<i64>,
    ) -> Self {
        Self {
            owner_id: owner_id.into(),
            account_id: account_id.into(),
            mailbox_id: mailbox_id.into(),
            folder: folder.into(),
            last_successful_sync_at,
            last_complete_at: None,
            window_start_at: None,
            window_days: 0,
            incomplete: false,
            running: "idle".into(),
            last_error: String::new(),
            updated_at: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum A01CacheState {
    #[serde(alias = "body_cached")]
    BodyCached,
    #[serde(alias = "metadata_only")]
    MetadataOnly,
    #[serde(alias = "not_downloaded")]
    NotDownloaded,
}

impl A01CacheState {
    pub fn as_str(self) -> &'static str {
        match self {
            A01CacheState::BodyCached => "body_cached",
            A01CacheState::MetadataOnly => "metadata_only",
            A01CacheState::NotDownloaded => "not_downloaded",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct A01MessageRecord {
    pub owner_id: String,
    pub account_id: String,
    pub id: String,
    pub thread_id: String,
    pub received_at: i64,
    pub flags: Vec<String>,
    pub has_attachment: bool,
    pub cache_state: A01CacheState,
    pub synced_at: i64,
    pub from: String,
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub subject: String,
    pub preview: String,
    pub tag_ids: Vec<String>,
    pub version: i64,
    pub dirty_fields: Vec<String>,
}

impl A01MessageRecord {
    pub fn new(
        owner_id: impl Into<String>,
        account_id: impl Into<String>,
        id: impl Into<String>,
        subject: impl Into<String>,
        cache_state: A01CacheState,
        received_at: i64,
    ) -> Self {
        Self {
            owner_id: owner_id.into(),
            account_id: account_id.into(),
            id: id.into(),
            thread_id: String::new(),
            received_at,
            flags: Vec::new(),
            has_attachment: false,
            cache_state,
            synced_at: 0,
            from: String::new(),
            to: String::new(),
            cc: String::new(),
            bcc: String::new(),
            subject: subject.into(),
            preview: String::new(),
            tag_ids: Vec::new(),
            version: 0,
            dirty_fields: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct A01BodyRecord {
    pub owner_id: String,
    pub account_id: String,
    pub message_id: String,
    pub html_body: String,
    pub text_body: String,
    pub inline_refs: String,
    pub downloaded_at: i64,
}

impl A01BodyRecord {
    pub fn new(
        owner_id: impl Into<String>,
        account_id: impl Into<String>,
        message_id: impl Into<String>,
        text_body: impl Into<String>,
    ) -> Self {
        Self {
            owner_id: owner_id.into(),
            account_id: account_id.into(),
            message_id: message_id.into(),
            html_body: String::new(),
            text_body: text_body.into(),
            inline_refs: "[]".into(),
            downloaded_at: 0,
        }
    }
}

// ── Read models ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum A01AccessState {
    Allowed,
    Locked,
    LicenseExpired,
    LicenseRevoked,
    LicenseMissing,
    IdentityMismatch,
    NotAdmitted,
    ScopeUnconfirmed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A01Coverage {
    pub access: A01AccessState,
    /// Local display deadline in epoch milliseconds. Withdraw on lock or
    /// account change even before this time. Remote revocation requires contact.
    pub offline_lease_expires_at: Option<i64>,
    pub scope: String,
    pub folder: String,
    pub mailbox_id: Option<String>,
    #[serde(rename = "lastSuccessfulSyncAt")]
    pub last_sync_at: Option<i64>,
    pub last_complete_at: Option<i64>,
    pub window_start_at: Option<i64>,
    pub window_days: Option<i64>,
    pub incomplete: bool,
    /// True unless a successful, unrestricted inbox sync covers every body.
    pub cache_incomplete: bool,
    pub running: String,
    pub last_error: Option<String>,
    pub messages: usize,
    pub body_cached: usize,
    pub metadata_only: usize,
    pub not_downloaded: usize,
}

impl A01Coverage {
    pub fn denied(access: A01AccessState) -> Self {
        Self {
            access,
            offline_lease_expires_at: None,
            scope: "unavailable".into(),
            folder: "inbox".into(),
            mailbox_id: None,
            last_sync_at: None,
            last_complete_at: None,
            window_start_at: None,
            window_days: None,
            incomplete: true,
            cache_incomplete: true,
            running: "idle".into(),
            last_error: None,
            messages: 0,
            body_cached: 0,
            metadata_only: 0,
            not_downloaded: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A01SearchHit {
    pub id: String,
    pub received_at: i64,
    pub subject: String,
    pub from: String,
    pub snippet: String,
    pub cache_state: A01CacheState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum A01SearchState {
    Hits,
    NoLocalMatch,
    NoLocalMatchWithUncached,
    Unsupported,
    Denied,
    ScopeUnconfirmed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A01SearchResult {
    pub access: A01AccessState,
    pub state: A01SearchState,
    pub hits: Vec<A01SearchHit>,
    pub total: usize,
    pub unknown: usize,
    pub limit: usize,
    pub offset: usize,
    pub truncated: bool,
    pub unsupported: Vec<String>,
    pub incomplete: bool,
    pub coverage: A01Coverage,
    pub uncached_notice: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A01ListRow {
    pub id: String,
    pub received_at: i64,
    pub subject: String,
    pub from: String,
    pub snippet: String,
    pub cache_state: A01CacheState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A01ListResult {
    pub access: A01AccessState,
    pub rows: Vec<A01ListRow>,
    pub total: usize,
    pub coverage: A01Coverage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum A01BodyState {
    BodyCached,
    MetadataOnly,
    NotDownloaded,
    Denied,
    ScopeUnconfirmed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A01BodyContent {
    pub html_body: String,
    pub text_body: String,
    pub inline_refs: String,
    pub downloaded_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A01BodyResult {
    pub access: A01AccessState,
    pub offline_lease_expires_at: Option<i64>,
    pub message_id: String,
    pub state: A01BodyState,
    pub subject: Option<String>,
    pub snippet: Option<String>,
    pub body: Option<A01BodyContent>,
}

// ── Write API ────────────────────────────────────────────────────────────────

impl OfflineCore {
    pub(crate) fn a01_with_conn<T>(
        &self,
        run: impl FnOnce(&Connection) -> Result<T, OfflineError>,
    ) -> Result<T, OfflineError> {
        let stores = self
            .stores
            .lock()
            .map_err(|_| OfflineError::Database("lock poisoned".into()))?;
        let (conn, _) = stores
            .get(MAIL_APP_KEY)
            .ok_or_else(|| OfflineError::Database("store 'mail' not open".into()))?;
        run(conn)
    }

    pub fn a01_register_owner(&self, owner: &A01OwnerRecord) -> Result<String, OfflineError> {
        let owner_id = make_owner_id(&owner.origin, owner.user_id, &owner.account_id)?;
        self.a01_with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT INTO mail_owners
                   (owner_id, origin, user_id, account_id, email, paired_at, last_active_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7)
                 ON CONFLICT(owner_id) DO UPDATE SET
                   email = excluded.email,
                   paired_at = excluded.paired_at,
                   last_active_at = excluded.last_active_at",
                params![
                    owner_id,
                    owner.origin,
                    owner.user_id,
                    owner.account_id,
                    owner.email,
                    owner.paired_at,
                    owner.last_active_at
                ],
            )?;
            tx.commit()?;
            Ok(owner_id.clone())
        })
    }

    pub fn a01_set_offline_license(
        &self,
        owner_id: &str,
        account_id: &str,
        expires_at: i64,
        revoked: bool,
        updated_at: i64,
    ) -> Result<(), OfflineError> {
        self.a01_with_conn(|conn| {
            // A revoke and a new grant can both arrive between two reads.
            // Under the same lock order as read(), check continuity across
            // the update before the old license is lost.
            let mut active = self
                .a01_workspace
                .0
                .lock()
                .map_err(|_| OfflineError::Database("workspace lock poisoned".into()))?;
            let reader = active.as_mut().filter(|(id, state)| {
                id.as_ref() == owner_id && *state == A01AccessState::Allowed
            });
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            ensure_owner_account(&tx, owner_id, account_id)?;
            let prior = if reader.is_some() {
                evaluate_access(&tx, owner_id, account_id, true, updated_at)?
            } else {
                A01AccessState::Locked
            };
            let changed = tx.execute(
                "INSERT INTO a01_offline_licenses
                   (owner_id, account_id, expires_at, revoked, updated_at)
                 VALUES (?1,?2,?3,?4,?5)
                 ON CONFLICT(owner_id, account_id) DO UPDATE SET
                   expires_at = CASE
                     WHEN excluded.updated_at > a01_offline_licenses.updated_at THEN excluded.expires_at
                     ELSE MIN(a01_offline_licenses.expires_at, excluded.expires_at)
                   END,
                   revoked = CASE
                     WHEN excluded.updated_at > a01_offline_licenses.updated_at THEN excluded.revoked
                     ELSE MAX(a01_offline_licenses.revoked, excluded.revoked)
                   END,
                   updated_at = excluded.updated_at
                 WHERE excluded.updated_at >= a01_offline_licenses.updated_at",
                params![
                    owner_id,
                    account_id,
                    expires_at,
                    i64::from(revoked),
                    updated_at
                ],
            )?;
            if let Some((_, state)) = reader.filter(|_| changed != 0) {
                let next = evaluate_access(&tx, owner_id, account_id, true, updated_at)?;
                *state = if next == A01AccessState::Allowed { prior } else { next };
            }
            tx.commit()?;
            Ok(())
        })
    }

    pub fn a01_put_mailbox(&self, mailbox: &A01MailboxRecord) -> Result<(), OfflineError> {
        self.a01_with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            ensure_owner_account(&tx, &mailbox.owner_id, &mailbox.account_id)?;
            if mailbox.id.is_empty() {
                return Err(OfflineError::Database(
                    "mailbox id must not be empty".into(),
                ));
            }
            tx.execute(
                "INSERT INTO a01_mailboxes (owner_id, account_id, id, role, name, counts)
                 VALUES (?1,?2,?3,?4,?5,?6)
                 ON CONFLICT(owner_id, account_id, id) DO UPDATE SET
                   role = excluded.role,
                   name = excluded.name,
                   counts = excluded.counts",
                params![
                    mailbox.owner_id,
                    mailbox.account_id,
                    mailbox.id,
                    mailbox.role,
                    mailbox.name,
                    mailbox.counts
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    pub fn a01_set_sync_status(&self, status: &A01SyncStatusRecord) -> Result<(), OfflineError> {
        self.a01_with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            ensure_owner_account(&tx, &status.owner_id, &status.account_id)?;
            if status.mailbox_id.is_empty() || status.folder.is_empty() {
                return Err(OfflineError::Database(
                    "sync status requires mailbox and folder".into(),
                ));
            }
            // A later attempt can carry an older checkpoint. Keep the successful
            // timestamp, completeness and window together as one observation.
            tx.execute(
                "INSERT INTO a01_sync_status
                   (owner_id, account_id, mailbox_id, folder, last_successful_sync_at,
                    last_complete_at, window_start_at, window_days, incomplete, running,
                    last_error, updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
                 ON CONFLICT(owner_id, account_id, mailbox_id, folder) DO UPDATE SET
                   (last_successful_sync_at, last_complete_at, window_start_at, window_days) = (
                     SELECT a01_sync_status.last_successful_sync_at, a01_sync_status.last_complete_at,
                            a01_sync_status.window_start_at, a01_sync_status.window_days
                      WHERE COALESCE(excluded.last_successful_sync_at, 0) < COALESCE(a01_sync_status.last_successful_sync_at, 0)
                     UNION ALL
                     SELECT excluded.last_successful_sync_at, excluded.last_complete_at,
                            excluded.window_start_at, excluded.window_days
                      WHERE COALESCE(excluded.last_successful_sync_at, 0) >= COALESCE(a01_sync_status.last_successful_sync_at, 0)
                   ),
                   incomplete = CASE
                     WHEN COALESCE(excluded.last_successful_sync_at, 0) < a01_sync_status.last_successful_sync_at
                     THEN 1
                     WHEN excluded.updated_at = a01_sync_status.updated_at
                       AND (a01_sync_status.incomplete <> 0
                            OR a01_sync_status.running <> 'idle'
                            OR a01_sync_status.last_error <> '')
                     THEN 1
                     ELSE excluded.incomplete
                   END,
                   running = CASE
                     WHEN excluded.updated_at = a01_sync_status.updated_at
                       AND excluded.running = 'idle' AND excluded.last_error = ''
                     THEN a01_sync_status.running ELSE excluded.running
                   END,
                   last_error = CASE
                     WHEN excluded.updated_at = a01_sync_status.updated_at
                       AND excluded.running = 'idle' AND excluded.last_error = ''
                     THEN a01_sync_status.last_error ELSE excluded.last_error
                   END,
                   updated_at = excluded.updated_at
                 WHERE excluded.updated_at >= a01_sync_status.updated_at
                   AND NOT (
                     excluded.updated_at = a01_sync_status.updated_at
                     AND excluded.last_successful_sync_at IS a01_sync_status.last_successful_sync_at
                     AND excluded.last_successful_sync_at IS NOT NULL
                     AND excluded.incomplete = 0 AND excluded.running = 'idle' AND excluded.last_error = ''
                     AND COALESCE(excluded.last_complete_at, 0) >= excluded.last_successful_sync_at
                     AND excluded.window_days = 0 AND excluded.window_start_at IS NULL
                     AND (a01_sync_status.window_days <> 0 OR a01_sync_status.window_start_at IS NOT NULL
                          OR COALESCE(a01_sync_status.last_complete_at, 0) < a01_sync_status.last_successful_sync_at)
                   )",
                params![
                    status.owner_id,
                    status.account_id,
                    status.mailbox_id,
                    status.folder,
                    status.last_successful_sync_at.filter(|at| *at > 0),
                    status.last_complete_at.filter(|at| *at > 0),
                    status.window_start_at,
                    status.window_days,
                    i64::from(status.incomplete),
                    status.running,
                    status.last_error,
                    status.updated_at
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    pub fn a01_upsert_message(&self, msg: &A01MessageRecord) -> Result<(), OfflineError> {
        self.a01_with_conn(|conn| {
            if msg.id.is_empty() {
                return Err(OfflineError::Database(
                    "message id must not be empty".into(),
                ));
            }
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            ensure_owner_account(&tx, &msg.owner_id, &msg.account_id)?;
            // A delayed page must not evict a newer body or replace its tags.
            let stale: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM a01_messages
                  WHERE owner_id = ?1 AND account_id = ?2 AND id = ?3
                    AND (version, synced_at) >= (?4, ?5))",
                params![
                    msg.owner_id,
                    msg.account_id,
                    msg.id,
                    msg.version,
                    msg.synced_at
                ],
                |r| r.get(0),
            )?;
            if stale {
                return Ok(());
            }
            if msg.cache_state == A01CacheState::BodyCached {
                // Metadata can preserve a cached body, never promote a cleared
                // watermark row. Empty content is valid for a real download.
                let has_body: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM a01_messages m
                       JOIN a01_bodies b USING (owner_id, account_id, id)
                      WHERE m.owner_id = ?1 AND m.account_id = ?2 AND m.id = ?3
                        AND m.cache_state = 'body_cached')",
                    params![msg.owner_id, msg.account_id, msg.id],
                    |r| r.get(0),
                )?;
                if !has_body {
                    return Err(OfflineError::Integrity(
                        "body_cached message requires a cached body".into(),
                    ));
                }
            } else {
                // Evict all payload fields in this transaction. Keep only the
                // existing per-message download watermark until owner wipe.
                tx.execute(
                    "UPDATE a01_bodies SET html_body = '', text_body = '', inline_refs = '[]'
                       WHERE owner_id = ?1 AND account_id = ?2 AND id = ?3",
                    params![msg.owner_id, msg.account_id, msg.id],
                )?;
            }
            tx.execute(
                "INSERT INTO a01_messages
                   (owner_id, account_id, id, thread_id, received_at, flags, has_attachment,
                    cache_state, synced_at, from_, to_, cc, bcc, subject, preview, version,
                    dirty_fields)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)
                 ON CONFLICT(owner_id, account_id, id) DO UPDATE SET
                   thread_id = excluded.thread_id,
                   received_at = excluded.received_at,
                   flags = excluded.flags,
                   has_attachment = excluded.has_attachment,
                   cache_state = excluded.cache_state,
                   synced_at = MAX(a01_messages.synced_at, excluded.synced_at),
                   from_ = excluded.from_,
                   to_ = excluded.to_,
                   cc = excluded.cc,
                   bcc = excluded.bcc,
                   subject = excluded.subject,
                   preview = excluded.preview,
                   version = excluded.version,
                   dirty_fields = excluded.dirty_fields",
                params![
                    msg.owner_id,
                    msg.account_id,
                    msg.id,
                    msg.thread_id,
                    msg.received_at,
                    serde_json::to_string(&msg.flags)?,
                    i64::from(msg.has_attachment),
                    msg.cache_state.as_str(),
                    msg.synced_at,
                    msg.from,
                    msg.to,
                    msg.cc,
                    msg.bcc,
                    msg.subject,
                    msg.preview,
                    msg.version,
                    serde_json::to_string(&msg.dirty_fields)?
                ],
            )?;
            tx.execute(
                "DELETE FROM a01_message_tags
                   WHERE owner_id = ?1 AND account_id = ?2 AND message_id = ?3",
                params![msg.owner_id, msg.account_id, msg.id],
            )?;
            for tag in &msg.tag_ids {
                if tag.is_empty() {
                    continue;
                }
                tx.execute(
                    "INSERT OR IGNORE INTO a01_message_tags
                       (owner_id, account_id, message_id, tag_id, received_at)
                     VALUES (?1,?2,?3,?4,?5)",
                    params![msg.owner_id, msg.account_id, msg.id, tag, msg.received_at],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    pub fn a01_store_body(&self, body: &A01BodyRecord) -> Result<(), OfflineError> {
        self.a01_with_conn(|conn| {
            let text_body = if body.text_body.trim().is_empty() {
                html_to_text(&body.html_body)
            } else {
                body.text_body.clone()
            };
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            ensure_owner_account(&tx, &body.owner_id, &body.account_id)?;
            let synced_at: Option<i64> = tx
                .query_row(
                    "SELECT synced_at FROM a01_messages
                   WHERE owner_id = ?1 AND account_id = ?2 AND id = ?3",
                    params![body.owner_id, body.account_id, body.message_id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(synced_at) = synced_at else {
                return Err(OfflineError::Integrity(
                    "cannot cache body for unknown message".into(),
                ));
            };
            // A download must be newer than both the sync and the previous
            // download, even if the cached payload was cleared.
            if body.downloaded_at <= synced_at {
                return Ok(());
            }
            let changed = tx.execute(
                "INSERT INTO a01_bodies
                   (owner_id, account_id, id, html_body, text_body, inline_refs, downloaded_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7)
                 ON CONFLICT(owner_id, account_id, id) DO UPDATE SET
                   html_body = excluded.html_body,
                   text_body = excluded.text_body,
                   inline_refs = excluded.inline_refs,
                   downloaded_at = excluded.downloaded_at
                 WHERE excluded.downloaded_at > a01_bodies.downloaded_at",
                params![
                    body.owner_id,
                    body.account_id,
                    body.message_id,
                    body.html_body,
                    text_body,
                    body.inline_refs,
                    body.downloaded_at
                ],
            )?;
            if changed == 0 {
                return Ok(());
            }
            tx.execute(
                "UPDATE a01_messages SET cache_state = 'body_cached'
                   WHERE owner_id = ?1 AND account_id = ?2 AND id = ?3",
                params![body.owner_id, body.account_id, body.message_id],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Wipe every A01 owner-scoped row for `owner_id` (including the owner
    /// admission row). Other owners and Wave-1 v1-v3 tables are untouched.
    pub fn a01_wipe_owner(&self, owner_id: &str) -> Result<(), OfflineError> {
        parse_owner_id(owner_id)?;
        self.a01_with_conn(|conn| {
            self.a01_workspace.invalidate(Some(owner_id));
            self.invalidate_a02(Some(owner_id));
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            for table in [
                "exchange_sync",
                "a02_draft_attachments",
                "a02_outbox_attachments",
                "a02_drafts",
                "a02_outbox_items",
                "a02_send_rights",
                "a01_bodies",
                "a01_message_tags",
                "a01_messages",
                "a01_mailboxes",
                "a01_sync_status",
                "a01_offline_licenses",
            ] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE owner_id = ?1"),
                    params![owner_id],
                )?;
            }
            tx.execute(
                "DELETE FROM mail_owners WHERE owner_id = ?1",
                params![owner_id],
            )?;
            tx.commit()?;
            Ok(())
        })
    }
}

// ── Access gate & session ────────────────────────────────────────────────────

pub(crate) fn ensure_owner_account(
    conn: &Connection,
    owner_id: &str,
    account_id: &str,
) -> Result<(), OfflineError> {
    let parsed = parse_owner_id(owner_id)?;
    if parsed.account_id != account_id {
        return Err(OfflineError::Integrity("A01 owner/account mismatch".into()));
    }
    let row: Option<(String, i64, String)> = conn
        .query_row(
            "SELECT origin, user_id, account_id FROM mail_owners WHERE owner_id = ?1",
            [owner_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    match row {
        Some((origin, user_id, account))
            if origin == parsed.origin
                && user_id == parsed.user_id
                && account == parsed.account_id =>
        {
            Ok(())
        }
        Some(_) => Err(OfflineError::Integrity(
            "A01 mail_owners row does not match owner_id".into(),
        )),
        None => Err(OfflineError::Integrity("unknown A01 mail owner".into())),
    }
}

pub(crate) fn evaluate_access(
    conn: &Connection,
    owner_id: &str,
    account_id: &str,
    unlocked: bool,
    now_ms: i64,
) -> Result<A01AccessState, OfflineError> {
    Ok(
        match check_lease(conn, owner_id, account_id, unlocked, now_ms)? {
            Lease::ValidUntil(_) => A01AccessState::Allowed,
            Lease::Denied(state) => state,
        },
    )
}

enum Lease {
    ValidUntil(i64),
    Denied(A01AccessState),
}

fn check_lease(
    conn: &Connection,
    owner_id: &str,
    account_id: &str,
    unlocked: bool,
    now_ms: i64,
) -> Result<Lease, OfflineError> {
    if !unlocked {
        return Ok(Lease::Denied(A01AccessState::Locked));
    }
    if now_ms <= 0 {
        // Clock failure/default timestamp (0 or negative) must fail closed
        // instead of comparing against `expires_at` and allowing access.
        return Ok(Lease::Denied(A01AccessState::LicenseExpired));
    }
    let parsed = match parse_owner_id(owner_id) {
        Ok(parsed) => parsed,
        Err(_) => return Ok(Lease::Denied(A01AccessState::IdentityMismatch)),
    };
    if parsed.account_id != account_id {
        return Ok(Lease::Denied(A01AccessState::IdentityMismatch));
    }
    let owner_row: Option<(String, i64, String)> = conn
        .query_row(
            "SELECT origin, user_id, account_id FROM mail_owners WHERE owner_id = ?1",
            [owner_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    match owner_row {
        None => return Ok(Lease::Denied(A01AccessState::NotAdmitted)),
        Some((origin, user_id, account)) => {
            if origin != parsed.origin || user_id != parsed.user_id || account != parsed.account_id
            {
                return Ok(Lease::Denied(A01AccessState::IdentityMismatch));
            }
        }
    }
    let license: Option<(String, i64, i64)> = conn
        .query_row(
            "SELECT account_id, expires_at, revoked FROM a01_offline_licenses
               WHERE owner_id = ?1 AND account_id = ?2",
            params![owner_id, account_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    Ok(match license {
        None => Lease::Denied(A01AccessState::LicenseMissing),
        Some((account, _, _)) if account != account_id => {
            Lease::Denied(A01AccessState::IdentityMismatch)
        }
        Some((_, _, revoked)) if revoked != 0 => Lease::Denied(A01AccessState::LicenseRevoked),
        Some((_, expires_at, _)) if expires_at <= 0 || now_ms >= expires_at => {
            Lease::Denied(A01AccessState::LicenseExpired)
        }
        Some((_, expires_at, _)) => Lease::ValidUntil(expires_at),
    })
}

fn inbox_mailbox(
    conn: &Connection,
    owner_id: &str,
    account_id: &str,
) -> Result<Option<String>, OfflineError> {
    Ok(conn
        .query_row(
            "SELECT MIN(id) FROM a01_mailboxes
               WHERE owner_id = ?1 AND account_id = ?2 AND role = 'inbox'
               HAVING COUNT(*) = 1",
            params![owner_id, account_id],
            |r| r.get(0),
        )
        .optional()?)
}

fn build_coverage(
    conn: &Connection,
    owner_id: &str,
    account_id: &str,
    mailbox_id: &str,
    expires_at: i64,
) -> Result<A01Coverage, OfflineError> {
    let counts: (i64, i64, i64, i64) = conn.query_row(
        "SELECT COUNT(*),
                COALESCE(SUM(CASE
                  WHEN m.cache_state = 'body_cached' AND b.id IS NOT NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE
                  WHEN m.cache_state = 'not_downloaded' THEN 0
                  WHEN m.cache_state = 'body_cached' AND b.id IS NOT NULL THEN 0
                  ELSE 1 END), 0),
                COALESCE(SUM(CASE
                  WHEN m.cache_state = 'not_downloaded' THEN 1 ELSE 0 END), 0)
         FROM a01_messages m
         LEFT JOIN a01_bodies b
           ON b.owner_id = m.owner_id AND b.account_id = m.account_id AND b.id = m.id
         WHERE m.owner_id = ?1 AND m.account_id = ?2
           AND EXISTS (
             SELECT 1 FROM a01_message_tags t
              WHERE t.owner_id = m.owner_id AND t.account_id = m.account_id
                AND t.message_id = m.id AND t.tag_id = ?3)",
        params![owner_id, account_id, mailbox_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    type SyncStatusRow = (
        Option<i64>,
        Option<i64>,
        Option<i64>,
        i64,
        i64,
        String,
        String,
    );
    let status: Option<SyncStatusRow> = conn
        .query_row(
            "SELECT last_successful_sync_at, last_complete_at, window_start_at,
                    window_days, incomplete, running, last_error
               FROM a01_sync_status
              WHERE owner_id = ?1 AND account_id = ?2
                AND mailbox_id = ?3 AND folder = 'inbox'",
            params![owner_id, account_id, mailbox_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()?;
    let (
        last_sync_at,
        last_complete_at,
        window_start_at,
        window_days,
        incomplete,
        running,
        last_error,
    ) = match status {
        Some((last, complete, start, days, incomplete, running, error)) => (
            last.filter(|at| *at > 0),
            complete.filter(|at| *at > 0),
            start,
            Some(days),
            incomplete != 0 || running != "idle" || !error.is_empty(),
            running,
            if error.is_empty() { None } else { Some(error) },
        ),
        None => (None, None, None, None, true, "idle".into(), None),
    };
    Ok(A01Coverage {
        access: A01AccessState::Allowed,
        offline_lease_expires_at: Some(expires_at),
        scope: "personal-inbox".into(),
        folder: "inbox".into(),
        mailbox_id: Some(mailbox_id.to_string()),
        last_sync_at,
        last_complete_at,
        window_start_at,
        window_days,
        incomplete,
        cache_incomplete: incomplete
            || last_sync_at.is_none()
            || last_complete_at < last_sync_at
            || window_days != Some(0)
            || window_start_at.is_some()
            || counts.0 != counts.1,
        running,
        last_error,
        messages: counts.0 as usize,
        body_cached: counts.1 as usize,
        metadata_only: counts.2 as usize,
        not_downloaded: counts.3 as usize,
    })
}

/// One active reader per OfflineCore. Arc identity distinguishes successive
/// sessions for the same owner. No message data is retained here.
#[derive(Default)]
pub(crate) struct A01Workspace(Mutex<Option<(Arc<str>, A01AccessState)>>);

impl A01Workspace {
    pub(crate) fn invalidate(&self, owner: Option<&str>) {
        if let Ok(mut active) = self.0.lock() {
            if owner.is_none() || active.as_ref().map(|(id, _)| id.as_ref()) == owner {
                *active = None;
            }
        }
    }
}

/// Owner-scoped, cold-startable A01 read session.
///
/// A freshly opened session is **locked** (cold-start default). `unlock`
/// validates the owner admission row and the persisted offline license before
/// allowing reads. Every read re-evaluates the license and identity, so a
/// revocation/expiry written by an online revalidation fails closed even for
/// an already-unlocked session. Lock or replacement invalidates prior handles
/// on this core. Separate processes must receive their own lock notification.
/// Consumers must discard previously returned values when access changes.
pub struct A01Session {
    core: Arc<OfflineCore>,
    owner_id: Arc<str>,
    account_id: String,
}

impl A01Session {
    pub fn open(
        core: Arc<OfflineCore>,
        owner_id: impl Into<String>,
        account_id: impl Into<String>,
    ) -> Self {
        Self {
            core,
            owner_id: Arc::from(owner_id.into()),
            account_id: account_id.into(),
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.core.a01_workspace.0.lock().is_ok_and(|active| {
            matches!(active.as_ref(), Some((id, A01AccessState::Allowed)) if Arc::ptr_eq(id, &self.owner_id))
        })
    }

    pub fn lock(&mut self) {
        self.core.a01_workspace.invalidate(None);
    }

    pub fn switch_account(&mut self, owner_id: impl Into<String>, account_id: impl Into<String>) {
        self.lock();
        self.owner_id = Arc::from(owner_id.into());
        self.account_id = account_id.into();
    }

    pub fn unlock(&mut self, now_ms: i64) -> Result<A01AccessState, OfflineError> {
        self.core.a01_with_conn(|conn| {
            let mut active = self
                .core
                .a01_workspace
                .0
                .lock()
                .map_err(|_| OfflineError::Database("workspace lock poisoned".into()))?;
            *active = None;
            let tx = conn.unchecked_transaction()?;
            let state = evaluate_access(&tx, &self.owner_id, &self.account_id, true, now_ms)?;
            tx.commit()?;
            *active = Some((self.owner_id.clone(), state));
            Ok(state)
        })
    }

    // Always take stores before the workspace lock. The snapshot includes the
    // access check, coverage, count and page even with a second WAL writer.
    fn read<T>(
        &self,
        now_ms: i64,
        denied: impl FnOnce(A01AccessState) -> T,
        read: impl FnOnce(&Connection, &str, i64) -> Result<T, OfflineError>,
    ) -> Result<T, OfflineError> {
        self.with_lease(now_ms, denied, |conn, owner, expires_at| {
            inbox_mailbox(conn, owner, &self.account_id)?
                .map(|mailbox_id| read(conn, &mailbox_id, expires_at))
                .transpose()
        })
    }

    // Keep the active owner and license stable through the local transaction.
    // None means the caller could not establish its scope and rolls back.
    pub(crate) fn with_lease<T>(
        &self,
        now_ms: i64,
        denied: impl FnOnce(A01AccessState) -> T,
        run: impl FnOnce(&Connection, &str, i64) -> Result<Option<T>, OfflineError>,
    ) -> Result<T, OfflineError> {
        self.core.a01_with_conn(|conn| {
            let mut active = self
                .core
                .a01_workspace
                .0
                .lock()
                .map_err(|_| OfflineError::Database("workspace lock poisoned".into()))?;
            let Some((_, state)) = active
                .as_mut()
                .filter(|(id, _)| Arc::ptr_eq(id, &self.owner_id))
            else {
                return Ok(denied(A01AccessState::Locked));
            };
            if *state != A01AccessState::Allowed {
                return Ok(denied(*state));
            }
            // A failed read or observed denial requires an explicit unlock,
            // even if the local clock rolls back or a new license arrives.
            *state = A01AccessState::Locked;
            let tx = conn.unchecked_transaction()?;
            let expires_at = match check_lease(&tx, &self.owner_id, &self.account_id, true, now_ms)?
            {
                Lease::ValidUntil(expires_at) => expires_at,
                Lease::Denied(access) => {
                    *state = access;
                    return Ok(denied(access));
                }
            };
            let Some(result) = run(&tx, &self.owner_id, expires_at)? else {
                *state = A01AccessState::ScopeUnconfirmed;
                return Ok(denied(*state));
            };
            tx.commit()?;
            *state = A01AccessState::Allowed;
            Ok(result)
        })
    }

    pub fn coverage(&self, now_ms: i64) -> Result<A01Coverage, OfflineError> {
        self.read(
            now_ms,
            A01Coverage::denied,
            |conn, mailbox_id, expires_at| {
                build_coverage(
                    conn,
                    &self.owner_id,
                    &self.account_id,
                    mailbox_id,
                    expires_at,
                )
            },
        )
    }

    pub fn list(
        &self,
        limit: usize,
        offset: usize,
        now_ms: i64,
    ) -> Result<A01ListResult, OfflineError> {
        let denied = |state| A01ListResult {
            access: state,
            rows: Vec::new(),
            total: 0,
            coverage: A01Coverage::denied(state),
        };
        self.read(now_ms, denied, |conn, mailbox_id, expires_at| {
            let coverage = build_coverage(
                conn,
                &self.owner_id,
                &self.account_id,
                mailbox_id,
                expires_at,
            )?;
            let effective_limit = limit.min(10_000) as i64;
            let effective_offset = i64::try_from(offset).unwrap_or(i64::MAX);
            let mut stmt = conn.prepare(
                "SELECT m.id, m.received_at, m.subject, m.from_, m.preview,
                        m.cache_state, (b.id IS NOT NULL)
                   FROM a01_messages m
                   LEFT JOIN a01_bodies b
                     ON b.owner_id = m.owner_id AND b.account_id = m.account_id
                    AND b.id = m.id
                  WHERE m.owner_id = ?1 AND m.account_id = ?2
                    AND EXISTS (
                      SELECT 1 FROM a01_message_tags t
                       WHERE t.owner_id = m.owner_id AND t.account_id = m.account_id
                         AND t.message_id = m.id AND t.tag_id = ?3)
                  ORDER BY m.received_at DESC, m.id ASC
                  LIMIT ?4 OFFSET ?5",
            )?;
            let rows = stmt
                .query_map(
                    params![
                        self.owner_id.as_ref(),
                        self.account_id,
                        mailbox_id,
                        effective_limit,
                        effective_offset
                    ],
                    |r| {
                        let raw_state: String = r.get(5)?;
                        let has_body: bool = r.get(6)?;
                        let cache_state = effective_state(&raw_state, has_body);
                        let marker = cache_state == A01CacheState::NotDownloaded;
                        Ok(A01ListRow {
                            id: r.get(0)?,
                            received_at: r.get(1)?,
                            subject: if marker { String::new() } else { r.get(2)? },
                            from: if marker { String::new() } else { r.get(3)? },
                            snippet: if marker { String::new() } else { r.get(4)? },
                            cache_state,
                        })
                    },
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(A01ListResult {
                access: A01AccessState::Allowed,
                rows,
                total: coverage.messages,
                coverage,
            })
        })
    }

    pub fn search(
        &self,
        query: &str,
        limit: usize,
        offset: usize,
        now_ms: i64,
    ) -> Result<A01SearchResult, OfflineError> {
        let denied = |state| denied_search(state, limit, offset);
        self.read(now_ms, denied, |conn, mailbox_id, expires_at| {
            let coverage = build_coverage(
                conn,
                &self.owner_id,
                &self.account_id,
                mailbox_id,
                expires_at,
            )?;
            let parsed = parse_search_query(query);
            let effective_limit = limit.min(10_000);
            let has_filters = !parsed.text_terms.is_empty()
                || !parsed.structured.is_empty()
                || parsed.has_attachment.is_some();
            let uncached_count = coverage.metadata_only + coverage.not_downloaded;
            let has_coverage_gap = coverage.cache_incomplete;
            let unsupported_notice = if parsed.unsupported.is_empty() {
                None
            } else {
                Some(format!(
                    "Offline search does not support: {}.",
                    parsed.unsupported.join(", ")
                ))
            };
            if !has_filters && !query.trim().is_empty() && !parsed.unsupported.is_empty() {
                return Ok(A01SearchResult {
                    access: A01AccessState::Allowed,
                    state: A01SearchState::Unsupported,
                    hits: Vec::new(),
                    total: 0,
                    unknown: 0,
                    limit: effective_limit,
                    offset,
                    truncated: false,
                    unsupported: parsed.unsupported,
                    incomplete: true,
                    coverage: coverage.clone(),
                    uncached_notice: unsupported_notice,
                });
            }
            let text_query = !parsed.text_terms.is_empty();
            let (where_sql, where_params) = build_search_where(
                &self.owner_id,
                &self.account_id,
                mailbox_id,
                &parsed,
                text_query,
            );
            let count_sql = format!(
                "SELECT COUNT(*)
                   FROM a01_messages m
                   LEFT JOIN a01_bodies b
                     ON b.owner_id = m.owner_id AND b.account_id = m.account_id AND b.id = m.id
                  WHERE {where_sql}"
            );
            let total: i64 =
                conn.query_row(&count_sql, params_from_iter(where_params.iter()), |r| {
                    r.get(0)
                })?;
            let mut row_params = where_params.clone();
            row_params.push(SqlValue::Integer(effective_limit as i64));
            row_params.push(SqlValue::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));
            let select_sql = format!(
                "SELECT m.id, m.received_at, m.subject, m.from_, m.preview,
                        m.cache_state, (b.id IS NOT NULL),
                        CASE WHEN m.cache_state = 'body_cached' THEN b.text_body END
                   FROM a01_messages m
                   LEFT JOIN a01_bodies b
                     ON b.owner_id = m.owner_id AND b.account_id = m.account_id AND b.id = m.id
                  WHERE {where_sql}
                  ORDER BY m.received_at DESC, m.id ASC
                  LIMIT ? OFFSET ?"
            );
            let mut stmt = conn.prepare(&select_sql)?;
            let hits = stmt
                .query_map(params_from_iter(row_params.iter()), |r| {
                    let raw_state: String = r.get(5)?;
                    let has_body: bool = r.get(6)?;
                    let preview: String = r.get(4)?;
                    let text_body: Option<String> = r.get(7)?;
                    let cache_state = effective_state(&raw_state, has_body);
                    let snippet = snippet_for(&preview, text_body.as_deref().unwrap_or(""));
                    Ok(A01SearchHit {
                        id: r.get(0)?,
                        received_at: r.get(1)?,
                        subject: r.get(2)?,
                        from: r.get(3)?,
                        snippet,
                        cache_state,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let unknown = if text_query {
                count_metadata_only(conn, &self.owner_id, &self.account_id, mailbox_id, &parsed)?
                    as usize
            } else {
                0
            };
            let total_usize = total as usize;
            let truncated = offset.saturating_add(hits.len()) < total_usize;
            let state = if total > 0 {
                A01SearchState::Hits
            } else if !parsed.unsupported.is_empty() {
                A01SearchState::Unsupported
            } else if has_coverage_gap {
                A01SearchState::NoLocalMatchWithUncached
            } else {
                A01SearchState::NoLocalMatch
            };
            let mut notice_parts = Vec::new();
            if coverage.metadata_only > 0 {
                notice_parts.push(format!(
                    "{} message(s) are metadata-only. Their bodies are not downloaded.",
                    coverage.metadata_only
                ));
            }
            if coverage.not_downloaded > 0 {
                notice_parts.push(format!(
                    "{} message(s) are not downloaded.",
                    coverage.not_downloaded
                ));
            }
            let mut coverage_gap_reasons = Vec::new();
            if coverage.last_sync_at.is_none() {
                coverage_gap_reasons.push("inbox has never completed a local sync");
            } else if coverage.last_complete_at < coverage.last_sync_at {
                coverage_gap_reasons
                    .push("inbox coverage has not been confirmed by a complete sync");
            }
            if coverage.incomplete {
                coverage_gap_reasons.push("last local sync was incomplete");
            }
            if coverage.window_days.unwrap_or(0) != 0 || coverage.window_start_at.is_some() {
                coverage_gap_reasons.push("local cache is limited to the synced window");
            }
            if !coverage_gap_reasons.is_empty() {
                notice_parts.push(format!(
                    "Local cache coverage is limited because {}.",
                    coverage_gap_reasons.join(" and ")
                ));
            }
            if has_coverage_gap && total == 0 {
                notice_parts.push(
                    "The local index cannot confirm whether content outside the cache matches."
                        .into(),
                );
            } else if text_query && uncached_count > 0 {
                notice_parts.push(
                    "Only messages with cached bodies were searched. Other messages are not \
                     included in text hits."
                        .into(),
                );
            }
            if let Some(unsupported) = &unsupported_notice {
                notice_parts.push(unsupported.clone());
            }
            let uncached_notice = if notice_parts.is_empty() {
                None
            } else {
                Some(notice_parts.join(" "))
            };
            let incomplete = has_coverage_gap || !parsed.unsupported.is_empty();
            Ok(A01SearchResult {
                access: A01AccessState::Allowed,
                state,
                hits,
                total: total_usize,
                unknown,
                limit: effective_limit,
                offset,
                truncated,
                unsupported: parsed.unsupported,
                incomplete,
                coverage,
                uncached_notice,
            })
        })
    }

    pub fn get_body(&self, message_id: &str, now_ms: i64) -> Result<A01BodyResult, OfflineError> {
        let denied = |state| A01BodyResult {
            access: state,
            offline_lease_expires_at: None,
            message_id: message_id.to_string(),
            state: if state == A01AccessState::ScopeUnconfirmed {
                A01BodyState::ScopeUnconfirmed
            } else {
                A01BodyState::Denied
            },
            subject: None,
            snippet: None,
            body: None,
        };
        self.read(now_ms, denied, |conn, mailbox_id, expires_at| {
            type BodyRow = (
                String,
                String,
                String,
                bool,
                Option<String>,
                Option<String>,
                Option<String>,
                Option<i64>,
            );
            let row: Option<BodyRow> = conn
                .query_row(
                    "SELECT m.subject, m.preview, m.cache_state, (b.id IS NOT NULL),
                            b.html_body, b.text_body, b.inline_refs, b.downloaded_at
                       FROM a01_messages m
                       LEFT JOIN a01_bodies b
                         ON b.owner_id = m.owner_id AND b.account_id = m.account_id
                        AND b.id = m.id
                      WHERE m.owner_id = ?1 AND m.account_id = ?2 AND m.id = ?3
                        AND m.cache_state <> 'not_downloaded'
                        AND EXISTS (
                          SELECT 1 FROM a01_message_tags t
                           WHERE t.owner_id = m.owner_id AND t.account_id = m.account_id
                             AND t.message_id = m.id AND t.tag_id = ?4)",
                    params![
                        self.owner_id.as_ref(),
                        self.account_id,
                        message_id,
                        mailbox_id
                    ],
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
            let Some((subject, preview, raw_state, has_body, html, text, refs, downloaded)) = row
            else {
                return Ok(A01BodyResult {
                    access: A01AccessState::Allowed,
                    offline_lease_expires_at: Some(expires_at),
                    message_id: message_id.to_string(),
                    state: A01BodyState::NotDownloaded,
                    subject: None,
                    snippet: None,
                    body: None,
                });
            };
            let cache_state = effective_state(&raw_state, has_body);
            let (state, body) = match cache_state {
                A01CacheState::BodyCached => (
                    A01BodyState::BodyCached,
                    Some(A01BodyContent {
                        html_body: html.unwrap_or_default(),
                        text_body: text.unwrap_or_default(),
                        inline_refs: refs.unwrap_or_else(|| "[]".into()),
                        downloaded_at: downloaded.unwrap_or(0),
                    }),
                ),
                A01CacheState::MetadataOnly => (A01BodyState::MetadataOnly, None),
                A01CacheState::NotDownloaded => (A01BodyState::NotDownloaded, None),
            };
            Ok(A01BodyResult {
                access: A01AccessState::Allowed,
                offline_lease_expires_at: Some(expires_at),
                message_id: message_id.to_string(),
                state,
                subject: Some(subject),
                snippet: Some(preview),
                body,
            })
        })
    }
}

fn denied_search(access: A01AccessState, limit: usize, offset: usize) -> A01SearchResult {
    let unconfirmed = access == A01AccessState::ScopeUnconfirmed;
    A01SearchResult {
        access,
        state: if unconfirmed {
            A01SearchState::ScopeUnconfirmed
        } else {
            A01SearchState::Denied
        },
        hits: Vec::new(),
        total: 0,
        unknown: 0,
        limit: limit.min(10_000),
        offset,
        truncated: false,
        unsupported: Vec::new(),
        incomplete: true,
        coverage: A01Coverage::denied(access),
        uncached_notice: unconfirmed.then(|| {
            "Offline inbox scope is unconfirmed. Sync online to confirm the cached range.".into()
        }),
    }
}

// ── Search parsing and SQL ───────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterField {
    From,
    To,
    Cc,
    Bcc,
    Subject,
}

impl FilterField {
    fn column(self) -> &'static str {
        match self {
            FilterField::From => "m.from_",
            FilterField::To => "m.to_",
            FilterField::Cc => "m.cc",
            FilterField::Bcc => "m.bcc",
            FilterField::Subject => "m.subject",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StructuredFilter {
    field: FilterField,
    value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSearch {
    text_terms: Vec<String>,
    structured: Vec<StructuredFilter>,
    has_attachment: Option<bool>,
    unsupported: Vec<String>,
}

fn push_unsupported(unsupported: &mut Vec<String>, op: &str) {
    if !unsupported.iter().any(|existing| existing == op) {
        unsupported.push(op.to_string());
    }
}

fn parse_search_query(raw: &str) -> ParsedSearch {
    let mut parsed = ParsedSearch {
        text_terms: Vec::new(),
        structured: Vec::new(),
        has_attachment: None,
        unsupported: Vec::new(),
    };
    if raw.contains('\0') {
        parsed.unsupported.push("NUL".into());
        return parsed;
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        if chars[i] == '"' {
            i += 1;
            let mut phrase = String::new();
            while i < chars.len() && chars[i] != '"' {
                phrase.push(chars[i]);
                i += 1;
            }
            if i < chars.len() && chars[i] == '"' {
                i += 1;
            }
            if !phrase.is_empty() {
                parsed.text_terms.push(phrase);
            }
            continue;
        }
        let start = i;
        while i < chars.len() && !chars[i].is_whitespace() && chars[i] != ':' && chars[i] != '"' {
            i += 1;
        }
        let looks_like_key = i > start && i < chars.len() && chars[i] == ':';
        let key: String = chars[start..i].iter().collect();
        let key_valid =
            !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if looks_like_key && key_valid {
            i += 1;
            let mut value = String::new();
            if i < chars.len() && chars[i] == '"' {
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    value.push(chars[i]);
                    i += 1;
                }
                if i < chars.len() && chars[i] == '"' {
                    i += 1;
                }
            } else {
                while i < chars.len() && !chars[i].is_whitespace() {
                    value.push(chars[i]);
                    i += 1;
                }
            }
            let lower = key.to_ascii_lowercase();
            match lower.as_str() {
                "from" => parsed.structured.push(StructuredFilter {
                    field: FilterField::From,
                    value,
                }),
                "to" => parsed.structured.push(StructuredFilter {
                    field: FilterField::To,
                    value,
                }),
                "cc" => parsed.structured.push(StructuredFilter {
                    field: FilterField::Cc,
                    value,
                }),
                "bcc" => parsed.structured.push(StructuredFilter {
                    field: FilterField::Bcc,
                    value,
                }),
                "subject" => parsed.structured.push(StructuredFilter {
                    field: FilterField::Subject,
                    value,
                }),
                "has" => match value.to_ascii_lowercase().as_str() {
                    "attachment" | "attachments" => parsed.has_attachment = Some(true),
                    "none" | "noattachment" | "no-attachment" => {
                        parsed.has_attachment = Some(false)
                    }
                    _ => push_unsupported(&mut parsed.unsupported, "has"),
                },
                "in" => {
                    if !value.eq_ignore_ascii_case("inbox") {
                        push_unsupported(&mut parsed.unsupported, "in");
                    }
                }
                other => push_unsupported(&mut parsed.unsupported, other),
            }
            continue;
        }
        // Not an operator: consume the rest of this token, unquoting any
        // embedded quoted segment.
        let mut word = key;
        if i < chars.len() && chars[i] == ':' {
            word.push(':');
            i += 1;
        }
        while i < chars.len() && !chars[i].is_whitespace() {
            if chars[i] == '"' {
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    word.push(chars[i]);
                    i += 1;
                }
                if i < chars.len() && chars[i] == '"' {
                    i += 1;
                }
            } else {
                word.push(chars[i]);
                i += 1;
            }
        }
        if !word.is_empty() {
            parsed.text_terms.push(word);
        }
    }
    parsed
}

fn escape_like(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' | '%' | '_' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn push_structured_clauses(
    parsed: &ParsedSearch,
    clauses: &mut Vec<String>,
    params_vec: &mut Vec<SqlValue>,
) {
    for filter in &parsed.structured {
        clauses.push(format!("{} LIKE ? ESCAPE '\\'", filter.field.column()));
        params_vec.push(SqlValue::Text(format!("%{}%", escape_like(&filter.value))));
    }
    if let Some(has_attachment) = parsed.has_attachment {
        clauses.push("m.has_attachment = ?".into());
        params_vec.push(SqlValue::Integer(i64::from(has_attachment)));
    }
}

fn base_scope_clauses(
    owner_id: &str,
    account_id: &str,
    mailbox_id: &str,
) -> (Vec<String>, Vec<SqlValue>) {
    (
        vec![
            "m.owner_id = ?".into(),
            "m.account_id = ?".into(),
            "EXISTS (SELECT 1 FROM a01_message_tags t \
             WHERE t.owner_id = m.owner_id AND t.account_id = m.account_id \
               AND t.message_id = m.id AND t.tag_id = ?)"
                .into(),
        ],
        vec![
            SqlValue::Text(owner_id.to_string()),
            SqlValue::Text(account_id.to_string()),
            SqlValue::Text(mailbox_id.to_string()),
        ],
    )
}

const BODY_CACHED_EFFECTIVE: &str = "(m.cache_state = 'body_cached' AND b.id IS NOT NULL)";
const METADATA_ONLY_EFFECTIVE: &str =
    "(m.cache_state = 'metadata_only' OR (m.cache_state = 'body_cached' AND b.id IS NULL))";

fn build_search_where(
    owner_id: &str,
    account_id: &str,
    mailbox_id: &str,
    parsed: &ParsedSearch,
    text_query: bool,
) -> (String, Vec<SqlValue>) {
    let (mut clauses, mut params_vec) = base_scope_clauses(owner_id, account_id, mailbox_id);
    if text_query {
        clauses.push(BODY_CACHED_EFFECTIVE.into());
    } else {
        clauses.push(format!(
            "({BODY_CACHED_EFFECTIVE} OR {METADATA_ONLY_EFFECTIVE})"
        ));
    }
    push_structured_clauses(parsed, &mut clauses, &mut params_vec);
    if text_query {
        for term in &parsed.text_terms {
            let pattern = format!("%{}%", escape_like(term));
            clauses.push(
                "(m.subject LIKE ? ESCAPE '\\' \
                  OR b.text_body LIKE ? ESCAPE '\\' \
                  OR m.from_ LIKE ? ESCAPE '\\' \
                  OR m.to_ LIKE ? ESCAPE '\\' \
                  OR m.cc LIKE ? ESCAPE '\\' \
                  OR m.bcc LIKE ? ESCAPE '\\')"
                    .into(),
            );
            for _ in 0..6 {
                params_vec.push(SqlValue::Text(pattern.clone()));
            }
        }
    }
    (clauses.join(" AND "), params_vec)
}

fn count_metadata_only(
    conn: &Connection,
    owner_id: &str,
    account_id: &str,
    mailbox_id: &str,
    parsed: &ParsedSearch,
) -> Result<i64, OfflineError> {
    let (mut clauses, mut params_vec) = base_scope_clauses(owner_id, account_id, mailbox_id);
    clauses.push(METADATA_ONLY_EFFECTIVE.into());
    push_structured_clauses(parsed, &mut clauses, &mut params_vec);
    let sql = format!(
        "SELECT COUNT(*)
           FROM a01_messages m
           LEFT JOIN a01_bodies b
             ON b.owner_id = m.owner_id AND b.account_id = m.account_id AND b.id = m.id
          WHERE {}",
        clauses.join(" AND ")
    );
    let count: i64 = conn.query_row(&sql, params_from_iter(params_vec.iter()), |r| r.get(0))?;
    Ok(count)
}

fn effective_state(raw_state: &str, has_body: bool) -> A01CacheState {
    match raw_state {
        "not_downloaded" => A01CacheState::NotDownloaded,
        "metadata_only" => A01CacheState::MetadataOnly,
        "body_cached" if has_body => A01CacheState::BodyCached,
        _ => A01CacheState::MetadataOnly,
    }
}

fn snippet_for(preview: &str, text_body: &str) -> String {
    let base = if !preview.trim().is_empty() {
        preview
    } else {
        text_body
    };
    base.trim().chars().take(160).collect()
}

fn html_to_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let chars: Vec<char> = html.chars().collect();
    let mut i = 0;
    let mut last_space = false;
    let starts_markup = |&ch: &char| ch.is_ascii_alphabetic() || matches!(ch, '/' | '!' | '?');
    let tag_boundary = |&ch: &char| ch.is_ascii_whitespace() || matches!(ch, '/' | '>');
    let push_char = |out: &mut String, last_space: &mut bool, ch: char| {
        if ch.is_whitespace() {
            if !*last_space && !out.is_empty() {
                out.push(' ');
                *last_space = true;
            }
        } else {
            out.push(ch);
            *last_space = false;
        }
    };
    while i < chars.len() {
        // A literal comparison such as "2 < 3" does not start markup.
        if chars[i] == '<' && chars.get(i + 1).is_some_and(starts_markup) {
            // Comments can contain both quotes and tag delimiters.
            if chars[i..].starts_with(&['<', '!', '-', '-']) {
                i += 4;
                while i < chars.len() && !chars[i..].starts_with(&['-', '-', '>']) {
                    i += 1;
                }
                i += 3;
                continue;
            }
            i += 1;
            // Inline formatting can split a single searchable word. Only
            // separate text across block or line boundaries.
            let start = i + usize::from(chars.get(i) == Some(&'/'));
            let tag: String = chars[start..]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                .to_ascii_lowercase();
            let raw_text = start == i
                && matches!(tag.as_str(), "style" | "script")
                && chars.get(start + tag.len()).is_some_and(tag_boundary);
            // A quoted attribute may contain '>' without ending the tag.
            let mut quote = None;
            while i < chars.len() {
                let ch = chars[i];
                i += 1;
                match quote {
                    Some(delimiter) if ch == delimiter => quote = None,
                    None if matches!(ch, '"' | '\'') => quote = Some(ch),
                    None if ch == '>' => break,
                    _ => {}
                }
            }
            // CSS and scripts can contain '<'. Resume at the matching end
            // tag so their contents never become search terms or snippets.
            if raw_text {
                while i < chars.len() {
                    let end = i + 2 + tag.len();
                    if chars[i..].starts_with(&['<', '/'])
                        && chars.get(end).is_some_and(tag_boundary)
                        && chars[i + 2..end]
                            .iter()
                            .map(char::to_ascii_lowercase)
                            .eq(tag.chars())
                    {
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            if matches!(
                tag.as_str(),
                "br" | "hr"
                    | "p"
                    | "div"
                    | "li"
                    | "td"
                    | "th"
                    | "tr"
                    | "h1"
                    | "h2"
                    | "h3"
                    | "h4"
                    | "h5"
                    | "h6"
                    | "blockquote"
                    | "pre"
                    | "section"
            ) {
                push_char(&mut out, &mut last_space, ' ');
            }
            continue;
        }
        if chars[i] == '&' {
            let mut end = i + 1;
            // Keep one leading zero so malformed &#0x41; stays literal.
            // Nine bytes fit #0 plus seven decimal digits or #x0 plus six hex digits.
            let mut entity = String::new();
            while let Some(&ch) = chars.get(end) {
                if entity.len() == 9 || !(ch.is_ascii_alphanumeric() || ch == '#') {
                    break;
                }
                if ch != '0' || !matches!(entity.as_str(), "#0" | "#x0" | "#X0") {
                    entity.push(ch);
                }
                end += 1;
            }
            if end < chars.len() && chars[end] == ';' {
                let decoded = match entity.as_str() {
                    "amp" | "AMP" => Some('&'),
                    "lt" | "LT" => Some('<'),
                    "gt" | "GT" => Some('>'),
                    "quot" | "QUOT" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some(' '),
                    numeric if numeric.starts_with('#') => {
                        let value = &numeric[1..];
                        let code = if let Some(hex) = value.strip_prefix(['x', 'X']) {
                            u32::from_str_radix(hex, 16)
                        } else {
                            value.parse()
                        };
                        code.ok().and_then(char::from_u32).filter(|ch| *ch != '\0')
                    }
                    _ => None,
                };
                if let Some(ch) = decoded {
                    push_char(&mut out, &mut last_space, ch);
                    i = end + 1;
                    continue;
                }
            }
        }
        push_char(&mut out, &mut last_space, chars[i]);
        i += 1;
    }
    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_and_sync_writes_exclude_owner_wipe_after_admission() {
        use guard_core::GuardCore;
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
        let guard = GuardCore::new_with_key(path("guard.db"), [7; 32]).unwrap();
        let writer = OfflineCore::for_shell(guard.clone());
        let other = OfflineCore::for_shell(guard);
        for core in [&writer, &other] {
            core.open_store("mail".into(), path("mail.db"), "standard".into())
                .unwrap();
        }
        let owner = writer
            .a01_register_owner(&A01OwnerRecord::new(
                "https://mail.example.test",
                3,
                "7",
                "a@example.test",
                1,
                1,
            ))
            .unwrap();
        other
            .a01_with_conn(|conn| {
                conn.busy_timeout(std::time::Duration::ZERO)?;
                Ok(())
            })
            .unwrap();
        // Race a second WAL writer on the first BEGIN or INSERT after admission.
        let (send, attempts) = std::sync::mpsc::channel();
        let competing = other.clone();
        let target = owner.clone();
        writer
            .a01_with_conn(|conn| {
                let mut admitted = false;
                conn.authorizer(Some(move |ctx: AuthContext<'_>| {
                    match ctx.action {
                        AuthAction::Read {
                            table_name: "mail_owners",
                            column_name: "origin",
                            ..
                        } => admitted = true,
                        AuthAction::Transaction { .. } | AuthAction::Insert { .. } if admitted => {
                            admitted = false;
                            let _ = send.send(competing.a01_wipe_owner(&target));
                        }
                        _ => {}
                    }
                    Authorization::Allow
                }))?;
                Ok(())
            })
            .unwrap();
        let mailbox = A01MailboxRecord::new(&owner, "7", "folder", "inbox");
        let status = A01SyncStatusRecord::new(&owner, "7", "folder", "inbox", Some(2));
        writer.a01_put_mailbox(&mailbox).unwrap();
        assert!(matches!(
            attempts.try_recv(),
            Ok(Err(OfflineError::Database(_)))
        ));
        writer.a01_set_sync_status(&status).unwrap();
        assert!(matches!(
            attempts.try_recv(),
            Ok(Err(OfflineError::Database(_)))
        ));
        writer
            .a01_set_offline_license(&owner, "7", 100, false, 2)
            .unwrap();
        assert!(matches!(
            attempts.try_recv(),
            Ok(Err(OfflineError::Database(_)))
        ));
        writer
            .a02_set_send_right(&owner, "7", "sender", true, 2)
            .unwrap();
        assert!(matches!(
            attempts.try_recv(),
            Ok(Err(OfflineError::Database(_)))
        ));

        other.a01_wipe_owner(&owner).unwrap();
        assert!(matches!(
            writer.a01_put_mailbox(&mailbox),
            Err(OfflineError::Integrity(_))
        ));
        assert!(matches!(
            writer.a01_set_sync_status(&status),
            Err(OfflineError::Integrity(_))
        ));
        assert!(matches!(
            writer.a01_set_offline_license(&owner, "7", 100, false, 3),
            Err(OfflineError::Integrity(_))
        ));
        assert!(matches!(
            writer.a02_set_send_right(&owner, "7", "sender", true, 3),
            Err(OfflineError::Integrity(_))
        ));
    }

    #[test]
    fn search_uses_one_snapshot_when_another_connection_evicts_a_hit_after_count() {
        use guard_core::GuardCore;
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

        let dir = tempfile::tempdir().unwrap();
        let guard = GuardCore::new_with_key(
            dir.path().join("guard.db").to_string_lossy().into_owned(),
            [7; 32],
        )
        .unwrap();
        let open = || {
            let core = OfflineCore::for_shell(guard.clone());
            core.open_store(
                "mail".into(),
                dir.path().join("mail.db").to_string_lossy().into_owned(),
                "standard".into(),
            )
            .unwrap();
            core
        };
        let reader = open();
        let writer = open();
        let owner = writer
            .a01_register_owner(&A01OwnerRecord::new(
                "https://mail.example.test",
                3,
                "7",
                "a@example.test",
                1,
                1,
            ))
            .unwrap();
        writer
            .a01_set_offline_license(&owner, "7", 100, false, 1)
            .unwrap();
        writer
            .a01_put_mailbox(&A01MailboxRecord::new(&owner, "7", "folder", "inbox"))
            .unwrap();
        let mut message =
            A01MessageRecord::new(&owner, "7", "m", "notice", A01CacheState::MetadataOnly, 1);
        message.tag_ids.push("folder".into());
        writer.a01_upsert_message(&message).unwrap();
        let mut body = A01BodyRecord::new(&owner, "7", "m", "");
        body.downloaded_at = 1;
        body.html_body = "<div>预<b>算</b><br/>Q&#49; &#x672C;月</div>".into();
        body.inline_refs = r#"["cid:old"]"#.into();
        writer.a01_store_body(&body).unwrap();
        let mut session = A01Session::open(reader.clone(), &owner, "7");
        assert_eq!(session.unlock(2).unwrap(), A01AccessState::Allowed);
        // The page selects preview, while the preceding count does not.
        // Commit on the other WAL connection exactly at page preparation.
        reader
            .a01_with_conn(|conn| {
                let mut evicted = false;
                conn.authorizer(Some(move |ctx: AuthContext<'_>| {
                    if !evicted
                        && matches!(
                            ctx.action,
                            AuthAction::Read {
                                table_name: "a01_messages",
                                column_name: "preview",
                                ..
                            }
                        )
                    {
                        evicted = true;
                        message.synced_at = 2;
                        message.cache_state = A01CacheState::NotDownloaded;
                        writer.a01_upsert_message(&message).unwrap();
                    }
                    Authorization::Allow
                }))?;
                Ok(())
            })
            .unwrap();
        let first = session.search("预算 Q1 本月", 10, 0, 2).unwrap();
        assert_eq!(
            (first.total, first.hits.len(), first.coverage.body_cached),
            (1, 1, 1)
        );
        assert_eq!(first.hits[0].snippet, "预算 Q1 本月");
        let next = session.search("预算", 10, 0, 2).unwrap();
        assert_eq!(
            (next.total, next.hits.len(), next.coverage.not_downloaded),
            (0, 0, 1)
        );
        assert_eq!(next.state, A01SearchState::NoLocalMatchWithUncached);
        reader
            .a01_with_conn(|conn| {
                let cleared: bool = conn.query_row(
                    "SELECT html_body = '' AND text_body = '' AND inline_refs = '[]'
                            AND downloaded_at = 1
                       FROM a01_bodies WHERE owner_id = ?1 AND account_id = '7' AND id = 'm'",
                    [&owner],
                    |row| row.get(0),
                )?;
                assert!(cleared);
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn owner_id_is_canonical_and_fails_closed() {
        let id = make_owner_id("https://mail.example.test", 7, "101").unwrap();
        assert_eq!(id, "v1|https://mail.example.test|7|101");
        let parsed = parse_owner_id(&id).unwrap();
        assert_eq!(parsed.origin, "https://mail.example.test");
        assert_eq!(parsed.user_id, 7);
        assert_eq!(parsed.account_id, "101");
        for origin in [
            "file:///tmp/index.html",
            "https://user@mail.example.test",
            "https://mail.example.test/path",
            "https://mail.example.test?q=1",
            "https://mail.example.test#frag",
            "https://mail.example.test\\path",
            "https://mail.example.test\0",
            "https://mail%2Fexample.test",
            "https://mail%00example.test",
            "https://[bogus]",
            "https://mail.example.test]",
            "http://mail.example.test",
        ] {
            assert!(make_owner_id(origin, 7, "101").is_err(), "{origin}");
            assert!(parse_owner_id(&format!("v1|{origin}|7|101")).is_err());
        }
        for account in ["0", "01", "abc", ""] {
            assert!(make_owner_id("https://mail.example.test", 7, account).is_err());
        }
        assert!(make_owner_id("https://mail.example.test", 0, "101").is_err());
        assert!(make_owner_id_dev_loopback("http://127.0.0.1:8080", 7, "101").is_ok());
        for origin in ["http://[::1]", "http://[::1]:8080"] {
            assert!(make_owner_id(origin, 7, "101").is_err());
            let dev = make_owner_id_dev_loopback(origin, 7, "101").unwrap();
            assert_eq!(parse_owner_id(&dev).unwrap().origin, origin);
        }
        for origin in ["http://[::2]", "http://[::1]:0", "http://[::1]extra"] {
            assert!(make_owner_id_dev_loopback(origin, 7, "101").is_err());
        }
    }

    #[test]
    fn html_search_text_decodes_uppercase_and_zero_padded_references_once() {
        assert_eq!(
            html_to_text("R&AMP;D &LT;&QUOT;&#00000049;&#x0000672C;&QUOT;&GT;"),
            r#"R&D <"1本">"#
        );
        assert_eq!(html_to_text("&Amp; &AMP;lt; &bad&amp;"), "&Amp; &lt; &bad&");
        assert_eq!(html_to_text("&#0x41; &#x110000;"), "&#0x41; &#x110000;");
    }

    #[test]
    fn html_search_text_preserves_literal_less_than_and_following_words() {
        assert_eq!(
            html_to_text("<p>2 < 3 and <b>more</b></p>"),
            "2 < 3 and more"
        );
        assert_eq!(html_to_text("cost <50 预算<"), "cost <50 预算<");
    }

    #[test]
    fn html_search_text_skips_style_and_script_contents() {
        assert_eq!(
            html_to_text(
                r#"<STYLE media="print">.hidden { color: red }</style>
                   bud<script>if (a < b) log("</scripted>");</ScRiPt >get"#
            ),
            "budget"
        );
        assert_eq!(html_to_text("<style-note>visible</style-note>"), "visible");
        assert_eq!(html_to_text("visible<style>hidden"), "visible");
    }

    #[test]
    fn html_search_text_excludes_quoted_attributes_and_comments() {
        assert_eq!(
            html_to_text(r#"<p>预<b title="it's > hidden">算</b><br title='a " > b'>Q1</p>"#),
            "预算 Q1"
        );
        assert_eq!(html_to_text("bud<!-- don't > index -->get"), "budget");
    }

    #[test]
    fn query_parser_and_like_escaping_keep_literal_terms() {
        let parsed = parse_search_query("from:alice \"季度 预算\" larger:5M 预算");
        assert_eq!(
            parsed.structured,
            vec![StructuredFilter {
                field: FilterField::From,
                value: "alice".into(),
            }]
        );
        assert_eq!(parsed.text_terms, vec!["季度 预算", "预算"]);
        assert_eq!(parsed.unsupported, vec!["larger"]);
        assert_eq!(escape_like("50%_\\"), "50\\%\\_\\\\");
        assert_eq!(
            html_to_text("<p>Hello &amp; <b>world</b></p>"),
            "Hello & world"
        );
        let parsed = parse_search_query("from:\"Alice Smith\" subject:预算");
        assert_eq!(parsed.structured.len(), 2);
        assert_eq!(parsed.structured[0].value, "Alice Smith");
        assert_eq!(parsed.structured[1].field, FilterField::Subject);
        assert!(parsed.text_terms.is_empty());
    }
}
