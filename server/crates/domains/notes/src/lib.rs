//! Notes domain (E03 / #999): notebooks, sections, pages, optimistic
//! concurrency, conflict copies, idempotency receipts and same-source search.
//!
//! Foundation dependencies only. Identity is always the sealed verified
//! principal; path ids name targets but never grant authority. All business
//! writes commit through the PL/pgSQL reducers in `sql/reducers/notes_*.sql`
//! (V012, V015, V018 and V021), which own authorization, audit, receipts and notifications in one
//! transaction. `feature.notes` stays OFF by default; callers gate admission
//! with [`feature_enabled`] + [`app_entitled`] before any resource lookup.
#![forbid(unsafe_code)]

pub mod attach_quota_guard;
pub mod audio_clip_guard;
pub mod audio_marks;
pub mod canonical;
pub mod canvas;
pub mod capture;
pub mod conflict_merge_plan;
pub mod cross_ref_relink;
pub mod erp_ref_tombstone_bridge;
pub mod export_md_sanitizer;
pub mod hierarchy_cycle_guard;
pub mod index_redaction_gate;
pub mod ink;
pub mod ink_pdf_export_plan;
pub mod ink_stroke_model;
pub mod ink_undo_oplog;
pub mod note_audio_anchor;
pub mod note_canvas_layout;
pub mod note_dual_sync;
pub mod note_offline_merge;
pub mod note_share_copy;
pub mod notebook_export_cap;
pub mod notebook_import_preflight;
pub mod notebook_share_cap;
pub mod notebook_share_link_guard;
pub mod notebook_trash_purge_guard;
pub mod notes_workspace_facade;
pub mod ocr_meta_guard;
pub mod ocr_text_budget_guard;
pub mod onenote_import;
pub mod onenote_preflight;
pub mod onenote_roundtrip;
pub mod outlook_import;
pub mod outlook_import_recovery;
pub mod page_export_pdf_guard;
pub mod page_history_gc_guard;
pub mod page_merge;
pub mod page_tag_acl_index;
pub mod page_version_prune_guard;
pub mod print_layout_plan;
#[cfg(test)]
mod proptest_test;
pub mod protected_section_restore;
pub mod quick_capture_parser;
pub mod recovery;
pub mod search_tokenizer;
pub mod section_export_html_guard;
pub mod section_export_plan;
pub mod section_move_acl_guard;
pub mod section_move_guard;
pub mod section_password_lock;
pub mod section_template_safe_guard;
pub mod shared_copy_acl_guard;
pub mod shared_notebook_guard;
pub mod sharing;
pub mod sql;
pub mod stage_b_guard;
pub mod tag_taxonomy_cap_guard;
pub mod template_safe_guard;
#[cfg(test)]
mod tests;
pub mod version_diff_guard;
pub mod web_clip_sanitizer;

pub use sql::SQL_CONTRACTS;

use canonical::{
    empty_document, normalize_categories, normalize_optional_search_query,
    normalize_required_title, normalize_title, search_text as derive_search_text,
    validate_category_filter, validate_color, validate_content, validate_mail_source,
    validate_search_cursor, NotesError,
};
use serde_json::Value;
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{parse_nonzero_uuid, ActorId, Digest, Generation, OperationId},
};
use setjoin_pg::{CommandOutcome, Rejection, Row, StatementFailure, ToSql};
use sha2::{Digest as _, Sha256};
use std::time::{Duration, Instant};

pub const FEATURE_KEY: &str = "feature.notes";
/// Closed audit action catalogue mirrored by `notes_audit_actions()`.
pub const AUDIT_ACTIONS: [&str; 27] = [
    "notebook.create",
    "notebook.rename",
    "notebook.delete",
    "section.create",
    "section.rename",
    "section.delete",
    "page.create",
    "page.save",
    "page.conflict_copy",
    "page.move",
    "page.copy",
    "page.delete",
    "page.mail_ref_attach",
    "page.mail_ref_detach",
    "notebook.shared_create",
    "member.set",
    "member.revoke",
    "page.share_copy",
    "page.create_attached",
    "attachment.add",
    "attachment.remove",
    "attachment.download",
    "import.batch_create",
    "import.batch_run",
    "import.batch_cancel",
    "import.item_correct",
    "import.item_resolve",
];
/// Closed idempotency receipt operation kinds mirrored by the receipt CHECK.
pub const OPERATION_KINDS: [&str; 27] = [
    "notebook_create",
    "notebook_rename",
    "notebook_delete",
    "section_create",
    "section_rename",
    "section_delete",
    "page_create",
    "page_save",
    "page_move",
    "page_copy",
    "page_delete",
    "quick_page_create",
    "quick_page_from_mail",
    "page_mail_ref_attach",
    "page_mail_ref_detach",
    "shared_notebook_create",
    "member_set",
    "member_revoke",
    "page_share_copy",
    "page_create_attached",
    "attachment_add",
    "attachment_remove",
    "import_batch_create",
    "import_batch_run",
    "import_batch_cancel",
    "import_item_correct",
    "import_item_resolve",
];
/// Closed receipt outcome vocabulary mirrored by the receipt CHECK.
pub const RECEIPT_OUTCOMES: [&str; 19] = [
    "created",
    "renamed",
    "deleted",
    "saved",
    "unchanged",
    "moved",
    "copied",
    "conflict_copy",
    "existing",
    "attached",
    "detached",
    "granted",
    "changed",
    "revoked",
    "staged",
    "completed",
    "completed_with_errors",
    "resolved",
    "cancelled",
];

fn invalid() -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid notes result".into(),
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

fn rejected(error: NotesError) -> CommandOutcome<Value, StatementFailure> {
    CommandOutcome::RolledBack(Rejection::Body(error.failure(error.slug())))
}

fn failed(error: NotesError) -> StatementFailure {
    error.failure(error.slug())
}

/// Canonical lowercase hyphenated text for a 16-byte operation identity.
pub fn uuid_text(bytes: [u8; 16]) -> String {
    let mut out = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Deterministic SHA-256 request digest (hex). Fields are length-prefixed so
/// different logical requests cannot collide through delimiter ambiguity.
pub fn request_digest(kind: &str, fields: &[(&str, &str)]) -> String {
    let mut buffer = String::new();
    buffer.push_str("notes:");
    buffer.push_str(kind);
    buffer.push(';');
    for (key, value) in fields {
        buffer.push_str(key);
        buffer.push('=');
        buffer.push_str(&value.len().to_string());
        buffer.push(':');
        buffer.push_str(value);
        buffer.push(';');
    }
    format!("{:x}", Sha256::digest(buffer.as_bytes()))
}

fn envelope(
    actor: ActorId,
    generation: Generation,
    operation: [u8; 16],
    digest: &str,
) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId(operation),
        authority: AuthorityKey {
            actor,
            scope: ResourceScope::User(actor),
            generation,
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(digest.as_bytes()).into()),
        command: (),
    }
}

fn parse_uuid(raw: &str) -> Result<String, NotesError> {
    parse_nonzero_uuid(raw).ok_or(NotesError::InvalidRequest)
}

fn parse_optional_uuid(raw: Option<&str>) -> Result<Option<String>, NotesError> {
    match raw {
        None => Ok(None),
        Some(value) => parse_nonzero_uuid(value)
            .map(Some)
            .ok_or(NotesError::InvalidRequest),
    }
}

fn decode_required(rows: Vec<Row>) -> Result<Value, StatementFailure> {
    let row = rows.first().ok_or_else(invalid)?;
    let raw: Option<String> = row.try_get(0).map_err(|_| invalid())?;
    let raw = raw.ok_or_else(invalid)?;
    serde_json::from_str(&raw).map_err(|_| invalid())
}

fn decode_optional(rows: Vec<Row>) -> Result<Option<Value>, StatementFailure> {
    let row = rows.first().ok_or_else(invalid)?;
    let raw: Option<String> = row.try_get(0).map_err(|_| invalid())?;
    match raw {
        None => Ok(None),
        Some(text) => serde_json::from_str(&text).map(Some).map_err(|_| invalid()),
    }
}

/// `feature.notes` runtime gate. Missing toggle rows fail closed to false.
pub async fn feature_enabled(factory: &TxFactory) -> Result<bool, StatementFailure> {
    let rows = factory
        .run_public_read_contract(&sql::FEATURE_ENABLED, &[&FEATURE_KEY])
        .await?;
    Ok(rows.first().is_some_and(|r| r.get::<_, bool>(0)))
}

/// Fail-closed Notes app entitlement for an already-admitted user.
pub async fn app_entitled(
    factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<bool, StatementFailure> {
    let actor = user.user().get();
    let rows = factory
        .run_user_read_contract(user, &sql::APP_ENTITLED, &[&actor])
        .await?;
    Ok(rows.first().is_some_and(|r| r.get::<_, bool>(0)))
}

pub async fn notebooks_list(
    factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<Value, StatementFailure> {
    let actor = user.user().get();
    let rows = factory
        .run_user_read_contract(user, &sql::NOTEBOOKS_LIST, &[&actor])
        .await?;
    decode_required(rows)
}

pub async fn tree(
    factory: &TxFactory,
    user: &UserPrincipal,
    notebook_id: &str,
) -> Result<Option<Value>, StatementFailure> {
    let notebook_id = parse_uuid(notebook_id).map_err(failed)?;
    let actor = user.user().get();
    let rows = factory
        .run_user_read_contract(user, &sql::TREE, &[&actor, &notebook_id])
        .await?;
    decode_optional(rows)
}

pub async fn page_get(
    factory: &TxFactory,
    user: &UserPrincipal,
    page_id: &str,
) -> Result<Option<Value>, StatementFailure> {
    let page_id = parse_uuid(page_id).map_err(failed)?;
    let actor = user.user().get();
    let rows = factory
        .run_user_read_contract(user, &sql::PAGE_GET, &[&actor, &page_id])
        .await?;
    decode_optional(rows)
}

pub struct SearchQuery<'a> {
    pub q: &'a str,
    pub notebook_id: Option<&'a str>,
    pub section_id: Option<&'a str>,
    pub category: Option<&'a str>,
    pub limit: i32,
    pub cursor: Option<&'a str>,
}

pub async fn search(
    factory: &TxFactory,
    user: &UserPrincipal,
    query: &SearchQuery<'_>,
) -> Result<Value, StatementFailure> {
    let q = normalize_optional_search_query(query.q).map_err(failed)?;
    let category = validate_category_filter(query.category).map_err(failed)?;
    if q.is_empty() && category.is_none() {
        return Err(failed(NotesError::InvalidQuery));
    }
    let notebook = parse_optional_uuid(query.notebook_id).map_err(failed)?;
    let section = parse_optional_uuid(query.section_id).map_err(failed)?;
    let cursor = validate_search_cursor(query.cursor).map_err(failed)?;
    if !(1..=canonical::SEARCH_LIMIT_MAX).contains(&query.limit) {
        return Err(failed(NotesError::InvalidQuery));
    }
    let actor = user.user().get();
    let rows = factory
        .run_user_read_contract(
            user,
            &sql::SEARCH,
            &[
                &actor,
                &q,
                &notebook,
                &section,
                &category,
                &query.limit,
                &cursor,
            ],
        )
        .await?;
    decode_required(rows)
}

pub struct QuickListQuery<'a> {
    pub category: Option<&'a str>,
    pub limit: i32,
    pub cursor: Option<&'a str>,
}

pub async fn quick_list(
    factory: &TxFactory,
    user: &UserPrincipal,
    query: &QuickListQuery<'_>,
) -> Result<Value, StatementFailure> {
    let category = validate_category_filter(query.category).map_err(failed)?;
    let cursor = validate_search_cursor(query.cursor).map_err(failed)?;
    if !(1..=canonical::SEARCH_LIMIT_MAX).contains(&query.limit) {
        return Err(failed(NotesError::InvalidQuery));
    }
    let actor = user.user().get();
    let rows = factory
        .run_user_read_contract(
            user,
            &sql::QUICK_LIST,
            &[&actor, &category, &query.limit, &cursor],
        )
        .await?;
    decode_required(rows)
}

pub async fn page_get_by_mail(
    factory: &TxFactory,
    user: &UserPrincipal,
    mailbox_id: i64,
    message_id: i64,
    received_at: &str,
) -> Result<Option<Value>, StatementFailure> {
    let received_at = validate_mail_source(mailbox_id, message_id, received_at).map_err(failed)?;
    let actor = user.user().get();
    let rows = factory
        .run_user_read_contract(
            user,
            &sql::PAGE_GET_BY_MAIL,
            &[&actor, &mailbox_id, &message_id, &received_at],
        )
        .await?;
    decode_optional(rows)
}

pub async fn notebook_create(
    factory: &TxFactory,
    user: &UserPrincipal,
    title: &str,
    operation: [u8; 16],
    request_id: Option<&str>,
    ip: Option<&str>,
) -> CommandOutcome<Value, StatementFailure> {
    let title = match normalize_required_title(title) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let digest = request_digest("notebook_create", &[("title", &title)]);
    let env = envelope(user.user(), user.generation(), operation, &digest);
    let operation_text = uuid_text(operation);
    let actor = user.user().get();
    let params: &[&(dyn ToSql + Sync)] =
        &[&actor, &title, &operation_text, &digest, &request_id, &ip];
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::NOTEBOOK_CREATE,
            params,
            decode_required,
        )
        .await
}

pub async fn notebook_rename(
    factory: &TxFactory,
    user: &UserPrincipal,
    notebook_id: &str,
    title: &str,
    operation: [u8; 16],
    request_id: Option<&str>,
    ip: Option<&str>,
) -> CommandOutcome<Value, StatementFailure> {
    let notebook_id = match parse_uuid(notebook_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let title = match normalize_required_title(title) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let digest = request_digest(
        "notebook_rename",
        &[("notebookId", &notebook_id), ("title", &title)],
    );
    let env = envelope(user.user(), user.generation(), operation, &digest);
    let operation_text = uuid_text(operation);
    let actor = user.user().get();
    let params: &[&(dyn ToSql + Sync)] = &[
        &actor,
        &notebook_id,
        &title,
        &operation_text,
        &digest,
        &request_id,
        &ip,
    ];
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::NOTEBOOK_RENAME,
            params,
            decode_required,
        )
        .await
}

pub async fn notebook_delete(
    factory: &TxFactory,
    user: &UserPrincipal,
    notebook_id: &str,
    operation: [u8; 16],
    request_id: Option<&str>,
    ip: Option<&str>,
) -> CommandOutcome<Value, StatementFailure> {
    let notebook_id = match parse_uuid(notebook_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let digest = request_digest("notebook_delete", &[("notebookId", &notebook_id)]);
    let env = envelope(user.user(), user.generation(), operation, &digest);
    let operation_text = uuid_text(operation);
    let actor = user.user().get();
    let params: &[&(dyn ToSql + Sync)] = &[
        &actor,
        &notebook_id,
        &operation_text,
        &digest,
        &request_id,
        &ip,
    ];
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::NOTEBOOK_DELETE,
            params,
            decode_required,
        )
        .await
}

pub async fn section_create(
    factory: &TxFactory,
    user: &UserPrincipal,
    notebook_id: &str,
    title: &str,
    operation: [u8; 16],
    request_id: Option<&str>,
    ip: Option<&str>,
) -> CommandOutcome<Value, StatementFailure> {
    let notebook_id = match parse_uuid(notebook_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let title = match normalize_required_title(title) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let digest = request_digest(
        "section_create",
        &[("notebookId", &notebook_id), ("title", &title)],
    );
    let env = envelope(user.user(), user.generation(), operation, &digest);
    let operation_text = uuid_text(operation);
    let actor = user.user().get();
    let params: &[&(dyn ToSql + Sync)] = &[
        &actor,
        &notebook_id,
        &title,
        &operation_text,
        &digest,
        &request_id,
        &ip,
    ];
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::SECTION_CREATE,
            params,
            decode_required,
        )
        .await
}

pub async fn section_rename(
    factory: &TxFactory,
    user: &UserPrincipal,
    section_id: &str,
    title: &str,
    operation: [u8; 16],
    request_id: Option<&str>,
    ip: Option<&str>,
) -> CommandOutcome<Value, StatementFailure> {
    let section_id = match parse_uuid(section_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let title = match normalize_required_title(title) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let digest = request_digest(
        "section_rename",
        &[("sectionId", &section_id), ("title", &title)],
    );
    let env = envelope(user.user(), user.generation(), operation, &digest);
    let operation_text = uuid_text(operation);
    let actor = user.user().get();
    let params: &[&(dyn ToSql + Sync)] = &[
        &actor,
        &section_id,
        &title,
        &operation_text,
        &digest,
        &request_id,
        &ip,
    ];
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::SECTION_RENAME,
            params,
            decode_required,
        )
        .await
}

pub async fn section_delete(
    factory: &TxFactory,
    user: &UserPrincipal,
    section_id: &str,
    operation: [u8; 16],
    request_id: Option<&str>,
    ip: Option<&str>,
) -> CommandOutcome<Value, StatementFailure> {
    let section_id = match parse_uuid(section_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let digest = request_digest("section_delete", &[("sectionId", &section_id)]);
    let env = envelope(user.user(), user.generation(), operation, &digest);
    let operation_text = uuid_text(operation);
    let actor = user.user().get();
    let params: &[&(dyn ToSql + Sync)] = &[
        &actor,
        &section_id,
        &operation_text,
        &digest,
        &request_id,
        &ip,
    ];
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::SECTION_DELETE,
            params,
            decode_required,
        )
        .await
}

fn validate_page_content(content: &Value) -> Result<(), NotesError> {
    validate_content(content)?;
    derive_search_text(content)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn page_create(
    factory: &TxFactory,
    user: &UserPrincipal,
    section_id: &str,
    title: Option<&str>,
    content: Option<&Value>,
    parent_page_id: Option<&str>,
    before_page_id: Option<&str>,
    after_page_id: Option<&str>,
    operation: [u8; 16],
    request_id: Option<&str>,
    ip: Option<&str>,
) -> CommandOutcome<Value, StatementFailure> {
    let section_id = match parse_uuid(section_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let title = match normalize_title(title.unwrap_or("")) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let content = content.cloned().unwrap_or_else(empty_document);
    if let Err(error) = validate_page_content(&content) {
        return rejected(error);
    }
    let content_json = match serde_json::to_string(&content) {
        Ok(value) => value,
        Err(_) => return rejected(NotesError::InvalidDocument),
    };
    let parent = match parse_optional_uuid(parent_page_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let before = match parse_optional_uuid(before_page_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let after = match parse_optional_uuid(after_page_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let digest = request_digest(
        "page_create",
        &[
            ("sectionId", &section_id),
            ("title", &title),
            ("content", &content_json),
            ("parentPageId", parent.as_deref().unwrap_or("")),
            ("beforePageId", before.as_deref().unwrap_or("")),
            ("afterPageId", after.as_deref().unwrap_or("")),
        ],
    );
    let env = envelope(user.user(), user.generation(), operation, &digest);
    let operation_text = uuid_text(operation);
    let actor = user.user().get();
    let params: &[&(dyn ToSql + Sync)] = &[
        &actor,
        &section_id,
        &title,
        &content_json,
        &parent,
        &before,
        &after,
        &operation_text,
        &digest,
        &request_id,
        &ip,
    ];
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::PAGE_CREATE,
            params,
            decode_required,
        )
        .await
}

#[allow(clippy::too_many_arguments)]
pub async fn quick_page_create(
    factory: &TxFactory,
    user: &UserPrincipal,
    title: &str,
    content: &Value,
    categories: &[String],
    color: Option<&str>,
    operation: [u8; 16],
    request_id: Option<&str>,
    ip: Option<&str>,
) -> CommandOutcome<Value, StatementFailure> {
    let title = match normalize_title(title) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    if let Err(error) = validate_content(content) {
        return rejected(error);
    }
    if let Err(error) = derive_search_text(content) {
        return rejected(error);
    }
    let content_json = match serde_json::to_string(content) {
        Ok(value) => value,
        Err(_) => return rejected(NotesError::InvalidDocument),
    };
    let categories = match normalize_categories(categories) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let color = match validate_color(color) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let category_json = match serde_json::to_string(&categories) {
        Ok(value) => value,
        Err(_) => return rejected(NotesError::InvalidCategory),
    };
    let digest = request_digest(
        "quick_page_create",
        &[
            ("title", &title),
            ("content", &content_json),
            ("categories", &category_json),
            ("color", color.as_deref().unwrap_or("")),
        ],
    );
    let env = envelope(user.user(), user.generation(), operation, &digest);
    let operation_text = uuid_text(operation);
    let actor = user.user().get();
    let params: &[&(dyn ToSql + Sync)] = &[
        &actor,
        &title,
        &content_json,
        &categories,
        &color,
        &operation_text,
        &digest,
        &request_id,
        &ip,
    ];
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::QUICK_PAGE_CREATE,
            params,
            decode_required,
        )
        .await
}

#[allow(clippy::too_many_arguments)]
pub async fn page_save(
    factory: &TxFactory,
    user: &UserPrincipal,
    page_id: &str,
    base_revision: i64,
    title: &str,
    content: &Value,
    categories: &[String],
    color: Option<&str>,
    operation: [u8; 16],
    request_id: Option<&str>,
    ip: Option<&str>,
) -> CommandOutcome<Value, StatementFailure> {
    let page_id = match parse_uuid(page_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    if base_revision < 1 {
        return rejected(NotesError::InvalidRequest);
    }
    let title = match normalize_title(title) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    if let Err(error) = validate_page_content(content) {
        return rejected(error);
    }
    let content_json = match serde_json::to_string(content) {
        Ok(value) => value,
        Err(_) => return rejected(NotesError::InvalidDocument),
    };
    let categories = match normalize_categories(categories) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let color = match validate_color(color) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let category_json = match serde_json::to_string(&categories) {
        Ok(value) => value,
        Err(_) => return rejected(NotesError::InvalidCategory),
    };
    let base_text = base_revision.to_string();
    let digest = request_digest(
        "page_save",
        &[
            ("pageId", &page_id),
            ("baseRevision", &base_text),
            ("title", &title),
            ("content", &content_json),
            ("categories", &category_json),
            ("color", color.as_deref().unwrap_or("")),
        ],
    );
    let env = envelope(user.user(), user.generation(), operation, &digest);
    let operation_text = uuid_text(operation);
    let actor = user.user().get();
    let params: &[&(dyn ToSql + Sync)] = &[
        &actor,
        &page_id,
        &base_revision,
        &title,
        &content_json,
        &categories,
        &color,
        &operation_text,
        &digest,
        &request_id,
        &ip,
    ];
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::PAGE_SAVE,
            params,
            decode_required,
        )
        .await
}

#[allow(clippy::too_many_arguments)]
pub async fn page_move(
    factory: &TxFactory,
    user: &UserPrincipal,
    page_id: &str,
    target_section_id: &str,
    target_parent_page_id: Option<&str>,
    before_page_id: Option<&str>,
    after_page_id: Option<&str>,
    expected_tree_version: Option<i64>,
    expected_source_tree_version: Option<i64>,
    expected_target_tree_version: Option<i64>,
    operation: [u8; 16],
    request_id: Option<&str>,
    ip: Option<&str>,
) -> CommandOutcome<Value, StatementFailure> {
    let page_id = match parse_uuid(page_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let target_section_id = match parse_uuid(target_section_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let parent = match parse_optional_uuid(target_parent_page_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let before = match parse_optional_uuid(before_page_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let after = match parse_optional_uuid(after_page_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let tree_text = expected_tree_version
        .map(|value| value.to_string())
        .unwrap_or_default();
    let source_text = expected_source_tree_version
        .map(|value| value.to_string())
        .unwrap_or_default();
    let target_text = expected_target_tree_version
        .map(|value| value.to_string())
        .unwrap_or_default();
    let digest = request_digest(
        "page_move",
        &[
            ("pageId", &page_id),
            ("targetSectionId", &target_section_id),
            ("targetParentPageId", parent.as_deref().unwrap_or("")),
            ("beforePageId", before.as_deref().unwrap_or("")),
            ("afterPageId", after.as_deref().unwrap_or("")),
            ("expectedTreeVersion", &tree_text),
            ("expectedSourceTreeVersion", &source_text),
            ("expectedTargetTreeVersion", &target_text),
        ],
    );
    let env = envelope(user.user(), user.generation(), operation, &digest);
    let operation_text = uuid_text(operation);
    let actor = user.user().get();
    let params: &[&(dyn ToSql + Sync)] = &[
        &actor,
        &page_id,
        &target_section_id,
        &parent,
        &before,
        &after,
        &expected_source_tree_version,
        &expected_target_tree_version,
        &operation_text,
        &digest,
        &request_id,
        &ip,
        &expected_tree_version,
    ];
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::PAGE_MOVE,
            params,
            decode_required,
        )
        .await
}

#[allow(clippy::too_many_arguments)]
pub async fn page_copy(
    factory: &TxFactory,
    user: &UserPrincipal,
    page_id: &str,
    target_section_id: &str,
    target_parent_page_id: Option<&str>,
    title: Option<&str>,
    operation: [u8; 16],
    request_id: Option<&str>,
    ip: Option<&str>,
) -> CommandOutcome<Value, StatementFailure> {
    let page_id = match parse_uuid(page_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let target_section_id = match parse_uuid(target_section_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let parent = match parse_optional_uuid(target_parent_page_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let title = match title {
        None => None,
        Some(value) => match normalize_title(value) {
            Ok(normalized) => Some(normalized),
            Err(error) => return rejected(error),
        },
    };
    let digest = request_digest(
        "page_copy",
        &[
            ("pageId", &page_id),
            ("targetSectionId", &target_section_id),
            ("targetParentPageId", parent.as_deref().unwrap_or("")),
            ("title", title.as_deref().unwrap_or("\u{0}")),
        ],
    );
    let env = envelope(user.user(), user.generation(), operation, &digest);
    let operation_text = uuid_text(operation);
    let actor = user.user().get();
    let params: &[&(dyn ToSql + Sync)] = &[
        &actor,
        &page_id,
        &target_section_id,
        &parent,
        &title,
        &operation_text,
        &digest,
        &request_id,
        &ip,
    ];
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::PAGE_COPY,
            params,
            decode_required,
        )
        .await
}

pub async fn page_delete(
    factory: &TxFactory,
    user: &UserPrincipal,
    page_id: &str,
    operation: [u8; 16],
    request_id: Option<&str>,
    ip: Option<&str>,
) -> CommandOutcome<Value, StatementFailure> {
    let page_id = match parse_uuid(page_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let digest = request_digest("page_delete", &[("pageId", &page_id)]);
    let env = envelope(user.user(), user.generation(), operation, &digest);
    let operation_text = uuid_text(operation);
    let actor = user.user().get();
    let params: &[&(dyn ToSql + Sync)] =
        &[&actor, &page_id, &operation_text, &digest, &request_id, &ip];
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::PAGE_DELETE,
            params,
            decode_required,
        )
        .await
}

#[allow(clippy::too_many_arguments)]
pub async fn quick_page_from_mail(
    factory: &TxFactory,
    user: &UserPrincipal,
    mailbox_id: i64,
    message_id: i64,
    received_at: &str,
    title: &str,
    content: &Value,
    categories: &[String],
    color: Option<&str>,
    operation: [u8; 16],
    request_id: Option<&str>,
    ip: Option<&str>,
) -> CommandOutcome<Value, StatementFailure> {
    let received_at = match validate_mail_source(mailbox_id, message_id, received_at) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let title = match normalize_title(title) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    if let Err(error) = validate_content(content) {
        return rejected(error);
    }
    if let Err(error) = derive_search_text(content) {
        return rejected(error);
    }
    let content_json = match serde_json::to_string(content) {
        Ok(value) => value,
        Err(_) => return rejected(NotesError::InvalidDocument),
    };
    let categories = match normalize_categories(categories) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let color = match validate_color(color) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let category_json = match serde_json::to_string(&categories) {
        Ok(value) => value,
        Err(_) => return rejected(NotesError::InvalidCategory),
    };
    let mb_text = mailbox_id.to_string();
    let msg_text = message_id.to_string();
    let digest = request_digest(
        "quick_page_from_mail",
        &[
            ("mailboxId", &mb_text),
            ("messageId", &msg_text),
            ("receivedAt", &received_at),
            ("title", &title),
            ("content", &content_json),
            ("categories", &category_json),
            ("color", color.as_deref().unwrap_or("")),
        ],
    );
    let env = envelope(user.user(), user.generation(), operation, &digest);
    let operation_text = uuid_text(operation);
    let actor = user.user().get();
    let params: &[&(dyn ToSql + Sync)] = &[
        &actor,
        &mailbox_id,
        &message_id,
        &received_at,
        &title,
        &content_json,
        &categories,
        &color,
        &operation_text,
        &digest,
        &request_id,
        &ip,
    ];
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::QUICK_PAGE_FROM_MAIL,
            params,
            decode_required,
        )
        .await
}

#[allow(clippy::too_many_arguments)]
pub async fn page_mail_ref_attach(
    factory: &TxFactory,
    user: &UserPrincipal,
    page_id: &str,
    mailbox_id: i64,
    message_id: i64,
    received_at: &str,
    operation: [u8; 16],
    request_id: Option<&str>,
    ip: Option<&str>,
) -> CommandOutcome<Value, StatementFailure> {
    let page_id = match parse_uuid(page_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let received_at = match validate_mail_source(mailbox_id, message_id, received_at) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let mb_text = mailbox_id.to_string();
    let msg_text = message_id.to_string();
    let digest = request_digest(
        "page_mail_ref_attach",
        &[
            ("pageId", &page_id),
            ("mailboxId", &mb_text),
            ("messageId", &msg_text),
            ("receivedAt", &received_at),
        ],
    );
    let env = envelope(user.user(), user.generation(), operation, &digest);
    let operation_text = uuid_text(operation);
    let actor = user.user().get();
    let params: &[&(dyn ToSql + Sync)] = &[
        &actor,
        &page_id,
        &mailbox_id,
        &message_id,
        &received_at,
        &operation_text,
        &digest,
        &request_id,
        &ip,
    ];
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::PAGE_MAIL_REF_ATTACH,
            params,
            decode_required,
        )
        .await
}

pub async fn page_mail_ref_detach(
    factory: &TxFactory,
    user: &UserPrincipal,
    page_id: &str,
    ref_id: &str,
    operation: [u8; 16],
    request_id: Option<&str>,
    ip: Option<&str>,
) -> CommandOutcome<Value, StatementFailure> {
    let page_id = match parse_uuid(page_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let ref_id = match parse_uuid(ref_id) {
        Ok(value) => value,
        Err(error) => return rejected(error),
    };
    let digest = request_digest(
        "page_mail_ref_detach",
        &[("pageId", &page_id), ("refId", &ref_id)],
    );
    let env = envelope(user.user(), user.generation(), operation, &digest);
    let operation_text = uuid_text(operation);
    let actor = user.user().get();
    let params: &[&(dyn ToSql + Sync)] = &[
        &actor,
        &page_id,
        &ref_id,
        &operation_text,
        &digest,
        &request_id,
        &ip,
    ];
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::PAGE_MAIL_REF_DETACH,
            params,
            decode_required,
        )
        .await
}
