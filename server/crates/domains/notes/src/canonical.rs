//! Canonical Notes document codec and normalization helpers (E03 / V012).
//!
//! The PL/pgSQL functions in `sql/reducers/notes_helpers.sql` are the write
//! authority; this module mirrors the same v1 whitelist and deterministic
//! `search_text` derivation for early 400/413 failures and for Rust callers.
//! Allowed nodes: doc, paragraph, text, bulletList, orderedList, listItem,
//! taskList, taskItem. Marks: bold, italic, link(attrs.href). Attrs:
//! orderedList.start, taskItem.checked.
use serde_json::{Map, Value};
use setjoin_pg::StatementFailure;
use unicode_normalization::UnicodeNormalization;

pub const CONTENT_SCHEMA_VERSION: i32 = 1;
pub const CONTENT_BYTES_MAX: usize = 262_144;
pub const CONTENT_NODES_MAX: usize = 2_000;
pub const CONTENT_DEPTH_MAX: usize = 32;
pub const LIST_DEPTH_MAX: usize = 8;
pub const TEXT_NODE_MAX: usize = 20_000;
pub const SEARCH_TEXT_BYTES_MAX: usize = 65_536;
pub const SEARCH_SNIPPET_MAX: usize = 160;
pub const LINK_MAX: usize = 2_048;
pub const TITLE_MAX: usize = 200;
pub const CATEGORY_MAX: usize = 20;
pub const CATEGORY_LEN_MAX: usize = 64;
pub const SEARCH_QUERY_MAX: usize = 200;
pub const SEARCH_LIMIT_DEFAULT: i32 = 50;
pub const SEARCH_LIMIT_MAX: i32 = 100;
pub const PAGE_DEPTH_MAX: usize = 8;
pub const SUBTREE_MAX: usize = 1_000;
pub const FILES_MAX: usize = 8;
pub const UPLOAD_BYTES_MAX: u64 = 100 << 20;

pub fn member_role(role: &str) -> bool {
    matches!(role, "viewer" | "editor")
}

/// Scope IDs and membership revisions cross the JSON boundary as decimal strings.
pub fn decimal(value: &str) -> Option<i64> {
    if value.len() > 19
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    value.parse().ok()
}

pub fn valid_filename(name: &str) -> bool {
    !matches!(name.trim(), "" | "." | "..")
        && name.chars().count() <= 255
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}

pub const COLOR_PALETTE: [&str; 6] = ["yellow", "green", "blue", "pink", "purple", "white"];
pub const DOC_NODE_TYPES: [&str; 8] = [
    "doc",
    "paragraph",
    "text",
    "bulletList",
    "orderedList",
    "listItem",
    "taskList",
    "taskItem",
];
pub const MARK_TYPES: [&str; 3] = ["bold", "italic", "link"];

/// Typed Notes failure with the same BZ SQLSTATEs and slugs raised by the SQL
/// reducers. The HTTP adapter maps the `slug` from the HINT JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotesError {
    NotFound,
    InvalidRequest,
    InvalidTitle,
    InvalidCategory,
    InvalidColor,
    InvalidQuery,
    InvalidLink,
    InvalidDocument,
    InvalidMove,
    DocumentTooLarge,
    RevisionConflict,
    TreeConflict,
    IdempotencyConflict,
    NotebookNotEmpty,
    SectionNotEmpty,
    QuickProtected,
    SubtreeLimit,
    PreconditionFailed,
    BlobUnavailable,
}

impl NotesError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotFound => "BZ334",
            Self::InvalidRequest
            | Self::InvalidTitle
            | Self::InvalidCategory
            | Self::InvalidColor
            | Self::InvalidQuery
            | Self::InvalidLink
            | Self::InvalidDocument
            | Self::InvalidMove => "BZ335",
            Self::DocumentTooLarge => "BZ336",
            Self::RevisionConflict => "BZ337",
            Self::TreeConflict => "BZ338",
            Self::IdempotencyConflict => "BZ339",
            Self::NotebookNotEmpty => "BZ340",
            Self::SectionNotEmpty => "BZ341",
            Self::QuickProtected => "BZ342",
            Self::SubtreeLimit => "BZ343",
            Self::PreconditionFailed => "BZ344",
            Self::BlobUnavailable => "BZ345",
        }
    }

    pub const fn slug(self) -> &'static str {
        match self {
            Self::NotFound => "notes_not_found",
            Self::InvalidRequest => "notes_invalid_request",
            Self::InvalidTitle => "notes_invalid_title",
            Self::InvalidCategory => "notes_invalid_category",
            Self::InvalidColor => "notes_invalid_color",
            Self::InvalidQuery => "notes_invalid_query",
            Self::InvalidLink => "notes_invalid_link",
            Self::InvalidDocument => "notes_invalid_document",
            Self::InvalidMove => "notes_invalid_move",
            Self::DocumentTooLarge => "notes_document_too_large",
            Self::RevisionConflict => "notes_revision_conflict",
            Self::TreeConflict => "notes_tree_conflict",
            Self::IdempotencyConflict => "notes_idempotency_conflict",
            Self::NotebookNotEmpty => "notes_notebook_not_empty",
            Self::SectionNotEmpty => "notes_section_not_empty",
            Self::QuickProtected => "notes_quick_container_protected",
            Self::SubtreeLimit => "notes_subtree_limit",
            Self::PreconditionFailed => "notes_precondition_failed",
            Self::BlobUnavailable => "notes_blob_unavailable",
        }
    }

    pub const fn status(self) -> u16 {
        match self {
            Self::NotFound => 404,
            Self::InvalidRequest
            | Self::InvalidTitle
            | Self::InvalidCategory
            | Self::InvalidColor
            | Self::InvalidQuery
            | Self::InvalidLink
            | Self::InvalidDocument
            | Self::InvalidMove => 400,
            Self::DocumentTooLarge => 413,
            Self::RevisionConflict
            | Self::TreeConflict
            | Self::IdempotencyConflict
            | Self::NotebookNotEmpty
            | Self::SectionNotEmpty
            | Self::QuickProtected
            | Self::SubtreeLimit => 409,
            Self::PreconditionFailed => 412,
            Self::BlobUnavailable => 503,
        }
    }

    pub const fn class(self) -> &'static str {
        match self {
            Self::NotFound => "notFound",
            Self::InvalidRequest
            | Self::InvalidTitle
            | Self::InvalidCategory
            | Self::InvalidColor
            | Self::InvalidQuery
            | Self::InvalidLink
            | Self::InvalidDocument
            | Self::InvalidMove => "invalidArguments",
            Self::DocumentTooLarge => "invalidArguments",
            Self::RevisionConflict
            | Self::TreeConflict
            | Self::IdempotencyConflict
            | Self::NotebookNotEmpty
            | Self::SectionNotEmpty
            | Self::QuickProtected
            | Self::SubtreeLimit => "conflict",
            Self::PreconditionFailed => "stateMismatch",
            Self::BlobUnavailable => "serverFail",
        }
    }

    pub fn failure(self, detail: &str) -> StatementFailure {
        StatementFailure {
            sqlstate: Some(self.code().to_owned()),
            message: detail.to_owned(),
            hint: Some(format!(
                "{{\"type\":\"{}\",\"slug\":\"{}\"}}",
                self.class(),
                self.slug()
            )),
        }
    }
}

/// Trim/collapse characters matching PostgreSQL `[ \t\r\n\f\v]`.
pub(crate) fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n' | '\u{000c}' | '\u{000b}')
}

pub fn trim_ws(text: &str) -> &str {
    text.trim_matches(is_ws)
}

fn nfc(text: &str) -> String {
    text.nfc().collect()
}

/// Collapse every whitespace run to one ASCII space and trim both ends.
pub(crate) fn collapse_ws(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending_space = false;
    for c in text.chars() {
        if is_ws(c) {
            pending_space = !out.is_empty();
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(c);
        }
    }
    out
}

pub fn normalize_title(raw: &str) -> Result<String, NotesError> {
    if raw.contains('\u{0000}') {
        return Err(NotesError::InvalidTitle);
    }
    let normalized = nfc(raw);
    let title = trim_ws(&normalized);
    if title.chars().count() > TITLE_MAX {
        return Err(NotesError::InvalidTitle);
    }
    Ok(title.to_owned())
}

pub fn normalize_required_title(raw: &str) -> Result<String, NotesError> {
    let title = normalize_title(raw)?;
    if title.is_empty() {
        return Err(NotesError::InvalidTitle);
    }
    Ok(title)
}

pub fn normalize_categories(raw: &[String]) -> Result<Vec<String>, NotesError> {
    if raw.len() > CATEGORY_MAX {
        return Err(NotesError::InvalidCategory);
    }
    let mut out: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for item in raw {
        if item.contains('\u{0000}') {
            return Err(NotesError::InvalidCategory);
        }
        let normalized = collapse_ws(&nfc(item));
        if normalized.is_empty() {
            continue;
        }
        if normalized.chars().count() > CATEGORY_LEN_MAX {
            return Err(NotesError::InvalidCategory);
        }
        let key = normalized.to_lowercase();
        if !seen.iter().any(|s| s == &key) {
            if out.len() >= CATEGORY_MAX {
                return Err(NotesError::InvalidCategory);
            }
            out.push(normalized);
            seen.push(key);
        }
    }
    Ok(out)
}

pub fn category_matches(categories: &[String], filter: &str) -> bool {
    let target = collapse_ws(&nfc(filter)).to_lowercase();
    if target.is_empty() {
        return true;
    }
    categories
        .iter()
        .any(|category| category.to_lowercase() == target)
}

pub fn validate_category_filter(raw: Option<&str>) -> Result<Option<String>, NotesError> {
    match raw {
        None => Ok(None),
        Some(value) => {
            if value.contains('\u{0000}') {
                return Err(NotesError::InvalidCategory);
            }
            let normalized = collapse_ws(&nfc(value));
            if normalized.is_empty() {
                return Ok(None);
            }
            if normalized.chars().count() > CATEGORY_LEN_MAX {
                return Err(NotesError::InvalidCategory);
            }
            Ok(Some(normalized))
        }
    }
}

pub fn validate_color(raw: Option<&str>) -> Result<Option<String>, NotesError> {
    match raw {
        None => Ok(None),
        Some(token) if COLOR_PALETTE.contains(&token) => Ok(Some(token.to_owned())),
        Some(_) => Err(NotesError::InvalidColor),
    }
}

pub fn normalize_search_query(raw: &str) -> Result<String, NotesError> {
    if raw.contains('\u{0000}') {
        return Err(NotesError::InvalidQuery);
    }
    let q = trim_ws(raw);
    if q.is_empty() || q.chars().count() > SEARCH_QUERY_MAX {
        return Err(NotesError::InvalidQuery);
    }
    Ok(q.to_owned())
}

pub fn normalize_optional_search_query(raw: &str) -> Result<String, NotesError> {
    if raw.contains('\u{0000}') {
        return Err(NotesError::InvalidQuery);
    }
    let q = trim_ws(raw);
    if q.chars().count() > SEARCH_QUERY_MAX {
        return Err(NotesError::InvalidQuery);
    }
    Ok(q.to_owned())
}

pub fn validate_mail_source(
    mailbox_id: i64,
    message_id: i64,
    received_at: &str,
) -> Result<String, NotesError> {
    if mailbox_id < 1 || message_id < 1 || received_at.contains('\u{0000}') {
        return Err(NotesError::InvalidRequest);
    }
    let trimmed = received_at.trim();
    let _ = setjoin_contracts::rfc3339::parse_strict(trimmed).ok_or(NotesError::InvalidRequest)?;
    Ok(trimmed.to_owned())
}

/// Search cursors are server-minted `v1|<timestamp>|<uuid>` tokens. Reject
/// NUL before the value reaches PostgreSQL text/jsonb bindings (22021/22P05).
pub fn validate_search_cursor(raw: Option<&str>) -> Result<Option<String>, NotesError> {
    match raw {
        None => Ok(None),
        Some(value) => {
            if value.contains('\u{0000}') {
                return Err(NotesError::InvalidQuery);
            }
            Ok(Some(value.to_owned()))
        }
    }
}

pub fn escape_like_pattern(q: &str) -> String {
    let mut out = String::with_capacity(q.len() + 2);
    out.push('%');
    for c in q.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

/// Validate a link href against the canonical allowlist (http/https/mailto,
/// no control or whitespace characters, no protocol-relative URLs, <=2048).
pub fn validate_href(href: &str) -> Result<(), NotesError> {
    if href.chars().any(char::is_control) {
        return Err(NotesError::InvalidLink);
    }
    let trimmed = trim_ws(href);
    if trimmed.is_empty() || trimmed.chars().count() > LINK_MAX {
        return Err(NotesError::InvalidLink);
    }
    if trimmed.chars().any(is_ws) {
        return Err(NotesError::InvalidLink);
    }
    if trimmed.starts_with("//") {
        return Err(NotesError::InvalidLink);
    }
    let Some(colon) = trimmed.find(':') else {
        return Err(NotesError::InvalidLink);
    };
    let scheme = &trimmed[..colon];
    if scheme.is_empty()
        || !scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
    {
        return Err(NotesError::InvalidLink);
    }
    let scheme_lower = scheme.to_ascii_lowercase();
    match scheme_lower.as_str() {
        "http" | "https" => {
            let lower = trimmed.to_ascii_lowercase();
            let prefix = format!("{scheme_lower}://");
            if !lower.starts_with(&prefix) {
                return Err(NotesError::InvalidLink);
            }
            let rest = &trimmed[prefix.len()..];
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            if authority.is_empty() {
                return Err(NotesError::InvalidLink);
            }
            Ok(())
        }
        "mailto" => {
            if trimmed.chars().count() <= "mailto:".len() {
                return Err(NotesError::InvalidLink);
            }
            Ok(())
        }
        _ => Err(NotesError::InvalidLink),
    }
}

fn object(node: &Value, err: NotesError) -> Result<&Map<String, Value>, NotesError> {
    node.as_object().ok_or(err)
}

fn validate_mark(mark: &Value) -> Result<(), NotesError> {
    let mark_obj = object(mark, NotesError::InvalidDocument)?;
    let mark_type = mark_obj
        .get("type")
        .and_then(Value::as_str)
        .ok_or(NotesError::InvalidDocument)?;
    if !MARK_TYPES.contains(&mark_type) {
        return Err(NotesError::InvalidDocument);
    }
    for key in mark_obj.keys() {
        if key != "type" && key != "attrs" {
            return Err(NotesError::InvalidDocument);
        }
        if key == "attrs" && mark_type != "link" {
            return Err(NotesError::InvalidDocument);
        }
    }
    if mark_type == "link" {
        let attrs = mark_obj
            .get("attrs")
            .and_then(Value::as_object)
            .ok_or(NotesError::InvalidLink)?;
        if attrs.len() != 1 || !attrs.contains_key("href") {
            return Err(NotesError::InvalidLink);
        }
        let href = attrs
            .get("href")
            .and_then(Value::as_str)
            .ok_or(NotesError::InvalidLink)?;
        validate_href(href)?;
    }
    Ok(())
}

fn validate_node(
    node: &Value,
    depth: usize,
    list_depth: usize,
    parent: Option<&str>,
) -> Result<usize, NotesError> {
    if depth > CONTENT_DEPTH_MAX {
        return Err(NotesError::InvalidDocument);
    }
    let node_obj = object(node, NotesError::InvalidDocument)?;
    let node_type = node_obj
        .get("type")
        .and_then(Value::as_str)
        .ok_or(NotesError::InvalidDocument)?;
    if !DOC_NODE_TYPES.contains(&node_type) {
        return Err(NotesError::InvalidDocument);
    }
    match (node_type, parent) {
        ("doc", _) => {
            if parent.is_some() {
                return Err(NotesError::InvalidDocument);
            }
        }
        (_, None) => return Err(NotesError::InvalidDocument),
        ("text", Some(p)) if !matches!(p, "paragraph" | "listItem" | "taskItem") => {
            return Err(NotesError::InvalidDocument)
        }
        ("paragraph", Some(p)) if !matches!(p, "doc" | "listItem" | "taskItem") => {
            return Err(NotesError::InvalidDocument)
        }
        ("bulletList" | "orderedList", Some(p))
            if !matches!(p, "doc" | "listItem" | "taskItem") =>
        {
            return Err(NotesError::InvalidDocument)
        }
        ("listItem", Some(p)) if !matches!(p, "bulletList" | "orderedList") => {
            return Err(NotesError::InvalidDocument)
        }
        ("taskList", Some(p)) if !matches!(p, "doc" | "listItem" | "taskItem") => {
            return Err(NotesError::InvalidDocument)
        }
        ("taskItem", Some("taskList")) => {}
        ("taskItem", _) => return Err(NotesError::InvalidDocument),
        _ => {}
    }
    let mut next_list_depth = list_depth;
    if matches!(node_type, "bulletList" | "orderedList" | "taskList") {
        next_list_depth += 1;
        if next_list_depth > LIST_DEPTH_MAX {
            return Err(NotesError::InvalidDocument);
        }
    }
    for key in node_obj.keys() {
        if !matches!(
            key.as_str(),
            "type" | "attrs" | "content" | "marks" | "text"
        ) {
            return Err(NotesError::InvalidDocument);
        }
        if key == "attrs" && !matches!(node_type, "orderedList" | "taskItem") {
            return Err(NotesError::InvalidDocument);
        }
        if key == "marks" && node_type != "text" {
            return Err(NotesError::InvalidDocument);
        }
        if key == "text" && node_type != "text" {
            return Err(NotesError::InvalidDocument);
        }
        if key == "content" && node_type == "text" {
            return Err(NotesError::InvalidDocument);
        }
    }
    if node_type == "text" {
        let text = node_obj
            .get("text")
            .and_then(Value::as_str)
            .ok_or(NotesError::InvalidDocument)?;
        if text.contains('\u{0000}') {
            return Err(NotesError::InvalidDocument);
        }
        if text.chars().count() > TEXT_NODE_MAX {
            return Err(NotesError::DocumentTooLarge);
        }
        if let Some(marks) = node_obj.get("marks") {
            let marks = marks.as_array().ok_or(NotesError::InvalidDocument)?;
            for mark in marks {
                validate_mark(mark)?;
            }
        }
    }
    if node_type == "orderedList" {
        if let Some(attrs) = node_obj.get("attrs") {
            let attrs = attrs.as_object().ok_or(NotesError::InvalidDocument)?;
            for key in attrs.keys() {
                if key != "start" {
                    return Err(NotesError::InvalidDocument);
                }
            }
            if let Some(start) = attrs.get("start") {
                let valid = start
                    .as_u64()
                    .is_some_and(|value| (1..=1_000_000).contains(&value));
                if !valid {
                    return Err(NotesError::InvalidDocument);
                }
            }
        }
    }
    if node_type == "taskItem" {
        if let Some(attrs) = node_obj.get("attrs") {
            let attrs = attrs.as_object().ok_or(NotesError::InvalidDocument)?;
            for key in attrs.keys() {
                if key != "checked" {
                    return Err(NotesError::InvalidDocument);
                }
            }
            if let Some(checked) = attrs.get("checked") {
                if !checked.is_boolean() {
                    return Err(NotesError::InvalidDocument);
                }
            }
        }
    }
    let mut count = 1usize;
    let mut has_paragraph = false;
    if let Some(content) = node_obj.get("content") {
        let children = content.as_array().ok_or(NotesError::InvalidDocument)?;
        for child in children {
            let child_type = child
                .as_object()
                .and_then(|o| o.get("type"))
                .and_then(Value::as_str)
                .ok_or(NotesError::InvalidDocument)?;
            match node_type {
                "bulletList" | "orderedList" if child_type != "listItem" => {
                    return Err(NotesError::InvalidDocument)
                }
                "taskList" if child_type != "taskItem" => return Err(NotesError::InvalidDocument),
                "paragraph" if child_type != "text" => return Err(NotesError::InvalidDocument),
                "doc"
                    if !matches!(
                        child_type,
                        "paragraph" | "bulletList" | "orderedList" | "taskList"
                    ) =>
                {
                    return Err(NotesError::InvalidDocument)
                }
                _ => {}
            }
            if child_type == "paragraph" {
                has_paragraph = true;
            }
            count += validate_node(child, depth + 1, next_list_depth, Some(node_type))?;
            if count > CONTENT_NODES_MAX {
                return Err(NotesError::DocumentTooLarge);
            }
        }
    }
    if node_type == "doc" && !node_obj.contains_key("content") {
        return Err(NotesError::InvalidDocument);
    }
    if matches!(node_type, "listItem" | "taskItem") && !has_paragraph {
        return Err(NotesError::InvalidDocument);
    }
    Ok(count)
}

pub fn validate_content(content: &Value) -> Result<(), NotesError> {
    let obj = content.as_object().ok_or(NotesError::InvalidDocument)?;
    if !obj.contains_key("type") {
        return Err(NotesError::InvalidDocument);
    }
    let rendered = serde_json::to_string(content).map_err(|_| NotesError::InvalidDocument)?;
    if rendered.len() > CONTENT_BYTES_MAX {
        return Err(NotesError::DocumentTooLarge);
    }
    let _ = validate_node(content, 1, 0, None)?;
    Ok(())
}

fn collect_text(node: &Value, out: &mut String) {
    let Some(obj) = node.as_object() else {
        return;
    };
    let node_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
    if node_type == "text" {
        if let Some(text) = obj.get("text").and_then(Value::as_str) {
            out.push_str(text);
        }
        return;
    }
    if let Some(children) = obj.get("content").and_then(Value::as_array) {
        for child in children {
            collect_text(child, out);
        }
    }
    if matches!(node_type, "paragraph" | "listItem" | "taskItem") {
        out.push('\n');
    }
}

pub fn search_text(content: &Value) -> Result<String, NotesError> {
    let mut raw = String::new();
    collect_text(content, &mut raw);
    let normalized = collapse_ws(&raw);
    if normalized.len() > SEARCH_TEXT_BYTES_MAX {
        return Err(NotesError::DocumentTooLarge);
    }
    Ok(normalized)
}

/// The empty v1 document used as the default page body.
pub fn empty_document() -> Value {
    let mut doc = Map::new();
    doc.insert("type".into(), Value::String("doc".into()));
    doc.insert("content".into(), Value::Array(Vec::new()));
    Value::Object(doc)
}
